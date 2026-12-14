//! AgentBox server: HTTP API for making and using boxes.
//! Listens on 127.0.0.1:8080 only.
//!
//! Two backends behind one API:
//!   "agentbox" - our own runtime (namespaces + cgroups + seccomp), the default
//!   "gvisor"   - Google's gVisor (`runsc`): a user-space kernel in front of Linux

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{delete, post, put},
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, process::Stdio, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, process::Command, sync::Mutex};

#[derive(Clone, Copy, PartialEq, Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Backend {
    Agentbox,
    Gvisor,
}

// What the server remembers about one box. Clients only ever see our id.
#[derive(Clone)]
struct BoxInfo {
    backend: Backend,
    pid: u32, // agentbox: the box's init PID (unused for gvisor)
}

// Shared by all requests.
#[derive(Clone)]
struct AppState {
    boxes: Arc<Mutex<HashMap<String, BoxInfo>>>,
    agentbox: String, // path to the agentbox binary
    rootfs: String,   // the box's / (same for both backends, for a fair test)
    gv_dir: String,   // gVisor: bundles + state live here
}

// The only env vars a box gets (same as the agentbox runtime's box_env()).
const BOX_ENV: [(&str, &str); 3] = [
    (
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    ),
    ("HOME", "/root"),
    ("LANG", "C.UTF-8"),
];

#[tokio::main]
async fn main() {
    let env = |k: &str, default: &str| std::env::var(k).unwrap_or_else(|_| default.into());
    let run_dir = env("XDG_RUNTIME_DIR", "/tmp");
    let state = AppState {
        boxes: Arc::new(Mutex::new(HashMap::new())),
        agentbox: env(
            "AGENTBOX_BIN",
            "/Users/anirudh/cmu/projects/agentbox/target/debug/agentbox",
        ),
        rootfs: env("AGENTBOX_ROOTFS", "/var/lib/agentbox/rootfs-python"),
        gv_dir: format!("{run_dir}/agentbox-gvisor"),
    };

    let app = Router::new()
        .route("/boxes", post(create_box))
        .route("/boxes/{id}", delete(destroy_box))
        .route("/boxes/{id}/exec", post(exec_box))
        .route("/boxes/{id}/files", put(write_file).get(read_file))
        .with_state(state);

    // 127.0.0.1 only: nothing outside this machine can reach it
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080")
        .await
        .unwrap();
    println!(
        "agentbox-server {} on http://127.0.0.1:8080 (backends: agentbox, gvisor)",
        agentbox_runtime::version()
    );
    axum::serve(listener, app).await.unwrap();
}

// ---------- the two backends ----------

// agentbox: every call runs in its own systemd scope, so it may make cgroups.
fn agentbox(state: &AppState) -> Command {
    let mut c = Command::new("systemd-run");
    c.args(["--user", "--scope", "-q", "-p", "Delegate=yes"]);
    c.arg(&state.agentbox);
    c
}

// gVisor: rootless (no sudo), no network, our own state folder.
fn runsc(state: &AppState) -> Command {
    let mut c = Command::new("runsc");
    c.args(["--rootless", "--network=none"]);
    c.arg(format!("--root={}/state", state.gv_dir));
    c
}

// The OCI "bundle" spec gVisor needs: same rootfs, env, /tmp and powers as agentbox.
fn gvisor_spec(state: &AppState) -> serde_json::Value {
    let env: Vec<String> = BOX_ENV.iter().map(|(k, v)| format!("{k}={v}")).collect();
    // the same 8 powers agentbox keeps, so the comparison is fair
    let caps = [
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_FOWNER",
        "CAP_FSETID",
        "CAP_KILL",
        "CAP_SETGID",
        "CAP_SETUID",
        "CAP_NET_BIND_SERVICE",
    ];
    serde_json::json!({
        "ociVersion": "1.0.0",
        "process": {
            "terminal": false,
            "user": {"uid": 0, "gid": 0},
            // the box's init: just stays up, like agentbox's init_loop
            "args": ["sh", "-c", "while :; do sleep 3600; done"],
            "env": env,
            "cwd": "/",
            "noNewPrivileges": true,
            "capabilities": {"bounding": caps, "effective": caps, "permitted": caps},
        },
        "root": {"path": state.rootfs, "readonly": true},
        "hostname": "agentbox",
        "mounts": [
            {"destination": "/proc", "type": "proc", "source": "proc"},
            {"destination": "/dev", "type": "tmpfs", "source": "tmpfs"},
            {"destination": "/sys", "type": "sysfs", "source": "sysfs",
             "options": ["nosuid", "noexec", "nodev", "ro"]},
            {"destination": "/tmp", "type": "tmpfs", "source": "tmpfs",
             "options": ["nosuid", "nodev", "size=64m", "mode=1777"]},
        ],
        "linux": {"namespaces": [
            {"type": "pid"}, {"type": "network"}, {"type": "ipc"},
            {"type": "uts"}, {"type": "mount"},
        ]},
    })
}

fn gv_scope(id: &str) -> String {
    format!("agentbox-gv-{id}")
}

async fn gvisor_create(state: &AppState, id: &str) -> Result<(), StatusCode> {
    let err = |_| StatusCode::INTERNAL_SERVER_ERROR;
    let bundle = format!("{}/boxes/{id}", state.gv_dir);
    tokio::fs::create_dir_all(&bundle).await.map_err(err)?;
    tokio::fs::write(
        format!("{bundle}/config.json"),
        gvisor_spec(state).to_string(),
    )
    .await
    .map_err(err)?;

    let log = std::fs::File::create(format!("{bundle}/create.log")).map_err(err)?;

    // Rootless gVisor ignores the spec's cgroup limits, so we put the WHOLE
    // sandbox (its fake kernel + helpers) in a systemd scope with the same caps.
    let out = Command::new("systemd-run")
        .args(["--user", "--scope", "-q"])
        .args(["-p", "MemoryMax=100M", "-p", "MemorySwapMax=0"])
        .args(["-p", "TasksMax=64", "-p", "CPUQuota=50%"])
        .arg(format!("--unit={}", gv_scope(id)))
        .arg("runsc")
        .args(["--rootless", "--network=none"])
        .arg(format!("--root={}/state", state.gv_dir))
        .args(["run", "--detach", "--bundle", &bundle, id])
        // NOT pipes: the detached sandbox keeps these open forever, so reading
        // them would never end (the same trap as agentbox create's Stdio::null)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log)
        .status()
        .await
        .map_err(err)?;
    if out.success() {
        Ok(())
    } else {
        eprintln!("gvisor create failed, see {bundle}/create.log");
        Err(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

async fn gvisor_destroy(state: &AppState, id: &str) {
    let _ = runsc(state).args(["kill", id, "KILL"]).output().await;
    let _ = runsc(state).args(["delete", "--force", id]).output().await;
    let scope = format!("{}.scope", gv_scope(id));
    let _ = Command::new("systemctl")
        .args(["--user", "stop", &scope])
        .output()
        .await;
    // a box killed by its memory cap leaves a "failed" record behind; clear it
    let _ = Command::new("systemctl")
        .args(["--user", "reset-failed", &scope])
        .output()
        .await;
    let _ = tokio::fs::remove_dir_all(format!("{}/boxes/{id}", state.gv_dir)).await;
}

// ---------- run a command in a box (used by exec AND files) ----------

// FIX output_flood: keep at most 1 MB of each stream per exec.
const MAX_OUTPUT: usize = 1 << 20;

// Read a stream to the end, but keep only the first MAX_OUTPUT bytes.
// We keep READING past the cap (and throw it away), so the box isn't stuck
// waiting on a full pipe until its timeout.
async fn read_capped<R: tokio::io::AsyncRead + Unpin>(mut r: R) -> (Vec<u8>, bool) {
    use tokio::io::AsyncReadExt;
    let (mut kept, mut chunk, mut truncated) = (Vec::new(), vec![0u8; 64 * 1024], false);
    loop {
        let n = r.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            return (kept, truncated);
        }
        let room = MAX_OUTPUT - kept.len();
        kept.extend_from_slice(&chunk[..n.min(room)]);
        truncated |= n > room;
    }
}

struct Ran {
    out: Vec<u8>,
    err: Vec<u8>,
    code: i32,
    truncated: bool,
}

async fn run_in_box(
    state: &AppState,
    id: &str,
    b: &BoxInfo,
    argv: &[String],
    stdin: Option<Bytes>,
    timeout: u64,
) -> Result<Ran, StatusCode> {
    let pid_file = format!(
        "{}/boxes/{id}/exec-{}.pid",
        state.gv_dir,
        uuid::Uuid::new_v4().simple()
    );
    let mut cmd = match b.backend {
        // agentbox enforces its own clock (AGENTBOX_TIMEOUT)
        Backend::Agentbox => {
            let mut c = agentbox(state);
            c.env("AGENTBOX_TIMEOUT", timeout.to_string());
            c.args(["exec", &b.pid.to_string()]).args(argv);
            c
        }
        // gVisor: the server runs the clock; the pid file says what to kill
        Backend::Gvisor => {
            let mut c = runsc(state);
            c.arg("exec").arg(format!("--internal-pid-file={pid_file}"));
            for (k, v) in BOX_ENV {
                c.arg(format!("--env={k}={v}"));
            }
            c.arg(id).args(argv);
            c
        }
    };
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if let (Some(data), Some(mut w)) = (stdin, child.stdin.take()) {
        // write in the background; dropping `w` at the end = end of file for cat
        tokio::spawn(async move {
            let _ = w.write_all(&data).await;
        });
    }
    let (so, se) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let work = async {
        // read both at once, or a full stderr pipe could stall stdout
        let ((out, c1), (err, c2)) = tokio::join!(read_capped(so), read_capped(se));
        let code = child
            .wait()
            .await
            .map(|s| s.code().unwrap_or(-1))
            .unwrap_or(-1);
        Ran {
            out,
            err,
            code,
            truncated: c1 || c2,
        }
    };

    // agentbox gets 2 s of grace so ITS clock fires first; gVisor has only ours
    let limit = match b.backend {
        Backend::Agentbox => timeout + 2,
        Backend::Gvisor => timeout,
    };
    let ran = match tokio::time::timeout(Duration::from_secs(limit), work).await {
        Ok(ran) => ran,
        Err(_) => {
            // time up: kill the process INSIDE the gVisor sandbox, not the box
            if let Ok(p) = tokio::fs::read_to_string(&pid_file).await {
                let _ = runsc(state)
                    .args(["kill", &format!("--pid={}", p.trim()), id, "KILL"])
                    .output()
                    .await;
            }
            Ran {
                out: vec![],
                err: format!("agentbox: timed out after {timeout}s\n").into_bytes(),
                code: 124,
                truncated: false,
            }
        }
    };
    let _ = tokio::fs::remove_file(&pid_file).await;

    // gVisor + memory cap: the host's cgroup kills the WHOLE sandbox (its fake
    // kernel included), not just the greedy process. Report that like agentbox's
    // "killed" (137), and say so, instead of a confusing runsc error.
    let mut ran = ran;
    if b.backend == Backend::Gvisor && ran.code != 0 && ran.code != 124 {
        let st = runsc(state).args(["state", id]).output().await;
        let stopped = st.map(|o| !String::from_utf8_lossy(&o.stdout).contains("\"running\""));
        if stopped.unwrap_or(false) {
            ran.code = 137;
            ran.err
                .extend_from_slice(b"agentbox: the gVisor box was killed (memory cap)\n");
        }
    }
    Ok(ran)
}

// Look up a box by our id, or answer 404.
async fn find(state: &AppState, id: &str) -> Result<BoxInfo, StatusCode> {
    state
        .boxes
        .lock()
        .await
        .get(id)
        .cloned()
        .ok_or(StatusCode::NOT_FOUND)
}

// ---------- POST /boxes  {"backend": "agentbox" | "gvisor"} ----------

#[derive(Deserialize, Default)]
struct CreateReq {
    backend: Option<Backend>,
}

#[derive(Serialize)]
struct Created {
    id: String,
    backend: Backend,
}

async fn create_box(
    State(state): State<AppState>,
    body: Bytes,
) -> Result<(StatusCode, Json<Created>), StatusCode> {
    // the body is optional: no body = the default backend
    let req: CreateReq = if body.is_empty() {
        CreateReq::default()
    } else {
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?
    };
    let backend = req.backend.unwrap_or(Backend::Agentbox);
    // a random id, so clients can't guess or aim at other processes
    let id = format!("b-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);

    let pid = match backend {
        Backend::Agentbox => {
            let out = agentbox(&state)
                .arg("create")
                .output()
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        }
        Backend::Gvisor => {
            gvisor_create(&state, &id).await?;
            0
        }
    };
    state
        .boxes
        .lock()
        .await
        .insert(id.clone(), BoxInfo { backend, pid });
    Ok((StatusCode::CREATED, Json(Created { id, backend })))
}

// ---------- DELETE /boxes/{id} ----------

async fn destroy_box(State(state): State<AppState>, Path(id): Path<String>) -> StatusCode {
    // take it out of the list first, so no new exec can start on it
    let Some(b) = state.boxes.lock().await.remove(&id) else {
        return StatusCode::NOT_FOUND;
    };
    match b.backend {
        Backend::Agentbox => {
            let _ = agentbox(&state)
                .args(["destroy", &b.pid.to_string()])
                .output()
                .await;
        }
        Backend::Gvisor => gvisor_destroy(&state, &id).await,
    }
    StatusCode::NO_CONTENT
}

// ---------- POST /boxes/{id}/exec ----------

#[derive(Deserialize)]
struct ExecReq {
    cmd: Vec<String>,
    timeout: Option<u64>,
}

#[derive(Serialize)]
struct ExecResp {
    stdout: String,
    stderr: String,
    exit_code: i32,
    // true if output went past MAX_OUTPUT and the rest was thrown away
    truncated: bool,
}

async fn exec_box(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ExecReq>,
) -> Result<Json<ExecResp>, StatusCode> {
    if req.cmd.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let b = find(&state, &id).await?;
    // safe default 10 s, never more than 60 s
    let timeout = req.timeout.unwrap_or(10).min(60);
    let r = run_in_box(&state, &id, &b, &req.cmd, None, timeout).await?;
    Ok(Json(ExecResp {
        stdout: String::from_utf8_lossy(&r.out).into(),
        stderr: String::from_utf8_lossy(&r.err).into(),
        exit_code: r.code,
        truncated: r.truncated,
    }))
}

// ---------- PUT / GET /boxes/{id}/files?path=... ----------

#[derive(Deserialize)]
struct FileQuery {
    path: String,
}

// Write: run `cat > path` INSIDE the box. The server never opens the path,
// so "../../etc/passwd" can only reach the box's own files.
async fn write_file(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<FileQuery>,
    body: Bytes,
) -> StatusCode {
    let Ok(b) = find(&state, &id).await else {
        return StatusCode::NOT_FOUND;
    };
    // $1 = the path, passed as an argument, not pasted into the shell text
    let argv: Vec<String> = ["sh", "-c", "cat > \"$1\"", "sh", &q.path]
        .iter()
        .map(|s| s.to_string())
        .collect();
    match run_in_box(&state, &id, &b, &argv, Some(body), 30).await {
        Ok(r) if r.code == 0 => StatusCode::NO_CONTENT,
        Ok(_) => StatusCode::BAD_REQUEST,
        Err(e) => e,
    }
}

// Read: run `cat path` inside the box and send back what it prints.
async fn read_file(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<FileQuery>,
) -> Result<Vec<u8>, StatusCode> {
    let b = find(&state, &id).await?;
    let argv = vec!["cat".to_string(), "--".to_string(), q.path];
    let r = run_in_box(&state, &id, &b, &argv, None, 30).await?;
    if r.code == 0 {
        Ok(r.out)
    } else {
        Err(StatusCode::NOT_FOUND)
    }
}
