//! AgentBox server: HTTP API for making and using boxes.
//! Listens on 127.0.0.1:8080 only. Runs `agentbox` for each request.

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::{delete, post, put},
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Arc};
use tokio::{io::AsyncWriteExt, process::Command, sync::Mutex};

// Shared by all requests: which boxes exist, and where agentbox is.
#[derive(Clone)]
struct AppState {
    // our random id -> the box's init PID. Clients never see PIDs.
    boxes: Arc<Mutex<HashMap<String, u32>>>,
    agentbox: String,
}

#[tokio::main]
async fn main() {
    let agentbox = std::env::var("AGENTBOX_BIN")
        .unwrap_or_else(|_| "/Users/anirudh/cmu/projects/agentbox/target/debug/agentbox".into());
    let state = AppState {
        boxes: Arc::new(Mutex::new(HashMap::new())),
        agentbox,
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
        "agentbox-server {} on http://127.0.0.1:8080",
        agentbox_runtime::version()
    );
    axum::serve(listener, app).await.unwrap();
}

// Every agentbox call runs in its own systemd scope, so it may make cgroups.
fn agentbox(state: &AppState) -> Command {
    let mut c = Command::new("systemd-run");
    c.args([
        "--user",
        "--scope",
        "-q",
        "-p",
        "Delegate=yes",
        &state.agentbox,
    ]);
    c
}

// Look up a box's PID by our id, or answer 404.
async fn pid_of(state: &AppState, id: &str) -> Result<u32, StatusCode> {
    state
        .boxes
        .lock()
        .await
        .get(id)
        .copied()
        .ok_or(StatusCode::NOT_FOUND)
}

// ---------- POST /boxes ----------

#[derive(Serialize)]
struct Created {
    id: String,
}

async fn create_box(
    State(state): State<AppState>,
) -> Result<(StatusCode, Json<Created>), StatusCode> {
    let out = agentbox(&state)
        .arg("create")
        .output()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let pid: u32 = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    // a random id, so clients can't guess or aim at other processes
    let id = format!("b-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    state.boxes.lock().await.insert(id.clone(), pid);
    Ok((StatusCode::CREATED, Json(Created { id })))
}

// ---------- DELETE /boxes/{id} ----------

async fn destroy_box(State(state): State<AppState>, Path(id): Path<String>) -> StatusCode {
    // take it out of the list first, so no new exec can start on it
    let Some(pid) = state.boxes.lock().await.remove(&id) else {
        return StatusCode::NOT_FOUND;
    };
    let _ = agentbox(&state)
        .args(["destroy", &pid.to_string()])
        .output()
        .await;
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

async fn exec_box(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ExecReq>,
) -> Result<Json<ExecResp>, StatusCode> {
    if req.cmd.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let pid = pid_of(&state, &id).await?;

    // safe default 10 s, never more than 60 s
    let timeout = req.timeout.unwrap_or(10).min(60);
    // spawn + read_capped instead of .output(): .output() keeps ALL output
    let mut child = agentbox(&state)
        .env("AGENTBOX_TIMEOUT", timeout.to_string())
        .args(["exec", &pid.to_string()])
        .args(&req.cmd)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let (stdout, stderr) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    // read both at once, or a full stderr pipe could stall stdout
    let ((out, cut1), (err, cut2)) = tokio::join!(read_capped(stdout), read_capped(stderr));
    let status = child
        .wait()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(ExecResp {
        stdout: String::from_utf8_lossy(&out).into(),
        stderr: String::from_utf8_lossy(&err).into(),
        exit_code: status.code().unwrap_or(-1),
        truncated: cut1 || cut2,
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
    let Ok(pid) = pid_of(&state, &id).await else {
        return StatusCode::NOT_FOUND;
    };
    // $1 = the path, passed as an argument, not pasted into the shell text
    let Ok(mut child) = agentbox(&state)
        .args([
            "exec",
            &pid.to_string(),
            "sh",
            "-c",
            "cat > \"$1\"",
            "sh",
            &q.path,
        ])
        .stdin(std::process::Stdio::piped())
        .spawn()
    else {
        return StatusCode::INTERNAL_SERVER_ERROR;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&body).await;
    } // stdin dropped here: cat sees the end of the file
    match child.wait().await {
        Ok(s) if s.success() => StatusCode::NO_CONTENT,
        _ => StatusCode::BAD_REQUEST,
    }
}

// Read: run `cat path` inside the box and send back what it prints.
async fn read_file(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<FileQuery>,
) -> Result<Vec<u8>, StatusCode> {
    let pid = pid_of(&state, &id).await?;
    let out = agentbox(&state)
        .args(["exec", &pid.to_string(), "cat", "--", &q.path])
        .output()
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(StatusCode::NOT_FOUND)
    }
}
