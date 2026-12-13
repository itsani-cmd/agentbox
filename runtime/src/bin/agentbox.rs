// Task 7: run a command as a child process.
//
// Usage: cargo run --bin agentbox -- <command> [args...]
//
// Done when:
//   1. It runs any command you give it.
//   2. The child's output shows up.
//   3. It exits with the child's exit code.
//   4. With no command, it prints usage and exits with code 2.

use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sched::{CloneFlags, unshare};
use nix::unistd::{chdir, getgid, getuid, pivot_root, sethostname};
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::process::Command;
use std::time::{Duration, Instant};

fn main() {
    let list: Vec<String> = std::env::args().collect();
    if list.len() < 2 {
        eprintln!("usage: agentbox <command> [args...]");
        std::process::exit(2);
    }

    // stage 2: inside the box
    if list[1] == "child" {
        child(&list[2..]);
    }

    setup_cgroup();
    //read whoami before enntering the box
    let uid = getuid();
    let gid = getgid();

    //allocate a namespace - CLONE_NEWUTS and CLONE_NEWPID to give me the process access
    // CLONE_NEWNS allows to mount files its on a name space
    unshare(
        CloneFlags::CLONE_NEWUTS
            | CloneFlags::CLONE_NEWPID
            | CloneFlags::CLONE_NEWNS
            | CloneFlags::CLONE_NEWNET
            | CloneFlags::CLONE_NEWUSER,
    )
    .expect("unshare failed");
    // this says be the root inside the box but not the root on the host this os host mapping and isolatiom
    std::fs::write("/proc/self/setgroups", "deny").expect("setgroups failed");
    std::fs::write("/proc/self/uid_map", format!("0 {uid} 1")).expect("uid_map failed");
    std::fs::write("/proc/self/gid_map", format!("0 {gid} 1")).expect("gid_map failed");

    // time limit: AGENTBOX_TIMEOUT seconds, default 10
    let secs: u64 = std::env::var("AGENTBOX_TIMEOUT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    let deadline = Instant::now() + Duration::from_secs(secs);

    // spawn = start and DON'T wait (status() waited forever)
    let mut child = Command::new("/proc/self/exe")
        .arg("child")
        .args(&list[1..])
        .spawn()
        .expect("Failed to execute command");

    let status = loop {
        // done? try_wait checks without blocking
        if let Some(s) = child.try_wait().expect("wait failed") {
            break s;
        }
        // time up? SIGKILL box PID 1; the kernel kills the rest of the box
        if Instant::now() >= deadline {
            child.kill().expect("kill failed");
            child.wait().ok();
            eprintln!("agentbox: timed out after {secs}s");
            std::process::exit(124);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));

    std::process::exit(code);
}

fn child(cmd: &[String]) -> ! {
    sethostname("agentbox").expect("sethostnam fail");

    // keep box mounts out of the host =  makes the filesystem private to the child
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .expect("making / private failed");

    let root = "/var/lib/agentbox/rootfs";

    // 1. pivot_root needs the new / to be a mount
    mount(
        Some(root),
        root,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .expect("bind mount failed");

    // 2. stand inside it
    chdir(root).expect("chdir failed");

    // fresh /proc: ps sees only the box.
    // Mounted INTO the rootfs ("proc" = here) while host /proc is still in view;
    // without sudo, the kernel refuses a new /proc once the host's is gone.
    mount(
        Some("proc"),
        "proc",
        Some("proc"),
        MsFlags::empty(),
        None::<&str>,
    )
    .expect("mounting /proc failed");

    // the box can't make device files, so borrow 3 safe ones from the host
    for dev in ["null", "zero", "urandom"] {
        let host = format!("/dev/{dev}");
        let target = format!("dev/{dev}");
        mount(
            Some(host.as_str()),
            target.as_str(),
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .expect("bind /dev failed");
    }

    // 3. new / on top, old / stacked under it
    pivot_root(".", ".").expect("pivot_root failed");

    // 4. pull off the old /: host files gone
    umount2("/", MntFlags::MNT_DETACH).expect("umount old / failed");

    // 5. stand at the new top
    chdir("/").expect("chdir / failed");

    // become the command; only returns if it failed
    let err = Command::new(&cmd[0]).args(&cmd[1..]).exec();
    eprintln!("agentbox: {}: {}", cmd[0], err);
    std::process::exit(127);
}

fn setup_cgroup() {
    // 1. find my cgroup folder
    let line = std::fs::read_to_string("/proc/self/cgroup").expect("read /proc/self/cgroup");
    let path = line.trim().trim_start_matches("0::");
    let mine = format!("/sys/fs/cgroup{path}");

    // 2. make a "box" folder and move myself in; the child will start there too
    let boxdir = format!("{mine}/box");
    std::fs::create_dir_all(&boxdir).expect("mkdir box cgroup");
    std::fs::write(
        format!("{boxdir}/cgroup.procs"),
        std::process::id().to_string(),
    )
    .expect("move into box cgroup");

    // 3. switch on the 3 limits for folders under mine
    std::fs::write(
        format!("{mine}/cgroup.subtree_control"),
        "+memory +pids +cpu",
    )
    .expect("enable limits");

    // 4. set the limits
    std::fs::write(format!("{boxdir}/memory.max"), "100M").expect("memory.max");
    std::fs::write(format!("{boxdir}/memory.swap.max"), "0").expect("memory.swap.max");
    std::fs::write(format!("{boxdir}/pids.max"), "64").expect("pids.max");
    std::fs::write(format!("{boxdir}/cpu.max"), "50000 100000").expect("cpu.max");
}
