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
use std::process::Command;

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

    let status = Command::new("/proc/self/exe")
        .arg("child")
        .args(&list[1..])
        .status()
        .expect("Failed to execute command");
    let code = status.code().unwrap_or(1);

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
