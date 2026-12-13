// Task 7: run a command as a child process.
//
// Usage: cargo run --bin agentbox -- <command> [args...]
//
// Done when:
//   1. It runs any command you give it.
//   2. The child's output shows up.
//   3. It exits with the child's exit code.
//   4. With no command, it prints usage and exits with code 2.

use nix::mount::{MsFlags, mount};
use nix::sched::{CloneFlags, unshare};
use nix::unistd::sethostname;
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

    //allocate a namespace - CLONE_NEWUTS and CLONE_NEWPID to give me the process access
    // CLONE_NEWNS allows to mount files its on a name space
    unshare(CloneFlags::CLONE_NEWUTS | CloneFlags::CLONE_NEWPID | CloneFlags::CLONE_NEWNS)
        .expect("unshare failed");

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

    // fresh /proc: ps sees only the box = make the process also private to the boc
    mount(
        Some("proc"),
        "/proc",
        Some("proc"),
        MsFlags::empty(),
        None::<&str>,
    )
    .expect("mounting /proc failed");

    // become the command; only returns if it failed
    let err = Command::new(&cmd[0]).args(&cmd[1..]).exec();
    eprintln!("agentbox: {}: {}", cmd[0], err);
    std::process::exit(127);
}
