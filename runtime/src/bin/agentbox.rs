// Task 7: run a command as a child process.
//
// Usage: cargo run --bin agentbox -- <command> [args...]
//
// Done when:
//   1. It runs any command you give it.
//   2. The child's output shows up.
//   3. It exits with the child's exit code.
//   4. With no command, it prints usage and exits with code 2.

use std::process::Command;
use nix::sched::{unshare, CloneFlags};
use nix::unistd::sethostname;

fn main() {
    let list: Vec<String> = std::env::args().collect();
    if list.len() < 2 {
        eprintln!("usage: agentbox <command> [args...]");
        std::process::exit(2);
    }
    //allocate a namespace
    unshare(CloneFlags::CLONE_NEWUTS).expect("unshare failed");
    //give a name
    sethostname("agentbox").expect("sethostname failed");
    let command = &list[1];
    let args = &list[2..];


    let status = Command::new(command)
        .args(args)
        .status()
        .expect("Failed to execute command");
    let code = status.code().unwrap_or(1);

    std::process::exit(code);
}
