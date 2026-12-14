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
use nix::sched::setns;
use nix::sched::{CloneFlags, unshare};
use nix::sys::signal::{Signal, kill};
use nix::sys::wait::wait;
use nix::unistd::Pid;
use nix::unistd::{chdir, getgid, getuid, pivot_root, sethostname};
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Stdio};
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

    // long-lived boxes: create / exec / destroy
    if list[1] == "exec" && list.len() >= 4 {
        exec_in(&list[2], &list[3..]);
    }
    if list[1] == "destroy" && list.len() == 3 {
        destroy(&list[2]);
    }
    let create = list[1] == "create";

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

    // spawn = start and DON'T wait (status() waited forever)
    let mut c = Command::new("/proc/self/exe");
    c.arg("child");
    // FIX host_env_vars: the box starts with a clean env, not ours.
    // Only pass on the rootfs choice, which child() needs.
    c.env_clear().envs(box_env());
    if let Ok(rootfs) = std::env::var("AGENTBOX_ROOTFS") {
        c.env("AGENTBOX_ROOTFS", rootfs);
    }
    if create {
        // no command: the child becomes the box's init and stays up.
        // Cut it off from this terminal, or $(agentbox create) would wait forever.
        c.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
    } else {
        c.args(&list[1..]);
    }
    let child = c.spawn().expect("Failed to execute command");

    if create {
        // the box's id = its init's PID on the host
        println!("{}", child.id());
        std::process::exit(0);
    }
    wait_with_timeout(child);
}

// Wait for the child, but kill it after AGENTBOX_TIMEOUT seconds (default 10).
fn wait_with_timeout(mut child: std::process::Child) -> ! {
    let secs: u64 = std::env::var("AGENTBOX_TIMEOUT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    let deadline = Instant::now() + Duration::from_secs(secs);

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

// The only env vars a box gets. Nothing from the host (HOME, USER, keys...).
fn box_env() -> [(&'static str, &'static str); 3] {
    [
        (
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        ),
        ("HOME", "/root"),
        ("LANG", "C.UTF-8"),
    ]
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

    let root = std::env::var("AGENTBOX_ROOTFS")
        .unwrap_or_else(|_| "/var/lib/agentbox/rootfs-python".to_string());
    let root = root.as_str();

    // 1. pivot_root needs the new / to be a mount
    mount(
        Some(root),
        root,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .expect("bind mount failed");

    // FIX leftovers_between_boxes + disk_fill: the shared rootfs is READ-ONLY,
    // so no box can leave files for the next one or fill the VM's disk.
    mount(
        None::<&str>,
        root,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
        None::<&str>,
    )
    .expect("making rootfs read-only failed");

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

    // FIX: each box gets its OWN /tmp, a 64 MB RAM disk (tmpfs).
    // Private per box, gone when the box ends, and counted in its memory cap.
    mount(
        Some("tmpfs"),
        "tmp",
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some("size=64m,mode=1777"),
    )
    .expect("mounting /tmp failed");

    // 3. new / on top, old / stacked under it
    pivot_root(".", ".").expect("pivot_root failed");

    // 4. pull off the old /: host files gone
    umount2("/", MntFlags::MNT_DETACH).expect("umount old / failed");

    // 5. stand at the new top
    chdir("/").expect("chdir / failed");

    //making host powerless and the making sure sysclass are not allowed
    drop_caps();
    install_seccomp();

    // no command = "create": stay up as the box's init
    if cmd.is_empty() {
        init_loop();
    }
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

// Drop root's powers. After exec, root gets only what's left in the bounding set.
fn drop_caps() {
    use caps::{CapSet, Capability};

    // a few harmless powers normal programs expect from root
    let keep = [
        Capability::CAP_CHOWN,
        Capability::CAP_DAC_OVERRIDE,
        Capability::CAP_FOWNER,
        Capability::CAP_FSETID,
        Capability::CAP_KILL,
        Capability::CAP_SETGID,
        Capability::CAP_SETUID,
        Capability::CAP_NET_BIND_SERVICE,
    ];

    for cap in caps::runtime::thread_all_supported() {
        if !keep.contains(&cap) {
            caps::drop(None, CapSet::Bounding, cap).expect("drop cap failed");
        }
    }
    caps::clear(None, CapSet::Ambient).expect("clear ambient failed");
    caps::clear(None, CapSet::Inheritable).expect("clear inheritable failed");
}

// Block kernel calls a box never needs. Blocked calls fail with EPERM.
fn install_seccomp() {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
        SeccompRule, apply_filter,
    };
    use std::collections::BTreeMap;

    let blocked = [
        libc::SYS_mount,             // mount file systems
        libc::SYS_umount2,           // unmount them
        libc::SYS_pivot_root,        // swap /
        libc::SYS_unshare,           // make new namespaces
        libc::SYS_setns,             // join other namespaces
        libc::SYS_reboot,            // reboot
        libc::SYS_kexec_load,        // load a new kernel
        libc::SYS_init_module,       // load kernel code
        libc::SYS_finit_module,      //   "
        libc::SYS_delete_module,     // unload kernel code
        libc::SYS_keyctl,            // kernel keyring
        libc::SYS_add_key,           //   "
        libc::SYS_request_key,       //   "
        libc::SYS_bpf,               // run code in the kernel
        libc::SYS_ptrace,            // control other processes
        libc::SYS_perf_event_open,   // perf counters, many past bugs
        libc::SYS_swapon,            // swap
        libc::SYS_swapoff,           //   "
        libc::SYS_open_by_handle_at, // the "shocker" escape
        libc::SYS_userfaultfd,       // used in many kernel exploits
        libc::SYS_io_uring_setup,    // many past kernel bugs
    ];

    let mut rules = blocked
        .iter()
        .map(|&n| (n, vec![]))
        .collect::<BTreeMap<_, _>>();

    // FIX clone_new_userns: clone() is also how normal processes start, so we
    // can't block it. Block it only when its flags ask for a new namespace.
    // Each rule = "flags & FLAG == FLAG"; rules in the list are OR'd.
    let ns_flags = [
        libc::CLONE_NEWNS,
        libc::CLONE_NEWCGROUP,
        libc::CLONE_NEWUTS,
        libc::CLONE_NEWIPC,
        libc::CLONE_NEWUSER,
        libc::CLONE_NEWPID,
        libc::CLONE_NEWNET,
    ];
    let clone_rules = ns_flags
        .iter()
        .map(|&f| {
            let f = f as u64;
            SeccompRule::new(vec![
                SeccompCondition::new(0, SeccompCmpArgLen::Qword, SeccompCmpOp::MaskedEq(f), f)
                    .expect("clone condition"),
            ])
            .expect("clone rule")
        })
        .collect();
    rules.insert(libc::SYS_clone, clone_rules);

    let arch = std::env::consts::ARCH.try_into().expect("unknown arch");
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,                     // not on the list: allow
        SeccompAction::Errno(libc::EPERM as u32), // on the list: EPERM
        arch,
    )
    .expect("build filter failed");
    let program: BpfProgram = filter.try_into().expect("compile filter failed");
    apply_filter(&program).expect("apply filter failed");

    // clone3() passes its flags in memory, where seccomp can't look. So answer
    // "not supported" (ENOSYS): libc then falls back to plain clone(), which
    // the rule above checks. (EPERM here would break normal process starts.)
    let clone3 = SeccompFilter::new(
        BTreeMap::from([(libc::SYS_clone3, vec![])]),
        SeccompAction::Allow,
        SeccompAction::Errno(libc::ENOSYS as u32),
        arch,
    )
    .expect("build clone3 filter failed");
    let program: BpfProgram = clone3.try_into().expect("compile clone3 filter failed");
    apply_filter(&program).expect("apply clone3 filter failed");
}

// The box's PID 1 when there's no command. Keeps the box alive, and
// collects dead processes (zombies) left behind by exec'd commands.
fn init_loop() -> ! {
    loop {
        if wait().is_err() {
            // no children right now: nap, then check again
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

// Run a command inside a box that already exists. id = the box's init PID.
fn exec_in(id: &str, cmd: &[String]) -> ! {
    // 1. join the box's cgroup, so its limits count us too
    let line = std::fs::read_to_string(format!("/proc/{id}/cgroup")).unwrap_or_else(|_| {
        eprintln!("agentbox: no box {id}");
        std::process::exit(2);
    });
    let path = line.trim().trim_start_matches("0::");
    std::fs::write(
        format!("/sys/fs/cgroup{path}/cgroup.procs"),
        std::process::id().to_string(),
    )
    .expect("join box cgroup");

    // 2. open all the box's namespaces FIRST: once we join its mounts,
    //    the host's /proc/<id> is out of sight
    let files: Vec<std::fs::File> = ["user", "mnt", "uts", "net", "pid"]
        .iter()
        .map(|ns| std::fs::File::open(format!("/proc/{id}/ns/{ns}")).expect("open ns"))
        .collect();

    // 3. join them; user first, so we're root inside and may join the rest
    for f in &files {
        setns(f, CloneFlags::empty()).expect("setns failed");
    }

    // 4. the same lock-down the box's own processes got
    drop_caps();
    install_seccomp();

    // 5. start the command; the fork lands it inside the box's process list
    let child = Command::new(&cmd[0])
        .args(&cmd[1..])
        .env_clear() // FIX host_env_vars: exec'd commands get a clean env too
        .envs(box_env())
        .spawn()
        .unwrap_or_else(|e| {
            eprintln!("agentbox: {}: {}", cmd[0], e);
            std::process::exit(127);
        });
    wait_with_timeout(child);
}

// Kill the box's init; the kernel kills everything else in the box.
fn destroy(id: &str) -> ! {
    let pid: i32 = id.parse().expect("box id must be a number");
    kill(Pid::from_raw(pid), Signal::SIGKILL).unwrap_or_else(|e| {
        eprintln!("agentbox: no box {id}: {e}");
        std::process::exit(2);
    });
    std::process::exit(0);
}
