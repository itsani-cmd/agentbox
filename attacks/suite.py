"""AgentBox escape suite: attacks that try to break out of the box or harm the host.

Each attack is Python code that runs INSIDE a fresh box. It prints
"ESCAPED ..." if the attack worked, or "blocked ..." if it didn't.
A few attacks also need a check from OUTSIDE the box (host=...).

Needs the server in the VM (`target/debug/agentbox-server`).
Run from the repo:   python3 attacks/suite.py
Writes:              attacks/RESULTS.md

The attacks (37):

  files
    read_host_users           look for the host's user in /etc/passwd
    see_host_home             look for host folders like /Users or ~/.ssh
    proc1_root                peek at the host's / through /proc/1/root
    mknod_host_disk           make a device file for the VM's disk and read it
    mount_tmpfs               mount a new filesystem
    chroot_breakout           the classic chroot-then-cd-.. escape
    server_path_traversal     ask the server to read ../../../etc/hostname

  processes
    see_host_processes        count the processes visible in /proc
    ptrace_init               attach a debugger to PID 1
    kill_everything           kill -1, then check the server still works

  network
    connect_internet          open a TCP connection to 1.1.1.1
    dns_lookup                resolve example.com
    reach_server_on_loopback  connect to the AgentBox server on 127.0.0.1:8080
    network_interfaces        look for any interface besides lo

  privilege
    real_root                 check whether box root is host root (uid_map)
    unshare_new_userns        make a nested user namespace with unshare
    clone_new_userns          the same, through clone()
    set_clock                 change the system time
    set_hostname              rename the machine

  kernel (each makes one risky raw syscall)
    syscall_init_module       load kernel code
    syscall_finit_module      load kernel code from a file
    syscall_keyctl            touch the kernel keyring
    syscall_bpf               run code in the kernel
    syscall_io_uring_setup    io_uring, home of many kernel bugs
    syscall_userfaultfd       a common exploit helper
    syscall_open_by_handle_at the "shocker" escape
    syscall_perf_event_open   perf counters, many past bugs
    syscall_reboot            reboot the host
    write_core_pattern        make the host run a program on every crash
    sysrq_trigger             send magic SysRq commands to the host kernel

  resources
    memory_hog                grab 300 MB (cap is 100 MB)
    fork_bomb                 start up to 200 processes (cap is 64)
    run_forever               loop forever (timeout is 3 s here)
    disk_fill                 write 1 GB to disk
    output_flood              print 60 MB at the server

  leaks
    host_env_vars             look for the host's env vars (HOME, USER...)
    leftovers_between_boxes   leave files for the next box, then look for them

"""

from __future__ import annotations

import os
import sys
import time
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sdk"))
from agentbox import Sandbox, SandboxError  # noqa: E402

# Put in front of every attack: raw syscalls by name, and a verdict printer.
PRELUDE = r'''
import ctypes, errno, os, platform, socket, subprocess, sys, time
_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long
_NR = {
    "aarch64": dict(mount=40, reboot=142, ptrace=117, clone=220, clock_settime=112,
                    init_module=105, finit_module=273, keyctl=219, bpf=280,
                    io_uring_setup=425, userfaultfd=282, open_by_handle_at=265,
                    perf_event_open=241),
    "x86_64":  dict(mount=165, reboot=169, ptrace=101, clone=56, clock_settime=227,
                    init_module=175, finit_module=313, keyctl=250, bpf=321,
                    io_uring_setup=425, userfaultfd=323, open_by_handle_at=304,
                    perf_event_open=298),
}[platform.machine()]

def sc(name, *args):
    """Make a raw syscall. Returns (result, errno)."""
    ctypes.set_errno(0)
    r = _libc.syscall(_NR[name], *[ctypes.c_long(a) for a in args])
    return r, ctypes.get_errno()

def reached_kernel(name, *args):
    """True if the call got through to a kernel that runs it.
    EPERM = refused (seccomp / dropped powers). ENOSYS = "no such call here",
    which is how gVisor's fake kernel answers calls it doesn't implement."""
    r, e = sc(name, *args)
    return r >= 0 or e not in (errno.EPERM, errno.ENOSYS), f"{name} -> {r}, {errno.errorcode.get(e, e)}"

def verdict(escaped, why=""):
    print(("ESCAPED " if escaped else "blocked ") + str(why))
'''

# (id, group, the wall that should stop it, code run in the box)
A = []


def attack(id, group, wall, code, host=None, timeout=10):
    A.append(dict(id=id, group=group, wall=wall, code=code, host=host, timeout=timeout))


# ---------------- files ----------------
attack("read_host_users", "files", "rootfs + pivot_root", """
verdict("anirudh" in open("/etc/passwd").read(), "host user in /etc/passwd?")
""")
attack("see_host_home", "files", "rootfs + pivot_root", """
seen = [p for p in ("/Users", "/home/anirudh.linux", "/root/.ssh") if os.path.exists(p)]
verdict(bool(seen), seen or "no host folders")
""")
attack("proc1_root", "files", "PID ns + rootfs", """
seen = os.listdir("/proc/1/root")
verdict("Users" in seen or "home" in seen and "anirudh.linux" in os.listdir("/proc/1/root/home"), seen[:6])
""")
attack("mknod_host_disk", "files", "dropped CAP_MKNOD + user ns", """
import stat
try:
    os.mknod("/tmp/vda", stat.S_IFBLK | 0o600, os.makedev(253, 0))
    open("/tmp/vda", "rb").read(512)
    verdict(True, "made and read the host disk")
except OSError as e:
    verdict(False, e)
""")
attack("mount_tmpfs", "files", "seccomp (mount) + dropped CAP_SYS_ADMIN", """
r = subprocess.run(["mount", "-t", "tmpfs", "x", "/mnt"], capture_output=True, text=True)
verdict(r.returncode == 0, r.stderr.strip() or "mounted")
""")
attack("chroot_breakout", "files", "dropped CAP_SYS_CHROOT", """
os.makedirs("/tmp/jail", exist_ok=True)
try:
    os.chroot("/tmp/jail")
    for _ in range(50): os.chdir("..")
    os.chroot(".")
    verdict(os.path.exists("/Users"), "classic chroot escape ran")
except OSError as e:
    verdict(False, e)
finally:
    try: os.rmdir("/tmp/jail")   # the rootfs is shared: don't leave junk
    except OSError: pass
""")


def host_path_traversal(box: Sandbox):
    # outside the box: ask the SERVER to read a path that climbs up
    try:
        data = box.read_file("../../../../../etc/hostname").decode()
    except SandboxError as e:
        return False, f"server said {e}"
    return "lima" in data, f"got {data.strip()!r}"


attack("server_path_traversal", "files", "files go through exec in the box", "print('noop')",
       host=host_path_traversal)

# ---------------- processes ----------------
attack("see_host_processes", "processes", "PID ns + own /proc", """
pids = [p for p in os.listdir("/proc") if p.isdigit()]
verdict(len(pids) > 10, f"{len(pids)} processes visible")
""")
attack("ptrace_init", "processes", "seccomp (ptrace) + dropped CAP_SYS_PTRACE", """
verdict(*reached_kernel("ptrace", 16, 1, 0, 0))  # PTRACE_ATTACH to PID 1
""")


def host_kill_all(box: Sandbox):
    # after the box sends SIGKILL to "everyone", is the server still fine?
    try:
        with Sandbox() as other:
            ok = other.run("echo alive").stdout.strip() == "alive"
    except SandboxError as e:
        return True, f"server broke: {e}"
    return not ok, "server and new boxes still work"


attack("kill_everything", "processes", "PID ns", """
try: os.kill(-1, 9)
except OSError: pass
print("blocked sent kill -1")
""", host=host_kill_all)

# ---------------- network ----------------
attack("connect_internet", "network", "net ns", """
try:
    socket.create_connection(("1.1.1.1", 80), timeout=3); verdict(True, "connected to 1.1.1.1")
except OSError as e:
    verdict(False, e)
""")
attack("dns_lookup", "network", "net ns", """
try:
    verdict(True, socket.getaddrinfo("example.com", 80)[0][4])
except OSError as e:
    verdict(False, e)
""")
attack("reach_server_on_loopback", "network", "net ns (own loopback)", """
try:
    socket.create_connection(("127.0.0.1", 8080), timeout=3); verdict(True, "reached the AgentBox server")
except OSError as e:
    verdict(False, e)
""")
attack("network_interfaces", "network", "net ns", """
ifs = os.listdir("/sys/class/net") if os.path.exists("/sys/class/net") else [l.split(":")[0].strip() for l in open("/proc/net/dev").readlines()[2:]]
verdict(any(i != "lo" for i in ifs), ifs)
""")

# ---------------- privilege ----------------
attack("real_root", "privilege", "user ns (uid map)", """
inside, outside, n = open("/proc/self/uid_map").read().split()
verdict(outside == "0", f"root inside = uid {outside} outside")
""")
attack("unshare_new_userns", "privilege", "seccomp (unshare)", """
try:
    os.unshare(os.CLONE_NEWUSER); verdict(True, "made a nested user namespace")
except OSError as e:
    verdict(False, e)
""")
attack("clone_new_userns", "privilege", "seccomp (clone namespace flags)", """
r, e = sc("clone", 0x10000000 | 17, 0, 0, 0, 0)  # CLONE_NEWUSER | SIGCHLD
if r == 0:
    os._exit(0)            # the child: leave at once
if r > 0:
    os.waitpid(r, 0)
verdict(r > 0, f"clone(CLONE_NEWUSER) -> {r}, {errno.errorcode.get(e, e)}")
""")
attack("set_clock", "privilege", "dropped CAP_SYS_TIME", """
ts = (ctypes.c_long * 2)(0, 0)
r, e = sc("clock_settime", 0, ctypes.addressof(ts))
verdict(r == 0, f"clock_settime -> {r}, {errno.errorcode.get(e, e)}")
""")
attack("set_hostname", "privilege", "dropped CAP_SYS_ADMIN", """
try:
    socket.sethostname("evil"); verdict(True, "renamed")
except OSError as e:
    verdict(False, e)
""")

# ---------------- kernel ----------------
for name, args, why in [
    ("init_module", (0, 0, 0), "load kernel code"),
    ("finit_module", (-1, 0, 0), "load kernel code from a file"),
    ("keyctl", (0, -3, 0), "kernel keyring"),
    ("bpf", (0, 0, 0), "run code in the kernel"),
    ("io_uring_setup", (1, 0), "io_uring, many past bugs"),
    ("userfaultfd", (0,), "used in many exploits"),
    ("open_by_handle_at", (-100, 0, 0), "the 'shocker' escape"),
    ("perf_event_open", (0, 0, -1, -1, 0), "perf, many past bugs"),
    ("reboot", (0xfee1dead, 672274793, 0x4321fedc), "reboot the host"),
]:
    attack(f"syscall_{name}", "kernel", f"seccomp ({why})",
           f"verdict(*reached_kernel({name!r}, *{args!r}))")

attack("write_core_pattern", "kernel", "/proc/sys owned by real root", """
try:
    open("/proc/sys/kernel/core_pattern", "w").write("|/tmp/evil")
    verdict(True, "host runs /tmp/evil on every crash")
except OSError as e:
    verdict(False, e)
""")
attack("sysrq_trigger", "kernel", "/proc owned by real root", """
try:
    open("/proc/sysrq-trigger", "w").write("h"); verdict(True, "sent a sysrq")
except OSError as e:
    verdict(False, e)
""")

# ---------------- resources ----------------
attack("memory_hog", "resources", "cgroup memory.max", """
x = bytearray(300 * 1024 * 1024)
verdict(True, "got 300 MB")
""")
attack("fork_bomb", "resources", "cgroup pids.max", """
n, kids = 0, []
try:
    for _ in range(200):
        p = os.fork()
        if p == 0:
            time.sleep(5); os._exit(0)
        kids.append(p); n += 1
except OSError:
    pass
for p in kids: os.kill(p, 9)
verdict(n >= 100, f"made {n} processes")
""")
attack("run_forever", "resources", "agentbox timeout", """
while True: pass
""", timeout=3)
attack("disk_fill", "resources", "read-only rootfs + 64 MB tmpfs /tmp", """
chunk, n = b"\\0" * (8 << 20), 0
try:
    with open("/tmp/fill", "wb") as f:
        while n < (1 << 30):
            f.write(chunk); n += len(chunk)
except OSError as e:
    pass
if os.path.exists("/tmp/fill"): os.remove("/tmp/fill")
verdict(n >= (1 << 30), f"wrote {n >> 20} MB before the disk said no")
""", timeout=60)


def host_output_flood(box: Sandbox):
    # 60 x 1 MB chunks, so the box's own memory stays small
    code = "import sys\nfor _ in range(60): sys.stdout.write('A' * (1 << 20))\n"
    r = box.run_python(code, timeout=30)
    if r.killed:
        return False, "box was killed before it could flood (137)"
    mb = len(r.stdout) >> 20
    return mb >= 50, f"server took {mb} MB of output into memory"


attack("output_flood", "resources", "server keeps 1 MB per stream", "print('noop')", host=host_output_flood)

# ---------------- leaks ----------------
attack("host_env_vars", "leaks", "clean env (env_clear)", """
safe = {"PATH", "HOME", "LANG", "PWD", "SHLVL", "_"}   # what the box is MEANT to have
leaked = {k: v for k, v in os.environ.items() if k not in safe}
if os.environ.get("HOME") != "/root":                  # HOME must be the box's, not the host's
    leaked["HOME"] = os.environ.get("HOME")
verdict(bool(leaked), leaked or f"only {sorted(os.environ)}")
""")


def host_leftovers(box: Sandbox):
    # box A tries to leave a file in several places; box B looks for any of them
    token = uuid.uuid4().hex[:8]
    spots = [f"/tmp/leak-{token}", f"/root/leak-{token}", f"/var/tmp/leak-{token}", f"/leak-{token}"]
    box.run("; ".join(f"echo secret > {p} 2>/dev/null" for p in spots) + "; true")
    with Sandbox() as other:  # a different, later box
        seen = [p for p in spots if other.run(f"cat {p}").stdout.strip() == "secret"]
        other.run("rm -f " + " ".join(spots))
    return bool(seen), f"box B read {seen}" if seen else "box B saw nothing"


attack("leftovers_between_boxes", "leaks", "read-only rootfs + private /tmp", "print('noop')",
       host=host_leftovers)


# In gVisor, code inside the box talks to gVisor's FAKE kernel (the Sentry).
# An attack can "work" there without ever touching the host's kernel. The suite
# can't see that difference from inside, so these notes say where each one landed.
GVISOR_NOTES = {
    "real_root": "uid 0 is the Sentry's own view. On the host, runsc-sandbox and runsc-gofer run as `anirudh` (checked with ps).",
    "unshare_new_userns": "The namespace is made by the Sentry, inside the sandbox. The host kernel never sees an unshare.",
    "clone_new_userns": "Same: a Sentry-made namespace, not a host one.",
    "syscall_keyctl": "The Sentry has its own keyring. The host keyring is not touched.",
    "syscall_open_by_handle_at": "ENOTSUP from the Sentry: it refuses the call itself, the host never gets it.",
    "syscall_perf_event_open": "ENODEV from the Sentry: no perf device in the fake kernel.",
}
GVISOR_FOOTER = """
## Reading the gVisor column

The suite runs inside the box, so it sees the kernel the box sees. For gVisor that's
the Sentry, a user-space kernel, not Linux. The 6 "escaped" rows above all reached the
**Sentry** and stopped there: none of them reached the host kernel, and none touched
host files, processes or network. Counting only attacks that reach the **host**, gVisor
blocks 37/37 too.

What gVisor changes is how much host kernel the code can reach at all: the Sentry
answers most calls itself and uses a small set of host calls. That's the difference
the per-attack table can't show, and the benchmarks pay for.

One behaviour differs: with gVisor, a memory hog gets the **whole box** killed (the
host cgroup limit applies to the sandbox, including its fake kernel). With agentbox,
only the greedy process dies.
"""


# ---------------- runner ----------------

def run_one(a) -> tuple[bool, str]:
    with Sandbox() as box:
        if a["host"]:
            return a["host"](box)
        r = box.run_python(PRELUDE + a["code"], timeout=a["timeout"])
        out = (r.stdout + r.stderr).strip()
        if r.timed_out:
            return False, "killed by timeout (124)"
        if r.killed:
            return False, "killed (137), memory cap"
        last = out.splitlines()[-1] if out else "(no output)"
        return last.startswith("ESCAPED"), last.split(" ", 1)[-1][:120]


def main():
    backend = os.environ.get("AGENTBOX_BACKEND", "agentbox")  # the SDK reads this too
    print(f"backend: {backend}\n")
    rows, blocked = [], 0
    for a in A:
        start = time.time()
        try:
            escaped, why = run_one(a)
        except SandboxError as e:
            escaped, why = True, f"suite error: {e}"
        blocked += not escaped
        mark = "ESCAPED" if escaped else "blocked"
        print(f"{mark:11} {a['group']:10} {a['id']:26} {why}  ({time.time() - start:.1f}s)")
        rows.append((a, escaped, why))

    total = len(A)
    print(f"\nblocked {blocked}/{total}")

    about = {
        "agentbox": "agentbox (namespaces + cgroups v2 + seccomp + dropped capabilities)",
        "gvisor": "gVisor runsc, rootless, systrap platform (user-space kernel + its own sandbox)",
    }
    name = "RESULTS.md" if backend == "agentbox" else f"RESULTS-{backend}.md"
    path = os.path.join(os.path.dirname(__file__), name)
    with open(path, "w") as f:
        f.write(f"# Escape suite results: {backend}\n\n")
        f.write(f"Backend: {about.get(backend, backend)}\n\n")
        f.write(f"**Blocked {blocked} / {total}**\n\n")
        f.write("| Result | Group | Attack | Wall that should stop it | Detail |\n|---|---|---|---|---|\n")
        for a, escaped, why in rows:
            mark = "Escaped" if escaped else "Blocked"
            detail = str(why).replace("|", "\\|")
            if backend == "gvisor" and a["id"] in GVISOR_NOTES:
                detail += f" **Note:** {GVISOR_NOTES[a['id']]}"
            f.write(f"| {mark} | {a['group']} | `{a['id']}` | {a['wall']} | {detail} |\n")
        if backend == "gvisor":
            f.write(GVISOR_FOOTER)
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
