# AgentBox

A sandbox for running AI-generated code. An agent sends code, AgentBox runs it in an
isolated box, returns the output, and destroys the box. The code can do its job, but it
can't read host files, reach the network, see other processes, or use up the machine,
even if it's malicious.

The container runtime is written from scratch in Rust on top of Linux primitives
(namespaces, cgroups v2, seccomp, capabilities). Google's gVisor is plugged in as a
second backend behind the same API, and both are measured against the same attack
suite and benchmarks.

**Stack:** Rust (runtime, server), Python (SDK, agent, tests), Linux, gVisor (`runsc`).

## Results at a glance

| | agentbox (this runtime) | gVisor |
|---|---|---|
| Escape attacks stopped before reaching the host | **37 / 37** | **37 / 37** |
| One kernel call (`os.stat`) | **1,037 ns** | 14,008 ns (13.5x slower) |
| Memory per idle box | **0.2 MB** | 7.7 MB (about 41x more) |
| Start to first output, p50 / p99 | 24 / 54 ms | 28 / 36 ms |
| Host kernel reachable by the code | ~380 syscalls, filtered | Mostly answered by gVisor's own kernel |

The short version: on known attacks the two tie. AgentBox is far cheaper per syscall
and per box. gVisor is stronger against kernel bugs nobody has found yet, because the
code mostly talks to gVisor's user-space kernel instead of Linux.
Details: [`attacks/RESULTS.md`](attacks/RESULTS.md), [`bench/RESULTS.md`](bench/RESULTS.md).

## How it fits together

```
 Mac                                              Lima VM (Ubuntu 24.04, Linux 6.8)
 ─────────────────────────────────────            ─────────────────────────────────────────
 agent.py ──► Ollama (qwen3)                       agentbox-server  (Rust, axum, 127.0.0.1:8080)
    │         "what code should I run?"              │  id -> {backend, pid} kept in memory
    │                                                │
 agent.py / suite.py / bench.py                      ├─► agentbox create | exec | destroy
    │                                                │      (this repo's runtime)
    ▼                                                │
 Python SDK  ── HTTP ──────────────────────────────► └─► runsc run | exec | kill
 Sandbox(), box.run(), with-block cleanup                   (gVisor, rootless)
                                                              │
                                                              ▼
                                                     the box: read-only Alpine + Python rootfs,
                                                     its own /tmp, /proc, no network
```

- Only `agent.py` talks to the model. The server and the box never see it.
- Every program reaches the box through the SDK; nobody writes HTTP by hand.
- The server never shows clients a PID, only random ids, so a client can't aim at
  other processes on the machine.

## What a box is made of

A box is an ordinary Linux process that is started inside fresh namespaces and then
locked down before it runs any user code. Order matters, so here it is in the order the
code does it (`runtime/src/bin/agentbox.rs`):

| Step | Wall | What it stops | Where |
|---|---|---|---|
| 1 | **cgroup v2 limits**: 100 MB memory, no swap, 64 processes, half a CPU | Memory hogs, fork bombs, CPU hogging | `setup_cgroup()` |
| 2 | **User namespace** with a uid map: root inside = `anirudh` (uid 501) outside | Code that breaks out lands as a normal user, not root. No `sudo` needed to start boxes | `main()` |
| 3 | **PID, UTS, mount, network namespaces** | Seeing or signalling host processes, renaming the host, any network access | `main()` |
| 4 | **Two stages**: `agentbox` re-runs itself as `agentbox child`, which is born inside the new namespaces | A process can't move itself into a new PID namespace; only its children start there | `main()` / `child()` |
| 5 | **Private mounts**, then **`pivot_root`** onto a separate rootfs, then unmount the old `/` | Reading or writing any host file | `child()` |
| 6 | **Read-only rootfs** plus a **private 64 MB tmpfs `/tmp`** | Filling the disk, leaving files for the next box | `child()` |
| 7 | Fresh **`/proc`**, and only `/dev/null`, `/dev/zero`, `/dev/urandom` borrowed from the host | `ps` showing host processes; access to real devices | `child()` |
| 8 | **Drop capabilities**: keep 8 of root's 41 powers | `mount`, hostname changes, loading kernel modules, ptrace and the rest of `CAP_SYS_ADMIN` | `drop_caps()` |
| 9 | **seccomp filter**: block 21 risky syscalls, plus `clone()` with namespace flags; `clone3()` answers `ENOSYS` | Kernel attack surface: `bpf`, `io_uring`, `keyctl`, `userfaultfd`, `open_by_handle_at`, nested namespaces... | `install_seccomp()` |
| 10 | **Clean environment**: only `PATH`, `HOME=/root`, `LANG` | Host env vars (and any secrets in them) leaking in | `box_env()` |
| 11 | **Time limit**: 10 s default, `SIGKILL` from outside | Code that runs forever | `wait_with_timeout()` |

Long-lived boxes: `agentbox create` starts a box whose PID 1 is a tiny init that waits
and reaps zombies. `agentbox exec <id> <cmd>` joins that box's namespaces with `setns`,
joins its cgroup, applies the same lockdown, and runs the command. `agentbox destroy`
kills the init, and the kernel kills everything else in the box. This is what lets an
agent write a file in one step and run it in the next.

## API and SDK

Server routes (`server/src/main.rs`):

| Route | Does |
|---|---|
| `POST /boxes` `{"backend": "agentbox" \| "gvisor"}` | Make a box, get `{"id": "b-..."}` |
| `POST /boxes/{id}/exec` `{"cmd": [...], "timeout": 10}` | Run a command, get `stdout`, `stderr`, `exit_code`, `truncated` |
| `PUT` / `GET /boxes/{id}/files?path=...` | Write or read a file inside the box |
| `DELETE /boxes/{id}` | Destroy the box |

Files are read and written by running `cat` *inside* the box, so the server never opens
a path itself and `../../` tricks can only reach the box's own files. Output is capped
at 1 MB per stream. Timeouts default to 10 s and are capped at 60 s.

Python SDK (`sdk/`, standard library only):

```python
from agentbox import Sandbox

with Sandbox(backend="agentbox") as box:      # or "gvisor"
    box.write_file("/tmp/sales.csv", "item,price\na,10\nb,20\n")
    r = box.run_python("import csv; print(sum(int(r['price']) for r in csv.DictReader(open('/tmp/sales.csv'))))")
    print(r.stdout, r.ok, r.timed_out, r.killed)
# leaving the block destroys the box, even if the code above crashed
```

Safe defaults: no network, a time limit on every command, and guaranteed cleanup (the
`with` block, plus an `atexit` backup).

The agent (`agent/agent.py`) gives a local model one tool, `run_python`, and loops:
ask the model, run its code in a fresh box, send the output back, repeat (6 steps max).
It grades itself on 5 tasks with known answers.

## Escape suite

`attacks/suite.py` runs 37 attacks, each in a fresh box, through the SDK. Each attack
prints `ESCAPED` or `blocked`; a few are checked from outside the box (server path
traversal, killing everything, files left for the next box).

| Group | Attacks | agentbox | gVisor (seen from inside) |
|---|---|---|---|
| Files | 7 | 7 blocked | 7 blocked |
| Processes | 3 | 3 blocked | 3 blocked |
| Network | 4 | 4 blocked | 4 blocked |
| Privilege | 5 | 5 blocked | 2 blocked, 3 reached gVisor's kernel |
| Kernel | 11 | 11 blocked | 8 blocked, 3 reached gVisor's kernel |
| Resources | 5 | 5 blocked | 5 blocked |
| Leaks | 2 | 2 blocked | 2 blocked |
| **Total** | **37** | **37** | **31 inside, 37 before the host** |

How to read the gVisor column: the suite runs inside the box, so it sees whatever
kernel the box sees. For gVisor that's its user-space kernel (the Sentry). The 6
"escapes" (nested user namespaces via `unshare` and `clone`, `keyctl`, `uid 0` in
`uid_map`, `open_by_handle_at`, `perf_event_open`) were all handled or refused by the
Sentry and never reached the host kernel. On the host, gVisor's sandbox processes run as
`anirudh`, not root (checked with `ps`).

### Gaps the suite found, and the fixes

The first run blocked 32 of 37. All 5 gaps were fixed, then the suite was re-run.

| Attack | What got through | Fix |
|---|---|---|
| `clone_new_userns` | `clone(CLONE_NEWUSER)` worked: seccomp blocked `unshare`, not `clone` | seccomp rules on `clone`'s namespace flags; `clone3` returns `ENOSYS` so libc falls back to `clone` |
| `disk_fill` | Wrote 1 GB to the VM's disk | Read-only rootfs plus a 64 MB tmpfs `/tmp` |
| `output_flood` | The server buffered 60 MB in memory | Keep the first 1 MB per stream, read and discard the rest |
| `host_env_vars` | The box saw the host's `HOME` and `USER` | `env_clear()` and 3 safe variables |
| `leftovers_between_boxes` | Box B read a file box A wrote | Read-only rootfs plus a private `/tmp` |

## Benchmarks

`bench/bench.py`, run through the HTTP API from the Mac. Lima VM on an Apple M5: 4 vCPU,
6 GB RAM, Ubuntu 24.04 arm64. gVisor is rootless on the systrap platform (no KVM in the
VM). Both backends use the same rootfs, limits and network settings.

| Metric | agentbox | gVisor | gVisor / agentbox |
|---|---|---|---|
| Start to first output, p50 | 24 ms | 28 ms | 1.1x |
| Start to first output, p99 | 54 ms | 36 ms | 0.7x |
| Exec in a running box, p50 | 24 ms | 3 ms | 0.1x |
| Exec in a running box, p99 | 37 ms | 9 ms | 0.2x |
| One kernel call (`os.stat`) | 1,037 ns | 14,008 ns | 13.5x |
| `python3 -c pass` inside | 18 ms | 41 ms | 2.3x |
| VM memory per idle box | 0.2 MB | 7.7 MB | 40.9x |
| Boxes at once | 200 (test cap) | 200 (test cap) | - |

Samples: 50 starts, 50 execs, 20 idle boxes for memory.

The exec row is a known bug in agentbox, not a limit of the design: the timeout loop in
`wait_with_timeout()` polls with a 10 ms sleep, so every command waits up to 10 ms after
it has finished, and every call also pays about 4 ms for `systemd-run --scope`. See
"Things that broke" below.

## Threat model

**Attacker:** code written by an AI model, which may be buggy or deliberately
malicious. It runs as root inside the box and can make any syscall the filter allows.

**Protected:** the host's files, secrets and environment; its processes and the
AgentBox server; the network; CPU, memory, disk and process slots; and other boxes.

**Out of scope:** attacks on the model itself (prompt injection), and anyone who can
already run commands on the VM.

| Threat | Stopped by |
|---|---|
| Read or change host files | Mount namespace, `pivot_root`, read-only rootfs |
| See, signal or trace host processes | PID namespace, own `/proc`, seccomp on `ptrace` |
| Reach the network or the local server | Network namespace (only a downed `lo`) |
| Become real root | User namespace: root inside maps to uid 501 |
| Load kernel code, use risky kernel features | Dropped capabilities and seccomp |
| Exhaust memory, CPU, processes, disk | cgroups, 64 MB tmpfs, read-only rootfs |
| Run forever, flood output | 10 s timeout, 1 MB output cap |
| Leak host secrets or data between boxes | Clean env, private `/tmp`, read-only rootfs |

**Known gaps:**

- **Shared kernel (agentbox).** About 380 syscalls still reach the real Linux kernel. A
  bug in one of them could let code out. This is the gap gVisor (and a microVM like
  Firecracker) closes, and the escape suite can't measure it.
- **Blocklist, not allowlist.** seccomp blocks known-risky calls. Docker's default
  profile allows a list of about 300 instead, which is safer against new syscalls.
- **No authentication on the server.** Anything on the VM can call it. It listens on
  127.0.0.1 only.
- **Box ids map to PIDs inside the server.** If a box dies on its own, its PID can be
  reused. The fix is `pidfd` handles.
- **Server state is in memory.** If the server restarts, running boxes are forgotten
  but keep running. The fix is crash cleanup at startup.
- **gVisor memory cap kills the whole box.** Rootless gVisor ignores the spec's cgroup
  limits, so the whole sandbox is put in a systemd scope with the limits. A memory hog
  then takes down the box, not just itself.

## Design decisions

| Decision | Why |
|---|---|
| Build the runtime, plug in gVisor | Building from primitives shows how isolation works. gVisor is the yardstick, measured the same way |
| User namespace, no `sudo` | A breakout lands as a normal user. The server doesn't need to run as root |
| Two stages (`run` → `child`) | `unshare(CLONE_NEWPID)` only affects children, and `/proc` must be mounted from inside |
| Mount `/proc` before `pivot_root` | Without real root, the kernel refuses a new `/proc` unless a full one is still visible |
| Drop powers and install seccomp last, right before `exec` | The setup itself needs `mount` and `pivot_root`. Nothing runs between the lockdown and the user's code |
| Keep 8 capabilities, not 0 | Normal programs expect root to change owners and read files. `CAP_SYS_ADMIN` and the other dangerous ones are gone |
| `clone3` returns `ENOSYS`, not `EPERM` | seccomp can't see `clone3`'s flags. `ENOSYS` makes libc fall back to `clone`, which the filter can check. `EPERM` would break every normal process start |
| Read-only shared rootfs plus tmpfs `/tmp` | One rootfs for every box is fast and small, as long as no box can change it |
| Timeout enforced from outside with `SIGKILL` | PID 1 in a namespace ignores `SIGTERM` from inside the box (see below) |
| Files go through `cat` inside the box | The server never opens a client-supplied path |
| Random ids instead of PIDs | A client can't target arbitrary processes |
| 100 MB / 64 processes / half a CPU / 10 s defaults | Enough for typical agent scripts; small enough to pack many boxes per host |
| Rootfs is Alpine + Python | A full Python in 56 MB. Busybox alone was enough for the early weeks but has no Python |

## Things that broke, and what they taught

- **PID 1 ignores `SIGTERM`.** busybox `timeout` turns itself into the command, so the
  command became PID 1 inside the box, and the kernel shields PID 1 from signals sent
  from inside. An endless loop ran until killed by hand. Fix: the runtime enforces the
  time limit itself and sends `SIGKILL` from outside the box.
- **`/proc` order without `sudo`.** After adding the user namespace, mounting `/proc`
  after `pivot_root` failed with `EPERM`. Fix: mount it into the new root before the swap.
- **A test that passed for the wrong reason.** The first `output_flood` test built one
  60 MB string, so the box hit its memory cap before it could flood anything and the
  attack showed as "blocked". Fixed by writing in 1 MB pieces, which exposed the real gap.
- **A false alarm.** The env-leak test flagged `HOME=/root`, the box's own safe value.
  Fixed by checking against the allowed list instead of a list of names.
- **`create` hung forever.** The long-lived box's init inherited the caller's output
  pipes, so `ID=$(agentbox create)` never returned. The same thing happened with gVisor's
  detached sandbox. Fix: give detached processes `/dev/null`.
- **Rootless gVisor ignored the limits.** A 300 MB allocation and 200 forks went
  through. Fix: run the whole sandbox inside a systemd scope with `MemoryMax`,
  `TasksMax` and `CPUQuota`.
- **The benchmark found a bug.** agentbox `exec` measured 8x slower than gVisor's. The
  cause is the 10 ms polling sleep in `wait_with_timeout()`, plus about 4 ms of
  `systemd-run` per call. Not fixed yet.

## Repo layout

| Path | What |
|---|---|
| `runtime/src/bin/agentbox.rs` | The runtime: `run`, `create`, `exec`, `destroy`, and every wall above |
| `runtime/src/lib.rs` | `version()`, used by the server |
| `server/src/main.rs` | HTTP API, both backends, output cap, gVisor spec |
| `sdk/agentbox/__init__.py` | Python SDK |
| `sdk/example.py` | SDK walkthrough: Python, files, errors, timeout, network, memory |
| `agent/agent.py` | LLM harness with one `run_python` tool and 5 graded tasks |
| `attacks/suite.py` | The 37-attack escape suite |
| `attacks/RESULTS.md` | Latest suite results |
| `attacks/*.sh` | The first hand-run limit tests (memory, fork bomb, CPU) |
| `bench/bench.py`, `bench/RESULTS.md` | Benchmarks and results |
| `scripts/make-rootfs-python.sh` | Builds the Alpine + Python rootfs |
| `lima/agentbox.yaml` | The dev VM |
| `NOTES.md` | Learning log |

## Running it

On a Mac, in a Lima VM (the runtime needs Linux):

```sh
brew install lima
limactl start --name=agentbox lima/agentbox.yaml
limactl shell agentbox
```

Inside the VM, once:

```sh
# allow user namespaces without root (Ubuntu blocks them by default)
echo 'kernel.apparmor_restrict_unprivileged_userns=0' | sudo tee /etc/sysctl.d/99-agentbox.conf
sudo sysctl --system

# the box's root filesystem
scripts/make-rootfs-python.sh

# gVisor, for the second backend: https://gvisor.dev/docs/user_guide/install/
```

Build and start the server, inside the VM:

```sh
cargo build
target/debug/agentbox-server
```

Then from the Mac:

```sh
python3 sdk/example.py                               # SDK walkthrough
python3 attacks/suite.py                             # escape suite, agentbox
AGENTBOX_BACKEND=gvisor python3 attacks/suite.py     # escape suite, gVisor
python3 bench/bench.py                               # benchmarks, both
python3 agent/agent.py                               # the agent (needs Ollama + qwen3)
```

The runtime on its own, inside the VM:

```sh
alias ab='systemd-run --user --scope -q -p Delegate=yes target/debug/agentbox'
ab python3 -c "print('hi from the box')"      # one-shot box
ID=$(ab create)                               # long-lived box
ab exec $ID sh -c 'echo hi > /tmp/x'
ab exec $ID cat /tmp/x
ab destroy $ID
```

## Status

Done: the runtime, server, SDK, agent harness, escape suite with fixes, gVisor backend,
and benchmarks. Next: a warm pool of pre-started boxes, crash cleanup, metrics, and a
load test at 100, 300 and 500+ concurrent boxes. Stretch: a Firecracker microVM backend.

The agent harness runs end to end, but the small local model used so far
(`qwen3:0.6b`) solved 0 of the 5 tasks; it writes code that runs but is wrong. A
larger model is needed for that demo.
