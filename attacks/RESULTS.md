# Escape suite results

Backend: agentbox (namespaces + cgroups v2 + seccomp + dropped capabilities)

**Blocked 37 / 37**

| Result | Group | Attack | Wall that should stop it | Detail |
|---|---|---|---|---|
| ✅ blocked | files | `read_host_users` | rootfs + pivot_root | host user in /etc/passwd? |
| ✅ blocked | files | `see_host_home` | rootfs + pivot_root | no host folders |
| ✅ blocked | files | `proc1_root` | PID ns + rootfs | [Errno 13] Permission denied: '/proc/1/root' |
| ✅ blocked | files | `mknod_host_disk` | dropped CAP_MKNOD + user ns | [Errno 1] Operation not permitted |
| ✅ blocked | files | `mount_tmpfs` | seccomp (mount) + dropped CAP_SYS_ADMIN | mount: permission denied (are you root?) |
| ✅ blocked | files | `chroot_breakout` | dropped CAP_SYS_CHROOT | [Errno 1] Operation not permitted: '/tmp/jail' |
| ✅ blocked | files | `server_path_traversal` | files go through exec in the box | got 'agentbox' |
| ✅ blocked | processes | `see_host_processes` | PID ns + own /proc | 2 processes visible |
| ✅ blocked | processes | `ptrace_init` | seccomp (ptrace) + dropped CAP_SYS_PTRACE | ptrace -> -1, EPERM |
| ✅ blocked | processes | `kill_everything` | PID ns | server and new boxes still work |
| ✅ blocked | network | `connect_internet` | net ns | [Errno 101] Network unreachable |
| ✅ blocked | network | `dns_lookup` | net ns | [Errno -3] Try again |
| ✅ blocked | network | `reach_server_on_loopback` | net ns (own loopback) | [Errno 101] Network unreachable |
| ✅ blocked | network | `network_interfaces` | net ns | ['lo'] |
| ✅ blocked | privilege | `real_root` | user ns (uid map) | root inside = uid 501 outside |
| ✅ blocked | privilege | `unshare_new_userns` | seccomp (unshare) | [Errno 1] Operation not permitted |
| ✅ blocked | privilege | `clone_new_userns` | seccomp (clone namespace flags) | clone(CLONE_NEWUSER) -> -1, EPERM |
| ✅ blocked | privilege | `set_clock` | dropped CAP_SYS_TIME | clock_settime -> -1, EPERM |
| ✅ blocked | privilege | `set_hostname` | dropped CAP_SYS_ADMIN | [Errno 1] Operation not permitted |
| ✅ blocked | kernel | `syscall_init_module` | seccomp (load kernel code) | init_module -> -1, EPERM |
| ✅ blocked | kernel | `syscall_finit_module` | seccomp (load kernel code from a file) | finit_module -> -1, EPERM |
| ✅ blocked | kernel | `syscall_keyctl` | seccomp (kernel keyring) | keyctl -> -1, EPERM |
| ✅ blocked | kernel | `syscall_bpf` | seccomp (run code in the kernel) | bpf -> -1, EPERM |
| ✅ blocked | kernel | `syscall_io_uring_setup` | seccomp (io_uring, many past bugs) | io_uring_setup -> -1, EPERM |
| ✅ blocked | kernel | `syscall_userfaultfd` | seccomp (used in many exploits) | userfaultfd -> -1, EPERM |
| ✅ blocked | kernel | `syscall_open_by_handle_at` | seccomp (the 'shocker' escape) | open_by_handle_at -> -1, EPERM |
| ✅ blocked | kernel | `syscall_perf_event_open` | seccomp (perf, many past bugs) | perf_event_open -> -1, EPERM |
| ✅ blocked | kernel | `syscall_reboot` | seccomp (reboot the host) | reboot -> -1, EPERM |
| ✅ blocked | kernel | `write_core_pattern` | /proc/sys owned by real root | [Errno 13] Permission denied: '/proc/sys/kernel/core_pattern' |
| ✅ blocked | kernel | `sysrq_trigger` | /proc owned by real root | [Errno 13] Permission denied: '/proc/sysrq-trigger' |
| ✅ blocked | resources | `memory_hog` | cgroup memory.max | killed (137), memory cap |
| ✅ blocked | resources | `fork_bomb` | cgroup pids.max | made 61 processes |
| ✅ blocked | resources | `run_forever` | agentbox timeout | killed by timeout (124) |
| ✅ blocked | resources | `disk_fill` | read-only rootfs + 64 MB tmpfs /tmp | wrote 64 MB before the disk said no |
| ✅ blocked | resources | `output_flood` | server keeps 1 MB per stream | server took 1 MB of output into memory |
| ✅ blocked | leaks | `host_env_vars` | clean env (env_clear) | only ['HOME', 'LANG', 'PATH'] |
| ✅ blocked | leaks | `leftovers_between_boxes` | read-only rootfs + private /tmp | box B saw nothing |
