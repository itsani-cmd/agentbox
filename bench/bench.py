"""AgentBox benchmarks: agentbox vs gVisor, measured the same way through the SDK.

Needs the server in the VM (`target/debug/agentbox-server`).
Run from the repo on the Mac:   python3 bench/bench.py
Writes:                          bench/RESULTS.md

Measures (all real numbers, nothing estimated):
  start      create a box, until it answers its first command (p50 / p99)
  exec       one more command in a box that's already up (p50 / p99)
  syscall    cost of one cheap kernel call (os.stat) inside the box
  python     time for `python3 -c pass` inside the box
  memory     VM memory used per idle box (MemAvailable before/after N boxes)
  density    keep making idle boxes until one fails, or MAX_DENSITY
"""

from __future__ import annotations

import os
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sdk"))
from agentbox import Sandbox, SandboxError  # noqa: E402

BACKENDS = ["agentbox", "gvisor"]
N_START = 50       # boxes for start-time numbers
N_EXEC = 50        # commands for exec-time numbers
N_MEMORY = 20      # idle boxes for the memory number
MAX_DENSITY = 200  # stop the density test here, to keep the VM healthy
LIMACTL = "/opt/homebrew/bin/limactl"


def pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def vm_mem_available_mb() -> float:
    out = subprocess.run(
        [LIMACTL, "shell", "agentbox", "grep", "MemAvailable", "/proc/meminfo"],
        capture_output=True, text=True, check=True,
    ).stdout
    return int(out.split()[1]) / 1024


def bench_start(backend: str) -> list[float]:
    ms = []
    for _ in range(N_START):
        t = time.perf_counter()
        box = Sandbox(backend=backend)
        box.run(["true"])
        ms.append((time.perf_counter() - t) * 1000)
        box.close()
    return ms


def bench_exec(backend: str) -> list[float]:
    ms = []
    with Sandbox(backend=backend) as box:
        box.run(["true"])  # warm up
        for _ in range(N_EXEC):
            t = time.perf_counter()
            box.run(["true"])
            ms.append((time.perf_counter() - t) * 1000)
    return ms


def bench_inside(backend: str) -> tuple[float, float]:
    """(ns per os.stat call, ms for python3 -c pass), timed inside the box."""
    code = (
        "import os, time, subprocess\n"
        "n = 200000\n"
        "t = time.perf_counter()\n"
        "for _ in range(n): os.stat('/')\n"
        "per_call = (time.perf_counter() - t) / n * 1e9\n"
        "t = time.perf_counter()\n"
        "for _ in range(5): subprocess.run(['python3', '-c', 'pass'])\n"
        "py = (time.perf_counter() - t) / 5 * 1000\n"
        "print(per_call, py)\n"
    )
    with Sandbox(backend=backend) as box:
        r = box.run_python(code, timeout=60)
        a, b = r.stdout.split()
        return float(a), float(b)


def bench_memory(backend: str) -> float:
    before = vm_mem_available_mb()
    boxes = [Sandbox(backend=backend) for _ in range(N_MEMORY)]
    for b in boxes:
        b.run(["true"])
    time.sleep(2)
    after = vm_mem_available_mb()
    for b in boxes:
        b.close()
    return (before - after) / N_MEMORY


def bench_density(backend: str) -> tuple[int, str]:
    boxes, why = [], f"stopped at the test's cap of {MAX_DENSITY}"
    try:
        while len(boxes) < MAX_DENSITY:
            b = Sandbox(backend=backend)
            boxes.append(b)
            if b.run(["true"]).exit_code != 0:
                why = "a box failed to run a command"
                break
    except SandboxError as e:
        why = f"create failed: {e}"
    n = len(boxes)
    for b in boxes:
        b.close()
    return n, why


def main():
    res = {}
    for backend in BACKENDS:
        print(f"== {backend}")
        r = res[backend] = {}
        r["start"] = bench_start(backend)
        print(f"   start  p50 {pct(r['start'], 50):7.1f} ms   p99 {pct(r['start'], 99):7.1f} ms")
        r["exec"] = bench_exec(backend)
        print(f"   exec   p50 {pct(r['exec'], 50):7.1f} ms   p99 {pct(r['exec'], 99):7.1f} ms")
        r["syscall_ns"], r["python_ms"] = bench_inside(backend)
        print(f"   os.stat {r['syscall_ns']:.0f} ns/call   python3 -c pass {r['python_ms']:.0f} ms")
        r["mem_mb"] = bench_memory(backend)
        print(f"   memory {r['mem_mb']:.1f} MB per idle box")
        r["density"], r["density_why"] = bench_density(backend)
        print(f"   density {r['density']} boxes ({r['density_why']})")

    a, g = res["agentbox"], res["gvisor"]

    def ratio(x, y):
        return f"{y / x:.1f}x" if x else "-"

    rows = [
        ("Start to first output, p50", f"{pct(a['start'], 50):.0f} ms", f"{pct(g['start'], 50):.0f} ms", ratio(pct(a['start'], 50), pct(g['start'], 50))),
        ("Start to first output, p99", f"{pct(a['start'], 99):.0f} ms", f"{pct(g['start'], 99):.0f} ms", ratio(pct(a['start'], 99), pct(g['start'], 99))),
        ("Exec in a running box, p50", f"{pct(a['exec'], 50):.0f} ms", f"{pct(g['exec'], 50):.0f} ms", ratio(pct(a['exec'], 50), pct(g['exec'], 50))),
        ("Exec in a running box, p99", f"{pct(a['exec'], 99):.0f} ms", f"{pct(g['exec'], 99):.0f} ms", ratio(pct(a['exec'], 99), pct(g['exec'], 99))),
        ("One kernel call (`os.stat`)", f"{a['syscall_ns']:.0f} ns", f"{g['syscall_ns']:.0f} ns", ratio(a['syscall_ns'], g['syscall_ns'])),
        ("`python3 -c pass` inside", f"{a['python_ms']:.0f} ms", f"{g['python_ms']:.0f} ms", ratio(a['python_ms'], g['python_ms'])),
        ("VM memory per idle box", f"{a['mem_mb']:.1f} MB", f"{g['mem_mb']:.1f} MB", ratio(a['mem_mb'], g['mem_mb'])),
        ("Boxes at once (density)", f"{a['density']}", f"{g['density']}", "-"),
    ]
    path = os.path.join(os.path.dirname(__file__), "RESULTS.md")
    with open(path, "w") as f:
        f.write("# Benchmarks: agentbox vs gVisor\n\n")
        f.write("Lima VM on an Apple M5 Mac: 4 vCPU, 6 GB RAM, Ubuntu 24.04 arm64. ")
        f.write("gVisor: rootless, systrap platform (no KVM in the VM). ")
        f.write("Both: same rootfs, same 100 MB / 64 process / half-CPU limits, no network. ")
        f.write("Times are end to end through the HTTP API, from the Mac.\n\n")
        f.write(f"Samples: {N_START} starts, {N_EXEC} execs, {N_MEMORY} idle boxes for memory.\n\n")
        f.write("| Metric | agentbox | gVisor | gVisor / agentbox |\n|---|---|---|---|\n")
        for row in rows:
            f.write("| " + " | ".join(row) + " |\n")
        f.write(f"\nDensity stop reasons: agentbox: {a['density_why']}; gVisor: {g['density_why']}.\n")
    print(f"\nwrote {path}")


if __name__ == "__main__":
    main()
