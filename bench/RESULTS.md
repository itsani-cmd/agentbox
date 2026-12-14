# Benchmarks: agentbox vs gVisor

Lima VM on an Apple M5 Mac: 4 vCPU, 6 GB RAM, Ubuntu 24.04 arm64. gVisor: rootless, systrap platform (no KVM in the VM). Both: same rootfs, same 100 MB / 64 process / half-CPU limits, no network. Times are end to end through the HTTP API, from the Mac.

Samples: 50 starts, 50 execs, 20 idle boxes for memory.

| Metric | agentbox | gVisor | gVisor / agentbox |
|---|---|---|---|
| Start to first output, p50 | 24 ms | 28 ms | 1.1x |
| Start to first output, p99 | 54 ms | 36 ms | 0.7x |
| Exec in a running box, p50 | 24 ms | 3 ms | 0.1x |
| Exec in a running box, p99 | 37 ms | 9 ms | 0.2x |
| One kernel call (`os.stat`) | 1037 ns | 14008 ns | 13.5x |
| `python3 -c pass` inside | 18 ms | 41 ms | 2.3x |
| VM memory per idle box | 0.2 MB | 7.7 MB | 40.9x |
| Boxes at once (density) | 200 | 200 | - |

Density stop reasons: agentbox: stopped at the test's cap of 200; gVisor: stopped at the test's cap of 200.
