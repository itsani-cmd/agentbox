# AgentBox

Run AI-generated code in isolated sandboxes. Each run gets a fresh box, runs the code, returns the output, and destroys the box.

## Layout

| Folder | What |
|---|---|
| `runtime/` | Rust: namespaces, cgroups v2, seccomp, capabilities |
| `server/` | Rust: HTTP API, warm pool, metrics |
| `sdk/` | Python SDK |
| `attacks/` | Escape test suite |
| `bench/` | Benchmarks and load tests |
| `lima/` | Dev VM config (macOS) |

## Dev setup (macOS)

```sh
brew install lima
limactl start --name=agentbox lima/agentbox.yaml
limactl shell agentbox
cd /Users/anirudh/.kiro/crew/workspace/agentbox && cargo test
```

Threat model, results and design decisions: coming as each step lands.
