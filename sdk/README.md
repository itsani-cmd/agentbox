# AgentBox Python SDK

```python
from agentbox import Sandbox

with Sandbox() as box:
    r = box.run_python("print(6 * 7)")
    print(r.stdout)  # 42
```

Standard library only: nothing to install.

| Call | Does |
|---|---|
| `Sandbox(url, timeout=10)` | Make a box |
| `box.run("ls /tmp")` / `box.run(["ls", "/tmp"])` | Run a command, get a `Result` |
| `box.run_python(code)` | Save code to `/tmp/main.py` and run it |
| `box.write_file(path, data)` / `box.read_file(path)` | Files in the box |
| `box.close()` | Destroy (the `with` block does it for you) |

`Result` has `stdout`, `stderr`, `exit_code`, and `ok`, `timed_out` (124), `killed` (137).

Safe defaults: no network, a time limit on every command (10 s default, 60 s max), and the box is always destroyed (on `with` exit, or at program exit as a backup).

Try it: start `target/debug/agentbox-server` in the VM, then `python3 sdk/example.py`.
