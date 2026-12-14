"""AgentBox Python SDK.

    from agentbox import Sandbox

    with Sandbox() as box:
        r = box.run_python("print(6 * 7)")
        print(r.stdout)        # 42
    # leaving the block destroys the box, even on errors

Safe defaults: the box has no network, every command has a time limit
(10 s unless you ask, 60 s max), and the box is always destroyed.
Uses only the Python standard library, so there is nothing to install.
"""

from __future__ import annotations

import atexit
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

DEFAULT_URL = "http://127.0.0.1:8080"
DEFAULT_TIMEOUT = 10  # seconds per command


class SandboxError(Exception):
    """The server said no, or could not be reached."""


@dataclass
class Result:
    stdout: str
    stderr: str
    exit_code: int

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    @property
    def timed_out(self) -> bool:
        return self.exit_code == 124

    @property
    def killed(self) -> bool:
        # 137 = killed by signal 9, usually the memory cap
        return self.exit_code == 137


class Sandbox:
    def __init__(
        self,
        url: str = DEFAULT_URL,
        timeout: int = DEFAULT_TIMEOUT,
        backend: str | None = None,
    ):
        """backend: "agentbox" (fast, the default) or "gvisor" (stronger wall).
        If not given, the AGENTBOX_BACKEND env var picks, else "agentbox"."""
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.backend = backend or os.environ.get("AGENTBOX_BACKEND", "agentbox")
        self.id: str | None = None
        self.id = self._call("POST", "/boxes", {"backend": self.backend})["id"]
        # backup cleanup: if the program exits without close(), still destroy
        atexit.register(self.close)

    # ----- the 4 operations -----

    def run(self, cmd: str | list[str], timeout: int | None = None) -> Result:
        """Run a command. A string runs through sh; a list runs as-is."""
        argv = ["sh", "-c", cmd] if isinstance(cmd, str) else list(cmd)
        body = {"cmd": argv, "timeout": timeout or self.timeout}
        r = self._call("POST", f"/boxes/{self._id()}/exec", body)
        return Result(r["stdout"], r["stderr"], r["exit_code"])

    def write_file(self, path: str, data: str | bytes) -> None:
        if isinstance(data, str):
            data = data.encode()
        self._call("PUT", self._file_url(path), raw=data)

    def read_file(self, path: str) -> bytes:
        return self._call("GET", self._file_url(path), want_bytes=True)

    def close(self) -> None:
        """Destroy the box. Safe to call more than once."""
        if self.id is None:
            return
        box, self.id = self.id, None
        try:
            self._call("DELETE", f"/boxes/{box}")
        except SandboxError:
            pass  # already gone

    # ----- helper -----

    def run_python(self, code: str, timeout: int | None = None) -> Result:
        """Save code to /tmp/main.py in the box and run it."""
        self.write_file("/tmp/main.py", code)
        return self.run(["python3", "/tmp/main.py"], timeout)

    # ----- with Sandbox() as box: -----

    def __enter__(self) -> "Sandbox":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ----- HTTP plumbing -----

    def _id(self) -> str:
        if self.id is None:
            raise SandboxError("box is closed")
        return self.id

    def _file_url(self, path: str) -> str:
        return f"/boxes/{self._id()}/files?" + urllib.parse.urlencode({"path": path})

    def _call(self, method, path, body=None, raw=None, want_bytes=False):
        data, headers = raw, {}
        if body is not None:
            data = json.dumps(body).encode()
            headers["content-type"] = "application/json"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        # wait longer than the server's 60 s max, so the box's own limit fires first
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                out = resp.read()
        except urllib.error.HTTPError as e:
            raise SandboxError(f"{method} {path}: HTTP {e.code}") from None
        except urllib.error.URLError as e:
            raise SandboxError(f"can't reach AgentBox at {self.url}: {e.reason}") from None
        if want_bytes:
            return out
        return json.loads(out) if out else None
