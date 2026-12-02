"""Real-socket boot check using isolated, fake provider executables."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

_FAKE_BWRAP = """
import os
import sys

args = sys.argv[1:]
end = args.index("--")
for i, arg in enumerate(args[:end]):
    if arg == "--chdir":
        os.chdir(args[i + 1])
    elif arg == "--setenv":
        os.environ[args[i + 1]] = args[i + 2]
cmd = args[end + 1:]
if not cmd:
    raise SystemExit(2)
os.execvp(cmd[0], cmd)
"""

_FAKE_CODEX = """
import re
import sys

text = sys.stdin.read() + " " + " ".join(sys.argv[1:])
match = re.search(r"BOOTOK[0-9A-Fa-f]+", text)
if not match:
    raise SystemExit(2)
print(match.group(0), flush=True)
"""


class BootCheckServer:
    """Run the real server with disposable configuration and Python CLI fakes."""

    def __init__(self, *, fake_clis: dict[str, str] | None = None,
                 tokens: dict[str, str] | None = None,
                 extra_config: dict | None = None):
        self.fake_clis = {"codex": _FAKE_CODEX}
        if fake_clis is not None:
            self.fake_clis.update(fake_clis)
        self.tokens = dict({"boot-tok": "boot-caller"} if tokens is None else tokens)
        self.extra_config = dict(extra_config or {})
        self.proc = None
        self._temp = None
        self.host = "127.0.0.1"
        self.port = 0

    def __enter__(self):
        if self._temp is not None:
            raise RuntimeError("server context already entered")
        try:
            self._temp = tempfile.TemporaryDirectory(prefix="boot-check-")
            self.root = Path(self._temp.name)
            self.bin_dir = self.root / "bin"
            self.bin_dir.mkdir()
            for name, source in {"bwrap": _FAKE_BWRAP, **self.fake_clis}.items():
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name):
                    raise ValueError("invalid fake CLI name")
                if name == "bwrap" and source != _FAKE_BWRAP:
                    raise ValueError("fake bwrap cannot be overridden")
                executable = self.bin_dir / name
                executable.write_text(
                    "#!" + sys.executable + "\n" + source.lstrip(),
                    encoding="utf-8",
                )
                executable.chmod(0o700)
            self.tokens_path = self.root / "tokens.json"
            with self.tokens_path.open("x", encoding="utf-8") as stream:
                os.fchmod(stream.fileno(), 0o400)
                json.dump(self.tokens, stream)
            config = {"lanes": [{
                "client": "codex", "service": "openai-sub",
                "model": "gpt-6-astra", "family": "openai",
            }]}
            config.update(self.extra_config)
            self.config_path = self.root / "config.json"
            self.config_path.write_text(json.dumps(config), encoding="utf-8")
            self.db_path = self.root / "boot.db"
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind((self.host, 0))
                self.port = sock.getsockname()[1]
            # Do not inherit credential discovery or production configuration.
            env = {"PATH": str(self.bin_dir) + os.pathsep
                   + os.environ.get("PATH", os.defpath),
                   "PYTHONPATH": str(Path(__file__).resolve().parent.parent),
                   "PYTHONWARNINGS": "error", "PYTHONDONTWRITEBYTECODE": "1",
                   "PYTHONIOENCODING": "utf-8"}
            for key in ("HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
                        "XDG_CACHE_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR"):
                directory = self.root / key.lower()
                directory.mkdir(mode=0o700)
                env[key] = str(directory)
            self.proc = subprocess.Popen(
                [sys.executable, "-W", "error", "-m", "sov_agent_lite.cli",
                 "serve", "--db", str(self.db_path),
                 "--config", str(self.config_path),
                 "--tokens-file", str(self.tokens_path),
                 "--host", self.host, "--port", str(self.port)],
                cwd=self.root, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if self.proc.poll() is not None:
                    self._startup_stderr()
                    raise RuntimeError("boot server exited before readiness")
                try:
                    status, _ = self.request(
                        "GET", "/health",
                        timeout_s=max(0.01, min(0.25, deadline - time.monotonic())),
                    )
                    if status == 200:
                        return self
                except (OSError, http.client.HTTPException):
                    pass
                time.sleep(min(0.05, max(0, deadline - time.monotonic())))
            raise TimeoutError("boot server readiness timed out")
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def _startup_stderr(self):
        """Only emit fixed diagnostics; arbitrary child text is untrusted."""
        _, stderr = self.proc.communicate(timeout=5)
        allowed = {"ValueError: command failed", "OSError: command failed",
                   "PermissionError: command failed"}
        for line in stderr.decode("utf-8", errors="replace").splitlines()[-12:]:
            safe = line if line in allowed else "[stderr line redacted]"
            if any(token and token in safe for token in self.tokens):
                safe = "[stderr line redacted]"
            print(safe, file=sys.stderr)

    def request(self, method, path, *, token=None, body=None, timeout_s=15.0):
        connection = http.client.HTTPConnection(
            self.host, self.port, timeout=timeout_s,
        )
        try:
            headers = {}
            if token is not None:
                headers["Authorization"] = "Bear" + "er " + token
            payload = None
            if body is not None:
                payload = json.dumps(body).encode("utf-8")
                headers["Content-Type"] = "application/json"
            connection.request(method, path, body=payload, headers=headers)
            response = connection.getresponse()
            text = response.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = text
            return response.status, parsed if isinstance(parsed, dict) else text
        finally:
            connection.close()

    def __exit__(self, exc_type, exc_value, traceback):
        try:
            if self.proc is not None:
                try:
                    if self.proc.poll() is None:
                        self.proc.terminate()
                    try:
                        self.proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self.proc.kill()
                        self.proc.wait(timeout=5)
                finally:
                    for stream in (self.proc.stdout, self.proc.stderr):
                        if stream is not None:
                            stream.close()
        finally:
            if self._temp is not None:
                self._temp.cleanup()
                self._temp = None


def run_boot_check(*, extra_checks=()) -> dict:
    result = {"ok": False, "checks": {
        "health": False, "unauth_refused": False, "known_answer_call": False,
    }, "errors": [], "call_id": None}
    stage = "startup"

    def require(condition):
        if not condition:
            raise AssertionError("boot-check assertion failed")

    try:
        with BootCheckServer() as server:
            stage = "health"
            status, data = server.request("GET", "/health")
            require(status == 200 and isinstance(data, dict) and data.get("ok"))
            result["checks"][stage] = True
            stage = "unauth_refused"
            me_status, _ = server.request("GET", "/v1/me")
            call_status, _ = server.request("POST", "/v1/calls", body={})
            require(me_status == 401 and call_status == 401)
            result["checks"][stage] = True
            stage = "known_answer_call"
            marker = "BOOTOK" + secrets.token_hex(16).upper()
            status, data = server.request("POST", "/v1/calls", token="boot-tok",
                body={"prompt": "Return exactly " + marker,
                      "wait_s": 10,
                      "input_tiers": ["external_ok"],
                      "select": {"client": "codex", "service": "openai-sub",
                                 "model": "gpt-6-astra"}})
            require(status == 200 and isinstance(data, dict))
            require(data.get("state") == "done")
            answer = data.get("answer")
            require(isinstance(answer, str) and marker in answer)
            call_id = data.get("id")
            require(isinstance(call_id, str) and bool(call_id))
            result["call_id"] = call_id
            status, saved = server.request(
                "GET", "/v1/calls/" + quote(call_id, safe=""), token="boot-tok")
            require(status == 200 and isinstance(saved, dict))
            require(saved.get("state") == "done" and saved.get("answer") == answer)
            result["checks"][stage] = True
            for index, check in enumerate(extra_checks):
                stage = f"extra_check_{index}"
                check(server, result)
            stage = "shutdown"
        result["ok"] = not result["errors"] and all(result["checks"].values())
    except Exception as exc:
        result["errors"].append({"check": stage, "error": type(exc).__name__})
        result["ok"] = False
    return result


def main() -> int:
    result = run_boot_check()
    print(json.dumps(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
