"""Subprocess execution adapter with bounded output capture and process-group cleanup."""
from __future__ import annotations

import base64
import http.client
import json
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from .privacy import redact_log_text, scrubbed_env


def read_proc_start_ticks(pid: int) -> str | None:
    if not sys.platform.startswith("linux") or pid <= 0:
        return None
    try:
        return Path(f"/proc/{pid}/stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError, ValueError):
        return None


def kill_process_group(pgid: int | None, grace_s: float = 0.2, expected_ticks: str | None = None, *, force_group: bool = False) -> None:
    if pgid is None or pgid <= 0:
        return
    if expected_ticks is not None and not force_group:
        current = read_proc_start_ticks(pgid)
        if current is not None and current != expected_ticks:
            return
    try:
        os.kill(-pgid, signal.SIGTERM)
    except ProcessLookupError:
        if not force_group:
            return
    if grace_s > 0:
        time.sleep(grace_s)
    try:
        os.kill(-pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass


_MAX_LINE_BYTES = 2 * 1024 * 1024


def _drain(pipe, buf: bytearray, remaining: list[int], lock: threading.Lock, truncated: list[bool], on_line=None) -> None:
    pending = bytearray()
    skip_until_nl = False
    cb = on_line
    try:
        while chunk := pipe.read(8192):
            with lock:
                if len(chunk) > remaining[0]:
                    truncated[0] = True
                size = min(len(chunk), remaining[0])
                buf.extend(chunk[:size])
                remaining[0] -= size
            if cb is None:
                continue
            start = 0
            if skip_until_nl:
                nl = chunk.find(b"\n")
                if nl == -1:
                    continue
                skip_until_nl = False
                start = nl + 1
            search_from = len(pending)
            pending.extend(chunk[start:])
            while (nl := pending.find(b"\n", search_from)) != -1:
                raw_line = bytes(pending[:nl])
                del pending[: nl + 1]
                search_from = 0
                try:
                    cb(raw_line.decode("utf-8", "replace"))
                except Exception:  # noqa: BLE001
                    cb = None
                    pending.clear()
                    break
            if cb is not None and len(pending) > _MAX_LINE_BYTES:
                pending.clear()
                skip_until_nl = True
        if cb is not None and pending and not skip_until_nl:
            try:
                cb(bytes(pending).decode("utf-8", "replace"))
            except Exception:  # noqa: BLE001
                cb = None
    except (OSError, ValueError):
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def _feed(pipe, prompt: str) -> None:
    try:
        if prompt:
            pipe.write(prompt.encode("utf-8"))
            pipe.flush()
    except (OSError, ValueError):
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def run_subprocess_adapter(
    argv: list[str],
    prompt: str,
    *,
    timeout_s: float = 60.0,
    max_stdout_bytes: int = 2 * 1024 * 1024,
    max_stderr_bytes: int = 256 * 1024,
    cwd: str | None = None,
    on_spawn=None,
    on_stdout_line=None,
    extra_env: dict[str, str] | None = None,
    exact_env: bool = False,
) -> dict:
    if timeout_s <= 0 or max_stdout_bytes < 0 or max_stderr_bytes < 0:
        raise ValueError("invalid_adapter_limits")
    deadline = time.monotonic() + timeout_s
    proc = None
    ticks = None
    threads: list[threading.Thread] = []
    try:
        if exact_env and extra_env is not None:
            env = {str(k): str(v) for k, v in extra_env.items()}
            env.setdefault("NO_PROXY", "127.0.0.1,localhost,::1")
        else:
            env = scrubbed_env(extra_env)
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            start_new_session=True,
            env=env,
            cwd=cwd,
            bufsize=0,
        )
        ticks = read_proc_start_ticks(proc.pid)
        if on_spawn is not None:
            on_spawn(proc.pid, proc.pid, ticks)
        out_buf, err_buf = bytearray(), bytearray()
        out_trunc, err_trunc = [False], [False]
        lock = threading.Lock()
        threads = [
            threading.Thread(target=_drain, args=(proc.stdout, out_buf, [max_stdout_bytes], lock, out_trunc, on_stdout_line), daemon=True),
            threading.Thread(target=_drain, args=(proc.stderr, err_buf, [max_stderr_bytes], lock, err_trunc), daemon=True),
            threading.Thread(target=_feed, args=(proc.stdin, prompt), daemon=True),
        ]
        for t in threads:
            t.start()
        proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        for t in threads:
            t.join(max(0.0, deadline - time.monotonic()))
        if any(t.is_alive() for t in threads):
            raise subprocess.TimeoutExpired(argv, timeout_s)
        stdout_text = bytes(out_buf).decode("utf-8", "replace")
        stderr_text = bytes(err_buf).decode("utf-8", "replace")
        if out_trunc[0] and proc.returncode == 0:
            return {"ok": False, "state": "failed", "answer": "", "error": "output_truncated", "returncode": proc.returncode, "stderr": redact_log_text(stderr_text)}
        if proc.returncode == 0:
            return {"ok": True, "state": "done", "answer": stdout_text, "error": "", "returncode": 0, "stderr": redact_log_text(stderr_text)}
        return {"ok": False, "state": "failed", "answer": redact_log_text(stdout_text), "error": redact_log_text(stderr_text), "returncode": proc.returncode, "stderr": redact_log_text(stderr_text)}
    except subprocess.TimeoutExpired:
        if proc is not None:
            kill_process_group(proc.pid, grace_s=0.1, expected_ticks=ticks, force_group=True)
            proc.wait()
        return {"ok": False, "state": "in_doubt", "answer": "", "error": "timeout", "returncode": None, "timed_out": True}
    except Exception as exc:  # noqa: BLE001
        if proc is not None:
            kill_process_group(proc.pid, grace_s=0.1, expected_ticks=ticks, force_group=True)
            proc.wait()
        return {"ok": False, "state": "failed", "answer": "", "error": redact_log_text(str(exc)), "returncode": None}
    finally:
        end_wait = time.monotonic() + 1.0
        for t in threads:
            t.join(max(0.0, end_wait - time.monotonic()))
        if proc is not None:
            for pipe in (proc.stdin, proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _extract_choice_text(data: dict) -> str:
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return ""
    msg = choices[0].get("message")
    content = msg.get("content") if isinstance(msg, dict) else None
    if isinstance(content, str):
        return content.strip()
    if isinstance(content, list):
        return "".join(str(p.get("text") or "") for p in content if isinstance(p, dict) and p.get("type") == "text").strip()
    return ""


def run_openai_http_adapter(
    endpoint: str, model: str, prompt: str, *, timeout_s: float = 60.0,
    attachments: tuple[tuple[str, bytes], ...] = (), api_key: str = "", max_bytes: int = 2 * 1024 * 1024,
    extra_body: dict | None = None,
) -> dict:
    if timeout_s <= 0 or max_bytes <= 0:
        raise ValueError("invalid_adapter_limits")
    url = endpoint.rstrip("/")
    if not url.endswith("/chat/completions"):
        url = f"{url}/chat/completions"
    content: str | list[dict] = (
        [{"type": "text", "text": prompt}, *[{"type": "image_url", "image_url": {"url": f"data:{m};base64,{base64.b64encode(b).decode('ascii')}"}} for m, b in attachments]]
        if attachments else prompt
    )
    req_body: dict = {"model": model, "messages": [{"role": "user", "content": content}]}
    if extra_body:
        req_body.update(extra_body)
    body = json.dumps(req_body, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", **({"Authorization": f"Bearer {api_key}"} if api_key else {})}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(urllib.request.Request(url, data=body, headers=headers, method="POST"), timeout=timeout_s) as resp:
            raw = resp.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(1024).decode("utf-8", "replace").strip()
        except OSError:
            pass
        return {"ok": False, "state": "failed", "answer": "", "error": redact_log_text(f"http_{exc.code}: {detail}" if detail else f"http_{exc.code}")}
    except TimeoutError:
        return {"ok": False, "state": "in_doubt", "answer": "", "error": "timeout", "timed_out": True}
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, TimeoutError):
            return {"ok": False, "state": "in_doubt", "answer": "", "error": "timeout", "timed_out": True}
        return {"ok": False, "state": "failed", "answer": "", "error": redact_log_text(f"local_http_error: {exc.reason}")}
    except (OSError, http.client.HTTPException) as exc:
        return {"ok": False, "state": "failed", "answer": "", "error": redact_log_text(f"local_http_error: {exc}")}
    if len(raw) > max_bytes:
        return {"ok": False, "state": "failed", "answer": "", "error": "output_truncated"}
    try:
        parsed = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return {"ok": False, "state": "failed", "answer": "", "error": "local_http_invalid_json"}
    if not isinstance(parsed, dict):
        return {"ok": False, "state": "failed", "answer": "", "error": "local_http_invalid_json"}
    answer = _extract_choice_text(parsed)
    if not answer:
        return {"ok": False, "state": "failed", "answer": "", "error": "local_http_empty_answer"}
    usage = parsed.get("usage") if isinstance(parsed.get("usage"), dict) else {}
    raw_cost = usage.get("cost")
    cost_usd = float(raw_cost) if not isinstance(raw_cost, bool) and isinstance(raw_cost, (int, float)) and raw_cost >= 0 else None
    reported_model = parsed.get("model") if isinstance(parsed.get("model"), str) and parsed["model"].strip() else None
    reported_provider = parsed.get("provider") if isinstance(parsed.get("provider"), str) and parsed["provider"].strip() else None
    out: dict = {
        "ok": True, "state": "done", "answer": answer, "error": "",
        "input_tokens": usage.get("prompt_tokens") if type(usage.get("prompt_tokens")) is int else 0,
        "output_tokens": usage.get("completion_tokens") if type(usage.get("completion_tokens")) is int else 0,
    }
    if reported_model is not None:
        out["model"] = reported_model
    if reported_provider is not None:
        out["provider"] = reported_provider
    if cost_usd is not None:
        out["cost_usd"] = cost_usd
    return out
