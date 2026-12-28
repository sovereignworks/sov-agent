"""Bounded, redacted real-time JSONL flight recorder for vendor CLI trajectories."""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path

from .privacy import redact_log_text

MAX_TRACE_BYTES = 512 * 1024
MAX_TRACE_EVENTS = 500
MAX_DETAIL_CHARS = 600


def _scrub(text: str, extra: tuple[str, ...] = ()) -> str:
    out = str(text or "")
    for secret in extra:
        if secret in out:
            out = out.replace(secret, "[REDACTED]")
    return redact_log_text(out)


def _scrub_obj(value, extra: tuple[str, ...], depth: int = 0):
    if depth > 8:
        return "[DEPTH_LIMIT]"
    if isinstance(value, str):
        return _scrub(value, extra)
    if isinstance(value, dict):
        return {_scrub(str(k), extra): _scrub_obj(v, extra, depth + 1) for k, v in list(value.items())[:64]}
    if isinstance(value, list):
        return [_scrub_obj(v, extra, depth + 1) for v in value[:64]]
    return value


def _compact(value, extra: tuple[str, ...]) -> str:
    cleaned = _scrub_obj(value, extra)
    if isinstance(cleaned, str):
        raw = cleaned
    else:
        raw = json.dumps(cleaned, ensure_ascii=False, separators=(",", ":"), default=str)
    # Scrub full string BEFORE truncating so secrets straddling MAX_DETAIL_CHARS never leak prefixes.
    return _scrub(raw, extra)[:MAX_DETAIL_CHARS]


def _pos_int(val) -> int:
    return val if type(val) is int and val >= 0 else 0


class TraceRecorder:
    """Thread-safe incremental JSONL trajectory writer with redaction and strict size caps."""

    def __init__(self, trace_path: str | Path | None, *, call_id: str, client: str, meta: dict, extra_secrets: tuple[str, ...] = ()) -> None:
        self.trace_path = Path(trace_path) if trace_path else None
        self.client = str(client or "").strip().lower()
        self.extra = tuple(sorted({s for s in extra_secrets if isinstance(s, str) and len(s) >= 6}, key=len, reverse=True))
        self._lock = threading.Lock()
        self._fh = None
        self._bytes = self._events = self._raw_lines = 0
        self._t0 = time.monotonic()
        self.truncated = False
        self.tool_calls = self.tool_errors = 0
        self.input_tokens = self.output_tokens = self.cache_read_tokens = self.cache_creation_tokens = 0
        self.terminal_result: dict | None = None
        self.grok_refused_tools: list[str] = []
        self._grok_tools: dict[str, str] = {}
        self.agy_last_tool = ""
        self.agy_last_error = ""
        self.agy_saw_empty_result = False
        self.agy_partial_text: list[str] = []
        self._open_file()
        prompt = str(meta.get("prompt") or "")
        self._emit({
            "event": "call.start", "call_id": call_id, "caller": meta.get("caller"), "client": self.client,
            "lane_key": meta.get("lane_key"), "resolved_alias": meta.get("resolved_alias"),
            "story_id": meta.get("story_id"), "target_repo": meta.get("target_repo"),
            "writable_workspace": bool(meta.get("writable_workspace")), "prompt_chars": len(prompt),
            "prompt_sha256": hashlib.sha256(prompt.encode("utf-8", "replace")).hexdigest()[:16],
        })

    def _open_file(self) -> None:
        if self.trace_path is None:
            return
        try:
            self.trace_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(self.trace_path.parent, 0o700)
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self.trace_path, flags, 0o600)
            os.fchmod(fd, 0o600)
            self._fh = os.fdopen(fd, "w", encoding="utf-8", errors="backslashreplace")
        except OSError:
            self._fh = None

    def _emit(self, record: dict, *, force: bool = False) -> None:
        if self._fh is None:
            return
        if not force and (self._events >= MAX_TRACE_EVENTS or self._bytes >= MAX_TRACE_BYTES):
            self.truncated = True
            return
        try:
            safe_rec = _scrub_obj({"ts": round(time.time(), 3), **record}, self.extra)
            line = json.dumps(safe_rec, ensure_ascii=False, separators=(",", ":"), default=str) + "\n"
            size = len(line.encode("utf-8", "backslashreplace"))
            if not force and self._bytes + size > MAX_TRACE_BYTES:
                self.truncated = True
                return
            self._fh.write(line)
            self._fh.flush()
            self._bytes += size
            self._events += 1
        except (OSError, ValueError, TypeError, RecursionError):
            pass

    def _emit_tool_call(self, name: str, detail, call_ref=None) -> None:
        self.tool_calls += 1
        self._emit({"event": "tool.call", "name": name, "call_ref": call_ref, "detail": _compact(detail, self.extra)})

    def _emit_tool_result(self, *, is_error: bool, output, call_ref=None, exit_code=None, name: str | None = None) -> None:
        self.tool_errors += int(is_error)
        rec = {"event": "tool.result", "call_ref": call_ref, "is_error": is_error, "output_chars": len(str(output or "")), "snippet": _compact(output, self.extra)}
        if exit_code is not None: rec["exit_code"] = exit_code
        if name: rec["name"] = name
        self._emit(rec)

    def _usage_tuple(self, usage: dict) -> tuple[int, int, int, int]:
        inp = _pos_int(usage.get("input_tokens") if usage.get("input_tokens") is not None else usage.get("inputTokens"))
        out = _pos_int(usage.get("output_tokens") if usage.get("output_tokens") is not None else usage.get("outputTokens"))
        cache = _pos_int(usage.get("cache_read_input_tokens") or usage.get("cached_input_tokens") or usage.get("cacheReadTokens") or usage.get("cache_read_tokens"))
        created = _pos_int(usage.get("cache_creation_input_tokens") or usage.get("cacheCreationInputTokens"))
        if self.client == "claude":
            inp += cache + created
        return inp, out, cache, created

    def _add_usage(self, usage: dict) -> None:
        inp, out, cache, created = self._usage_tuple(usage)
        if not (inp or out or cache or created):
            return
        self.input_tokens += inp
        self.output_tokens += out
        self.cache_read_tokens += cache
        self.cache_creation_tokens += created
        self._emit({"event": "usage", "input_tokens": inp, "output_tokens": out, "cache_read_tokens": cache, "cache_creation_tokens": created})

    def _set_usage(self, usage: dict) -> None:
        """Replace totals with an authoritative cumulative summary (avoids 2x double-count)."""
        inp, out, cache, created = self._usage_tuple(usage)
        if not (inp or out or cache or created):
            return
        changed = (inp, out, cache, created) != (self.input_tokens, self.output_tokens, self.cache_read_tokens, self.cache_creation_tokens)
        self.input_tokens, self.output_tokens, self.cache_read_tokens, self.cache_creation_tokens = inp, out, cache, created
        if changed:
            self._emit({"event": "usage", "input_tokens": inp, "output_tokens": out, "cache_read_tokens": cache, "cache_creation_tokens": created, "cumulative": True})

    def _record_claude_block(self, blk: dict) -> None:
        btype = blk.get("type")
        if btype == "tool_use":
            self._emit_tool_call(str(blk.get("name") or "tool"), blk.get("input"), blk.get("id"))
        elif btype == "tool_result":
            self._emit_tool_result(is_error=bool(blk.get("is_error")), output=blk.get("content"), call_ref=blk.get("tool_use_id"))

    def _record_claude_result(self, obj: dict) -> None:
        self.terminal_result = {"result": obj.get("result") if isinstance(obj.get("result"), str) else "", "is_error": bool(obj.get("is_error")), "subtype": str(obj.get("subtype") or "").strip().lower(), "session_id": obj.get("session_id") if isinstance(obj.get("session_id"), str) else None}
        if isinstance(obj.get("usage"), dict):
            self._add_usage(obj["usage"])

    def _record_claude(self, obj: dict) -> None:
        kind = obj.get("type")
        if kind == "result":
            self._record_claude_result(obj)
            return
        msg = obj.get("message")
        content = msg.get("content") if isinstance(msg, dict) else None
        if kind in ("assistant", "user") and isinstance(content, list):
            for blk in content:
                if isinstance(blk, dict):
                    self._record_claude_block(blk)

    def _record_codex(self, obj: dict) -> None:
        kind = obj.get("type")
        item = obj.get("item")
        if kind == "turn.completed" and isinstance(obj.get("usage"), dict):
            self._add_usage(obj["usage"])
            return
        if not isinstance(item, dict) or item.get("type") not in ("command_execution", "mcp_tool_call", "file_change"):
            return
        item_type = str(item.get("type"))
        if kind == "item.started":
            self._emit_tool_call(item_type, item.get("command") or item.get("tool") or item.get("changes") or item, item.get("id"))
        elif kind == "item.completed":
            rc = item.get("exit_code")
            is_err = bool(item.get("status") == "failed" or (type(rc) is int and rc != 0))
            out = item.get("aggregated_output") or item.get("result") or ""
            self._emit_tool_result(is_error=is_err, output=out, call_ref=item.get("id"), exit_code=rc, name=item_type)

    def _record_cursor(self, obj: dict) -> None:
        kind = str(obj.get("type") or "").lower()
        if kind == "result":
            self.terminal_result = {"result": obj.get("result") if isinstance(obj.get("result"), str) else "", "is_error": bool(obj.get("is_error")), "subtype": str(obj.get("subtype") or "").strip().lower(), "session_id": obj.get("session_id") if isinstance(obj.get("session_id"), str) else None}
            if isinstance(obj.get("usage"), dict):
                self._set_usage(obj["usage"])
            return
        if kind == "tool_call":
            sub = str(obj.get("subtype") or "").lower()
            if sub == "completed":
                self._emit_tool_result(is_error=bool(obj.get("is_error") or obj.get("error")), output=obj.get("result") or obj.get("output") or "")
            else:
                self._emit_tool_call(str(obj.get("name") or obj.get("tool") or kind), obj.get("tool_call") or obj.get("input") or obj)

    def _grok_text(self, obj: dict) -> str:
        parts: list[str] = []
        for item in obj.get("content") or ():
            if isinstance(item, dict):
                inner = item.get("content")
                if isinstance(inner, dict) and isinstance(inner.get("text"), str):
                    parts.append(inner["text"])
                elif isinstance(item.get("text"), str):
                    parts.append(item["text"])
        return " ".join(parts)

    def _record_grok(self, obj: dict) -> None:
        kind = str(obj.get("type") or "").lower()
        if kind in ("end", "result"):
            if isinstance(obj.get("usage"), dict):
                self._set_usage(obj["usage"])
            return
        if isinstance(obj.get("usage"), dict):
            self._add_usage(obj["usage"])
        cid = str(obj.get("toolCallId") or obj.get("id") or "")
        if kind in ("tool_call", "tool_use"):
            tname = str(obj.get("toolName") or obj.get("title") or obj.get("name") or kind)
            if cid:
                self._grok_tools[cid] = tname
            self._emit_tool_call(tname, obj.get("rawInput") or obj.get("input") or obj, cid or None)
        elif kind == "tool_call_update":
            status = str(obj.get("status") or "").lower()
            if status in ("completed", "failed"):
                tname = self._grok_tools.get(cid) or str(obj.get("toolName") or obj.get("title") or "tool")
                text = self._grok_text(obj) or str(obj.get("rawOutput") or obj.get("error") or "")
                self._emit_tool_result(is_error=(status == "failed"), output=text, call_ref=cid or None, name=tname)
                if status == "failed" and "user cancelled the execution for tool" in text.lower():
                    self.grok_refused_tools.append(tname)
        elif "tool_result" in kind:
            self._emit_tool_result(is_error=bool(obj.get("is_error") or obj.get("error")), output=obj.get("output") or obj.get("result") or "")

    def _record_generic(self, obj: dict) -> None:
        kind = str(obj.get("type") or obj.get("event") or "").lower()
        if isinstance(obj.get("usage"), dict):
            self._add_usage(obj["usage"])
        elif kind == "result" and isinstance(obj.get("result"), dict) and isinstance(obj["result"].get("usage"), dict):
            self._set_usage(obj["result"]["usage"])
        if any(tok in kind for tok in ("tool_use", "tool_call", "command_execution", "function_call")):
            self._emit_tool_call(str(obj.get("name") or obj.get("tool") or kind), obj.get("input") or obj.get("command") or obj)
        elif "tool_result" in kind:
            self._emit_tool_result(is_error=bool(obj.get("is_error") or obj.get("error")), output=obj.get("output") or obj.get("result") or "")

    def _record_agy(self, obj: dict) -> None:
        self._record_generic(obj)
        su = obj.get("step_update") if obj.get("event") == "step_update" else None
        if isinstance(su, dict):
            if isinstance(su.get("text_delta"), str) and su["text_delta"]:
                self.agy_partial_text.append(su["text_delta"])
            ti = su.get("tool_info")
            if isinstance(ti, dict):
                tname = str(su.get("tool_name") or ti.get("name") or "").strip()
                if tname:
                    self.agy_last_tool = _scrub(tname, self.extra)[:120]
                if ti.get("error"):
                    self.agy_last_error = _scrub(str(ti["error"]), self.extra)[:240]
        if str(obj.get("type") or obj.get("event") or "").lower() == "result":
            res = obj.get("result")
            inner = res.get("response") if isinstance(res, dict) else (res if isinstance(res, str) else "")
            if not str(inner or "").strip() and not str(obj.get("response") or "").strip():
                self.agy_saw_empty_result = True
            err = (res.get("error") if isinstance(res, dict) else None) or obj.get("error")
            if err:
                self.agy_last_error = _scrub(str(err), self.extra)[:240]

    def agy_empty_detail(self) -> str:
        parts = []
        if self.agy_last_tool:
            parts.append(f"last_tool={self.agy_last_tool}")
        if self.agy_last_error:
            parts.append(f"last_error={self.agy_last_error}")
        text = "".join(self.agy_partial_text).strip()
        if text:
            parts.append(f"partial_text={_scrub(text, self.extra)[:240]}")
        return f"agy_empty_output: {' '.join(parts)}" if parts else "agy_empty_output"

    def record_line(self, line: str) -> None:
        with self._lock:
            self._raw_lines += 1
            text = line.strip()
            if not text.startswith("{"):
                return
            try:
                obj = json.loads(text)
                if not isinstance(obj, dict):
                    return
                if self.client == "claude":
                    self._record_claude(obj)
                elif self.client == "codex":
                    self._record_codex(obj)
                elif self.client == "cursor":
                    self._record_cursor(obj)
                elif self.client in ("grok", "grok-build"):
                    self._record_grok(obj)
                elif self.client == "agy":
                    self._record_agy(obj)
                else:
                    self._record_generic(obj)
            except Exception:  # noqa: BLE001
                return

    def finish(self, *, state: str, ok: bool, error: str = "") -> dict:
        with self._lock:
            summary = {"input_tokens": self.input_tokens, "output_tokens": self.output_tokens, "cache_read_tokens": self.cache_read_tokens, "cache_creation_tokens": self.cache_creation_tokens, "tool_calls": self.tool_calls, "tool_errors": self.tool_errors, "trace_path": str(self.trace_path) if self.trace_path else None}
            self._emit({"event": "call.end", "state": state, "ok": ok, "elapsed_s": round(time.monotonic() - self._t0, 2), "error": _scrub(error, self.extra)[:400], "raw_lines": self._raw_lines, "truncated": self.truncated, **summary}, force=True)
            if self._fh is not None:
                try:
                    self._fh.close()
                except OSError:
                    pass
                self._fh = None
            return summary
