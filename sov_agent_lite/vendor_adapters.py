"""Provider CLI adapters with canonical client->family mapping and full agentic workspace modes."""
from __future__ import annotations

import base64
import json
import os
import re
import sys
import tempfile
from contextlib import ExitStack

from .adapters import (
    LIMIT_SPECS,
    resolve_byte_limit,
    run_openai_http_adapter,
    run_subprocess_adapter,
)
from .mcp_inject import prepare_cli_mcp
from .privacy import (
    _ATT_EXT,
    MAX_ATT_BYTES,
    MAX_ATT_COUNT,
    materialize_attachments,
    read_secret_file,
    redact_log_text,
)
from .trace import TraceRecorder
from .vendor_sandbox import _sandbox_argv

SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{7,127}$")
_SESSION_KEYS = ("session_id", "thread_id", "conversation_id", "sessionId", "sessionID", "threadId", "conversationId")
_ANSWER_KEYS = ("answer", "response", "result", "text", "content")
_MAX_DEPTH = 16
PINNED_CURSOR_BINARY = "/opt/cursor-agent/versions/2026.12.15-99da7c2/cursor-agent"
_CURSOR_LIMIT_MARKERS = ("included limit", "usage limit", "on-demand", "quota exceeded", "billing", "upgrade your plan")
_CURSOR_AUTH_MARKERS = ("not logged in", "please log in", "authentication failed", "authentication required", "invalid token", "token expired", "session expired", "auth expired", "unauthorized", "http 401", "re-authenticate")
_GROK_RW_TOOLS = "write_file,search_replace,Edit,Write,NotebookEdit"
_GROK_ALL_LOCAL_TOOLS = "read_file,list_dir,grep,write,search_replace,run_terminal_cmd,run_terminal_command"
_GROK_RESEARCH_TOOLS = "web_search,web_fetch"
_GROK_RESEARCH_DENY_EXTRA = "StrReplace,EditNotebook,Delete,GenerateImage"
_ATT_PROMPT_HDR = "\n\nAttached image file(s) (read with your file-reading tool):\n"
# limit: agy stream-json drops stdin past ~180k chars; above 160k pass prompt as a file in att_dir | says: "agy_prompt_file_spill"
AGY_STDIN_PROMPT_LIMIT = 160_000


def att_prompt_overhead(mimes: tuple[str, ...]) -> int:
    tmp = tempfile.gettempdir()
    return (len(_ATT_PROMPT_HDR) + sum(len(f"{tmp}/sov-att-xxxxxxxx/img_{i}{_ATT_EXT[m]}") for i, m in enumerate(mimes)) + len(mimes) - 1) if mimes else 0
_ATT_CAP = {"vision": True, "max_attachments": MAX_ATT_COUNT, "max_attachment_bytes": MAX_ATT_BYTES}
_NO_ATT_CAP = {"vision": False, "vision_mode": "none", "max_attachments": 0, "max_attachment_bytes": 0, "web": False, "session": True}
# Single source of truth for per-client abilities (used by router AND exposed via /v1/capacity).
CLIENT_CAPABILITIES: dict[str, dict[str, object]] = {
    "codex": {**_ATT_CAP, "vision_mode": "cli_flag", "web": True, "session": True},
    "claude": {**_ATT_CAP, "vision_mode": "stream_json", "web": True, "session": True},
    "muse": {**_ATT_CAP, "vision_mode": "cli_flag", "web": True, "session": True},
    "agy": {**_ATT_CAP, "vision_mode": "tool_read", "web": True, "web_note": "search_web works live; read_url_content is not exposed in installed agy toolset", "session": True, "stdin_prompt_limit_chars": AGY_STDIN_PROMPT_LIMIT, "long_prompt_mode": "file", "long_prompt_reason": "agy drops stream-json stdin past ~180k chars; >160k sent via file in att_dir", "sandbox_note": "agy binary reports permission_mode=always-proceed unless overridden; deny:search_web(*)/path-scoped read_file deny not enforced by agy"},
    "cursor": {**_ATT_CAP, "vision_mode": "tool_read", "web": False, "web_note": "no documented flag enables WebSearch/WebFetch alone without file/shell access in ask mode", "session": True},
    "grok": {**_ATT_CAP, "vision_mode": "tool_read", "web": True, "web_note": "web_search, web_fetch, and X post reading verified live on grok 1.0.104; local writes/shell denied"},
    "grok-build": {**_ATT_CAP, "vision_mode": "tool_read", "web": True, "web_note": "web_search, web_fetch, and X post reading verified live on grok 1.0.104; local writes/shell denied"},
    "local": {**_ATT_CAP, "vision_mode": "openai_http", "web": False, "session": False},
}
VISION_CLIENTS = frozenset(c for c, cap in CLIENT_CAPABILITIES.items() if cap["vision"])
CLIENT_FAMILY: dict[str, str] = {"codex": "openai", "claude": "anthropic", "agy": "google", "grok": "xai", "grok-build": "xai", "cursor": "cursor", "muse": "meta", "local": "local"}
VENDOR_SPECS: dict[str, dict[str, str]] = {k: {"binary": PINNED_CURSOR_BINARY if k == "cursor" else k, "family": v} for k, v in CLIENT_FAMILY.items()}


def canonical_family(client: str, model: str = "") -> str:
    name = str(client or "").strip().lower()
    if name not in CLIENT_FAMILY:
        raise ValueError(f"unknown_vendor_client:{name}")
    if name == "cursor" and str(model or "").strip().lower().startswith("grok-"):
        return "xai"
    return CLIENT_FAMILY[name]


def validate_session_id(session_id: str) -> str:
    if not isinstance(session_id, str) or not SESSION_ID_RE.fullmatch(session_id):
        raise ValueError("invalid_session_id")
    return session_id


def build_vendor_argv(client: str, model: str, *, binary: str = "", resume_session_id: str | None = None, effort: str = "medium", prompt_file: str | None = None, workspace: str | None = None, timeout_s: float | None = None, workspace_mode: str = "none", mcp_url: str | None = None, mcp_config_path: str | None = None, mcp_enabled: bool = False, image_files: list[tuple[str, str]] | None = None, prompt_json: str | None = None, att_dir: str | None = None) -> list[str]:
    name = str(client or "").strip().lower()
    if name == "local":
        raise ValueError("local_lane_uses_http_adapter")
    spec = VENDOR_SPECS.get(name)
    if spec is None:
        raise ValueError(f"unknown_vendor_client:{name}")
    if resume_session_id is not None:
        validate_session_id(resume_session_id)
    if any(re.search(r"(?:^|\s)--(?:continue|last)(?:=|\s|$)", str(v)) for v in (binary, model)):
        raise ValueError("forbidden_flag")
    if workspace_mode not in ("none", "read_only", "writable"):
        raise ValueError("invalid_workspace_mode")

    bin_name = binary or spec["binary"]
    model_args = ["--model", model] if model else []

    if name == "codex":
        if effort and effort != "medium" and effort not in ("low", "medium", "high", "xhigh"):
            raise ValueError("invalid_effort")
        effort_args = ["-c", f"model_reasoning_effort={effort}"] if (effort and effort != "medium") else []
        ws_args = ["-C", os.fspath(workspace)] if workspace and workspace_mode != "none" else []
        sandbox_args = ["--dangerously-bypass-approvals-and-sandbox"] if workspace_mode in ("writable", "read_only") else ["--sandbox", "read-only"]
        mcp_args = ["-c", f'mcp_servers.sov_agile.url="{mcp_url}"', "-c", 'mcp_servers.sov_agile.bearer_token_env_var="SOV_AGILE_MCP_TOKEN"'] if mcp_url else []
        img_args = [x for p, _ in (image_files or ()) for x in ("-i", os.fspath(p))]
        head = ["exec", "resume", "--json", "--skip-git-repo-check"] if resume_session_id else ["exec", "--json", "--color", "never", "--skip-git-repo-check"]
        tail = [resume_session_id, "-"] if resume_session_id else ["-"]
        argv = [bin_name, *head, "--disable", "apps", *ws_args, *sandbox_args, *effort_args, *mcp_args, *model_args, *img_args, *tail]
    elif name == "agy":
        ws_val = os.fspath(workspace) if workspace else "."
        mode_args = ["--mode", "auto", "--dangerously-skip-permissions"] if workspace_mode == "writable" else ["--mode", "plan"]
        argv = [bin_name, "--add-dir", ws_val, *(["--add-dir", os.fspath(att_dir)] if att_dir else []), *mode_args, "--disable-slash-commands", "--input-format", "stream-json", "--output-format", "stream-json", *model_args]
        if timeout_s:
            argv.extend(["--print-timeout", f"{max(15, int(timeout_s) - 5)}s"])
        if resume_session_id:
            argv.extend(["--conversation", resume_session_id])
        if workspace_mode == "none":
            allow_rules = ([f"read_file({os.fspath(att_dir)})"] if att_dir else []) + ["search_web(*)", "read_url_content(*)"] + (["mcp(sov-agile/*)"] if mcp_enabled else [])
            argv.extend(["--settings", json.dumps({"allowNonWorkspaceAccess": False, "toolPermission": "request-review", "permissions": {"allow": allow_rules, "deny": ["write_file(*)", "edit_file(*)", "command(*)"]}}, separators=(",", ":"))])
        elif workspace_mode == "read_only":
            allow_rules = ["read_file(*)", "list_dir(*)", "grep_search(*)", "find_by_name(*)", "command(*)", "search_web(*)", "read_url_content(*)", *(["mcp(sov-agile/*)"] if mcp_enabled else [])]
            argv.extend(["--settings", json.dumps({"permissions": {"allow": allow_rules, "deny": ["write_file(*)", "edit_file(*)"]}}, separators=(",", ":"))])
    elif name == "muse":
        img_args = [x for p, _ in (image_files or ()) for x in ("--image", os.fspath(p))]
        p_args = ["--prompt-json", prompt_json] if prompt_json else (["--prompt-file", os.fspath(prompt_file)] if prompt_file else [])
        ws_args = ["--workspace", os.fspath(workspace)] if workspace else []
        mode_tail = ["--disable-sandbox"] if workspace_mode == "writable" else (["--disable-write", "--disable-sandbox"] if workspace_mode == "read_only" else ["--disable-write", "--disable-shell"])
        argv = [bin_name, "exec", "--json", *model_args, *img_args, *p_args, *ws_args, "--approval-mode", "never", "--approval-judge", "off", "--user-input-auto-resolve", "--no-foreign-personal-context", *mode_tail, *(["--session-id", resume_session_id] if resume_session_id else [])]
    elif name == "cursor":
        ws_args = [*([ "--workspace", os.fspath(workspace)] if workspace else []), *(["--add-dir", os.fspath(att_dir)] if att_dir else [])]
        mode_tail = ["--force"] if workspace_mode == "writable" else ["--mode", "plan" if workspace_mode == "read_only" else "ask"]
        argv = [bin_name, "-p", "--output-format", "stream-json" if image_files else "json", "--trust", "--sandbox", "enabled", *model_args, *ws_args, *mode_tail, *(["--resume", resume_session_id] if resume_session_id else [])]
    elif name in ("grok", "grok-build"):
        allow_read = bool(prompt_json or image_files)
        ws_dir = os.fspath(workspace) if (workspace and (workspace_mode != "none" or prompt_json)) else (os.fspath(att_dir) if att_dir else "")
        ws_args = ["--cwd", ws_dir] if ws_dir else []
        if workspace_mode == "writable":
            perm = ["--permission-mode", "bypassPermissions", "--always-approve"]
        elif workspace_mode == "read_only":
            perm = ["--permission-mode", "bypassPermissions", "--always-approve", "--disallowed-tools", _GROK_RW_TOOLS]
        elif mcp_enabled:
            mcp_dis = f"{'list_dir,grep,write,search_replace,run_terminal_cmd,run_terminal_command' if allow_read else _GROK_ALL_LOCAL_TOOLS},{'Glob,Grep,Edit,Write,NotebookEdit,Bash' if allow_read else 'Read,Glob,Grep,Edit,Write,NotebookEdit,Bash'}"
            perm = ["--permission-mode", "bypassPermissions", "--always-approve", "--disallowed-tools", mcp_dis]
        else:
            tools_arg = f"read_file,{_GROK_RESEARCH_TOOLS}" if allow_read else _GROK_RESEARCH_TOOLS
            dis_tools = f"{'list_dir,grep,write,search_replace,run_terminal_cmd,run_terminal_command' if allow_read else _GROK_ALL_LOCAL_TOOLS},{_GROK_RESEARCH_DENY_EXTRA}"
            perm = ["--permission-mode", "dontAsk", "--tools", tools_arg, "--allow", "WebFetch(*)", "--disallowed-tools", dis_tools, "--no-memory", "--no-subagents"]
        p_args = ["--prompt-json", prompt_json] if prompt_json else (["--prompt-file", os.fspath(prompt_file)] if prompt_file else [])
        argv = [bin_name, "--output-format", "streaming-json", *model_args, *ws_args, *perm, *p_args, *(["--resume", resume_session_id] if resume_session_id else [])]
    else:  # claude
        has_mcp = bool(mcp_enabled or mcp_config_path)
        base = "Read,Edit,Write,Glob,Grep,Bash,WebSearch,WebFetch" if workspace_mode == "writable" else ("Read,Glob,Grep,Bash,WebSearch,WebFetch" if workspace_mode == "read_only" else "WebSearch,WebFetch")
        tools = f"{base},mcp__sov-agile__*" if has_mcp else base
        pmode = "bypassPermissions" if workspace_mode == "writable" else "dontAsk"
        argv = [bin_name, "-p", "--output-format", "stream-json", "--verbose", *(["--input-format", "stream-json"] if image_files else []), *(["--add-dir", os.fspath(workspace)] if workspace and workspace_mode != "none" else []), "--permission-mode", pmode, "--allowedTools", tools, "--mcp-config", mcp_config_path or '{"mcpServers":{}}', "--strict-mcp-config", *model_args, *(["--resume", resume_session_id] if resume_session_id else [])]

    if any(arg.split("=", 1)[0] in ("--continue", "--last") for arg in argv):
        raise ValueError("forbidden_flag")
    return argv


def _skip_answer_node(node: dict) -> bool:
    role = str(node.get("role") or "").lower()
    kind = str(node.get("type") or "").lower()
    blocked = ("user", "tool", "reasoning", "thinking")
    return kind == "error" or role in blocked or any(w in kind for w in blocked)


def _walk(value, depth: int = 0, *, answers_only: bool = True):
    if depth > _MAX_DEPTH:
        return
    if isinstance(value, dict):
        if answers_only and _skip_answer_node(value):
            return
        yield value
        for item in value.values():
            yield from _walk(item, depth + 1, answers_only=answers_only)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item, depth + 1, answers_only=answers_only)


def _valid_session(val) -> str | None:
    return val.strip() if isinstance(val, str) and SESSION_ID_RE.fullmatch(val.strip()) else None


def _session_value(node: dict) -> str | None:
    for key in _SESSION_KEYS:
        if found := _valid_session(node.get(key)):
            return found
    for key in ("session", "thread", "conversation"):
        if isinstance(val := node.get(key), dict) and (found := _valid_session(val.get("id"))):
            return found
    return None


def _response_text(value, depth: int = 0) -> str:
    if depth > _MAX_DEPTH:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "".join(_response_text(item, depth + 1) for item in value)
    if isinstance(value, dict) and not _skip_answer_node(value):
        for key in (*_ANSWER_KEYS, "message", "delta"):
            text = _response_text(value.get(key), depth + 1)
            if text.strip():
                return text
    return ""


def _parse_objects(text: str) -> list:
    try:
        if isinstance(parsed := json.loads(text), (dict, list)):
            return [parsed]
    except (ValueError, TypeError, RecursionError):
        pass
    objects = []
    for line in text.splitlines():
        if not (stripped := line.strip()):
            continue
        try:
            if isinstance(item := json.loads(stripped), (dict, list)):
                objects.append(item)
        except (ValueError, TypeError, RecursionError):
            continue
    return objects


def _extract_error(text: str) -> str:
    for obj in _parse_objects(text):
        for node in _walk(obj, answers_only=False):
            kind = str(node.get("type") or "").lower()
            if kind != "error" and not (kind == "result" and node.get("is_error") is True):
                continue
            for key in ("error", "message", "result"):
                msg = _response_text(node.get(key)).strip()
                if msg:
                    return msg[:2000]
            return json.dumps(node, ensure_ascii=False)[:2000]
    return ""


_JSON_OUTPUT_CLIENTS = frozenset({"codex", "claude", "cursor", "grok", "grok-build", "agy", "muse"})


def extract_session_and_answer(client: str, stdout: str) -> tuple[str | None, str]:
    text = stdout or ""
    if not text.strip():
        return (None, "")
    client = str(client or "").strip().lower()
    objects = _parse_objects(text)
    if not objects:
        return (None, "") if client in _JSON_OUTPUT_CLIENTS else (None, text.strip())
    session_id = provider_session_id = None
    answer = final_answer = agy_answer = ""
    codex_messages: list[str] = []
    grok_parts: list[str] = []
    grok_saw_tool = False
    grok_post_tool: list[str] = []
    agy_parts: list[str] = []
    muse_terminal: str | None = None

    for obj in objects:
        if isinstance(obj, dict) and str(obj.get("type") or "").lower() != "error":
            if client in ("grok", "grok-build"):
                gtype = str(obj.get("type") or "").lower()
                if "tool" in gtype:
                    grok_saw_tool = True
                    grok_post_tool.clear()
                if gtype == "text" and isinstance(obj.get("data"), str):
                    (grok_post_tool if grok_saw_tool else grok_parts).append(obj["data"])
                if gtype in ("end", "result"):
                    provider_session_id = _valid_session(obj.get("sessionId")) or provider_session_id
                    tail = _response_text(obj.get("result") or obj.get("response") or obj.get("text")).strip()
                    if tail and ((grok_saw_tool and not grok_post_tool) or (not grok_parts and not grok_post_tool)):
                        grok_post_tool.append(tail)
            elif client == "muse":
                stream, payload = obj.get("stream"), obj.get("payload")
                if isinstance(stream, dict) and stream.get("kind") == "session":
                    provider_session_id = _valid_session(stream.get("id")) or provider_session_id
                if obj.get("payload_type") == "run.terminal.completed" and isinstance(payload, dict) and isinstance(payload.get("text"), str):
                    muse_terminal = payload["text"].strip()
            elif client == "agy":
                obj_type = str(obj.get("type") or obj.get("event") or "").lower()
                if obj_type in ("init", "result"):
                    provider_session_id = _session_value(obj) or provider_session_id
                if obj_type == "result":
                    res = obj.get("result")
                    cand = _response_text(res.get("response") if isinstance(res, dict) else res) or _response_text(obj.get("response"))
                    if cand.strip():
                        agy_answer = cand.strip()
                if obj_type == "step_update":
                    agy_parts.extend(sub["text_delta"] for sub in _walk(obj) if isinstance(sub.get("text_delta"), str))
        for node in _walk(obj, answers_only=False):
            session_id = _session_value(node) or session_id
        for node in _walk(obj):
            kind, item = node.get("type"), node.get("item")
            if client == "codex" and kind == "item.completed" and isinstance(item, dict) and item.get("type") == "agent_message" and isinstance(item.get("text"), str) and item["text"].strip():
                codex_messages.append(item["text"].strip())
            if found := _response_text(node).strip():
                answer = found
                if kind in ("result", "final", "response.completed", "message.completed") or "response" in node or "result" in node or node.get("role") == "assistant":
                    final_answer = found

    session_id = provider_session_id or session_id
    if codex_messages:
        answer = "\n".join(codex_messages)
    elif grok_post_tool or grok_parts:
        answer = "".join(grok_post_tool or grok_parts).strip()
    elif muse_terminal is not None:
        answer = muse_terminal
    elif client == "agy" and (agy_answer or agy_parts):
        answer = agy_answer or "".join(agy_parts).strip()
    elif final_answer:
        answer = final_answer
    return (session_id, answer)


def _covers_all_lines(ranges: list[tuple[int, int]], total: int) -> bool:
    cur = 1
    for lo, hi in sorted(ranges):
        if lo > cur:
            return False
        cur = max(cur, hi + 1)
        if cur > total:
            return True
    return cur > total


def _note_tool_read(client: str, line: str, wanted: list[str], cwd: str, seen: set[str], *, prompt_path: str | None = None, prompt_ranges: list[tuple[int, int]] | None = None, prompt_lines: int = 0) -> None:
    if not wanted or not line.lstrip().startswith("{"):
        return
    try:
        obj = json.loads(line)
    except (ValueError, TypeError):
        return
    if not isinstance(obj, dict):
        return
    params: dict | None = None
    if client == "agy":
        su = obj.get("step_update")
        ti = su.get("tool_info") if (obj.get("event") == "step_update" and isinstance(su, dict) and su.get("step_type") == "tool" and su.get("state") == "DONE" and su.get("tool_name") in ("read_file", "view_file")) else None
        params = ti["parameters"] if (isinstance(ti, dict) and not ti.get("error") and isinstance(ti.get("parameters"), dict)) else None
    elif client == "cursor" and str(obj.get("type") or "").lower() == "tool_call" and str(obj.get("subtype") or "").lower() == "completed" and not obj.get("is_error") and not obj.get("error"):
        rtc = (obj.get("tool_call") or {}).get("readToolCall") if isinstance(obj.get("tool_call"), dict) else None
        params = rtc["args"] if (isinstance(rtc, dict) and not (isinstance(rtc.get("result"), dict) and rtc["result"].get("error")) and isinstance(rtc.get("args"), dict)) else None
    elif client in ("grok", "grok-build") and str(obj.get("type") or "").lower() == "tool_call_update" and str(obj.get("status") or "").lower() == "completed":
        locs = obj.get("locations")
        for loc in (locs if isinstance(locs, list) else ()):
            p = str(loc.get("path") or "") if isinstance(loc, dict) else ""
            if p and (norm_p := os.path.normpath(p if os.path.isabs(p) else os.path.join(cwd, p))) in wanted:
                seen.add(norm_p)
        return
    raw = str(params.get("AbsolutePath") or params.get("Path") or params.get("path") or "") if params else ""
    if not raw or not params or (norm := os.path.normpath(raw if os.path.isabs(raw) else os.path.join(cwd, raw))) not in wanted:
        return
    if norm == prompt_path and prompt_ranges is not None and ("StartLine" in params or "EndLine" in params):
        lo, hi = params.get("StartLine", 1), params.get("EndLine", prompt_lines)
        if type(lo) is int and type(hi) is int and hi >= lo:
            prompt_ranges.append((max(1, lo), hi))
            if _covers_all_lines(prompt_ranges, prompt_lines):
                seen.add(norm)
    else:
        seen.add(norm)


def execute_vendor_lane(lane, prompt: str, *, timeout_s: float = 60.0, resume_session_id: str | None = None, on_spawn=None, cwd=None, effort: str | None = None, writable_workspace: bool = False, workspace_mode: str | None = None, agile_mcp: dict | None = None, ro_bind_paths: tuple[str, ...] = (), trace_path: str | None = None, trace_meta: dict | None = None, attachments: tuple[tuple[str, bytes], ...] = ()) -> dict:
    client, model, binary = str(getattr(lane, "client", "")).strip().lower(), str(getattr(lane, "model", "") or ""), str(getattr(lane, "binary", "") or "")
    credential_env, lane_env, recorder, resources = getattr(lane, "credential_env", ()) or (), {}, None, ExitStack()
    required_reads, spilled_prompt_path, spilled_lines, prompt_ranges, seen_reads = [], None, 0, [], set()
    try:
        effective_mode = workspace_mode if workspace_mode is not None else ("writable" if writable_workspace else "none")
        for env_name, file_path in credential_env:
            lane_env[env_name] = read_secret_file(file_path)
        ro_gh_tok = "/etc/sovworks/github_token_council_ro"
        if effective_mode != "none" and not writable_workspace and os.path.isfile(ro_gh_tok) and os.access(ro_gh_tok, os.R_OK):
            lane_env["GH_TOKEN"] = read_secret_file(ro_gh_tok)
        if resume_session_id is not None:
            validate_session_id(resume_session_id)
        run_cwd = os.path.abspath(os.fspath(cwd)) if cwd is not None else resources.enter_context(tempfile.TemporaryDirectory(prefix="sov-agent-work-"))
        if client == "local":
            if writable_workspace or effective_mode != "none" or resume_session_id or agile_mcp:
                raise ValueError("local_lane_stateless_only")
            endpoint = str(getattr(lane, "endpoint", "") or "").strip()
            if not endpoint:
                raise ValueError("missing_local_endpoint")
            api_key = lane_env.get("LOCAL_API_KEY") or lane_env.get("OPENAI_API_KEY") or ""
            meta = {**dict(trace_meta or {}), "prompt": prompt, "writable_workspace": False}
            recorder = TraceRecorder(trace_path, call_id=str(meta.get("call_id") or ""), client=client, meta=meta, extra_secrets=(api_key,) if api_key else ())
            res = run_openai_http_adapter(endpoint, model, prompt, timeout_s=timeout_s, attachments=attachments, api_key=api_key)
            raw_err = str(res.get("error") or "")
            err = redact_log_text(raw_err.replace(api_key, "[REDACTED]") if api_key else raw_err)
            telemetry = recorder.finish(state=str(res.get("state") or "failed"), ok=bool(res.get("ok")), error=err)
            return {**telemetry, "ok": bool(res.get("ok")), "state": str(res.get("state") or "failed"), "answer": str(res.get("answer") or ""), "error": err, "session_id": None, "input_tokens": int(res.get("input_tokens") or 0), "output_tokens": int(res.get("output_tokens") or 0)}
        cap = CLIENT_CAPABILITIES.get(client, {})
        vmode = str(cap.get("vision_mode") or "none")
        att_dir: str | None = None
        image_files: list[tuple[str, str]] = []
        argv_images: list[tuple[str, str]] = []
        if attachments:
            if not cap.get("vision") or vmode == "none":
                raise ValueError("this lane can't take pictures")
            if (vmode == "cli_flag" and client in ("codex", "muse")) or (vmode == "tool_read" and client in ("agy", "cursor", "grok", "grok-build")):
                att_dir, image_files = materialize_attachments(attachments, resources)
                argv_images, required_reads = image_files, ([p for p, _ in image_files] if vmode == "tool_read" else [])
            elif vmode == "stream_json" and client == "claude":
                argv_images = [("", m) for m, _ in attachments]
            else:
                raise ValueError(f"unsupported_vision_mode:{client}:{vmode}")
        effective_prompt = (prompt + _ATT_PROMPT_HDR + "\n".join(p for p, _ in image_files)) if (image_files and vmode == "tool_read") else prompt
        if client == "agy" and len(effective_prompt) > AGY_STDIN_PROMPT_LIMIT:
            if att_dir is None:
                att_dir = resources.enter_context(tempfile.TemporaryDirectory(prefix="sov-att-"))
                os.chmod(att_dir, 0o700)
            spilled_prompt_path = os.path.join(att_dir, "prompt.txt")
            spilled_lines = max(1, len(effective_prompt.splitlines()))
            with os.fdopen(os.open(spilled_prompt_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
                fh.write(effective_prompt)
            print(f"[sov-agent] agy_prompt_file_spill chars={len(effective_prompt)} limit={AGY_STDIN_PROMPT_LIMIT}", file=sys.stderr, flush=True)
            required_reads.append(spilled_prompt_path)
            effective_prompt = f"Read the complete prompt in {spilled_prompt_path} with read_file and follow every instruction inside it verbatim." + (" Also read attached image file(s) with read_file:\n" + "\n".join(p for p, _ in image_files) if image_files else "")
        prompt_file = prompt_json = None
        if client in ("muse", "grok", "grok-build"):
            folder = resources.enter_context(tempfile.TemporaryDirectory(prefix="provider-prompt-"))
            prompt_file = os.path.join(folder, "prompt.txt")
            with os.fdopen(os.open(prompt_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
                fh.write(effective_prompt)
        mcp_prep = prepare_cli_mcp(client, agile_mcp, resources)
        mcp_secret_vals = tuple(v for k, v in mcp_prep["extra_env"].items() if any(tok in k.upper() for tok in ("TOKEN", "SECRET", "KEY", "PASS", "AUTH")))
        cred_secrets = (*lane_env.values(), *mcp_secret_vals)
        lane_env.update(mcp_prep["extra_env"])
        meta = {**dict(trace_meta or {}), "prompt": (trace_meta or {}).get("prompt", prompt), "writable_workspace": (trace_meta or {}).get("writable_workspace", writable_workspace)}
        recorder = TraceRecorder(trace_path, call_id=str(meta.get("call_id") or ""), client=client, meta=meta, extra_secrets=cred_secrets)
        argv = build_vendor_argv(client, model, binary=binary, resume_session_id=resume_session_id, effort=effort or "medium", prompt_file=prompt_file, workspace=run_cwd, timeout_s=timeout_s, workspace_mode=effective_mode, mcp_url=mcp_prep["mcp_url"], mcp_config_path=mcp_prep["mcp_config_path"], mcp_enabled=mcp_prep["mcp_enabled"], image_files=argv_images, prompt_json=prompt_json, att_dir=att_dir)
        guard_env = {**({"GIT_TERMINAL_PROMPT": "0"} if not writable_workspace and client in ("grok", "grok-build") else {}), **({"GROK_SANDBOX": "read-only"} if effective_mode == "none" and not writable_workspace and client in ("grok", "grok-build") else {})}
        extra_binds = (*mcp_prep["extra_ro_binds"], *([(att_dir, att_dir)] if att_dir else []))
        skip_v = frozenset({"settings.json"}) if (client == "agy" and effective_mode == "none") else frozenset()
        argv, sub_env = _sandbox_argv(argv, client, resources, run_cwd, prompt_file, writable_cwd=writable_workspace, extra_env=guard_env, credential_env=lane_env, ro_bind_paths=ro_bind_paths, extra_ro_binds=extra_binds, home_ro_binds=mcp_prep["home_ro_binds"], skip_vendor_files=skip_v)
        if client == "agy":
            stdin_prompt = json.dumps({"event": "user", "message": {"role": "user", "content": [{"type": "text", "text": effective_prompt}]}}, ensure_ascii=False) + "\n"
        elif client == "claude" and attachments:
            blocks = [{"type": "text", "text": prompt}, *[{"type": "image", "source": {"type": "base64", "media_type": m, "data": base64.b64encode(d).decode("ascii")}} for m, d in attachments]]
            stdin_prompt = json.dumps({"type": "user", "message": {"role": "user", "content": blocks}}, ensure_ascii=False) + "\n"
        elif client in ("codex", "claude", "cursor"):
            stdin_prompt = effective_prompt
        else:
            stdin_prompt = ""

        note_cwd = att_dir if (client in ("grok", "grok-build") and effective_mode == "none" and not prompt_json and att_dir) else run_cwd

        def _on_line(line: str) -> None:
            recorder.record_line(line)
            _note_tool_read(client, line, required_reads, note_cwd, seen_reads, prompt_path=spilled_prompt_path, prompt_ranges=prompt_ranges, prompt_lines=spilled_lines)

        result = run_subprocess_adapter(argv, stdin_prompt, timeout_s=timeout_s, on_spawn=on_spawn, on_stdout_line=_on_line, cwd=run_cwd, extra_env=sub_env, exact_env=True)
    except Exception as exc:  # noqa: BLE001
        err = str(exc).strip() or type(exc).__name__
        for secret in lane_env.values():
            err = err.replace(secret, "[REDACTED]")
        redacted = redact_log_text(err)
        telemetry = recorder.finish(state="failed", ok=False, error=redacted) if recorder is not None else {}
        return {"ok": False, "state": "failed", "answer": "", "error": redacted, "session_id": None, **telemetry}
    finally:
        resources.close()

    raw_output = str(result.get("answer") or "")
    if client == "agy" and any("[agy] print timeout after" in str(result.get(k) or "") for k in ("answer", "stderr", "error")):
        telemetry = recorder.finish(state="failed", ok=False, error="agy_print_timeout") if recorder is not None else {}
        return {"ok": False, "state": "failed", "answer": "", "error": "agy_print_timeout", "session_id": None, **telemetry}
    term = recorder.terminal_result if (client in ("claude", "cursor") and recorder is not None) else None
    if term is not None:
        session_id = _valid_session(term.get("session_id"))
        answer = str(term.get("result") or "").encode("utf-8", "replace").decode("utf-8").strip()
        subtype = str(term.get("subtype") or "")
        bad_sub = bool(subtype and subtype != "success")
        err_txt = _extract_error(raw_output)
        low_ans = (answer + " " + err_txt).lower()
        cursor_bad = client == "cursor" and (term.get("is_error") or bad_sub)
        if cursor_bad and any(m in low_ans for m in _CURSOR_LIMIT_MARKERS):
            structured_err = f"cursor_limit_exhausted: {(answer or err_txt)[:200]}"
        elif cursor_bad and any(m in low_ans for m in _CURSOR_AUTH_MARKERS):
            structured_err = f"cursor_login_expired: {(answer or err_txt)[:200]}"
        elif term.get("is_error") or bad_sub or not answer:
            structured_err = err_txt or answer or (f"{client}_{subtype}" if bad_sub else f"{client}_empty_result")
        else:
            structured_err = ""
    else:
        session_id, answer = extract_session_and_answer(client, raw_output)
        answer = answer.encode("utf-8", "replace").decode("utf-8")
        err_from_json = _extract_error(raw_output)
        if client in _JSON_OUTPUT_CLIENTS and not answer.strip() and raw_output.strip() and not _parse_objects(raw_output):
            structured_err = f"{client}_non_json_output: {raw_output.strip()[:200]}"
        elif err_from_json:
            structured_err = err_from_json
        elif client in ("grok", "grok-build") and recorder is not None and recorder.grok_refused_tools:
            structured_err = "grok_tool_refused:" + ",".join(dict.fromkeys(recorder.grok_refused_tools))
        elif client == "agy" and recorder is not None and result.get("ok") and (not answer.strip() or (recorder.agy_saw_empty_result and recorder.agy_last_error)):
            structured_err = recorder.agy_empty_detail()
        elif client in _JSON_OUTPUT_CLIENTS and not answer.strip() and result.get("ok"):
            structured_err = f"{client}_empty_output"
        else:
            structured_err = ""
        if not structured_err and client == "cursor" and not result.get("ok"):
            raw_err = (str(result.get("error") or "") + " " + str(result.get("stderr") or "") + " " + _extract_error(raw_output)).strip()
            low_raw = raw_err.lower()
            if any(m in low_raw for m in _CURSOR_LIMIT_MARKERS):
                structured_err = f"cursor_limit_exhausted: {raw_err[:200]}"
            elif any(m in low_raw for m in _CURSOR_AUTH_MARKERS):
                structured_err = f"cursor_login_expired: {raw_err[:200]}"
    ok = bool(result.get("ok"))
    state = str(result.get("state") or ("done" if ok else "failed"))
    error = str(result.get("error") or "").encode("utf-8", "replace").decode("utf-8")
    out_trunc = bool(result.get("stdout_truncated") or error == "output_truncated")
    err_trunc = bool(result.get("stderr_truncated"))
    cap_b = int(result.get("max_stdout_bytes") or (resolve_byte_limit("max_stdout_bytes", "SOV_AGENT_MAX_STDOUT_BYTES") if out_trunc else LIMIT_SPECS["max_stdout_bytes"]["default"]))
    trunc_meta = {"stdout_truncated": out_trunc, "stderr_truncated": err_trunc, "max_stdout_bytes": cap_b}
    if error == "output_truncated":
        if term is not None and not structured_err and answer and result.get("returncode") == 0:
            ok, state, error = True, "done", ""
        elif structured_err:
            ok, state, answer, error = False, "failed", "", structured_err
        elif client in ("claude", "cursor") and term is None:
            ok, state, answer, error = False, "failed", "", "stdout_truncated_no_result"
    if ok and not structured_err and required_reads:
        missing = [p for p in required_reads if p not in seen_reads]
        if missing:
            structured_err = "prompt_file_not_read" if missing == [spilled_prompt_path] else "picture_not_read"
    if ok and structured_err:
        ok, state, answer, error = False, "failed", "", structured_err
    if ok and state == "done":
        if out_trunc:
            answer = f"{answer}\n\n[stdout_truncated: captured stdout hit max_stdout_bytes={cap_b}]"
        telemetry = recorder.finish(state="done", ok=True) if recorder is not None else {}
        return {"ok": True, "state": "done", "answer": answer, "error": "", "session_id": session_id, **trunc_meta, **telemetry}
    if structured_err and (not error.strip() or error.lstrip().startswith("WARNING:")):
        error = structured_err
    if not error.strip():
        fallback = structured_err or ("" if client in ("claude", "cursor") else (answer.strip() or raw_output.strip()))
        error = fallback[:2000] or f"cli_failed_rc_{result.get('returncode')}"
    redacted_err = redact_log_text(error)
    telemetry = recorder.finish(state=state, ok=False, error=redacted_err) if recorder is not None else {}
    return {"ok": False, "state": state, "answer": "", "error": redacted_err, "session_id": session_id, **trunc_meta, **telemetry}
