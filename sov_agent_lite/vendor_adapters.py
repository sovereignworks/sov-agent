"""Provider CLI adapters with canonical client->family mapping and full agentic workspace modes."""
from __future__ import annotations

import json
import os
import re
import tempfile
from contextlib import ExitStack

from .adapters import run_openai_http_adapter, run_subprocess_adapter
from .mcp_inject import prepare_cli_mcp
from .privacy import materialize_attachments, read_secret_file, redact_log_text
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
_GROK_ALL_LOCAL_TOOLS = "read_file,list_dir,grep_search,write_file,search_replace,run_terminal_cmd,run_terminal_command"
VISION_CLIENTS = frozenset({"codex", "grok", "grok-build", "local"})
CLIENT_FAMILY: dict[str, str] = {"codex": "openai", "claude": "anthropic", "agy": "google", "grok": "xai", "grok-build": "xai", "cursor": "cursor", "muse": "meta", "local": "local", "openrouter": "openrouter"}
_OPENROUTER_FAMILY_PREFIXES: dict[str, str] = {
    "deepseek": "deepseek", "qwen": "qwen", "moonshotai": "moonshot", "z-ai": "zhipu",
    "thudm": "zhipu", "minimax": "minimax", "01-ai": "yi", "openai": "openai",
    "anthropic": "anthropic", "google": "google", "x-ai": "xai", "meta-llama": "meta", "mistralai": "mistral",
}
VENDOR_SPECS: dict[str, dict[str, str]] = {k: {"binary": PINNED_CURSOR_BINARY if k == "cursor" else k, "family": v} for k, v in CLIENT_FAMILY.items()}


def canonical_family(client: str, model: str = "") -> str:
    name = str(client or "").strip().lower()
    if name not in CLIENT_FAMILY:
        raise ValueError(f"unknown_vendor_client:{name}")
    if name == "cursor" and str(model or "").strip().lower().startswith("grok-"):
        return "xai"
    if name == "openrouter":
        prefix = str(model or "").strip().lower().split("/", 1)[0]
        return _OPENROUTER_FAMILY_PREFIXES.get(prefix, "openrouter")
    return CLIENT_FAMILY[name]


def validate_session_id(session_id: str) -> str:
    if not isinstance(session_id, str) or not SESSION_ID_RE.fullmatch(session_id):
        raise ValueError("invalid_session_id")
    return session_id


def build_vendor_argv(
    client: str, model: str, *, binary: str = "", resume_session_id: str | None = None,
    effort: str = "medium", prompt_file: str | None = None, workspace: str | None = None,
    timeout_s: float | None = None, workspace_mode: str = "none", mcp_url: str | None = None,
    mcp_config_path: str | None = None, mcp_enabled: bool = False,
    image_files: list[tuple[str, str]] | None = None, prompt_json: str | None = None,
) -> list[str]:
    name = str(client or "").strip().lower()
    if name in ("local", "openrouter"):
        raise ValueError(f"{name}_lane_uses_http_adapter")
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
        effort_args = []
        if effort and effort != "medium":
            if effort not in ("low", "medium", "high", "xhigh"):
                raise ValueError("invalid_effort")
            effort_args = ["-c", f"model_reasoning_effort={effort}"]
        ws_args = ["-C", os.fspath(workspace)] if workspace and workspace_mode != "none" else []
        sandbox_args = (
            ["--dangerously-bypass-approvals-and-sandbox"]
            if workspace_mode in ("writable", "read_only")
            else ["--sandbox", "read-only"]
        )
        mcp_args = (
            ["-c", f'mcp_servers.sov_agile.url="{mcp_url}"', "-c", 'mcp_servers.sov_agile.bearer_token_env_var="SOV_AGILE_MCP_TOKEN"']
            if mcp_url
            else []
        )
        img_args = [x for p, _ in (image_files or ()) for x in ("-i", os.fspath(p))]
        if resume_session_id:
            argv = [bin_name, "exec", "resume", "--json", "--skip-git-repo-check", *ws_args, *sandbox_args, *effort_args, *mcp_args, *model_args, *img_args, resume_session_id, "-"]
        else:
            argv = [bin_name, "exec", "--json", "--color", "never", "--skip-git-repo-check", *ws_args, *sandbox_args, *effort_args, *mcp_args, *model_args, *img_args, "-"]
    elif name == "agy":
        ws_val = os.fspath(workspace) if workspace else "."
        if workspace_mode == "writable":
            argv = [bin_name, "--add-dir", ws_val, "--mode", "auto", "--dangerously-skip-permissions", "--disable-slash-commands", "--input-format", "stream-json", "--output-format", "stream-json", *model_args]
        else:
            argv = [bin_name, "--add-dir", ws_val, "--mode", "plan", "--disable-slash-commands", "--input-format", "stream-json", "--output-format", "stream-json", *model_args]
        if timeout_s:
            argv.extend(["--print-timeout", f"{max(15, int(timeout_s) - 5)}s"])
        if resume_session_id:
            argv.extend(["--conversation", resume_session_id])
        if workspace_mode == "none":
            allow_rules = ["search_web(*)", "read_url_content(*)"]
            if mcp_enabled:
                allow_rules.append("mcp(sov-agile/*)")
            argv.extend(["--settings", json.dumps({"permissions": {"allow": allow_rules, "deny": ["write_file(*)", "edit_file(*)", "command(*)"]}}, separators=(",", ":"))])
        elif workspace_mode == "read_only":
            allow_rules = ["read_file(*)", "list_dir(*)", "grep_search(*)", "find_by_name(*)", "command(*)", "search_web(*)", "read_url_content(*)"]
            if mcp_enabled:
                allow_rules.append("mcp(sov-agile/*)")
            argv.extend(["--settings", json.dumps({"permissions": {"allow": allow_rules, "deny": ["write_file(*)", "edit_file(*)"]}}, separators=(",", ":"))])
    elif name == "muse":
        argv = [bin_name, "exec", "--json", *model_args]
        if prompt_json:
            argv.extend(["--prompt-json", prompt_json])
        elif prompt_file:
            argv.extend(["--prompt-file", os.fspath(prompt_file)])
        if workspace:
            argv.extend(["--workspace", os.fspath(workspace)])
        common = ["--approval-mode", "never", "--approval-judge", "off", "--user-input-auto-resolve", "--no-foreign-personal-context"]
        if workspace_mode == "writable":
            argv.extend([*common, "--disable-sandbox"])
        elif workspace_mode == "read_only":
            argv.extend([*common, "--disable-write", "--disable-sandbox"])
        else:
            argv.extend([*common, "--disable-write", "--disable-shell"])
        if resume_session_id:
            argv.extend(["--session-id", resume_session_id])
    elif name == "cursor":
        argv = [bin_name, "-p", "--output-format", "json", "--trust", "--sandbox", "enabled", *model_args]
        if workspace:
            argv.extend(["--workspace", os.fspath(workspace)])
        argv.extend(["--force"] if workspace_mode == "writable" else ["--mode", "plan" if workspace_mode == "read_only" else "ask"])
        if resume_session_id:
            argv.extend(["--resume", resume_session_id])
    elif name in ("grok", "grok-build"):
        argv = [bin_name, "--output-format", "streaming-json", *model_args]
        if workspace and (workspace_mode != "none" or prompt_json):
            argv.extend(["--cwd", os.fspath(workspace)])
        if workspace_mode == "writable":
            argv.extend(["--permission-mode", "bypassPermissions", "--always-approve"])
        elif workspace_mode == "read_only":
            argv.extend(["--permission-mode", "bypassPermissions", "--always-approve", "--disallowed-tools", _GROK_RW_TOOLS])
        elif mcp_enabled:
            argv.extend(["--permission-mode", "bypassPermissions", "--always-approve", "--disallowed-tools", f"{_GROK_ALL_LOCAL_TOOLS},Read,Glob,Grep,Edit,Write,NotebookEdit,Bash"])
        elif workspace_mode == "none":
            dis = "list_dir,grep_search,write_file,search_replace,run_terminal_cmd,run_terminal_command" if prompt_json else _GROK_ALL_LOCAL_TOOLS
            argv.extend(["--permission-mode", "dontAsk", "--disallowed-tools", dis, "--no-memory", "--no-subagents"])
        if prompt_json:
            argv.extend(["--prompt-json", prompt_json])
        elif prompt_file:
            argv.extend(["--prompt-file", os.fspath(prompt_file)])
        if resume_session_id:
            argv.extend(["--resume", resume_session_id])
    else:  # claude
        argv = [bin_name, "-p", "--output-format", "stream-json", "--verbose"]
        if workspace and workspace_mode != "none":
            argv.extend(["--add-dir", os.fspath(workspace)])
        has_mcp = bool(mcp_enabled or mcp_config_path)
        if workspace_mode == "writable":
            tools = "Read,Edit,Write,Glob,Grep,Bash,WebSearch,WebFetch,mcp__sov-agile__*" if has_mcp else "Read,Edit,Write,Glob,Grep,Bash,WebSearch,WebFetch"
            argv.extend(["--permission-mode", "bypassPermissions", "--allowedTools", tools])
        elif workspace_mode == "read_only":
            tools = "Read,Glob,Grep,Bash,WebSearch,WebFetch,mcp__sov-agile__*" if has_mcp else "Read,Glob,Grep,Bash,WebSearch,WebFetch"
            argv.extend(["--permission-mode", "dontAsk", "--allowedTools", tools])
        else:
            tools = "WebSearch,WebFetch,mcp__sov-agile__*" if has_mcp else "WebSearch,WebFetch"
            argv.extend(["--permission-mode", "dontAsk", "--allowedTools", tools])
        if mcp_config_path:
            argv.extend(["--mcp-config", mcp_config_path, "--strict-mcp-config"])
        argv.extend(model_args)
        if resume_session_id:
            argv.extend(["--resume", resume_session_id])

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


def extract_session_and_answer(client: str, stdout: str) -> tuple[str | None, str]:
    text = stdout or ""
    if not text.strip():
        return (None, "")
    objects = _parse_objects(text)
    if not objects:
        return (None, text.strip())
    client = str(client or "").strip().lower()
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
                stream = obj.get("stream")
                if isinstance(stream, dict) and stream.get("kind") == "session":
                    provider_session_id = _valid_session(stream.get("id")) or provider_session_id
                payload = obj.get("payload")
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
                    for sub in _walk(obj):
                        if isinstance(sub.get("text_delta"), str):
                            agy_parts.append(sub["text_delta"])
        for node in _walk(obj, answers_only=False):
            session_id = _session_value(node) or session_id
        for node in _walk(obj):
            kind = node.get("type")
            item = node.get("item")
            if (
                client == "codex"
                and kind == "item.completed"
                and isinstance(item, dict)
                and item.get("type") == "agent_message"
                and isinstance(item.get("text"), str)
                and item["text"].strip()
            ):
                codex_messages.append(item["text"].strip())
            found = _response_text(node).strip()
            if found:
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


def _resolve_http_lane_auth(client: str, lane, lane_env: dict[str, str], paid_provider_routing: dict | None) -> tuple[str, str, dict | None]:
    endpoint = str(getattr(lane, "endpoint", "") or "").strip()
    if not endpoint:
        raise ValueError(f"missing_{client}_endpoint")
    if client == "openrouter":
        api_key = str(lane_env.get("OPENROUTER_API_KEY") or "").strip()
        if not api_key:
            raise ValueError("missing_openrouter_api_key")
        if not isinstance(paid_provider_routing, dict) or not paid_provider_routing.get("only"):
            raise ValueError("missing_openrouter_provider_routing")
        return endpoint, api_key, {"usage": {"include": True}, "provider": dict(paid_provider_routing)}
    return endpoint, lane_env.get("LOCAL_API_KEY") or lane_env.get("OPENAI_API_KEY") or "", None


def _http_extra_meta(res: dict) -> dict:
    extra: dict = {}
    if isinstance(res.get("model"), str) and res["model"].strip():
        extra["model"] = res["model"]
    if isinstance(res.get("provider"), str) and res["provider"].strip():
        extra["provider"] = res["provider"]
    if not isinstance(res.get("cost_usd"), bool) and isinstance(res.get("cost_usd"), (int, float)):
        extra["cost_usd"] = float(res["cost_usd"])
    if res.get("timed_out"):
        extra["timed_out"] = True
    return extra


def _check_provider_match(client: str, res: dict, paid_provider_routing: dict | None) -> tuple[bool, str, str]:
    ok = bool(res.get("ok"))
    state = str(res.get("state") or "failed")
    err = str(res.get("error") or "")
    if client == "openrouter" and ok and isinstance(paid_provider_routing, dict):
        allowed = {str(p).strip().lower() for p in (paid_provider_routing.get("only") or ())}
        actual = str(res.get("provider") or "").strip()
        if actual and actual.lower() not in allowed:
            return False, "failed", f"openrouter_provider_mismatch:{actual}"
    return ok, state, err


def _execute_http_lane(
    client: str, lane, model: str, prompt: str, *, timeout_s: float, attachments, lane_env: dict[str, str],
    writable_workspace: bool, effective_mode: str, resume_session_id: str | None, agile_mcp: dict | None,
    trace_path: str | None, trace_meta: dict | None, paid_provider_routing: dict | None = None,
) -> dict:
    if writable_workspace or effective_mode != "none" or resume_session_id or agile_mcp:
        raise ValueError(f"{client}_lane_stateless_only")
    endpoint, api_key, extra_body = _resolve_http_lane_auth(client, lane, lane_env, paid_provider_routing)
    meta = {**dict(trace_meta or {}), "prompt": prompt, "writable_workspace": False}
    recorder = TraceRecorder(trace_path, call_id=str(meta.get("call_id") or ""), client=client, meta=meta, extra_secrets=(api_key,) if api_key else ())
    res = run_openai_http_adapter(endpoint, model, prompt, timeout_s=timeout_s, attachments=attachments, api_key=api_key, extra_body=extra_body)
    ok, state, raw_err = _check_provider_match(client, res, paid_provider_routing)
    err = redact_log_text(raw_err.replace(api_key, "[REDACTED]") if api_key else raw_err)
    telemetry = recorder.finish(state=state, ok=ok, error=err)
    return {
        **telemetry, **_http_extra_meta(res), "ok": ok, "state": state,
        "answer": str(res.get("answer") or "") if ok else "", "error": err, "session_id": None,
        "input_tokens": int(res.get("input_tokens") or 0), "output_tokens": int(res.get("output_tokens") or 0),
    }


def execute_vendor_lane(
    lane, prompt: str, *, timeout_s: float = 60.0, resume_session_id: str | None = None,
    on_spawn=None, cwd=None, effort: str | None = None, writable_workspace: bool = False,
    workspace_mode: str | None = None, agile_mcp: dict | None = None,
    ro_bind_paths: tuple[str, ...] = (), trace_path: str | None = None, trace_meta: dict | None = None,
    attachments: tuple[tuple[str, bytes], ...] = (), paid_provider_routing: dict | None = None,
) -> dict:
    client = str(getattr(lane, "client", "")).strip().lower()
    model = str(getattr(lane, "model", "") or "")
    binary = str(getattr(lane, "binary", "") or "")
    credential_env = getattr(lane, "credential_env", ()) or ()
    lane_env: dict[str, str] = {}
    recorder: TraceRecorder | None = None
    resources = ExitStack()
    try:
        for env_name, file_path in credential_env:
            lane_env[env_name] = read_secret_file(file_path)
        ro_gh_tok = "/etc/sovworks/github_token_council_ro"
        if client not in ("local", "openrouter") and not writable_workspace and os.path.isfile(ro_gh_tok) and os.access(ro_gh_tok, os.R_OK):
            lane_env["GH_TOKEN"] = read_secret_file(ro_gh_tok)
        if resume_session_id is not None:
            validate_session_id(resume_session_id)
        effective_mode = workspace_mode if workspace_mode is not None else ("writable" if writable_workspace else "none")
        if client in ("local", "openrouter"):
            return _execute_http_lane(
                client, lane, model, prompt, timeout_s=timeout_s, attachments=attachments, lane_env=lane_env,
                writable_workspace=writable_workspace, effective_mode=effective_mode,
                resume_session_id=resume_session_id, agile_mcp=agile_mcp, trace_path=trace_path,
                trace_meta=trace_meta, paid_provider_routing=paid_provider_routing,
            )
        run_cwd = os.path.abspath(os.fspath(cwd)) if cwd is not None else resources.enter_context(tempfile.TemporaryDirectory(prefix="sov-agent-work-"))
        att_dir, image_files = materialize_attachments(attachments, resources) if attachments else (None, [])
        if image_files and client not in VISION_CLIENTS:
            raise ValueError(f"attachments_unsupported_for_client:{client}")
        prompt_file = prompt_json = None
        if client in ("grok", "grok-build") and image_files:
            if effective_mode == "none" and att_dir:
                run_cwd = att_dir
            blocks = [{"type": "text", "text": prompt}, *[{"type": "resource_link", "uri": f"file://{p}", "name": os.path.basename(p), "mimeType": m} for p, m in image_files]]
            prompt_json = json.dumps(blocks, ensure_ascii=False, separators=(",", ":"))
            if len(prompt_json.encode("utf-8")) > 100_000:
                raise ValueError("prompt_too_large_for_grok_attachments")
        elif client in ("muse", "grok", "grok-build"):
            folder = resources.enter_context(tempfile.TemporaryDirectory(prefix="provider-prompt-"))
            prompt_file = os.path.join(folder, "prompt.txt")
            with os.fdopen(os.open(prompt_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
                fh.write(prompt)
        mcp_prep = prepare_cli_mcp(client, agile_mcp, resources)
        mcp_secret_vals = tuple(v for k, v in mcp_prep["extra_env"].items() if any(tok in k.upper() for tok in ("TOKEN", "SECRET", "KEY", "PASS", "AUTH")))
        cred_secrets = (*lane_env.values(), *mcp_secret_vals)
        lane_env.update(mcp_prep["extra_env"])
        meta = dict(trace_meta or {})
        meta.setdefault("prompt", prompt)
        meta.setdefault("writable_workspace", writable_workspace)
        recorder = TraceRecorder(trace_path, call_id=str(meta.get("call_id") or ""), client=client, meta=meta, extra_secrets=cred_secrets)
        argv = build_vendor_argv(
            client, model, binary=binary, resume_session_id=resume_session_id,
            effort=effort or "medium", prompt_file=prompt_file, workspace=run_cwd,
            timeout_s=timeout_s, workspace_mode=effective_mode, mcp_url=mcp_prep["mcp_url"],
            mcp_config_path=mcp_prep["mcp_config_path"], mcp_enabled=mcp_prep["mcp_enabled"],
            image_files=image_files, prompt_json=prompt_json,
        )
        guard_env = {"GIT_TERMINAL_PROMPT": "0"} if not writable_workspace and client in ("grok", "grok-build") else {}
        if effective_mode == "none" and not writable_workspace and client in ("grok", "grok-build"):
            guard_env["GROK_SANDBOX"] = "read-only"
        extra_binds = (*mcp_prep["extra_ro_binds"], *([(att_dir, att_dir)] if att_dir else []))
        argv, sub_env = _sandbox_argv(
            argv, client, resources, run_cwd, prompt_file, writable_cwd=writable_workspace,
            extra_env=guard_env, credential_env=lane_env, ro_bind_paths=ro_bind_paths,
            extra_ro_binds=extra_binds, home_ro_binds=mcp_prep["home_ro_binds"],
        )
        if client == "agy":
            stdin_prompt = json.dumps({"event": "user", "message": {"role": "user", "content": [{"type": "text", "text": prompt}]}}, ensure_ascii=False) + "\n"
        elif client in ("codex", "claude", "cursor"):
            stdin_prompt = prompt
        else:
            stdin_prompt = ""
        result = run_subprocess_adapter(argv, stdin_prompt, timeout_s=timeout_s, on_spawn=on_spawn, on_stdout_line=recorder.record_line, cwd=run_cwd, extra_env=sub_env, exact_env=True)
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
        structured_err = _extract_error(raw_output) if not answer.strip() else ""
        if not structured_err and client in ("grok", "grok-build") and recorder is not None and recorder.grok_refused_tools:
            structured_err = "grok_tool_refused:" + ",".join(dict.fromkeys(recorder.grok_refused_tools))
        if not structured_err and client == "cursor" and not result.get("ok"):
            raw_err = (str(result.get("error") or "") + " " + raw_output).strip()
            low_raw = raw_err.lower()
            if any(m in low_raw for m in _CURSOR_LIMIT_MARKERS):
                structured_err = f"cursor_limit_exhausted: {raw_err[:200]}"
            elif any(m in low_raw for m in _CURSOR_AUTH_MARKERS):
                structured_err = f"cursor_login_expired: {raw_err[:200]}"
    ok = bool(result.get("ok"))
    state = str(result.get("state") or ("done" if ok else "failed"))
    error = str(result.get("error") or "").encode("utf-8", "replace").decode("utf-8")
    if error == "output_truncated":
        if term is not None and not structured_err and answer and result.get("returncode") == 0:
            ok, state, error = True, "done", ""
        elif structured_err:
            ok, state, answer, error = False, "failed", "", structured_err
        elif client in ("claude", "cursor") and term is None:
            ok, state, answer, error = False, "failed", "", "stdout_truncated_no_result"
    if ok and structured_err:
        ok, state, answer, error = False, "failed", "", structured_err
    if ok and state == "done":
        telemetry = recorder.finish(state="done", ok=True) if recorder is not None else {}
        return {"ok": True, "state": "done", "answer": answer, "error": "", "session_id": session_id, **telemetry}
    if structured_err and (not error.strip() or error.lstrip().startswith("WARNING:")):
        error = structured_err
    if not error.strip():
        fallback = structured_err or ("" if client in ("claude", "cursor") else (answer.strip() or raw_output.strip()))
        error = fallback[:2000] or f"cli_failed_rc_{result.get('returncode')}"
    redacted_err = redact_log_text(error)
    telemetry = recorder.finish(state=state, ok=False, error=redacted_err) if recorder is not None else {}
    return {"ok": False, "state": state, "answer": "", "error": redacted_err, "session_id": session_id, **telemetry}
