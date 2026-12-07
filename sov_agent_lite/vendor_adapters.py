"""Adapters matching the supplied installed provider CLI contracts."""
from __future__ import annotations

import json
import math
import os
import re
import shutil
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from .adapters import run_local_http_adapter, run_subprocess_adapter
from .autopsy import classify_failure
from .mcp_inject import prepare_cli_mcp
from .privacy import is_verified_loopback_url, redact_log_text, redact_text
from .vendor_sandbox import VENDOR_LOGIN_DIRS, _sandbox_argv

SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]{7,127}$")
_SESSION_RE = SESSION_ID_RE
_SESSION_KEYS = ("session_id", "thread_id", "conversation_id", "sessionId", "sessionID", "threadId", "conversationId")
_ANSWER_KEYS = ("answer", "response", "result", "text", "content")
_MAX_DEPTH = 16

VENDOR_SPECS = {
    "codex": {"binary": "codex", "kind": "cli"},
    "muse": {"binary": "muse", "kind": "cli"},
    "agy": {"binary": "agy", "kind": "cli"},
    "grok": {"binary": "grok", "kind": "cli"},
    "grok-build": {"binary": "grok-build", "kind": "cli"},
    "opencode": {"binary": "opencode", "kind": "cli"},
    "claude": {"binary": "claude", "kind": "cli"},
    "local": {"binary": "", "kind": "http"},
}


def validate_session_id(session_id: str) -> str:
    if not isinstance(session_id, str) or not SESSION_ID_RE.fullmatch(session_id):
        raise ValueError("invalid_session_id")
    return session_id


def build_vendor_argv(client: str, model: str, *, binary: str = "", resume_session_id: str | None = None, effort: str = "medium", prompt: str | None = None, prompt_file: str | None = None, workspace: str | None = None, timeout_s: float | None = None, workspace_mode: str = "none", mcp_url: str | None = None, mcp_config_path: str | None = None, mcp_enabled: bool = False) -> list[str]:
    name = str(client or "").strip().lower()
    spec = VENDOR_SPECS.get(name)
    if spec is None:
        raise ValueError(f"unknown vendor client: {name}")
    if resume_session_id is not None:
        validate_session_id(resume_session_id)
    if any(re.search(r"(?:^|\s)--(?:continue|last)(?:=|\s|$)", str(value)) for value in (binary, model)):
        raise ValueError("forbidden_flag")
    if spec["kind"] == "http":
        return []
    bin_name = binary or spec["binary"]
    model_args = ["--model", model] if model else []
    if workspace_mode not in ("none", "read_only", "writable"):
        raise ValueError("invalid_workspace_mode")
    if name == "codex":
        effort_args = []
        if effort and effort != "medium":
            if effort not in ("low", "medium", "high", "xhigh"):
                raise ValueError("invalid_effort")
            effort_args = ["-c", f"model_reasoning_effort={effort}"]
        ws_args = ["-C", os.fspath(workspace)] if workspace and workspace_mode != "none" else []
        sandbox_args = (
            ["--dangerously-bypass-approvals-and-sandbox"]
            if workspace_mode == "writable"
            else ["--sandbox", "read-only"]
        )
        mcp_args = (
            ["-c", f'mcp_servers.sov_agile.url="{mcp_url}"', "-c", 'mcp_servers.sov_agile.bearer_token_env_var="SOV_AGILE_MCP_TOKEN"']
            if mcp_url
            else []
        )
        if resume_session_id:
            argv = [bin_name, "exec", "resume", "--json", "--skip-git-repo-check"] + ws_args + sandbox_args + effort_args + mcp_args + model_args + [resume_session_id, "-"]
        else:
            argv = [bin_name, "exec", "--json", "--color", "never", "--skip-git-repo-check"] + ws_args + sandbox_args + effort_args + mcp_args + model_args + ["-"]
    elif name == "agy":
        workspace_value = os.fspath(workspace) if workspace else "."
        if workspace_mode == "writable":
            argv = [bin_name, "--add-dir", workspace_value, "--mode", "auto", "--dangerously-skip-permissions", "--disable-slash-commands", "--input-format", "stream-json", "--output-format", "stream-json"] + model_args
        else:
            argv = [bin_name, "--add-dir", workspace_value, "--mode", "plan", "--disable-slash-commands", "--input-format", "stream-json", "--output-format", "stream-json"] + model_args
        if timeout_s:
            argv.extend(["--print-timeout", f"{max(15, int(timeout_s) - 5)}s"])
        if resume_session_id:
            argv.extend(["--conversation", resume_session_id])
        if workspace_mode == "none":
            argv.extend(["--settings", '{"permissions":{"allow":[],"deny":["write_file(*)","command(*)"]}}'])
        elif workspace_mode == "read_only":
            allow_rules = ["read_file(*)", "list_dir(*)", "grep_search(*)", "find_by_name(*)", "command(*)"]
            if mcp_enabled:
                allow_rules.append("mcp(sov-agile/*)")
            argv.extend(["--settings", json.dumps({"permissions": {"allow": allow_rules, "deny": ["write_file(*)", "edit_file(*)"]}}, separators=(",", ":"))])
    elif name == "muse":
        argv = [bin_name, "exec", "--json"] + model_args
        if prompt_file:
            argv.extend(["--prompt-file", os.fspath(prompt_file)])
        if workspace:
            argv.extend(["--workspace", os.fspath(workspace)])
        if workspace_mode == "writable":
            argv.extend(["--approval-mode", "never", "--approval-judge", "off", "--user-input-auto-resolve", "--no-foreign-personal-context", "--disable-sandbox"])
        elif workspace_mode == "read_only":
            argv.extend(["--approval-mode", "never", "--approval-judge", "off", "--user-input-auto-resolve", "--no-foreign-personal-context", "--disable-write", "--disable-sandbox"])
        else:
            argv.extend(["--approval-mode", "never", "--approval-judge", "off", "--user-input-auto-resolve", "--no-foreign-personal-context", "--disable-write", "--disable-shell"])
        if resume_session_id:
            argv.extend(["--session-id", resume_session_id])
    elif name in ("grok", "grok-build"):
        argv = [bin_name, "--output-format", "streaming-json"] + model_args
        if workspace and workspace_mode != "none":
            argv.extend(["--cwd", os.fspath(workspace)])
        if workspace_mode == "writable":
            argv.extend(["--permission-mode", "bypassPermissions", "--always-approve"])
        elif workspace_mode == "read_only":
            argv.extend(["--permission-mode", "bypassPermissions", "--always-approve", "--disallowed-tools", "Edit,Write,NotebookEdit"])
        if prompt_file:
            argv.extend(["--prompt-file", os.fspath(prompt_file)])
        if resume_session_id:
            argv.extend(["--resume", resume_session_id])
    elif name == "opencode":
        argv = [bin_name, "run", "--format", "json"] + model_args
        if resume_session_id:
            argv.extend(["--session", resume_session_id])
    else:
        if workspace_mode == "writable":
            argv = [bin_name, "-p", "--output-format", "json"]
            if workspace:
                argv.extend(["--add-dir", os.fspath(workspace)])
            allowed_tools = "Read,Edit,Write,Glob,Grep,Bash,mcp__sov-agile__*" if (mcp_enabled or mcp_config_path) else "Read,Edit,Write,Glob,Grep,Bash"
            argv.extend(["--permission-mode", "bypassPermissions", "--allowedTools", allowed_tools])
            if mcp_config_path:
                argv.extend(["--mcp-config", mcp_config_path, "--strict-mcp-config"])
            argv.extend(model_args)
        elif workspace_mode == "read_only":
            argv = [bin_name, "-p", "--output-format", "json"]
            if workspace:
                argv.extend(["--add-dir", os.fspath(workspace)])
            allowed_tools = "Read,Glob,Grep,Bash,mcp__sov-agile__*" if (mcp_enabled or mcp_config_path) else "Read,Glob,Grep,Bash"
            argv.extend(["--permission-mode", "dontAsk", "--allowedTools", allowed_tools])
            if mcp_config_path:
                argv.extend(["--mcp-config", mcp_config_path, "--strict-mcp-config"])
            argv.extend(model_args)
        else:
            argv = [bin_name, "-p", "--output-format", "json", "--permission-mode", "plan"]
            if mcp_config_path:
                argv.extend(["--mcp-config", mcp_config_path, "--strict-mcp-config"])
            argv.extend(model_args)
        if resume_session_id:
            argv.extend(["--resume", resume_session_id])
    if any(arg.split("=", 1)[0] in ("--continue", "--last") for arg in argv):
        raise ValueError("forbidden_flag")
    return argv


def _skip_answer_node(node):
    role = str(node.get("role") or "").lower()
    kind = str(node.get("type") or "").lower()
    blocked = ("user", "tool", "reasoning", "thinking")
    return kind == "error" or role in blocked or any(word in kind for word in blocked)


def _walk(value, depth=0, max_depth=_MAX_DEPTH, *, answers_only=True):
    if depth > max_depth:
        return
    if isinstance(value, dict):
        if answers_only and _skip_answer_node(value):
            return
        yield value
        for item in value.values():
            yield from _walk(item, depth + 1, max_depth, answers_only=answers_only)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item, depth + 1, max_depth, answers_only=answers_only)


def _valid_session(val):
    if isinstance(val, str):
        stripped = val.strip()
        if SESSION_ID_RE.fullmatch(stripped):
            return stripped
    return None


def _session_value(node):
    for key in _SESSION_KEYS:
        found = _valid_session(node.get(key))
        if found:
            return found
    for key in ("session", "thread", "conversation"):
        val = node.get(key)
        if isinstance(val, dict):
            found = _valid_session(val.get("id"))
            if found:
                return found
    return None


def _response_text(value, depth=0):
    if depth > _MAX_DEPTH:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "".join(_response_text(item, depth + 1) for item in value)
    if isinstance(value, dict) and not _skip_answer_node(value):
        for key in _ANSWER_KEYS + ("message", "delta"):
            text = _response_text(value.get(key), depth + 1)
            if text.strip():
                return text
    return ""


def _answer_value(node):
    if _skip_answer_node(node):
        return None
    text = _response_text(node)
    return text.strip() or None


def _parse_objects(text):
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError, RecursionError):
        parsed = None
    if isinstance(parsed, (dict, list)):
        return [parsed]
    objects = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            item = json.loads(stripped)
        except (ValueError, TypeError, RecursionError):
            continue
        if isinstance(item, (dict, list)):
            objects.append(item)
    return objects


def _extract_error(text):
    for obj in _parse_objects(text):
        for node in _walk(obj, answers_only=False):
            if str(node.get("type") or "").lower() != "error":
                continue
            for key in ("error", "message"):
                payload = node.get(key)
                message = _response_text(payload).strip()
                if message:
                    return message[:2000]
                for detail in _walk(payload, answers_only=False):
                    for field in ("message", "error", "text", "detail"):
                        message = _response_text(detail.get(field)).strip()
                        if message:
                            return message[:2000]
            return json.dumps(node, ensure_ascii=False)[:2000]
    return ""


def _extract_quota_windows(text, service):
    windows = []
    observed_at = time.time()
    fields = ('service', 'window', 'used', 'limit', 'resets_at', 'observed_at', 'confidence')
    for obj in _parse_objects(text):
        if not isinstance(obj, dict):
            continue
        candidates = []
        if obj.get('type') in ('allowance', 'quota', 'quota_window'):
            candidates.append(obj)
            for key in ('data', 'payload'):
                if isinstance(obj.get(key), dict):
                    candidates.append(obj[key])
        if (
            obj.get('type') not in ('result', 'assistant', 'message', 'text', 'step_update')
            and isinstance(obj.get('quota_window'), dict)
        ):
            candidates.append(obj['quota_window'])
        for candidate in candidates:
            if not all(key in candidate for key in ('used', 'limit', 'window')):
                continue
            window_name = candidate['window']
            if not isinstance(window_name, str) or not window_name.strip():
                continue
            limit = candidate['limit']
            used = candidate['used']
            resets_at = candidate.get('resets_at')
            try:
                if isinstance(limit, bool) or not isinstance(limit, (int, float)) or not math.isfinite(limit) or limit <= 0:
                    continue
                if used is not None and (isinstance(used, bool) or not isinstance(used, (int, float)) or not math.isfinite(used) or used < 0):
                    continue
                if resets_at is not None and (isinstance(resets_at, bool) or not isinstance(resets_at, (int, float)) or not math.isfinite(resets_at) or resets_at < 0):
                    continue
            except (TypeError, ValueError, OverflowError):
                continue
            window = {key: candidate[key] for key in fields if key in candidate}
            window.setdefault('service', obj.get('service') or service)
            observation = candidate.get('observed_at', observed_at)
            try:
                if isinstance(observation, bool) or not isinstance(observation, (int, float)) or not math.isfinite(observation) or observation < 0:
                    observation = observed_at
            except (TypeError, ValueError, OverflowError):
                observation = observed_at
            window['observed_at'] = observation
            confidence = candidate.get('confidence')
            window['confidence'] = confidence if isinstance(confidence, str) and confidence.strip() else 'observed'
            if window not in windows:
                windows.append(window)
    return windows


def extract_session_and_answer(client: str, stdout: str) -> tuple[str | None, str]:
    text = stdout or ""
    if not text.strip():
        return (None, "")
    objects = _parse_objects(text)
    if not objects:
        return (None, text.strip())
    client = str(client or "").strip().lower()
    session_id = None
    provider_session_id = None
    answer = ""
    final_answer = ""
    codex_messages = []
    opencode_parts = []
    grok_parts = []
    agy_parts = []
    agy_answer = ""
    muse_terminal_answer = None
    for obj in objects:
        if isinstance(obj, dict) and str(obj.get("type") or "").lower() != "error":
            if client in ("grok", "grok-build"):
                if obj.get("type") == "text" and isinstance(obj.get("data"), str):
                    grok_parts.append(obj["data"])
                if obj.get("type") == "end":
                    found_session = _valid_session(obj.get("sessionId"))
                    if found_session:
                        provider_session_id = found_session
            elif client == "muse":
                stream = obj.get("stream")
                if isinstance(stream, dict) and stream.get("kind") == "session":
                    found_session = _valid_session(stream.get("id"))
                    if found_session:
                        provider_session_id = found_session
                payload = obj.get("payload")
                if obj.get("payload_type") == "run.terminal.completed" and isinstance(payload, dict) and isinstance(payload.get("text"), str):
                    muse_terminal_answer = payload["text"].strip()
            elif client == "agy":
                obj_type = str(obj.get("type") or obj.get("event") or "").lower()
                if obj_type in ("init", "result"):
                    found_session = _session_value(obj)
                    if found_session:
                        provider_session_id = found_session
                if obj_type == "result":
                    cand = ""
                    res = obj.get("result")
                    if isinstance(res, dict):
                        resp_val = res.get("response")
                        cand = resp_val if isinstance(resp_val, str) else _response_text(resp_val)
                        if not cand.strip():
                            cand = _response_text(res)
                    elif isinstance(res, str):
                        cand = res
                    if not cand.strip():
                        resp_val = obj.get("response")
                        cand = resp_val if isinstance(resp_val, str) else _response_text(resp_val)
                    if cand.strip():
                        agy_answer = cand.strip()
                if obj_type == "step_update":
                    container = obj.get("step_update") if isinstance(obj.get("step_update"), dict) else obj
                    delta = container.get("text_delta")
                    if isinstance(delta, str):
                        agy_parts.append(delta)
                    else:
                        delta_obj = container.get("delta")
                        if isinstance(delta_obj, dict) and isinstance(delta_obj.get("text"), str):
                            agy_parts.append(delta_obj["text"])
                        else:
                            for sub in _walk(obj):
                                td = sub.get("text_delta")
                                if isinstance(td, str):
                                    agy_parts.append(td)
        for node in _walk(obj, answers_only=False):
            found_session = _session_value(node)
            if found_session:
                session_id = found_session
            if client == "agy":
                node_type = str(node.get("type") or node.get("event") or "").lower()
                if node_type in ("init", "result"):
                    found_agy_session = _session_value(node)
                    if found_agy_session:
                        provider_session_id = found_agy_session
        for node in _walk(obj):
            kind = node.get("type")
            item = node.get("item")
            if client == "codex" and kind == "item.completed" and isinstance(item, dict) and item.get("type") == "agent_message":
                message = item.get("text")
                if isinstance(message, str) and message.strip():
                    codex_messages.append(message.strip())
            if client == "opencode" and kind == "text":
                part = node.get("part")
                if isinstance(part, dict) and not _skip_answer_node(part) and isinstance(part.get("text"), str):
                    opencode_parts.append(part["text"])
            found_answer = _answer_value(node)
            if found_answer:
                answer = found_answer
                if kind in ("result", "final", "response.completed", "message.completed") or "response" in node or "result" in node or node.get("role") == "assistant":
                    final_answer = found_answer
    if provider_session_id:
        session_id = provider_session_id
    if codex_messages:
        answer = "\n".join(codex_messages)
    elif opencode_parts:
        answer = "".join(opencode_parts).strip()
    elif grok_parts:
        answer = "".join(grok_parts).strip()
    elif muse_terminal_answer is not None:
        answer = muse_terminal_answer
    elif client == "agy" and (agy_answer or agy_parts):
        answer = agy_answer if agy_answer else "".join(agy_parts).strip()
    elif final_answer:
        answer = final_answer
    return (session_id, answer)


def _lane_value(lane, *names, default=None):
    if isinstance(lane, dict):
        for name in names:
            if lane.get(name) is not None:
                return lane.get(name)
        return default
    for name in names:
        val = getattr(lane, name, None)
        if val is not None:
            return val
    return default


def _result_returncode(result):
    for key in ("returncode", "exit_code", "return_code", "rc"):
        val = result.get(key) if isinstance(result, dict) else None
        if val is not None:
            try:
                return int(val)
            except (TypeError, ValueError):
                return None
    return None


def execute_vendor_lane(*args, effort: str | None = None, writable_workspace: bool = False, workspace_mode: str | None = None, agile_mcp: dict | None = None, ro_bind_paths: tuple[str, ...] = (), **kwargs):
    return _execute_vendor_lane_with_effort(effort, *args, writable_workspace=writable_workspace, workspace_mode=workspace_mode, agile_mcp=agile_mcp, ro_bind_paths=ro_bind_paths, **kwargs)


def _execute_vendor_lane_with_effort(effort: str | None, lane, prompt: str, *, timeout_s: float = 60.0, resume_session_id: str | None = None, on_spawn=None, on_cancel_hook=None, cwd=None, writable_workspace: bool = False, workspace_mode: str | None = None, agile_mcp: dict | None = None, ro_bind_paths: tuple[str, ...] = ()) -> dict:
    client = str(_lane_value(lane, "client", "vendor", "kind", default="") or "").strip().lower()
    model = str(_lane_value(lane, "model", default="") or "")
    binary = str(_lane_value(lane, "binary", "binary_path", default="") or "")
    endpoint = _lane_value(lane, "endpoint_url", "base_url", "endpoint", "url", default=None)
    is_local = bool(_lane_value(lane, "is_local", default=False)) or client == "local"
    if is_local and not (endpoint and is_verified_loopback_url(str(endpoint))):
        return {"ok": False, "state": "failed", "answer": "", "error": "is_local lane requires verified loopback endpoint_url", "session_id": None, "failure": classify_failure(1, "is_local lane requires verified loopback endpoint_url", "")}
    resources = ExitStack()
    lane_env = {}
    credential_failure = None
    try:
        from .preflight import check_secret_file
        from .router import LaneSpec, _normalize_credential_env

        credential_env = _lane_value(lane, "credential_env", default=None)
        if not isinstance(lane, LaneSpec):
            credential_env = _normalize_credential_env(credential_env)
        lane_key = _lane_value(lane, "key", default=None)
        if lane_key is None:
            lane_key = '/'.join(str(_lane_value(lane, name, default='')) for name in ('client', 'service', 'model'))
        for env_name, file_path in credential_env or ():
            credential_failure = f"credential not delivered for lane {lane_key}: {os.path.basename(file_path)}"
            try:
                lane_env[env_name] = check_secret_file(file_path, "credential", _return_contents=True)
            except Exception:
                raise RuntimeError(credential_failure) from None
        credential_failure = None
        if resume_session_id is not None:
            validate_session_id(resume_session_id)
        if is_local and endpoint:
            result = run_local_http_adapter(str(endpoint), model, prompt, timeout_s=timeout_s, on_cancel_hook=on_cancel_hook)
        else:
            prompt_file = None
            if cwd is not None:
                run_cwd = os.path.abspath(os.fspath(cwd))
            else:
                run_cwd = resources.enter_context(tempfile.TemporaryDirectory(prefix="sov-agent-work-"))
            if client in ("muse", "grok", "grok-build"):
                folder = resources.enter_context(tempfile.TemporaryDirectory(prefix="provider-prompt-"))
                prompt_file = os.path.join(folder, "prompt.txt")
                fd = os.open(prompt_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    os.fchmod(fd, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as stream:
                        fd = None
                        stream.write(prompt)
                finally:
                    if fd is not None:
                        os.close(fd)
            effective_mode = workspace_mode if workspace_mode is not None else ("writable" if writable_workspace else "none")
            mcp_prep = prepare_cli_mcp(client, agile_mcp, resources)
            if mcp_prep["extra_env"]:
                lane_env.update(mcp_prep["extra_env"])
            build_kwargs = {
                "binary": binary,
                "resume_session_id": resume_session_id,
                "prompt": prompt,
                "prompt_file": prompt_file,
                "workspace": run_cwd,
                "timeout_s": timeout_s,
                "effort": effort or "medium",
            }
            if effective_mode != "none":
                build_kwargs["workspace_mode"] = effective_mode
            if mcp_prep["mcp_enabled"]:
                build_kwargs["mcp_enabled"] = True
                if mcp_prep["mcp_url"]:
                    build_kwargs["mcp_url"] = mcp_prep["mcp_url"]
                if mcp_prep["mcp_config_path"]:
                    build_kwargs["mcp_config_path"] = mcp_prep["mcp_config_path"]
            argv = build_vendor_argv(client, model, **build_kwargs)
            guard_env = {}
            if effective_mode == "none" and not writable_workspace and client in ("grok", "grok-build"):
                guard_env["GROK_SANDBOX"] = "read-only"
                guard_env["GIT_TERMINAL_PROMPT"] = "0"
            elif not writable_workspace and client in ("grok", "grok-build"):
                guard_env["GIT_TERMINAL_PROMPT"] = "0"
            elif not writable_workspace and client == "opencode":
                guard_env["OPENCODE_DISABLE_WRITE"] = "1"
                guard_env["GIT_TERMINAL_PROMPT"] = "0"
            sandbox_kwargs = {
                "writable_cwd": writable_workspace,
                "extra_env": guard_env,
                "credential_env": lane_env,
            }
            if ro_bind_paths:
                sandbox_kwargs["ro_bind_paths"] = ro_bind_paths
            if mcp_prep["extra_ro_binds"]:
                sandbox_kwargs["extra_ro_binds"] = mcp_prep["extra_ro_binds"]
            if mcp_prep["home_ro_binds"]:
                sandbox_kwargs["home_ro_binds"] = mcp_prep["home_ro_binds"]
            argv, subprocess_env = _sandbox_argv(argv, client, resources, run_cwd, prompt_file, **sandbox_kwargs)
            if client == "agy":
                stdin_prompt = json.dumps({"event": "user", "message": {"role": "user", "content": [{"type": "text", "text": prompt}]}}, ensure_ascii=False) + "\n"
            elif client in ("codex", "claude", "opencode"):
                stdin_prompt = prompt
            else:
                stdin_prompt = ""
            result = run_subprocess_adapter(argv, stdin_prompt, timeout_s=timeout_s, on_spawn=on_spawn, cwd=run_cwd, extra_env=subprocess_env, exact_env=True)
    except Exception as exc:
        error = credential_failure if credential_failure is not None else (str(exc).strip() or type(exc).__name__)
        for secret_value in lane_env.values():
            error = error.replace(secret_value, '[redacted]')
        return {"ok": False, "state": "failed", "answer": "", "error": redact_log_text(error), "session_id": None, "failure": classify_failure(1, error, "")}
    finally:
        resources.close()
    raw_output = str(result.get("answer", "") or "")
    if client == "agy":
        output_streams = (
            raw_output,
            str(result.get("stdout", "") or ""),
            str(result.get("stderr", "") or ""),
            str(result.get("error", "") or ""),
        )
        if any(
            "[agy] print timeout after" in stream
            or any(
                "AGY_ERROR:" in line
                and ("DEADLINE_EXCEEDED" in line or "print_timeout" in line)
                for line in stream.splitlines()
            )
            for stream in output_streams
        ):
            return {
                "ok": False,
                "state": "failed",
                "failure_kind": "timeout",
                "error": "agy_print_timeout",
                "answer": "",
                "session_id": None,
                "failure": classify_failure(None, "agy_print_timeout", "", timed_out=True),
            }
    session_id, answer = extract_session_and_answer(client, raw_output)
    quota_windows = _extract_quota_windows(raw_output, _lane_value(lane, "service", default=client))
    structured_error = _extract_error(raw_output) if not answer.strip() else ""
    if is_local and endpoint and not answer and not structured_error:
        answer = raw_output
    ok = bool(result.get("ok"))
    state = str(result.get("state") or ("done" if ok else "failed"))
    error = str(result.get("error", "") or "")
    failure = None
    if ok and structured_error:
        ok, state, answer, error = False, "failed", "", structured_error
        failure = classify_failure(1, error, raw_output)
    if ok and state == "done":
        error = ""
    else:
        timed = state == "in_doubt" or bool(result.get("timed_out"))
        real_rc = _result_returncode(result)
        failure_rc = real_rc if real_rc is not None else (None if timed else 1)
        if failure is None:
            failure = classify_failure(failure_rc, error, raw_output, timed_out=timed)
        if not error.strip():
            error = (answer.strip() or structured_error or raw_output.strip())[:2000] or (failure or {}).get("kind") or f"cli_failed_rc_{failure_rc}"
        answer = ""
    response = {"ok": ok, "state": state, "answer": answer if ok and state == "done" else redact_log_text(answer), "error": redact_log_text(error), "session_id": session_id, "failure": failure}
    if quota_windows:
        response["quota_windows"] = quota_windows
    return response
