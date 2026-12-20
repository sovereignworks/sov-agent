"""Per-call role-scoped sov-agile MCP config and bwrap ro_bind_paths validation."""
from __future__ import annotations

import json
import math
import os
import re
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from .mcp_proxy import MCP_SERVER_NAME_RE, TOKEN_EXP_MARGIN_S, mint_mcp_call_token
from .privacy import is_verified_loopback_url, read_secret_file

ALLOWED_BROKER_MCP_ROLES = frozenset({"po", "factory", "reader"})
DEFAULT_SCOPE_KEYS = ("run_id", "work_id", "revision_id")
_SCOPE_VAL_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_FORBIDDEN_RO_BIND_SEGMENTS = frozenset({".ssh", ".gnupg", ".aws", ".codex", ".claude", ".gemini", ".muse", ".grok"})
_FORBIDDEN_RO_BIND_PREFIXES = ("/etc/sovworks", "/root")


def _clean_path_str(value: object, error: str) -> str:
    if not isinstance(value, str) or not value or any(c in value for c in ("\x00", "\r", "\n")):
        raise ValueError(error)
    return value


def normalize_agile_mcp_config(raw: object) -> dict | None:
    if raw is None:
        return None
    if not isinstance(raw, dict) or not raw:
        raise ValueError("invalid_agile_mcp_config")
    url = _clean_path_str(raw.get("url"), "invalid_agile_mcp_url").strip()
    if not is_verified_loopback_url(url):
        raise PermissionError("agile_mcp_requires_loopback_url")
    role_tokens = raw.get("role_tokens")
    if not isinstance(role_tokens, dict) or not role_tokens:
        raise ValueError("invalid_agile_mcp_role_tokens")
    normalized: dict[str, str] = {}
    for role, path in role_tokens.items():
        if not isinstance(role, str) or role not in ALLOWED_BROKER_MCP_ROLES:
            raise PermissionError(f"forbidden_agile_mcp_role:{role}")
        normalized[role] = _clean_path_str(path, "invalid_agile_mcp_token_path")
    return {"url": url, "role_tokens": normalized}


def normalize_ro_bind_paths(raw: object) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise ValueError("invalid_ro_bind_paths")  # noqa: TRY004
    result: list[str] = []
    for item in raw:
        path = _clean_path_str(item, "invalid_ro_bind_path")
        if not os.path.isabs(path) or ".." in Path(path).parts:
            raise ValueError("invalid_ro_bind_path")
        norm = os.path.normpath(path)
        if any(norm == p or norm.startswith(p + "/") for p in _FORBIDDEN_RO_BIND_PREFIXES):
            raise PermissionError("forbidden_ro_bind_path")
        if any(part in _FORBIDDEN_RO_BIND_SEGMENTS for part in Path(norm).parts):
            raise PermissionError("forbidden_ro_bind_path")
        result.append(norm)
    return tuple(result)


def validate_caller_agile_policy(policy: dict | None) -> str | None:
    pol = policy if isinstance(policy, dict) else {}
    policy_role = pol.get("agile_mcp_role")
    if policy_role is None:
        return None
    if not isinstance(policy_role, str) or policy_role not in ALLOWED_BROKER_MCP_ROLES:
        raise PermissionError("forbidden_agile_mcp_role")
    if policy_role == "po" and pol.get("allow_po_mcp") is not True:
        raise PermissionError("po_mcp_requires_allow_po_mcp")
    return policy_role


def resolve_call_agile_mcp(agile_mcp: dict | None, *, policy: dict | None = None, writable_workspace: bool = False, workspace_spec: dict | None = None) -> dict | None:
    policy_role = validate_caller_agile_policy(policy)
    if not agile_mcp:
        return None
    if policy_role is not None:
        if not writable_workspace and workspace_spec is None and policy_role != "po":
            return None
        role = "reader" if (workspace_spec and workspace_spec.get("mode") == "multi") else policy_role
    elif not writable_workspace and workspace_spec is None:
        return None
    elif writable_workspace:
        role = "factory" if "factory" in agile_mcp["role_tokens"] else "reader"
    else:
        role = "reader"
    token_file = agile_mcp["role_tokens"].get(role)
    return {"url": agile_mcp["url"], "token_file": token_file, "role": role} if token_file else None


def normalize_mcp_servers_config(raw: object) -> dict[str, dict]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError("invalid_mcp_servers_config")  # noqa: TRY004
    out: dict[str, dict] = {}
    for name, cfg in raw.items():
        if not isinstance(name, str) or name == "sov_agile" or MCP_SERVER_NAME_RE.fullmatch(name) is None:
            raise PermissionError(f"forbidden_mcp_server:{name}")
        if not isinstance(cfg, dict):
            raise ValueError(f"invalid_mcp_server_config:{name}")  # noqa: TRY004
        url = _clean_path_str(cfg.get("url"), f"invalid_mcp_server_url:{name}").strip()
        if not is_verified_loopback_url(url):
            raise PermissionError(f"mcp_server_requires_loopback_url:{name}")
        secret_file = _clean_path_str(cfg.get("hmac_secret_file"), f"invalid_mcp_hmac_secret_file:{name}")
        raw_callers = cfg.get("allowed_callers")
        allowed_callers: frozenset[str] | None = None
        if raw_callers is not None:
            if not isinstance(raw_callers, (list, tuple)) or not raw_callers or any(not isinstance(c, str) or not c.strip() for c in raw_callers):
                raise ValueError(f"invalid_mcp_allowed_callers:{name}")
            allowed_callers = frozenset(c.strip() for c in raw_callers)
        allow_without_ws = cfg.get("allow_without_workspace", False)
        if type(allow_without_ws) is not bool:
            raise ValueError(f"invalid_mcp_allow_without_workspace:{name}")
        raw_keys = cfg.get("required_scope_keys", DEFAULT_SCOPE_KEYS)
        if not isinstance(raw_keys, (list, tuple)) or tuple(raw_keys) != DEFAULT_SCOPE_KEYS:
            raise ValueError(f"invalid_mcp_required_scope_keys:{name}")
        out[name] = {
            "url": url,
            "hmac_secret_file": secret_file,
            "allowed_callers": allowed_callers,
            "allow_without_workspace": allow_without_ws,
            "required_scope_keys": DEFAULT_SCOPE_KEYS,
        }
    return out


def validate_caller_mcp_policy(policy: dict | None) -> tuple[str, ...] | None:
    pol = policy if isinstance(policy, dict) else {}
    raw = pol.get("allowed_mcp_servers")
    if raw is None:
        return None
    if not isinstance(raw, (list, tuple)):
        raise PermissionError("forbidden_mcp_server")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str) or item == "sov_agile" or MCP_SERVER_NAME_RE.fullmatch(item) is None:
            raise PermissionError(f"forbidden_mcp_server:{item}")
        if item not in out:
            out.append(item)
    return tuple(out)


def _normalize_scope(raw_scope: object) -> dict[str, str]:
    if not isinstance(raw_scope, dict) or set(raw_scope) != set(DEFAULT_SCOPE_KEYS):
        raise ValueError("invalid_mcp_scope")
    out: dict[str, str] = {}
    for key in DEFAULT_SCOPE_KEYS:
        val = raw_scope[key]
        if key == "work_id" and type(val) is int and val > 0:
            val = str(val)
        max_len = 64 if key == "work_id" else 128
        if not isinstance(val, str) or not 1 <= len(val) <= max_len or _SCOPE_VAL_RE.fullmatch(val) is None:
            raise ValueError(f"invalid_mcp_scope:{key}")
        out[key] = val
    return out


def authorize_call_mcp_servers(
    mcp_servers: dict[str, dict] | None, *, caller: str, policy: dict | None,
    requested_servers: object, mcp_scope: object,
    writable_workspace: bool = False, workspace_spec: dict | None = None,
) -> tuple[dict, ...]:
    if requested_servers is None and mcp_scope is None:
        return ()
    if not isinstance(requested_servers, list) or not requested_servers:
        raise ValueError("invalid_mcp_servers")
    seen: list[str] = []
    for item in requested_servers:
        if not isinstance(item, str) or item == "sov_agile" or MCP_SERVER_NAME_RE.fullmatch(item) is None or item in seen:
            raise ValueError("invalid_mcp_servers")
        seen.append(item)
    allowed = validate_caller_mcp_policy(policy) or ()
    cfg_map = mcp_servers or {}
    scope = _normalize_scope(mcp_scope)
    authorized: list[dict] = []
    for name in seen:
        if name not in allowed or name not in cfg_map:
            raise PermissionError(f"mcp_server_not_allowed:{name}")
        entry = cfg_map[name]
        if entry["allowed_callers"] is not None and caller not in entry["allowed_callers"]:
            raise PermissionError(f"mcp_server_not_allowed:{name}")
        if not entry["allow_without_workspace"] and not writable_workspace and workspace_spec is None:
            raise PermissionError(f"mcp_server_requires_workspace:{name}")
        authorized.append({"name": name, "url": entry["url"], "hmac_secret_file": entry["hmac_secret_file"], "scope": scope})
    return tuple(authorized)


def mint_call_mcp_entries(
    authorized: tuple[dict, ...], *, caller: str, call_id: str, deadline_s: float, now_epoch: int | None = None,
) -> tuple[dict, ...]:
    if not authorized:
        return ()
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    exp = now + max(1, math.ceil(float(deadline_s))) + TOKEN_EXP_MARGIN_S
    out: list[dict] = []
    for item in authorized:
        secret = read_secret_file(item["hmac_secret_file"]).encode("utf-8")
        sc = item["scope"]
        token = mint_mcp_call_token(
            secret, caller=caller, call_id=call_id, server=item["name"],
            run_id=sc["run_id"], work_id=sc["work_id"], revision_id=sc["revision_id"], exp_epoch=exp,
        )
        out.append({"name": item["name"], "url": item["url"], "token": token, "env_var": f"SOV_MCP_{item['name'].upper()}_TOKEN"})
    return tuple(out)


def _write_private(directory: str, filename: str, text: str) -> str:
    path = os.path.join(directory, filename)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            fd = None
            stream.write(text)
    finally:
        if fd is not None:
            os.close(fd)
    return path


def _named_entry_url(entry: dict) -> str:
    url = _clean_path_str(entry.get("url"), "invalid_mcp_server_url").strip()
    if not is_verified_loopback_url(url):
        raise PermissionError("mcp_server_requires_loopback_url")
    return url


def prepare_cli_mcp(client: str, mcp_config: dict | None, resources: ExitStack, named_mcps: tuple[dict, ...] = ()) -> dict:
    base = {
        "mcp_enabled": False, "mcp_url": None, "mcp_config_path": None,
        "extra_env": {}, "extra_ro_binds": (), "home_ro_binds": (),
        "named_mcp_urls": (), "mcp_server_names": (),
    }
    if not mcp_config and not named_mcps:
        return base
    extra_env: dict[str, str] = {}
    url: str | None = None
    token: str | None = None
    names: list[str] = []
    named_urls: list[tuple[str, str, str]] = []
    if mcp_config:
        url = _clean_path_str(mcp_config.get("url"), "invalid_agile_mcp_url").strip()
        if not is_verified_loopback_url(url):
            raise PermissionError("agile_mcp_requires_loopback_url")
        token = read_secret_file(_clean_path_str(mcp_config.get("token_file"), "invalid_agile_mcp_token_path"))
        extra_env.update({"SOV_AGILE_MCP_TOKEN": token, "SOV_AGILE_URL": url})
        names.append("sov-agile")
    for entry in named_mcps:
        e_name = _clean_path_str(entry.get("name"), "invalid_mcp_server_name")
        if e_name == "sov_agile" or MCP_SERVER_NAME_RE.fullmatch(e_name) is None:
            raise PermissionError(f"forbidden_mcp_server:{e_name}")
        e_url = _named_entry_url(entry)
        e_tok = _clean_path_str(entry.get("token"), "invalid_mcp_server_token")
        e_var = f"SOV_MCP_{e_name.upper()}_TOKEN"
        extra_env[e_var] = e_tok
        extra_env[f"SOV_MCP_{e_name.upper()}_URL"] = e_url
        names.append(e_name)
        named_urls.append((e_name, e_url, e_var))
    out = {**base, "mcp_enabled": True, "mcp_url": url, "extra_env": extra_env, "named_mcp_urls": tuple(named_urls), "mcp_server_names": tuple(names)}
    if client == "codex":
        return out
    folder = resources.enter_context(tempfile.TemporaryDirectory(prefix="sov-mcp-"))
    os.chmod(folder, 0o700)
    if client == "claude":
        servers: dict[str, dict] = {}
        if url is not None:
            servers["sov-agile"] = {"type": "http", "url": url, "headers": {"Authorization": "Bearer ${SOV_AGILE_MCP_TOKEN}"}}
        for e_name, e_url, e_var in named_urls:
            servers[e_name] = {"type": "http", "url": e_url, "headers": {"Authorization": f"Bearer ${{{e_var}}}"}}
        path = _write_private(folder, "mcp.json", json.dumps({"mcpServers": servers}, ensure_ascii=False))
        return {**out, "mcp_config_path": path, "extra_ro_binds": ((path, path),)}
    if client == "agy":
        servers = {}
        if url is not None and token is not None:
            servers["sov-agile"] = {"disabled": False, "serverUrl": url, "headers": {"Authorization": f"Bearer {token}"}}
        for entry in named_mcps:
            servers[entry["name"]] = {"disabled": False, "serverUrl": _named_entry_url(entry), "headers": {"Authorization": f"Bearer {entry['token']}"}}
        path = _write_private(folder, "mcp_config.json", json.dumps({"mcpServers": servers}, ensure_ascii=False))
        return {**out, "mcp_config_path": path, "home_ro_binds": ((path, ".gemini/config/mcp_config.json"),)}
    if client in ("grok", "grok-build"):
        blocks: list[str] = []
        if url is not None and token is not None:
            blocks.append(f"[mcp_servers.sov_agile]\nurl = {json.dumps(url)}\nenabled = true\n\n[mcp_servers.sov_agile.headers]\nAuthorization = {json.dumps(f'Bearer {token}')}\n")
        for entry in named_mcps:
            en, e_tok = entry["name"], entry["token"]
            blocks.append(f"[mcp_servers.{en}]\nurl = {json.dumps(_named_entry_url(entry))}\nenabled = true\n\n[mcp_servers.{en}.headers]\nAuthorization = {json.dumps(f'Bearer {e_tok}')}\n")
        path = _write_private(folder, "config.toml", "\n".join(blocks))
        return {**out, "mcp_config_path": path, "home_ro_binds": ((path, ".grok/config.toml"),)}
    if client == "muse":
        servers = {}
        if url is not None:
            servers["sov_agile"] = {"type": "streamable-http", "url": url, "headers": {"Authorization": "Bearer ${SOV_AGILE_MCP_TOKEN}"}}
        for e_name, e_url, e_var in named_urls:
            servers[e_name] = {"type": "streamable-http", "url": e_url, "headers": {"Authorization": f"Bearer ${{{e_var}}}"}}
        path = _write_private(folder, "settings.json", json.dumps({"schema_version": 1, "mcpServers": servers}, ensure_ascii=False))
        return {**out, "mcp_config_path": path, "home_ro_binds": ((path, ".config/muse/settings.json"),)}
    return out
