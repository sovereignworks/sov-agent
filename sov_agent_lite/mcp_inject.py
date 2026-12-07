"""Per-call role-scoped sov-agile MCP config and bwrap ro_bind_paths validation."""
from __future__ import annotations

import json
import os
import tempfile
from contextlib import ExitStack
from pathlib import Path

from .privacy import is_verified_loopback_url

ALLOWED_BROKER_MCP_ROLES = frozenset({"factory", "reader"})
_FORBIDDEN_RO_BIND_SEGMENTS = frozenset({
    ".ssh", ".gnupg", ".aws", ".codex", ".claude", ".gemini", ".muse", ".grok",
})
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


def resolve_call_agile_mcp(
    agile_mcp: dict | None,
    *,
    policy: dict | None = None,
    writable_workspace: bool = False,
    workspace_spec: dict | None = None,
) -> dict | None:
    if not agile_mcp:
        return None
    if not writable_workspace and workspace_spec is None:
        return None
    pol = policy if isinstance(policy, dict) else {}
    policy_role = pol.get("agile_mcp_role")
    if policy_role is not None:
        if not isinstance(policy_role, str) or policy_role not in ALLOWED_BROKER_MCP_ROLES:
            raise PermissionError("forbidden_agile_mcp_role")
        role = "reader" if (workspace_spec and workspace_spec.get("mode") == "multi") else policy_role
    elif writable_workspace:
        role = "factory" if "factory" in agile_mcp["role_tokens"] else "reader"
    else:
        role = "reader"
    token_file = agile_mcp["role_tokens"].get(role)
    if not token_file:
        return None
    return {"url": agile_mcp["url"], "token_file": token_file, "role": role}


def _write_private_text(directory: str, filename: str, text: str) -> str:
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


def _write_private_json(directory: str, filename: str, payload: dict) -> str:
    return _write_private_text(directory, filename, json.dumps(payload, ensure_ascii=False))


def prepare_cli_mcp(
    client: str,
    mcp_config: dict | None,
    resources: ExitStack,
) -> dict:
    empty = {
        "mcp_enabled": False,
        "mcp_url": None,
        "mcp_config_path": None,
        "extra_env": {},
        "extra_ro_binds": (),
        "home_ro_binds": (),
    }
    if not mcp_config:
        return empty
    from .preflight import check_secret_file

    url = _clean_path_str(mcp_config.get("url"), "invalid_agile_mcp_url").strip()
    if not is_verified_loopback_url(url):
        raise PermissionError("agile_mcp_requires_loopback_url")
    token_file = _clean_path_str(mcp_config.get("token_file"), "invalid_agile_mcp_token_path")
    token = check_secret_file(token_file, "credential", _return_contents=True)
    extra_env = {"SOV_AGILE_MCP_TOKEN": token, "SOV_AGILE_URL": url}
    if client == "codex":
        return {
            "mcp_enabled": True,
            "mcp_url": url,
            "mcp_config_path": None,
            "extra_env": extra_env,
            "extra_ro_binds": (),
            "home_ro_binds": (),
        }
    if client == "claude":
        folder = resources.enter_context(tempfile.TemporaryDirectory(prefix="sov-mcp-"))
        os.chmod(folder, 0o700)
        cfg = {
            "mcpServers": {
                "sov-agile": {
                    "type": "http",
                    "url": url,
                    "headers": {"Authorization": "Bearer ${SOV_AGILE_MCP_TOKEN}"},
                }
            }
        }
        path = _write_private_json(folder, "mcp.json", cfg)
        return {
            "mcp_enabled": True,
            "mcp_url": url,
            "mcp_config_path": path,
            "extra_env": extra_env,
            "extra_ro_binds": ((path, path),),
            "home_ro_binds": (),
        }
    if client == "agy":
        folder = resources.enter_context(tempfile.TemporaryDirectory(prefix="sov-mcp-"))
        os.chmod(folder, 0o700)
        cfg = {
            "mcpServers": {
                "sov-agile": {
                    "disabled": False,
                    "serverUrl": url,
                    "headers": {"Authorization": f"Bearer {token}"},
                }
            }
        }
        path = _write_private_json(folder, "mcp_config.json", cfg)
        return {
            "mcp_enabled": True,
            "mcp_url": url,
            "mcp_config_path": path,
            "extra_env": extra_env,
            "extra_ro_binds": (),
            "home_ro_binds": ((path, ".gemini/config/mcp_config.json"),),
        }
    if client in ("grok", "grok-build"):
        folder = resources.enter_context(tempfile.TemporaryDirectory(prefix="sov-mcp-"))
        os.chmod(folder, 0o700)
        toml_body = (
            "[mcp_servers.sov_agile]\n"
            f"url = {json.dumps(url)}\n"
            "enabled = true\n\n"
            "[mcp_servers.sov_agile.headers]\n"
            f"Authorization = {json.dumps(f'Bearer {token}')}\n"
        )
        path = _write_private_text(folder, "config.toml", toml_body)
        return {
            "mcp_enabled": True,
            "mcp_url": url,
            "mcp_config_path": path,
            "extra_env": extra_env,
            "extra_ro_binds": (),
            "home_ro_binds": ((path, ".grok/config.toml"),),
        }
    if client == "muse":
        folder = resources.enter_context(tempfile.TemporaryDirectory(prefix="sov-mcp-"))
        os.chmod(folder, 0o700)
        cfg = {
            "schema_version": 1,
            "mcpServers": {
                "sov_agile": {
                    "type": "streamable-http",
                    "url": url,
                    "headers": {"Authorization": "Bearer ${SOV_AGILE_MCP_TOKEN}"},
                }
            },
        }
        path = _write_private_json(folder, "settings.json", cfg)
        return {
            "mcp_enabled": True,
            "mcp_url": url,
            "mcp_config_path": path,
            "extra_env": extra_env,
            "extra_ro_binds": (),
            "home_ro_binds": ((path, ".config/muse/settings.json"),),
        }
    return {
        "mcp_enabled": True,
        "mcp_url": url,
        "mcp_config_path": None,
        "extra_env": extra_env,
        "extra_ro_binds": (),
        "home_ro_binds": (),
    }
