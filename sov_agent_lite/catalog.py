"""Fail-closed, data-driven provider catalog.

Findings: the workspace contained only .git; router.py and the cited spec
were unavailable, so LaneSpec integration could not be verified. rg was
unavailable; Python was used for discovery. No files were written.
Default house endpoints require an explicit hostname allowlist. The disabled
OpenRouter declaration intentionally fails parsing until explicitly enabled,
budgeted, and authorized, or removed from the supplied catalog.
"""

from __future__ import annotations

import inspect
import ipaddress
import json
import tomllib
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ADAPTER_KINDS = frozenset({"cli", "openai-http", "ollama-http", "stub"})
SECRET_KEYS = frozenset({"api_key", "token", "secret", "password"})
MAX_BUDGET_MICROS = 20_000_000
CLI_NAMES = (
    "codex", "claude", "agy", "muse", "grok", "grok-build", "opencode",
    "cursor-agent",
)


def _reject_secrets(value: Any) -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if isinstance(key, str) and key.strip().casefold() in SECRET_KEYS:
                raise ValueError("inline_secret_forbidden_in_catalog")
            _reject_secrets(child)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _reject_secrets(child)


def _mapping(value: Any, label: str) -> dict:
    if not isinstance(value, Mapping):
        raise ValueError(f"{label}_must_be_mapping")
    if any(not isinstance(key, str) for key in value):
        raise ValueError(f"{label}_keys_must_be_strings")
    return deepcopy(dict(value))


def _text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"invalid_{label}")
    return value


def _boolean(value: Any, label: str) -> bool:
    if type(value) is not bool:
        raise ValueError(f"{label}_must_be_boolean")
    return value


def _budget(value: Any) -> int:
    if type(value) is not int or not 0 <= value <= MAX_BUDGET_MICROS:
        raise ValueError("invalid_budget_cap_micros")
    return value


def _strings(value: Any, label: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{label}_must_be_sequence")
    return tuple(_text(item, label) for item in value)


def _hostname(value: Any) -> str:
    value = _text(value, "house_host").lower().rstrip(".")
    if not value or any(c in value for c in "/@?#%*\\"):
        raise ValueError("invalid_house_host")
    if any(c.isspace() for c in value):
        raise ValueError("invalid_house_host")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if ":" in value:
            raise ValueError("house_hosts_must_be_bare_hostnames") from None
        return value.encode("idna").decode("ascii")


def _endpoint(value: Any) -> str:
    value = _text(value, "endpoint_url")
    if any(c.isspace() or ord(c) < 32 for c in value) or "\\" in value:
        raise ValueError("invalid_endpoint_url")
    try:
        parsed = urlsplit(value)
        valid = (
            parsed.scheme in {"http", "https"}
            and parsed.hostname is not None
            and parsed.username is None
            and parsed.password is None
            and not parsed.query
            and not parsed.fragment
            and (parsed.port is None or parsed.port > 0)
        )
        if not valid:
            raise ValueError("invalid_endpoint_url")
        _hostname(parsed.hostname)
    except (ValueError, UnicodeError) as exc:
        raise ValueError("invalid_endpoint_url") from exc
    return value


def _verified_local(endpoint: str | None, house_hosts: frozenset[str]) -> bool:
    if endpoint is None:
        return False
    host = _hostname(urlsplit(endpoint).hostname)
    if host == "localhost" or host in house_hosts:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass(frozen=True)
class CatalogLane:
    name: str
    adapter_kind: str
    service: str
    enabled: bool = True
    allowed_roles: tuple[str, ...] = ("author", "review", "council")
    command: tuple[str, ...] = ()
    model: str | None = None
    endpoint_url: str | None = None
    is_local: bool = False
    cost_mode: str = "unmetered"
    budget_cap_micros: int = 0
    api_key_file: str | None = None
    api_key_cred_name: str | None = None
    hold: str | None = None
    metadata: dict | None = None

    def to_lane_spec(self):
        from sov_agent_lite.router import LaneSpec

        if not self.enabled:
            raise ValueError("disabled_lane_cannot_be_routed")
        values = asdict(self)
        values["client"] = self.name
        values["family"] = (self.metadata or {}).get("family", self.service or self.name)
        values["endpoint_url"] = self.endpoint_url or ""
        values["model"] = self.model or ""
        values["cost_mode"] = (
            "metered" if self.cost_mode == "metered"
            else ("free" if self.is_local else "subscription")
        )
        parameters = inspect.signature(LaneSpec).parameters
        for target, source in (("lane_id", "name"), ("provider", "service")):
            if target in parameters and target not in values:
                values[target] = values[source]
        kwargs = {
            name: values[name]
            for name, parameter in parameters.items()
            if name in values and parameter.kind in (
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                inspect.Parameter.KEYWORD_ONLY,
            )
        }
        inspect.signature(LaneSpec).bind(**kwargs)
        return LaneSpec(**kwargs)


@dataclass(frozen=True)
class CatalogConfig:
    lanes: tuple[CatalogLane, ...]
    aliases: dict
    budget_cap_micros: int
    caller_policies: dict


def parse_catalog(
    data: Mapping[str, Any], *, allow_stub: bool = False,
    allow_metered: bool = False, allowed_house_hosts=(),
) -> CatalogConfig:
    _reject_secrets(data)
    data = _mapping(data, "catalog")
    _boolean(allow_stub, "allow_stub")
    _boolean(allow_metered, "allow_metered")
    if isinstance(allowed_house_hosts, (str, bytes, Mapping)):
        raise ValueError("allowed_house_hosts_must_be_host_sequence")
    house_hosts = frozenset(_hostname(host) for host in allowed_house_hosts)
    if set(data) - {"lanes", "aliases", "budget_cap_micros", "caller_policies"}:
        raise ValueError("unknown_catalog_field")
    budget = _budget(data.get("budget_cap_micros", 0))
    raw_lanes = data.get("lanes")
    if not isinstance(raw_lanes, (list, tuple)):
        raise ValueError("lanes_must_be_sequence")
    lanes: list[CatalogLane] = []
    names: set[str] = set()
    lane_fields = {field.name for field in fields(CatalogLane)}
    for raw in raw_lanes:
        lane = _mapping(raw, "lane")
        if set(lane) - lane_fields:
            raise ValueError("unknown_lane_field")
        name = lane["name"] = _text(lane.get("name"), "lane_name")
        if name in names:
            raise ValueError("duplicate_lane_name")
        kind = _text(lane.get("adapter_kind"), "adapter_kind")
        if kind not in ADAPTER_KINDS:
            raise ValueError("unknown_adapter_kind")
        if kind == "stub" and not allow_stub:
            raise ValueError("stub_requires_explicit_opt_in")
        service = lane["service"] = _text(lane.get("service", name), "service")
        lane["enabled"] = _boolean(lane.get("enabled", True), "enabled")
        lane["is_local"] = _boolean(lane.get("is_local", False), "is_local")
        lane["command"] = _strings(lane.get("command", ()), "command")
        if kind == "cli" and not lane["command"]:
            raise ValueError("cli_requires_command")
        executable = lane["command"][0].replace("\\", "/").rsplit("/", 1)[-1] if lane["command"] else ""
        is_claude = "claude" in {name.casefold(), service.casefold(), executable.casefold()}
        roles = ("review", "council") if is_claude else ("author", "review", "council")
        lane["allowed_roles"] = _strings(lane.get("allowed_roles", roles), "allowed_roles")
        if not lane["allowed_roles"] or set(lane["allowed_roles"]) - set(roles):
            raise ValueError("forbidden_lane_role")
        endpoint = lane.get("endpoint_url")
        if endpoint is not None:
            endpoint = lane["endpoint_url"] = _endpoint(endpoint)
        if kind in {"openai-http", "ollama-http"} and endpoint is None:
            raise ValueError("http_adapter_requires_endpoint_url")
        if lane["is_local"] and not _verified_local(endpoint, house_hosts):
            raise ValueError("unverified_local_endpoint")
        cost_mode = lane["cost_mode"] = _text(lane.get("cost_mode", "unmetered"), "cost_mode")
        lane["budget_cap_micros"] = _budget(lane.get("budget_cap_micros", budget))
        if service.casefold() == "openrouter" or cost_mode.casefold() == "metered":
            if not (allow_metered and raw.get("enabled") is True and lane["budget_cap_micros"] > 0):
                raise ValueError("metered_requires_explicit_enable_budget_and_opt_in")
        for key in ("model", "api_key_file", "api_key_cred_name", "hold"):
            if lane.get(key) is not None:
                lane[key] = _text(lane[key], key)
        if lane.get("api_key_file") and lane.get("api_key_cred_name"):
            raise ValueError("ambiguous_api_key_reference")
        if lane.get("metadata") is not None:
            lane["metadata"] = _mapping(lane["metadata"], "metadata")
        lanes.append(CatalogLane(**lane))
        names.add(name)
    aliases = _mapping(data.get("aliases", {}), "aliases")
    for alias, target in aliases.items():
        _text(alias, "alias")
        _text(target, "alias_target")
        if alias in names or target not in names:
            raise ValueError("invalid_alias_target_or_collision")
    policies = _mapping(data.get("caller_policies", {}), "caller_policies")
    return CatalogConfig(tuple(lanes), aliases, budget, policies)


def load_catalog(
    path: str | Path, *, allow_stub: bool = False,
    allow_metered: bool = False, allowed_house_hosts=(),
) -> CatalogConfig:
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".json":
        with path.open("r", encoding="utf-8") as stream:
            data = json.load(stream)
    elif suffix == ".toml":
        with path.open("rb") as stream:
            data = tomllib.load(stream)
    else:
        raise ValueError("catalog_format_must_be_json_or_toml")
    return parse_catalog(
        data, allow_stub=allow_stub, allow_metered=allow_metered,
        allowed_house_hosts=allowed_house_hosts,
    )


def default_gen5_catalog_data() -> dict:
    lanes = []
    for name in CLI_NAMES:
        lane = {
            "name": name, "service": name, "adapter_kind": "cli",
            "command": [name], "enabled": name != "cursor-agent",
            "allowed_roles": ["review", "council"] if name == "claude" else ["author", "review", "council"],
        }
        if name == "cursor-agent":
            lane["hold"] = "upstream_hold_pending_clearance"
            lane["metadata"] = {"hold_source": "Mark 2026-12-01; Helm 04:09Z"}
        lanes.append(lane)
    for name, kind in (("erebor-ai", "openai-http"), ("aule-llama-swap", "openai-http")):
        lanes.append({
            "name": name, "service": name, "adapter_kind": kind,
            "endpoint_url": f"http://{name}/v1", "enabled": True,
            "is_local": True, "cost_mode": "unmetered",
            "metadata": {"endpoint_requires_deployment_verification": True},
        })
    lanes.append({
        "name": "openrouter", "service": "openrouter",
        "adapter_kind": "openai-http", "enabled": False,
        "endpoint_url": "https://openrouter.ai/api/v1",
        "cost_mode": "metered", "budget_cap_micros": 0,
    })
    return {"lanes": lanes, "aliases": {}, "budget_cap_micros": 0, "caller_policies": {}}
