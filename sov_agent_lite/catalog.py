"""Fail-closed, data-driven provider catalog.

Default house endpoints require an explicit hostname allowlist. The disabled
OpenRouter declaration intentionally fails parsing until explicitly enabled,
budgeted, and authorized, or removed from the supplied catalog.
"""

from __future__ import annotations

import inspect
import ipaddress
import json
import re
import tomllib
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

VALID_REVIEW_TIERS = frozenset({"smoke_only", "standard", "top"})
TOP_TIER_REVIEW_CAPABILITY = "top_tier_review"
SMOKE_CAPABILITY = "smoke"
_SMOKE_ONLY_MODEL_RE = re.compile(r"(?<![a-z])(?:haiku|mini|nano|flash|lite|small)(?![a-z])|(?<![0-9])(?:[1-9]|1[0-9]|20)b(?![a-z0-9])")


def is_smoke_only_model(model: str | None) -> bool:
    return isinstance(model, str) and _SMOKE_ONLY_MODEL_RE.search(model.casefold()) is not None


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
    review_tier: str | None = None
    capabilities: tuple[str, ...] = ()
    allowed_hosts: tuple[str, ...] = ()
    cost_per_call_micros: int = 0
    explicit_only: bool = False

    def __post_init__(self):
        if self.review_tier is None:
            object.__setattr__(self, "review_tier", "smoke_only" if is_smoke_only_model(self.model) else "standard")
        if not isinstance(self.review_tier, str) or self.review_tier not in VALID_REVIEW_TIERS:
            raise ValueError("invalid_review_tier")
        capabilities = _strings(self.capabilities, "capabilities")
        if self.review_tier == "top" and (
            not isinstance(self.model, str) or not self.model.strip()
        ):
            raise ValueError("top_tier_requires_explicit_model")
        if is_smoke_only_model(self.model) and self.review_tier != "smoke_only":
            raise ValueError("smoke_only_model_requires_smoke_only_tier")
        if TOP_TIER_REVIEW_CAPABILITY in capabilities and self.review_tier != "top":
            raise ValueError("top_tier_review_capability_requires_top_tier")
        if self.review_tier == "smoke_only" and "review" in self.allowed_roles:
            raise ValueError("smoke_only_lane_cannot_have_review_role")
        object.__setattr__(self, "capabilities", capabilities)

    def to_lane_spec(self):
        from sov_agent_lite.router import LaneSpec

        if not self.enabled:
            raise ValueError("disabled_lane_cannot_be_routed")
        import shlex

        metadata = self.metadata or {}
        return LaneSpec(
            client=self.name,
            service=self.service,
            model=self.model,
            family=metadata.get("family", self.service or self.name),
            workers=metadata.get("workers", 1),
            is_local=self.is_local,
            endpoint_url=self.endpoint_url or "",
            binary=shlex.join(self.command),
            cost_mode=(
                "metered" if self.cost_mode == "metered"
                else ("free" if self.is_local else "subscription")
            ),
            cost_per_call_micros=self.cost_per_call_micros,
            adapter_kind=self.adapter_kind,
            allowed_hosts=self.allowed_hosts,
            review_tier=self.review_tier,
            capabilities=self.capabilities,
            allowed_roles=self.allowed_roles,
            explicit_only=self.explicit_only,
        )


@dataclass(frozen=True)
class CatalogConfig:
    lanes: tuple[CatalogLane, ...]
    aliases: dict
    budget_cap_micros: int
    caller_policies: dict
    allowed_house_hosts: tuple[str, ...] = ()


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
    allowed_house_hosts = tuple(allowed_house_hosts)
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
        lane["explicit_only"] = _boolean(lane.get("explicit_only", False), "explicit_only")
        lane["is_local"] = _boolean(lane.get("is_local", False), "is_local")
        lane["command"] = _strings(lane.get("command", ()), "command")
        if kind == "cli" and not lane["command"]:
            raise ValueError("cli_requires_command")
        executable = lane["command"][0].replace("\\", "/").rsplit("/", 1)[-1] if lane["command"] else ""
        is_claude = "claude" in {name.casefold(), service.casefold(), executable.casefold()}
        review_tier = lane.get("review_tier", None)
        if review_tier is not None and (
            not isinstance(review_tier, str) or review_tier not in VALID_REVIEW_TIERS
        ):
            raise ValueError("invalid_review_tier")
        lane["review_tier"] = review_tier
        if review_tier is None:
            review_tier = "smoke_only" if is_smoke_only_model(lane.get("model")) else "standard"
        if review_tier == "top" and (
            not isinstance(lane.get("model"), str) or not lane["model"].strip()
        ):
            raise ValueError("top_tier_requires_explicit_model")
        lane["capabilities"] = _strings(lane.get("capabilities", ()), "capabilities")
        roles = ("review", "council") if is_claude else ("author", "review", "council")
        default_roles = roles
        if review_tier == "smoke_only":
            default_roles = tuple(role for role in roles if role != "review")
            roles = default_roles + ("smoke",)
        lane["allowed_roles"] = _strings(lane.get("allowed_roles", default_roles), "allowed_roles")
        if review_tier == "smoke_only" and "review" in lane["allowed_roles"]:
            raise ValueError("smoke_only_lane_cannot_have_review_role")
        if not lane["allowed_roles"] or set(lane["allowed_roles"]) - set(roles):
            raise ValueError("forbidden_lane_role")
        endpoint = lane.get("endpoint_url")
        if endpoint is not None:
            endpoint = lane["endpoint_url"] = _endpoint(endpoint)
        if kind in {"openai-http", "ollama-http"} and endpoint is None:
            raise ValueError("http_adapter_requires_endpoint_url")
        if lane["is_local"] and not _verified_local(endpoint, house_hosts):
            raise ValueError("unverified_local_endpoint")
        lane["allowed_hosts"] = tuple(allowed_house_hosts) if lane["is_local"] and endpoint else ()
        lane["cost_per_call_micros"] = _budget(lane.get("cost_per_call_micros", 0))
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
    return CatalogConfig(
        tuple(lanes), aliases, budget, policies,
        allowed_house_hosts=tuple(allowed_house_hosts),
    )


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
    top_models = {
        "claude": "claude-opus-4-5",
        "codex": "gpt-6.2-sol",
        "agy": "gemini-4-neon-high",
        "grok-build": "grok-4.7",
        "muse": "muse-wonder-1.0",
    }
    lanes = []
    for name in CLI_NAMES:
        lane = {
            "name": name, "service": name, "adapter_kind": "cli",
            "command": [name], "enabled": name != "cursor-agent",
            "allowed_roles": ["review", "council"] if name == "claude" else ["author", "review", "council"],
        }
        if name in top_models:
            lane.update(
                model=top_models[name], review_tier="top",
                capabilities=(TOP_TIER_REVIEW_CAPABILITY,),
            )
        if name == "cursor-agent":
            lane["hold"] = "upstream_hold_pending_clearance"
            lane["metadata"] = {"hold_source": "Mark 2026-12-01; Helm 04:09Z"}
        lanes.append(lane)
    lanes.append({
        "name": "claude-smoke", "service": "claude", "adapter_kind": "cli",
        "command": ["claude"], "model": "claude-haiku-4-5",
        "review_tier": "smoke_only", "capabilities": (SMOKE_CAPABILITY,),
        "allowed_roles": ("smoke",), "enabled": True,
    })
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


def default_catalog() -> dict:
    """Return default declarations requiring validation through parse_catalog."""
    return default_gen5_catalog_data()
