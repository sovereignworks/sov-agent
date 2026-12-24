"""Fail-closed named-task grant policy and worst-case cost bounding for paid lanes.

Enforces architecture decision da845f7d:
- Named tasks only (no wildcard / all-tasks switch).
- Each grant binds caller, task_id, expiry, cumulative task budget, permitted data classes,
  approved hosting providers, exact models, required max_price, and max_output_tokens.
- Computes conservative pre-dispatch worst-case cost bound before any request leaves the host.
"""

from __future__ import annotations

import json
import math
import os
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_MAX_CALL_USD = 0.50
DEFAULT_MAX_DAY_USD = 5.00
DEFAULT_MAX_TOTAL_USD = 20.00
DEFAULT_MAX_OUTPUT_TOKENS = 4096
MAX_OUTPUT_TOKENS_CEILING = 65536
DEFAULT_PAID_GRANT_PATH = "/etc/sovworks/openrouter_grant.json"
DEFAULT_OPENROUTER_ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"
BLOCKED_CALLERS = frozenset({"hq-director", "story-coach", "finance", "household"})
PERMITTED_DATA_CLASSES = frozenset({"code", "book", "synthetic_test", "public_docs", "external_ok"})
FORBIDDEN_DATA_CLASSES = frozenset({"household", "finance", "pii", "credentials", "secrets"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_GRANT_BYTES = 65_536
_FRAMING_OVERHEAD_TOKENS = 256
_IMAGE_TOKENS_UPPER = 4096


class PaidBudgetExceeded(RuntimeError):
    """Raised when a paid call would exceed per-call, per-task, daily, total, or worst-case caps."""


class PaidPolicyDenied(PermissionError):
    """Raised when a caller, grant, data class, provider, model, or selector violates paid isolation."""


class PaidSettlementConflict(RuntimeError):
    """Raised when a late settlement conflicts with an already-settled call."""


def validate_openrouter_endpoint(endpoint: str) -> str:
    ep = str(endpoint or "").strip() or DEFAULT_OPENROUTER_ENDPOINT
    p = urlparse(ep)
    if not p.hostname or p.username or p.password:
        raise ValueError("invalid_openrouter_endpoint")
    if p.scheme == "https" or (p.scheme == "http" and p.hostname in _LOOPBACK_HOSTS):
        return ep
    raise ValueError("invalid_openrouter_endpoint")


def validate_lane_endpoint_and_paid(lane, client: str) -> None:
    ep = str(lane.endpoint or "").strip()
    if client == "local":
        p = urlparse(ep)
        if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
            raise ValueError("invalid_local_endpoint")
    elif client == "openrouter":
        ep = validate_openrouter_endpoint(ep)
    elif ep:
        raise ValueError("endpoint_only_for_local_client")
    object.__setattr__(lane, "endpoint", ep)
    is_paid = bool(lane.paid or client == "openrouter")
    object.__setattr__(lane, "paid", is_paid)
    object.__setattr__(lane, "explicit_only", bool(lane.explicit_only or is_paid))
    cap = float(lane.max_call_usd)
    if is_paid and (not math.isfinite(cap) or cap <= 0 or cap > DEFAULT_MAX_CALL_USD):
        raise ValueError("invalid_paid_max_call_usd")
    object.__setattr__(lane, "max_call_usd", cap)


def explicit_lane_allowed(
    lane, sel: dict[str, str], *, allow_explicit_only: bool, writable_workspace: bool, po_call: bool,
) -> bool:
    if not (lane.explicit_only or lane.paid):
        return True
    return bool(
        allow_explicit_only and not writable_workspace and not po_call
        and sel.get("client") == lane.client and sel.get("model") == lane.model
    )


def _read_grant_file(grant_path: str | Path | None) -> dict:
    if not grant_path:
        raise PaidPolicyDenied("paid_grant_disabled")
    path = Path(grant_path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        raise PaidPolicyDenied("paid_grant_disabled") from exc
    try:
        raw = os.read(fd, _MAX_GRANT_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > _MAX_GRANT_BYTES:
        raise PaidPolicyDenied("paid_grant_invalid")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError) as exc:
        raise PaidPolicyDenied("paid_grant_invalid") from exc
    if not isinstance(data, dict):
        raise PaidPolicyDenied("paid_grant_invalid")
    return data


def _parse_bounded_cap(raw: object, ceiling: float) -> float:
    if raw is None:
        return ceiling
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw) or float(raw) <= 0:
        raise PaidPolicyDenied("paid_grant_invalid")
    return min(float(raw), ceiling)


def _normalize_named_list(raw: object, *, lower: bool = False) -> tuple[str, ...]:
    if not isinstance(raw, list) or not raw:
        raise PaidPolicyDenied("paid_grant_invalid")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise PaidPolicyDenied("paid_grant_invalid")
        val = item.strip().lower() if lower else item.strip()
        if "*" in val:
            raise PaidPolicyDenied("paid_wildcard_forbidden")
        if val not in seen:
            seen.add(val)
            out.append(val)
    return tuple(out)


def _validate_data_classes(raw: object) -> tuple[str, ...]:
    classes = _normalize_named_list(raw, lower=True)
    if any(c in FORBIDDEN_DATA_CLASSES or c not in PERMITTED_DATA_CLASSES for c in classes):
        raise PaidPolicyDenied("paid_data_class_forbidden")
    return classes


def _validate_required_max_price(raw: object) -> dict[str, float]:
    if not isinstance(raw, dict) or (set(raw) - {"prompt", "completion", "request", "image"}):
        raise PaidPolicyDenied("paid_max_price_required")
    if "prompt" not in raw or "completion" not in raw:
        raise PaidPolicyDenied("paid_max_price_required")
    out: dict[str, float] = {}
    for k, v in raw.items():
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or float(v) < 0:
            raise PaidPolicyDenied("paid_grant_invalid")
        out[str(k)] = float(v)
    if out["prompt"] <= 0 or out["completion"] <= 0:
        raise PaidPolicyDenied("paid_max_price_required")
    return out


def _validate_max_output_tokens(raw: object) -> int:
    val = DEFAULT_MAX_OUTPUT_TOKENS if raw is None else raw
    if isinstance(val, bool) or not isinstance(val, int) or not 1 <= val <= MAX_OUTPUT_TOKENS_CEILING:
        raise PaidPolicyDenied("paid_grant_invalid")
    return val


def validate_grant_entry(entry: object) -> dict:
    if not isinstance(entry, dict):
        raise PaidPolicyDenied("paid_grant_invalid")
    task_id = str(entry.get("task_id") or "").strip()
    caller = str(entry.get("caller") or "").strip()
    if not task_id or "*" in task_id or not caller or "*" in caller:
        raise PaidPolicyDenied("paid_wildcard_forbidden")
    if caller.lower() in BLOCKED_CALLERS:
        raise PaidPolicyDenied("caller_forbidden_on_paid_host")
    exp = entry.get("expires_at")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or not math.isfinite(exp):
        raise PaidPolicyDenied("paid_grant_invalid")
    if entry.get("task_budget_usd") is None:
        raise PaidPolicyDenied("paid_grant_invalid")
    return {
        "task_id": task_id,
        "caller": caller,
        "expires_at": float(exp),
        "task_budget_usd": _parse_bounded_cap(entry.get("task_budget_usd"), DEFAULT_MAX_TOTAL_USD),
        "max_call_usd": _parse_bounded_cap(entry.get("max_call_usd"), DEFAULT_MAX_CALL_USD),
        "max_day_usd": _parse_bounded_cap(entry.get("max_day_usd"), DEFAULT_MAX_DAY_USD),
        "max_total_usd": _parse_bounded_cap(entry.get("max_total_usd"), DEFAULT_MAX_TOTAL_USD),
        "allowed_data_classes": _validate_data_classes(entry.get("allowed_data_classes")),
        "allowed_providers": _normalize_named_list(entry.get("allowed_providers")),
        "allowed_models": _normalize_named_list(entry.get("allowed_models")),
        "max_price": _validate_required_max_price(entry.get("max_price")),
        "max_output_tokens": _validate_max_output_tokens(entry.get("max_output_tokens")),
        "note": str(entry.get("note") or "").strip(),
    }


def _validate_call_data_classes(input_tiers: list[str] | tuple[str, ...] | None) -> tuple[str, ...]:
    if not input_tiers or not isinstance(input_tiers, (list, tuple)):
        raise PaidPolicyDenied("paid_data_class_required")
    out: list[str] = []
    for raw in input_tiers:
        if not isinstance(raw, str) or not raw.strip():
            raise PaidPolicyDenied("paid_data_class_required")
        val = raw.strip().lower()
        if val in FORBIDDEN_DATA_CLASSES or val not in PERMITTED_DATA_CLASSES:
            raise PaidPolicyDenied("paid_data_class_forbidden")
        out.append(val)
    return tuple(out)


def _find_matching_grant(grants: object, caller: str, sid: str) -> dict:
    if not isinstance(grants, list) or not grants:
        raise PaidPolicyDenied("paid_task_not_authorized")
    caller_str = str(caller).strip()
    for raw_entry in grants:
        parsed = validate_grant_entry(raw_entry)
        if parsed["task_id"] == sid and parsed["caller"] == caller_str:
            return parsed
    raise PaidPolicyDenied("paid_task_not_authorized")


def check_paid_grant(
    grant_path: str | Path | None,
    *,
    caller: str,
    story_id: str | None,
    model: str,
    input_tiers: list[str] | tuple[str, ...] | None,
    now: float | None = None,
) -> dict:
    """Fail-closed named-task check binding caller, task, expiry, budget, data class, provider, and model."""
    if str(caller or "").strip().lower() in BLOCKED_CALLERS:
        raise PaidPolicyDenied("caller_forbidden_on_paid_host")
    data = _read_grant_file(grant_path)
    if data.get("enabled") is not True:
        raise PaidPolicyDenied("paid_grant_disabled")
    sid = story_id.strip() if isinstance(story_id, str) else ""
    if not sid or "*" in sid:
        raise PaidPolicyDenied("paid_task_not_authorized")
    call_classes = _validate_call_data_classes(input_tiers)
    matched = _find_matching_grant(data.get("grants"), caller, sid)
    ts = time.time() if now is None else float(now)
    if ts >= matched["expires_at"]:
        raise PaidPolicyDenied("paid_grant_expired")
    if str(model or "").strip() not in matched["allowed_models"]:
        raise PaidPolicyDenied("paid_model_not_authorized")
    if any(c not in matched["allowed_data_classes"] for c in call_classes):
        raise PaidPolicyDenied("paid_data_class_not_authorized")
    return matched


def compute_worst_case_cost_usd(
    prompt: str,
    *,
    attachments: tuple = (),
    max_price: dict[str, float],
    max_output_tokens: int,
) -> float:
    """Conservative mathematical upper bound on single-call USD cost before dispatch."""
    prompt_bytes = len(str(prompt or "").encode("utf-8"))
    input_tokens_upper = max(1, prompt_bytes) + _FRAMING_OVERHEAD_TOKENS
    att_count = len(attachments or ())
    image_fee = 0.0
    if att_count > 0:
        if "image" not in max_price:
            raise PaidPolicyDenied("paid_image_price_required")
        input_tokens_upper += att_count * _IMAGE_TOKENS_UPPER
        image_fee = att_count * float(max_price["image"])
    prompt_cost = (input_tokens_upper / 1_000_000.0) * float(max_price["prompt"])
    completion_cost = (int(max_output_tokens) / 1_000_000.0) * float(max_price["completion"])
    request_fee = float(max_price.get("request", 0.0))
    return prompt_cost + completion_cost + request_fee + image_fee


def _atomic_write_json(target: Path, payload: dict) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".openrouter-grant-", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def write_paid_grants(
    grant_path: str | Path,
    *,
    enabled: bool,
    grants: list[dict] | tuple[dict, ...] = (),
    now: float | None = None,
) -> dict:
    """Atomically write named-task paid grant policy (no secrets stored; symlinks & wildcards refused)."""
    target = Path(grant_path)
    if target.is_symlink():
        raise ValueError("grant_symlink_refused")
    validated = [validate_grant_entry(g) for g in grants] if enabled else []
    if enabled and not validated:
        raise ValueError("enabled_grant_requires_named_tasks")
    serializable = [
        {
            **g,
            "allowed_data_classes": list(g["allowed_data_classes"]),
            "allowed_providers": list(g["allowed_providers"]),
            "allowed_models": list(g["allowed_models"]),
        }
        for g in validated
    ]
    ts = time.time() if now is None else float(now)
    payload = {"enabled": bool(enabled), "grants": serializable, "updated_at": ts}
    _atomic_write_json(target, payload)
    return payload


def read_active_grants_snapshot(grant_path: str | Path | None, ts: float) -> tuple[bool, list[dict]]:
    try:
        data = _read_grant_file(grant_path)
    except PaidPolicyDenied:
        return False, []
    if data.get("enabled") is not True or not isinstance(data.get("grants"), list):
        return False, []
    active: list[dict] = []
    for raw in data["grants"]:
        try:
            parsed = validate_grant_entry(raw)
        except PaidPolicyDenied:
            continue
        if ts < parsed["expires_at"]:
            active.append({
                "task_id": parsed["task_id"],
                "caller": parsed["caller"],
                "expires_at": parsed["expires_at"],
                "task_budget_usd": parsed["task_budget_usd"],
                "max_output_tokens": parsed["max_output_tokens"],
                "max_price": dict(parsed["max_price"]),
                "allowed_data_classes": list(parsed["allowed_data_classes"]),
                "allowed_providers": list(parsed["allowed_providers"]),
                "allowed_models": list(parsed["allowed_models"]),
                "note": parsed["note"],
            })
    return True, active
