"""Lane selector resolution, capability matching, auth/queue/memory admission, and refusal helpers."""
from __future__ import annotations

import os
import time
from typing import TYPE_CHECKING

from . import auth_gate, resilience
from .adapters import kill_process_group
from .vendor_adapters import CLIENT_CAPABILITIES, VISION_CLIENTS, att_prompt_overhead

if TYPE_CHECKING:
    from .router import LaneSpec, RouterStore


class _NoCapacity(LookupError, RuntimeError):
    """All matched lanes are temporarily busy/unavailable (HTTP 503), not disallowed."""


_SELECTOR_KEYS = frozenset({"client", "service", "model", "family", "review_tier", "capability"})


def validate_selector_dict(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict) or (set(raw) - _SELECTOR_KEYS) or any(not isinstance(k, str) or not isinstance(v, str) or not v.strip() for k, v in raw.items()):
        raise ValueError("invalid_selector")
    return {str(k): str(v).strip() for k, v in raw.items()}


def resolve_select_candidates(aliases: dict[str, tuple[dict[str, str], ...]], select: dict | None) -> tuple[dict[str, str], ...]:
    if not select:
        return ({},)
    if not isinstance(select, dict):
        raise ValueError("invalid_selector")  # noqa: TRY004
    res = dict(select)
    alias = res.pop("alias", None)
    overrides = validate_selector_dict(res)
    if alias is None:
        return (overrides,)
    if not isinstance(alias, str):
        raise ValueError("unknown_alias")  # noqa: TRY004
    alias_key = alias.strip()
    if alias_key not in aliases:
        raise ValueError("unknown_alias")
    out: list[dict[str, str]] = []
    seen: set[tuple[tuple[str, str], ...]] = set()
    for cand in aliases[alias_key]:
        merged = validate_selector_dict({**cand, **overrides})
        sig = tuple(sorted(merged.items()))
        if sig not in seen:
            seen.add(sig)
            out.append(merged)
    return tuple(out)


def selector_matches_lane_fields(lane: LaneSpec, sel: dict[str, str]) -> bool:
    return not any((v not in lane.capabilities if k == "capability" else getattr(lane, k) != v) for k, v in sel.items())


def lane_matches_selector(
    lane: LaneSpec, sel: dict[str, str], exclude_family: str | None,
    *, writable_workspace: bool, po_call: bool, has_attachments: bool = False,
) -> bool:
    if has_attachments and lane.client not in VISION_CLIENTS:
        return False
    if lane.client == "local" and (writable_workspace or po_call):
        return False
    if po_call and "po" not in lane.allowed_roles:
        return False
    if not po_call and writable_workspace and lane.allowed_roles and "author" not in lane.allowed_roles:
        return False
    if exclude_family and lane.family.casefold() == exclude_family.casefold():
        return False
    return selector_matches_lane_fields(lane, sel)


def raise_unmatched_lane(
    lanes: list[LaneSpec], candidates: tuple[dict[str, str], ...],
    *, matched_disallowed: bool, matched_allowed: bool, matched_no_vision: bool = False, too_long_msg: str = "",
) -> None:
    if matched_allowed:
        raise _NoCapacity("no_capacity")
    if matched_no_vision:
        raise ValueError("this lane can't take pictures")
    if too_long_msg:
        raise ValueError(too_long_msg)
    if matched_disallowed:
        raise PermissionError("lane_not_allowed_for_caller")
    if not any(selector_matches_lane_fields(lane, sel) for sel in candidates for lane in lanes):
        raise PermissionError("lane_not_configured")
    raise _NoCapacity("no_capacity")


def choose_lane(
    store: RouterStore, candidates: tuple[dict[str, str], ...], exclude_family: str | None,
    *, caller: str, writable_workspace: bool, po_call: bool = False,
    has_attachments: bool = False, att_mimes: tuple[str, ...] = (), prompt_chars: int = 0, queue_ticket: object | None = None, timeout_s: float = 0.0,
) -> LaneSpec:
    policy = store.caller_policies.get(caller) or {}
    allowed_clients, allowed_models = policy.get("allowed_clients"), policy.get("allowed_models")
    backoffs = resilience.active_lane_backoffs(store._conn)
    matched_disallowed = matched_allowed = matched_no_vision = False
    max_fit_chars = max_fit_eff = 0
    auth_blocked_reason: str | None = None
    busy_info: tuple[str, int, int] | None = None
    reap_cb = lambda pgid, ticks: kill_process_group(pgid, grace_s=0.1, expected_ticks=ticks)
    total_n = auth_gate.total_running_count(store._conn) if store.max_total_workers is not None else 0
    if store.max_total_workers is not None and total_n >= store.max_total_workers and resilience.reap_expired_running(store._conn, on_kill=reap_cb):
        total_n = auth_gate.total_running_count(store._conn)
    machine_full = store.max_total_workers is not None and (total_n >= store.max_total_workers or not store._login_queue.can_acquire("login:machine", queue_ticket))
    mem_ok, mem_free, mem_need = store._mem_gate.check(time.monotonic())
    mem_full = store._mem_gate.min_free_mb is not None and (not mem_ok or not store._login_queue.can_acquire("login:memory", queue_ticket))
    for sel in candidates:
        if (allowed_clients is not None and sel.get("client") and sel["client"] not in allowed_clients) or (allowed_models is not None and sel.get("model") and sel["model"] not in allowed_models):
            matched_disallowed = True
            continue
        for lane in store.lanes:
            if not lane_matches_selector(lane, sel, exclude_family, writable_workspace=writable_workspace, po_call=po_call, has_attachments=False):
                continue
            if (allowed_clients is not None and lane.client not in allowed_clients) or (allowed_models is not None and lane.model not in allowed_models):
                matched_disallowed = True
                continue
            caps = CLIENT_CAPABILITIES.get(lane.client, {})
            if has_attachments and lane.client not in VISION_CLIENTS:
                matched_no_vision = True
                continue
            eff_chars = prompt_chars + (att_prompt_overhead(att_mimes) if (att_mimes and caps.get("vision_mode") == "tool_read") else 0)
            if lane.max_prompt_chars is not None and eff_chars > lane.max_prompt_chars:
                if lane.max_prompt_chars >= max_fit_chars:
                    max_fit_chars, max_fit_eff = lane.max_prompt_chars, eff_chars
                continue
            matched_allowed = True
            login_key = auth_gate.login_scope_key(lane.client)
            eff_margin = max(store.auth_refresh_margin_s, timeout_s + float(os.environ.get("SOV_CLAUDE_RENEW_WINDOW_S", "300"))) if lane.client == "claude" else store.auth_refresh_margin_s
            ok_auth, auth_err = auth_gate.check_login_admission(lane.client, conn=store._conn, host_home=store.auth_check_home, lock_dir=store.renew_lock_dir, refresh_margin_s=eff_margin, backoffs=backoffs, clear_hold_fn=resilience.clear_auth_hold_if_renewed)
            if not ok_auth:
                busy_info = (busy_info or (login_key, 0, lane.workers)) if (lane.client == "claude" and auth_err in ("login_renew_in_progress", "claude_access_expired")) else busy_info
                auth_blocked_reason = auth_blocked_reason or (None if (lane.client == "claude" and auth_err in ("login_renew_in_progress", "claude_access_expired")) else auth_err)
                continue
            if lane.key in backoffs or login_key in backoffs:
                continue
            n = int(store._conn.execute("SELECT count(*) AS n FROM runs WHERE lane_key=? AND state IN ('running', 'cancelling')", (lane.key,)).fetchone()["n"])
            if n >= lane.workers and resilience.reap_expired_running(store._conn, on_kill=reap_cb):
                n = int(store._conn.execute("SELECT count(*) AS n FROM runs WHERE lane_key=? AND state IN ('running', 'cancelling')", (lane.key,)).fetchone()["n"])
            login_cap = store.login_workers.get(login_key)
            login_n = auth_gate.login_scope_running_count(store._conn, login_key) if login_cap is not None else n
            if not store._login_queue.can_acquire(login_key, queue_ticket) or (login_cap is not None and n < lane.workers and login_n >= login_cap):
                busy_info = busy_info or (login_key, login_n, login_cap if login_cap is not None else lane.workers)
                continue
            if n < lane.workers and not machine_full and not mem_full:
                return lane
            busy_info = busy_info or (("login:memory", mem_free, mem_need) if (n < lane.workers and not machine_full and mem_full) else ("login:machine", total_n, store.max_total_workers) if (n < lane.workers and store.max_total_workers is not None) else (login_key, n, lane.workers))
    if busy_info is not None:
        raise auth_gate.LoginBusyError(busy_info[0], busy_info[1], busy_info[2], store._login_queue.waiting(busy_info[0]))
    if auth_blocked_reason is not None:
        raise _NoCapacity(f"auth_unavailable:{auth_blocked_reason}")
    too_long = f"prompt_too_long:{max_fit_eff}>{max_fit_chars}" if max_fit_chars else ""
    raise_unmatched_lane(lanes=store.lanes, candidates=candidates, matched_disallowed=matched_disallowed, matched_allowed=matched_allowed, matched_no_vision=matched_no_vision, too_long_msg=too_long)
    raise AssertionError("unreachable")
