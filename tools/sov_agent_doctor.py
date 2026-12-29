#!/usr/bin/env python3
"""Read-only SOV-AGENT host doctor (zero provider calls, zero writes, zero secrets)."""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DOCTOR_SCHEMA_VERSION = "sov.agent.doctor@1"
CODEX_REFRESH_MAX_AGE_S = 7.95 * 86400.0
DEFAULT_EXPIRY_MARGIN_S = 60.0
_ISO_FRAC_RE = re.compile(r"(\.\d{6})\d+")
_AUTH_RELPATHS: dict[str, tuple[str, ...]] = {
    "codex": (".codex", "auth.json"),
    "grok": (".grok", "auth.json"),
    "grok-build": (".grok", "auth.json"),
    "claude": (".claude", ".credentials.json"),
    "cursor": ("cursor-lane-home", ".config", "cursor", "auth.json"),
    "muse": (".config", "muse", "auth.json"),
    "agy": (".gemini", "antigravity-cli", "antigravity-oauth-token"),
}


def _iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).isoformat().replace("+00:00", "Z")


def _parse_iso(value: Any) -> float | None:
    if not isinstance(value, str) or not (text := value.strip()):
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(_ISO_FRAC_RE.sub(r"\1", text))
    except ValueError:
        return None
    return (dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt).timestamp()


def _epoch_s(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return None
    return float(value) / 1000.0 if float(value) > 1e12 else float(value)


def _jwt_exp(token: Any) -> float | None:
    if not isinstance(token, str) or token.count(".") != 2:
        return None
    seg = token.split(".")[1]
    seg += "=" * (-len(seg) % 4)
    try:
        claims = json.loads(base64.urlsafe_b64decode(seg))
    except (ValueError, TypeError):
        return None
    return _epoch_s(claims.get("exp")) if isinstance(claims, dict) else None


def _check_codex(data: dict[str, Any], now: float, margin_s: float) -> dict[str, Any]:
    if isinstance(data.get("OPENAI_API_KEY"), str) and data["OPENAI_API_KEY"].strip():
        return {"ready": False, "reason": "codex_api_key_forbidden_on_subscription_lane"}
    ref = _parse_iso(data.get("last_refresh"))
    if ref is None:
        return {"ready": False, "reason": "codex_missing_last_refresh"}
    due_at = ref + CODEX_REFRESH_MAX_AGE_S
    if now >= due_at:
        return {"ready": False, "reason": "codex_refresh_due", "refresh_due_at": _iso_utc(due_at)}
    toks = data.get("tokens")
    exp = _jwt_exp(toks.get("access_token")) if isinstance(toks, dict) else None
    if exp is None or exp <= now + margin_s:
        return {"ready": False, "reason": "codex_access_expired", "refresh_due_at": _iso_utc(due_at)}
    return {"ready": True, "reason": "ok", "refresh_due_at": _iso_utc(due_at), "hours_until_refresh_due": round((due_at - now) / 3600.0, 2)}


def _check_claude(data: dict[str, Any], now: float, margin_s: float) -> dict[str, Any]:
    oa = data.get("claudeAiOauth")
    if not isinstance(oa, dict):
        return {"ready": False, "reason": "claude_missing_oauth"}
    exp, rexp = _epoch_s(oa.get("expiresAt")), _epoch_s(oa.get("refreshTokenExpiresAt"))
    if exp is None or exp <= now + margin_s:
        return {"ready": False, "reason": "claude_access_expired"}
    if rexp is not None and rexp <= now:
        return {"ready": False, "reason": "claude_refresh_expired"}
    return {"ready": True, "reason": "ok", "access_expires_at": _iso_utc(exp), "hours_remaining": round((exp - now) / 3600.0, 2)}


def _check_grok(data: dict[str, Any], now: float, margin_s: float) -> dict[str, Any]:
    exps = [_parse_iso(v.get("expires_at")) for v in data.values() if isinstance(v, dict) and "expires_at" in v]
    valid = [e for e in exps if e is not None]
    if not exps or len(valid) != len(exps):
        return {"ready": False, "reason": "grok_missing_expires_at"}
    earliest = min(valid)
    if earliest <= now + margin_s:
        return {"ready": False, "reason": "grok_expired", "expires_at": _iso_utc(earliest)}
    return {"ready": True, "reason": "ok", "expires_at": _iso_utc(earliest)}


def _check_cursor(data: dict[str, Any], now: float, margin_s: float) -> dict[str, Any]:
    exp, rexp = _jwt_exp(data.get("accessToken")), _jwt_exp(data.get("refreshToken"))
    if exp is None or exp <= now + margin_s:
        return {"ready": False, "reason": "cursor_access_expired"}
    if rexp is not None and rexp <= now:
        return {"ready": False, "reason": "cursor_refresh_expired"}
    return {"ready": True, "reason": "ok", "access_expires_at": _iso_utc(exp), "hours_remaining": round((exp - now) / 3600.0, 2)}


def _check_muse(data: dict[str, Any], _now: float, _margin_s: float) -> dict[str, Any]:
    provs = data.get("providers")
    if not isinstance(provs, dict) or not provs:
        return {"ready": False, "reason": "muse_invalid_shape"}
    meta = provs.get("meta") if isinstance(provs.get("meta"), dict) else {}
    return {"ready": True, "reason": "static_no_expiry", "subs_active": bool(meta.get("subs_active")), "mechanism": str(meta.get("mechanism") or "unknown")}


_VENDOR_CHECKERS = {
    "codex": _check_codex,
    "claude": _check_claude,
    "grok": _check_grok,
    "grok-build": _check_grok,
    "cursor": _check_cursor,
    "muse": _check_muse,
}


def inspect_login(client: str, host_home: Path, *, now: float, margin_s: float = DEFAULT_EXPIRY_MARGIN_S) -> dict[str, Any]:
    """Read-only login check; never emits credential values, tokens, or emails."""
    name = str(client or "").strip().lower()
    if name == "local":
        return {"client": name, "ready": True, "reason": "local_http", "mode_ok": True}
    rel = _AUTH_RELPATHS.get(name)
    if rel is None:
        return {"client": name, "ready": True, "reason": "untracked_client", "mode_ok": True}
    path = host_home.joinpath(*rel)
    if path.is_symlink():
        return {"client": name, "ready": False, "reason": "auth_symlink_forbidden", "mode_ok": False}
    if not path.is_file():
        return {"client": name, "ready": False, "reason": "auth_missing", "mode_ok": False}
    try:
        st = path.stat()
    except OSError:
        return {"client": name, "ready": False, "reason": "auth_unreadable", "mode_ok": False}
    mode_ok = (st.st_mode & 0o077) == 0
    if st.st_size <= 0:
        return {"client": name, "ready": False, "reason": "auth_empty", "mode_ok": mode_ok}
    if name == "agy":
        return {"client": name, "ready": True, "reason": "opaque_no_expiry", "mode_ok": mode_ok}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"client": name, "ready": False, "reason": "auth_unreadable", "mode_ok": mode_ok}
    if not isinstance(data, dict):
        return {"client": name, "ready": False, "reason": "auth_invalid_shape", "mode_ok": mode_ok}
    checker = _VENDOR_CHECKERS.get(name)
    res = checker(data, now, margin_s) if checker else {"ready": True, "reason": "untracked_client"}
    return {"client": name, "mode_ok": mode_ok, **res}


def _check_binary(binary: str | None) -> bool:
    if not binary:
        return True
    if os.path.sep in binary:
        return os.path.isfile(binary) and os.access(binary, os.X_OK)
    return shutil.which(binary) is not None


def _inspect_ledger(ledger_path: Path, now: float) -> dict[str, Any]:
    if not ledger_path.is_file():
        return {"present": False, "states": {}, "active_runs": [], "active_backoffs": []}
    conn = sqlite3.connect(f"file:{ledger_path}?mode=ro", uri=True)
    try:
        conn.row_factory = sqlite3.Row
        states = {str(r["state"]): int(r["n"]) for r in conn.execute("SELECT state, count(*) AS n FROM runs GROUP BY state").fetchall()}
        active = [
            {"id": str(r["id"]), "caller": str(r["caller"]), "lane_key": str(r["lane_key"]), "state": str(r["state"])}
            for r in conn.execute("SELECT id, caller, lane_key, state FROM runs WHERE state IN ('queued','running','in_doubt','cancelling')").fetchall()
        ]
        backoffs = [
            {"service": str(r["service"]), "backoff_until": _iso_utc(float(r["backoff_until"]))}
            for r in conn.execute("SELECT service, backoff_until FROM service_backoffs WHERE backoff_until > ?", (now,)).fetchall()
        ]
    finally:
        conn.close()
    return {"present": True, "states": states, "active_runs": active, "active_backoffs": backoffs}


def _collect_lanes(cfg: dict[str, Any]) -> tuple[list[dict[str, Any]], set[str], set[str], dict[str, int], list[dict[str, Any]]]:
    lanes_out: list[dict[str, Any]] = []
    enabled_clients: set[str] = set()
    all_clients: set[str] = set()
    login_workers: dict[str, int] = {}
    issues: list[dict[str, Any]] = []
    for item in cfg.get("lanes") or []:
        if not isinstance(item, dict):
            continue
        client, service, model = str(item.get("client") or ""), str(item.get("service") or ""), str(item.get("model") or "")
        enabled = item.get("enabled") is not False
        workers = int(item.get("workers") or 1)
        bin_ok = _check_binary(item.get("binary"))
        key = f"{client}/{service}/{model}"
        lanes_out.append({
            "lane_key": key, "client": client, "service": service, "model": model,
            "enabled": enabled, "workers": workers, "allowed_roles": list(item.get("allowed_roles") or []),
            "binary_ok": bin_ok,
        })
        all_clients.add(client)
        if not enabled:
            continue
        enabled_clients.add(client)
        login_workers[client] = login_workers.get(client, 0) + workers
        if not bin_ok:
            issues.append({"severity": "error", "code": "missing_binary", "target": key})
    return lanes_out, enabled_clients, all_clients, login_workers, issues


def _collect_health_issues(
    logins: dict[str, dict[str, Any]],
    enabled_clients: set[str],
    login_workers: dict[str, int],
    ledger: dict[str, Any],
) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    for client in sorted(enabled_clients):
        info = logins[client]
        if not info["ready"]:
            issues.append({"severity": "error", "code": f"login_unready:{info['reason']}", "target": client})
        if not info["mode_ok"]:
            issues.append({"severity": "warning", "code": "auth_permissions_too_open", "target": client})
    for client, count in sorted(login_workers.items()):
        if client != "local" and count > 1:
            issues.append({"severity": "warning", "code": "shared_login_concurrency", "target": client, "total_workers": count})
    for run in ledger["active_runs"]:
        if run["state"] == "in_doubt":
            issues.append({"severity": "error", "code": "run_in_doubt", "target": run["id"]})
    return issues


def run_doctor(
    *,
    lanes_path: str | Path = "/etc/sovworks/lanes.json",
    ledger_path: str | Path = "/var/lib/sovworks/agent/ledger.sqlite",
    host_home: str | Path = "/home/sovagent",
    now: float | None = None,
) -> dict[str, Any]:
    """Run all read-only SOV-AGENT diagnostics and return a secret-free structured report."""
    ts = time.time() if now is None else float(now)
    cfg = json.loads(Path(lanes_path).read_text(encoding="utf-8"))
    lanes_out, enabled_clients, all_clients, login_workers, issues = _collect_lanes(cfg)
    home = Path(host_home)
    logins = {c: inspect_login(c, home, now=ts) for c in sorted(all_clients)}
    ledger = _inspect_ledger(Path(ledger_path), ts)
    issues.extend(_collect_health_issues(logins, enabled_clients, login_workers, ledger))
    callers = {
        k: {"daily_call_cap": v.get("daily_call_cap"), "allowed_clients": list(v.get("allowed_clients") or [])}
        for k, v in sorted((cfg.get("caller_policies") or {}).items())
        if isinstance(v, dict)
    }
    return {
        "schema_version": DOCTOR_SCHEMA_VERSION,
        "ok": not any(i["severity"] == "error" for i in issues),
        "checked_at_utc": _iso_utc(ts),
        "lanes": lanes_out,
        "logins": logins,
        "shared_login_workers": login_workers,
        "callers": callers,
        "ledger": ledger,
        "issues": issues,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read-only SOV-AGENT diagnostic doctor")
    ap.add_argument("--lanes", default="/etc/sovworks/lanes.json")
    ap.add_argument("--ledger", default="/var/lib/sovworks/agent/ledger.sqlite")
    ap.add_argument("--host-home", default="/home/sovagent")
    args = ap.parse_args(argv)
    report = run_doctor(lanes_path=args.lanes, ledger_path=args.ledger, host_home=args.host_home)
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
