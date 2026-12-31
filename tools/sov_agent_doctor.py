#!/usr/bin/env python3
"""Read-only SOV-AGENT host doctor reusing auth_gate (zero provider calls, writes, or secrets)."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sov_agent_lite.auth_gate import (
    DEFAULT_EXPIRY_MARGIN_S,
    auth_file_path,
    check_lane_auth_ready,
)

DOCTOR_SCHEMA_VERSION = "sov.agent.doctor@1"


def _iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=UTC).isoformat().replace("+00:00", "Z")


def inspect_login(client: str, host_home: Path, *, now: float, margin_s: float = DEFAULT_EXPIRY_MARGIN_S) -> dict[str, Any]:
    """Read-only login check delegating readiness rules to auth_gate; never emits secrets."""
    name = str(client or "").strip().lower()
    ready, reason = check_lane_auth_ready(name, host_home=host_home, now=now, refresh_margin_s=margin_s)
    path = auth_file_path(name, host_home)
    if path is None:
        return {"client": name, "ready": ready, "reason": reason, "mode_ok": True}
    try:
        mode_ok = not path.is_symlink() and path.is_file() and (path.stat().st_mode & 0o077) == 0
    except OSError:
        mode_ok = False
    out: dict[str, Any] = {"client": name, "ready": ready, "reason": reason, "mode_ok": mode_ok}
    if name == "muse" and ready and path.is_file() and not path.is_symlink():
        try:
            meta = ((json.loads(path.read_text(encoding="utf-8")).get("providers") or {}).get("meta")) or {}
            if isinstance(meta, dict):
                out.update(subs_active=bool(meta.get("subs_active")), mechanism=str(meta.get("mechanism") or "unknown"))
        except (OSError, ValueError):
            pass
    return out


def _check_binary(binary: str | None) -> bool:
    if not binary:
        return True
    return (os.path.isfile(binary) and os.access(binary, os.X_OK)) if os.path.sep in binary else (shutil.which(binary) is not None)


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
        enabled, workers, bin_ok = item.get("enabled") is not False, int(item.get("workers") or 1), _check_binary(item.get("binary"))
        key = f"{client}/{service}/{model}"
        lanes_out.append({"lane_key": key, "client": client, "service": service, "model": model, "enabled": enabled, "workers": workers, "allowed_roles": list(item.get("allowed_roles") or []), "binary_ok": bin_ok})
        all_clients.add(client)
        if not enabled:
            continue
        enabled_clients.add(client)
        login_workers[client] = login_workers.get(client, 0) + workers
        if not bin_ok:
            issues.append({"severity": "error", "code": "missing_binary", "target": key})
    return lanes_out, enabled_clients, all_clients, login_workers, issues


def _collect_health_issues(logins: dict[str, dict[str, Any]], enabled_clients: set[str], login_workers: dict[str, int], ledger: dict[str, Any]) -> list[dict[str, Any]]:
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
    callers = {k: {"daily_call_cap": v.get("daily_call_cap"), "allowed_clients": list(v.get("allowed_clients") or [])} for k, v in sorted((cfg.get("caller_policies") or {}).items()) if isinstance(v, dict)}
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
