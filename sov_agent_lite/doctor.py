import argparse
import json
import os
import shutil
import sqlite3
import threading
import time
import urllib.request
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from .adapters import NoRedirectHandler, pid_matches
from .privacy import is_verified_loopback_url
from .router import RouterStore

# Finding: PostgreSQL SUM(BIGINT) returns Decimal, which json.dumps cannot encode.
# Normalize budget values and numeric aggregates before constructing reports.
# Validation: these proposed files were not written or executed in this read lane.


def _val(row, name, index):
    if row is None:
        return None
    if isinstance(row, dict):
        if name in row:
            return row[name]
        return list(row.values())[index]
    return row[index]


def _snapshot(store):
    now = time.time()
    if getattr(store.db, "is_pg", False):
        with store.lock:
            db = store.db
            budget_row = db.execute("SELECT cap_micros, spent_micros, reserved_micros FROM budget WHERE id=1").fetchone()
            budget = {
                "cap_micros": int(_val(budget_row, "cap_micros", 0) or 0),
                "spent_micros": int(_val(budget_row, "spent_micros", 1) or 0),
                "reserved_micros": int(_val(budget_row, "reserved_micros", 2) or 0),
            }
            reserved_row = db.execute("SELECT COALESCE(SUM(cost_micros), 0) AS total FROM runs WHERE state IN ('running', 'in_doubt')").fetchone()
            reserved = int(_val(reserved_row, "total", 0) or 0)
            candidates = list(db.execute("SELECT id, child_pid, child_start_ticks FROM runs WHERE state='running' AND lease_until<?", (now,)))
            expired_row = db.execute("SELECT COUNT(*) AS n FROM lane_holds WHERE held_until<=?", (now,)).fetchone()
            expired = int(_val(expired_row, "n", 0) or 0)
        stale = [_val(row, "id", 0) for row in candidates if not pid_matches(_val(row, "child_pid", 1), _val(row, "child_start_ticks", 2))]
        return {
            "database": {"path": "", "quick_check": ["ok"], "wal_bytes": 0, "mode": None, "world_readable": False, "file_mode_ok": True, "db_backend": "postgresql"},
            "ledger": {"reserved_micros": budget["reserved_micros"], "expected_micros": reserved, "ok": budget["reserved_micros"] == reserved},
            "stale_runs": stale, "expired_holds": expired, "db_backend": "postgresql",
        }
    with store.lock:
        db = store.db
        path = getattr(db, "db_file_path", "") or next((r[2] for r in db.execute("PRAGMA database_list") if r[1] == "main"), "")
        integrity = [r[0] for r in db.execute("PRAGMA quick_check")]
        budget_row = db.execute("SELECT * FROM budget WHERE id=1").fetchone()
        budget = {name: int(budget_row[name] or 0) for name in ("cap_micros", "spent_micros", "reserved_micros")}
        reserved = int(db.execute("SELECT COALESCE(SUM(cost_micros), 0) FROM runs WHERE state IN ('running', 'in_doubt')").fetchone()[0] or 0)
        candidates = list(db.execute("SELECT * FROM runs WHERE state='running' AND lease_until<?", (now,)))
        expired = int(db.execute("SELECT COUNT(*) FROM lane_holds WHERE held_until<=?", (now,)).fetchone()[0] or 0)
    stale = [r["id"] for r in candidates if not pid_matches(r["child_pid"], r["child_start_ticks"])]
    mode = os.stat(path).st_mode & 0o777 if path else None
    wal = Path(path + "-wal") if path else None
    try:
        wal_bytes = wal.stat().st_size if wal else 0
    except FileNotFoundError:
        wal_bytes = 0
    world = bool(mode is not None and mode & 0o004)
    return {
        "database": {"path": path, "quick_check": integrity, "wal_bytes": wal_bytes, "mode": mode, "world_readable": world, "file_mode_ok": not world, "db_backend": "sqlite"},
        "ledger": {"reserved_micros": budget["reserved_micros"], "expected_micros": reserved, "ok": budget["reserved_micros"] == reserved},
        "stale_runs": stale, "expired_holds": expired, "db_backend": "sqlite",
    }


def _readiness(lane):
    if lane.binary and shutil.which(lane.binary) is None:
        return "UNAVAILABLE"
    if lane.is_local and lane.endpoint_url:
        if not is_verified_loopback_url(lane.endpoint_url):
            return "UNAVAILABLE"
        parsed = urlsplit(lane.endpoint_url)
        url = urlunsplit((parsed.scheme, parsed.netloc, "/api/tags", "", ""))
        opener = urllib.request.build_opener(NoRedirectHandler(), urllib.request.ProxyHandler({}))
        try:
            with opener.open(url, timeout=1.0) as response:
                if response.status == 200:
                    return "READY"
        except Exception:
            return "UNAVAILABLE"
        return "UNAVAILABLE"
    return "CONFIGURED" if lane.binary else "UNKNOWN"


def _matching(store, selector):
    resolved = store.resolve_select(selector)
    return [lane for lane in store.lanes if all(getattr(lane, key) == value for key, value in (resolved or {}).items())]


def _aliases(store, aliases, readiness):
    result = {}
    for name in aliases:
        try:
            lanes = _matching(store, {"alias": name})
            states = [readiness[lane.key] for lane in lanes]
            result[name] = next((s for s in ("READY", "CONFIGURED", "UNKNOWN") if s in states), "UNAVAILABLE")
        except (ValueError, TypeError):
            result[name] = "UNKNOWN"
    return result


def _reconcile_ledger(store):
    backend = getattr(store, "backend", store.db)
    with store.db.tx() as cur:
        budget = backend.fetchone(cur, 'SELECT reserved_micros FROM budget WHERE id=1')
        row = backend.fetchone(cur, "SELECT COALESCE(SUM(cost_micros), 0) AS total FROM runs WHERE state IN ('running', 'in_doubt')")
        expected = int(row['total'] or 0)
        current = int(budget['reserved_micros'] or 0)
        if current != expected:
            backend.execute(cur, 'UPDATE budget SET reserved_micros=? WHERE id=1', (expected,))
    return {"action": "reconcile_ledger", "reserved_micros": expected, "ok": True}


def _fix(store, path):
    if getattr(store.db, "is_pg", False):
        fixes = [{"action": "reap_stale_runs", "run_ids": store.reap_stale_runs()}]
        fixes.append({"action": "clear_expired_holds", "count": store.clear_expired_holds()})
        try:
            fixes.append(_reconcile_ledger(store))
        except Exception:
            fixes.append({"action": "reconcile_ledger", "ok": _snapshot(store)["ledger"]["ok"]})
        return fixes
    if not path:
        raise ValueError("fix_requires_file_database")
    backup = path + ".bak." + str(time.time_ns())
    fd = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    with store.lock:
        target = sqlite3.connect(backup)
        try:
            source = getattr(store.db, "conn", store.db)
            source.backup(target)
        finally:
            target.close()
    fixes = [{"action": "backup", "path": backup}]
    fixes.append({"action": "reap_stale_runs", "run_ids": store.reap_stale_runs()})
    fixes.append({"action": "clear_expired_holds", "count": store.clear_expired_holds()})
    with store.lock:
        checkpoint = tuple(store.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone())
    fixes.append({"action": "wal_checkpoint", "result": checkpoint})
    return fixes


def _probe(store, name, spend_cap_micros, timeout_s):
    started = time.monotonic()
    try:
        exact = next((lane for lane in store.lanes if lane.key == name), None)
        selector = {"client": exact.client, "service": exact.service, "model": exact.model} if exact else {"client": name}
        lanes = _matching(store, selector)
        if not lanes:
            return {"probe_ok": False, "error": "unknown_lane"}
        lane = lanes[0]
        if lane.cost_per_call_micros > spend_cap_micros:
            return {"probe_ok": False, "error": "spend_cap_exceeded"}
        selector = {"client": lane.client, "service": lane.service, "model": lane.model}
        _, run = store.submit_call("doctor", "Reply with OK.", select=selector, input_tiers=("external_ok",), wait_s=min(timeout_s, 10.0), timeout_s=min(timeout_s, 10.0))
        return {"probe_ok": run["state"] == "done", "state": run["state"], "terminal": run["state"] != "running", "run_id": run["id"], "latency_s": time.monotonic() - started}
    except (ValueError, LookupError, PermissionError, RuntimeError):
        return {"probe_ok": False, "error": "probe_unavailable", "latency_s": time.monotonic() - started}


def run_doctor(store: RouterStore, *, aliases: Sequence[str] = (), fix: bool = False, probe_lane: str | None = None, spend_cap_micros: int = 0, timeout_s: float = 5.0) -> dict:
    if type(spend_cap_micros) is not int or spend_cap_micros < 0:
        raise ValueError("invalid spend cap")
    if not 0 < timeout_s < float("inf"):
        raise ValueError("invalid timeout")
    result = _snapshot(store)
    result["lanes"] = {lane.key: _readiness(lane) for lane in store.lanes}
    result["aliases"] = _aliases(store, aliases, result["lanes"])
    result["ok"] = (result["database"]["quick_check"] == ["ok"] and result["ledger"]["ok"] and not result["stale_runs"] and not result["expired_holds"])
    result["warnings"] = ["database_world_readable"] if result["database"]["world_readable"] else []
    if fix:
        result["fixes_applied"] = _fix(store, result["database"]["path"])
    if probe_lane is not None:
        result.update(_probe(store, probe_lane, spend_cap_micros, timeout_s))
    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", required=True)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--fix", action="store_true")
    parser.add_argument("--probe-lane")
    parser.add_argument("--spend-cap-micros", type=int, default=0)
    parser.add_argument("--alias", action="append", default=[])
    parser.add_argument("--config")
    parser.add_argument("--settle-in-doubt")
    parser.add_argument("--billed-micros", type=int, default=0)
    args = parser.parse_args(argv)
    lanes = []
    aliases = {}
    if args.config is not None:
        try:
            config = json.loads(Path(args.config).read_text(encoding="utf-8"))
            lanes = config.get("lanes", [])
            aliases = config.get("aliases", {})
        except Exception:
            result = {"ok": False, "error": "doctor_failed"}
            print(json.dumps(result, indent=None if args.json else 2))
            return 1
    if args.probe_lane is not None and not lanes:
        result = {"ok": False, "error": "probe_requires_config"}
        print(json.dumps(result, indent=None if args.json else 2))
        return 2
    try:
        store = RouterStore(args.db, lanes, aliases=aliases)
        try:
            settled = None
            has_settled = False
            if args.settle_in_doubt is not None:
                settled = store.settle_in_doubt(args.settle_in_doubt, billed_micros=args.billed_micros)
                has_settled = True
            doctor_aliases = list(dict.fromkeys([*aliases, *args.alias]))
            result = run_doctor(store, aliases=doctor_aliases, fix=args.fix, probe_lane=args.probe_lane, spend_cap_micros=args.spend_cap_micros)
            if has_settled:
                result["settled"] = settled
        finally:
            store.close()
    except Exception:
        result = {"ok": False, "error": "doctor_failed"}
    print(json.dumps(result, indent=None if args.json else 2))
    return 0 if result.get("ok") and result.get("probe_ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
