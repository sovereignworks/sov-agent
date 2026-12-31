"""CLI entrypoint for sov-agent-lite."""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import sys
import threading
from dataclasses import fields
from pathlib import Path

from .privacy import read_secret_file, redact_log_text, register_process_secrets
from .resilience import (
    DEFAULT_RECOVERY_SWEEP_INTERVAL_S,
    RecoverySweeper,
    validate_recovery_sweep_interval_s,
)
from .router import LaneSpec, RouterStore
from .server import create_server


def _load_config(path: str | None) -> tuple[list[LaneSpec], dict, dict]:
    if not path:
        return [], {}, {}
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("lanes", []), list):
        raise ValueError("invalid_config")  # noqa: TRY004
    known = {f.name for f in fields(LaneSpec) if f.init}
    lanes: list[LaneSpec] = []
    for item in data.get("lanes", []):
        if not isinstance(item, dict) or item.get("enabled") is False:
            continue
        kwargs = {k: v for k, v in item.items() if k in known}
        if kwargs.get("client") == "claude" and not kwargs.get("allowed_roles"):
            kwargs["allowed_roles"] = ("smoke",) if kwargs.get("review_tier") == "smoke_only" else ("review", "council")
        elif isinstance(kwargs.get("allowed_roles"), list):
            kwargs["allowed_roles"] = tuple(kwargs["allowed_roles"])
        lane = LaneSpec(**kwargs)
        if lane.binary and not (os.path.isfile(lane.binary) and os.access(lane.binary, os.X_OK)):
            raise RuntimeError(f"missing_lane_binary:{lane.key}:{lane.binary}")
        lanes.append(lane)
    return lanes, dict(data.get("aliases") or {}), data


def _parse_tokens(raw: str) -> dict[str, str]:
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {str(k): str(v) for k, v in parsed.items()}
    except ValueError:
        pass
    tokens: dict[str, str] = {}
    for part in raw.replace(";", ",").replace("\n", ",").split(","):
        part = part.strip()
        if not part:
            continue
        sep = ":" if ":" in part else "=" if "=" in part else None
        if sep is None:
            tokens[part] = "console"
        else:
            tok, caller = part.split(sep, 1)
            tokens[tok.strip()] = caller.strip()
    return tokens


def _store(db: str, config: str | None = None, *, workspace_root: str | None = None, mirror_root: str | None = None) -> RouterStore:
    lanes, aliases, data = _load_config(config)
    auth_home = None if data.get("auth_gate_enabled") is False else Path(os.path.abspath(os.path.expanduser("~")))
    return RouterStore(
        db, lanes,
        workspace_root=workspace_root if workspace_root is not None else data.get("workspace_root"),
        mirror_root=mirror_root if mirror_root is not None else data.get("mirror_root"),
        caller_policies=data.get("caller_policies"), agile_mcp=data.get("agile_mcp"),
        ro_binds=data.get("ro_bind_paths") or data.get("ro_binds"), aliases=aliases,
        auth_check_home=auth_home,
        login_workers=data.get("login_workers"),
        max_total_workers=data.get("max_total_workers"),
        min_free_mb=data.get("min_free_mb"),
        startup_reserve_mb=data.get("startup_reserve_mb", 512),
        startup_reserve_s=data.get("startup_reserve_s", 15.0),
    )


def _resolve_sweep_interval_s(data: dict) -> float:
    env_raw = os.environ.get("SOV_AGENT_RECOVERY_SWEEP_INTERVAL_S")
    if env_raw is not None and env_raw.strip() != "":
        try:
            raw: object = float(env_raw.strip())
        except ValueError:
            raise ValueError("invalid_recovery_sweep_interval_s") from None
        return validate_recovery_sweep_interval_s(raw)
    if data.get("recovery_sweep_interval_s") is not None:
        return validate_recovery_sweep_interval_s(data["recovery_sweep_interval_s"])
    return DEFAULT_RECOVERY_SWEEP_INTERVAL_S


def _serve(args: argparse.Namespace) -> int:
    if not shutil.which("bwrap"):
        raise RuntimeError("bwrap_binary_required")
    tokens = _parse_tokens(read_secret_file(args.tokens_file))
    if not tokens:
        raise ValueError("empty_tokens_file")
    register_process_secrets(*tokens.keys())
    _, _, cfg_data = _load_config(args.config)
    sweep_interval_s = _resolve_sweep_interval_s(cfg_data)
    store = _store(args.db, args.config)
    try:
        srv = create_server(store, tokens, args.host, args.port)
    except BaseException:
        store.close()
        raise
    sweeper: RecoverySweeper | None = None
    try:
        startup_count = store.reap_orphans(force_all=True)
        if startup_count:
            print(f"[sov-agent] recovery_startup_reaped count={startup_count}", file=sys.stderr, flush=True)
        sweeper = RecoverySweeper(store.reap_orphans, interval_s=sweep_interval_s, redact_fn=redact_log_text)
        sweeper.start()
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda _s, _f: threading.Thread(target=srv.shutdown, daemon=True).start())
        srv.serve_forever(poll_interval=0.2)
    finally:
        if sweeper is not None:
            sweeper.stop()
        srv.server_close()
        store.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-agent-lite")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=18790)
    serve.add_argument("--db", required=True)
    serve.add_argument("--config", required=True)
    serve.add_argument("--tokens-file", required=True)
    args = parser.parse_args(argv)
    return _serve(args)


if __name__ == "__main__":
    raise SystemExit(main())
