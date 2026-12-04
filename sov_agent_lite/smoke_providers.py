"""Real two-turn provider smoke tests using disposable RouterStore ledgers."""
from __future__ import annotations

import argparse
import json
import math
import secrets
import sys
import tempfile
import time
from pathlib import Path

from .privacy import redact_log_text
from .router import LaneSpec, RouterStore
from .vendor_adapters import VENDOR_SPECS, execute_vendor_lane, validate_session_id


def _lanes(args):
    specs = []
    if args.spec:
        specs = json.loads(args.spec)
        if isinstance(specs, dict):
            specs = specs.get("lanes", [specs])
        if not isinstance(specs, list) or not all(isinstance(item, dict) for item in specs):
            raise ValueError("spec must be a lane object, a list, or an object containing lanes")
    for value in args.lane:
        parts = value.split(":", 2)
        if len(parts) != 3:
            raise ValueError("--lane requires client:binary:model")
        specs.append(dict(zip(("client", "binary", "model"), parts)))
    if not specs:
        specs = [{"client": name.strip()} for name in args.providers.split(",") if name.strip()]
    if not specs:
        raise ValueError("at least one provider is required")
    lanes = []
    for spec in specs:
        client = str(spec["client"]).strip().lower()
        if client not in VENDOR_SPECS or client == "local":
            raise ValueError(f"unsupported smoke provider: {client}")
        lanes.append(LaneSpec(client=client, service=client, model=str(spec.get("model", "")),
                              family=client, binary=str(spec.get("binary", "")), workers=1))
    return lanes


def _run_lane(lane, timeout_s, workdir):
    result = {"provider": lane.client, "model": lane.model, "session_id": None,
              "turn1_ok": False, "turn1_ms": None, "turn1_answer": "", "turn1_error": "",
              "turn2_ok": False, "turn2_recalled": False, "turn2_ms": None,
              "turn2_answer": "", "turn2_error": "skipped: no valid session_id"}
    codeword = "SMOKE_" + secrets.token_hex(8).upper()

    def executor(lane, prompt, timeout_s, on_spawn, on_cancel_hook=None, resume_session_id=None):
        return execute_vendor_lane(lane, prompt, timeout_s=timeout_s, on_spawn=on_spawn,
                                   on_cancel_hook=on_cancel_hook, resume_session_id=resume_session_id,
                                   cwd=str(workdir))

    with tempfile.TemporaryDirectory(prefix="provider-smoke-ledger-") as folder:
        store = RouterStore(str(Path(folder) / "ledger.sqlite"), [lane], executor=executor,
                            budget_cap_micros=1000000)
        try:
            prompts = [f"Remember the exact codeword {codeword}. Reply ONLY with: STORED",
                       "What exact codeword starting with SMOKE_ did I ask you to remember? Reply ONLY with that codeword."]
            for turn, prompt in enumerate(prompts, 1):
                if turn == 2 and result["session_id"] is None:
                    break
                started = time.monotonic()
                prefix = f"turn{turn}"
                try:
                    _, row = store.submit_call("provider-smoke", prompt, wait_s=60.0,
                                               timeout_s=timeout_s,
                                               input_tiers=("external_ok",),
                                               resume_session_id=result["session_id"] if turn == 2 else None)
                    answer = str(row.get("answer") or "")
                    error = str(row.get("error") or "")
                    completed = row.get("state") == "done"
                    if not completed and not error:
                        error = "call did not finish successfully: " + str(row.get("state"))
                    result[prefix + "_answer"] = redact_log_text(answer)
                    result[prefix + "_error"] = redact_log_text(error)
                    if turn == 1:
                        result["turn1_ok"] = completed and "STORED" in answer.upper()
                        sid = row.get("session_id")
                        if sid is not None:
                            result["session_id"] = validate_session_id(sid)
                    else:
                        result["turn2_recalled"] = codeword in answer
                        result["turn2_ok"] = completed and result["turn2_recalled"]
                except Exception as exc:
                    result[prefix + "_error"] = redact_log_text(str(exc))
                finally:
                    result[prefix + "_ms"] = round((time.monotonic() - started) * 1000, 1)
        finally:
            store.close()
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--providers", default="codex,agy,muse,grok,opencode")
    parser.add_argument("--lane", action="append", default=[], metavar="CLIENT:BINARY:MODEL")
    parser.add_argument("--spec", help="inline JSON lane specification or {\"lanes\": [...]}")
    parser.add_argument("--timeout-s", type=float, default=60.0)
    parser.add_argument("--workdir", type=Path)
    args = parser.parse_args(argv)
    if not math.isfinite(args.timeout_s) or not 1 <= args.timeout_s <= 60:
        parser.error("--timeout-s must be between 1 and 60 seconds")
    try:
        lanes = _lanes(args)
    except (ValueError, KeyError, TypeError) as exc:
        parser.error(str(exc))
    with tempfile.TemporaryDirectory(prefix="provider-smoke-work-") as folder:
        workdir = args.workdir.expanduser().resolve() if args.workdir else Path(folder)
        workdir.mkdir(parents=True, exist_ok=True)
        results = []
        for lane in lanes:
            results.append(_run_lane(lane, args.timeout_s, workdir))
    summary = {"ok": len(results) == len(lanes) and all(r["turn1_ok"] and r["turn2_ok"] for r in results),
               "results": results}
    print(json.dumps(summary, indent=2))
    print("PROVIDER       TURN1  TURN2  RECALL  TURN1_MS   TURN2_MS", file=sys.stderr)
    for row in results:
        print(f"{row['provider']:<14} {str(row['turn1_ok']):<6} {str(row['turn2_ok']):<6} "
              f"{str(row['turn2_recalled']):<7} {str(row['turn1_ms']):<10} {row['turn2_ms']}", file=sys.stderr)
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
