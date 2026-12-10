"""Code-grounded multi-family Council CLI backed by sov-agent read-only workspaces."""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .council_deliberation import (
    anonymize_and_shuffle_seats,
    build_chairman_prompt,
    build_peer_review_prompt,
    compute_borda_leaderboard,
    parse_peer_ranking,
)

DEFAULT_FAMILIES = ("openai", "anthropic", "xai", "google", "meta")


def _http_json(method: str, url: str, token: str, payload: dict | None = None, timeout_s: float = 30.0) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw) if raw.strip() else {}
        except ValueError:
            body = {"error": raw[:300]}
        return exc.code, body


def _as_int(val: object) -> int:
    try:
        return int(float(val)) if val is not None else 0  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return 0


def run_council_seat(
    *,
    base_url: str,
    token: str,
    family: str,
    prompt: str,
    workspace_repos: list[str],
    review_tier: str = "top",
    select_override: dict | None = None,
    timeout_s: float = 300.0,
    poll_interval_s: float = 2.0,
) -> dict:
    t0 = time.monotonic()
    payload: dict = {
        "prompt": prompt,
        "select": dict(select_override) if select_override else {"family": family, "review_tier": review_tier},
        "input_tiers": ["external_ok"],
        "writable_workspace": False,
        "wait_s": 0,
        "deadline_s": float(timeout_s),
    }
    if workspace_repos:
        payload["workspace_repos"] = workspace_repos
    status, created = _http_json("POST", base_url.rstrip("/") + "/v1/calls", token, payload, timeout_s=30.0)
    if status not in (200, 201, 202) or not isinstance(created, dict) or not created.get("id"):
        return {
            "family": family,
            "ok": False,
            "state": "submit_failed",
            "http_status": status,
            "call_id": None,
            "lane_key": None,
            "error": str(created.get("error") or f"http_{status}"),
            "answer": "",
            "elapsed_s": round(time.monotonic() - t0, 1),
        }
    call_id = str(created["id"])
    deadline = time.monotonic() + float(timeout_s) + 15.0
    row = created
    while row.get("state") in ("running", "cancelling"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {
                "family": family,
                "ok": False,
                "state": "poll_timeout",
                "call_id": call_id,
                "lane_key": row.get("lane_key"),
                "error": "poll_timeout",
                "answer": "",
                "elapsed_s": round(time.monotonic() - t0, 1),
            }
        time.sleep(min(poll_interval_s, remaining))
        st, polled = _http_json(
            "GET",
            base_url.rstrip("/") + "/v1/calls/" + urllib.parse.quote(call_id, safe=""),
            token,
            timeout_s=min(30.0, remaining),
        )
        if st == 200 and isinstance(polled, dict):
            row = polled
    return {
        "family": family,
        "ok": row.get("state") == "done",
        "state": str(row.get("state") or "unknown"),
        "call_id": call_id,
        "lane_key": row.get("lane_key"),
        "error": str(row.get("error") or ""),
        "answer": str(row.get("answer") or ""),
        "input_tokens": _as_int(row.get("input_tokens")),
        "output_tokens": _as_int(row.get("output_tokens")),
        "cache_read_tokens": _as_int(row.get("cache_read_tokens")),
        "tool_calls": _as_int(row.get("tool_calls")),
        "elapsed_s": round(time.monotonic() - t0, 1),
    }


def _safe_seat_call(**kwargs) -> dict:
    try:
        return run_council_seat(**kwargs)
    except Exception as exc:  # noqa: BLE001
        return {
            "family": kwargs.get("family", "unknown"), "ok": False, "state": "client_error",
            "call_id": None, "lane_key": None, "error": str(exc)[:300], "answer": "",
            "input_tokens": 0, "output_tokens": 0, "cache_read_tokens": 0, "tool_calls": 0, "elapsed_s": 0.0,
        }


def run_code_council(
    *,
    base_url: str,
    token: str,
    prompt: str,
    workspace_repos: list[str],
    families: tuple[str, ...] = DEFAULT_FAMILIES,
    review_tier: str = "top",
    timeout_s: float = 300.0,
    max_concurrency: int | None = None,
) -> list[dict]:
    norm_fams = tuple(dict.fromkeys(f.strip().lower() for f in families if f.strip()))
    results = []
    workers = max(1, min(len(norm_fams), max_concurrency)) if max_concurrency else max(1, len(norm_fams))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {
            pool.submit(
                _safe_seat_call,
                base_url=base_url,
                token=token,
                family=fam,
                prompt=prompt,
                workspace_repos=workspace_repos,
                review_tier=review_tier,
                timeout_s=timeout_s,
            ): fam
            for fam in norm_fams
        }
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())
    order = {fam: idx for idx, fam in enumerate(norm_fams)}
    results.sort(key=lambda item: order.get(item["family"], 999))
    return results


def run_deliberative_council(
    *,
    base_url: str,
    token: str,
    topic: str,
    prompt: str,
    workspace_repos: list[str],
    families: tuple[str, ...] = DEFAULT_FAMILIES,
    review_tier: str = "top",
    chair_alias: str | None = "blueprint_architect",
    timeout_s: float = 300.0,
    max_concurrency: int = 3,
    seed: str | None = None,
) -> dict:
    """Run SOTA 3-stage Council: Independent Seats -> Blind Shuffled Peer Ranking -> Chairman Synthesis."""
    run_seed = seed or secrets.token_hex(8)
    seats = run_code_council(
        base_url=base_url, token=token, prompt=prompt, workspace_repos=workspace_repos,
        families=families, review_tier=review_tier, timeout_s=timeout_s, max_concurrency=max_concurrency,
    )
    ok_seats = sorted(
        (s for s in seats if s.get("ok") and str(s.get("answer") or "").strip()),
        key=lambda s: str(s["family"]).lower(),
    )
    peer_reviews: list[dict] = []
    if len(ok_seats) >= 2:
        def _run_peer(reviewer_fam: str) -> dict:
            labeled, label_map = anonymize_and_shuffle_seats(ok_seats, reviewer_family=reviewer_fam, seed=run_seed)
            if not labeled:
                return {"reviewer_family": reviewer_fam, "ok": False, "label_to_family": {}}
            peer_run = _safe_seat_call(
                base_url=base_url, token=token, family=reviewer_fam,
                prompt=build_peer_review_prompt(topic=topic, labeled_responses=labeled),
                workspace_repos=[], review_tier=review_tier, timeout_s=min(timeout_s, 180.0),
            )
            try:
                parsed = parse_peer_ranking(peer_run.get("answer", ""), set(label_map)) if peer_run.get("ok") else {"ok": False}
            except Exception:  # noqa: BLE001
                parsed = {"ok": False}
            return {
                "reviewer_family": reviewer_fam, "call_id": peer_run.get("call_id"),
                "lane_key": peer_run.get("lane_key"), "label_to_family": label_map,
                "output_tokens": peer_run.get("output_tokens", 0), "error": peer_run.get("error", ""), **parsed,
            }

        peer_workers = max(1, min(len(ok_seats), max_concurrency)) if max_concurrency else max(1, len(ok_seats))
        with concurrent.futures.ThreadPoolExecutor(max_workers=peer_workers) as pool:
            peer_reviews = list(pool.map(_run_peer, [str(s["family"]) for s in ok_seats]))

    leaderboard = compute_borda_leaderboard(peer_reviews)
    chair_result: dict | None = None
    if ok_seats:
        chair_prompt = build_chairman_prompt(
            topic=topic, seat_results=seats, leaderboard=leaderboard, peer_reviews=peer_reviews
        )
        chair_sel = {"alias": chair_alias} if chair_alias else {"family": ok_seats[0]["family"], "review_tier": review_tier}
        chair_result = _safe_seat_call(
            base_url=base_url, token=token, family="chairman", prompt=chair_prompt,
            workspace_repos=[], review_tier=review_tier, select_override=chair_sel, timeout_s=min(timeout_s, 240.0),
        )
    return {
        "ok": bool(ok_seats), "chairman_ok": bool(chair_result and chair_result.get("ok")),
        "topic": topic, "seed": run_seed, "seats": seats, "peer_reviews": peer_reviews,
        "leaderboard": leaderboard, "chairman": chair_result,
    }


def format_deliberation_markdown(report: dict, *, workspace_repos: list[str], title: str = "SOTA Deliberative Council") -> str:
    lines = [f"# {title}", "", f"**Topic:** {report.get('topic', '')} | **Seed:** `{report.get('seed', '')}`", ""]
    chair = report.get("chairman")
    if isinstance(chair, dict) and chair.get("ok"):
        lines.extend([f"## Chairman Synthesis (`{chair.get('lane_key') or '-'}`, call `{chair.get('call_id') or '-'}`)", "", str(chair.get("answer") or "").strip(), ""])
    elif isinstance(chair, dict):
        lines.extend([f"## Chairman Synthesis FAILED (`{chair.get('state') or 'error'}`)", "", f"**Error:** `{chair.get('error') or 'unknown'}`", ""])
    board = report.get("leaderboard") or []
    if board:
        lines.extend(["## Blind Cross-Family Peer Leaderboard", "", "| Family | Borda Points | Avg Score | Peer Votes |", "|---|---|---|---|"])
        lines.extend(f"| `{row['family']}` | {row['borda_points']} | {row['avg_score']} | {row['peer_votes']} |" for row in board)
        lines.append("")
    lines.append(format_markdown(report.get("seats") or [], workspace_repos=workspace_repos, title="Stage 1 Independent Seats"))
    return "\n".join(lines)


def format_markdown(results: list[dict], *, workspace_repos: list[str], title: str = "Code-Grounded Multi-Family Council") -> str:
    lines = [
        f"# {title}",
        "",
        f"**Mounted read-only repos (real file + test access inside bwrap):** `{', '.join(workspace_repos)}`",
        "",
        "| Family | Lane / Model | State | Time | Broker Call ID |",
        "|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| {r['family']} | `{r.get('lane_key') or '-'}` | `{r['state']}` | {r['elapsed_s']}s | `{r.get('call_id') or '-'}` |"
        )
    lines.append("")
    for r in results:
        lines.append("---")
        lines.append(f"## Seat: `{r['family']}` (`{r.get('lane_key') or r['state']}`, call `{r.get('call_id') or '-'}`)")
        lines.append("")
        if r["ok"]:
            lines.append(r["answer"].strip())
        else:
            lines.append(f"**Seat failed (`{r['state']}`):** `{r.get('error', '')}`")
        lines.append("")
    return "\n".join(lines)


def _parse_repo_entries(raw_repos: str) -> list:
    entries = []
    for token in raw_repos.split(","):
        item = token.strip()
        if not item:
            continue
        if "@" in item:
            repo, ref = item.split("@", 1)
            entries.append({"repo": repo.strip(), "ref": ref.strip()})
        else:
            entries.append(item)
    return entries


def _repo_label(entry) -> str:
    if isinstance(entry, dict):
        return f"{entry['repo']}@{entry['ref']}" if entry.get("ref") else str(entry["repo"])
    return str(entry)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sov-agent-council")
    parser.add_argument("--url", default="http://127.0.0.1:18790")
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--repos", default="", help="Optional comma-separated repo names (or repo@ref) mounted read-only")
    parser.add_argument("--families", default=",".join(DEFAULT_FAMILIES))
    parser.add_argument("--review-tier", default="top")
    parser.add_argument("--timeout-s", type=float, default=300.0)
    parser.add_argument("--prompt-file", required=True)
    parser.add_argument("--title", default="Code-Grounded Multi-Family Council")
    parser.add_argument("--mode", choices=("panel", "deliberate"), default="panel")
    parser.add_argument("--chair-alias", default="blueprint_architect")
    parser.add_argument("--max-concurrency", type=int, default=None)
    parser.add_argument("--seed", default="")
    parser.add_argument("--out", help="Write Markdown report to path")
    parser.add_argument("--json-out", help="Write raw JSON results to path")
    args = parser.parse_args(argv)

    token = Path(args.token_file).read_text(encoding="utf-8").strip()
    if ":" in token and not token.startswith("Bearer "):
        token = token.split(":", 1)[0].strip()
    prompt = Path(args.prompt_file).read_text(encoding="utf-8")
    repos = _parse_repo_entries(args.repos)
    families = tuple(f.strip() for f in args.families.split(",") if f.strip())

    if args.mode == "deliberate":
        report = run_deliberative_council(
            base_url=args.url, token=token, topic=args.title, prompt=prompt,
            workspace_repos=repos, families=families, review_tier=args.review_tier,
            chair_alias=args.chair_alias or None, timeout_s=args.timeout_s,
            max_concurrency=max(1, args.max_concurrency) if args.max_concurrency else 3, seed=args.seed or None,
        )
        md = format_deliberation_markdown(report, workspace_repos=[_repo_label(r) for r in repos], title=args.title)
        if args.out:
            Path(args.out).write_text(md, encoding="utf-8")
        if args.json_out:
            Path(args.json_out).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps({
            "ok": report["ok"],
            "leaderboard": report["leaderboard"],
            "chairman": {k: (report["chairman"] or {}).get(k) for k in ("lane_key", "state", "call_id", "output_tokens")},
            "seats": [{k: r.get(k) for k in ("family", "lane_key", "state", "elapsed_s", "output_tokens", "call_id", "error")} for r in report["seats"]],
        }, indent=2))
        return 0 if report["ok"] else 1

    results = run_code_council(
        base_url=args.url,
        token=token,
        prompt=prompt,
        workspace_repos=repos,
        families=families,
        review_tier=args.review_tier,
        timeout_s=args.timeout_s,
        max_concurrency=max(1, args.max_concurrency) if args.max_concurrency else None,
    )
    md = format_markdown(results, workspace_repos=[_repo_label(r) for r in repos], title=args.title)
    if args.out:
        Path(args.out).write_text(md, encoding="utf-8")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps({
        "ok": any(r["ok"] for r in results),
        "seats": [{k: r[k] for k in ("family", "lane_key", "state", "elapsed_s", "call_id", "error")} for r in results],
    }, indent=2))
    return 0 if any(r["ok"] for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
