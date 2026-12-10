"""SOTA 3-stage multi-family Council deliberation: blind shuffled peer ranking + minority-preserving synthesis."""
from __future__ import annotations

import hashlib
import json
import random
import re
from collections import defaultdict


def anonymize_and_shuffle_seats(
    seat_results: list[dict], *, reviewer_family: str, seed: str
) -> tuple[list[tuple[str, str]], dict[str, str]]:
    """Assign opaque labels (Response A..Z), exclude reviewer_family (anti-self-bias), and shuffle deterministically."""
    eligible = [
        r for r in seat_results
        if r.get("ok") and str(r.get("answer") or "").strip() and str(r.get("family") or "").lower() != reviewer_family.lower()
    ]
    if not eligible:
        return [], {}
    digest = hashlib.sha256(f"{seed}:{reviewer_family.lower()}".encode()).hexdigest()
    rng = random.Random(int(digest[:16], 16))
    shuffled = list(eligible)
    rng.shuffle(shuffled)
    labeled: list[tuple[str, str]] = []
    label_to_family: dict[str, str] = {}
    for idx, item in enumerate(shuffled):
        label = f"Response {chr(ord('A') + idx)}"
        labeled.append((label, str(item["answer"]).strip()))
        label_to_family[label] = str(item["family"]).lower()
    return labeled, label_to_family


def build_peer_review_prompt(*, topic: str, labeled_responses: list[tuple[str, str]]) -> str:
    """Build a verbosity-neutral, rubric-pinned blind peer-ranking prompt."""
    blocks = [f"### {label}\n{text}" for label, text in labeled_responses]
    labels_csv = ", ".join(label for label, _ in labeled_responses)
    return (
        "You are an independent peer evaluator on a blind multi-family engineering council.\n"
        f"Topic: {topic}\n\n"
        "RUBRIC (penalize verbosity/fluff; reward concrete evidence, file/code grounding, security & edge-case catches, "
        "and Poteto-principle simplicity):\n"
        "1. Technical accuracy & evidence grounding (1-10)\n"
        "2. Risk / defect / edge-case detection (1-10)\n"
        "3. Simplicity & determinism of recommendations (1-10)\n\n"
        "Evaluate ONLY the anonymized candidate responses below. Do NOT guess model identities.\n\n"
        + "\n\n---\n\n".join(blocks)
        + "\n\nReply ONLY with strict JSON:\n"
        '{"rankings": ["<best label>", "..."], '
        '"scores": {"<label>": 1-10}, '
        '"unique_catches": ["<specific high-value risk/insight found by only one response>"], '
        '"disagreements": ["<specific technical disagreement between responses>"]}\n'
        f"Valid labels: {labels_csv}"
    )


def parse_peer_ranking(raw_text: str, valid_labels: set[str]) -> dict:
    """Fail-closed JSON parser for Stage 2 blind peer ranking."""
    text = (raw_text or "").strip()
    if "```" in text:
        blocks = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
        if blocks:
            text = blocks[-1].strip()
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        return {"ok": False, "rankings": [], "scores": {}, "unique_catches": [], "disagreements": []}
    try:
        parsed = json.loads(text[start : end + 1])
    except ValueError:
        return {"ok": False, "rankings": [], "scores": {}, "unique_catches": [], "disagreements": []}
    if not isinstance(parsed, dict):
        return {"ok": False, "rankings": [], "scores": {}, "unique_catches": [], "disagreements": []}

    rankings: list[str] = []
    seen: set[str] = set()
    for lbl in (parsed.get("rankings") or []):
        s = str(lbl).strip()
        if s in valid_labels and s not in seen:
            seen.add(s)
            rankings.append(s)

    scores: dict[str, float] = {}
    raw_scores = parsed.get("scores")
    if isinstance(raw_scores, dict):
        for k, v in raw_scores.items():
            lbl = str(k).strip()
            if lbl in valid_labels and isinstance(v, (int, float)) and not isinstance(v, bool):
                scores[lbl] = max(0.0, min(10.0, float(v)))

    catches = [str(c).strip()[:300] for c in (parsed.get("unique_catches") or []) if str(c).strip()][:10]
    disagreements = [str(d).strip()[:300] for d in (parsed.get("disagreements") or []) if str(d).strip()][:10]
    return {
        "ok": bool(rankings or scores),
        "rankings": rankings,
        "scores": scores,
        "unique_catches": catches,
        "disagreements": disagreements,
    }


def compute_borda_leaderboard(peer_reviews: list[dict]) -> list[dict]:
    """Aggregate blind cross-family peer rankings into an unbiased Borda leaderboard."""
    borda: dict[str, int] = defaultdict(int)
    score_sum: dict[str, float] = defaultdict(float)
    score_cnt: dict[str, int] = defaultdict(int)
    votes: dict[str, int] = defaultdict(int)

    for review in peer_reviews:
        if not review.get("ok"):
            continue
        label_map: dict[str, str] = review.get("label_to_family") or {}
        ranked = [label_map[lbl] for lbl in (review.get("rankings") or []) if lbl in label_map]
        n = len(ranked)
        for pos, fam in enumerate(ranked):
            borda[fam] += n - pos
            votes[fam] += 1
        for lbl, val in (review.get("scores") or {}).items():
            fam = label_map.get(lbl)
            if fam:
                score_sum[fam] += float(val)
                score_cnt[fam] += 1
                votes.setdefault(fam, 0)

    all_fams = sorted(set(borda) | set(score_sum) | set(votes))
    rows = [
        {
            "family": fam,
            "borda_points": borda[fam],
            "avg_score": round(score_sum[fam] / score_cnt[fam], 2) if score_cnt[fam] else None,
            "peer_votes": votes[fam],
        }
        for fam in all_fams
    ]
    rows.sort(key=lambda r: (-int(r["borda_points"]), -(float(r["avg_score"] or 0.0)), str(r["family"])))
    return rows


def build_chairman_prompt(
    *,
    topic: str,
    seat_results: list[dict],
    leaderboard: list[dict],
    peer_reviews: list[dict],
) -> str:
    """Build Stage 3 Chairman synthesis prompt enforcing Consensus / Contradictions / Mandatory Minority Report."""
    seats_txt = "\n\n---\n\n".join(
        f"### Seat: {r['family']} (`{r.get('lane_key') or r['state']}`)\n{str(r.get('answer') or '').strip()}"
        for r in seat_results if r.get("ok") and str(r.get("answer") or "").strip()
    )
    catches = [c for pr in peer_reviews for c in (pr.get("unique_catches") or [])]
    disagreements = [d for pr in peer_reviews for d in (pr.get("disagreements") or [])]
    board_lines = [
        f"- {row['family']}: {row['borda_points']} Borda pts (avg score: {row['avg_score']}, votes: {row['peer_votes']})"
        for row in leaderboard
    ]
    return (
        "You are the Chairman of a multi-family engineering Council synthesizing independent analyses and blind peer rankings.\n"
        f"Topic: {topic}\n\n"
        "STRICT ANTI-COLLAPSE RULES:\n"
        "- Do NOT average away solitary high-value catches, security warnings, or edge-case risks.\n"
        "- Silence from other models is NOT refutation.\n"
        "- Prefer concrete file/test evidence and deterministic code solutions over vague process advice.\n\n"
        "### Blind Cross-Family Peer Leaderboard\n"
        + ("\n".join(board_lines) or "- (no peer rankings)")
        + "\n\n### Unique Catches Flagged During Peer Review\n"
        + ("\n".join(f"- {c}" for c in catches[:20]) or "- (none)")
        + "\n\n### Disagreements Flagged During Peer Review\n"
        + ("\n".join(f"- {d}" for d in disagreements[:20]) or "- (none)")
        + "\n\n### Full Seat Responses\n"
        + seats_txt
        + "\n\nWrite a concise, decisive Markdown synthesis with EXACTLY these 3 headings:\n"
        "## 1. Consensus Verdict\n"
        "## 2. Resolved Contradictions\n"
        "## 3. Explicit Minority Report\n"
        "(In Section 3, preserve every credible solitary risk/dissent flagged by even a single seat, naming the seat.)"
    )
