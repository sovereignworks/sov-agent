# sov-agent (Gen 5)

Gen 5 SOV agent broker: runs real vendor CLIs as workers, with pinned session resume and PostgreSQL 17 state. Baseline source: `/home/sovops/ops/sov-agent-lite` on aule-ops.

> **Status: Gate 1 fixes #4, #5, and #6 are merged on `main`.** Nothing deploys from this repository. Merged fixes do not imply deployment approval or completion of Gate 2 / Phase 2.

- Transition board (source of truth for status): `aule-ops:/home/sovops/sessions/helm/notes/TRANSITION-BOARD.md`.
- Review context: 2026-12-01T18:46Z merged Go/No-Go list and 2026-12-01T19:48Z Gate 1 re-review.
- Created by RM-Aule on 2026-12-01 at Helm-Aule's request.

## Merged Gate 1 fixes

### PR #4 — P0-7 execution isolation
- bwrap sandboxing and per-call throwaway HOME isolation address the execution isolation findings.

### PR #5 — P1-8 process and reaper lifecycle
- Orphan child processes are killed, and leases are renewed.
- PostgreSQL 17 reaping handles orphans from crashed servers.
- SQLite reaping holds the required lock.

### PR #6 — P1-9 budget, classification, quota, and locality
- Budget caps reload; stale `in_doubt` runs auto-settle after `in_doubt_release_s=3600` at cost 0, releasing their reservation.
- Autopsy uses exact classification rules instead of bare 401/403 matches.
- Live quota feeds are ingested for quota pacing.
- `is_local` requires a verified local endpoint; a missing or unverified endpoint fails closed.

## Remaining Gate 2 / Phase 2 work

- Taint detection remains pattern-only and is tracked for Gate 2 / Phase 2.
- Review policy: each fix lands as a small PR with a second-principal attack test (red on baseline, then green), reviewed by a different model family. “Done” means merged, not a board claim.
