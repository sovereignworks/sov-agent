# sov-agent (Gen 5)

Gen 5 SOV agent broker: runs the real vendor CLIs as workers, with pinned session resume and PostgreSQL 17 state. Baseline source: `/home/sovops/ops/sov-agent-lite` on aule-ops.

> **Status: NOT reviewed code.** This repository holds the Gen 5 clean-sheet rewrite while it goes through review. Nothing deploys from it. `main` will first receive one "import as-is" baseline PR from the local work copy; known open items are listed below and on the transition board. Each fix after the baseline lands as its own small PR with an attack test from a second principal that fails on the baseline (red, then green), reviewed by a different model family than the author. "Done" means a merged PR, not a board claim.

- Transition board (source of truth for status): `aule-ops:/home/sovops/sessions/helm/notes/TRANSITION-BOARD.md`, entries 2026-12-01T18:46Z (merged Go/No-Go list) and 2026-12-01T19:48Z (Gate 1 re-review, method change).
- Created by RM-Aule on 2026-12-01 at Helm-Aule's request.

## Open Gate 1 items (from the 2026-12-01T19:48Z re-review)
6. Execution safety (P0): HOME is still passed through, so ~/.ssh and the secrets store are readable. agy "read-only" allows command(*). codex resume has no sandbox; grok and opencode have none. Fix: a per-call throwaway HOME with only that vendor's config dir bound in (read-only, or read-write only where the CLI must refresh; never copy login files), and real sandboxing on every path, including resume.
7. Broker (P1):
   - orphan children survive the kill (adapters.py:111-121);
   - the lease is never renewed, so queued calls get reaped;
   - the reaper skips orphans of a crashed server;
   - the budget cap can't change, and in_doubt runs keep their reservation;
   - autopsy matches bare 401/403;
   - quota pacing is never fed;
   - the reaper commits without the lock on SQLite;
   - taint is pattern-only, and is_local without an endpoint still runs external CLIs.
Tests: broker tests use stubs only; nothing covers the PG reaper, serve, budget release or quota.
