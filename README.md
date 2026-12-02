# sov-agent (Gen 5)

Gen 5 SOV agent broker: runs real vendor CLIs as workers, with pinned session resume and PostgreSQL 17 state. Baseline source: `/home/sovops/ops/sov-agent-lite` on aule-ops.

> **Status: Gate 1 fixes, Modularity & Secret Hardening, and Gate 2 Phase A modules are merged on `main` (`3a8a2a0c`).** Nothing deploys directly from this repository yet. Merged changes do not imply deployment approval or completion of Gate 2 / Phase 2.

- Transition board (source of truth for status): `aule-ops:/home/sovops/sessions/helm/notes/TRANSITION-BOARD.md`.
- “Done” means merged, not a board claim.

## Merged Gate 1 fixes

- **#4 — P0-7 execution isolation:** bwrap sandboxing and per-call throwaway HOME isolation.
- **#5 — P1-8 process and reaper lifecycle:** orphan child cleanup, lease renewal, PostgreSQL 17 reaping of crashed-server orphans, and required locking for SQLite reaping.
- **#6 — P1-9 budget, autopsy, quota, and locality:** budget-cap reloads; stale `in_doubt` runs settle after `in_doubt_release_s=3600` at cost 0, releasing reservations; exact autopsy classification; live quota feeds; and fail-closed locality verification.
- **#15:** README Gate 1 update.

## Merged Modularity & Secret Hardening

- **#7:** lifecycle and vendor adapter code split into `router_lifecycle.py` and `vendor_adapters.py`.
- **#8 (`00560806`):** fail-closed, file-only secret/DSN delivery via `LoadCredential` / `0400` `*_FILE` files.
- **#17:** secret files must satisfy the owner check `st_uid == os.geteuid()`.

## Merged Gate 2 Phase A

Phase A modules merged at `6d6ae54d`:

- **#9:** provider catalog (`catalog.py`).
- **#10:** SSRF-hardened house OpenAI-compatible and Ollama HTTP adapters (`http_adapters.py`).
- **#11:** known-answer probes (`probes.py`).
- **#12:** Prometheus metrics (`metrics.py`).
- **#13:** isolated author workspaces and deadlines (`workspaces.py`).
- **#14:** per-caller sliding-window rate limits (`rate_limits.py`).

Also merged: **#18**, authenticated `GET /metrics` wired into `server.py`.

## Remaining work

- Remaining wiring, OpenRouter, and Super-QA work is tracked on `TRANSITION-BOARD.md`.
- Taint detection remains pattern-only and is tracked for Gate 2 / Phase 2.
- Review policy: each fix lands as a small PR with a second-principal attack test (red on baseline, then green), reviewed by a different model family.
