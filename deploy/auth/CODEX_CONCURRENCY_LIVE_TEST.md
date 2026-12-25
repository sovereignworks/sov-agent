# Multi-Login Concurrency Ramp, Machine Cap & Rollback Plan

**Status:** PREPARED ONLY — do NOT apply live until Mark explicitly gives his yes in chat.

## 1. `sov-factory` capacity measurements (2026-12-25T04:56Z, read-only)
- **CPU:** 8 cores (AMD Ryzen 9 9955HX)
- **RAM:** **11 GiB total**, `3.1 GiB` used, **`8.4 GiB` available**, **`0B` swap**
- **Disk:** `116G` total, `16G` used, **`100G` free** (`14%`; `/dev/shm` `8.8G` tmpfs)
- **Fixed service baseline:** ~`1.3 GiB` (OS + `postgres` 323 MB + `python` services 429 MB + `systemd-journal` 160 MB + `tailscaled` 83 MB + `ninth-charter` 54 MB)
  - `sovworks-agile.service`: 35 MB; `sovworks-control.service`: 59 MB; `sovworks-shell.service`: 86 MB
- **`sovworks-agent.service`:** `MemoryCurrent=116 MB` idle, **`MemoryPeak=2,571 MB` (~2.45 GiB)** observed under prior load; `MemoryMax=infinity`
- **Per-call footprints:**
  - `agy` (live-measured, 336 MB ELF): **`581–1,565 MB`** per process (2 procs = `2,096 MB` right now)
  - `claude` (408 MB native ELF, idle now): est. `350–600 MB` (measure during ramp)
  - `codex` (Node.js CLI wrapper, idle now): est. `200–400 MB` (measure during ramp)
  - `cursor` (Node.js `/opt/cursor-agent/...`, idle now): est. `250–500 MB` (measure during ramp)
  - `muse` (Node.js wrapper, idle now): est. `200–450 MB` (consistent with `2.45 GiB` peak)
  - `local` (`aule-llama`): remote HTTP client only (~0 MB model RAM)
- **Safe machine-wide cap (`max_total_workers`):** **`12`** combined concurrent calls across all logins (~`5.0–5.5 GiB` worst-case worker budget, keeping `~3 GiB` headroom for Postgres, Agile, Control, Shell, and OS on this 0-swap VM).
  - Running `10` calls on **one** login at a time fits inside `12`, while preventing 4×10 = `40` simultaneous calls from triggering OOM kills against Postgres/Agile/Jobs.
  - Note: if you want 16–20+ simultaneous calls across multiple logins later, grow RAM (24–32 GiB) or add swap first.

## 2. Target config (when Mark approves)
Keep all `daily_call_cap` values untouched. Set `max_total_workers: 12` and per-login caps (`codex`, `claude`, `cursor`, `muse` target `10`; `agy`/Google stays `4` unless Mark chooses otherwise because it shares his personal mail/photos/files login):

```json
"max_total_workers": 12,
"login_workers": {
  "codex": 4,
  "claude": 4,
  "cursor": 4,
  "muse": 4,
  "agy": 4
}
```

**Lane `workers` requirement:** Raise `"workers"` from `2` to **`10`** on the target Codex, Claude, Cursor, and Muse lanes when testing `10` on a single model (`agy` stays at `2`×2 models = `4` unless Mark raises Google). Keeping lane `workers: 2` would cap any single model at `2` even if `login_workers` is `10`.

Back up before editing:
```bash
sudo cp -a /etc/sovworks/lanes.json /etc/sovworks/lanes.json.pre-concurrency-ramp.bak
```
Deploy the reviewed commit to `/opt/sovworks/sov-agent/<sha>`, repoint `current`, and restart `sovworks-agent.service`.

## 3. Ramp test: 4 -> 6 -> 10 (one login at a time, auto-rollback)
Order: `codex` -> `claude` -> `cursor` -> `muse` (skip `agy` past `4` unless Mark explicitly says yes).

Before each login, record auth-file SHA-256 and `mtime` (never print contents) plus `free -h` and `MemoryCurrent` of `sovworks-agent.service`.

For each step `N` in `(4, 6, 10)`:
1. Set `login_workers.<login> = N` (and target lane `workers = N`), restart `sovworks-agent.service`, confirm `GET /health`.
2. Fire `N` simultaneous `POST /v1/calls` (`prompt="reply OK"`, `wait_s=60`, `timeout_s=60`, `queue_wait_s=0`) while sampling `MemoryPeak`/`free -m` every 2s.
3. Also verify one extra call (`N+1`) with `queue_wait_s=0` returns HTTP **`429`** with `error="login_busy"`, `running=N`, `limit=N`, `waiting=0` (never `503 unavailable`).
4. **Stop & auto-rollback one step immediately** if ANY call returns provider `429`, `401`/sign-in error, refresh-token error, `"too many"`/`rate_limit`, or if host available RAM drops below `1.5 GiB` or auth-file SHA-256/`mtime` changes:
   - Restore `prev_N` (the last clean step; `4` or `1` for Codex), restart `sovworks-agent.service`, verify `GET /health`.
   - Report in one line: `<login> stopped at <N> (<reason>); kept <prev_N>, auth_file=<unchanged|changed>, min_avail_ram=<X> GiB.`
5. Record the measured peak RSS per call (`(MemoryPeak - idle) / N`) for each login so `max_total_workers` can be tuned from real data.

## 4. Full rollback
1. Restore `/etc/sovworks/lanes.json` from `/etc/sovworks/lanes.json.pre-concurrency-ramp.bak`.
   - Because `normalize_login_workers(None)` preserves `{"login:codex": 1}` when `login_workers` is absent, restoring the old `lanes.json` immediately returns Codex to 1-at-a-time across all models.
2. Repoint `/opt/sovworks/sov-agent/current` back to `/opt/sovworks/sov-agent/e835d4f66cbd` if rolling back code too.
3. `sudo systemctl restart sovworks-agent.service` and confirm `GET /health` returns `{"ok": true}`.
