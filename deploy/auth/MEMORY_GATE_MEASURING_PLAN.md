# Free-Memory Admission Gate & Measuring Plan

**Status:** PREPARED ONLY — nothing live changed.

## 1. How the gate works (`min_free_mb`, `startup_reserve_mb`, `startup_reserve_s`)
When `min_free_mb` is set in `/etc/sovworks/lanes.json`, every candidate admission checks:

```
effective_free_mb = MemAvailable_MB - (active_recent_reserves * startup_reserve_mb)
incoming_reserve  = startup_reserve_mb if (startup_reserve_mb > 0 and startup_reserve_s > 0) else 0
admit iff (effective_free_mb - incoming_reserve) >= min_free_mb
```

- **Burst protection:** checks the **incoming** call's `startup_reserve_mb` (default `512 MB`) *before* admitting, so at `min_free_mb=2048` + `reserve=512`, `2559 MB` denies and `2560 MB` admits (leaving `>= 2048 MB` after charging the incoming call). Setting `startup_reserve_mb=0` or `startup_reserve_s=0` disables reserves (`incoming_reserve=0`). Each admitted call holds its reserve for `startup_reserve_s` (default `15s`) or until the worker exits.
- **Fail closed:** if `/proc/meminfo` is unreadable or missing `MemAvailable:`, admission returns HTTP `429` (`error="login_busy"`, `login="memory"`, `message="low memory: 0 MB free (need <min_free_mb + incoming_reserve> MB)"`).
- **FIFO queue:** callers with `queue_wait_s > 0` wait in strict FIFO order on `"login:memory"` and recheck every `<= 1s` (so expiring startup reserves or newly ballooned host RAM from Pippin are noticed promptly).
- **Hard fuse:** pair `min_free_mb` with a measured `max_total_workers` fuse (do **not** assume `20` or `12` is safe on 11 GiB before measuring real per-call RSS for each login; a short reserve cannot guarantee later peak headroom).

## 2. Recommended starting config (after measuring, not live yet)
```json
"min_free_mb": 2048,
"startup_reserve_mb": 512,
"startup_reserve_s": 15
```
Add `"max_total_workers"` only after measuring actual peak RSS across the allowed login mix.

## 3. Measuring plan (run once Mark authorizes live testing)
For each login (`codex`, `claude`, `cursor`, `muse`; `agy` capped at `4` unless Mark says otherwise):
1. Record idle baseline: `MemAvailable` from `/proc/meminfo`, `MemoryCurrent` of `sovworks-agent.service`, and `ps` RSS of `postgres`/`agile`/`control`/`shell`.
2. Reset/note `MemoryPeak` and launch `N = 1`, then `N = 4` simultaneous `"reply OK"` calls, polling `/proc/meminfo` and `ps -eo rss,comm` every `0.5s` until all finish.
3. Record per login:
   - **Peak RSS per call** (`max_rss_mb`) — sets `startup_reserve_mb` (use `p95` RSS or `1.2x` median).
   - **Time to peak RSS** (`t_peak_s`) — sets `startup_reserve_s` (use `max(10, ceil(t_peak_s * 1.5))`).
   - **Minimum observed `MemAvailable`** — confirm it stays well above `min_free_mb` (`2048 MB`).
4. Only after measuring real per-call RSS for all active logins, raise individual `login_workers` from `4 -> 6 -> 10` one login at a time while keeping `min_free_mb: 2048` active (auto-rollback one step on first provider `429`/auth error/`"too many"` or `MemAvailable < 1536 MB`).
5. **Pippin balloon coordination (optional):** once Pippin frees RAM and raises `sov-factory`'s balloon floor from 12 GB toward its 20 GB max, `MemAvailable` automatically grows — `min_free_mb` uses the extra memory with zero code or config change.
