# Free-Memory Admission Gate & Measuring Plan

**Status:** PREPARED ONLY — nothing live changed.

## 1. How the gate works (`min_free_mb`, `startup_reserve_mb`, `startup_reserve_s`)
When `min_free_mb` is set in `/etc/sovworks/lanes.json`, every candidate admission checks:

```
effective_free_mb = MemAvailable_MB - (active_recent_reserves * startup_reserve_mb)
admit iff effective_free_mb >= min_free_mb
```

- **Burst protection:** each admitted call holds a `startup_reserve_mb` (default `512 MB`) reservation for `startup_reserve_s` (default `15s`) or until the worker exits — so 10 simultaneous calls arriving in 50 ms cannot all see the same pre-allocation `MemAvailable` and overshoot RAM.
- **Fail closed:** if `/proc/meminfo` is unreadable or missing `MemAvailable:`, admission returns HTTP `429` (`error="login_busy"`, `login="memory"`, `message="low memory: 0 MB free (need <min_free_mb> MB)"`).
- **FIFO queue:** callers with `queue_wait_s > 0` wait in strict FIFO order on `"login:memory"` and recheck every `<= 1s` (so expiring startup reserves or newly ballooned host RAM from Pippin are noticed promptly).
- **Hard fuse:** pair `min_free_mb` with a generous `max_total_workers` (e.g., `20` on 11 GiB or higher once Pippin raises the balloon floor) so a misbehaving caller can never spin unbounded processes.

## 2. Recommended starting config (after measuring, not live yet)
```json
"min_free_mb": 2048,
"startup_reserve_mb": 512,
"startup_reserve_s": 15,
"max_total_workers": 20
```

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
