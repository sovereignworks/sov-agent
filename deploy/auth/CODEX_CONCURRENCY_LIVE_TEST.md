# Codex Concurrency Live Test & Rollback Plan

**Status:** PREPARED ONLY — do NOT apply live until Mark explicitly says yes.

## 1. Config change (when approved)
In `/etc/sovworks/lanes.json`, add a top-level `login_workers` key (leave Claude, Cursor, Muse, and Google untouched so they keep their current behavior; keep all `daily_call_cap` values untouched):

```json
"login_workers": {
  "codex": 2
}
```

To raise to **3** later, change `"codex": 2` to `"codex": 3`. Note:
- Each Codex lane (`gpt-6.3-astra`, `gpt-6.2-sol`, `gpt-6-luna`) currently has `"workers": 2`.
- 3 concurrent calls across **different** models work with `"workers": 2`.
- 3 concurrent calls on the **same** model also require raising that lane's `"workers"` to `3`.

Back up before editing:
```bash
sudo cp -a /etc/sovworks/lanes.json /etc/sovworks/lanes.json.pre-codex-workers.bak
```
Deploy the reviewed commit to `/opt/sovworks/sov-agent/<sha>`, repoint `current`, and restart `sovworks-agent.service`.

## 2. Live smoke test (minimal calls, read-only prompt)
Record `~/.codex/auth.json` SHA-256 and `mtime` before and after (never print file contents):
```bash
sha256sum /home/sovagent/.codex/auth.json
stat -c '%y %s' /home/sovagent/.codex/auth.json
```

1. **2-way test (`login_workers.codex = 2`):** Fire 2 simultaneous `POST /v1/calls` (`gpt-6.3-astra` + `gpt-6.2-sol`, prompt `"reply OK"`, `wait_s=60`, `timeout_s=60`).
   - Pass: both return `200`, `state="done"`, answer `"OK"`, zero `429`/`401`/refresh errors.
   - Bonus check (queue + busy): while 2 are running, a 3rd call with `queue_wait_s=0` returns HTTP `429` with `error="login_busy"`, `running=2`, `limit=2`, `waiting=0` (never `503 unavailable`).
2. **3-way test (only if 2-way passes and Mark approves trying 3):** Set `"codex": 3`, restart, fire 3 simultaneous calls (`gpt-6.3-astra`, `gpt-6.2-sol`, `gpt-6-luna`, prompt `"reply OK"`).
   - Pass: all 3 return `200`, `state="done"`, answer `"OK"`, zero provider `429`/auth errors.
3. **Auth-file check:** Re-run `sha256sum` and `stat` on `/home/sovagent/.codex/auth.json`. Both must be unchanged.

## 3. Rollback
If any call hits provider `429`, `401`, refresh-token errors, or auth-file issues:
1. Restore `/etc/sovworks/lanes.json`:
   ```bash
   sudo cp -a /etc/sovworks/lanes.json.pre-codex-workers.bak /etc/sovworks/lanes.json
   ```
   Because `normalize_login_workers(None)` preserves the safe `{"login:codex": 1}` fallback when `login_workers` is absent, restoring the old `lanes.json` alone immediately returns Codex to 1-at-a-time across all models. (You can also keep `"login_workers": {"codex": 1}` explicitly.)
2. Repoint `/opt/sovworks/sov-agent/current` back to `/opt/sovworks/sov-agent/e835d4f66cbd` if rolling back code too.
3. `sudo systemctl restart sovworks-agent.service` and confirm `GET /health` returns `{"ok": true}`.
