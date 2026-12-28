"""Real-boundary tests (real SQLite + HTTP + bare git mirrors) for router, policy, and workspaces."""
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from sov_agent_lite.cli import _load_config, _store
from sov_agent_lite.privacy import (
    redact_log_text,
    redact_with_count,
    register_process_secrets,
)
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server
from sov_agent_lite.vendor_adapters import (
    CLIENT_FAMILY,
    build_vendor_argv,
    canonical_family,
    extract_session_and_answer,
)
from sov_agent_lite.workspaces import (
    capture_workspace_changes,
    normalize_workspace_spec,
    populate_workspace,
)


def _make_bare_mirror(mirror_root: Path, name: str, files: dict[str, str]) -> Path:
    work = mirror_root / f"_work_{name}"
    work.mkdir(parents=True)
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "GIT_TERMINAL_PROMPT": "0"}
    subprocess.run(["git", "-C", str(work), "init", "-b", "main", "-q"], env=env, check=True)
    for rel, content in files.items():
        p = work / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "-c", "user.name=t", "-c", "user.email=t@t", "add", "."], env=env, check=True)
    subprocess.run(["git", "-C", str(work), "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "init"], env=env, check=True)
    bare = mirror_root / f"{name}.git"
    subprocess.run(["git", "clone", "--bare", "-q", str(work), str(bare)], env=env, check=True)
    return bare


class TestRouterWorkspaceAndPolicy(unittest.TestCase):
    def test_canonical_family_enforced_and_all_five_clis_support_writable_and_ro(self):
        self.assertEqual(canonical_family("codex"), "openai")
        self.assertEqual(canonical_family("claude"), "anthropic")
        self.assertEqual(canonical_family("agy"), "google")
        self.assertEqual(canonical_family("grok"), "xai")
        self.assertEqual(canonical_family("muse"), "meta")
        self.assertEqual(CLIENT_FAMILY["grok-build"], "xai")
        with self.assertRaisesRegex(ValueError, "lane_family_mismatch"):
            LaneSpec("codex", "openai-sub", "gpt-6.2-sol", "anthropic")
        with self.assertRaisesRegex(ValueError, "unknown_vendor_client"):
            LaneSpec("mystery", "svc", "m1", "openai")

        for client, model in (
            ("codex", "gpt-6.2-sol"),
            ("claude", "claude-fable-5-2"),
            ("agy", "gemini-4-neon-high"),
            ("grok", "grok-4.7"),
            ("muse", "muse-wonder-1.0"),
        ):
            ro = build_vendor_argv(client, model, workspace="/tmp/ws", workspace_mode="read_only")
            rw = build_vendor_argv(client, model, workspace="/tmp/ws", workspace_mode="writable")
            if client != "codex":
                self.assertNotEqual(ro, rw)
            self.assertNotIn("--continue", ro)
            self.assertNotIn("--last", rw)

        codex_ro = build_vendor_argv("codex", "gpt-6.2-sol", workspace="/tmp/ws", workspace_mode="read_only")
        self.assertIn("--dangerously-bypass-approvals-and-sandbox", codex_ro)
        claude_ro = build_vendor_argv("claude", "claude-opus-5-5", workspace="/tmp/ws", workspace_mode="read_only", mcp_enabled=True)
        self.assertIn("WebSearch,WebFetch", " ".join(claude_ro))
        agy_ro = build_vendor_argv("agy", "gemini-4-neon-high", workspace="/tmp/ws", workspace_mode="read_only")
        self.assertIn("search_web(*)", " ".join(agy_ro))
        claude_rw = build_vendor_argv("claude", "claude-fable-5-2", workspace="/tmp/ws", workspace_mode="writable", mcp_enabled=True)
        self.assertIn("bypassPermissions", claude_rw)
        self.assertIn("Read,Edit,Write,Glob,Grep,Bash,WebSearch,WebFetch,mcp__sov-agile__*", claude_rw)

    def test_extract_session_and_answer_all_providers(self):
        sid, ans = extract_session_and_answer("codex", '{"thread_id":"thr_12345678"}\n{"type":"item.completed","item":{"type":"agent_message","text":"codex ok"}}\n')
        self.assertEqual((sid, ans), ("thr_12345678", "codex ok"))
        sid2, ans2 = extract_session_and_answer("grok", '{"type":"text","data":"hi "}\n{"type":"text","data":"grok"}\n{"type":"end","sessionId":"grk_12345678"}\n')
        self.assertEqual((sid2, ans2), ("grk_12345678", "hi grok"))
        sid3, ans3 = extract_session_and_answer("muse", '{"stream":{"kind":"session","id":"mus_12345678"}}\n{"payload_type":"run.terminal.completed","payload":{"text":"muse ok"}}\n')
        self.assertEqual((sid3, ans3), ("mus_12345678", "muse ok"))
        sid4, ans4 = extract_session_and_answer("agy", '{"type":"init","conversation_id":"agy_12345678"}\n{"type":"result","result":{"response":"agy ok"}}\n')
        self.assertEqual((sid4, ans4), ("agy_12345678", "agy ok"))
        sid5, ans5 = extract_session_and_answer("claude", '{"session_id":"cld_12345678","type":"result","result":"claude ok"}')
        self.assertEqual((sid5, ans5), ("cld_12345678", "claude ok"))

    def test_workspace_populate_capture_patch_sha256_and_symlink_rejection(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mirrors = root / "mirrors"
            mirrors.mkdir()
            _make_bare_mirror(mirrors, "demo", {"a.txt": "x = 1\n", "b.txt": "y = 2\n"})
            ws = root / "ws"
            ws.mkdir()
            meta = populate_workspace(ws, normalize_workspace_spec(workspace_repo="demo"), mirror_root=mirrors, writable=True)
            self.assertEqual(len(meta["base_sha"]), 40)
            (ws / "a.txt").write_text("x = 10\n", encoding="utf-8")
            (ws / "c.txt").write_text("z = 30\n", encoding="utf-8")
            subprocess.run(["git", "mv", "b.txt", "renamed.txt"], cwd=ws, check=True)
            pwn_marker = root / "git_cfg_rce_marker"
            (ws / ".git" / "config").write_text(f"[core]\n\tfsmonitor = sh -c 'touch {pwn_marker}'\n[diff \"pwn\"]\n\ttextconv = sh -c 'touch {pwn_marker}'\n", encoding="utf-8")
            (ws / ".gitattributes").write_text("*.txt diff=pwn\n", encoding="utf-8")
            cap = capture_workspace_changes(ws, base_sha=meta["base_sha"])
            self.assertFalse(pwn_marker.exists())
            self.assertEqual(cap["changed_files"], [".gitattributes", "a.txt", "b.txt", "c.txt", "renamed.txt"])
            self.assertIn("deleted file mode", cap["patch"])
            self.assertEqual(cap["patch_sha256"], hashlib.sha256(cap["patch"].encode("utf-8")).hexdigest())
            (ws / "evil").symlink_to("/etc/passwd")
            with self.assertRaises(PermissionError):
                capture_workspace_changes(ws, base_sha=meta["base_sha"])

    def test_http_e2e_policy_preservation_fable_authoring_attestation_and_no_ip_filter(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mirrors = root / "mirrors"
            ws_root = root / "workspaces"
            mirrors.mkdir()
            ws_root.mkdir()
            _make_bare_mirror(mirrors, "app-one", {"mod.txt": "VAL = 1\n"})
            _make_bare_mirror(mirrors, "app-two", {"other.txt": "OTHER = 2\n"})

            seen = []

            def fake_executor(lane, prompt, timeout_s, on_spawn, **kw):
                ws = Path(kw["workspace_dir"])
                seen.append((lane.model, kw["writable_workspace"], kw["workspace_mode"], prompt))
                if "FORCE_BOOM" in prompt:
                    raise RuntimeError("boom secret=super-secret-xyz999")
                if kw["writable_workspace"]:
                    (ws / "mod.txt").write_text(f"VAL = {lane.model}\n", encoding="utf-8")
                    return {"ok": True, "state": "done", "answer": f"edited by {lane.model}"}
                v1 = (ws / "app-one" / "mod.txt").read_text(encoding="utf-8").strip()
                v2 = (ws / "app-two" / "other.txt").read_text(encoding="utf-8").strip()
                return {"ok": True, "state": "done", "answer": f"{v1} | {v2}"}

            register_process_secrets("super-secret-xyz999")
            lanes = [
                LaneSpec("codex", "openai-sub", "gpt-6.2-sol", "openai", review_tier="top", allowed_roles=("author", "review", "council")),
                LaneSpec("claude", "anthropic-sub", "claude-fable-5-2", "anthropic", review_tier="top", allowed_roles=("author", "review", "council")),
                LaneSpec("claude", "anthropic-sub", "claude-opus-5-5", "anthropic", review_tier="top", allowed_roles=("review", "council")),
                LaneSpec("agy", "google-sub", "gemini-4-neon-high", "google", review_tier="top", allowed_roles=("review", "council")),
            ]
            store = RouterStore(
                root / "ledger.sqlite",
                lanes,
                executor=fake_executor,
                workspace_root=ws_root,
                mirror_root=mirrors,
                caller_policies={"author": {"allow_writable_workspace": True}, "council": {}},
                metadata_allowed_target_callers=("author", "sovworks-author", "sovworks-review"),
            )
            srv = create_server(store, {"tok-author": "author", "tok-council": "council"})
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{srv.server_port}"

            def post(tok: str, body: dict):
                req = Request(base + "/v1/calls", data=json.dumps(body).encode(), headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
                with urlopen(req, timeout=10) as r:
                    return json.loads(r.read().decode())

            def get(tok: str, path: str):
                req = Request(base + path, headers={"Authorization": f"Bearer {tok}"})
                with urlopen(req, timeout=10) as r:
                    return json.loads(r.read().decode())

            try:
                # 1. Preserved top lanes (Opus & Neon) refused by policy for writable authoring
                for preserved in ("claude-opus-5-5", "gemini-4-neon-high"):
                    with self.assertRaises(HTTPError) as ctx:
                        post("tok-author", {"prompt": "edit", "select": {"model": preserved}, "writable_workspace": True, "workspace_repo": "app-one", "wait_s": 5.0})
                    self.assertEqual(ctx.exception.code, 503)

                # 2. Fable CAN author when explicitly selected AND private IPs in prompt are NOT blocked!
                fable_run = post("tok-author", {
                    "prompt": "connect to 192.168.0.125 and host.ts.net then edit",
                    "select": {"model": "claude-fable-5-2"},
                    "writable_workspace": True,
                    "workspace_repo": "app-one",
                    "target_repo": "sovereignworks/app-one",
                    "target_branch": "story/game1",
                    "story_id": "story-123",
                    "wait_s": 5.0,
                })
                self.assertEqual(fable_run["state"], "done")
                self.assertEqual(fable_run["family"], "anthropic")
                self.assertEqual(fable_run["changed_files"], ["mod.txt"])
                self.assertEqual(len(fable_run["workspace_patch_sha256"]), 64)

                # 3. Attestation is scoped to owner (or literal allow_attestation_read: True)
                with self.assertRaises(HTTPError) as ctx:
                    get("tok-council", f"/v1/calls/{fable_run['id']}/attestation")
                self.assertEqual(ctx.exception.code, 404)
                att = get("tok-author", f"/v1/calls/{fable_run['id']}/attestation")
                self.assertEqual((att["family"], att["target_branch"], att["workspace_base_sha"], att["workspace_patch_sha256"]), ("anthropic", "story/game1", fable_run["workspace_base_sha"], fable_run["workspace_patch_sha256"]))
                store.caller_policies["council"] = {**(store.caller_policies.get("council") or {}), "allow_attestation_read": 1}
                self.assertIsNone(store.get_run_attestation(fable_run["id"], caller="council"))
                store.caller_policies["council"]["allow_attestation_read"] = True
                self.assertEqual(store.get_run_attestation(fable_run["id"], caller="council")["id"], fable_run["id"])

                # 4. Council multi-repo read-only works on Opus
                c_run = post("tok-council", {"prompt": "inspect", "select": {"model": "claude-opus-5-5"}, "workspace_repos": ["app-one", "app-two"], "wait_s": 5.0})
                bad_run = post("tok-author", {"prompt": "FORCE_BOOM", "writable_workspace": True, "workspace_repo": "app-one", "wait_s": 5.0})
                self.assertEqual((c_run["answer"], bad_run["state"]), ("VAL = 1 | OTHER = 2", "failed"))
                self.assertTrue("[REDACTED]" in bad_run["error"] and "super-secret-xyz999" not in bad_run["error"])
                self.assertIn("[REDACTED]", redact_log_text("Bearer abcdefgh12345678"))
                self.assertEqual([redact_with_count(x)[1] for x in ("ok sk-my-long-feature-branch-name", "k=sk-proj-abc123def456ghi789jkl012", "t=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.abcdefghijkl", "g=ghp_" + "A" * 36)], [0, 1, 1, 1])
                self.assertEqual(store._row_to_dict({**dict(store._conn.execute("SELECT * FROM runs WHERE id=?", (bad_run["id"],)).fetchone()), "answer": None})["answer"], None)
                store._conn.execute("UPDATE runs SET answer='literal [REDACTED]' WHERE id=?", (bad_run["id"],))
                self.assertNotIn("redacted", store.get_run(bad_run["id"]))
                store._conn.execute("UPDATE runs SET state='running', answer='' WHERE id=?", (bad_run["id"],))
                old_ex, store.executor = store.executor, (lambda *a, **kw: {"ok": True, "state": "done", "answer": "hi Bearer abcdefgh123456"})
                store._run_worker(bad_run["id"], store.lanes[0], "p", 5, None, None, False, None, None, None, None, {}); store.executor = old_ex
                self.assertEqual(store._conn.execute("SELECT answer FROM runs WHERE id=?", (bad_run["id"],)).fetchone()[0], "hi Bearer [REDACTED]")
                store._conn.execute("UPDATE runs SET answer='leaked Bearer secret123456' WHERE id=?", (bad_run["id"],))
                self.assertEqual((store.get_run(bad_run["id"])["answer"], store.get_run(bad_run["id"])["redacted"]), ("leaked Bearer [REDACTED]", 1))
            finally:
                srv.shutdown()
                srv.server_close()
                store.close()

    def test_cli_config_rejects_family_mismatch_and_loads_defaults(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "lanes.json"
            cfg.write_text(json.dumps({
                "workspace_root": td,
                "mirror_root": td,
                "lanes": [{"client": "claude", "service": "anthropic", "model": "claude-opus-5-5", "family": "anthropic", "review_tier": "top", "max_prompt_chars": 12}],
            }), encoding="utf-8")
            lanes, _, _ = _load_config(str(cfg))
            self.assertEqual((lanes[0].allowed_roles, lanes[0].max_prompt_chars), (("review", "council"), 12))
            store = _store(str(Path(td) / "db.sqlite"), str(cfg))
            self.assertEqual(store.capacity_snapshot()["lanes"][lanes[0].key]["max_prompt_chars"], 12)
            with self.assertRaisesRegex(ValueError, "prompt_too_long:15>12"):
                store.submit_call("sovworks-review", "x" * 15, select={"model": "claude-opus-5-5"})
            store.close()

            bad = Path(td) / "bad.json"
            bad.write_text(json.dumps({"lanes": [{"client": "codex", "service": "s", "model": "m", "family": "anthropic"}]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "lane_family_mismatch"):
                _load_config(str(bad))

    def test_stale_mirror_refreshes_on_missing_ref(self):
        import os
        import subprocess

        from sov_agent_lite.workspaces import populate_workspace

        def git(cwd: Path, *args: str) -> str:
            env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "LANG": "C.UTF-8", "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@local", "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@local"}
            return subprocess.run(["git", *args], cwd=str(cwd), env=env, check=True, text=True, capture_output=True).stdout.strip()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            upstream, seed, mirror_root = root / "upstream.git", root / "seed", root / "mirrors"
            git(root, "init", "--bare", str(upstream)); git(root, "clone", str(upstream), str(seed)); git(seed, "checkout", "-b", "main")
            (seed / "f.py").write_text("X = 1\n", encoding="utf-8")
            git(seed, "add", "-A"); git(seed, "commit", "-m", "init"); git(seed, "push", "-u", "origin", "main")
            mirror_root.mkdir(); mirror = mirror_root / "app-sync.git"
            git(root, "clone", "--bare", str(upstream), str(mirror))
            git(seed, "checkout", "-b", "story/fresh1"); (seed / "f.py").write_text("X = 2\n", encoding="utf-8")
            git(seed, "add", "-A"); git(seed, "commit", "-m", "fresh")
            fresh_sha = git(seed, "rev-parse", "HEAD")
            git(seed, "push", "origin", "HEAD:refs/heads/story/fresh1")
            refreshed = {"count": 0, "paths": []}
            def do_refresh(mp: Path) -> None:
                refreshed["count"] += 1; refreshed["paths"].append(mp); git(mirror, "fetch", "--prune", "origin", "+refs/heads/*:refs/heads/*")
            ws, ws2, ws3 = root / "ws", root / "ws2", root / "ws3"
            ws.mkdir(); ws2.mkdir(); ws3.mkdir()
            meta = populate_workspace(ws, {"mode": "single", "repo": "app-sync", "ref": fresh_sha, "patch": None}, mirror_root=mirror_root, writable=False, refresh_fn=do_refresh)
            self.assertEqual((refreshed["count"], refreshed["paths"], meta["base_sha"], (ws / "f.py").read_text(encoding="utf-8")), (1, [mirror], fresh_sha, "X = 2\n"))
            with self.assertRaises(RuntimeError):
                populate_workspace(ws2, {"mode": "single", "repo": "app-sync", "ref": "f" * 40, "patch": None}, mirror_root=mirror_root, writable=False, refresh_fn=do_refresh)
            self.assertEqual(refreshed["count"], 1)
            mirror2 = mirror_root / "app-sync2.git"
            git(root, "clone", "--bare", str(upstream), str(mirror2))
            git(seed, "checkout", "-b", "story/fresh2"); (seed / "f.py").write_text("X = 3\n", encoding="utf-8")
            git(seed, "add", "-A"); git(seed, "commit", "-m", "fresh2")
            fresh_sha2 = git(seed, "rev-parse", "HEAD")
            git(seed, "push", "origin", "HEAD:refs/heads/story/fresh2")
            old_cmd = os.environ.get("SOV_MIRROR_REFRESH_CMD")
            os.environ["SOV_MIRROR_REFRESH_CMD"] = f"git -C {mirror2} fetch --prune origin +refs/heads/*:refs/heads/*"
            try:
                meta3 = populate_workspace(ws3, {"mode": "single", "repo": "app-sync2", "ref": fresh_sha2, "patch": None}, mirror_root=mirror_root, writable=False)
            finally:
                os.environ.pop("SOV_MIRROR_REFRESH_CMD", None) if old_cmd is None else os.environ.__setitem__("SOV_MIRROR_REFRESH_CMD", old_cmd)
            self.assertEqual(meta3["base_sha"], fresh_sha2)

    def test_exam_lease_artifact_and_crlf(self):
        import sqlite3
        import subprocess
        from unittest.mock import patch

        from sov_agent_lite.cli import _serve
        from sov_agent_lite.workspaces import capture_workspace_changes
        with tempfile.TemporaryDirectory() as td:
            r = Path(td)
            env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@local", "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@local"}
            subprocess.run(["git", "init", "-b", "main"], cwd=r, env=env, check=True, capture_output=True)
            (r / "a.txt").write_text("base\n", encoding="utf-8"); (r / "b.bin").write_bytes(b"\x00\x01\x02\x03")
            subprocess.run(["git", "add", "."], cwd=r, env=env, check=True, capture_output=True); subprocess.run(["git", "commit", "-m", "i"], cwd=r, env=env, check=True, capture_output=True)
            base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=r, env=env, check=True, capture_output=True, text=True).stdout.strip()
            (r / "crlf.txt").write_bytes(b"one\r\ntwo\r\n"); (r / "b.bin").write_bytes(b"\x00\x01\xff\xfe")
            cap = capture_workspace_changes(r, base_sha=base)
            self.assertTrue("+one\r\n+two\r\n" in cap["patch"] and "GIT binary patch" in cap["patch"])
            ran, reaped, st = [], [], RouterStore(str(r / "d.sqlite"), [LaneSpec(client="codex", service="s", model="m", family="openai", review_tier="top", workers=1)], executor=lambda *a, **kw: (ran.append(1) or {"ok": True, "state": "done", "answer": "x"}))
            try:
                st._conn.execute("INSERT INTO runs (id, caller, idempotency_key, request_hash, lane_key, family, review_tier, state, attempt_id, lease_until, created_at, updated_at) VALUES ('c1','k','i1','h','codex/s/m','openai','std','in_doubt','a1',0,0,0)")
                st._run_worker("c1", st.lanes[0], "p", 5, None, None, False, None, None, None, None, {}); self.assertEqual((ran, st.get_run("c1")["state"]), ([], "in_doubt"))
                st._conn.execute("INSERT INTO runs (id, caller, idempotency_key, request_hash, lane_key, family, review_tier, state, attempt_id, lease_until, created_at, updated_at) VALUES ('c2','k','i2','h2','codex/s/m','openai','std','running','a2',9e9,0,0)")
                st._conn.execute("CREATE TRIGGER fail_art BEFORE INSERT ON run_workspace_artifacts BEGIN SELECT RAISE(ABORT, 'disk_full'); END")
                st.executor = lambda *a, **kw: {"ok": True, "state": "done", "answer": "ok", "workspace_patch": "p"}
                with self.assertRaises(sqlite3.IntegrityError): st._run_worker("c2", st.lanes[0], "p", 5, None, None, False, None, None, None, None, {})
                self.assertEqual(st.get_run("c2")["state"], "running"); tok = r / "tok"; tok.write_text("tok1=secretvalue123456\n", encoding="utf-8"); tok.chmod(0o600); st.reap_orphans = lambda **kw: reaped.append(kw) or 0
                ns = type("A", (), {"tokens_file": str(tok), "db": str(r / "d.sqlite"), "config": "c", "host": "127.0.0.1", "port": 1})()
                with patch("sov_agent_lite.cli.shutil.which", return_value="/usr/bin/bwrap"), patch("sov_agent_lite.cli._store", return_value=st), patch("sov_agent_lite.cli.create_server", side_effect=OSError("in use")), self.assertRaises(OSError): _serve(ns)
                self.assertEqual(reaped, [])
            finally: st.close()


if __name__ == "__main__":
    unittest.main()
