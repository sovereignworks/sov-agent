"""Real loopback HTTP + SQLite tests for narrow read-only run metadata endpoint."""
from __future__ import annotations

import hashlib
import io
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr
from pathlib import Path

from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server

_FORBIDDEN_FIELDS = frozenset({"prompt", "answer", "patch", "workspace_patch", "error"})
_EXPECTED_ITEM_KEYS = frozenset({
    "id", "caller", "state", "family", "lane", "target_repo",
    "idempotency_key", "created_at", "finished_at", "patch_sha256",
})


class TestRunMetadataEndpoint(unittest.TestCase):
    def _make_env(self, *, max_metadata_rows: int = 200):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        lane = LaneSpec(client="codex", service="openai-sub", model="gpt-6.3-astra", workers=2, allowed_roles=("author", "review"))
        policies = {
            "sovworks-author": {"allow_writable_workspace": False},
            "sovworks-review": {"allow_writable_workspace": False, "allow_attestation_read": True},
            "truthy-nonbool": {"allow_attestation_read": 1},
            "other": {"allow_writable_workspace": False},
        }
        store = RouterStore(
            Path(td.name) / "ledger.sqlite",
            [lane],
            caller_policies=policies,
            max_metadata_rows=max_metadata_rows,
        )
        self.addCleanup(store.close)
        tokens = {
            "tok-review": "sovworks-review",
            "tok-author": "sovworks-author",
            "tok-truthy": "truthy-nonbool",
            "tok-other": "other",
        }
        srv = create_server(store, tokens, "127.0.0.1", 0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close(), t.join(timeout=2)))
        return store, f"http://127.0.0.1:{port}"

    def _insert_run(self, store: RouterStore, *, run_id: str, caller: str, repo: str, state: str, created_at: float, idem: str | None = None, patch: str | None = None, patch_sha: str | None = None) -> None:
        with store.lock:
            store._conn.execute(
                "INSERT INTO runs (id, caller, idempotency_key, request_hash, lane_key, family, review_tier, state, attempt_id, lease_until, answer, error, created_at, updated_at, finished_at, target_repo) "
                "VALUES (?, ?, ?, 'rh', 'codex/openai-sub/gpt-6.3-astra', 'openai', 'standard', ?, 'att', 9999.0, 'SECRET_ANSWER', 'SECRET_ERROR', ?, ?, ?, ?)",
                (run_id, caller, idem, state, created_at, created_at + 1.0, created_at + 2.0, repo),
            )
            if patch is not None:
                store._conn.execute(
                    "INSERT INTO run_workspace_artifacts (run_id, base_sha, changed_files_json, patch, patch_sha256) VALUES (?, 'base123', '[]', ?, ?)",
                    (run_id, patch, patch_sha),
                )

    def _get(self, url: str, token: str | None) -> tuple[int, dict]:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_auth_and_safe_fields_and_filtering(self) -> None:
        store, base = self._make_env()
        patch_text = "diff --git a/x.py b/x.py\n+secret_patch_body\n"
        expected_sha = hashlib.sha256(patch_text.encode("utf-8")).hexdigest()
        self._insert_run(store, run_id="r-in", caller="sovworks-review", repo="sovereignworks/sov-workflow", state="failed", created_at=100.0, idem="k1", patch=patch_text, patch_sha=None)
        self._insert_run(store, run_id="r-auth", caller="sovworks-author", repo="sovereignworks/sov-workflow", state="done", created_at=105.0, patch="other")
        self._insert_run(store, run_id="r-repo", caller="sovworks-review", repo="sovereignworks/other", state="done", created_at=105.0)
        self._insert_run(store, run_id="r-old", caller="sovworks-review", repo="sovereignworks/sov-workflow", state="done", created_at=50.0)

        qs = "/v1/runs/metadata?caller=sovworks-review&repo=sovereignworks/sov-workflow&window_start_ts=90&window_end_ts=120"
        self.assertEqual(self._get(base + qs, None)[0], 401)
        self.assertEqual(self._get(base + qs, "tok-other")[0], 403)
        self.assertEqual(self._get(base + qs, "tok-truthy")[0], 403)

        status, body = self._get(base + qs, "tok-review")
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        self.assertTrue(body["complete"])
        self.assertFalse(body["truncated"])
        self.assertEqual([r["id"] for r in body["runs"]], ["r-in"])
        item = body["runs"][0]
        self.assertEqual(set(item.keys()), _EXPECTED_ITEM_KEYS)
        self.assertTrue(_FORBIDDEN_FIELDS.isdisjoint(item.keys()))
        self.assertEqual(item["patch_sha256"], expected_sha)
        raw_json = json.dumps(body)
        self.assertNotIn("SECRET_ANSWER", raw_json)
        self.assertNotIn("SECRET_ERROR", raw_json)
        self.assertNotIn("secret_patch_body", raw_json)

        att_status, att = self._get(base + "/v1/calls/r-in/attestation", "tok-review")
        self.assertEqual(att_status, 200)
        self.assertTrue(_FORBIDDEN_FIELDS.isdisjoint(att.keys()))
        self.assertEqual(att["lane"], "codex/openai-sub/gpt-6.3-astra")
        self.assertEqual(att["idempotency_key"], "k1")
        self.assertEqual(att["patch_sha256"], expected_sha)

        # Cross-caller attestation is STRICTLY the exact 10 fields and ONLY for authorized build/review sources!
        cross_status, cross_att = self._get(base + "/v1/calls/r-auth/attestation", "tok-review")
        self.assertEqual(cross_status, 200)
        self.assertEqual(set(cross_att.keys()), _EXPECTED_ITEM_KEYS)
        self._insert_run(store, run_id="r-priv", caller="other", repo="sovereignworks/sov-workflow", state="done", created_at=108.0)
        self.assertEqual(self._get(base + "/v1/calls/r-priv/attestation", "tok-review")[0], 404)
        self.assertEqual(self._get(base + "/v1/runs/metadata?caller=other&repo=sovereignworks/sov-workflow&window_start_ts=90&window_end_ts=120", "tok-review")[0], 403)

    def test_truncation_is_reported_and_logged_and_bad_queries_rejected(self) -> None:
        store, base = self._make_env(max_metadata_rows=2)
        for idx in range(3):
            self._insert_run(store, run_id=f"r-{idx}", caller="sovworks-review", repo="sovereignworks/sov-workflow", state="done", created_at=100.0 + idx)

        stderr_buf = io.StringIO()
        qs = "/v1/runs/metadata?caller=sovworks-review&repo=sovereignworks/sov-workflow&window_start_ts=90&window_end_ts=120"
        with redirect_stderr(stderr_buf):
            status, body = self._get(base + qs, "tok-review")
        self.assertEqual(status, 200)
        self.assertFalse(body["complete"])
        self.assertTrue(body["truncated"])
        self.assertEqual(len(body["runs"]), 2)
        self.assertEqual(body["limit"], 2)
        self.assertEqual(body["max_metadata_rows"], 2)
        self.assertIn("metadata_query_truncated", stderr_buf.getvalue())

        self.assertEqual(self._get(base + "/v1/runs/metadata?caller=sovworks-review&repo=a/b&window_start_ts=120&window_end_ts=90", "tok-review")[0], 400)
        self.assertEqual(self._get(base + "/v1/runs/metadata?caller=sovworks-review&repo=a/b&window_start_ts=1&window_end_ts=2&extra=1", "tok-review")[0], 400)
        self.assertEqual(self._get(base + "/v1/runs/metadata?caller=sovworks-review&repo=a/b&window_start_ts=1", "tok-review")[0], 400)
        self.assertEqual(self._get(base + "/v1/runs/metadata?caller=sovworks-review&repo=a/b&window_start_ts=1&window_end_ts=2&limit=abc", "tok-review")[0], 400)


if __name__ == "__main__":
    unittest.main()
