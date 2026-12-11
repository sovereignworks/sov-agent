"""Tests for image attachment validation, Codex/Grok vision routing, and HTTP API contract."""
from __future__ import annotations

import base64
import json
import struct
import sys
import threading
import unittest
import urllib.error
import urllib.request
import zlib
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from sov_agent_lite.privacy import materialize_attachments, validate_attachments
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server
from sov_agent_lite.vendor_adapters import build_vendor_argv, execute_vendor_lane


def _tiny_png(rgb: tuple[int, int, int] = (220, 20, 20)) -> bytes:
    raw = bytes([0, *rgb])
    def _chk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + _chk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)) + _chk(b"IDAT", zlib.compress(raw)) + _chk(b"IEND", b"")


class VisionAttachmentsTests(unittest.TestCase):
    def test_validate_and_materialize_attachments(self) -> None:
        png = _tiny_png()
        b64 = base64.b64encode(png).decode("ascii")
        self.assertEqual(validate_attachments(None), ())
        self.assertEqual(validate_attachments([]), ())
        res = validate_attachments([{"mime": "image/png", "data_b64": b64}])
        self.assertEqual(res, (("image/png", png),))
        with ExitStack() as stack:
            folder, files = materialize_attachments(res, stack)
            self.assertEqual(len(files), 1)
            self.assertTrue(Path(files[0][0]).read_bytes() == png)
        self.assertFalse(Path(folder).exists())

        # Reject invalid mime, magic mismatch, extra key, too many, bad base64
        for bad in (
            "not-a-list",
            [{"mime": "application/pdf", "data_b64": b64}],
            [{"mime": "image/jpeg", "data_b64": b64}],
            [{"mime": "image/png", "data_b64": "!!!not-b64!!!"}],
            [{"mime": "image/png", "data_b64": b64, "extra": 1}],
            [{"mime": "image/png", "data_b64": b64}] * 5,
        ):
            with self.assertRaises(ValueError):
                validate_attachments(bad)

    def test_build_vendor_argv_codex_and_grok_vision(self) -> None:
        codex_argv = build_vendor_argv("codex", "gpt-6.2-sol", image_files=[("/tmp/a/img_0.png", "image/png")])
        self.assertIn("-i", codex_argv)
        self.assertEqual(codex_argv[codex_argv.index("-i") + 1], "/tmp/a/img_0.png")
        self.assertEqual(codex_argv[-1], "-")

        pjson = json.dumps([{"type": "text", "text": "hi"}, {"type": "resource_link", "uri": "file:///tmp/a/img_0.png", "name": "img_0.png", "mimeType": "image/png"}])
        grok_argv = build_vendor_argv("grok", "grok-4.7", workspace="/tmp/a", workspace_mode="none", prompt_json=pjson, prompt_file="/tmp/ignored.txt")
        self.assertIn("--prompt-json", grok_argv)
        self.assertNotIn("--prompt-file", grok_argv)
        self.assertIn("--cwd", grok_argv)
        self.assertEqual(grok_argv[grok_argv.index("--cwd") + 1], "/tmp/a")
        self.assertNotIn("Read,", grok_argv[grok_argv.index("--disallowed-tools") + 1])

    def test_execute_vendor_lane_grok_attachments_binds_att_dir_as_cwd(self) -> None:
        captured: dict = {}

        def fake_run(argv, prompt, **kw):
            captured["argv"] = list(argv)
            captured["cwd"] = kw.get("cwd")
            captured["img_exists"] = Path(str(kw.get("cwd")), "img_0.png").is_file()
            return {"ok": True, "state": "done", "answer": '{"type":"text","data":"red and blue"}', "error": "", "returncode": 0}

        lane = LaneSpec(client="grok", service="xai-sub", model="grok-4.7")
        with patch("sov_agent_lite.vendor_sandbox.shutil.which", return_value=sys.executable), patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", side_effect=fake_run):
            res = execute_vendor_lane(lane, "describe", attachments=(("image/png", _tiny_png()),))
        self.assertTrue(res["ok"])
        att_dir = str(captured["cwd"])
        self.assertTrue(captured["img_exists"])
        self.assertIn("sov-att-", att_dir)
        argv = captured["argv"]
        self.assertEqual(argv[argv.index("--chdir") + 1], att_dir)
        self.assertEqual(argv[argv.index("--cwd") + 1], att_dir)
        pjson = json.loads(argv[argv.index("--prompt-json") + 1])
        self.assertEqual(pjson[1]["uri"], f"file://{att_dir}/img_0.png")

    def test_http_routing_vision_cross_family_and_idempotency(self) -> None:
        seen: list[tuple[str, int]] = []

        def fake_exec(lane, prompt, timeout_s, on_spawn, **kw):
            seen.append((lane.client, len(kw.get("attachments") or ())))
            return {"ok": True, "state": "done", "answer": f"{lane.family}:ok"}

        lanes = [
            LaneSpec(client="claude", service="sub", model="claude-opus-5-5"),
            LaneSpec(client="codex", service="sub", model="gpt-6.2-sol"),
            LaneSpec(client="grok", service="sub", model="grok-4.7"),
        ]
        policies = {"publishing": {"allowed_clients": ["codex", "grok"], "allow_workspace": False, "daily_call_cap": 10}}
        aliases = {"publishing_vision": [{"client": "claude", "model": "claude-opus-5-5"}, {"client": "codex", "model": "gpt-6.2-sol"}, {"client": "grok", "model": "grok-4.7"}]}
        store = RouterStore(":memory:", lanes, executor=fake_exec, caller_policies=policies, aliases=aliases)
        srv = create_server(store, {"pub-tok": "publishing", "all-tok": "admin"}, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            def post(tok: str, body: dict):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/v1/calls",
                    data=json.dumps({"schema_version": 1, **body}).encode(),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status, json.loads(r.read().decode())

            att1 = [{"mime": "image/png", "data_b64": base64.b64encode(_tiny_png((200, 10, 10))).decode()}]
            att2 = [{"mime": "image/png", "data_b64": base64.b64encode(_tiny_png((10, 200, 10))).decode()}]

            # 1. Publishing vision routes to codex (skips claude), then exclude_family=openai routes to grok!
            st1, b1 = post("pub-tok", {"prompt": "grade", "select": {"alias": "publishing_vision"}, "attachments": att1, "wait_s": 5, "idempotency_key": "k1"})
            self.assertEqual((st1, b1["state"], b1["family"], b1["answer"]), (200, "done", "openai", "openai:ok"))
            st2, b2 = post("pub-tok", {"prompt": "verify", "select": {"alias": "publishing_vision"}, "exclude_family": "openai", "attachments": att1, "wait_s": 5})
            self.assertEqual((st2, b2["state"], b2["family"], b2["answer"]), (200, "done", "xai", "xai:ok"))
            self.assertEqual(seen, [("codex", 1), ("grok", 1)])

            # 2. Different image bytes with same idempotency_key -> 409 idempotency_conflict
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                post("pub-tok", {"prompt": "grade", "select": {"alias": "publishing_vision"}, "attachments": att2, "wait_s": 5, "idempotency_key": "k1"})
            self.assertEqual(ctx.exception.code, 409)

            # 3. Non-vision client (claude) with attachments -> 503 unavailable even for admin caller
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                post("all-tok", {"prompt": "grade", "select": {"client": "claude"}, "attachments": att1, "wait_s": 5})
            self.assertEqual(ctx2.exception.code, 503)

            # 4. Invalid magic bytes -> 400 invalid_attachments
            with self.assertRaises(urllib.error.HTTPError) as ctx3:
                post("pub-tok", {"prompt": "grade", "attachments": [{"mime": "image/png", "data_b64": base64.b64encode(b"not-a-png").decode()}]})
            self.assertEqual(ctx3.exception.code, 400)
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()
