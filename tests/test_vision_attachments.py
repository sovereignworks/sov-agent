"""Tests for image attachment validation, Codex/Claude native vision, clear refusals, and HTTP contract."""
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
from sov_agent_lite.vendor_adapters import (
    VISION_CLIENTS,
    build_vendor_argv,
    execute_vendor_lane,
)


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
            self.assertEqual(Path(files[0][0]).read_bytes(), png)
        self.assertFalse(Path(folder).exists())
        for bad in ("not-a-list", [{"mime": "application/pdf", "data_b64": b64}], [{"mime": "image/jpeg", "data_b64": b64}], [{"mime": "image/png", "data_b64": "!!!"}], [{"mime": "image/png", "data_b64": b64, "extra": 1}], [{"mime": "image/png", "data_b64": b64}] * 5):
            with self.assertRaises(ValueError):
                validate_attachments(bad)

    def test_build_vendor_argv_codex_and_claude_vision(self) -> None:
        self.assertEqual(VISION_CLIENTS, frozenset({"codex", "claude", "local"}))
        codex_argv = build_vendor_argv("codex", "gpt-6.2-sol", image_files=[("/tmp/a/img_0.png", "image/png")])
        self.assertEqual(codex_argv[codex_argv.index("-i") + 1], "/tmp/a/img_0.png")
        self.assertEqual(codex_argv[-1], "-")
        cl_text = build_vendor_argv("claude", "claude-opus-5-5")
        self.assertNotIn("--input-format", cl_text)
        cl_img = build_vendor_argv("claude", "claude-opus-5-5", image_files=[("", "image/png")])
        self.assertEqual(cl_img[cl_img.index("--input-format") + 1], "stream-json")

    def test_execute_vendor_lane_claude_inline_and_grok_refused(self) -> None:
        png = _tiny_png((20, 120, 220))
        captured: dict = {}

        def fake_run(argv, stdin_prompt, **kw):
            captured["argv"], captured["stdin"] = list(argv), stdin_prompt
            on_line = kw.get("on_stdout_line")
            if on_line:
                on_line(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "KQZMX"}))
            return {"ok": True, "state": "done", "answer": "", "error": "", "returncode": 0}

        with patch("sov_agent_lite.vendor_sandbox.shutil.which", return_value=sys.executable), patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", side_effect=fake_run):
            res = execute_vendor_lane(LaneSpec(client="claude", service="sub", model="claude-opus-5-5"), "read code", attachments=(("image/png", png),))
        self.assertEqual((res["ok"], res["answer"]), (True, "KQZMX"))
        self.assertEqual(captured["argv"][captured["argv"].index("--input-format") + 1], "stream-json")
        msg = json.loads(captured["stdin"])
        self.assertEqual(msg["message"]["content"][0], {"type": "text", "text": "read code"})
        self.assertEqual(msg["message"]["content"][1], {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": base64.b64encode(png).decode("ascii")}})

        bad = execute_vendor_lane(LaneSpec(client="grok", service="sub", model="grok-4.7"), "read code", attachments=(("image/png", png),))
        self.assertEqual((bad["ok"], bad["error"]), (False, "this lane can't take pictures"))

    def test_http_routing_vision_cross_family_and_clear_refusal(self) -> None:
        seen: list[tuple[str, int]] = []

        def fake_exec(lane, prompt, timeout_s, on_spawn, **kw):
            seen.append((lane.client, len(kw.get("attachments") or ())))
            return {"ok": True, "state": "done", "answer": f"{lane.family}:ok"}

        lanes = [
            LaneSpec(client="grok", service="sub", model="grok-4.7"),
            LaneSpec(client="codex", service="sub", model="gpt-6.2-sol"),
            LaneSpec(client="claude", service="sub", model="claude-opus-5-5", max_prompt_chars=10),
            LaneSpec(client="agy", service="sub", model="gemini-4-neon-high"),
        ]
        policies = {"publishing": {"allowed_clients": ["codex", "grok"], "allow_workspace": False, "daily_call_cap": 10}}
        aliases = {"publishing_vision": [{"client": "grok", "model": "grok-4.7"}, {"client": "codex", "model": "gpt-6.2-sol"}, {"client": "claude", "model": "claude-opus-5-5"}]}
        store = RouterStore(":memory:", lanes, executor=fake_exec, caller_policies=policies, aliases=aliases)
        srv = create_server(store, {"pub-tok": "publishing", "all-tok": "admin"}, host="127.0.0.1", port=0)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            def post(tok: str, body: dict):
                req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/calls", data=json.dumps({"schema_version": 1, **body}).encode(), headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"}, method="POST")
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status, json.loads(r.read().decode())

            def post_err(tok: str, body: dict) -> tuple[int, dict]:
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    post(tok, body)
                return ctx.exception.code, json.loads(ctx.exception.read().decode())

            att1 = [{"mime": "image/png", "data_b64": base64.b64encode(_tiny_png((200, 10, 10))).decode()}]
            att2 = [{"mime": "image/png", "data_b64": base64.b64encode(_tiny_png((10, 200, 10))).decode()}]

            # Publishing skips non-vision grok -> codex; admin with exclude_family=openai routes to native claude!
            st1, b1 = post("pub-tok", {"prompt": "grade", "select": {"alias": "publishing_vision"}, "attachments": att1, "wait_s": 5, "idempotency_key": "k1"})
            self.assertEqual((st1, b1["state"], b1["family"], b1["answer"]), (200, "done", "openai", "openai:ok"))
            st2, b2 = post("all-tok", {"prompt": "verify", "select": {"alias": "publishing_vision"}, "exclude_family": "openai", "attachments": att1, "wait_s": 5})
            self.assertEqual((st2, b2["state"], b2["family"], b2["answer"]), (200, "done", "anthropic", "anthropic:ok"))
            self.assertEqual(seen, [("codex", 1), ("claude", 1)])

            # Same idempotency key with different bytes -> 409; invalid magic -> 400
            self.assertEqual(post_err("pub-tok", {"prompt": "grade", "select": {"alias": "publishing_vision"}, "attachments": att2, "wait_s": 5, "idempotency_key": "k1"})[0], 409)
            self.assertEqual(post_err("pub-tok", {"prompt": "grade", "attachments": [{"mime": "image/png", "data_b64": base64.b64encode(b"not-a-png").decode()}]})[0], 400)

            # Non-vision lanes (grok, agy) refuse clearly with HTTP 400 "this lane can't take pictures" and 0 provider calls
            for client in ("grok", "agy"):
                code, err = post_err("all-tok", {"prompt": "grade", "select": {"client": client}, "attachments": att1, "wait_s": 5})
                self.assertEqual((code, err["error"]), (400, "this lane can't take pictures"))
            code, err = post_err("pub-tok", {"prompt": "grade", "select": {"alias": "publishing_vision"}, "exclude_family": "openai", "attachments": att1, "wait_s": 5})
            self.assertEqual((code, err["error"]), (400, "this lane can't take pictures"))
            # Mixed candidates: busy eligible codex beats no-vision grok & too-long claude -> 429 LoginBusyError; without codex -> 400
            store._conn.execute("INSERT INTO runs (id,caller,idempotency_key,request_hash,lane_key,family,review_tier,state,attempt_id,lease_until,created_at,updated_at) VALUES ('busy1','admin','busy1','h','codex/sub/gpt-6.2-sol','openai','standard','running','a1',9999999999,1,1)")
            store._conn.commit()
            self.assertEqual(post_err("all-tok", {"prompt": "grade this image", "select": {"alias": "publishing_vision"}, "attachments": att1})[0], 429)
            self.assertEqual(post_err("all-tok", {"prompt": "grade this image", "select": {"alias": "publishing_vision"}, "exclude_family": "openai", "attachments": att1})[1]["error"], "this lane can't take pictures")
            self.assertEqual(post_err("all-tok", {"prompt": "grade this image", "select": {"client": "claude"}})[1]["error"], "prompt_too_long:16>10")
            self.assertEqual(post_err("all-tok", {"prompt": "grade this image", "select": {"client": "claude"}, "attachments": att1})[1]["error"], "prompt_too_long:16>10")
            self.assertEqual(len(seen), 2)
        finally:
            srv.shutdown()
            srv.server_close()
            store.close()
