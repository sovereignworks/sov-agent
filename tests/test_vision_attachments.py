"""Tests for image attachments, real bwrap delivery across all 5 CLIs, and review regressions."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zlib
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from sov_agent_lite.privacy import (
    MAX_ATT_BYTES,
    materialize_attachments,
    validate_attachments,
)
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server
from sov_agent_lite.vendor_adapters import (
    AGY_STDIN_PROMPT_LIMIT,
    CLIENT_CAPABILITIES,
    VISION_CLIENTS,
    build_vendor_argv,
    execute_vendor_lane,
)

_FAKE_CLIENT = r'''#!/usr/bin/python3
import base64, hashlib, json, os, re, sys
a, kind, stdin = sys.argv[1:], os.path.basename(sys.argv[0]), sys.stdin.read()
vals = lambda f: [a[i + 1] for i, v in enumerate(a) if v == f]
sha = lambda b: hashlib.sha256(b).hexdigest()
from_t = lambda t: re.findall(r"^(/\S+\.(?:png|jpg|webp|gif))$", t, re.M)
pics, paths = [], []
if kind == "codex": paths = vals("-i")
elif kind == "muse": paths = vals("--image")
elif kind == "cursor": paths = from_t(stdin)
elif kind in ("grok", "grok-build"):
    pf = vals("--prompt-file")[0]
    paths = from_t(open(pf, encoding="utf-8").read())
elif kind == "agy": paths = from_t(json.loads(stdin)["message"]["content"][0]["text"])
elif kind == "claude" and "--input-format" in a:
    pics = [sha(base64.b64decode(b["source"]["data"])) for b in json.loads(stdin)["message"]["content"] if b["type"] == "image"]
pics += [sha(open(p, "rb").read()) for p in paths]
for p in paths:
    if kind == "agy": print(json.dumps({"event": "step_update", "step_update": {"state": "DONE", "step_type": "tool", "tool_name": "read_file", "tool_info": {"parameters": {"Path": p}}}}))
    elif kind == "cursor": print(json.dumps({"type": "tool_call", "subtype": "completed", "tool_call": {"readToolCall": {"args": {"path": p}}}}))
    elif kind in ("grok", "grok-build"):
        tid = f"tc-{paths.index(p)}"
        print(json.dumps({"type": "tool_call", "toolCallId": tid, "toolName": "read_file", "rawInput": {"target_file": p}}))
        print(json.dumps({"type": "tool_call_update", "toolCallId": tid, "status": None, "locations": [{"path": p}]}))
        print(json.dumps({"type": "tool_call_update", "toolCallId": tid, "status": "completed"}))
env_b = open("/proc/self/environ", "rb").read()
text = base64.b64encode(json.dumps({"pics": pics, "paths": paths, "argv": a, "gh_in_env": b"GH_TOKEN=" in env_b, "secret_in_env": b"DUMMY-LANE-SECRET" in env_b}).encode()).decode()
if kind == "codex": print(json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": text}}))
elif kind == "muse": print(json.dumps({"payload_type": "run.terminal.completed", "payload": {"text": text}}))
elif kind == "agy": print(json.dumps({"type": "result", "result": {"response": text}}))
else: print(json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": text}))
'''


def _tiny_png(rgb: tuple[int, int, int] = (220, 20, 20)) -> bytes:
    chk = lambda tag, d: struct.pack(">I", len(d)) + tag + d + struct.pack(">I", zlib.crc32(tag + d) & 0xFFFFFFFF)
    return b"\x89PNG\r\n\x1a\n" + chk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)) + chk(b"IDAT", zlib.compress(bytes([0, *rgb]))) + chk(b"IEND", b"")


class VisionAttachmentsTests(unittest.TestCase):
    def test_validate_total_sum_and_bounded_error(self) -> None:
        png = _tiny_png()
        b64 = base64.b64encode(png).decode("ascii")
        self.assertEqual((validate_attachments(None), validate_attachments([]), len(validate_attachments([{"mime": "image/png", "data_b64": b64}] * 6))), ((), (), 6))
        with ExitStack() as stack:
            folder, files = materialize_attachments(validate_attachments([{"mime": "image/png", "data_b64": b64}]), stack)
            self.assertEqual(Path(files[0][0]).read_bytes(), png)
        self.assertFalse(Path(folder).exists())
        big_mime = "image/" + "x" * (5 * 1024 * 1024)
        for bad, exp in (("x", "invalid_attachments_not_list"), ([{"mime": big_mime, "data_b64": b64}], "len="), ([{"mime": "image/jpeg", "data_b64": b64}], "invalid_attachment_magic"), ([{"mime": "image/png", "data_b64": "!!!"}], "invalid_attachment_base64"), ([{"mime": "image/png", "data_b64": b64, "extra": 1}], "invalid_attachment_keys"), ([{"mime": "image/png", "data_b64": b64}] * 17, "too_many_attachments:17>16")):
            with self.assertRaises(ValueError) as ctx:
                validate_attachments(bad)
            self.assertTrue(exp in str(ctx.exception) and len(str(ctx.exception)) < 200)
        # 15 + 6 + 2 = 23 MiB: reports total 23 MiB, not stopping at 21 MiB.
        m15, m6, m2 = (base64.b64encode(png + b"\x00" * (n * 1024 * 1024 - len(png))).decode() for n in (15, 6, 2))
        with self.assertRaises(ValueError) as ctx:
            validate_attachments([{"mime": "image/png", "data_b64": x} for x in (m15, m6, m2)])
        self.assertEqual(str(ctx.exception), f"attachments_too_large:{23 * 1024 * 1024}>{MAX_ATT_BYTES}")

    def test_argv_vision_mode_dispatch_and_agy_prompt_spill(self) -> None:
        png = _tiny_png((20, 120, 220))
        self.assertEqual(VISION_CLIENTS, frozenset({"codex", "claude", "muse", "agy", "cursor", "grok", "grok-build", "local"}))
        self.assertIs(CLIENT_CAPABILITIES["agy"]["web"], True)
        self.assertIs(CLIENT_CAPABILITIES["grok"]["web"], True)
        self.assertEqual(CLIENT_CAPABILITIES["agy"]["stdin_prompt_limit_chars"], AGY_STDIN_PROMPT_LIMIT)
        agy_a = build_vendor_argv("agy", "gemini-4-neon-high", image_files=[("/tmp/att1/img_0.png", "image/png")], att_dir="/tmp/att1")
        s = agy_a[agy_a.index("--settings") + 1]
        self.assertTrue("read_file(/tmp/att1)" in s and "read_file(*)" not in s and "view_file(*)" not in s and "search_web(*)" in s and "read_url_content(*)" in s and '"allowNonWorkspaceAccess":false' in s)
        self.assertEqual(agy_a.count("--add-dir"), 2)
        cur_a = build_vendor_argv("cursor", "m", image_files=[("/tmp/att1/img_0.png", "image/png")], att_dir="/tmp/att1")
        self.assertEqual((cur_a[cur_a.index("--add-dir") + 1], cur_a[cur_a.index("--output-format") + 1]), ("/tmp/att1", "stream-json"))
        # Misconfigured vision_mode raises; claude inline image carries exact media_type & base64 data.
        with patch.dict(CLIENT_CAPABILITIES, {"grok": {**CLIENT_CAPABILITIES["grok"], "vision": True, "vision_mode": "bogus_mode"}}):
            res = execute_vendor_lane(LaneSpec(client="grok", service="s", model="grok-4.7"), "look", attachments=(("image/png", png),))
            self.assertEqual((res["ok"], res["error"]), (False, "unsupported_vision_mode:grok:bogus_mode"))
        cap_cl: dict = {}
        with patch("sov_agent_lite.vendor_sandbox.shutil.which", return_value=sys.executable), patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", side_effect=lambda a, s, **kw: (cap_cl.update(s=s), kw["on_stdout_line"](json.dumps({"type": "result", "subtype": "success", "is_error": False, "result": "OK"})), {"ok": True, "state": "done", "answer": "", "error": "", "returncode": 0})[2]):
            self.assertTrue(execute_vendor_lane(LaneSpec(client="claude", service="s", model="claude-opus-5-5"), "look", attachments=(("image/png", png),))["ok"])
        self.assertEqual(json.loads(cap_cl["s"])["message"]["content"][1], {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": base64.b64encode(png).decode("ascii")}})
        # agy prompt > 160k spills into att_dir/prompt.txt and fails if not read.
        seen_in = {}
        def fake_no_read(argv, stdin_prompt, **kw):
            seen_in["stdin"] = stdin_prompt
            ev = {"type": "result", "subtype": "success", "is_error": False, "result": "guessed"} if "stream-json" in argv and "--input-format" not in argv else {"type": "result", "result": {"response": "guessed"}}
            line = json.dumps(ev)
            kw["on_stdout_line"](line)
            return {"ok": True, "state": "done", "answer": line, "error": "", "returncode": 0}
        with patch("sov_agent_lite.vendor_sandbox.shutil.which", return_value=sys.executable), patch("sov_agent_lite.vendor_adapters.run_subprocess_adapter", side_effect=fake_no_read):
            r_miss = execute_vendor_lane(LaneSpec(client="agy", service="s", model="gemini-4-neon-high"), "x" * (AGY_STDIN_PROMPT_LIMIT + 50))
            self.assertEqual((r_miss["ok"], r_miss["error"], "prompt.txt" in seen_in["stdin"]), (False, "prompt_file_not_read", True))
            r_pic = execute_vendor_lane(LaneSpec(client="cursor", service="s", model="m"), "look", attachments=(("image/png", png),))
            self.assertEqual((r_pic["ok"], r_pic["error"]), (False, "picture_not_read"))

    def test_real_bwrap_all_clients_modes_resume_and_no_gh_token_in_none(self) -> None:
        if not shutil.which("bwrap") or subprocess.run(["bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "--", "/bin/true"], check=False, capture_output=True).returncode != 0:
            self.skipTest("bwrap unavailable")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "bin").mkdir()
            for name in ("codex", "claude", "muse", "agy", "cursor", "grok", "grok-build"):
                p = root / "bin" / name
                p.write_text(_FAKE_CLIENT)
                p.chmod(0o755)
            ws, sec = root / "ws", root / "secret"
            ws.mkdir(); sec.write_text("DUMMY-LANE-SECRET"); sec.chmod(0o600)
            subprocess.run(["git", "init", "-q", str(ws)], check=True)
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = str(root / "home")
            try:
                p1, p2 = _tiny_png((1, 0, 0)), _tiny_png((2, 0, 0))
                want = [hashlib.sha256(x).hexdigest() for x in (p1, p2)]
                for client in sorted(VISION_CLIENTS - {"local"}):
                    lane = LaneSpec(client=client, service="s", model="m", binary=str(root / "bin" / client), credential_env=(("DUMMY_KEY", str(sec)),))
                    for mode in ("none", "read_only", "writable"):
                        for resume in (None, "session-12345678"):
                            kw = {"cwd": str(ws), "workspace_mode": mode, "writable_workspace": mode == "writable"}
                            res = execute_vendor_lane(lane, "look", timeout_s=30, resume_session_id=resume, attachments=(("image/png", p1), ("image/png", p2)), **kw)
                            self.assertTrue(res["ok"], f"{client}/{mode}/{resume}: {res}")
                            got = json.loads(base64.b64decode(res["answer"]))
                            self.assertEqual(got["pics"], want)
                            self.assertFalse([x for x in got["paths"] if os.path.exists(x)])
                            if mode == "none":
                                self.assertFalse(got["gh_in_env"])
                            if client in ("agy", "cursor"):
                                self.assertIn("--add-dir", got["argv"])
                            self.assertEqual(subprocess.run(["git", "-C", str(ws), "status", "--porcelain", "--ignored"], capture_output=True, text=True, check=True).stdout, "")
            finally:
                os.environ.pop("HOME", None) if old_home is None else os.environ.__setitem__("HOME", old_home)

    def test_http_routing_caps_413_urllib_inflight_503_and_post_path_prompt_limit(self) -> None:
        lanes = [LaneSpec(client="grok", service="sub", model="grok-4.7"), LaneSpec(client="codex", service="sub", model="gpt-6.2-sol"), LaneSpec(client="claude", service="sub", model="claude-opus-5-5", max_prompt_chars=10), LaneSpec(client="cursor", service="sub", model="m", max_prompt_chars=20), LaneSpec(client="agy", service="sub", model="gemini-4-neon-high", max_prompt_chars=10)]
        store = RouterStore(":memory:", lanes, executor=lambda lane, *a, **kw: {"ok": True, "state": "done", "answer": f"{lane.family}:ok"}, caller_policies={"pub": {"allowed_clients": ["codex", "grok"], "allow_workspace": False}}, aliases={"pv": [{"client": "grok", "model": "grok-4.7"}, {"client": "codex", "model": "gpt-6.2-sol"}, {"client": "claude", "model": "claude-opus-5-5"}]})
        srv = create_server(store, {"pub": "pub", "adm": "admin"}, host="127.0.0.1", port=0, max_body_bytes=1024, max_inflight_body_bytes=1024)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            def call(tok: str, body: dict):
                req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/calls", data=json.dumps({"schema_version": 1, **body}).encode(), headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"}, method="POST")
                try:
                    with urllib.request.urlopen(req, timeout=10) as r:
                        return r.status, json.loads(r.read().decode())
                except urllib.error.HTTPError as e:
                    return e.code, json.loads(e.read().decode())
            att1 = [{"mime": "image/png", "data_b64": base64.b64encode(_tiny_png((200, 10, 10))).decode()}]
            self.assertEqual(call("pub", {"prompt": "g", "select": {"alias": "pv"}, "attachments": att1, "wait_s": 5, "idempotency_key": "k1"})[1]["family"], "xai")
            self.assertEqual(call("adm", {"prompt": "v", "select": {"alias": "pv"}, "exclude_family": "xai", "attachments": att1, "wait_s": 5})[1]["family"], "openai")
            with patch("sov_agent_lite.lane_select.VISION_CLIENTS", VISION_CLIENTS - {"grok"}):
                self.assertEqual(call("adm", {"prompt": "g", "select": {"client": "grok"}, "attachments": att1}), (400, {"ok": False, "error": "this lane can't take pictures"}))
            att2 = [{"mime": "image/png", "data_b64": base64.b64encode(_tiny_png((10, 200, 10))).decode()}]
            self.assertEqual(call("pub", {"prompt": "g", "select": {"alias": "pv"}, "attachments": att2, "wait_s": 5, "idempotency_key": "k1"})[0], 409)
            # cursor max_prompt_chars checked AFTER exact picture paths added; agy lane max_prompt_chars is STILL enforced!
            self.assertIn("prompt_too_long:", call("adm", {"prompt": "look", "select": {"client": "cursor"}, "attachments": att1})[1]["error"])
            self.assertIn("prompt_too_long:", call("adm", {"prompt": "x" * 20, "select": {"client": "agy"}, "wait_s": 5})[1]["error"])
            # urllib receives JSON 413 cleanly (no BrokenPipeError) even on > limit body.
            code, err = call("adm", {"prompt": "z" * 4096})
            self.assertEqual(code, 413)
            self.assertIn("body_too_large:", err["error"])
            # /v1/capacity exposes single source of truth + new limits.
            with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/v1/capacity", headers={"Authorization": "Bearer adm"}), timeout=5) as r:
                cap = json.loads(r.read().decode())
            self.assertEqual((cap["limits"]["max_attachments"], cap["limits"]["max_inflight_body_bytes"]), (16, 1024))
            self.assertIs(cap["client_capabilities"]["agy"]["web"], True)
            def _recv_all(sock: socket.socket) -> bytes:
                chunks: list[bytes] = []
                while part := sock.recv(4096):
                    chunks.append(part)
                return b"".join(chunks)
            # Concurrent upload past max_inflight_body_bytes returns 503 (largest upload NOT exempt).
            s1 = socket.create_connection(("127.0.0.1", port), timeout=5)
            s2 = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                p1 = b'{"prompt":"' + b"a" * 389
                s1.sendall(b"POST /v1/calls HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer adm\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n" + p1)
                time.sleep(0.05)
                s2.sendall(b"POST /v1/calls HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer adm\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n" + b'{"prompt":"' + b"b" * 589)
                time.sleep(0.05)
                s2.sendall(b"b" * 422 + b'"}')
                resp2 = _recv_all(s2)
                self.assertIn(b"503 ", resp2)
                self.assertIn(b"too_many_bodies_in_flight", resp2)
            finally:
                s1.close(); s2.close()
        finally:
            srv.shutdown(); srv.server_close(); store.close()

    def test_agy_none_web_with_and_without_picture_and_body_timeout_408(self) -> None:
        from sov_agent_lite.vendor_adapters import build_vendor_argv
        for att_dir in (None, "/tmp/sov-att-demo"):
            argv = build_vendor_argv("agy", "gemini-4-neon-high", workspace_mode="none", att_dir=att_dir)
            cfg = json.loads(argv[argv.index("--settings") + 1])["permissions"]
            self.assertIn("search_web(*)", cfg["allow"])
            self.assertIn("read_url_content(*)", cfg["allow"])
            if att_dir:
                self.assertIn(f"read_file({att_dir})", cfg["allow"])
            self.assertEqual(set(cfg["deny"]), {"write_file(*)", "edit_file(*)", "command(*)"})
        store = RouterStore(":memory:", [LaneSpec(client="codex", service="sub", model="gpt-6.2-sol")], executor=lambda *a, **kw: {"ok": True, "state": "done", "answer": "ok"})
        srv = create_server(store, {"adm": "admin"}, host="127.0.0.1", port=0, max_body_bytes=1024, max_inflight_body_bytes=1024, max_body_read_s=0.3)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                s.sendall(b"POST /v1/calls HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer adm\r\nContent-Type: application/json\r\nContent-Length: 1024\r\n\r\n{\"prompt\":\"slow\"")
                time.sleep(0.5)
                chunks: list[bytes] = []
                while part := s.recv(4096):
                    chunks.append(part)
                resp = b"".join(chunks)
                self.assertIn(b"408 ", resp)
                self.assertIn(b"body_read_timeout", resp)
            finally:
                s.close()
        finally:
            srv.shutdown(); srv.server_close(); store.close()
