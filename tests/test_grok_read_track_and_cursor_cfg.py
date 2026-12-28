"""Tests for Grok toolCallId attachment read tracking and Cursor CURSOR_CONFIG_DIR."""
from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

from sov_agent_lite import vendor_adapters as va
from sov_agent_lite.vendor_sandbox import _sandbox_argv


class TestGrokReadTrackAndCursorCfg(unittest.TestCase):
    def test_grok_tracks_read_file_across_tool_call_and_updates(self) -> None:
        wanted = ["/tmp/att/img_0.png"]
        pending: dict[str, list[str]] = {}
        seen: set[str] = set()
        events = [
            {"type": "tool_call", "toolCallId": "tc1", "toolName": "read_file", "status": "pending", "rawInput": {"target_file": "/tmp/att/img_0.png"}, "locations": []},
            {"type": "tool_call_update", "toolCallId": "tc1", "status": None, "locations": [{"path": "/tmp/att/img_0.png"}]},
            {"type": "tool_call_update", "toolCallId": "tc1", "status": "completed", "content": [{"type": "content", "content": {"type": "image", "data": "abc"}}]},
        ]
        for ev in events:
            va._note_tool_read("grok", json.dumps(ev), wanted, "/tmp/att", seen, pending_reads=pending)
        self.assertEqual(seen, {"/tmp/att/img_0.png"})
        self.assertEqual(pending, {})

        # Failed update must clear pending read and not credit seen.
        pending_f: dict[str, list[str]] = {}
        seen_f: set[str] = set()
        for ev in (
            {"type": "tool_call", "toolCallId": "tc2", "toolName": "read_file", "status": "pending", "rawInput": {"target_file": "img_0.png"}},
            {"type": "tool_call_update", "toolCallId": "tc2", "status": "failed"},
            {"type": "tool_call_update", "toolCallId": "tc2", "status": "completed"},
        ):
            va._note_tool_read("grok", json.dumps(ev), wanted, "/tmp/att", seen_f, pending_reads=pending_f)
        self.assertEqual(seen_f, set())
        self.assertEqual(pending_f, {})

        # Direct locations on completed line still works without pending_reads.
        seen_d: set[str] = set()
        va._note_tool_read("grok", json.dumps({"type": "tool_call_update", "status": "completed", "locations": [{"path": "img_0.png"}]}), wanted, "/tmp/att", seen_d)
        self.assertEqual(seen_d, {"/tmp/att/img_0.png"})

        # Non-read_file tool_call (e.g., list_dir) and missing toolCallId must NOT credit attachment read.
        pending_nr: dict[str, list[str]] = {}
        seen_nr: set[str] = set()
        for ev in (
            {"type": "tool_call", "toolCallId": "tc3", "toolName": "list_dir", "status": "pending"},
            {"type": "tool_call_update", "toolCallId": "tc3", "status": None, "locations": [{"path": "img_0.png"}]},
            {"type": "tool_call_update", "toolCallId": "tc3", "status": "completed", "locations": [{"path": "img_0.png"}]},
            {"type": "tool_call_update", "status": "completed", "locations": [{"path": "img_0.png"}]},
        ):
            va._note_tool_read("grok", json.dumps(ev), wanted, "/tmp/att", seen_nr, pending_reads=pending_nr)
        self.assertEqual(seen_nr, set())
        self.assertEqual(pending_nr, {})

        # Locations delivered only on completed update still credits a tracked read_file.
        pending_lc: dict[str, list[str]] = {}
        seen_lc: set[str] = set()
        for ev in (
            {"type": "tool_call", "toolCallId": "tc4", "toolName": "read_file", "status": "pending"},
            {"type": "tool_call_update", "toolCallId": "tc4", "status": "completed", "locations": [{"path": "img_0.png"}]},
        ):
            va._note_tool_read("grok", json.dumps(ev), wanted, "/tmp/att", seen_lc, pending_reads=pending_lc)
        self.assertEqual(seen_lc, {"/tmp/att/img_0.png"})
        self.assertEqual(pending_lc, {})

    def test_cursor_sandbox_sets_cursor_config_dir_and_capability(self) -> None:
        self.assertTrue(va.CLIENT_CAPABILITIES["cursor"]["web"])
        self.assertIn("WebFetch", str(va.CLIENT_CAPABILITIES["cursor"]["web_note"]))
        with tempfile.TemporaryDirectory() as td:
            home, ws = Path(td) / "h", Path(td) / "w"
            for d in (home / "cursor-lane-home/.config/cursor", home / "cursor-lane-home/.cursor", ws):
                d.mkdir(parents=True)
            (home / "cursor-lane-home/.config/cursor/auth.json").write_text("{}")
            (home / "cursor-lane-home/.cursor/cli-config.json").write_text('{"autoAcceptWebSearch":true}')
            argv = va.build_vendor_argv("cursor", "composer-2.5", workspace_mode="none")
            with mock.patch("os.path.expanduser", return_value=str(home)), ExitStack() as st:
                wargv, env = _sandbox_argv(argv, "cursor", st, str(ws), None, writable_cwd=False)
                expected = f"{env['HOME']}/.cursor"
                self.assertEqual(env["CURSOR_CONFIG_DIR"], expected)
                idx = wargv.index("CURSOR_CONFIG_DIR")
                self.assertEqual(wargv[idx - 1], "--setenv")
                self.assertEqual(wargv[idx + 1], expected)


if __name__ == "__main__":
    unittest.main()
