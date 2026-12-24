"""Tests for the read-only SOV-AGENT doctor (zero writes, zero secret leaks)."""
from __future__ import annotations

import base64
import json
import os
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

from tools.sov_agent_doctor import DOCTOR_SCHEMA_VERSION, run_doctor


def _fake_jwt(exp: float) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
    pay = base64.urlsafe_b64encode(json.dumps({"exp": int(exp)}).encode()).decode().rstrip("=")
    return f"{hdr}.{pay}.sig"


class TestSovAgentDoctor(unittest.TestCase):
    def _write_auth(self, path: Path, content: str, mode: int = 0o600) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        os.chmod(path, mode)

    def test_doctor_reports_healthy_paused_and_blocking_conditions_without_leaking_secrets(self) -> None:
        now = 1_800_000_000.0
        secret_tok = "super-secret-synthetic-token-value-9999"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            self._write_auth(
                home / ".codex" / "auth.json",
                json.dumps({
                    "last_refresh": datetime.fromtimestamp(now - 3600, tz=UTC).isoformat(),
                    "tokens": {"access_token": _fake_jwt(now + 7200), "refresh_token": secret_tok},
                }),
            )
            self._write_auth(
                home / ".claude" / ".credentials.json",
                json.dumps({"claudeAiOauth": {"accessToken": secret_tok, "expiresAt": int((now + 7200) * 1000)}}),
            )
            self._write_auth(
                home / ".grok" / "auth.json",
                json.dumps({"xai": {"expires_at": datetime.fromtimestamp(now - 60, tz=UTC).isoformat(), "token": secret_tok}}),
            )
            self._write_auth(
                home / ".config" / "muse" / "auth.json",
                json.dumps({"schema_version": 1, "providers": {"meta": {"subs_active": True, "mechanism": "oauth", "api_key": secret_tok}}}),
            )

            lanes_path = root / "lanes.json"
            lanes_path.write_text(
                json.dumps({
                    "lanes": [
                        {"client": "codex", "service": "openai-sub", "model": "gpt-6.3-astra", "workers": 2},
                        {"client": "codex", "service": "openai-sub", "model": "gpt-6.2-sol", "workers": 2},
                        {"client": "claude", "service": "anthropic-sub", "model": "claude-opus-5-5", "workers": 1},
                        {"client": "grok", "service": "xai-sub", "model": "grok-4.7", "workers": 2, "enabled": False},
                        {"client": "muse", "service": "muse-sub", "model": "muse-wonder-1.0", "workers": 1},
                    ],
                    "caller_policies": {"hq-director": {"daily_call_cap": 200, "allowed_clients": ["codex", "claude"]}},
                }),
                encoding="utf-8",
            )
            ledger_path = root / "ledger.sqlite"
            conn = sqlite3.connect(ledger_path)
            conn.execute("CREATE TABLE runs (id TEXT, caller TEXT, lane_key TEXT, state TEXT)")
            conn.execute("CREATE TABLE service_backoffs (service TEXT, backoff_until REAL)")
            conn.execute("INSERT INTO runs VALUES ('r1', 'hq-director', 'codex/openai-sub/gpt-6.3-astra', 'done')")
            conn.commit()
            conn.close()

            rep = run_doctor(lanes_path=lanes_path, ledger_path=ledger_path, host_home=home, now=now)
            self.assertEqual(rep["schema_version"], DOCTOR_SCHEMA_VERSION)
            # Paused expired grok does NOT fail overall ok; shared codex workers emit warning only.
            self.assertTrue(rep["ok"])
            self.assertFalse(rep["logins"]["grok"]["ready"])
            self.assertTrue(rep["logins"]["codex"]["ready"])
            self.assertTrue(rep["logins"]["muse"]["subs_active"])
            self.assertTrue(any(i["code"] == "shared_login_concurrency" and i["target"] == "codex" for i in rep["issues"]))
            # Secret hygiene: secret_tok must NEVER appear anywhere in the serialized doctor report.
            self.assertNotIn(secret_tok, json.dumps(rep))

            # Blocking errors: API key on codex subscription lane + in_doubt run flip ok -> False.
            self._write_auth(home / ".codex" / "auth.json", json.dumps({"OPENAI_API_KEY": "sk-fake-12345678901234567890"}))
            conn2 = sqlite3.connect(ledger_path)
            conn2.execute("INSERT INTO runs VALUES ('r2', 'hq-director', 'codex/openai-sub/gpt-6.3-astra', 'in_doubt')")
            conn2.commit()
            conn2.close()
            rep2 = run_doctor(lanes_path=lanes_path, ledger_path=ledger_path, host_home=home, now=now)
            self.assertFalse(rep2["ok"])
            codes = {i["code"] for i in rep2["issues"]}
            self.assertIn("login_unready:codex_api_key_forbidden_on_subscription_lane", codes)
            self.assertIn("run_in_doubt", codes)
            self.assertNotIn("sk-fake-", json.dumps(rep2))


if __name__ == "__main__":
    unittest.main()
