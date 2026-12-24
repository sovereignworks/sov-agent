"""Tests for OpenRouter paid-only budget guard, worst-case cost bound, receipt checks, and E2E gateway."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from sov_agent_lite import adapters, paid_budget, router, server, vendor_adapters

_CLI_SCRIPT = Path(__file__).resolve().parent.parent / "deploy" / "step3" / "sov-openrouter"


def _http_json(url: str, token: str, payload: dict | None = None) -> tuple[int, dict]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method="POST" if data is not None else "GET",
        headers={"Authorization": f"Bearer {token}", **({"Content-Type": "application/json"} if data is not None else {})},
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class Step3PaidBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        paid_budget.ensure_paid_budget_tables(self.conn)
        self.now = 1_800_000_000.0

    def tearDown(self) -> None:
        self.conn.close()

    def test_requires_explicit_selection_and_blocks_household_callers(self) -> None:
        with self.assertRaises(paid_budget.PaidPolicyDenied):
            paid_budget.reserve_paid_call(
                self.conn, call_id="c1", service="openrouter", caller="neon", explicitly_requested=False, now=self.now
            )
        with self.assertRaises(paid_budget.PaidPolicyDenied):
            paid_budget.reserve_paid_call(
                self.conn, call_id="c2", service="openrouter", caller="hq-director", explicitly_requested=True, now=self.now
            )

    def test_enforces_call_task_daily_and_total_caps_conservatively(self) -> None:
        with self.assertRaises(paid_budget.PaidBudgetExceeded):
            paid_budget.reserve_paid_call(
                self.conn, call_id="over", service="openrouter", caller="neon", explicitly_requested=True, reserve_usd=0.51, now=self.now
            )
        paid_budget.reserve_paid_call(
            self.conn, call_id="u1", service="openrouter", caller="neon", explicitly_requested=True,
            reserve_usd=0.50, max_day_usd=0.90, task_id="t1", task_budget_usd=0.75, now=self.now,
        )
        paid_budget.settle_paid_call(self.conn, call_id="u1", actual_usd=None, actual_provider="DeepInfra", now=self.now)
        with self.assertRaises(paid_budget.PaidBudgetExceeded):
            paid_budget.reserve_paid_call(
                self.conn, call_id="u2", service="openrouter", caller="neon", explicitly_requested=True,
                reserve_usd=0.30, max_day_usd=0.90, task_id="t1", task_budget_usd=0.75, now=self.now,
            )
        with self.assertRaises(paid_budget.PaidSettlementConflict):
            paid_budget.settle_paid_call(self.conn, call_id="u1", actual_usd=0.10, now=self.now)
        paid_budget.reserve_paid_call(
            self.conn, call_id="u3", service="openrouter", caller="neon", explicitly_requested=True,
            reserve_usd=0.40, max_day_usd=0.90, task_id="t2", task_budget_usd=0.50, now=self.now,
        )
        paid_budget.settle_paid_call(self.conn, call_id="u3", actual_usd=0.10, actual_provider="Fireworks", now=self.now)
        paid_budget.reserve_paid_call(
            self.conn, call_id="u4", service="openrouter", caller="neon", explicitly_requested=True,
            reserve_usd=0.30, max_day_usd=0.90, task_id="t2", task_budget_usd=0.50, now=self.now,
        )

    def test_two_connections_cannot_overshoot_daily_caps_and_settlement_is_once(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "spend.sqlite"
            c1 = sqlite3.connect(str(db), isolation_level=None, timeout=5.0)
            c2 = sqlite3.connect(str(db), isolation_level=None, timeout=5.0)
            try:
                paid_budget.ensure_paid_budget_tables(c1)
                for i in range(10):
                    paid_budget.reserve_paid_call(
                        c1, call_id=f"r{i}", service="openrouter", caller="neon", explicitly_requested=True, reserve_usd=0.50, now=self.now
                    )
                with self.assertRaises(paid_budget.PaidBudgetExceeded):
                    paid_budget.reserve_paid_call(
                        c2, call_id="r10", service="openrouter", caller="neon", explicitly_requested=True, reserve_usd=0.50, now=self.now
                    )
                paid_budget.settle_paid_call(c1, call_id="r0", actual_usd=0.45, actual_provider="DeepInfra", now=self.now)
                with self.assertRaises(paid_budget.PaidSettlementConflict):
                    paid_budget.settle_paid_call(c2, call_id="r0", actual_usd=None, failed_without_charge=True, now=self.now)
                row = c2.execute("SELECT actual_usd, actual_provider FROM paid_spend_ledger WHERE call_id='r0'").fetchone()
                self.assertEqual((round(float(row[0]), 4), row[1]), (0.45, "DeepInfra"))
            finally:
                c1.close()
                c2.close()

        lane = router.LaneSpec(client="local", service="aule-llama", model="m", endpoint="http://127.0.0.1:9/v1/chat/completions")
        with patch.object(
            vendor_adapters,
            "run_openai_http_adapter",
            return_value={"ok": True, "state": "done", "answer": "hi", "error": "", "input_tokens": 3, "output_tokens": 1, "model": "m", "cost_usd": 0.002},
        ):
            out = vendor_adapters.execute_vendor_lane(lane, "hi", timeout_s=10.0, on_spawn=lambda *a: None)
        self.assertEqual((out["model"], out["cost_usd"]), ("m", 0.002))

    def test_grant_validation_requires_max_price_rejects_wildcards_and_bounds_caps(self) -> None:
        self.assertEqual(vendor_adapters.canonical_family("openrouter", "deepseek/deepseek-r1"), "deepseek")
        self.assertEqual(vendor_adapters.canonical_family("openrouter", "moonshotai/kimi-k2"), "moonshot")
        with self.assertRaises(ValueError):
            router.LaneSpec(client="openrouter", service="openrouter", model="deepseek/r1", endpoint="http://openrouter.ai/api/v1/chat/completions")
        with tempfile.TemporaryDirectory() as td:
            grant_file = Path(td) / "grant.json"
            base = {
                "task_id": "t1", "caller": "neon", "expires_at": self.now + 3600, "task_budget_usd": 99.0,
                "max_call_usd": 99.0, "max_day_usd": 999.0, "max_total_usd": 9999.0,
                "allowed_data_classes": ["code"], "allowed_providers": ["DeepInfra"], "allowed_models": ["deepseek/deepseek-r1"],
                "max_price": {"prompt": 1.0, "completion": 2.0}, "max_output_tokens": 4096,
            }
            for bad_patch in (
                {"task_id": "*"}, {"caller": "*"}, {"allowed_providers": ["*"]}, {"allowed_models": ["*"]},
                {"allowed_data_classes": ["household"]}, {"allowed_data_classes": ["finance"]}, {"max_price": None},
            ):
                with self.assertRaises(paid_budget.PaidPolicyDenied):
                    paid_budget.write_paid_grants(grant_file, enabled=True, grants=[{**base, **bad_patch}], now=self.now)
            paid_budget.write_paid_grants(grant_file, enabled=True, grants=[base], now=self.now)
            g = paid_budget.check_paid_grant(grant_file, caller="neon", story_id="t1", model="deepseek/deepseek-r1", input_tiers=["code"], now=self.now)
            self.assertEqual((g["max_call_usd"], g["max_day_usd"], g["max_total_usd"], g["task_budget_usd"]), (0.50, 5.00, 20.00, 20.00))
            link_path = Path(td) / "grant_link.json"
            os.symlink(grant_file, link_path)
            with self.assertRaises(paid_budget.PaidPolicyDenied):
                paid_budget.check_paid_grant(link_path, caller="neon", story_id="t1", model="deepseek/deepseek-r1", input_tiers=["code"], now=self.now)

    def test_openai_http_adapter_returns_model_provider_and_cost(self) -> None:
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                _ = (format, args)

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                body = json.dumps({
                    "model": "deepseek/deepseek-r1", "provider": "DeepInfra",
                    "choices": [{"message": {"content": "hello"}}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 2, "cost": 0.0012},
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            res = adapters.run_openai_http_adapter(f"http://127.0.0.1:{srv.server_address[1]}/v1/chat/completions", "deepseek/deepseek-r1", "hi")
            self.assertEqual((res["ok"], res["model"], res["provider"], res["cost_usd"]), (True, "deepseek/deepseek-r1", "DeepInfra", 0.0012))
        finally:
            srv.shutdown()
            srv.server_close()


class Step3OpenRouterE2ETests(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.fake_key = "or-fake-test-secret-do-not-leak-999"
        self.key_file = self.root / "openrouter_api_key"
        self.key_file.write_text(self.fake_key + "\n", encoding="utf-8")
        os.chmod(self.key_file, 0o600)
        self.grant_file = self.root / "openrouter_grant.json"
        self.db_path = self.root / "router.sqlite"
        self.fake_state: dict = {
            "mode": "ok", "cost": 0.025, "provider": "DeepInfra", "model_override": None,
            "hits": 0, "seen_bodies": [], "seen_auth": [],
        }
        state = self.fake_state

        class FakeOpenRouter(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                _ = (format, args)

            def do_POST(self):
                req = json.loads(self.rfile.read(int(self.headers["Content-Length"])).decode("utf-8"))
                state["hits"] += 1
                state["seen_auth"].append(self.headers.get("Authorization"))
                state["seen_bodies"].append(req)
                if state["mode"] == "timeout":
                    time.sleep(1.5)
                    return
                usage: dict = {"prompt_tokens": 11, "completion_tokens": 7}
                if state["cost"] is not None:
                    usage["cost"] = state["cost"]
                resp_obj: dict = {"choices": [{"message": {"content": f"ok from {req['model']}"}}], "usage": usage}
                if state["model_override"] != "__omit__":
                    resp_obj["model"] = state["model_override"] or req["model"]
                if state["provider"] is not None:
                    resp_obj["provider"] = state["provider"]
                body = json.dumps(resp_obj).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.or_srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeOpenRouter)
        threading.Thread(target=self.or_srv.serve_forever, daemon=True).start()
        endpoint = f"http://127.0.0.1:{self.or_srv.server_address[1]}/api/v1/chat/completions"
        lanes = [
            router.LaneSpec(client="codex", service="openai-sub", model="gpt-5"),
            router.LaneSpec(
                client="openrouter", service="openrouter", model="deepseek/deepseek-r1",
                endpoint=endpoint, credential_env=(("OPENROUTER_API_KEY", str(self.key_file)),),
            ),
            router.LaneSpec(
                client="openrouter", service="openrouter", model="qwen/qwen3-coder",
                endpoint=endpoint, credential_env=(("OPENROUTER_API_KEY", str(self.key_file)),),
            ),
        ]
        self.store = router.RouterStore(
            self.db_path, lanes,
            aliases={"council_default": [{"client": "codex", "model": "gpt-5"}, {"client": "openrouter", "model": "deepseek/deepseek-r1"}]},
            paid_grant_path=self.grant_file,
        )
        self.gw_srv = server.create_server(self.store, {"tok-neon": "neon", "tok-rev": "sovworks-review", "tok-hq": "hq-director"}, "127.0.0.1", 0)
        threading.Thread(target=self.gw_srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.gw_srv.server_address[1]}"

    def tearDown(self) -> None:
        self.gw_srv.shutdown()
        self.gw_srv.server_close()
        self.store.close()
        self.or_srv.shutdown()
        self.or_srv.server_close()
        self.td.cleanup()

    def _run_cli(self, *cli_args: str) -> dict:
        proc = subprocess.run(
            [sys.executable, str(_CLI_SCRIPT), "--grant-file", str(self.grant_file), "--db", str(self.db_path), "--json", *cli_args],
            check=True, capture_output=True, text=True,
        )
        return json.loads(proc.stdout)

    def test_e2e_cost_bound_strict_provider_model_receipt_and_overrun_stop(self) -> None:
        sel_ds = {"client": "openrouter", "model": "deepseek/deepseek-r1"}
        sel_qw = {"client": "openrouter", "model": "qwen/qwen3-coder"}

        # 1. Default OFF: 403 paid_grant_disabled.
        code, body = _http_json(f"{self.base}/v1/calls", "tok-neon", {"prompt": "hi", "select": sel_ds, "story_id": "council-super-1", "input_tiers": ["code"], "wait_s": 5.0})
        self.assertEqual((code, body["error"]), (403, "paid_grant_disabled"))

        # 2. Issue named-task grant with explicit max_price + max_output_tokens.
        st = self._run_cli(
            "grant", "--task", "council-super-1", "--caller", "neon",
            "--model", "deepseek/deepseek-r1", "--provider", "DeepInfra", "--provider", "Fireworks",
            "--data-class", "code", "--budget", "3.00", "--ttl-hours", "2",
            "--max-prompt-price", "10.0", "--max-completion-price", "20.0", "--max-output-tokens", "2048",
        )
        self.assertTrue(st["active"])

        # 3. Bound-dimension rejections + zero fallback + pre-dispatch worst-case cost rejection.
        for tok, req_body, expected_code, expected_err in (
            ("tok-neon", {"prompt": "hi", "select": sel_ds, "story_id": "other-task", "input_tiers": ["code"]}, 403, "paid_task_not_authorized"),
            ("tok-rev", {"prompt": "hi", "select": sel_ds, "story_id": "council-super-1", "input_tiers": ["code"]}, 403, "paid_task_not_authorized"),
            ("tok-hq", {"prompt": "hi", "select": sel_ds, "story_id": "council-super-1", "input_tiers": ["code"]}, 403, "caller_forbidden_on_paid_host"),
            ("tok-neon", {"prompt": "hi", "select": sel_qw, "story_id": "council-super-1", "input_tiers": ["code"]}, 403, "paid_model_not_authorized"),
            ("tok-neon", {"prompt": "hi", "select": sel_ds, "story_id": "council-super-1", "input_tiers": ["household"]}, 403, "paid_data_class_forbidden"),
            # Prompt with 60k bytes @ $10/M ($0.60 > $0.50 cap) rejected BEFORE dispatch!
            ("tok-neon", {"prompt": "x" * 60_000, "select": sel_ds, "story_id": "council-super-1", "input_tiers": ["code"]}, 429, "paid_worst_case_cost_exceeds_cap"),
        ):
            code, body = _http_json(f"{self.base}/v1/calls", tok, {**req_body, "wait_s": 5.0})
            self.assertEqual((code, body["error"]), (expected_code, expected_err))
        code, _ = _http_json(f"{self.base}/v1/calls", "tok-neon", {"prompt": "hi", "select": {"alias": "council_default"}, "exclude_family": "openai", "story_id": "council-super-1", "input_tiers": ["code"]})
        self.assertEqual(code, 503)
        self.assertEqual(self.fake_state["hits"], 0)

        # 4. Valid call sends hard max_tokens + provider.only/max_price/zdr/no-fallbacks; records provider & cost.
        code, run_ok = _http_json(f"{self.base}/v1/calls", "tok-neon", {"prompt": "review", "select": sel_ds, "story_id": "council-super-1", "input_tiers": ["code"], "wait_s": 5.0})
        self.assertEqual((code, run_ok["state"], run_ok["family"]), (200, "done", "deepseek"))
        sent = self.fake_state["seen_bodies"][-1]
        self.assertEqual(sent["max_tokens"], 2048)
        self.assertEqual(sent["provider"], {"only": ["DeepInfra", "Fireworks"], "allow_fallbacks": False, "data_collection": "deny", "zdr": True, "max_price": {"prompt": 10.0, "completion": 20.0}})
        self.assertNotIn(self.fake_key, Path(run_ok["trace_path"]).read_text(encoding="utf-8"))

        # 5. Missing provider, mismatched provider, and mismatched/missing model ALL fail & withhold answer while settling cost!
        for mut, expected_err in (
            ({"provider": None, "model_override": None, "cost": None}, "openrouter_provider_missing"),
            ({"provider": "OffshoreHost", "model_override": None, "cost": 0.03}, "openrouter_provider_mismatch:OffshoreHost"),
            ({"provider": "DeepInfra", "model_override": "qwen/qwen3-coder", "cost": 0.02}, "openrouter_model_mismatch:qwen/qwen3-coder!=deepseek/deepseek-r1"),
            ({"provider": "DeepInfra", "model_override": "__omit__", "cost": 0.02}, "openrouter_model_missing"),
        ):
            self.fake_state.update(mut)
            code, r_bad = _http_json(f"{self.base}/v1/calls", "tok-neon", {"prompt": "review", "select": sel_ds, "story_id": "council-super-1", "input_tiers": ["code"], "wait_s": 5.0})
            self.assertEqual((code, r_bad["state"], r_bad["answer"]), (200, "failed", ""))
            self.assertEqual(r_bad["error"], expected_err)

        # 6. Synthetic $0.75 cost overrun receipt: fails + withholds answer + records full $0.75 + stops subsequent calls!
        self.fake_state.update({"provider": "DeepInfra", "model_override": None, "cost": 0.75})
        code, r_over = _http_json(f"{self.base}/v1/calls", "tok-neon", {"prompt": "review", "select": sel_ds, "story_id": "council-super-1", "input_tiers": ["code"], "wait_s": 5.0})
        self.assertEqual((code, r_over["state"], r_over["answer"]), (200, "failed", ""))
        self.assertIn("openrouter_cost_overrun", r_over["error"])
        conn = sqlite3.connect(str(self.db_path))
        actual_over = float(conn.execute("SELECT actual_usd FROM paid_spend_ledger WHERE call_id=?", (r_over["id"],)).fetchone()[0])
        conn.close()
        self.assertAlmostEqual(actual_over, 0.75)

        hits_before = self.fake_state["hits"]
        self.fake_state["cost"] = 0.01
        code, body = _http_json(f"{self.base}/v1/calls", "tok-neon", {"prompt": "next", "select": sel_ds, "story_id": "council-super-1", "input_tiers": ["code"], "wait_s": 5.0})
        self.assertEqual((code, body["error"]), (429, "paid_overrun_hold_active"))
        self.assertEqual(self.fake_state["hits"], hits_before)
