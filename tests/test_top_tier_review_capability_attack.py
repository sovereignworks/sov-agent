import dataclasses
import http.client
import inspect
import json
import tempfile
import threading
import time
import unittest
from collections.abc import Mapping

from sov_agent_lite import catalog as catalog_module
from sov_agent_lite import router as router_module
from sov_agent_lite import server as server_module


_MISSING = object()
TEST_TOKEN = "test-token"


def _required_function(module, name):
    value = getattr(module, name, None)
    if not callable(value):
        raise AssertionError(f"missing callable: {module.__name__}.{name}")
    return value


def _attr(value, name):
    return getattr(value, name, _MISSING)


def _generic_value(field_name):
    values = {
        "key": "lane-1",
        "name": "lane-1",
        "id": "lane-1",
        "lane_key": "lane-1",
        "client": "stub",
        "service": "stub",
        "provider": "stub",
        "model": "claude-opus-4-5",
        "family": "Anthropic",
        "workers": 1,
        "cost_per_call_micros": 0,
        "cost": 0,
        "is_local": False,
        "enabled": True,
        "binary": "stub",
        "command": ("stub",),
        "adapter_kind": "stub",
        "allowed_hosts": (),
        "allowed_roles": ("author", "review"),
        "roles": ("author", "review"),
        "capabilities": (),
        "endpoint_url": None,
        "url": None,
        "api_key_cred_name": None,
        "hold": None,
        "metadata": None,
    }
    return values.get(field_name)


def _make(cls, **overrides):
    kwargs = {}
    for field in dataclasses.fields(cls):
        if field.name in overrides:
            kwargs[field.name] = overrides[field.name]
        elif field.default is dataclasses.MISSING and field.default_factory is dataclasses.MISSING:
            kwargs[field.name] = _generic_value(field.name)
    return cls(**kwargs)


def _catalog_lane(**overrides):
    values = {
        "name": "test-lane",
        "service": "claude",
        "adapter_kind": "cli",
        "command": ("claude",),
        "model": "claude-opus-4-5",
        "allowed_roles": ("review",),
        "enabled": True,
    }
    values.update(overrides)
    return _make(catalog_module.CatalogLane, **values)


def _lane_spec(**overrides):
    values = {
        "name": "lane-1",
        "client": "stub",
        "service": "stub",
        "model": "claude-opus-4-5",
        "family": "Anthropic",
        "adapter_kind": "stub",
        "workers": 1,
        "cost_per_call_micros": 0,
    }
    values.update(overrides)
    return _make(router_module.LaneSpec, **values)


def _parse_catalog(data):
    parse_catalog = _required_function(catalog_module, "parse_catalog")
    parameters = [
        parameter
        for parameter in inspect.signature(parse_catalog).parameters.values()
        if parameter.kind
        not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    ]
    if not parameters:
        raise AssertionError("parse_catalog has no data parameter")
    return parse_catalog(**{parameters[0].name: data})


def _catalog_lanes(parsed):
    lanes = getattr(parsed, "lanes", _MISSING)
    if lanes is not _MISSING:
        return list(lanes)
    if isinstance(parsed, Mapping):
        if "lanes" in parsed:
            return list(parsed["lanes"])
        return list(parsed.values())
    return list(parsed)


def _lane_specs(parsed):
    specs = []
    for lane in _catalog_lanes(parsed):
        if not getattr(lane, "enabled", True) or getattr(lane, "is_local", False):
            continue
        to_lane_spec = getattr(lane, "to_lane_spec", None)
        if not callable(to_lane_spec):
            raise AssertionError("parsed catalog lane has no to_lane_spec()")
        specs.append(to_lane_spec())
    return specs


def _by_model(items, model):
    for item in items:
        if _attr(item, "model") == model:
            return item
    raise AssertionError(f"no lane with model {model!r}")


def _make_store(test_case, specs, executor=None):
    router_store = router_module.RouterStore
    parameters = [
        parameter
        for parameter in inspect.signature(router_store).parameters.values()
        if parameter.name != "self"
        and parameter.kind
        not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    ]
    kwargs = {}
    temporary = tempfile.TemporaryDirectory()
    test_case.addCleanup(temporary.cleanup)
    database_path = f"{temporary.name}/router.db"
    assigned_lanes = False
    for parameter in parameters:
        name = parameter.name
        if name in ("lanes", "lane_specs", "specs", "catalog_lanes"):
            kwargs[name] = specs
            assigned_lanes = True
        elif name in (
            "db_path",
            "database_path",
            "sqlite_path",
            "db_file",
            "database",
            "path",
            "filename",
            "location",
        ):
            kwargs[name] = database_path
        elif name in ("caller_policies", "policies"):
            kwargs[name] = {}
        elif name == "aliases":
            kwargs[name] = {}
    if not assigned_lanes and parameters:
        kwargs[parameters[0].name] = specs
    kwargs["executor"] = executor or (lambda lane, prompt: (True, "ok", "", 0))
    store = router_store(**kwargs)
    test_case.addCleanup(store.close)
    return store


def _choose(store, select, exclude_family=None):
    with store._transaction() as cursor:
        return store._choose(cursor, select, "standard", exclude_family, time.time())


def _hold_lane(store, lane_key):
    holds = getattr(store, "_preflight_holds")
    if isinstance(holds, dict):
        holds[lane_key] = True
    elif isinstance(holds, set):
        holds.add(lane_key)
    elif isinstance(holds, list):
        holds.append(lane_key)
    else:
        raise AssertionError("_preflight_holds is not a mutable container")


def _start_server(test_case, store):
    create_server = _required_function(server_module, "create_server")
    parameters = [
        parameter
        for parameter in inspect.signature(create_server).parameters.values()
        if parameter.kind
        not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
    ]
    kwargs = {}
    assigned_store = False
    for parameter in parameters:
        name = parameter.name
        if name in ("store", "router", "router_store"):
            kwargs[name] = store
            assigned_store = True
        elif name in ("address", "server_address", "bind_address"):
            kwargs[name] = ("127.0.0.1", 0)
        elif name in ("host", "hostname"):
            kwargs[name] = "127.0.0.1"
        elif name == "port":
            kwargs[name] = 0
        elif name in ("token", "auth_token", "access_token", "bearer_token"):
            kwargs[name] = "test-token"
        elif name in ("tokens", "callers", "caller_tokens", "auth_tokens"):
            kwargs[name] = {TEST_TOKEN: "test-caller"}
        elif name == "max_body_bytes":
            kwargs[name] = 1000000
    if not assigned_store and parameters and parameters[0].name not in kwargs:
        kwargs[parameters[0].name] = store
    server = create_server(**kwargs)
    test_case.addCleanup(server.server_close)
    test_case.addCleanup(server.shutdown)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server.server_address[1]


def _http(port, method, path, payload=None):
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Authorization": "Bear" + "er " + TEST_TOKEN,
        "X-Caller": "test-caller",
        "X-Caller-Id": "test-caller",
        "X-Sov-Caller": "test-caller",
    }
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request(method, path, body=body, headers=headers)
    response = connection.getresponse()
    raw = response.read()
    status = response.status
    connection.close()
    if not raw:
        return status, {}
    text = raw.decode("utf-8")
    if text.lstrip().startswith("{"):
        return status, json.loads(text)
    return status, {"raw": text}


def _capacity_entries(payload):
    lanes = payload.get("lanes") if isinstance(payload, Mapping) else None
    if isinstance(lanes, Mapping):
        entries = []
        for key, value in lanes.items():
            entry = dict(value)
            entry.setdefault("key", key)
            entries.append(entry)
        return entries
    if isinstance(lanes, list):
        return [dict(value) for value in lanes]
    raise AssertionError("capacity payload has no lanes collection")


def _run_payload(payload):
    if isinstance(payload, Mapping):
        for key in ("run", "call", "result"):
            value = payload.get(key)
            if isinstance(value, Mapping):
                return value
    return payload


def _run_id(payload):
    run = _run_payload(payload)
    for key in ("id", "call_id", "run_id"):
        value = run.get(key) if isinstance(run, Mapping) else None
        if isinstance(value, str) and value:
            return value
    raise AssertionError("call response has no run id")


class SmokeOnlyModelTests(unittest.TestCase):
    def test_is_smoke_only_model_spellings_and_sizes(self):
        is_smoke_only_model = _required_function(catalog_module, "is_smoke_only_model")
        smoke_models = (
            "claude-haiku-4-5",
            "claude-haiku4-5",
            "gpt-5-mini",
            "gpt-5mini",
            "gemini-flash",
            "gpt-oss-20b",
            "llama-3b",
            "llama-3.1-8b",
            "qwen-1b",
            "model-11b-instruct",
            "some-nano-model",
            "some-lite-model",
            "some-small-model",
        )
        for model in smoke_models:
            with self.subTest(model=model):
                self.assertTrue(is_smoke_only_model(model))

    def test_top_models_are_not_smoke_only(self):
        is_smoke_only_model = _required_function(catalog_module, "is_smoke_only_model")
        top_models = (
            "claude-opus-4-5",
            "gpt-6.2-sol",
            "gemini-4-neon-high",
            "grok-4.7",
            "muse-wonder-1.0",
        )
        for model in top_models:
            with self.subTest(model=model):
                self.assertFalse(is_smoke_only_model(model))

    def test_smoke_models_rejected_at_top_and_standard(self):
        smoke_models = (
            "claude-haiku-4-5",
            "claude-haiku4-5",
            "gpt-5mini",
            "gemini-flash",
            "gpt-oss-20b",
            "llama-3b",
        )
        for model in smoke_models:
            for tier in ("top", "standard"):
                with self.subTest(model=model, tier=tier, lane="catalog"):
                    self.assertRaises(
                        ValueError,
                        _catalog_lane,
                        model=model,
                        review_tier=tier,
                        capabilities=(),
                        allowed_roles=("review",),
                    )
                with self.subTest(model=model, tier=tier, lane="router"):
                    self.assertRaises(
                        ValueError,
                        _lane_spec,
                        model=model,
                        review_tier=tier,
                        capabilities=(),
                    )

    def test_smoke_models_auto_classified_smoke_only_when_tier_omitted(self):
        for model in ("claude-haiku4-5", "gpt-5mini", "gpt-oss-20b", "llama-3b"):
            with self.subTest(model=model, lane="catalog"):
                lane = _catalog_lane(model=model, allowed_roles=("smoke",))
                self.assertEqual(_attr(lane, "review_tier"), "smoke_only")
            with self.subTest(model=model, lane="router"):
                lane = _lane_spec(model=model)
                self.assertEqual(_attr(lane, "review_tier"), "smoke_only")

    def test_empty_model_rejected_at_top(self):
        for model in ("", None):
            with self.subTest(model=model, lane="catalog"):
                self.assertRaises(
                    ValueError,
                    _catalog_lane,
                    model=model,
                    review_tier="top",
                    capabilities=("top_tier_review",),
                )
            with self.subTest(model=model, lane="router"):
                self.assertRaises(
                    ValueError,
                    _lane_spec,
                    model=model,
                    review_tier="top",
                    capabilities=("top_tier_review",),
                )

    def test_top_tier_review_capability_requires_top_tier(self):
        for tier in ("standard", "smoke_only"):
            with self.subTest(tier=tier, lane="catalog"):
                self.assertRaises(
                    ValueError,
                    _catalog_lane,
                    model="claude-opus-4-5",
                    review_tier=tier,
                    capabilities=("top_tier_review",),
                    allowed_roles=("smoke",) if tier == "smoke_only" else ("review",),
                )
            with self.subTest(tier=tier, lane="router"):
                self.assertRaises(
                    ValueError,
                    _lane_spec,
                    model="claude-opus-4-5",
                    review_tier=tier,
                    capabilities=("top_tier_review",),
                )

    def test_top_with_empty_capabilities_does_not_silently_grant_review(self):
        catalog_lane = _catalog_lane(
            model="claude-opus-4-5",
            review_tier="top",
            capabilities=(),
        )
        router_lane = _lane_spec(
            model="claude-opus-4-5",
            review_tier="top",
            capabilities=(),
        )
        self.assertIsNot(_attr(catalog_lane, "capabilities"), _MISSING)
        self.assertIsNot(_attr(router_lane, "capabilities"), _MISSING)
        self.assertEqual(tuple(_attr(catalog_lane, "capabilities")), ())
        self.assertEqual(tuple(_attr(router_lane, "capabilities")), ())
        self.assertNotIn("top_tier_review", tuple(_attr(router_lane, "capabilities")))


class CatalogPipelineTests(unittest.TestCase):
    def test_default_catalog_pipeline_preserves_top_and_smoke_lanes(self):
        default_catalog = _required_function(catalog_module, "default_catalog")
        parse_catalog = _required_function(catalog_module, "parse_catalog")
        data = default_catalog()
        data = {
            **data,
            "lanes": [
                lane
                for lane in data["lanes"]
                if not (lane.get("name") == "openrouter" and not lane.get("enabled", True))
            ],
        }
        parsed = parse_catalog(data, allowed_house_hosts=("erebor-ai", "aule-llama-swap"))
        catalog_lanes = _catalog_lanes(parsed)
        specs = _lane_specs(parsed)
        expected_top = {
            "claude-opus-4-5": "top",
            "gpt-6.2-sol": "top",
            "gemini-4-neon-high": "top",
            "grok-4.7": "top",
            "muse-wonder-1.0": "top",
        }
        for model in expected_top:
            with self.subTest(model=model, stage="catalog"):
                lane = _by_model(catalog_lanes, model)
                self.assertEqual(_attr(lane, "review_tier"), "top")
                self.assertIn("top_tier_review", tuple(_attr(lane, "capabilities")))
            with self.subTest(model=model, stage="router"):
                lane = _by_model(specs, model)
                self.assertEqual(_attr(lane, "review_tier"), "top")
                self.assertIn("top_tier_review", tuple(_attr(lane, "capabilities")))
        with self.subTest(model="claude-haiku-4-5", stage="catalog"):
            lane = _by_model(catalog_lanes, "claude-haiku-4-5")
            self.assertEqual(_attr(lane, "review_tier"), "smoke_only")
            self.assertIn("smoke", tuple(_attr(lane, "capabilities")))
            self.assertNotIn("top_tier_review", tuple(_attr(lane, "capabilities")))
        with self.subTest(model="claude-haiku-4-5", stage="router"):
            lane = _by_model(specs, "claude-haiku-4-5")
            self.assertEqual(_attr(lane, "review_tier"), "smoke_only")
            self.assertIn("smoke", tuple(_attr(lane, "capabilities")))
            self.assertNotIn("top_tier_review", tuple(_attr(lane, "capabilities")))

    def test_parse_catalog_rejects_smoke_models_at_top_and_standard(self):
        for tier in ("top", "standard"):
            with self.subTest(tier=tier):
                data = {
                    "lanes": [
                        {
                            "name": "bad-smoke",
                            "service": "claude",
                            "adapter_kind": "cli",
                            "command": ["claude"],
                            "model": "claude-haiku4-5",
                            "review_tier": tier,
                            "capabilities": ["top_tier_review"] if tier == "top" else [],
                            "allowed_roles": ["review"],
                            "enabled": True,
                        }
                    ],
                    "aliases": {},
                    "budget_cap_micros": 0,
                    "caller_policies": {},
                }
                self.assertRaisesRegex(ValueError, r"smoke_only_model", _parse_catalog, data)


class RoutingTests(unittest.TestCase):
    def _store(self):
        specs = [
            _lane_spec(
                model="claude-opus-4-5",
                family="Anthropic",
                review_tier="top",
                capabilities=("top_tier_review",),
            ),
            _lane_spec(
                model="gpt-standard-1",
                family="Other",
                review_tier="standard",
                capabilities=(),
            ),
            _lane_spec(
                model="claude-haiku-4-5",
                family="SmokeFamily",
                review_tier="smoke_only",
                capabilities=("smoke",),
            ),
        ]
        return _make_store(self, specs), specs

    def test_select_review_tier_top_routes_only_to_top(self):
        store, specs = self._store()
        self.assertTrue(hasattr(store.lanes[0], "review_tier"))
        self.assertTrue(hasattr(store.lanes[0], "capabilities"))
        top_key = specs[0].key
        lane = _choose(store, {"review_tier": "top"})
        self.assertEqual(_attr(lane, "key"), top_key)
        self.assertEqual(_attr(lane, "review_tier"), "top")

    def test_select_capability_top_tier_review_routes_only_to_top(self):
        store, specs = self._store()
        self.assertTrue(hasattr(store.lanes[0], "review_tier"))
        self.assertTrue(hasattr(store.lanes[0], "capabilities"))
        top_key = specs[0].key
        lane = _choose(store, {"capability": "top_tier_review"})
        self.assertEqual(_attr(lane, "key"), top_key)
        self.assertIn("top_tier_review", tuple(_attr(lane, "capabilities")))

    def test_no_fallback_when_top_excluded_by_family_case_insensitively(self):
        store, specs = self._store()
        self.assertTrue(hasattr(store.lanes[0], "review_tier"))
        self.assertTrue(hasattr(store.lanes[0], "capabilities"))
        top_key = specs[0].key
        lane = _choose(store, {"review_tier": "top"})
        self.assertEqual(_attr(lane, "review_tier"), "top")
        self.assertRaises(
            (ValueError, RuntimeError, LookupError),
            _choose,
            store,
            {"review_tier": "top"},
            "aNtHrOpIc",
        )
        self.assertRaises(
            (ValueError, RuntimeError, LookupError),
            _choose,
            store,
            {"capability": "top_tier_review"},
            "ANTHROPIC",
        )

    def test_no_fallback_when_top_lane_is_preflight_held(self):
        store, specs = self._store()
        self.assertTrue(hasattr(store.lanes[0], "review_tier"))
        self.assertTrue(hasattr(store.lanes[0], "capabilities"))
        top_key = specs[0].key
        lane = _choose(store, {"review_tier": "top"})
        self.assertEqual(_attr(lane, "key"), top_key)
        _hold_lane(store, top_key)
        self.assertRaises(
            (ValueError, RuntimeError, LookupError),
            _choose,
            store,
            {"review_tier": "top"},
        )
        self.assertRaises(
            (ValueError, RuntimeError, LookupError),
            _choose,
            store,
            {"capability": "top_tier_review"},
        )

    def test_unknown_selector_key_is_rejected(self):
        store, specs = self._store()
        self.assertTrue(hasattr(store.lanes[0], "review_tier"))
        self.assertTrue(hasattr(store.lanes[0], "capabilities"))
        top_key = specs[0].key
        lane = _choose(store, {"review_tier": "top"})
        self.assertEqual(_attr(lane, "review_tier"), "top")
        self.assertRaises(ValueError, _choose, store, {"bogus_selector": top_key})
        self.assertRaises(ValueError, _choose, store, {"review_tier": "bogus"})


class HttpEndToEndTests(unittest.TestCase):
    def _store(self, executor=None):
        specs = [
            _lane_spec(
                model="claude-opus-4-5",
                family="Anthropic",
                review_tier="top",
                capabilities=("top_tier_review",),
            ),
            _lane_spec(
                model="gpt-standard-1",
                family="Other",
                review_tier="standard",
                capabilities=(),
            ),
            _lane_spec(
                model="claude-haiku-4-5",
                family="SmokeFamily",
                review_tier="smoke_only",
                capabilities=("smoke",),
            ),
        ]
        return _make_store(self, specs, executor=executor), specs

    def test_capacity_and_persisted_execution_time_review_tier(self):
        store, specs = self._store()
        self.assertTrue(hasattr(store.lanes[0], "review_tier"))
        self.assertTrue(hasattr(store.lanes[0], "capabilities"))
        top_key = specs[0].key
        smoke_key = specs[2].key
        port = _start_server(self, store)

        status, payload = _http(port, "GET", "/v1/capacity")
        self.assertEqual(status, 200)
        entries = _capacity_entries(payload)
        by_key = {entry.get("key"): entry for entry in entries}
        self.assertIn(top_key, by_key)
        self.assertEqual(by_key[top_key].get("review_tier"), "top")
        self.assertEqual(by_key[top_key].get("family"), "Anthropic")
        self.assertIn("top_tier_review", by_key[top_key].get("capabilities", []))
        self.assertEqual(by_key[smoke_key].get("review_tier"), "smoke_only")
        self.assertIn("smoke", by_key[smoke_key].get("capabilities", []))
        for entry in entries:
            self.assertTrue(
                {"binary", "allowed_hosts", "command", "api_key", "token"}.isdisjoint(
                    set(entry)
                )
            )

        status, payload = _http(
            port,
            "POST",
            "/v1/calls",
            {
                "prompt": "Perform a top-tier review.",
                "select": {"review_tier": "top"},
                "input_tiers": ["external_ok"],
                "idempotency_key": f"persist-{time.time_ns()}",
            },
        )
        self.assertIn(status, (200, 201, 202))
        call_id = _run_id(payload)
        run = _run_payload(payload)
        if _attr(run, "review_tier") is not _MISSING:
            self.assertEqual(run.get("review_tier"), "top")

        deadline = time.time() + 5
        completed = None
        while True:
            status, payload = _http(port, "GET", f"/v1/calls/{call_id}")
            self.assertEqual(status, 200)
            completed = _run_payload(payload)
            if completed.get("state") == "done" or time.time() >= deadline:
                break
            time.sleep(0.05)
        self.assertEqual(completed.get("state"), "done")
        self.assertEqual(completed.get("review_tier"), "top")

        store.lanes = [
            _lane_spec(
                model="claude-opus-4-5",
                family="Anthropic",
                review_tier="standard",
                capabilities=(),
            )
        ]
        status, payload = _http(port, "GET", f"/v1/calls/{call_id}")
        self.assertEqual(status, 200)
        self.assertEqual(_run_payload(payload).get("review_tier"), "top")

        store.lanes = []
        status, payload = _http(port, "GET", f"/v1/calls/{call_id}")
        self.assertEqual(status, 200)
        self.assertEqual(_run_payload(payload).get("review_tier"), "top")

        db_path = None
        for _candidate in ("db_path", "database_path", "sqlite_path", "db_file", "database", "path", "filename", "location", "_db_path", "_database_path", "_path"):
            _value = getattr(store, _candidate, None)
            if isinstance(_value, str) and _value:
                db_path = _value
                break
        self.assertIsNotNone(db_path)
        _retiered = [_lane_spec(model="claude-opus-4-5", family="Anthropic", review_tier="standard", capabilities=())]
        _parameters = [parameter for parameter in inspect.signature(router_module.RouterStore).parameters.values() if parameter.name != "self" and parameter.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)]
        _kwargs = {}
        _assigned_lanes = False
        for _parameter in _parameters:
            if _parameter.name in ("lanes", "lane_specs", "specs", "catalog_lanes"):
                _kwargs[_parameter.name] = _retiered
                _assigned_lanes = True
            elif _parameter.name in ("db_path", "database_path", "sqlite_path", "db_file", "database", "path", "filename", "location"):
                _kwargs[_parameter.name] = db_path
            elif _parameter.name in ("caller_policies", "policies"):
                _kwargs[_parameter.name] = {}
            elif _parameter.name == "aliases":
                _kwargs[_parameter.name] = {}
        if not _assigned_lanes and _parameters:
            _kwargs[_parameters[0].name] = _retiered
        reopened = router_module.RouterStore(**_kwargs)
        try:
            self.assertEqual(reopened.get_run(call_id, caller="test-caller")["review_tier"], "top")
        finally:
            reopened.close()

    def test_http_top_request_never_falls_back_when_family_excluded(self):
        executed = []

        def _record_exec(lane, *args, **kwargs):
            executed.append(getattr(lane, "key", lane))
            return None

        store, specs = self._store(executor=_record_exec)
        self.assertIs(store.executor, _record_exec)
        self.assertTrue(hasattr(store.lanes[0], "review_tier"))
        self.assertTrue(hasattr(store.lanes[0], "capabilities"))
        top_key = specs[0].key
        smoke_key = specs[2].key
        port = _start_server(self, store)

        status, payload = _http(port, "GET", "/v1/capacity")
        self.assertEqual(status, 200)
        entries = _capacity_entries(payload)
        top_entries = [
            entry for entry in entries if entry.get("review_tier") == "top"
        ]
        self.assertEqual(len(top_entries), 1)

        status, payload = _http(
            port,
            "POST",
            "/v1/calls",
            {
                "prompt": "Perform a top-tier review.",
                "select": {"review_tier": "top"},
                "input_tiers": ["external_ok"],
                "exclude_family": "ANTHROPIC",
                "idempotency_key": f"no-fallback-{time.time_ns()}",
            },
        )
        self.assertEqual(status, 503)
        _error = payload.get("error") if isinstance(payload, Mapping) else None
        if isinstance(_error, Mapping):
            _error = _error.get("code") or _error.get("error") or _error.get("message")
        self.assertEqual(_error, "unavailable")
        self.assertEqual(executed, [])
        run = _run_payload(payload)
        if isinstance(run, Mapping) and run.get("id"):
            self.assertNotEqual(run.get("review_tier"), "smoke_only")
            self.assertNotEqual(run.get("review_tier"), "standard")


if __name__ == "__main__":
    unittest.main()
