"""B1 call attestation binding through HTTP, SQLite, and PostgreSQL."""

import hashlib
import http.client
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
import uuid
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from sov_agent_lite.db_backend import SqliteBackend
from sov_agent_lite.privacy import effective_privacy_tier
from sov_agent_lite.router import LaneSpec, RouterStore
from sov_agent_lite.server import create_server


_BINDING = {
    'target_repo': 'sovereignworks/sov-agent',
    'target_branch': 'feature/b1-binding',
    'story_id': 'a4b0a1e4',
}
_ATTESTATION_KEYS = {
    'ok', 'id', 'caller', 'state', 'lane_key', 'family', 'review_tier',
    'created_at', 'finished_at', 'target_repo', 'target_branch', 'story_id',
}
_PROMPT = 'Private input marker'
_ANSWER = 'Private output marker'
_ERROR = 'Private diagnostic marker'


class TestCallAttestationBinding(unittest.TestCase):
    def _start(self, database=':memory:'):
        self.caller = 'b1-' + uuid.uuid4().hex
        self.token = uuid.uuid4().hex
        self.entered = threading.Event()
        self.release = threading.Event()
        self.lane = LaneSpec(
            client='pgtest', service=self.caller, model='b1-test', family='test',
            workers=1, cost_per_call_micros=0,
        )
        self.store = RouterStore(database, [self.lane], executor=self._execute, max_workers=1)
        self.addCleanup(self.store.backend.close)
        self.addCleanup(self.store.close)
        self.addCleanup(self.release.set)
        self.server = create_server(self.store, {self.token: self.caller})
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': 0.01})
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def _execute(self, lane, prompt, *args, **kwargs):
        self.entered.set()
        if not self.release.wait(10):
            return {'state': 'failed', 'error': 'test executor timed out'}
        return {'state': 'done', 'answer': _ANSWER, 'error': _ERROR}

    def _request(self, method, path, data=None):
        headers = {'Authorization': 'Bearer ' + self.token, 'Content-Type': 'application/json'}
        body = None if data is None else json.dumps(data).encode('utf-8')
        host, port = self.server.server_address
        with closing(http.client.HTTPConnection(host, port, timeout=5)) as connection:
            connection.request(method, path, body=body, headers=headers)
            with connection.getresponse() as response:
                return response.status, json.loads(response.read())

    def _post(self, **fields):
        return self._request('POST', '/v1/calls', {
            'prompt': _PROMPT, 'input_tiers': ['external_ok'], **fields,
        })

    def _attestation(self, call_id):
        status, body = self._request('GET', f'/v1/calls/{call_id}/attestation')
        self.assertEqual(status, 200, body)
        self.assertEqual(set(body), _ATTESTATION_KEYS)
        self.assertIs(body['ok'], True)
        self.assertEqual(body['id'], call_id)
        self.assertEqual(body['caller'], self.caller)
        for marker in (_PROMPT, _ANSWER, _ERROR, self.token):
            self.assertNotIn(marker, json.dumps(body))
        return body

    def _assert_finished(self, attestation, updated_at):
        self.assertIsInstance(attestation['finished_at'], float)
        self.assertGreaterEqual(attestation['finished_at'], attestation['created_at'])
        self.assertEqual(attestation['finished_at'], updated_at)

    def _exercise_http_binding(self):
        key = 'binding-replay'
        status, running = self._post(idempotency_key=key, **_BINDING)
        self.assertEqual(status, 202, running)
        self.assertTrue(self.entered.wait(5))
        before = self._attestation(running['id'])
        self.assertEqual(before['state'], 'running')
        self.assertIsNone(before['finished_at'])
        for field, value in _BINDING.items():
            self.assertEqual(before[field], value)

        self.release.set()
        status, done = self._post(idempotency_key=key, wait_s=4, **_BINDING)
        self.assertEqual(status, 200, done)
        self.assertEqual(done['id'], running['id'])
        self.assertEqual(done['state'], 'done')
        self.assertEqual(done['answer'], _ANSWER)
        self.assertEqual(done['error'], _ERROR)
        after = self._attestation(done['id'])
        self._assert_finished(after, done['updated_at'])
        self.assertEqual(after, {**before, 'state': 'done', 'finished_at': done['updated_at']})
        return after

    def test_http_binding_and_private_result(self):
        self._start()
        result = self._exercise_http_binding()
        self.assertEqual(result["state"], "done")

    def test_legacy_post_and_explicit_nulls_share_legacy_hash(self):
        self._start()
        self.release.set()
        status, run = self._post(idempotency_key='legacy', wait_s=4)
        self.assertEqual(status, 200, run)
        status, attestation = self._request('GET', f"/v1/calls/{run['id']}/attestation")
        self.assertEqual(status, 200, attestation)
        self.assertEqual(set(attestation.keys()), {"ok", "id", "state", "lane_key", "family", "review_tier", "created_at"})
        for field in ("caller", "finished_at", "target_repo", "target_branch", "story_id"):
            self.assertNotIn(field, attestation)
        self.assertEqual(attestation['state'], 'done')
        null_fields = dict.fromkeys(_BINDING)
        legacy_request = [
            _PROMPT, self.store.resolve_select(None),
            effective_privacy_tier(['external_ok'], floor=self.store.privacy_floor),
            None, 60.0, None,
        ]
        encoded = json.dumps(legacy_request, sort_keys=True, separators=(',', ':')).encode()
        self.assertEqual(run['request_hash'], hashlib.sha256(encoded).hexdigest())
        status, replay = self._post(idempotency_key='legacy', **null_fields)
        self.assertEqual(status, 200, replay)
        self.assertEqual(replay['id'], run['id'])

    def test_cancel_sets_finish_time(self):
        self._start()
        status, run = self._post(**_BINDING)
        self.assertEqual(status, 202, run)
        self.assertTrue(self.entered.wait(5))
        self.assertIsNone(self._attestation(run['id'])['finished_at'])
        path = f"/v1/calls/{run['id']}"
        status, cancelled = self._request('DELETE', path)
        self.assertEqual(status, 200, cancelled)
        self.assertEqual(cancelled['error'], 'cancelled')
        attestation = self._attestation(run['id'])
        self.assertEqual(attestation['state'], 'in_doubt')
        self._assert_finished(attestation, cancelled['updated_at'])
        self.release.set()
        self.store.pool.shutdown(wait=True)
        self.assertEqual(self._attestation(run['id']), attestation)

    def test_expired_lease_sets_finish_time(self):
        self._start()
        status, run = self._post(**_BINDING)
        self.assertEqual(status, 202, run)
        self.assertTrue(self.entered.wait(5))
        reap_at = time.time() + self.store.lease_s + 1
        self.assertIn(run['id'], self.store.reap_stale_runs(now=reap_at))
        attestation = self._attestation(run['id'])
        self.assertEqual(attestation['state'], 'in_doubt')
        current = self.store.get_run(run['id'], caller=self.caller)
        self.assertEqual(current['error'], 'lease_expired')
        self._assert_finished(attestation, current['updated_at'])
        self.assertEqual(attestation['finished_at'], reap_at)

    def test_invalid_bindings_fail_closed_over_http_and_directly(self):
        self._start()
        invalid = {
            'target_repo': ('../x', 'a/b/c', '', 123, 'a/.', 'x\n', 'a' * 129),
            'target_branch': ('-bad', 'a..b', 'a//b', 'foo.lock', '/abs', 'a/.hidden',
                              '.hidden', 'a/', 'a.', 'a.lock/b', 'x\n', 'a' * 129),
            'story_id': ('bad id', '', 'a/b', 'x\n', 'a' * 65),
        }
        for field, values in invalid.items():
            code = 'invalid_' + field
            for value in values:
                with self.subTest(field=field, value=value):
                    binding = {**_BINDING, field: value}
                    self.assertEqual(self._post(**binding), (400, {'ok': False, 'error': code}))
                    with self.assertRaises(ValueError) as raised:
                        self.store.submit_call(self.caller, _PROMPT, input_tiers=['external_ok'], **binding)
                    self.assertEqual(str(raised.exception), code)
        row = self.store.backend.execute('SELECT COUNT(*) FROM runs').fetchone()
        self.assertEqual(row[0], 0)

    def test_each_binding_change_conflicts_on_replay(self):
        self._start()
        key = 'conflict'
        status, original = self._post(idempotency_key=key, **_BINDING)
        self.assertEqual(status, 202, original)
        changes = {'target_repo': 'other/repo', 'target_branch': 'release/b1', 'story_id': 'other'}
        for field, value in changes.items():
            for replacement in (value, None):
                with self.subTest(field=field, replacement=replacement):
                    payload = {**_BINDING, field: replacement}
                    self.assertEqual(self._post(idempotency_key=key, **payload), (
                        409, {'ok': False, 'error': 'idempotency_conflict'},
                    ))
        status, replay = self._post(idempotency_key=key, **_BINDING)
        self.assertEqual(status, 202, replay)
        self.assertEqual(replay['id'], original['id'])

    def test_sqlite_auto_upgrade_preserves_existing_run(self):
        with tempfile.TemporaryDirectory() as directory:
            db_path = str(Path(directory) / 'legacy.sqlite')
            with closing(sqlite3.connect(db_path)) as connection, connection:
                connection.execute('''CREATE TABLE runs (
                    id TEXT PRIMARY KEY, caller TEXT NOT NULL, idempotency_key TEXT,
                    request_hash TEXT NOT NULL, lane_key TEXT NOT NULL, family TEXT,
                    review_tier TEXT, state TEXT NOT NULL, attempt_id TEXT NOT NULL,
                    lease_until REAL NOT NULL, child_pid INTEGER, child_pgid INTEGER,
                    child_start_ticks TEXT, cost_micros INTEGER NOT NULL DEFAULT 0,
                    cost_reserved_micros INTEGER NOT NULL DEFAULT 0,
                    cost_actual_micros INTEGER NOT NULL DEFAULT 0,
                    answer TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '',
                    session_id TEXT, failure_kind TEXT,
                    privacy_tier TEXT NOT NULL DEFAULT 'standard',
                    created_at REAL NOT NULL, updated_at REAL NOT NULL,
                    UNIQUE(caller, idempotency_key)
                )''')
                connection.execute('''INSERT INTO runs
                    (id, caller, request_hash, lane_key, state, attempt_id,
                     lease_until, answer, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    ('old', 'legacy', 'old-hash', 'legacy/lane', 'done',
                     'old-attempt', 20.0, 'saved answer', 10.0, 11.0))
                connection.row_factory = sqlite3.Row
                original = dict(connection.execute('SELECT * FROM runs').fetchone())
            for _ in range(2):
                with closing(SqliteBackend(db_path)) as backend:
                    columns = {row['name']: row['type'] for row in backend.execute('PRAGMA table_info(runs)')}
                    expected = {**dict.fromkeys(_BINDING, 'TEXT'), 'finished_at': 'REAL'}
                    self.assertEqual({name: columns.get(name) for name in expected}, expected)
                    rows = [dict(row) for row in backend.execute('SELECT * FROM runs')]
                    self.assertEqual(rows, [{**original, **dict.fromkeys(expected)}])

    def test_pg17_http_binding(self):
        from sov_agent_lite.db_backend import _discover

        migrations = _discover(None)
        self.assertTrue(4 in migrations and migrations[4][0] == '0004_add_run_attestation_binding.sql')
        dsn = os.environ.get('SOV_AGENT_TEST_DSN')
        if not dsn:
            return
        import psycopg
        from psycopg import sql

        db_name = f'sov_agent_b1_{uuid.uuid4().hex[:12]}'
        dsn_parts = urlsplit(dsn)
        isolated_dsn = urlunsplit(dsn_parts._replace(path=f'/{db_name}'))
        db_identifier = sql.Identifier(db_name)

        def drop_database():
            with psycopg.connect(dsn, autocommit=True) as connection:
                connection.execute(
                    sql.SQL('DROP DATABASE IF EXISTS {} WITH (FORCE)').format(db_identifier)
                )

        with psycopg.connect(dsn, autocommit=True) as connection:
            connection.execute(sql.SQL('CREATE DATABASE {}').format(db_identifier))
            self.addCleanup(drop_database)

        self._start(isolated_dsn)
        self.assertTrue(self.store.backend.is_pg)
        version = int(self.store.backend.execute('SHOW server_version_num').fetchone()[0])
        self.assertEqual(version // 10000, 17)
        result = self._exercise_http_binding()
        self.assertEqual(result['state'], 'done')
