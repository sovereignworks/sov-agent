"""Native PostgreSQL 17 / SQLite backend for sov_agent_lite."""
from __future__ import annotations
import os
import re
import sqlite3
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path

__all__ = ["PostgresBackend", "SqliteBackend", "open_backend", "migrate_pg"]
_MIGRATE_LOCK = 730194820
_TX_LOCK = 730194821
_PATTERN = re.compile(r"^([0-9]{4})_.+\.sql$")

def _default_migrations_dir():
    return Path(__file__).resolve().parent.parent / "migrations"

def _discover(migrations_dir):
    directory = Path(migrations_dir) if migrations_dir is not None else _default_migrations_dir()
    if not directory.is_dir():
        raise RuntimeError("migration_directory_missing")
    found = {}
    for path in sorted(directory.iterdir(), key=lambda item: item.name):
        match = _PATTERN.fullmatch(path.name)
        if not match or not path.is_file():
            continue
        version = int(match.group(1))
        if version < 1:
            raise RuntimeError("migration_version_invalid")
        if version in found:
            raise RuntimeError("migration_version_duplicate")
        data = path.read_bytes()
        found[version] = (path.name, sha256(data).hexdigest(), data.decode("utf-8"))
    return dict(sorted(found.items()))

def _verify(migrations, applied):
    for version, (filename, digest) in applied.items():
        if version not in migrations:
            raise ValueError("migration_file_missing")
        if migrations[version][0] != filename:
            raise ValueError("migration_filename_mismatch")
        if migrations[version][1] != digest:
            raise ValueError("migration_checksum_mismatch")
    current = max(applied, default=0)
    if any(version < current and version not in applied for version in migrations):
        raise ValueError("migration_order_mismatch")

def _convert(sql):
    return sql.replace("?", "%s")

def migrate_pg(dsn, migrations_dir=None):
    import psycopg
    from psycopg.rows import dict_row
    migrations = _discover(migrations_dir)
    conn = psycopg.connect(dsn, row_factory=dict_row, autocommit=False, connect_timeout=5, options="-c search_path=sov_agent,public")
    try:
        installed = []
        with conn.transaction():
            with conn.cursor() as cur:
                cur.execute("SELECT pg_advisory_xact_lock(%s)", (_MIGRATE_LOCK,))
                cur.execute("CREATE TABLE IF NOT EXISTS public.schema_migrations (version INT PRIMARY KEY, filename TEXT NOT NULL, sha256 TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())")
                cur.execute("SELECT version, filename, sha256 FROM public.schema_migrations ORDER BY version")
                applied = {row["version"]: (row["filename"], row["sha256"]) for row in cur.fetchall()}
                _verify(migrations, applied)
                for version, (filename, digest, sql) in migrations.items():
                    if version in applied:
                        continue
                    cur.execute(sql, prepare=False)
                    while cur.nextset():
                        pass
                    cur.execute("INSERT INTO public.schema_migrations (version, filename, sha256) VALUES (%s, %s, %s)", (version, filename, digest))
                    applied[version] = (filename, digest)
                    installed.append(version)
        return {"applied": installed, "current_version": max(applied, default=0), "total_migrations": len(migrations)}
    finally:
        conn.close()

def _split_execute_args(sql_or_params, params):
    if params:
        return params
    if isinstance(sql_or_params, (tuple, list, dict)):
        return sql_or_params
    return ()

class _PgRow(dict):
    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)

class _PgCursor:
    def __init__(self, rows, rowcount=-1):
        self._rows = list(rows)
        self._index = 0
        self.rowcount = rowcount
        self.description = None
    def fetchone(self):
        if self._index >= len(self._rows):
            return None
        row = self._rows[self._index]
        self._index += 1
        return row
    def fetchall(self):
        rows = self._rows[self._index:]
        self._index = len(self._rows)
        return list(rows)
    def fetchmany(self, size=1):
        rows = self._rows[self._index:self._index + size]
        self._index += len(rows)
        return list(rows)
    def __iter__(self):
        return self
    def __next__(self):
        row = self.fetchone()
        if row is None:
            raise StopIteration
        return row
    def close(self):
        return None

class PostgresBackend:
    is_pg = True
    def __init__(self, dsn, migrations_dir=None, auto_migrate=True):
        self.dsn = str(dsn)
        self.path = ""
        self.db_path = ""
        self.migrations_dir = migrations_dir
        self.auto_migrate = bool(auto_migrate)
        if self.auto_migrate and self.dsn.startswith(("postgres://", "postgresql://")):
            migrate_pg(self.dsn, self.migrations_dir)
    @property
    def db_file_path(self):
        return ""
    def _connect(self):
        import psycopg
        from psycopg.rows import dict_row
        return psycopg.connect(self.dsn, row_factory=dict_row, autocommit=False, connect_timeout=5, options="-c search_path=sov_agent,public")
    @contextmanager
    def tx(self):
        conn = self._connect()
        try:
            with conn.transaction():
                with conn.cursor() as cur:
                    cur.execute("SELECT pg_advisory_xact_lock(%s)", (_TX_LOCK,))
                    yield cur
        finally:
            conn.close()
    def fetchone(self, cur, sql, params=()):
        cur.execute(_convert(sql), tuple(params))
        row = cur.fetchone()
        return _PgRow(row) if isinstance(row, dict) else row
    def fetchall(self, cur, sql, params=()):
        cur.execute(_convert(sql), tuple(params))
        return [_PgRow(row) if isinstance(row, dict) else row for row in cur.fetchall()]
    def exec_cur(self, cur, sql, params=()):
        cur.execute(_convert(sql), tuple(params) if not isinstance(params, dict) else params)
        return cur
    def execute(self, cur_or_sql, sql_or_params=(), params=()):
        if isinstance(cur_or_sql, str):
            sql = cur_or_sql
            actual = _split_execute_args(sql_or_params, params)
            conn = self._connect()
            try:
                with conn.transaction():
                    with conn.cursor() as cur:
                        if isinstance(actual, dict):
                            cur.execute(_convert(sql), actual)
                        else:
                            cur.execute(_convert(sql), tuple(actual))
                        rows = []
                        if cur.description is not None:
                            rows = [_PgRow(row) if isinstance(row, dict) else row for row in cur.fetchall()]
                        rowcount = cur.rowcount
                return _PgCursor(rows, rowcount)
            finally:
                conn.close()
        return self.exec_cur(cur_or_sql, sql_or_params, params)
    def commit(self):
        return None
    def greatest(self, left, right):
        return f"GREATEST({left}, {right})"
    def close(self):
        return None

class SqliteBackend:
    is_pg = False
    def __init__(self, db_path):
        self.db_path = db_path
        self.path = db_path
        self._tx_depth = 0
        memory = str(db_path) == ":memory:"
        if not memory:
            parent = Path(db_path).expanduser().parent
            if str(parent):
                parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(db_path, isolation_level=None, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        for statement in (
            "PRAGMA journal_mode=WAL",
            "PRAGMA busy_timeout=5000",
            "PRAGMA synchronous=NORMAL",
            "CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, caller TEXT NOT NULL, idempotency_key TEXT, request_hash TEXT NOT NULL, lane_key TEXT NOT NULL, family TEXT, review_tier TEXT, state TEXT NOT NULL, attempt_id TEXT NOT NULL, lease_until REAL NOT NULL, child_pid INTEGER, child_pgid INTEGER, child_start_ticks TEXT, cost_micros INTEGER NOT NULL DEFAULT 0, cost_reserved_micros INTEGER NOT NULL DEFAULT 0, cost_actual_micros INTEGER NOT NULL DEFAULT 0, answer TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '', session_id TEXT, failure_kind TEXT, privacy_tier TEXT NOT NULL DEFAULT 'standard', created_at REAL NOT NULL, updated_at REAL NOT NULL, target_repo TEXT, target_branch TEXT, story_id TEXT, finished_at REAL, UNIQUE(caller, idempotency_key))",
            "CREATE TABLE IF NOT EXISTS run_suspected_secrets (run_id TEXT PRIMARY KEY, findings_json TEXT NOT NULL DEFAULT '[]')",
            "CREATE TABLE IF NOT EXISTS run_workspace_artifacts (run_id TEXT PRIMARY KEY, base_sha TEXT, changed_files_json TEXT NOT NULL DEFAULT '[]', patch TEXT NOT NULL DEFAULT '')",
            "CREATE INDEX IF NOT EXISTS idx_runs_lane_state ON runs (lane_key, state)",
            "CREATE TABLE IF NOT EXISTS sessions (session_id TEXT PRIMARY KEY, caller TEXT NOT NULL, lane_key TEXT NOT NULL, privacy_tier TEXT NOT NULL DEFAULT 'standard', created_at REAL NOT NULL, last_used_at REAL NOT NULL)",
            "CREATE TABLE IF NOT EXISTS lane_holds (lane_key TEXT PRIMARY KEY, reason TEXT, held_until REAL, created_at REAL)",
            "CREATE TABLE IF NOT EXISTS budget (id INTEGER PRIMARY KEY CHECK(id=1), cap_micros INTEGER NOT NULL, spent_micros INTEGER NOT NULL DEFAULT 0, reserved_micros INTEGER NOT NULL DEFAULT 0)",
            "CREATE TABLE IF NOT EXISTS quota_windows (service TEXT NOT NULL, \"window\" TEXT NOT NULL, used REAL, quota_limit REAL NOT NULL, resets_at REAL, observed_at REAL NOT NULL DEFAULT 0, confidence TEXT NOT NULL DEFAULT 'observed', PRIMARY KEY (service, \"window\"))",
            "CREATE TABLE IF NOT EXISTS service_backoffs (service TEXT PRIMARY KEY, backoff_until REAL NOT NULL, updated_at REAL NOT NULL)",
        ):
            self.conn.execute(statement)
        columns = {row[1] for row in self.conn.execute("PRAGMA table_info(runs)")}
        additions = {"cost_reserved_micros": "INTEGER NOT NULL DEFAULT 0", "cost_actual_micros": "INTEGER NOT NULL DEFAULT 0", "session_id": "TEXT", "failure_kind": "TEXT", "privacy_tier": "TEXT NOT NULL DEFAULT 'standard'", "family": "TEXT", "review_tier": "TEXT", "target_repo": "TEXT", "target_branch": "TEXT", "story_id": "TEXT", "finished_at": "REAL"}
        for name, ddl in additions.items():
            if name not in columns:
                self.conn.execute(f"ALTER TABLE runs ADD COLUMN {name} {ddl}")
        if not memory:
            try:
                os.chmod(db_path, 0o600)
            except OSError:
                pass
    @property
    def db_file_path(self):
        return str(self.path)
    @property
    def total_changes(self) -> int:
        return self.conn.total_changes
    @contextmanager
    def tx(self):
        self.conn.execute("BEGIN IMMEDIATE")
        cur = self.conn.cursor()
        self._tx_depth += 1
        try:
            yield cur
            self.conn.commit()
        except BaseException:
            self.conn.rollback()
            raise
        finally:
            self._tx_depth = max(0, self._tx_depth - 1)
            cur.close()
    def fetchone(self, cur, sql, params=()):
        cur.execute(sql, tuple(params))
        row = cur.fetchone()
        return dict(row) if row is not None else None
    def fetchall(self, cur, sql, params=()):
        cur.execute(sql, tuple(params))
        return [dict(row) for row in cur.fetchall()]
    def exec_cur(self, cur, sql, params=()):
        cur.execute(sql, tuple(params) if not isinstance(params, dict) else params)
        return cur
    def execute(self, cur_or_sql, sql_or_params=(), params=()):
        if isinstance(cur_or_sql, str):
            actual = _split_execute_args(sql_or_params, params)
            cursor = self.conn.execute(cur_or_sql, tuple(actual) if not isinstance(actual, dict) else actual)
            if self._tx_depth == 0:
                try:
                    self.conn.commit()
                except Exception:
                    pass
            return cursor
        return self.exec_cur(cur_or_sql, sql_or_params, params)
    def commit(self):
        self.conn.commit()
    def backup(self, target):
        return self.conn.backup(target)
    def greatest(self, left, right):
        return f"max({left}, {right})"
    def close(self):
        self.conn.close()

def open_backend(db_path_or_dsn, *, auto_migrate=True):
    if isinstance(db_path_or_dsn, str) and db_path_or_dsn.startswith(("postgres://", "postgresql://")):
        return PostgresBackend(db_path_or_dsn, auto_migrate=auto_migrate)
    return SqliteBackend(db_path_or_dsn)
