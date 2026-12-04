"""Loopback-only PostgreSQL test databases with per-worker schemas."""

import os
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


FORBIDDEN_PROD_DBS = frozenset({"sov", "sov_prod", "prod", "production", "publishing", "main", "postgres"})
ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
ALLOWED_QUERY_PARAMS = frozenset({"sslmode", "connect_timeout", "application_name"})
FORBIDDEN_DB_TOKENS = frozenset({"prod", "production", "publishing"})


def validate_test_dsn(dsn: str) -> str:
    """Reject unsafe URLs and query parameters outside the safe allowlist."""
    try:
        if not isinstance(dsn, str) or any(char.isspace() or ord(char) < 32 for char in dsn):
            raise ValueError
        parsed = urlsplit(dsn)
        if parsed.scheme not in {"postgresql", "postgres"}:
            raise ValueError
        if parsed.hostname not in ALLOWED_LOOPBACK_HOSTS:
            raise ValueError
        if re.fullmatch(r"/[A-Za-z0-9_-]+", parsed.path) is None:
            raise ValueError
        database = parsed.path[1:]
        tokens = set(re.split(r"[_-]", database.lower()))
        if database.lower() in FORBIDDEN_PROD_DBS or "test" not in tokens or tokens & FORBIDDEN_DB_TOKENS:
            raise ValueError
        if parsed.fragment:
            raise ValueError
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError
        if any(key.lower() not in ALLOWED_QUERY_PARAMS for key, _ in parse_qsl(parsed.query, keep_blank_values=True)):
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise ValueError("unsafe_test_dsn") from None
    return dsn


def worker_schema_name(worker_id: str | None) -> str:
    if worker_id is None or worker_id == "" or worker_id == "master":
        return "sov_test_default"
    if not isinstance(worker_id, str) or re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,31}", worker_id) is None:
        raise ValueError("invalid_worker_id")
    return f"sov_test_{worker_id.lower()}"


def worker_isolated_dsn(dsn: str, worker_id: str | None = None) -> tuple[str, str]:
    parsed = urlsplit(validate_test_dsn(dsn))
    worker_id = os.environ.get("PYTEST_XDIST_WORKER") if worker_id is None else worker_id
    schema = worker_schema_name(worker_id)
    params = parse_qsl(parsed.query, keep_blank_values=True)
    params = [(key, value) for key, value in params if key.lower() != "options"]
    params.append(("options", f"-c search_path={schema}"))
    isolated_dsn = urlunsplit(parsed._replace(query=urlencode(params)))
    return isolated_dsn, schema


def ensure_worker_schema(dsn: str, schema: str) -> None:
    import psycopg
    from psycopg import sql

    if not isinstance(schema, str) or re.fullmatch(r"sov_test_[a-z0-9_]+", schema) is None:
        raise ValueError("invalid_schema")
    with psycopg.connect(validate_test_dsn(dsn), autocommit=True) as connection:
        connection.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(schema)))


def drop_worker_schema(dsn: str, schema: str) -> None:
    import psycopg
    from psycopg import sql

    if not isinstance(schema, str) or re.fullmatch(r"sov_test_[a-z0-9_]+", schema) is None:
        raise ValueError("invalid_schema")
    with psycopg.connect(validate_test_dsn(dsn), autocommit=True) as connection:
        connection.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
