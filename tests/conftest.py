import os

import pytest

from tests.pg_worker_isolation import (
    drop_worker_schema,
    ensure_worker_schema,
    worker_isolated_dsn,
)


@pytest.hookimpl(tryfirst=True)
def pytest_sessionstart(session):
    base_dsn = os.environ.get("SOV_AGENT_TEST_DSN")
    if not base_dsn:
        return

    should_isolate = (
        hasattr(session.config, "workerinput")
        or not session.config.pluginmanager.hasplugin("xdist")
        or getattr(session.config.option, "numprocesses", None) in (None, 0)
    )
    if not should_isolate:
        return

    isolated_dsn, schema = worker_isolated_dsn(base_dsn)
    ensure_worker_schema(base_dsn, schema)
    session._pg_worker_schema = (base_dsn, schema)
    os.environ["SOV_AGENT_TEST_DSN"] = isolated_dsn


def pytest_sessionfinish(session, exitstatus):
    worker_schema = getattr(session, "_pg_worker_schema", None)
    if worker_schema is None:
        return

    base_dsn, schema = worker_schema
    os.environ["SOV_AGENT_TEST_DSN"] = base_dsn
    drop_worker_schema(base_dsn, schema)
    del session._pg_worker_schema


def pytest_collection_modifyitems(items):
    for item in items:
        if str(item.path).endswith("test_agent_pg17_runtime.py"):
            item.add_marker(pytest.mark.postgres)
