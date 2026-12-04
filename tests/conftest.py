import pytest


def pytest_collection_modifyitems(items):
    for item in items:
        if str(item.path).endswith("test_agent_pg17_runtime.py"):
            item.add_marker(pytest.mark.postgres)
