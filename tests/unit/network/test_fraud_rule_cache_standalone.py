import ast
import asyncio
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

SOURCE = Path(__file__).resolve().parents[3] / "router/api/detection/fraud_analyzer.py"


class Store:
    def __init__(self):
        self.calls = 0
        self.fail = False
        self.rows = {}

    async def scan(self, **_kwargs):
        self.calls += 1
        if self.fail:
            raise RuntimeError("unavailable")
        return 0, list(self.rows)

    async def get(self, key):
        return self.rows[key]


def subject():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef))
    methods = [
        n for n in cls.body if getattr(n, "name", "") in {"__init__", "_get_rules"}
    ]
    cls.body = methods
    store = Store()
    clock = SimpleNamespace(now=1.0)
    namespace = {
        "asyncio": SimpleNamespace(
            get_event_loop=lambda: SimpleNamespace(time=lambda: clock.now)
        ),
        "PushProtectionRule": SimpleNamespace(
            model_validate=lambda data: SimpleNamespace(**data)
        ),
        "db": store,
        "REDIS_PREFIX": "push_protection_rule:",
        "logger": logging.getLogger(__name__),
    }
    module = ast.fix_missing_locations(ast.Module(body=[cls], type_ignores=[]))
    exec(compile(module, str(SOURCE), "exec"), namespace)  # noqa: S102
    return namespace["FraudAnalyzer"](), store, clock


def run(awaitable):
    return asyncio.run(awaitable)


def test_empty_cache_avoids_a_scan_on_each_query():
    analyzer, store, _clock = subject()
    for _ in range(100):
        assert run(analyzer._get_rules()) == []
    assert store.calls == 1


def test_first_read_at_small_uptime_still_loads():
    analyzer, store, _clock = subject()
    store.rows["a"] = {"enabled": True}
    assert len(run(analyzer._get_rules())) == 1
    assert store.calls == 1


@pytest.mark.parametrize("elapsed, scans", [(9.999, 1), (10.0, 2), (10.001, 2)])
def test_empty_cache_keeps_existing_ttl(elapsed, scans):
    analyzer, store, clock = subject()
    run(analyzer._get_rules())
    clock.now += elapsed
    run(analyzer._get_rules())
    assert store.calls == scans


def test_new_rule_is_seen_when_existing_ttl_expires():
    analyzer, store, clock = subject()
    run(analyzer._get_rules())
    store.rows["a"] = {"enabled": True}
    assert run(analyzer._get_rules()) == []
    clock.now += 10
    assert len(run(analyzer._get_rules())) == 1


def test_disabled_only_result_is_cached():
    analyzer, store, _clock = subject()
    store.rows["a"] = {"enabled": False}
    assert run(analyzer._get_rules()) == []
    assert run(analyzer._get_rules()) == []
    assert store.calls == 1


def test_failure_is_not_cached_and_retries_immediately():
    analyzer, store, _clock = subject()
    store.fail = True
    assert run(analyzer._get_rules()) == []
    store.fail = False
    store.rows["a"] = {"enabled": True}
    assert len(run(analyzer._get_rules())) == 1
    assert store.calls == 2


def test_nonempty_cache_retains_behavior():
    analyzer, store, clock = subject()
    store.rows["a"] = {"enabled": True}
    assert len(run(analyzer._get_rules())) == 1
    store.rows.clear()
    assert len(run(analyzer._get_rules())) == 1
    clock.now += 10
    assert run(analyzer._get_rules()) == []
    assert store.calls == 2
