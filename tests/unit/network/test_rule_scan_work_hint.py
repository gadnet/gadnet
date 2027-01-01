from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel

from api.detection import fraud_analyzer as fraud
from api.detection.models import CorrelationType, PushProtectionRule
from api.network.dns_filter import _storage as storage


class Row(BaseModel):
    index: int


async def test_dns_default_uses_bounded_pages_without_truncating_oversized_replies(
    monkeypatch,
):
    keys = [f"fixture:{i}" for i in range(1201)]
    scan = AsyncMock(side_effect=[(8, []), (19, keys), (0, ["fixture:1201"])])
    batches = []

    async def mget(batch):
        batches.append(list(batch))
        return [{"index": int(k.split(":")[1])} for k in batch]

    fake = SimpleNamespace(scan=scan, mget=mget)
    monkeypatch.setattr(storage, "db", fake)
    result = await storage.scan_and_load(
        "fixture:*", Row, sort_key=lambda row: row.index
    )
    assert [row.index for row in result] == list(range(1202))
    assert [c.kwargs["cursor"] for c in scan.call_args_list] == [0, 8, 19]
    assert all(c.kwargs["count"] == 500 for c in scan.call_args_list)
    assert max(map(len, batches)) == 100 and sum(map(len, batches)) == 1202


async def test_dns_remains_fresh_and_model_key_filter_sort_checks_run(monkeypatch):
    values = {
        "fixture:0": {"index": 0},
        "fixture:1": {"index": 1},
        "fixture:bad": {"invalid": True},
    }
    scans = []

    async def scan(**kwargs):
        scans.append(kwargs)
        return 0, list(values)

    async def mget(keys):
        return [values[k] for k in keys]

    monkeypatch.setattr(storage, "db", SimpleNamespace(scan=scan, mget=mget))

    async def read():
        return await storage.scan_and_load(
            "fixture:*",
            Row,
            key_filter=lambda k: k != "fixture:0",
            filter_fn=lambda row: row.index > 0,
            sort_key=lambda row: -row.index,
        )

    assert [x.index for x in await read()] == [1]
    values["fixture:2"] = {"index": 2}
    assert [x.index for x in await read()] == [2, 1]
    assert len(scans) == 2 and all(
        x["cursor"] == 0 and x["count"] == 500 for x in scans
    )


@pytest.mark.parametrize("count", [0, 1001])
async def test_dns_out_of_range_work_hint_is_rejected(monkeypatch, count):
    scan = AsyncMock()
    monkeypatch.setattr(storage, "db", SimpleNamespace(scan=scan))
    with pytest.raises(ValueError):
        await storage.scan_and_load("fixture:*", Row, scan_count=count)
    scan.assert_not_awaited()


async def test_fraud_complete_enabled_rules_and_ten_second_cache_contract(monkeypatch):
    def data(name, **overrides):
        return PushProtectionRule(
            rule_id=name,
            name=name,
            trigger_domain="example.test",
            correlation_type=CorrelationType.NONE,
            **overrides,
        ).model_dump(mode="json")

    values = {"a": data("a"), "b": data("b", enabled=False), "missing": None}
    scan = AsyncMock(side_effect=[(7, []), (0, list(values)), (0, ["a", "c"])])
    get = AsyncMock(side_effect=lambda key: values[key])
    monkeypatch.setattr(fraud, "db", SimpleNamespace(scan=scan, get=get))
    analyzer = fraud.FraudAnalyzer()
    assert [x.rule_id for x in await analyzer._get_rules()] == ["a"]
    assert scan.await_count == 2 and all(
        c.kwargs["count"] == 500 for c in scan.call_args_list
    )
    values["c"] = data("c")
    assert [x.rule_id for x in await analyzer._get_rules()] == ["a"]
    assert scan.await_count == 2
    assert analyzer._cache_time is not None
    analyzer._cache_time -= 10.001
    assert [x.rule_id for x in await analyzer._get_rules()] == ["a", "c"]
    assert scan.await_count == 3


async def test_fraud_invalid_model_still_fails_existing_rule_load(monkeypatch):
    monkeypatch.setattr(
        fraud,
        "db",
        SimpleNamespace(
            scan=AsyncMock(return_value=(0, ["bad"])),
            get=AsyncMock(return_value={"invalid": "model"}),
        ),
    )
    analyzer = fraud.FraudAnalyzer()
    assert await analyzer._get_rules() == []
    assert analyzer._cache_time is None
