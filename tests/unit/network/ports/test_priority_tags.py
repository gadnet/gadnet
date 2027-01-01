from unittest.mock import AsyncMock

import pytest

from api.infrastructure.system import privileged
from api.network.ports import priority_tags
from api.network.ports.wan_config import WanConfig, WanConfigError, validate
from api.network.ports.zones import TrunkConfig, validate_trunk


async def test_normalizer_rechecks_after_port_changes_and_periodically(monkeypatch):
    clock = [100.0]
    runner = AsyncMock()
    monkeypatch.setattr(priority_tags, "_last_sync", float("-inf"))
    monkeypatch.setattr(priority_tags.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(priority_tags, "priv_priority_tags_async", runner)
    await priority_tags.reconcile()
    clock[0] += 10
    await priority_tags.reconcile()
    assert runner.await_count == 1
    await priority_tags.reconcile(changed=True)
    assert runner.await_count == 2
    clock[0] += 31
    await priority_tags.reconcile()
    assert runner.await_count == 3


async def test_normalizer_failure_is_reported_without_abandoning_port_layout(
    monkeypatch, caplog
):
    runner = AsyncMock(side_effect=OSError("tc unavailable"))
    monkeypatch.setattr(priority_tags, "_last_sync", float("-inf"))
    monkeypatch.setattr(priority_tags, "priv_priority_tags_async", runner)
    await priority_tags.reconcile(changed=True)
    runner.assert_awaited_once()
    assert "normalization unavailable" in caplog.text


async def test_privileged_operation_accepts_no_caller_commands_or_paths(monkeypatch):
    runner = AsyncMock(return_value=b"{}")
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: False)
    monkeypatch.setattr(privileged, "_run_async", runner)
    await privileged.priv_priority_tags_async()
    runner.assert_awaited_once_with("priority_tags", [], None, 30.0)


@pytest.mark.parametrize("vid", [1, 4094])
def test_valid_tagged_wan_ids_include_vlan_one(vid):
    validate(WanConfig(vlan_id=vid), password="")


@pytest.mark.parametrize("vid", [0, 4095])
def test_reserved_ids_are_not_configurable_vlan_networks(vid):
    with pytest.raises(WanConfigError, match="1-4094"):
        validate(WanConfig(vlan_id=vid), password="")
    with pytest.raises(ValueError, match="1-4094"):
        validate_trunk(TrunkConfig(native="lan", tagged={"iot": vid}))
