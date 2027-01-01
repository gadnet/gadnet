import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_dns_filter_helpers import (  # noqa: F401
    FakeAudit,
    _device,
    _zone,
    cond_env,
    fake_db,
)

from api.core.config import SYSTEM_CONFIG
from api.network.dns_filter import conditional_manager as cm
from api.network.dns_filter.enforcement_control import DeactivationUnconfirmedError
from api.network.dns_filter.models import (
    ConditionalActivation,
    ConditionalRule,
    ConditionalRuleCreate,
    ConditionalRuleMode,
    ConditionalRuleStatus,
    ConditionalRuleUpdate,
)


@pytest.fixture(autouse=True)
def _tags_published(cond_env):  # noqa: F811
    cond_env.mgr._sync_tags_config_locked = AsyncMock(return_value=True)


def _rpz_removed(mgr, rule) -> bool:
    prefix = f"conditional_{rule.rule_id}_"
    return any(name.startswith(prefix) for name in mgr._rpz_generator.removed)


def _create(**kw):
    base = {
        "name": "Bank",
        "trigger_domains": ["bank.example.com"],
        "blocked_domains": ["anydesk.com"],
    }
    base.update(kw)
    return ConditionalRuleCreate(**base)


async def test_ensure_initialized_raises():
    mgr = cm.ConditionalBlockManager()
    with pytest.raises(RuntimeError):
        await mgr.get_rules()


async def test_create_triggered_rule_persists_and_lists(cond_env):
    rule = await cond_env.mgr.create_rule(_create())
    stored = cond_env.db.store[f"{cm.CONDITIONAL_RULE_PREFIX}{rule.rule_id}"]
    assert stored["name"] == "Bank"
    rules = await cond_env.mgr.get_rules()
    assert [r.rule_id for r in rules] == [rule.rule_id]
    assert (await cond_env.mgr.get_rule(rule.rule_id)).name == "Bank"
    assert await cond_env.mgr.get_rule("missing") is None


async def test_create_rejects_duplicate_and_limit(cond_env, monkeypatch):
    await cond_env.mgr.create_rule(_create())
    with pytest.raises(ValueError, match="already created"):
        await cond_env.mgr.create_rule(_create())
    monkeypatch.setattr(cm, "MAX_CONDITIONAL_RULES", 1)
    with pytest.raises(ValueError, match="Maximum"):
        await cond_env.mgr.create_rule(_create(name="Other"))


async def test_create_always_rule_writes_rpz_and_config(cond_env):
    cond_env.mgr._sync_tags_config_locked = AsyncMock(return_value=True)
    rule = await cond_env.mgr.create_rule(
        _create(mode=ConditionalRuleMode.ALWAYS, zone_ids=["trusted"])
    )
    name = f"conditional_always_{rule.rule_id}"
    assert cond_env.mgr._rpz_generator.generated[0] == (name, {"anydesk.com"})
    content = cond_env.conf.read_text()
    assert f'name: "{name}.rpz"' in content
    assert "tags: " in content
    cond_env.mgr._sync_tags_config_locked.assert_awaited_once()
    cond_env.mgr._safe_reload_unbound.assert_awaited()


async def test_create_from_preset_and_presets(cond_env):
    presets = cond_env.mgr.get_presets()
    assert {p["preset_id"] for p in presets} == set(cm.PRESET_TEMPLATES)
    assert await cond_env.mgr.create_from_preset("nope") is None
    rule = await cond_env.mgr.create_from_preset("banking_protection")
    assert rule.name == cm.PRESET_TEMPLATES["banking_protection"]["name"]


async def test_update_rule_changes_mode_and_scope(cond_env):
    rule = await cond_env.mgr.create_rule(_create())
    assert await cond_env.mgr.update_rule("missing", ConditionalRuleUpdate()) is None
    updated = await cond_env.mgr.update_rule(
        rule.rule_id,
        ConditionalRuleUpdate(mode=ConditionalRuleMode.ALWAYS, zone_ids=["trusted"]),
    )
    assert updated.mode == ConditionalRuleMode.ALWAYS
    assert cond_env.mgr._rpz_generator.generated
    await cond_env.mgr.update_rule(
        rule.rule_id, ConditionalRuleUpdate(mode=ConditionalRuleMode.TRIGGERED)
    )
    assert f"conditional_always_{rule.rule_id}" in cond_env.mgr._rpz_generator.removed


async def test_update_rule_rejects_overlap(cond_env):
    rule = await cond_env.mgr.create_rule(_create())
    with pytest.raises(ValueError, match="overlap"):
        await cond_env.mgr.update_rule(
            rule.rule_id, ConditionalRuleUpdate(blocked_domains=["bank.example.com"])
        )


async def test_update_rule_scope_rebuilds_active_rpz(cond_env):
    manager = cond_env.mgr
    manager._sync_tags_config_locked = AsyncMock(return_value=True)
    rule = await manager.create_rule(_create())
    assert await manager.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")
    tag = f'    tags: "{manager._get_conditional_tag(rule.rule_id)}"'
    assert tag in cond_env.conf.read_text()

    await manager.update_rule(rule.rule_id, ConditionalRuleUpdate(zone_ids=["trusted"]))

    assert tag in cond_env.conf.read_text()


async def test_delete_rule_removes_row_and_activations(cond_env):
    rule = await cond_env.mgr.create_rule(_create(mode=ConditionalRuleMode.ALWAYS))
    act = await cond_env.mgr.activate_rule(
        rule.rule_id, "trusted", "192.168.10.5", "x.y"
    )
    assert act is not None
    assert await cond_env.mgr.delete_rule("missing") is False
    assert await cond_env.mgr.delete_rule(rule.rule_id) is True
    assert f"{cm.CONDITIONAL_RULE_PREFIX}{rule.rule_id}" not in cond_env.db.store
    assert (
        f"{cm.CONDITIONAL_ACTIVATION_PREFIX}{act.activation_id}"
        not in cond_env.db.store
    )
    cond_env.l3.remove_block_chain.assert_awaited_with("GADNET_COND_BLOCK_x")


async def test_activate_rule_full_path(cond_env):
    rule = await cond_env.mgr.create_rule(
        _create(blocked_ports_tcp=["3389"], device_ids=["dev-1"])
    )
    cond_env.zm.devices = {"trusted": [_device("dev-1", "192.168.10.5")]}
    cond_env.mgr._sync_tags_config_locked = AsyncMock(return_value=True)
    act = await cond_env.mgr.activate_rule(
        rule.rule_id, "trusted", "192.168.10.5", "bank"
    )
    assert act.device_id == "dev-1"
    assert act.iptables_chain == "GADNET_COND_BLOCK_x"
    assert act.iptables_port_chain == "GADNET_RD_BLOCK_x"
    assert act.blocked_ips_v4 == ["203.0.113.5"]
    args = cond_env.l3.install_block_chain.await_args.args
    assert args[2] == ["192.168.10.5/32"]
    key = f"{cm.CONDITIONAL_ACTIVATION_PREFIX}{act.activation_id}"
    assert cond_env.db.expires[key] == rule.timeout_minutes * 60 + 300
    log = await cond_env.mgr.get_activation_log()
    assert log[0]["action"] == "activated"
    again = await cond_env.mgr.activate_rule(
        rule.rule_id, "trusted", "192.168.10.5", "b"
    )
    assert again.activation_id == act.activation_id


async def test_activate_does_not_publish_when_unbound_rejects_include(
    cond_env, monkeypatch
):
    from api.network.dns_filter import unbound_utils

    manager = cond_env.mgr
    rule = await manager.create_rule(_create())
    await manager._regenerate_conditional_config()
    previous = cond_env.conf.read_text()
    monkeypatch.setattr(
        unbound_utils,
        "validate_unbound_config",
        AsyncMock(return_value=(False, "invalid include")),
    )

    assert (
        await manager.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")
        is None
    )
    assert cond_env.conf.read_text() == previous
    assert not await manager.get_activations(primary_only=True)
    cond_env.l3.install_block_chain.assert_not_awaited()
    cond_env.l3.install_port_block.assert_not_awaited()


async def test_activate_rejects_rule_scope_changed_before_render(cond_env):
    manager = cond_env.mgr
    rule = await manager.create_rule(_create())
    await manager._regenerate_conditional_config()
    prior = cond_env.conf.read_text()
    key = f"{cm.CONDITIONAL_RULE_PREFIX}{rule.rule_id}"
    cond_env.db.store[key]["zone_ids"] = ["trusted"]
    manager.get_rule = AsyncMock(return_value=rule)

    assert (
        await manager.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")
        is None
    )
    assert cond_env.conf.read_text() == prior
    assert not await manager.get_activations(primary_only=True)
    cond_env.l3.install_block_chain.assert_not_awaited()


async def test_activate_rule_missing_or_disabled(cond_env):
    assert await cond_env.mgr.activate_rule("missing", "z", "192.168.10.5", "t") is None
    rule = await cond_env.mgr.create_rule(_create(enabled=False))
    assert (
        await cond_env.mgr.activate_rule(rule.rule_id, "z", "192.168.10.5", "t") is None
    )


@pytest.mark.parametrize("returns_none", [False, True])
async def test_activate_rule_rpz_failure(cond_env, monkeypatch, returns_none):
    rule = await cond_env.mgr.create_rule(_create())
    if returns_none:
        monkeypatch.setattr(
            cond_env.mgr._rpz_generator,
            "generate_zone_rpz",
            AsyncMock(return_value=None),
        )
    else:
        cond_env.mgr._rpz_generator.fail = True
    assert (
        await cond_env.mgr.activate_rule(rule.rule_id, "z", "192.168.10.5", "t") is None
    )
    assert not any(
        k.startswith(cm.CONDITIONAL_ACTIVATION_PREFIX) for k in cond_env.db.store
    )
    cond_env.mgr._safe_reload_unbound.assert_awaited_once()


async def test_activate_rule_reload_failure_rolls_back(cond_env):
    rule = await cond_env.mgr.create_rule(_create())
    cond_env.mgr._safe_reload_unbound = AsyncMock(return_value=False)
    assert (
        await cond_env.mgr.activate_rule(rule.rule_id, "z", "192.168.10.5", "t") is None
    )
    assert _rpz_removed(cond_env.mgr, rule)


@pytest.mark.parametrize("reject_write", [False, True])
async def test_unconfirmed_activation_rolls_back_rules_and_rpz(
    cond_env, monkeypatch, reject_write
):
    rule = await cond_env.mgr.create_rule(_create(blocked_ports_tcp=["3389"]))
    mgr = cond_env.mgr
    if reject_write:
        monkeypatch.setattr(cond_env.db, "set", AsyncMock(return_value=False))
    else:

        async def read_primary(keys):
            return [
                (
                    None
                    if key.startswith(cm.CONDITIONAL_ACTIVATION_PREFIX)
                    else cond_env.db.store.get(key)
                )
                for key in keys
            ]

        monkeypatch.setattr(cond_env.db, "mget_primary", read_primary)

    assert (
        await mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "bank") is None
    )

    cond_env.l3.remove_block_chain.assert_awaited_once_with("GADNET_COND_BLOCK_x")
    cond_env.l3.remove_port_block.assert_awaited_once_with("GADNET_RD_BLOCK_x")
    assert _rpz_removed(mgr, rule)
    assert mgr._safe_reload_unbound.await_count == 2
    assert not mgr._active_timers
    assert not any(
        k.startswith(cm.CONDITIONAL_ACTIVATION_PREFIX) for k in cond_env.db.store
    )
    assert await mgr.get_activation_log() == []


async def test_cancelled_activation_waits_for_store_before_compensating(
    cond_env, monkeypatch
):
    rule = await cond_env.mgr.create_rule(_create())
    mgr = cond_env.mgr
    reading = asyncio.Event()
    release = asyncio.Event()

    async def read_primary(keys):
        if any(key.startswith(cm.CONDITIONAL_ACTIVATION_PREFIX) for key in keys):
            reading.set()
            await release.wait()
        return await cond_env.db.mget(keys)

    monkeypatch.setattr(cond_env.db, "mget_primary", read_primary)
    task = asyncio.create_task(
        mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "bank")
    )
    try:
        await asyncio.wait_for(reading.wait(), timeout=2)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
    finally:
        release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    cond_env.l3.remove_block_chain.assert_awaited_once_with("GADNET_COND_BLOCK_x")
    assert not any(
        k.startswith(cm.CONDITIONAL_ACTIVATION_PREFIX) for k in cond_env.db.store
    )


async def test_scoped_activation_refuses_failed_tag_publication(cond_env):
    rule = await cond_env.mgr.create_rule(_create(zone_ids=["trusted"]))
    mgr = cond_env.mgr
    mgr._sync_tags_config_locked = AsyncMock(return_value=False)

    result = await mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "bank")

    assert result is None
    mgr._sync_tags_config_locked.assert_awaited()
    pending = mgr._sync_tags_config_locked.await_args_list[0].kwargs["pending"]
    assert pending.source_addresses == ["192.168.10.5"]
    mgr._safe_reload_unbound.assert_not_awaited()
    assert _rpz_removed(mgr, rule)
    assert not any(
        k.startswith(cm.CONDITIONAL_ACTIVATION_PREFIX) for k in cond_env.db.store
    )


async def test_scoped_activation_defines_tag_before_include_validation(
    cond_env, monkeypatch
):
    from api.network.dns_filter import unbound_utils

    mgr = cond_env.mgr
    rule = await mgr.create_rule(_create(zone_ids=["trusted"]))
    tag = f'    tags: "{mgr._get_conditional_tag(rule.rule_id)}"'
    mgr._sync_tags_config_locked = AsyncMock(return_value=True)

    async def validate_include():
        assert tag in cond_env.conf.read_text()
        mgr._sync_tags_config_locked.assert_awaited_once()
        return True, ""

    monkeypatch.setattr(unbound_utils, "validate_unbound_config", validate_include)
    assert await mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "bank")


async def test_activate_rule_l3_failure_rolls_back(cond_env):
    rule = await cond_env.mgr.create_rule(_create())
    cond_env.l3.install_block_chain.side_effect = RuntimeError("iptables")
    assert (
        await cond_env.mgr.activate_rule(rule.rule_id, "z", "192.168.10.5", "t") is None
    )
    assert _rpz_removed(cond_env.mgr, rule)


async def test_activate_rule_flush_and_port_failures_are_tolerated(cond_env):
    rule = await cond_env.mgr.create_rule(_create(blocked_ports_udp=["5900:5906"]))
    cond_env.l3.flush_unbound_domains.side_effect = RuntimeError("cache")
    cond_env.l3.flush_conntrack.side_effect = RuntimeError("conntrack")
    cond_env.l3.install_port_block.side_effect = RuntimeError("ports")
    act = await cond_env.mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")
    assert act is not None
    assert act.iptables_port_chain is None
    assert act.iptables_chain == "GADNET_COND_BLOCK_x"


async def test_activate_rule_timeout_audits(cond_env, monkeypatch):
    rule = await cond_env.mgr.create_rule(_create())
    monkeypatch.setitem(SYSTEM_CONFIG, "DNS_COND_ACTIVATION_TIMEOUT_SEC", "0.05")

    async def _slow(*a, **k):
        await asyncio.sleep(1)

    monkeypatch.setattr(cond_env.mgr, "_activate_rule_guarded", _slow)
    assert (
        await cond_env.mgr.activate_rule(rule.rule_id, "z", "192.168.10.5", "t") is None
    )
    assert cond_env.audit.types() == ["dns_conditional_activation_failed"]
    assert cond_env.audit.events[0]["details"]["reason"] == "timeout"


async def test_activate_rule_lock_timeout(cond_env, monkeypatch):
    rule = await cond_env.mgr.create_rule(_create())
    monkeypatch.setitem(SYSTEM_CONFIG, "DNS_COND_LOCK_WAIT_SEC", "0.05")
    await cond_env.mgr._lock.acquire()
    cond_env.mgr._lock_holder = "someone"
    try:
        result = await cond_env.mgr.activate_rule(
            rule.rule_id, "z", "192.168.10.5", "t"
        )
    finally:
        cond_env.mgr._lock.release()
    assert result is None
    assert cond_env.audit.events[0]["details"]["reason"] == "lock_timeout"


async def test_audit_failure_sink_error_swallowed(cond_env):
    cond_env.audit.log_security_event = AsyncMock(side_effect=RuntimeError("sink"))
    await cond_env.mgr._audit_activation_failure(
        "r", "z", "1.2.3.4", "t", reason="x", step="y", elapsed_sec=1.0
    )
    cond_env.audit.log_security_event.assert_awaited_once()


async def test_read_only_mode_publishes(cond_env, monkeypatch):
    cond_env.mgr._read_only = True
    assert cond_env.mgr.enforcement_is_remote is True
    monkeypatch.setitem(SYSTEM_CONFIG, "DNS_COND_REMOTE_CONFIRM_SEC", "0.3")
    res = await cond_env.mgr.activate_rule("r1", "z", "192.168.10.5", "t")
    assert res is None
    with pytest.raises(DeactivationUnconfirmedError):
        await cond_env.mgr.deactivate("a1")
    channels = [c for c, _ in cond_env.db.client.published]
    assert channels == [
        "gadnet:dns:enforce:control",
        "gadnet:dns:enforce:control",
    ]
    assert '"activate"' in cond_env.db.client.published[0][1]
    await cond_env.mgr._publish_resync()
    assert len(cond_env.db.client.published) == 3
    assert await cond_env.mgr._generate_conditional_rpz(None, None) is False
    assert await cond_env.mgr._remove_conditional_rpz(None) is False
    assert await cond_env.mgr._regenerate_conditional_config() is False
    assert await cond_env.mgr.reconcile_enforcement_state() == {
        "expired": 0,
        "orphans_removed": 0,
    }
    await cond_env.mgr.resync_enforcement()
    cond_env.mgr.start_reconciler()
    assert cond_env.mgr._reconcile_task is None


async def test_await_remote_activation_finds_row(cond_env, monkeypatch):
    rule = await cond_env.mgr.create_rule(_create())
    act = ConditionalActivation(
        rule_id=rule.rule_id,
        rule_name=rule.name,
        zone_id="z",
        source_ip="192.168.10.5",
        trigger_domain="t",
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
    )
    cond_env.db.store[f"{cm.CONDITIONAL_ACTIVATION_PREFIX}{act.activation_id}"] = (
        act.model_dump(mode="json")
    )
    found = await cond_env.mgr._await_remote_activation(
        rule.rule_id, "z", "192.168.10.5"
    )
    assert found.activation_id == act.activation_id


async def test_deactivate_missing_row_reaps_orphans(cond_env):
    cond_env.l3.list_installed_chains.return_value = {
        cm.build_chain_name("GADNET_COND_BLOCK_", "gone"),
        cm.build_chain_name("GADNET_RD_BLOCK_", "gone"),
    }
    assert await cond_env.mgr.deactivate("gone") is True
    cond_env.l3.remove_block_chain.assert_awaited()
    cond_env.l3.remove_port_block.assert_awaited()
    cond_env.l3.list_installed_chains.return_value = set()
    assert await cond_env.mgr.deactivate("other") is False


async def test_deactivate_missing_row_requires_all_chains_removed(cond_env):
    cond_env.l3.list_installed_chains.return_value = {
        cm.build_chain_name("GADNET_COND_BLOCK_", "gone"),
        cm.build_chain_name("GADNET_RD_BLOCK_", "gone"),
    }
    cond_env.l3.remove_port_block.return_value = False

    assert await cond_env.mgr.deactivate("gone") is False

    cond_env.l3.remove_block_chain.assert_awaited_once()
    cond_env.l3.remove_port_block.assert_awaited_once()
    cond_env.mgr._safe_reload_unbound.assert_not_awaited()


async def test_deactivate_retains_marker_until_failed_teardown_retries(cond_env):
    rule = await cond_env.mgr.create_rule(_create(blocked_ports_tcp=["3389"]))
    act = await cond_env.mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")
    cond_env.l3.remove_block_chain.side_effect = RuntimeError("x")
    cond_env.l3.remove_port_block.side_effect = RuntimeError("y")
    assert await cond_env.mgr.deactivate(act.activation_id) is False
    pending = await cond_env.mgr._get_activation(act.activation_id)
    assert pending.status == ConditionalRuleStatus.DEACTIVATING
    assert (await cond_env.mgr.get_activation_log())[0]["action"] == "activated"
    assert await cond_env.mgr.extend_timeout(act.activation_id) is None
    assert (
        await cond_env.mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")
        is None
    )
    cond_env.l3.remove_block_chain.side_effect = None
    cond_env.l3.remove_port_block.side_effect = None
    restarted = cm.ConditionalBlockManager()
    restarted._initialized = True
    restarted._rpz_generator = cond_env.mgr._rpz_generator
    restarted._sync_tags_config_locked = cond_env.mgr._sync_tags_config_locked
    restarted._safe_reload_unbound = cond_env.mgr._safe_reload_unbound
    assert (await restarted.reconcile_enforcement_state())["expired"] == 1
    assert await cond_env.mgr._get_activation(act.activation_id) is None
    log = await cond_env.mgr.get_activation_log()
    assert log[0]["action"] == "deactivated"


async def test_redis_outage_does_not_look_like_an_orphan(cond_env):
    mgr = cond_env.mgr
    rule = await mgr.create_rule(_create())
    act = await mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")
    original = cond_env.conf.read_text()
    mgr._safe_reload_unbound.reset_mock()
    cond_env.db.redis_ok = False

    assert not await mgr.deactivate(act.activation_id)
    assert act.activation_id in mgr._active_timers
    cond_env.l3.remove_block_chain.assert_not_awaited()
    cond_env.l3.list_installed_chains.assert_not_awaited()
    with pytest.raises(RuntimeError, match="Redis scan unavailable"):
        await mgr.reconcile_enforcement_state()
    cond_env.l3.list_installed_chains.assert_not_awaited()
    assert cond_env.conf.read_text() == original
    mgr._safe_reload_unbound.assert_not_awaited()


async def test_reconcile_drops_only_unowned_triggered_rpz_and_retries_reload(cond_env):
    mgr = cond_env.mgr
    mgr._sync_tags_config_locked = AsyncMock(return_value=True)
    rule = await mgr.create_rule(_create())
    always = await mgr.create_rule(
        _create(name="Always", mode=ConditionalRuleMode.ALWAYS, zone_ids=["trusted"])
    )
    live_rule = await mgr.create_rule(_create(name="Live", zone_ids=["trusted"]))
    stale = await mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")
    live = await mgr.activate_rule(live_rule.rule_id, "trusted", "192.168.10.5", "t")
    stale_rpz = cm._activation_rpz_name(stale)
    live_rpz = cm._activation_rpz_name(live)
    stale_name = f'    name: "{stale_rpz}.rpz"'
    stale_file = cond_env.rpz_dir / f"{stale_rpz}.rpz"
    live_file = cond_env.rpz_dir / f"{live_rpz}.rpz"
    always_file = cond_env.rpz_dir / f"conditional_always_{always.rule_id}.rpz"
    assert stale_name in cond_env.conf.read_text()
    assert stale is not None and live is not None
    del cond_env.db.store[f"{cm.CONDITIONAL_ACTIVATION_PREFIX}{stale.activation_id}"]

    mgr._safe_reload_unbound = AsyncMock(side_effect=[False, True])
    cond_env.sync.reset_mock()

    await mgr.reconcile_enforcement_state()
    content = cond_env.conf.read_text()
    assert stale_name not in content
    assert f'    name: "{live_rpz}.rpz"' in content
    assert f'    name: "conditional_always_{always.rule_id}.rpz"' in content
    assert f'    tags: "{mgr._get_conditional_tag(live_rule.rule_id)}"' in content
    mgr._safe_reload_unbound.assert_awaited_once()
    assert stale_file.is_file()

    await mgr.reconcile_enforcement_state()
    await mgr.reconcile_enforcement_state()
    assert not stale_file.exists()
    assert live_file.is_file() and always_file.is_file()
    assert mgr._safe_reload_unbound.await_count == 2
    assert cond_env.conf.read_text() == content
    cond_env.sync.assert_not_awaited()


async def test_reconcile_cleans_unpublished_rpz_but_preserves_other_files(cond_env):
    mgr = cond_env.mgr
    stem = "conditional_00000000-0000-0000-0000-000000000001"
    await mgr._rpz_generator.generate_zone_rpz(f"{stem}_unpublished", set())
    await mgr._rpz_generator.generate_zone_rpz(f"{stem}_referenced", set())
    stale = cond_env.rpz_dir / f"{stem}_unpublished.rpz"
    referenced = cond_env.rpz_dir / f"{stem}_referenced.rpz"
    alias = cond_env.rpz_dir / f"{stem}_alias.rpz"
    alias.symlink_to(referenced)
    manual = cond_env.rpz_dir / f"{stem}_manual.rpz"
    manual.write_text("; Locally maintained zone\n")
    extra = cond_env.conf_dir / "operator.conf"
    extra.write_text('include: "/another/config.conf"\n')

    await mgr.reconcile_enforcement_state()
    assert stale.is_file()
    mgr._safe_reload_unbound.assert_not_awaited()

    extra.write_text(f'rpz:\n    zonefile: "{alias}"\n')
    await mgr.reconcile_enforcement_state()

    assert not stale.exists()
    assert referenced.is_file() and alias.is_symlink() and manual.is_file()
    mgr._safe_reload_unbound.assert_awaited_once()


async def test_deactivate_retries_unconfirmed_deletion_after_cleanup(
    cond_env, monkeypatch
):
    mgr = cond_env.mgr
    rule = await mgr.create_rule(_create())
    act = await mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")
    delete = cond_env.db.delete_confirmed
    monkeypatch.setattr(cond_env.db, "delete_confirmed", AsyncMock(side_effect=[False]))

    assert not await mgr.deactivate(act.activation_id)
    pending = await mgr._get_activation(act.activation_id)
    assert pending.status == ConditionalRuleStatus.DEACTIVATING
    cond_env.l3.remove_block_chain.assert_awaited_once()
    monkeypatch.setattr(cond_env.db, "delete_confirmed", delete)
    assert await mgr.deactivate(act.activation_id)
    assert await mgr._get_activation(act.activation_id) is None


async def test_extend_timeout(cond_env):
    rule = await cond_env.mgr.create_rule(_create())
    act = await cond_env.mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")
    old = act.expires_at
    await asyncio.sleep(0.01)
    ext = await cond_env.mgr.extend_timeout(act.activation_id)
    assert ext.expires_at > old
    assert await cond_env.mgr.extend_timeout("missing") is None
    await cond_env.db.delete(f"{cm.CONDITIONAL_RULE_PREFIX}{rule.rule_id}")
    assert await cond_env.mgr.extend_timeout(act.activation_id) is None


async def test_unconfirmed_renewal_keeps_existing_timer_and_deadline(
    cond_env, monkeypatch
):
    rule = await cond_env.mgr.create_rule(_create())
    mgr = cond_env.mgr
    act = await mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")
    timer = mgr._active_timers[act.activation_id]
    replace = AsyncMock(return_value=False)
    monkeypatch.setattr(cond_env.db, "replace_matching_primary", replace)

    assert await mgr.extend_timeout(act.activation_id) is None

    replace.assert_awaited_once()
    assert mgr._active_timers[act.activation_id] is timer and not timer.done()
    assert (await mgr._get_activation(act.activation_id)).expires_at == act.expires_at


async def test_old_expiry_observation_does_not_deactivate_renewed_record(cond_env):
    rule = await cond_env.mgr.create_rule(_create())
    mgr = cond_env.mgr
    activation = await mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")
    renewed = await mgr.extend_timeout(activation.activation_id)

    assert renewed.expires_at > activation.expires_at
    assert not await mgr.deactivate(
        activation.activation_id, due_at=activation.expires_at
    )
    cond_env.l3.remove_block_chain.assert_not_awaited()


async def test_timer_can_deactivate_without_cancelling_itself(cond_env):
    rule = await cond_env.mgr.create_rule(_create())
    mgr = cond_env.mgr
    act = await mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")
    mgr._renew_on_traffic = AsyncMock(return_value=False)
    cm.ConditionalBlockManager._schedule_timeout(mgr, act.activation_id, 0)
    timer = mgr._active_timers[act.activation_id]

    await asyncio.wait_for(timer, timeout=2)

    assert await mgr._get_activation(act.activation_id) is None
    assert act.activation_id not in mgr._active_timers
    cond_env.l3.remove_block_chain.assert_awaited_once()


async def test_renewing_timer_leaves_its_replacement_registered(cond_env):
    rule = await cond_env.mgr.create_rule(_create())
    mgr = cond_env.mgr
    act = await mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")

    async def renew(activation_id):
        return await mgr.extend_timeout(activation_id) is not None

    mgr._renew_on_traffic = renew
    cm.ConditionalBlockManager._schedule_timeout(mgr, act.activation_id, 0)
    timer = mgr._active_timers[act.activation_id]
    await asyncio.wait_for(timer, timeout=2)

    replacement = mgr._active_timers[act.activation_id]
    assert replacement is not timer and not replacement.done()
    cond_env.l3.remove_block_chain.assert_not_awaited()


async def test_check_trigger_activates_and_extends(cond_env):
    rule = await cond_env.mgr.create_rule(_create())
    await cond_env.mgr.check_trigger("WWW.Bank.Example.com.", "192.168.10.5")
    active = await cond_env.mgr.get_active_activations()
    assert [a.rule_id for a in active] == [rule.rule_id]
    assert active[0].trigger_domain == "www.bank.example.com"
    await cond_env.mgr.check_trigger("bank.example.com", "192.168.10.5")
    assert len(await cond_env.mgr.get_activations()) == 1
    await cond_env.mgr.check_trigger("example.org", "192.168.10.5")
    assert len(await cond_env.mgr.get_activations()) == 1


async def test_check_trigger_scope_filters(cond_env):
    await cond_env.mgr.create_rule(_create(zone_ids=["guest"]))
    await cond_env.mgr.create_rule(_create(name="Dev", device_ids=["dev-x"]))
    await cond_env.mgr.create_rule(_create(name="Off", enabled=False))
    await cond_env.mgr.create_rule(
        _create(name="Always", mode=ConditionalRuleMode.ALWAYS)
    )
    await cond_env.mgr.check_trigger("bank.example.com", "192.168.10.5")
    assert await cond_env.mgr.get_activations() == []


async def test_check_trigger_reuses_scope_and_activation_reads(cond_env):
    mgr = cond_env.mgr
    source = "192.168.10.5"
    mgr._sync_tags_config_locked = AsyncMock(return_value=True)
    cond_env.zm.devices = {"trusted": [_device("dev-a", source)]}
    first = await mgr.create_rule(_create(device_ids=["dev-a"]))
    second = await mgr.create_rule(_create(name="Second", device_ids=["dev-a"]))
    existing = await mgr.activate_rule(
        first.rule_id, "trusted", source, "bank.example.com"
    )
    assert existing is not None

    mgr._resolve_zone = AsyncMock(wraps=mgr._resolve_zone)
    mgr._resolve_device_id = AsyncMock(wraps=mgr._resolve_device_id)
    mgr.get_active_activations = AsyncMock(wraps=mgr.get_active_activations)
    mgr.extend_timeout = AsyncMock()
    mgr.activate_rule = AsyncMock()

    await mgr.check_trigger("bank.example.com", source)

    mgr._resolve_zone.assert_awaited_once_with(source)
    mgr._resolve_device_id.assert_awaited_once_with(source, "trusted")
    mgr.get_active_activations.assert_awaited_once_with()
    mgr.extend_timeout.assert_awaited_once_with(existing.activation_id)
    mgr.activate_rule.assert_awaited_once_with(
        second.rule_id, "trusted", source, "bank.example.com"
    )


async def test_check_trigger_schedule_outside_window(cond_env):
    from api.auth.models import WeeklySchedule

    await cond_env.mgr.create_rule(_create(schedule=WeeklySchedule()))
    await cond_env.mgr.check_trigger("bank.example.com", "192.168.10.5")
    assert await cond_env.mgr.get_activations() == []


async def test_check_trigger_throttled_and_capacity(cond_env, monkeypatch):
    rule = await cond_env.mgr.create_rule(_create())
    cond_env.zm.zone_for_ip = None
    key = f"{cm.CONDITIONAL_TRIGGER_THROTTLE_PREFIX}{rule.rule_id}:192.168.10.5"
    cond_env.db.client.kv[key] = "1"
    await cond_env.mgr.check_trigger("bank.example.com", "192.168.10.5")
    assert await cond_env.mgr.get_activations() == []
    monkeypatch.setattr(cm, "MAX_ACTIVE_TIMERS", 0)
    await cond_env.mgr.check_trigger("bank.example.com", "192.168.10.6")
    assert "dns_conditional_timer_capacity_exhausted" in cond_env.audit.types()
    assert await cond_env.mgr.get_activations() == []


async def test_activation_timer_capacity_is_enforced_under_lock(cond_env, monkeypatch):
    mgr = cond_env.mgr
    first = await mgr.create_rule(_create())
    second = await mgr.create_rule(_create(name="Second"))
    monkeypatch.setattr(cm, "MAX_ACTIVE_TIMERS", 1)

    first_result, second_result = await asyncio.gather(
        mgr.activate_rule(first.rule_id, "trusted", "192.168.10.5", "bank.example.com"),
        mgr.activate_rule(
            second.rule_id, "trusted", "192.168.10.5", "bank.example.com"
        ),
    )

    assert (first_result is None) != (second_result is None)
    live = first_result or second_result
    assert live is not None
    assert set(mgr._active_timers) == {live.activation_id}
    assert cond_env.audit.types().count("dns_conditional_timer_capacity_exhausted") == 1
    assert (
        await mgr.activate_rule(
            live.rule_id, "trusted", "192.168.10.5", "bank.example.com"
        )
    ).activation_id == live.activation_id


async def test_acquire_trigger_window(cond_env):
    assert await cm._acquire_trigger_window("k") is True
    assert cond_env.db.client.ttls["k"] == cm.CONDITIONAL_TRIGGER_THROTTLE_SECONDS
    assert await cm._acquire_trigger_window("k") is False
    cond_env.db.client.fail = True
    assert await cm._acquire_trigger_window("k2") is True


async def test_resolve_zone_and_device(cond_env):
    assert await cond_env.mgr._resolve_zone("1.2.3.4") == "trusted"
    cond_env.zm.zone_for_ip = RuntimeError("down")
    assert await cond_env.mgr._resolve_zone("1.2.3.4") is None
    cond_env.zm.devices = {"trusted": [_device("d1", "192.168.10.9")]}
    assert await cond_env.mgr._resolve_device_id("192.168.10.9", "default") == "d1"
    assert await cond_env.mgr._resolve_device_id("192.168.10.8", "trusted") is None
    cond_env.zm.get_zone_devices = AsyncMock(side_effect=RuntimeError("x"))
    assert await cond_env.mgr._resolve_device_id("192.168.10.9", "trusted") is None


def test_domain_matches_and_tag():
    mgr = cm.ConditionalBlockManager()
    assert mgr._domain_matches("a.bank.pl", ["bank.pl"]) is True
    assert mgr._domain_matches("bank.pl", ["BANK.PL."]) is True
    assert mgr._domain_matches("bank.pl", ["pl"]) is False
    assert mgr._domain_matches("notbank.pl", ["bank.pl"]) is False
    tag = cm.ConditionalBlockManager._get_conditional_tag("ABC-def-0123456789-xyz")
    assert tag == "cond_abc_def_01234567"


def test_comment_text_and_unsafe_name():
    assert cm._comment_text("a\nb\x7f") == "a b "
    assert cm._comment_text(None) == ""
    assert cm._unsafe_rpz_name("conditional_ok-1") is False
    assert cm._unsafe_rpz_name('bad"name') is True


def test_activation_ttl_floor():
    rule = ConditionalRule(name="r", timeout_minutes=1)
    assert cm._activation_ttl(rule) == 360


async def test_statistics_and_log_pruning(cond_env):
    rule = await cond_env.mgr.create_rule(_create())
    old = (datetime.now(UTC) - timedelta(days=60)).isoformat()
    cond_env.db.store[cm.CONDITIONAL_LOG_PREFIX] = [
        {"timestamp": old},
        {"timestamp": "garbage"},
        {"no": "timestamp"},
        "raw",
    ]
    await cond_env.mgr.activate_rule(rule.rule_id, "trusted", "192.168.10.5", "t")
    log = cond_env.db.store[cm.CONDITIONAL_LOG_PREFIX]
    assert log[0]["action"] == "activated"
    assert {"timestamp": old} not in log
    assert {"timestamp": "garbage"} in log
    stats = await cond_env.mgr.get_statistics()
    assert stats["total_rules"] == 1
    assert stats["active_activations"] == 1
    assert stats["presets_available"] == len(cm.PRESET_TEMPLATES)
    assert (await cond_env.mgr.get_activation_log(limit=1, offset=1)) == [
        {"timestamp": "garbage"}
    ]


async def test_find_active_ignores_expired(cond_env):
    act = ConditionalActivation(
        rule_id="r",
        rule_name="r",
        zone_id="z",
        source_ip="192.168.10.5",
        trigger_domain="t",
        activated_at=datetime.now(UTC) - timedelta(hours=1),
        expires_at=datetime.now(UTC) - timedelta(minutes=1),
        status=ConditionalRuleStatus.ACTIVE,
    )
    cond_env.db.store[f"{cm.CONDITIONAL_ACTIVATION_PREFIX}{act.activation_id}"] = (
        act.model_dump(mode="json")
    )
    assert await cond_env.mgr._find_active_activation("r", "z") is None
    assert await cond_env.mgr.get_active_activations() == []
