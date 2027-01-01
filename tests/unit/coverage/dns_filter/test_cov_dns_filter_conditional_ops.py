import asyncio
import importlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_dns_filter_helpers import (  # noqa: F401
    _device,
    _zone,
    cond_env,
    fake_db,
)

from api.core.config import SYSTEM_CONFIG
from api.network.dns_filter import conditional_manager as cm
from api.network.dns_filter.models import (
    ConditionalActivation,
    ConditionalRule,
    ConditionalRuleMode,
    ConditionalRuleStatus,
)

_ORIG_QUERY_LOG_IS_UNBOUND = cm.ConditionalBlockManager.__dict__[
    "_query_log_is_unbound"
]
_ORIG_UNBOUND_LOGS_QUERIES = cm.ConditionalBlockManager.__dict__[
    "_unbound_logs_queries"
]
_ORIG_IS_FLAT = cm.ConditionalBlockManager.__dict__["_is_flat_mode"]


def _rule(**kw):
    base = {
        "name": "Bank",
        "trigger_domains": ["bank.example.com"],
        "blocked_domains": ["anydesk.com"],
    }
    base.update(kw)
    return ConditionalRule(**base)


async def _store_rule(db, rule):
    await db.set(
        f"{cm.CONDITIONAL_RULE_PREFIX}{rule.rule_id}", rule.model_dump(mode="json")
    )
    return rule


async def _store_act(db, rule, zone="trusted", ip="192.168.10.5", delta=10, **kw):
    act = ConditionalActivation(
        rule_id=rule.rule_id,
        rule_name=rule.name,
        zone_id=zone,
        source_ip=ip,
        trigger_domain="t",
        expires_at=datetime.now(UTC) + timedelta(minutes=delta),
        **kw,
    )
    await db.set(
        f"{cm.CONDITIONAL_ACTIVATION_PREFIX}{act.activation_id}",
        act.model_dump(mode="json"),
    )
    return act


def _path_mapper(tmp_path):
    def _mapped(p):
        s = str(p).replace("\\", "/")
        if s.startswith("/etc/") or s.startswith("/var/"):
            return tmp_path / s.lstrip("/")
        return Path(p)

    return _mapped


async def test_initialize_read_only_returns_early(fake_db):  # noqa: F811
    mgr = cm.ConditionalBlockManager()
    await mgr.initialize(read_only=True)
    assert mgr._initialized is True and mgr._read_only is True
    await mgr.initialize()
    assert mgr._read_only is True


async def test_initialize_full_path(cond_env):
    db = cond_env.db
    stale_rule = await _store_rule(db, _rule(name="Stale"))
    stale = await _store_act(db, stale_rule, zone="default")
    always = await _store_rule(
        db, _rule(name="Always", mode=ConditionalRuleMode.ALWAYS, zone_ids=["trusted"])
    )
    live = await _store_act(db, always, delta=30)
    mgr = cond_env.mgr
    mgr._initialized = False
    mgr._sync_tags_config = AsyncMock()
    await mgr.initialize()
    assert f"{cm.CONDITIONAL_ACTIVATION_PREFIX}{stale.activation_id}" not in db.store
    assert live.activation_id in mgr._active_timers
    mgr._sync_tags_config.assert_awaited_once()
    assert any(
        n.startswith("conditional_always_") for n, _ in mgr._rpz_generator.generated
    )
    mgr._safe_reload_unbound.assert_not_awaited()
    for t in mgr._active_timers.values():
        t.cancel()


async def test_initialize_reload_failure_is_logged(cond_env):
    mgr = cond_env.mgr
    mgr._initialized = False
    mgr._safe_reload_unbound = AsyncMock(side_effect=RuntimeError("boom"))
    await mgr.initialize()
    assert mgr._initialized is True
    mgr._safe_reload_unbound.assert_awaited_once()


async def test_initialize_regenerate_failure(cond_env):
    mgr = cond_env.mgr
    mgr._initialized = False
    mgr._regenerate_conditional_config = AsyncMock(side_effect=RuntimeError("x"))
    await mgr.initialize()
    mgr._safe_reload_unbound.assert_not_awaited()


async def test_resync_enforcement(cond_env):
    db = cond_env.db
    await _store_rule(db, _rule(zone_ids=["trusted"]))
    mgr = cond_env.mgr
    mgr._sync_tags_config = AsyncMock()
    await mgr.resync_enforcement()
    mgr._sync_tags_config.assert_awaited_once()
    mgr._safe_reload_unbound.assert_awaited_once()
    mgr._apply_always_rules = AsyncMock(side_effect=RuntimeError("x"))
    await mgr.resync_enforcement()
    assert mgr._safe_reload_unbound.await_count == 1


async def test_tag_requirements_vlan_and_devices(cond_env):
    db = cond_env.db
    zone_rule = await _store_rule(
        db, _rule(name="Z", mode=ConditionalRuleMode.ALWAYS, zone_ids=["trusted", "x"])
    )
    dev_rule = await _store_rule(db, _rule(name="D", device_ids=["d1"]))
    await _store_act(db, dev_rule)
    await _store_rule(db, _rule(name="Inactive", device_ids=["d1"]))
    await _store_rule(db, _rule(name="Off", enabled=False, zone_ids=["trusted"]))
    cond_env.zm.devices = {"trusted": [_device("d1", "192.168.10.7")]}
    mapping, ips = await cond_env.mgr.get_tag_requirements()
    assert set(mapping) == {zone_rule.rule_id, dev_rule.rule_id}
    assert ips["192.168.10.0/24"] == [mapping[zone_rule.rule_id]]
    assert ips["192.168.10.5"] == [mapping[dev_rule.rule_id]]


async def test_tag_requirements_flat_mode(cond_env, monkeypatch):
    monkeypatch.setattr(
        cm.ConditionalBlockManager, "_is_flat_mode", staticmethod(lambda: True)
    )
    cond_env.zm.zones = [_zone("trusted", start="192.168.1.100", end="192.168.1.103")]
    rule = await _store_rule(
        cond_env.db, _rule(mode=ConditionalRuleMode.ALWAYS, zone_ids=["trusted"])
    )
    mapping, ips = await cond_env.mgr.get_tag_requirements()
    assert ips == {"192.168.1.100/30": [mapping[rule.rule_id]]}
    cond_env.zm.zones = [_zone("trusted")]
    with pytest.raises(ValueError, match="flat mode"):
        await cond_env.mgr.get_tag_requirements()


@pytest.mark.parametrize("apply_ok", [True, False])
async def test_sync_tags_uses_category_transaction(cond_env, monkeypatch, apply_ok):
    catmod = importlib.import_module("api.network.dns_filter.category_manager")
    rule = await _store_rule(cond_env.db, _rule(zone_ids=["trusted"]))

    async def apply(*, load_conditional_tags):
        tags, addresses = await load_conditional_tags()
        tag = cm.ConditionalBlockManager._get_conditional_tag(rule.rule_id)
        assert tags == {rule.rule_id: tag}
        assert addresses == {"192.168.10.5": [tag]}
        return apply_ok, "applied" if apply_ok else "storage unavailable"

    fake_cat = SimpleNamespace(_trigger_reapply=AsyncMock(side_effect=apply))
    monkeypatch.setattr(catmod, "category_manager", fake_cat)
    cond_env.zm.zones = [_zone("trusted")]

    assert await cond_env.mgr.get_tag_requirements() == ({}, {})
    act = await _store_act(cond_env.db, rule)
    await cond_env.db.delete(f"{cm.CONDITIONAL_ACTIVATION_PREFIX}{act.activation_id}")
    assert await cond_env.mgr._sync_tags_config_locked(pending=act) is apply_ok
    fake_cat._trigger_reapply.assert_awaited_once()


async def test_tag_requirements_reads_primary_before_manager_initialization(cond_env):
    rule = await _store_rule(cond_env.db, _rule(zone_ids=["trusted"]))
    await _store_act(cond_env.db, rule)
    manager = cond_env.mgr
    manager._initialized = False

    tags, addresses = await manager.get_tag_requirements()

    assert addresses == {"192.168.10.5": [tags[rule.rule_id]]}
    cond_env.db.redis_ok = False
    with pytest.raises(RuntimeError, match="Redis scan unavailable"):
        await manager.get_tag_requirements()


async def test_sync_tags_failure_does_not_retry_with_partial_config(
    cond_env, monkeypatch
):
    catmod = importlib.import_module("api.network.dns_filter.category_manager")
    trigger = AsyncMock(side_effect=RuntimeError("zone store unavailable"))
    monkeypatch.setattr(
        catmod, "category_manager", SimpleNamespace(_trigger_reapply=trigger)
    )

    assert not await cond_env.mgr._sync_tags_config()
    trigger.assert_awaited_once()
    cond_env.mgr._read_only = True
    assert not await cond_env.mgr._sync_tags_config()
    trigger.assert_awaited_once()


async def test_compute_source_cidrs_are_the_subject_addresses(cond_env):
    rule = _rule(zone_ids=["trusted"])
    cidrs = cond_env.mgr._compute_source_cidrs
    act = await _store_act(
        cond_env.db, rule, source_addresses=["192.168.10.5", "fd00::5"]
    )
    assert cidrs(act) == (["192.168.10.5/32"], ["fd00::5/128"])
    assert cidrs(await _store_act(cond_env.db, rule)) == (["192.168.10.5/32"], [])


async def test_zone_cidrs_vlan_and_flat(cond_env, monkeypatch):
    cond_env.zm.zones = [_zone("trusted", v6="fd00:1::/64")]
    zones = cond_env.mgr._zone_cidrs
    assert await zones([]) == []
    assert "192.168.10.0/24" in await zones(["trusted", "unknown"])
    monkeypatch.setattr(
        cm.ConditionalBlockManager, "_is_flat_mode", staticmethod(lambda: True)
    )
    cond_env.zm.zones = [
        _zone("trusted", start="192.168.1.100", end="192.168.1.101"),
        _zone("bad", start="nope", end="nope"),
        _zone("none"),
    ]
    assert await zones(["trusted", "bad", "none"]) == ["192.168.1.100/31"]
    with pytest.raises(ValueError):
        await zones(["bad"], strict=True)


def test_is_usable_fallback_source(monkeypatch):
    f = cm.ConditionalBlockManager._is_usable_fallback_source
    assert f(None) is False
    assert f("manual") is False
    assert f("garbage") is False
    assert f("0.0.0.0") is False
    assert f("::1") is False
    from api.core import config as cfg

    monkeypatch.setattr(
        cfg,
        "get_config",
        lambda: SimpleNamespace(network=SimpleNamespace(ROUTER_IP="192.168.10.1")),
    )
    assert f("192.168.10.1") is False
    assert f("192.168.10.2") is True

    def _boom():
        raise RuntimeError("no config")

    monkeypatch.setattr(cfg, "get_config", _boom)
    assert f("192.168.10.1") is True


def test_is_flat_mode_resolution(monkeypatch, tmp_path):
    import api.network.firewall as fw

    flat = _ORIG_IS_FLAT.__func__
    monkeypatch.setitem(SYSTEM_CONFIG, "NETWORK_MODE", "flat")
    assert flat() is True
    monkeypatch.setitem(SYSTEM_CONFIG, "NETWORK_MODE", "vlan")
    assert flat() is False
    monkeypatch.setitem(SYSTEM_CONFIG, "NETWORK_MODE", "auto")
    monkeypatch.setattr(fw, "read_persisted_topology_verdict", lambda: "flat")
    assert flat() is True
    monkeypatch.setattr(fw, "read_persisted_topology_verdict", lambda: None)
    monkeypatch.setattr(cm.os.path, "exists", lambda p: p == "/sys/class/net/br-lan")
    assert flat() is True


async def test_purge_stale_handles_scan_error(cond_env, monkeypatch):
    monkeypatch.setattr(cm, "scan_and_load", AsyncMock(side_effect=RuntimeError("x")))
    assert await cond_env.mgr._purge_stale_default_activations() == 0


async def test_dnsmasq_logs_queries(monkeypatch, tmp_path):
    monkeypatch.setattr(cm, "Path", _path_mapper(tmp_path))
    assert await cm.ConditionalBlockManager._dnsmasq_logs_queries() is False
    conf = tmp_path / "etc" / "dnsmasq.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text("# log-queries\nport=53\n")
    assert await cm.ConditionalBlockManager._dnsmasq_logs_queries() is False
    conf.write_text("log-queries=extra\n")
    assert await cm.ConditionalBlockManager._dnsmasq_logs_queries() is True


async def test_unbound_logs_queries_and_log_path(monkeypatch, tmp_path):
    monkeypatch.setattr(cm, "Path", _path_mapper(tmp_path))
    fn = _ORIG_UNBOUND_LOGS_QUERIES.__func__
    assert await fn() is False
    conf = tmp_path / "etc" / "unbound" / "unbound.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text("server:\n    log-queries: yes # on\n")
    assert await fn() is True
    monkeypatch.setitem(SYSTEM_CONFIG, "DNS_QUERY_LOG_PATH", "/var/log/dnsmasq.log")
    assert _ORIG_QUERY_LOG_IS_UNBOUND.__func__() is False


async def test_ensure_log_queries_dnsmasq_paths(cond_env, monkeypatch, tmp_path):
    mgr = cond_env.mgr
    monkeypatch.setattr(
        cm.ConditionalBlockManager, "_query_log_is_unbound", staticmethod(lambda: False)
    )
    monkeypatch.setattr(cm, "Path", _path_mapper(tmp_path))
    assert await mgr._ensure_log_queries_enabled() is False
    conf = tmp_path / "etc" / "dnsmasq.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text("log-queries\n")
    assert await mgr._ensure_log_queries_enabled() is True
    conf.write_text("port=53\n#log-queries=extra\n")
    log = tmp_path / "var" / "log" / "dnsmasq.log"
    log.parent.mkdir(parents=True)
    log.write_text("")
    assert await mgr._ensure_log_queries_enabled() is True
    assert "\nlog-queries=extra" in conf.read_text()
    cond_env.zm._dhcp_svc.restart_dnsmasq.assert_awaited()
    assert "dns_log_queries_enabled" in cond_env.audit.types()
    conf.write_text("port=53\n")
    cond_env.zm._dhcp_svc.restart_dnsmasq = AsyncMock(return_value=False)
    assert await mgr._ensure_log_queries_enabled() is True
    assert conf.read_text().endswith("log-queries\n")
    conf.write_text("port=53\n")
    cond_env.zm._dhcp_svc.restart_dnsmasq = AsyncMock(side_effect=RuntimeError("x"))
    assert await mgr._ensure_log_queries_enabled() is True
    mgr._read_only = True
    assert await mgr._ensure_log_queries_enabled() is False


async def test_ensure_log_queries_write_failure(cond_env, monkeypatch, tmp_path):
    monkeypatch.setattr(
        cm.ConditionalBlockManager, "_query_log_is_unbound", staticmethod(lambda: False)
    )
    monkeypatch.setattr(cm, "Path", _path_mapper(tmp_path))
    conf = tmp_path / "etc" / "dnsmasq.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text("port=53\n")
    monkeypatch.setattr(cm, "_atomic_write", AsyncMock(side_effect=OSError("ro")))
    assert await cond_env.mgr._ensure_log_queries_enabled() is False


async def test_safe_reload_unbound_paths(fake_db, monkeypatch):  # noqa: F811
    from api.network.dns_filter import unbound_utils

    ucg = importlib.import_module("api.network.dns_filter.unbound_config_generator")

    audit = SimpleNamespace(log_security_event=AsyncMock())
    monkeypatch.setattr(cm, "audit_logger", audit)
    monkeypatch.setattr(cm, "IS_DEVELOPMENT", False)
    mgr = cm.ConditionalBlockManager()
    monkeypatch.setattr(unbound_utils, "reload_needed", AsyncMock(return_value=False))
    assert await mgr._safe_reload_unbound() is True

    monkeypatch.setattr(unbound_utils, "reload_needed", AsyncMock(side_effect=OSError))
    gen = SimpleNamespace(check_config=AsyncMock(return_value=(False, "bad zone")))
    monkeypatch.setattr(ucg, "unbound_config_generator", gen)
    assert await mgr._safe_reload_unbound() is False
    assert audit.log_security_event.await_args.kwargs["event_type"] == (
        "dns_rpz_apply_failed"
    )
    audit.log_security_event.side_effect = RuntimeError("sink")
    assert await mgr._safe_reload_unbound() is False

    gen.check_config = AsyncMock(side_effect=RuntimeError("no checkconf"))
    reload = AsyncMock(return_value=True)
    monkeypatch.setattr(cm, "reload_unbound", reload)
    assert await mgr._safe_reload_unbound() is True
    reload.assert_awaited_once()
    mgr._read_only = True
    assert await mgr._safe_reload_unbound() is False


async def test_regenerate_config_variants(cond_env, monkeypatch):
    from api.network.dns_filter import unbound_utils

    db = cond_env.db
    mgr = cond_env.mgr
    rule = await _store_rule(db, _rule(zone_ids=["trusted"], name="Line\nbreak"))
    act = await _store_act(db, rule)
    unsafe = await _store_act(db, rule, zone='bad"zone')
    (cond_env.rpz_dir / f"conditional_{rule.rule_id}_trusted.rpz").write_text("x")
    cond_env.sync.return_value = True
    assert await mgr._regenerate_conditional_config() is True
    content = cond_env.conf.read_text()
    assert "# Triggered: Line break (zone: trusted)" in content
    assert "gadnet-conditional-trusted" in content
    assert unsafe.zone_id not in content
    cond_env.zm._dhcp_svc.restart_dnsmasq.assert_awaited()
    cond_env.sync.return_value = False
    assert await mgr._regenerate_conditional_config() is False
    await db.delete(f"{cm.CONDITIONAL_ACTIVATION_PREFIX}{act.activation_id}")
    with monkeypatch.context() as failed_write:
        failed_write.setattr(cm, "_atomic_write", AsyncMock(side_effect=OSError("ro")))
        with pytest.raises(OSError, match="ro"):
            await mgr._regenerate_conditional_config(require_valid=True)
    assert cond_env.conf.read_text() == content

    monkeypatch.setattr(
        unbound_utils, "validate_unbound_config", AsyncMock(return_value=(False, "e"))
    )
    assert await mgr._regenerate_conditional_config() is True
    assert cond_env.conf.read_text() == content
    assert await mgr._regenerate_conditional_config(current_activation=act) is False
    monkeypatch.setattr(cm, "sync_dnsmasq_ipsets", AsyncMock(side_effect=OSError))
    assert await mgr._regenerate_conditional_config() is True


async def test_regenerate_invalid_without_backup_empties(cond_env, monkeypatch):
    from api.network.dns_filter import unbound_utils

    monkeypatch.setattr(
        unbound_utils, "validate_unbound_config", AsyncMock(return_value=(False, "e"))
    )
    cond_env.zm._dhcp_svc.restart_dnsmasq = AsyncMock(side_effect=RuntimeError)
    cond_env.sync.return_value = True
    assert await cond_env.mgr._regenerate_conditional_config() is True
    assert cond_env.conf.read_text() == ""


async def test_regenerate_preserves_scope_from_batch_and_omits_missing_rule(cond_env):
    mgr = cond_env.mgr
    db = cond_env.db
    rule = await _store_rule(db, _rule(zone_ids=["trusted"]))
    await _store_act(db, rule)
    name = f"conditional_{rule.rule_id}_trusted.rpz"
    (cond_env.rpz_dir / name).write_text("test zone")
    mgr.get_rule = AsyncMock(return_value=None)

    assert await mgr._regenerate_conditional_config() is True
    scoped = cond_env.conf.read_text()
    assert f'    name: "{name}"' in scoped
    assert f'    tags: "{mgr._get_conditional_tag(rule.rule_id)}"' in scoped
    mgr.get_rule.assert_not_awaited()

    db.redis_ok = False
    assert await mgr._regenerate_conditional_config() is True
    assert cond_env.conf.read_text() == scoped
    db.redis_ok = True
    await db.delete(f"{cm.CONDITIONAL_RULE_PREFIX}{rule.rule_id}")

    assert await mgr._regenerate_conditional_config() is True
    assert name not in cond_env.conf.read_text()


async def test_always_rule_schedule_and_errors(cond_env):
    from api.auth.models import WeeklySchedule

    mgr = cond_env.mgr
    rule = _rule(mode=ConditionalRuleMode.ALWAYS, schedule=WeeklySchedule())
    await mgr._apply_always_rule(rule)
    assert mgr._rpz_generator.removed == [f"conditional_always_{rule.rule_id}"]
    mgr._rpz_generator.fail = True
    await mgr._apply_always_rule(_rule())
    assert mgr._rpz_generator.generated == []
    mgr._rpz_generator.generate_zone_rpz = AsyncMock(return_value=None)
    with pytest.raises(RuntimeError, match="RPZ change was not confirmed"):
        await mgr._apply_always_rule(_rule(), require_applied=True)
    mgr._rpz_generator.remove_zone_rpz = AsyncMock(side_effect=RuntimeError)
    await mgr._remove_always_rpz("r")
    mgr._rpz_generator.remove_zone_rpz.assert_awaited_once_with("conditional_always_r")
    act = ConditionalActivation(
        rule_id="r",
        rule_name="r",
        zone_id="z",
        source_ip="manual",
        trigger_domain="t",
        expires_at=datetime.now(UTC),
    )
    assert await mgr._remove_conditional_rpz(act) is False
    mgr.get_rules = AsyncMock(side_effect=RuntimeError)
    await mgr._apply_always_rules()
    mgr._read_only = True
    await mgr._apply_always_rule(rule)
    await mgr._remove_always_rpz("r")


async def test_get_health_reports_issues(cond_env, monkeypatch, tmp_path):
    from api.infrastructure.system import subprocess_manager

    dqm = importlib.import_module("api.network.dns_filter.dns_query_monitor")

    log = tmp_path / "unbound.log"
    monkeypatch.setitem(SYSTEM_CONFIG, "DNS_QUERY_LOG_PATH", str(log))
    monkeypatch.setattr(
        dqm.DNSQueryMonitor, "is_running_anywhere", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(
        subprocess_manager,
        "run_command_with_timeout",
        AsyncMock(side_effect=RuntimeError("no doas")),
    )
    monkeypatch.setattr(
        cm.ConditionalBlockManager,
        "_unbound_logs_queries",
        staticmethod(AsyncMock(return_value=False)),
    )
    monkeypatch.setattr(cm, "DEFAULT_RPZ_DIR", str(tmp_path / "missing"))
    health = await cond_env.mgr.get_health()
    assert health["healthy"] is False
    assert health["checks"]["log_file_exists"] is False
    assert health["checks"]["log_readable"] is False
    assert health["checks"]["unbound_running"] is False
    assert len(health["issues"]) == 5
    assert any("Verify logging in Unbound" in issue for issue in health["issues"])

    (tmp_path / "missing").write_text("not an RPZ directory")

    log.write_text("unrelated banner\n")
    health = await cond_env.mgr.get_health()
    assert health["checks"]["log_format_matches"] is False
    assert health["checks"]["log_readable"] is True
    assert health["checks"]["rpz_dir_exists"] is False
    assert not any("format" in i for i in health["issues"])

    log.write_text("Oct 1 dnsmasq[1]: query[XYZ] weird line\n")
    health = await cond_env.mgr.get_health()
    assert any("did not match supported query formats" in i for i in health["issues"])
    assert not any("weird line" in i for i in health["issues"])


def test_query_log_health_bounds_sample_and_handles_invalid_unbound_lines(tmp_path):
    log = tmp_path / "unbound.log"
    prefix = b"Oct 1 unbound[12:0] info: 192.168.1.5 example.com. A IN\n"
    log.write_bytes(prefix + b"startup message\n" * 4096)
    checks, issue = cm.ConditionalBlockManager._query_log_health(log, True)
    assert checks["log_readable"] is True
    assert checks["log_format_matches"] is False
    assert issue is None

    with log.open("ab") as handle:
        handle.write(
            b"unbound[12:0] info: 192.168.1.5 browsing.example. UNKNOWN IN\xff\n"
        )
        handle.write(b"unbound[12:0] info: 192.168.1.5 browsing.example. UNKNOWN IN\n")
    checks, issue = cm.ConditionalBlockManager._query_log_health(log, True)
    assert checks["log_readable"] is True
    assert checks["log_format_matches"] is False
    assert issue is not None and "supported query formats" in issue
    assert "192.168.1.5" not in issue and "browsing.example" not in issue


async def test_get_health_all_good(cond_env, monkeypatch, tmp_path):
    from api.infrastructure.system import subprocess_manager

    dqm = importlib.import_module("api.network.dns_filter.dns_query_monitor")

    log = tmp_path / "unbound.log"
    log.write_text("Oct 1 unbound[12:0] info: 192.168.1.5 example.com. A IN\n")
    monkeypatch.setitem(SYSTEM_CONFIG, "DNS_QUERY_LOG_PATH", str(log))
    monkeypatch.setattr(
        dqm.DNSQueryMonitor, "is_running_anywhere", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(
        subprocess_manager,
        "run_command_with_timeout",
        AsyncMock(return_value=(0, "ok", "")),
    )
    health = await cond_env.mgr.get_health()
    assert health == {
        "healthy": True,
        "checks": {
            "log_file_exists": True,
            "log_readable": True,
            "log_format_matches": True,
            "log_queries_enabled": True,
            "rpz_dir_exists": True,
            "monitor_running": True,
            "unbound_running": True,
        },
        "issues": [],
    }


async def test_get_health_unreadable_log(cond_env, monkeypatch, tmp_path):
    import builtins

    from api.infrastructure.system import subprocess_manager

    dqm = importlib.import_module("api.network.dns_filter.dns_query_monitor")

    log = tmp_path / "unbound.log"
    log.write_text("x\n")
    monkeypatch.setitem(SYSTEM_CONFIG, "DNS_QUERY_LOG_PATH", str(log))
    monkeypatch.setattr(
        dqm.DNSQueryMonitor, "is_running_anywhere", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(
        subprocess_manager,
        "run_command_with_timeout",
        AsyncMock(return_value=(1, "", "")),
    )
    real_open = builtins.open
    errors = [PermissionError("denied")]

    def _open(path, *a, **k):
        if str(path) == str(log) and errors:
            raise errors.pop()
        return real_open(path, *a, **k)

    monkeypatch.setattr(builtins, "open", _open)
    health = await cond_env.mgr.get_health()
    assert health["checks"]["log_readable"] is False
    assert any("not readable" in i for i in health["issues"])
    errors.append(OSError("vanished"))
    health = await cond_env.mgr.get_health()
    assert health["checks"]["log_readable"] is False
    assert any("could not be read (vanished)" in i for i in health["issues"])


async def test_reconcile_expires_and_reaps(cond_env):
    db = cond_env.db
    rule = await _store_rule(db, _rule())
    overdue = await _store_act(db, rule, delta=-5)
    live = await _store_act(db, rule, zone="guest", delta=5)
    prefix_b, prefix_p = "GADNET_COND_BLOCK_", "GADNET_RD_BLOCK_"
    cond_env.l3.list_installed_chains.return_value = {
        cm.build_chain_name(prefix_b, live.activation_id),
        cm.build_chain_name(prefix_b, "orphan"),
        cm.build_chain_name(prefix_p, "orphan"),
    }
    cond_env.mgr._sync_tags_config_locked = AsyncMock(return_value=True)
    stats = await cond_env.mgr.reconcile_enforcement_state()
    assert stats == {"expired": 1, "orphans_removed": 2}
    assert f"{cm.CONDITIONAL_ACTIVATION_PREFIX}{overdue.activation_id}" not in db.store
    assert "dns_conditional_reconciled" in cond_env.audit.types()


async def test_reconcile_loop_and_start(cond_env, monkeypatch):
    mgr = cond_env.mgr
    calls = []

    async def _rec():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("first fails")
        raise asyncio.CancelledError

    mgr.reconcile_enforcement_state = _rec
    await mgr._reconcile_loop(0)
    assert len(calls) == 2

    monkeypatch.setitem(SYSTEM_CONFIG, "DNS_COND_RECONCILE_INTERVAL_SEC", "0")
    mgr.start_reconciler()
    assert mgr._reconcile_task is None
    monkeypatch.setitem(SYSTEM_CONFIG, "DNS_COND_RECONCILE_INTERVAL_SEC", "3600")
    mgr.reconcile_enforcement_state = AsyncMock(return_value={})
    mgr.start_reconciler()
    task = mgr._reconcile_task
    assert task is not None
    mgr.start_reconciler()
    assert mgr._reconcile_task is task
    await asyncio.sleep(0)
    await mgr.cleanup_timers()
    assert mgr._reconcile_task is None
    await asyncio.sleep(0)
    assert task.cancelled() or task.done()


async def test_renew_on_traffic(cond_env, monkeypatch):
    db = cond_env.db
    mgr = cond_env.mgr
    rule = await _store_rule(db, _rule())
    act = await _store_act(db, rule)
    cond_env.l3.get_ipset_members.side_effect = lambda name: ["203.0.113.5"]
    monkeypatch.setitem(SYSTEM_CONFIG, "DNS_COND_RENEW_ON_TRAFFIC", "false")
    assert await mgr._renew_on_traffic(act.activation_id) is False
    monkeypatch.setitem(SYSTEM_CONFIG, "DNS_COND_RENEW_ON_TRAFFIC", "true")
    assert await mgr._renew_on_traffic("missing") is False
    assert await mgr._renew_on_traffic(act.activation_id) is False
    cond_env.l3.has_recent_flow.return_value = True
    assert await mgr._renew_on_traffic(act.activation_id) is True
    cond_env.l3.has_recent_flow.assert_awaited_with(
        "192.168.10.5", ["203.0.113.5", "203.0.113.5"], rule.timeout_minutes * 60
    )
    old = await _store_act(
        db, rule, zone="old", activated_at=datetime.now(UTC) - timedelta(days=1)
    )
    assert await mgr._renew_on_traffic(old.activation_id) is False
    always = await _store_rule(db, _rule(name="A", mode=ConditionalRuleMode.ALWAYS))
    a2 = await _store_act(db, always, zone="a")
    assert await mgr._renew_on_traffic(a2.activation_id) is False
    for t in mgr._active_timers.values():
        t.cancel()


async def test_schedule_timeout_handler_deactivates(cond_env):
    mgr = cond_env.mgr
    mgr._renew_on_traffic = AsyncMock(return_value=False)
    mgr.deactivate = AsyncMock(return_value=True)
    cm.ConditionalBlockManager._schedule_timeout(mgr, "a1", 0)
    await mgr._active_timers["a1"]
    mgr.deactivate.assert_awaited_once_with("a1")
    mgr._renew_on_traffic = AsyncMock(return_value=True)
    cm.ConditionalBlockManager._schedule_timeout(mgr, "a2", 0)
    await mgr._active_timers["a2"]
    assert mgr.deactivate.await_count == 1
    mgr._renew_on_traffic = AsyncMock(side_effect=RuntimeError("x"))
    cm.ConditionalBlockManager._schedule_timeout(mgr, "a3", 0)
    await mgr._active_timers["a3"]
    cm.ConditionalBlockManager._schedule_timeout(mgr, "a4", 3600)
    await mgr.cleanup_timers()
    assert mgr._active_timers == {}


async def test_status_enum_disabled_activation_not_active(cond_env):
    rule = await _store_rule(cond_env.db, _rule())
    await _store_act(cond_env.db, rule, status=ConditionalRuleStatus.EXPIRED)
    stats = await cond_env.mgr.get_statistics()
    assert stats["active_activations"] == 0
    assert stats["total_activations_24h"] == 1
