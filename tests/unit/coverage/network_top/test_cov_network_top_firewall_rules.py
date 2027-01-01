from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.network import firewall as fwmod
from api.network.firewall import (
    FirewallAction,
    FirewallChain,
    FirewallManager,
    FirewallRule,
    ZoneConfig,
)

MAC = "aa:bb:cc:dd:ee:01"


def _zones():
    return {
        "trusted": ZoneConfig(
            zone_name="trusted", interface="br-trusted", subnet="192.168.2.0/24"
        ),
        "guest": ZoneConfig(
            zone_name="guest",
            interface="br-guest",
            subnet="192.168.3.0/24",
            internet_access=False,
        ),
        "iot": ZoneConfig(zone_name="iot", interface="bad;iface", subnet="10.0.0.0/24"),
        "admin": ZoneConfig(
            zone_name="admin", interface="br-admin", subnet="192.168.5.0/24"
        ),
    }


@pytest.fixture
def fm(monkeypatch):
    monkeypatch.setattr(FirewallManager, "enabled", property(lambda self: True))
    mgr = FirewallManager()
    mgr.zones = _zones()
    return mgr


@pytest.fixture
def audit(monkeypatch):
    mock = AsyncMock()
    monkeypatch.setattr(fwmod.audit_logger, "log_security_event", mock)
    return mock


def _rule(rule_id="r1", **kw):
    base = {
        "rule_id": rule_id,
        "chain": FirewallChain.FORWARD,
        "action": FirewallAction.ACCEPT,
        "created_at": datetime.now(UTC),
        "created_by": "test",
    }
    base.update(kw)
    return FirewallRule(**base)


class TestAddIpBasedRule:
    async def test_disabled_is_noop(self, monkeypatch):
        monkeypatch.setattr(FirewallManager, "enabled", property(lambda s: False))
        assert await FirewallManager().add_ip_based_rule("192.168.1.5", "admin")

    async def test_validation_failures(self, fm, fake_db):
        assert await fm.add_ip_based_rule("nope", "admin") is False
        assert await fm.add_ip_based_rule("192.168.1.5", "mars") is False
        assert fake_db.store == {}

    async def test_apply_failure(self, fm, fake_db, monkeypatch):
        monkeypatch.setattr(fm, "_apply_rule", AsyncMock(return_value=False))
        assert await fm.add_ip_based_rule("192.168.1.5", "admin") is False
        assert fake_db.store == {}

    async def test_success_stores_and_supersedes(self, fm, fake_db, audit, monkeypatch):
        apply = AsyncMock(return_value=True)
        monkeypatch.setattr(fm, "_apply_rule", apply)
        supersede = AsyncMock()
        monkeypatch.setattr(fm, "_supersede_by_reference", supersede)
        ok = await fm.add_ip_based_rule(
            "192.168.1.5",
            "admin",
            reference_id="cert:ab-cd",
            duration_hours=2,
            source_mac=MAC,
        )
        assert ok is True
        rule = apply.await_args.args[0]
        assert rule.source_mac == MAC
        assert rule.temporary is True
        assert rule.rule_id.startswith("ip_192_168_1_5_admin_cert_ab_cd_")
        assert f"firewall_rule:{rule.rule_id}" in fake_db.store
        supersede.assert_awaited_once_with("cert:ab-cd", rule.rule_id)
        details = audit.await_args.kwargs["details"]
        assert details["zone"] == "admin"
        assert details["expires_at"] is not None


class TestRemoveDeviceRule:
    async def test_removes_matching_records(self, fm, fake_db, audit, monkeypatch):
        keep = _rule("keep", source_mac="11:22:33:44:55:66")
        mine = _rule("mine", source_mac=MAC, interface_out="br-trusted")
        stuck = _rule("stuck", source_mac=MAC, interface_out="br-trusted")
        for r in (keep, mine, stuck):
            fake_db.store[f"firewall_rule:{r.rule_id}"] = r.model_dump()
        fake_db.store["firewall_rule:none"] = None

        async def remove(rule):
            return rule.rule_id != "stuck"

        monkeypatch.setattr(fm, "_remove_rule_locked", remove)
        assert await fm.remove_device_rule(MAC, "trusted") is False
        assert "firewall_rule:mine" not in fake_db.store
        assert "firewall_rule:stuck" in fake_db.store
        assert "firewall_rule:keep" in fake_db.store
        assert audit.await_args.kwargs["details"]["removed_count"] == 1

    async def test_disabled_and_error(self, fm, fake_db, monkeypatch):
        fake_db.fail.add("get")
        fake_db.store["firewall_rule:x"] = {}
        assert await fm.remove_device_rule(MAC) is False
        monkeypatch.setattr(FirewallManager, "enabled", property(lambda s: False))
        assert await fm.remove_device_rule(MAC) is True

    async def test_remove_from_all_zones(self, fm, monkeypatch):
        from api.core import config

        configured = MagicMock()
        configured.network.allowed_zones.return_value = ["custom", "guest"]
        monkeypatch.setattr(config, "get_config", lambda: configured)
        remove = AsyncMock(return_value=True)
        monkeypatch.setattr(fm, "remove_device_rule", remove)
        assert await fm.remove_device_from_all_zones(MAC) is True
        assert [c.args[1] for c in remove.await_args_list] == [
            "admin",
            "custom",
            "dmz",
            "guest",
            "infrastructure",
            "iot",
            "isolation",
            "management",
            "quarantine",
            "trusted",
        ]
        assert await fm.remove_device_from_all_zones("bogus") is False
        remove.side_effect = RuntimeError("x")
        assert await fm.remove_device_from_all_zones(MAC) is False


class TestAddDeviceToZone:
    async def test_paths(self, fm, monkeypatch):
        import api.infrastructure.system.lbu_debounce as lbu

        commit = MagicMock()
        monkeypatch.setattr(lbu, "schedule_lbu_commit_debounced", commit)
        monkeypatch.setattr(
            fm, "remove_device_from_all_zones", AsyncMock(return_value=True)
        )
        add = AsyncMock(return_value="rule-1")
        monkeypatch.setattr(fm, "add_device_rule", add)
        assert await fm.add_device_to_zone("bad", "trusted") is False
        assert await fm.add_device_to_zone(MAC, "mars") is False
        assert await fm.add_device_to_zone(MAC, "isolation") is True
        assert add.await_args.kwargs["action"] == FirewallAction.DROP
        commit.assert_called_once_with("device zone change")
        assert await fm.add_device_to_zone(MAC, "trusted", temporary=True) is True
        assert add.await_args.kwargs["action"] == FirewallAction.ACCEPT
        assert add.await_args.kwargs["duration_hours"] == 24
        assert commit.call_count == 1
        add.return_value = "error:nope"
        assert await fm.add_device_to_zone(MAC, "trusted") is False
        add.side_effect = RuntimeError("x")
        assert await fm.add_device_to_zone(MAC, "trusted") is False


class TestActiveAndExpired:
    async def test_get_active_rules_skips_expired(self, fm, fake_db):
        live = _rule("live")
        old = _rule("old", expires_at=datetime.now(UTC) - timedelta(minutes=1))
        fake_db.store["firewall_rule:live"] = live.model_dump()
        fake_db.store["firewall_rule:old"] = old.model_dump()
        fake_db.store["firewall_rule:gone"] = None
        rules = await fm.get_active_rules()
        assert [r.rule_id for r in rules] == ["live"]

    async def test_get_active_rules_empty_and_error(self, fm, fake_db):
        assert await fm.get_active_rules() == []
        fake_db.store["firewall_rule:x"] = {"broken": True}
        assert await fm.get_active_rules() == []

    async def test_cleanup_expired(self, fm, fake_db, monkeypatch):
        past = datetime.now(UTC) - timedelta(minutes=1)
        for rid in ("a", "b"):
            fake_db.store[f"firewall_rule:{rid}"] = _rule(
                rid, expires_at=past
            ).model_dump()
        fake_db.store["firewall_rule:c"] = _rule("c").model_dump()
        fm._rule_locks = {"a": object(), "zzz": object()}
        monkeypatch.setattr(
            fm, "_remove_rule", AsyncMock(side_effect=lambda r: r.rule_id == "a")
        )
        await fm.cleanup_expired_rules()
        assert "firewall_rule:a" not in fake_db.store
        assert "firewall_rule:b" in fake_db.store
        assert set(fm._rule_locks) == {"a"}

    async def test_cleanup_error_logged(self, fm, fake_db):
        fake_db.fail.add("get")
        fake_db.store["firewall_rule:a"] = {}
        await fm.cleanup_expired_rules()
        assert "firewall_rule:a" in fake_db.store


class TestDdosRestoreStats:

    async def test_ddos_nft_branch(self, fm, monkeypatch):

        nft = AsyncMock(return_value=True)
        config = MagicMock(
            side_effect=AssertionError("iptables config read in nft mode")
        )
        monkeypatch.setattr(fwmod, "_get_system_value", config)
        monkeypatch.setattr(fm, "_nft_add_ddos_protection", nft)
        assert await fm.add_ddos_protection() is True
        nft.assert_awaited_once()
        config.assert_not_called()

    async def test_restore_rules_nft(self, fm, monkeypatch):

        nft = AsyncMock(return_value=True)
        monkeypatch.setattr(fm, "_nft_restore_rules", nft)
        assert await fm.restore_rules("/x") is True
        nft.assert_awaited_once_with("/x")


class TestExecuteCommand:
    async def test_paths(self, fm, monkeypatch):
        from api.infrastructure.system.command_executor import CommandExecutor

        run = AsyncMock(
            return_value=SimpleNamespace(return_code=3, stdout="o", stderr="e")
        )
        monkeypatch.setattr(CommandExecutor, "execute_validated_command", run)
        res = await fm._execute_command(["iptables", "-L"])
        assert (res.returncode, res.stdout, res.stderr) == (3, "o", "e")
        assert run.await_args.kwargs["ignore_errors"] is False
        run.side_effect = RuntimeError("boom")
        res = await fm._execute_command(["iptables", "-L"], check=False)
        assert (res.returncode, res.stderr) == (1, "boom")
        with pytest.raises(RuntimeError):
            await fm._execute_command(["iptables", "-L"])


class TestZoneRules:

    async def test_resolve_doh_block_zones(self, fm, monkeypatch):
        from api.network.dns_filter import dns_filter_manager
        from api.network.zones.manager import zone_manager

        monkeypatch.setattr(
            dns_filter_manager,
            "get_settings",
            AsyncMock(
                return_value=SimpleNamespace(doh_block_zones=["guest", "x", "iot"])
            ),
        )
        monkeypatch.setattr(
            zone_manager,
            "zones",
            {
                "guest": SimpleNamespace(bridge_name="br-guest"),
                "iot": SimpleNamespace(),
            },
        )
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: False)
        zones, ifaces = await fm._resolve_doh_block_zones()
        assert zones == ["guest", "iot"]
        assert ifaces == [("guest", "br-guest"), ("iot", "br-iot")]
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: True)
        _, ifaces = await fm._resolve_doh_block_zones()
        assert ifaces == [("guest", "br-lan"), ("iot", "br-lan")]

    async def test_resolve_doh_block_zones_empty_and_error(self, fm, monkeypatch):
        from api.network.dns_filter import dns_filter_manager

        monkeypatch.setattr(
            dns_filter_manager,
            "get_settings",
            AsyncMock(return_value=SimpleNamespace(doh_block_zones=[])),
        )
        assert await fm._resolve_doh_block_zones() == ([], [])
        monkeypatch.setattr(
            dns_filter_manager, "get_settings", AsyncMock(side_effect=RuntimeError())
        )
        assert await fm._resolve_doh_block_zones() == ([], [])


class TestCertificateRules:
    async def test_remove_certificate_rules(self, fm, fake_db, monkeypatch):
        fake_db.store["firewall_cert_rules:S1"] = ["a", "b", "c"]
        monkeypatch.setattr(
            fm, "remove_rule_by_id", AsyncMock(side_effect=[True, False, True])
        )
        assert await fm.remove_certificate_rules("S1") == 2
        assert "firewall_cert_rules:S1" not in fake_db.store
        monkeypatch.setattr(
            fm, "remove_rule_by_id", AsyncMock(side_effect=RuntimeError())
        )
        fake_db.store["firewall_cert_rules:S1"] = ["a"]
        assert await fm.remove_certificate_rules("S1") == 0

    async def test_remove_certificate_rules_for_ip(self, fm, fake_db, monkeypatch):
        fake_db.store["firewall_cert_rules:S1"] = ["a", "b", "c", "d"]
        fake_db.store["firewall_rule:a"] = {"source_ip": "192.168.100.5"}
        fake_db.store["firewall_rule:b"] = {"source_ip": "192.168.1.5"}
        fake_db.store["firewall_rule:c"] = {"source_ip": "192.168.100.5"}
        remove = AsyncMock(side_effect=[True, False])
        monkeypatch.setattr(fm, "remove_rule_by_id", remove)
        assert await fm.remove_certificate_rules_for_ip("S1", "192.168.100.5") == 1
        assert fake_db.store["firewall_cert_rules:S1"] == ["b", "c"]
        fake_db.store["firewall_cert_rules:S2"] = ["a"]
        remove.side_effect = None
        remove.return_value = True
        assert await fm.remove_certificate_rules_for_ip("S2", "192.168.100.5") == 1
        assert "firewall_cert_rules:S2" not in fake_db.store
        fake_db.fail.add("get")
        assert await fm.remove_certificate_rules_for_ip("S2", "1.1.1.1") == 0

    async def test_compact_index(self, fm, fake_db):
        later = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
        fake_db.store["firewall_rule:a"] = {"expires_at": later}
        fake_db.store["firewall_rule:b"] = {"expires_at": "2099-01-01T00:00:00"}
        fake_db.store["firewall_cert_rules:S"] = ["a", "a", "b", "dead", 7, "drop"]
        fake_db.store["firewall_rule:drop"] = {}
        kept = await fm.compact_certificate_rule_index("S", drop={"drop"})
        assert kept == ["a", "b"]
        assert fake_db.store["firewall_cert_rules:S"] == ["a", "b"]
        assert fake_db.ttls["firewall_cert_rules:S"] > 3000
        fake_db.store["firewall_cert_rules:T"] = ["dead"]
        assert await fm.compact_certificate_rule_index("T") == []
        assert "firewall_cert_rules:T" not in fake_db.store
        fake_db.store["firewall_rule:p"] = {"expires_at": "garbage"}
        fake_db.store["firewall_cert_rules:U"] = ["p", "p"]
        assert await fm.compact_certificate_rule_index("U") == ["p"]
        assert "firewall_cert_rules:U" not in fake_db.ttls
        fake_db.fail.add("get")
        assert await fm.compact_certificate_rule_index("U") == []


@pytest.mark.parametrize("unconfirmed", [False, None, "error:refused"])
async def test_remove_device_rule_retains_unconfirmed_rules(
    fm, fake_db, audit, monkeypatch, unconfirmed
):
    rule = _rule("pending", source_mac=MAC)
    key = "firewall_rule:pending"
    fake_db.store[key] = rule.model_dump()
    remove = AsyncMock(return_value=unconfirmed)
    monkeypatch.setattr(fm, "_remove_rule_locked", remove)
    assert await fm.remove_device_rule(MAC) is False
    assert key in fake_db.store
    audit.assert_not_awaited()


async def test_remove_device_rule_retains_unconfirmed_record_cleanup(
    fm, fake_db, audit, monkeypatch
):
    key = "firewall_rule:pending"
    fake_db.store[key] = _rule("pending", source_mac=MAC).model_dump()
    monkeypatch.setattr(fm, "_remove_rule_locked", AsyncMock(return_value=True))
    monkeypatch.setattr(fake_db, "delete", AsyncMock(return_value=False))
    assert await fm.remove_device_rule(MAC) is False
    assert key in fake_db.store
    audit.assert_not_awaited()


async def test_remove_device_rule_with_no_matching_rules_is_idempotent(
    fm, fake_db, audit
):
    fake_db.store["firewall_rule:other"] = _rule(
        "other", source_mac="11:22:33:44:55:66"
    ).model_dump()
    assert await fm.remove_device_rule(MAC) is True
    assert "firewall_rule:other" in fake_db.store
    audit.assert_not_awaited()


@pytest.mark.parametrize("unconfirmed", [False, None, "error:pending"])
async def test_remove_all_zones_reports_unconfirmed_zone_and_continues(
    fm, monkeypatch, unconfirmed
):
    async def remove(mac, zone):
        return unconfirmed if zone == "guest" else True

    call = AsyncMock(side_effect=remove)
    monkeypatch.setattr(fm, "remove_device_rule", call)
    assert await fm.remove_device_from_all_zones(MAC) is False
    assert "trusted" in [item.args[1] for item in call.await_args_list]


async def test_remove_all_zones_continues_after_zone_exception(fm, monkeypatch):
    async def remove(mac, zone):
        if zone == "guest":
            raise RuntimeError("zone backend failed")
        return True

    call = AsyncMock(side_effect=remove)
    monkeypatch.setattr(fm, "remove_device_rule", call)
    assert await fm.remove_device_from_all_zones(MAC) is False
    assert "trusted" in [item.args[1] for item in call.await_args_list]


async def test_remove_all_zones_config_failure_is_not_complete(fm, monkeypatch):
    from api.core import config

    configured = MagicMock()
    configured.network.allowed_zones.side_effect = RuntimeError("config unavailable")
    monkeypatch.setattr(config, "get_config", lambda: configured)
    remove = AsyncMock(return_value=True)
    monkeypatch.setattr(fm, "remove_device_rule", remove)
    assert await fm.remove_device_from_all_zones(MAC) is False
    assert len(remove.await_args_list) == 9


@pytest.mark.parametrize("unconfirmed", [False, None, "error:pending"])
async def test_add_to_zone_stops_before_rule_and_persistence_on_unconfirmed_cleanup(
    fm, monkeypatch, unconfirmed
):
    import api.infrastructure.system.lbu_debounce as lbu

    monkeypatch.setattr(
        fm, "remove_device_from_all_zones", AsyncMock(return_value=unconfirmed)
    )
    add = AsyncMock(return_value="rule-new")
    persist = MagicMock()
    monkeypatch.setattr(fm, "add_device_rule", add)
    monkeypatch.setattr(lbu, "schedule_lbu_commit_debounced", persist)
    assert await fm.add_device_to_zone(MAC, "trusted") is False
    add.assert_not_awaited()
    persist.assert_not_called()


@pytest.mark.parametrize("ack", [False, None, 1, "ok", True])
async def test_strict_certificate_ip_cleanup_rejects_unconfirmed_remove(
    fm, fake_db, monkeypatch, ack
):
    from api.core.exceptions import NetworkError
    from api.network.firewall_models import FirewallRule

    rule = FirewallRule(
        rule_id="cert_S1_admin_old",
        chain="INPUT",
        action="ACCEPT",
        source_ip="192.168.100.5",
        created_at=datetime.now(UTC),
        created_by="certificate_auth",
    )
    fake_db.store["firewall_cert_rules:S1"] = [rule.rule_id]
    fake_db.store[f"firewall_rule:{rule.rule_id}"] = rule.model_dump(mode="json")
    monkeypatch.setattr(fm, "remove_rule_by_id", AsyncMock(return_value=ack))
    with pytest.raises(NetworkError):
        await fm.remove_certificate_rules_for_ip("S1", "192.168.100.5", strict=True)
    assert fake_db.store["firewall_cert_rules:S1"] == [rule.rule_id]
