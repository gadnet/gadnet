from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.core.exceptions import NetworkError, ValidationError
from api.network import firewall as fwmod
from api.network.firewall import (
    FirewallAction,
    FirewallChain,
    FirewallManager,
    FirewallRule,
    ZoneConfig,
)

MAC = "aa:bb:cc:dd:ee:01"
SERIAL = "ABCDEF0123456789FFFF"


@pytest.fixture
def fm(monkeypatch):
    monkeypatch.setattr(FirewallManager, "enabled", property(lambda self: True))

    monkeypatch.setattr(fwmod.audit_logger, "log_security_event", AsyncMock())
    mgr = FirewallManager()
    mgr.zones = {
        "trusted": ZoneConfig(
            zone_name="trusted", interface="br-trusted", subnet="192.168.2.0/24"
        ),
        "admin": ZoneConfig(
            zone_name="admin", interface="br-admin", subnet="192.168.5.0/24"
        ),
        "wan": ZoneConfig(zone_name="wan", interface="eth0", subnet="0.0.0.0/0"),
    }
    return mgr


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


class TestValidation:
    def test_rule_inputs(self, fm):
        assert fm._validate_rule_inputs(_rule()) is False
        assert fm._validate_rule_inputs(_rule(source_mac=MAC)) is True
        assert fm._validate_rule_inputs(_rule(source_ip="bad")) is False
        assert fm._validate_rule_inputs(_rule(source_mac=MAC, dest_ip="bad")) is False
        assert fm._validate_rule_inputs(_rule(source_mac="xx")) is False
        assert fm._validate_rule_inputs(_rule(source_mac=MAC, protocol="!")) is False
        assert fm._validate_rule_inputs(_rule(source_mac=MAC, source_port="0")) is False
        assert fm._validate_rule_inputs(_rule(source_mac=MAC, dest_port="9:3")) is False
        assert (
            fm._validate_rule_inputs(_rule(source_mac=MAC, interface_in="a b")) is False
        )
        assert (
            fm._validate_rule_inputs(_rule(source_mac=MAC, interface_out="a/b"))
            is False
        )
        assert (
            fm._validate_rule_inputs(_rule(source_mac=MAC, comment="x; rm -rf"))
            is False
        )

    def test_port_range(self, fm):
        v = fm._validate_port_range
        assert v("80") is True
        assert v("8000:8100") is True
        assert v("0:10") is False
        assert v("abc") is False
        assert v("$(id)") is False
        assert fm._validate_port(" 22 ") == "22"
        assert fm._validate_port("x") is None

    def test_dangerous_patterns_and_comment(self, fm):
        assert fm._contains_dangerous_patterns("") is False
        assert fm._contains_dangerous_patterns("a `id` b") is True
        assert fm._contains_dangerous_patterns("plain text") is False
        assert fm._sanitize_comment("Run curl to root!! now") == "Run to now"
        assert len(fm._sanitize_comment("x" * 80)) == 50
        assert fm._sanitize_comment(None) == "sanitized_comment"

    def test_protocol_interface_and_bridges(self, fm):
        assert fm._validate_protocol("UDP") == "udp"
        assert fm._validate_protocol("udp;") is None
        assert fm._validate_interface("br-lan") == "br-lan"
        assert fm._validate_interface("..") is None
        assert fm._validate_interface(None) is None
        assert fm._zone_bridges("eth0") == ["br-trusted", "br-admin"]

    def test_rate_limit(self, fm):
        fm._max_operations_per_minute = 2
        assert fm._check_rate_limit() is True
        assert fm._check_rate_limit() is True
        assert fm._check_rate_limit() is False


class TestApplyRemove:

    async def test_apply_exceptions_mapped_to_false(self, fm, monkeypatch):
        for exc in (OSError("x"), ValidationError("v"), KeyError("k")):
            monkeypatch.setattr(
                fm, "_validate_rule_inputs", lambda r, e=exc: (_ for _ in ()).throw(e)
            )
            assert await fm._apply_rule(_rule(source_mac=MAC)) is False

    async def test_apply_nft_branch(self, fm, monkeypatch):

        nft = AsyncMock(return_value=True)
        monkeypatch.setattr(fm, "_nft_apply_rule", nft)
        assert await fm._apply_rule(_rule(source_mac=MAC)) is True
        nft.assert_awaited_once()


class TestUnzoned:
    async def test_vouched_admins(self, fm, fake_db):
        fake_db.store["cross_bridge_admin:192.168.1.50"] = {
            "ip_address": "192.168.1.50",
            "mac_address": MAC,
        }
        fake_db.store["cross_bridge_admin:192.168.1.51"] = {"ip_address": "x"}
        fake_db.store["cross_bridge_admin:junk"] = "s"
        assert await fm._vouched_transitional_admins() == [("192.168.1.50", MAC)]
        fake_db.fail.add("get")
        assert await fm._vouched_transitional_admins() == []

    async def test_unzoned_nft_branches(self, fm, monkeypatch):

        monkeypatch.setattr(
            fm, "_nft_exempt_unzoned_source", AsyncMock(return_value=True)
        )
        monkeypatch.setattr(
            fm, "_nft_unexempt_unzoned_source", AsyncMock(return_value=2)
        )
        assert await fm.exempt_unzoned_source("192.168.1.50", MAC) is True
        assert await fm.unexempt_unzoned_source("192.168.1.50") == 2


class TestDeviceAndPortRules:
    async def test_add_device_rule(self, fm, fake_db, monkeypatch):
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: False)
        apply = AsyncMock(return_value=True)
        monkeypatch.setattr(fm, "_apply_rule", apply)
        rid = await fm.add_device_rule(MAC, "trusted", duration_hours=1)
        assert rid.startswith("device_aabbccddee01_trusted_")
        assert apply.await_args.args[0].interface_out == "br-trusted"
        assert f"firewall_rule:{rid}" in fake_db.store
        assert (await fm.add_device_rule("x", "trusted")).startswith("error:")
        assert (await fm.add_device_rule(MAC, "mars")).startswith("error:")
        apply.return_value = False
        assert (await fm.add_device_rule(MAC, "trusted")).startswith("error:")
        apply.side_effect = OSError("io")
        assert (await fm.add_device_rule(MAC, "trusted")).startswith("error:system")
        apply.side_effect = KeyError("k")
        assert (await fm.add_device_rule(MAC, "trusted")).startswith("error:")

    async def test_add_device_rule_flat_and_disabled(self, fm, monkeypatch):
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: True)
        assert await fm.add_device_rule(MAC, "trusted") == (
            fwmod.FLAT_MODE_ZONE_CHAIN_RESULT
        )
        monkeypatch.setattr(FirewallManager, "enabled", property(lambda s: False))
        assert await fm.add_device_rule(MAC, "trusted") == "disabled"
        assert await fm.add_port_rule(80) == "disabled"

    async def test_add_port_rule(self, fm, fake_db, monkeypatch):
        apply = AsyncMock(return_value=True)
        monkeypatch.setattr(fm, "_apply_rule", apply)
        supersede = AsyncMock()
        monkeypatch.setattr(fm, "_supersede_by_reference", supersede)
        rid = await fm.add_port_rule(
            80,
            source_mac="AA-BB-CC-DD-EE-01",
            duration_hours=0.5,
            reference_id="pki",
        )
        rule = apply.await_args.args[0]
        assert rule.source_mac == "AA:BB:CC:DD:EE:01"
        assert rule.dest_port == "80"
        assert rule.temporary is True
        supersede.assert_awaited_once_with("pki", rid)
        with pytest.raises(NetworkError):
            await fm.add_port_rule(80, protocol="icmp")
        with pytest.raises(NetworkError):
            await fm.add_port_rule(80, source_mac="nope")
        apply.return_value = False
        with pytest.raises(NetworkError):
            await fm.add_port_rule(81)

    async def test_supersede_by_reference(self, fm, fake_db, monkeypatch):
        fake_db.store["firewall_ref:R"] = ["old1", "old2", "old3", "new"]
        remove = AsyncMock(side_effect=[True, False, RuntimeError("x")])
        monkeypatch.setattr(fm, "remove_rule_by_id", remove)
        await fm._supersede_by_reference("R", "new")
        assert fake_db.store["firewall_ref:R"] == ["old2", "old3", "new"]
        fake_db.fail.update({"get", "set"})
        await fm._supersede_by_reference("R", "new2")

    async def test_register_replayed_input_grant(self, fm, fake_db):
        assert FirewallManager._cert_input_reference("cert_admin_AB_1") == (
            "cert_admin_input_AB"
        )
        assert FirewallManager._cert_input_reference("device_x") is None
        await fm._register_replayed_cert_input_grant(_rule("device_x"))
        await fm._register_replayed_cert_input_grant(_rule("cert_admin_AB_1"))
        await fm._register_replayed_cert_input_grant(_rule("cert_admin_AB_1"))
        assert fake_db.store["firewall_ref:cert_admin_input_AB"] == ["cert_admin_AB_1"]
        fake_db.fail.add("get")
        await fm._register_replayed_cert_input_grant(_rule("cert_admin_CD_1"))


class TestCertificateGrants:
    @pytest.fixture(autouse=True)
    def stub_certificate_cleanup(self, fm, monkeypatch):
        monkeypatch.setattr(fm, "_remove_rule", AsyncMock(return_value=True))

    async def test_add_certificate_rule_main_network(self, fm, fake_db, monkeypatch):
        monkeypatch.setattr(fm, "_apply_rule", AsyncMock(return_value=True))
        supersede = AsyncMock()
        monkeypatch.setattr(fm, "_supersede_by_reference", supersede)
        rid = await fm.add_certificate_rule(SERIAL, "192.168.1.5", zone="admin")
        assert rid.startswith(f"cert_{SERIAL[:16]}_admin_")
        assert fake_db.store["firewall_ip_rule:192.168.1.5"]["rule_id"] == rid
        index = fake_db.store[f"firewall_cert_rules:{SERIAL}"]
        assert rid in index and len(index) == 2
        refs = [c.args[0] for c in supersede.await_args_list]
        assert refs == [
            f"cert_forward_{SERIAL[:16]}",
            f"cert_admin_input_{SERIAL[:16]}",
        ]

    async def test_add_certificate_rule_setup_ap_permanent(
        self, fm, fake_db, monkeypatch
    ):
        apply = AsyncMock(return_value=True)
        monkeypatch.setattr(fm, "_apply_rule", apply)
        monkeypatch.setattr(fm, "_supersede_by_reference", AsyncMock())
        await fm.add_certificate_rule(SERIAL, "192.168.100.7", duration_hours=0)
        chains = [c.args[0].chain for c in apply.await_args_list]
        assert chains == [FirewallChain.INPUT]
        assert "firewall_ip_rule:192.168.100.7" not in fake_db.ttls

    async def test_add_certificate_rule_errors(self, fm, fake_db, monkeypatch):
        with pytest.raises(ValidationError):
            await fm.add_certificate_rule(SERIAL, "bad")
        with pytest.raises(ValidationError):
            await fm.add_certificate_rule(SERIAL, "192.168.1.5", zone="mars")
        monkeypatch.setattr(fm, "_apply_rule", AsyncMock(return_value=False))
        monkeypatch.setattr(fm, "_supersede_by_reference", AsyncMock())
        with pytest.raises(NetworkError):
            await fm.add_certificate_rule(SERIAL, "192.168.1.5", zone="wan")
        assert "firewall_ip_rule:192.168.1.5" not in fake_db.store
        monkeypatch.setattr(fm, "_apply_rule", AsyncMock(side_effect=KeyError("k")))
        with pytest.raises(NetworkError):
            await fm.add_certificate_rule(SERIAL, "192.168.1.5")
        monkeypatch.setattr(FirewallManager, "enabled", property(lambda s: False))
        assert await fm.add_certificate_rule(SERIAL, "1.1.1.1") == (
            f"cert_disabled_{SERIAL[:16]}"
        )

    @pytest.mark.parametrize("setup_ap", [False, True])
    async def test_failed_input_grant_is_not_recorded(
        self, fm, fake_db, monkeypatch, setup_ap
    ):
        ip = "192.168.100.7" if setup_ap else "192.168.1.5"
        apply = AsyncMock(side_effect=[False] if setup_ap else [True, False])
        supersede = AsyncMock()
        monkeypatch.setattr(fm, "_apply_rule", apply)
        monkeypatch.setattr(fm, "_supersede_by_reference", supersede)
        with pytest.raises(NetworkError):
            await fm.add_certificate_rule(SERIAL, ip, zone="admin")
        assert not any(k.startswith("firewall_rule:cert_admin_") for k in fake_db.store)
        assert f"firewall_ip_rule:{ip}" not in fake_db.store
        assert f"firewall_cert_rules:{SERIAL}" not in fake_db.store
        assert all(
            c.args[0] != f"cert_admin_input_{SERIAL[:16]}"
            for c in supersede.await_args_list
        )

    @pytest.mark.parametrize(
        "failure", [False, OSError("apply failed"), asyncio.CancelledError()]
    )
    async def test_incomplete_grant_rolls_back_before_superseding(
        self, fm, fake_db, monkeypatch, failure
    ):
        applied = []

        async def apply(rule):
            if applied:
                if isinstance(failure, BaseException):
                    raise failure
                return failure
            applied.append(rule)
            return True

        remove = AsyncMock(return_value=True)
        supersede = AsyncMock()
        monkeypatch.setattr(fm, "_apply_rule", apply)
        monkeypatch.setattr(fm, "_remove_rule", remove)
        monkeypatch.setattr(fm, "_supersede_by_reference", supersede)
        expected = (
            asyncio.CancelledError
            if isinstance(failure, asyncio.CancelledError)
            else NetworkError
        )
        with pytest.raises(expected):
            await fm.add_certificate_rule(SERIAL, "192.168.1.5", zone="admin")
        assert remove.await_args_list[-1].args == (applied[0],)
        assert remove.await_count == (1 if failure is False else 2)
        supersede.assert_not_awaited()
        assert not any(k.startswith("firewall_rule:") for k in fake_db.store)
        assert "firewall_ip_rule:192.168.1.5" not in fake_db.store

    @pytest.mark.parametrize("ack", [False, None, 1])
    async def test_unconfirmed_grant_write_rolls_back_without_publication(
        self, fm, fake_db, monkeypatch, ack
    ):
        apply = AsyncMock(return_value=True)
        remove = AsyncMock(return_value=True)
        supersede = AsyncMock()
        monkeypatch.setattr(fm, "_apply_rule", apply)
        monkeypatch.setattr(fm, "_remove_rule", remove)
        monkeypatch.setattr(fm, "_supersede_by_reference", supersede)
        original_save = fake_db.set_durable

        async def save_rule(key, value):
            if key.startswith("firewall_rule:"):
                return ack
            return await original_save(key, value)

        monkeypatch.setattr(fake_db, "set_durable", save_rule)
        with pytest.raises(NetworkError):
            await fm.add_certificate_rule(SERIAL, "192.168.1.5", zone="admin")
        apply.assert_awaited_once()
        remove.assert_awaited_once_with(apply.await_args.args[0])
        supersede.assert_not_awaited()
        assert fake_db.store == {}

    async def test_second_record_failure_removes_all_new_rules(
        self, fm, fake_db, monkeypatch
    ):
        save = fake_db.set_durable
        count = 0

        async def save_partial(key, value):
            nonlocal count
            await save(key, value)
            if not key.startswith("firewall_rule:"):
                return True
            count += 1
            return count == 1

        apply = AsyncMock(return_value=True)
        remove = AsyncMock(return_value=True)
        monkeypatch.setattr(fm, "_apply_rule", apply)
        monkeypatch.setattr(fm, "_remove_rule", remove)
        monkeypatch.setattr(fake_db, "set_durable", save_partial)
        supersede = AsyncMock()
        monkeypatch.setattr(fm, "_supersede_by_reference", supersede)
        with pytest.raises(NetworkError):
            await fm.add_certificate_rule(SERIAL, "192.168.1.5", zone="admin")
        assert [c.args[0] for c in remove.await_args_list] == [
            c.args[0] for c in reversed(apply.await_args_list)
        ]
        assert fake_db.store == {}
        supersede.assert_not_awaited()

    async def test_failed_compensation_keeps_record_and_previous_grant(
        self, fm, fake_db, monkeypatch, caplog
    ):
        old = _rule("old", source_ip="192.168.1.4")
        fake_db.store["firewall_rule:old"] = old.model_dump()
        ref = f"firewall_ref:cert_forward_{SERIAL[:16]}"
        fake_db.store[ref] = ["old"]
        apply = AsyncMock(side_effect=[True, False])
        monkeypatch.setattr(fm, "_apply_rule", apply)
        monkeypatch.setattr(fm, "_remove_rule", AsyncMock(return_value=False))
        with pytest.raises(NetworkError):
            await fm.add_certificate_rule(SERIAL, "192.168.1.5", zone="admin")
        new = apply.await_args_list[0].args[0]
        assert fake_db.store[f"firewall_rule:{new.rule_id}"] == new.model_dump()
        assert fake_db.store["firewall_rule:old"] == old.model_dump()
        assert fake_db.store[ref] == ["old"]
        assert "rollback incomplete" in caplog.text

    @pytest.mark.parametrize("failure", [False, OSError("delete failed")])
    async def test_compensation_continues_after_unconfirmed_record_deletion(
        self, fm, fake_db, monkeypatch, caplog, failure
    ):
        save = fake_db.set_durable
        count = 0

        async def save_partial(key, value):
            nonlocal count
            await save(key, value)
            if not key.startswith("firewall_rule:"):
                return True
            count += 1
            return count == 1

        async def delete_confirmed(key):
            if key.startswith("firewall_rule:cert_admin_"):
                if isinstance(failure, Exception):
                    raise failure
                return failure
            await fake_db.delete(key)
            return True

        apply = AsyncMock(return_value=True)
        remove = AsyncMock(return_value=True)
        monkeypatch.setattr(fm, "_apply_rule", apply)
        monkeypatch.setattr(fm, "_remove_rule", remove)
        monkeypatch.setattr(fake_db, "set_durable", save_partial)
        monkeypatch.setattr(fake_db, "delete_durable", delete_confirmed)
        with pytest.raises(NetworkError):
            await fm.add_certificate_rule(SERIAL, "192.168.1.5", zone="admin")
        forward, admin = [call.args[0] for call in apply.await_args_list]
        assert remove.await_count == 2
        assert f"firewall_rule:{forward.rule_id}" not in fake_db.store
        assert f"firewall_rule:{admin.rule_id}" in fake_db.store
        assert "rollback incomplete" in caplog.text

    async def test_task_cancellation_cleans_attempt_and_releases_lock(
        self, fm, fake_db, monkeypatch
    ):
        input_started = asyncio.Event()
        never_resume = asyncio.Event()
        attempts = []

        async def apply(rule):
            attempts.append(rule)
            if rule.chain == FirewallChain.INPUT:
                input_started.set()
                await never_resume.wait()
            return True

        remove = AsyncMock(return_value=True)
        monkeypatch.setattr(fm, "_apply_rule", apply)
        monkeypatch.setattr(fm, "_remove_rule", remove)
        monkeypatch.setattr(fm, "_supersede_by_reference", AsyncMock())
        task = asyncio.create_task(
            fm.add_certificate_rule(SERIAL, "192.168.1.5", zone="admin")
        )
        try:
            await asyncio.wait_for(input_started.wait(), timeout=2)
        finally:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=3)
        assert [c.args[0] for c in remove.await_args_list] == list(reversed(attempts))
        assert fake_db.store == {}
        monkeypatch.setattr(fm, "_apply_rule", AsyncMock(return_value=True))
        assert await asyncio.wait_for(
            fm.add_certificate_rule(SERIAL, "192.168.1.6", zone="admin"), timeout=3
        )

    async def test_grants_serialize_the_entire_application(
        self, fm, fake_db, monkeypatch
    ):
        entered = asyncio.Event()
        resume = asyncio.Event()
        second_started = asyncio.Event()
        calls = []

        async def apply(rule):
            calls.append(rule.source_ip)
            if len(calls) == 1:
                entered.set()
                await resume.wait()
            return True

        async def second_grant():
            second_started.set()
            return await fm.add_certificate_rule(SERIAL, "192.168.1.6", zone="admin")

        monkeypatch.setattr(fm, "_apply_rule", apply)
        monkeypatch.setattr(fm, "_supersede_by_reference", AsyncMock())
        first = asyncio.create_task(
            fm.add_certificate_rule(SERIAL, "192.168.1.5", zone="admin")
        )
        second = None
        try:
            await asyncio.wait_for(entered.wait(), timeout=2)
            second = asyncio.create_task(second_grant())
            await asyncio.wait_for(second_started.wait(), timeout=2)
            assert calls == ["192.168.1.5"]
            assert not second.done()
        finally:
            resume.set()
            await asyncio.wait_for(
                asyncio.gather(first, *([second] if second else [])), timeout=3
            )
        assert calls == ["192.168.1.5", "192.168.1.5", "192.168.1.6", "192.168.1.6"]

    async def test_remove_rule_by_id(self, fm, fake_db, monkeypatch):
        assert await fm.remove_rule_by_id("missing") is True
        rule = _rule("x", source_ip="192.168.1.5")
        fake_db.store["firewall_rule:x"] = rule.model_dump()
        fake_db.store["firewall_ip_rule:192.168.1.5"] = {"rule_id": "x"}
        monkeypatch.setattr(fm, "_remove_rule", AsyncMock(return_value=False))
        assert await fm.remove_rule_by_id("x") is False
        assert "firewall_rule:x" in fake_db.store
        monkeypatch.setattr(fm, "_remove_rule", AsyncMock(return_value=True))
        assert await fm.remove_rule_by_id("x") is True
        assert "firewall_ip_rule:192.168.1.5" not in fake_db.store
        fake_db.store["firewall_rule:y"] = _rule("y", source_ip="10.0.0.1").model_dump()
        fake_db.store["firewall_ip_rule:10.0.0.1"] = {"rule_id": "newer"}
        monkeypatch.setattr(FirewallManager, "enabled", property(lambda s: False))
        assert await fm.remove_rule_by_id("y") is True
        assert fake_db.store["firewall_ip_rule:10.0.0.1"] == {"rule_id": "newer"}
        fake_db.store["firewall_rule:z"] = {"bad": 1}
        assert await fm.remove_rule_by_id("z") is False

    async def test_update_ip_rule_moves_input_grant(self, fm, fake_db, monkeypatch):
        fwd_id = f"cert_{SERIAL[:16]}_admin_100"
        fwd = _rule(
            fwd_id,
            source_ip="192.168.1.9",
            comment="Cert auth 192.168.1.9",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        inp = _rule(
            f"cert_admin_{SERIAL[:16]}_100",
            chain=FirewallChain.INPUT,
            source_ip="192.168.1.9",
            protocol="tcp",
            dest_port="8443",
            comment="Admin access from 192.168.1.9",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        fake_db.store[f"firewall_rule:{fwd_id}"] = fwd.model_dump(mode="json")
        fake_db.store[f"firewall_rule:{inp.rule_id}"] = inp.model_dump(mode="json")
        fake_db.store["firewall_ip_rule:192.168.1.9"] = {
            "rule_id": fwd_id,
            "certificate_serial": SERIAL,
        }
        fake_db.store[f"firewall_cert_rules:{SERIAL}"] = [fwd_id, inp.rule_id]
        monkeypatch.setattr(fm, "_remove_rule", AsyncMock(return_value=True))
        apply = AsyncMock(return_value=True)
        monkeypatch.setattr(fm, "_apply_rule", apply)
        supersede = AsyncMock()
        monkeypatch.setattr(fm, "_supersede_by_reference", supersede)
        assert await fm.update_ip_rule(fwd_id, "192.168.1.9", "192.168.1.5") is True
        assert fake_db.store[f"firewall_rule:{fwd_id}"]["source_ip"] == "192.168.1.5"
        assert "firewall_ip_rule:192.168.1.9" not in fake_db.store
        assert fake_db.store["firewall_ip_rule:192.168.1.5"]["certificate_serial"] == (
            SERIAL
        )
        moved = apply.await_args_list[-1].args[0]
        assert moved.chain == FirewallChain.INPUT
        assert moved.comment == "Admin access from 192.168.1.5"
        index = fake_db.store[f"firewall_cert_rules:{SERIAL}"]
        assert inp.rule_id not in index and moved.rule_id in index
        assert supersede.await_args.args == (
            f"cert_admin_input_{SERIAL[:16]}",
            moved.rule_id,
        )

    async def test_update_ip_rule_failures(self, fm, fake_db, monkeypatch):
        assert await fm.update_ip_rule("x", "1.1.1.1", "bad") is False
        assert await fm.update_ip_rule("x", "1.1.1.1", "192.168.1.5") is False
        fake_db.store["firewall_rule:x"] = _rule("x", source_ip="1.1.1.1").model_dump()
        monkeypatch.setattr(fm, "_remove_rule", AsyncMock(return_value=True))
        monkeypatch.setattr(fm, "_apply_rule", AsyncMock(return_value=False))
        assert await fm.update_ip_rule("x", "1.1.1.1", "192.168.1.5") is False
        monkeypatch.setattr(FirewallManager, "enabled", property(lambda s: False))
        assert await fm.update_ip_rule("x", "1.1.1.1", "192.168.1.5") is True

    async def test_move_input_grant_edge_cases(self, fm, fake_db, monkeypatch):
        mv = fm._move_certificate_input_grant
        assert await mv("cert_admin_x_1", "a", "b") is None
        assert await mv("device_x", "a", "b") is None
        assert await mv("cert_AB_trusted_1", "1.1.1.1", "2.2.2.2") is None
        fake_db.store["firewall_ref:cert_admin_input_AB"] = ["cert_admin_AB_1"]
        fake_db.store["firewall_rule:cert_admin_AB_1"] = _rule(
            "cert_admin_AB_1", chain=FirewallChain.INPUT, source_ip="1.1.1.1"
        ).model_dump(mode="json")
        monkeypatch.setattr(fm, "_apply_rule", AsyncMock(return_value=False))
        assert await mv("cert_AB_trusted_1", "1.1.1.1", "2.2.2.2") is None
        monkeypatch.setattr(fm, "_apply_rule", AsyncMock(side_effect=KeyError()))
        assert await mv("cert_AB_trusted_1", "1.1.1.1", "2.2.2.2") is None
