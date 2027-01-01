from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.core.db_utils.constants import mac_cert_binding_key
from api.network.infrastructure import vlan_transition as vt
from api.network.infrastructure.vlan_transition import (
    VLANTransitionManager,
    VLANTransitionToken,
)

SERIAL = "ABCDEF0123456789FFFF"
MAC = "aa:bb:cc:dd:ee:01"


@pytest.fixture
def mgr(monkeypatch):
    from api.network.zones.manager import zone_manager

    monkeypatch.setattr(zone_manager, "_initialized", False)
    monkeypatch.setattr(vt.audit_logger, "log_security_event", AsyncMock())
    return VLANTransitionManager()


@pytest.fixture
def fw(monkeypatch):
    import api.network.firewall as fwmod

    fake = SimpleNamespace(
        add_certificate_rule=AsyncMock(return_value="cert_rule_1"),
        remove_certificate_rules_for_ip=AsyncMock(return_value=1),
    )
    monkeypatch.setattr(fwmod, "firewall_manager", fake)
    return fake


@pytest.fixture
def binding(monkeypatch):
    from api.certificates.network.ip_binding import cert_ip_binding_manager as m

    ns = SimpleNamespace(
        get_binding=AsyncMock(return_value=None),
        update_ip=AsyncMock(return_value=True),
        bind=AsyncMock(return_value=True),
    )
    for name, value in vars(ns).items():
        monkeypatch.setattr(m, name, value)
    return ns


class TestZoneConfig:
    def test_dynamic_zone_config(self, mgr, monkeypatch):
        from api.network.zones.manager import zone_manager

        zone = SimpleNamespace(
            vlan_id=30,
            subnet="10.30.0.0/24",
            dhcp_range_start="10.30.0.100",
            dhcp_range_end=None,
            bridge_name="br-iot",
        )
        monkeypatch.setattr(zone_manager, "_initialized", True)
        monkeypatch.setattr(zone_manager, "zones", {"iot": zone})
        cfg = mgr._get_zone_config("iot")
        assert cfg == {
            "vlan_id": 30,
            "subnet": "10.30.0.0/24",
            "gateway": "10.30.0.1",
            "dhcp_start": 100,
            "dhcp_end": 200,
            "bridge": "br-iot",
            "ssid": "GADNET-Main",
        }
        assert mgr._get_zone_config("admin") == vt.VLAN_CONFIG["admin"]
        zone.subnet = "garbage"
        assert mgr._get_zone_config("iot") is None

    def test_subnet_helpers_and_instructions(self, mgr):
        assert mgr._is_setup_ap_ip("192.168.100.40") is True
        assert mgr._is_setup_ap_ip("192.168.1.40") is False
        assert mgr._is_ip_in_subnet("bad", "10.0.0.0/8") is False
        steps = mgr._get_reconnect_instructions("unknown-zone")
        assert 'Connect to "GADNET-Main"' in steps[2]


class TestInitiate:
    async def test_rejects_non_setup_ip_and_unknown_zone(self, mgr, fake_db):
        r = await mgr.initiate_transition(SERIAL, "root", "192.168.1.9")
        assert r.success is False
        r = await mgr.initiate_transition(
            SERIAL, "root", "192.168.100.9", target_zone="mars"
        )
        assert (r.success, r.instructions) == (False, ["Invalid target zone"])

    async def test_full_initiation_then_reuse(self, mgr, fake_db, fw):
        r = await mgr.initiate_transition(
            SERIAL, "root", "192.168.100.9", mac_address=MAC
        )
        assert r.success is True
        assert r.reserved_ip == "192.168.5.10"
        fw.add_certificate_rule.assert_awaited_once_with(
            certificate_serial=SERIAL,
            current_ip="192.168.5.10",
            zone="admin",
            duration_hours=1,
        )
        token_id = fake_db.store[f"vlan_transition_cert:{SERIAL}"]
        stored = json.loads(fake_db.store[f"vlan_transition:{token_id}"])
        assert stored["target_ip"] == "192.168.5.10"
        assert fake_db.store["vlan_reserved_ip:admin"] == ["192.168.5.10"]
        vt.audit_logger.log_security_event.assert_awaited_once()
        again = await mgr.initiate_transition(SERIAL, "root", "192.168.100.9")
        assert again.token_id == r.token_id
        assert 0 < again.expires_in_seconds <= 300

    async def test_reservation_skips_taken_and_exhausts(self, mgr, fake_db, fw):
        fake_db.store["vlan_reserved_ip:admin"] = [
            f"192.168.5.{i}" for i in range(10, 51)
        ]
        r = await mgr.initiate_transition(SERIAL, "root", "192.168.100.9")
        assert r.instructions == ["Failed to reserve IP address"]
        fake_db.store["vlan_reserved_ip:admin"] = ["192.168.5.10"]
        assert await mgr._reserve_ip("admin", SERIAL) == "192.168.5.11"
        assert await mgr._reserve_ip("mars", SERIAL) is None
        fake_db.fail.add("get")
        assert await mgr._reserve_ip("admin", SERIAL) is None

    async def test_firewall_precreate_failure_releases_ip(self, mgr, fake_db, fw):
        fw.add_certificate_rule.side_effect = RuntimeError("iptables")
        r = await mgr.initiate_transition(SERIAL, "root", "192.168.100.9")
        assert r.success is False
        assert "vlan_reserved_ip:admin" not in fake_db.store
        assert "vlan_reserved_ip:ip:192.168.5.10" not in fake_db.store

    async def test_unexpected_error(self, mgr, monkeypatch):
        monkeypatch.setattr(
            mgr, "_get_pending_transition", AsyncMock(side_effect=RuntimeError("x"))
        )
        r = await mgr.initiate_transition(SERIAL, "root", "192.168.100.9")
        assert r.success is False
        assert r.instructions == ["Transition failed: x"]


async def _store(mgr, **kw):
    base = {
        "certificate_serial": SERIAL,
        "username": "root",
        "source_ip": "192.168.100.9",
        "target_zone": "admin",
        "target_ip": "192.168.5.10",
    }
    base.update(kw)
    token = VLANTransitionToken(**base)
    await mgr._store_token(token)
    return token


async def _existing_authority(fake_db, binding):
    from api.certificates.network.ip_binding import CertificateIPBinding

    current = CertificateIPBinding(
        certificate_serial=SERIAL,
        username="root",
        zone="admin",
        ip_address="192.168.100.9",
    )
    fake_db.store[f"cert_ip_binding:{SERIAL}"] = current.model_dump(mode="json")
    fake_db.store[mac_cert_binding_key(MAC)] = {
        "certificate_serial": SERIAL,
        "username": "root",
        "zone": "admin",
        "device_uuid": None,
        "source": "authenticated_assignment",
    }

    async def move(identifier, new_ip, identifier_type):
        assert identifier == SERIAL and identifier_type == "cert"
        current.ip_address = new_ip
        fake_db.store[f"cert_ip_binding:{SERIAL}"] = current.model_dump(mode="json")
        return True

    binding.update_ip.side_effect = move


class TestComplete:
    async def test_no_token(self, mgr, fake_db):
        assert await mgr.complete_transition(SERIAL, "192.168.5.10") == (
            False,
            "No pending transition found",
        )
        assert await mgr.get_transition_status(SERIAL) is None

    async def test_expired(self, mgr, fake_db):
        await _store(mgr, expires_at=datetime.now(UTC) - timedelta(seconds=1))
        ok, msg = await mgr.complete_transition(SERIAL, "192.168.5.10")
        assert (ok, msg) == (False, "Transition token expired")
        assert (await mgr.get_transition_status(SERIAL))["status"] == "expired"

    async def test_wrong_subnet_and_unknown_zone(self, mgr, fake_db):
        await _store(mgr)
        ok, msg = await mgr.complete_transition(SERIAL, "192.168.1.10")
        assert (ok, msg) == (False, "New IP not in target subnet")
        await _store(mgr, target_zone="mars")
        ok, msg = await mgr.complete_transition(SERIAL, "192.168.5.10")
        assert msg == "Unknown target zone: mars"

    async def test_missing_binding_cannot_be_recreated(self, mgr, fake_db, fw, binding):
        token = await _store(mgr)
        ok, _ = await mgr.complete_transition(SERIAL, "192.168.5.10")
        assert ok is False
        binding.bind.assert_not_awaited()
        binding.update_ip.assert_not_awaited()
        fw.remove_certificate_rules_for_ip.assert_not_awaited()
        stored = await mgr._get_pending_transition(SERIAL)
        assert stored.status == "pending"
        assert stored.token_id == token.token_id

    async def test_existing_binding_updated(self, mgr, fake_db, fw, binding):
        await _existing_authority(fake_db, binding)
        fake_db.store[f"admin_static_ip:{SERIAL}"] = {
            "certificate_serial": SERIAL,
            "ip_address": "192.168.5.11",
        }
        fake_db.store["static_ip_cert:192.168.5.11"] = {"certificate_serial": SERIAL}
        await _store(mgr)
        ok, _ = await mgr.complete_transition(SERIAL, "192.168.5.11", mac_address=MAC)
        assert ok is True
        binding.update_ip.assert_awaited_once_with(
            SERIAL, "192.168.5.11", identifier_type="cert"
        )

    async def test_mac_binding_is_preserved(self, mgr, fake_db, fw, binding):
        await _existing_authority(fake_db, binding)
        original = dict(fake_db.store[mac_cert_binding_key(MAC)])
        await _store(mgr)
        ok, _ = await mgr.complete_transition(SERIAL, "192.168.5.10", mac_address=MAC)
        assert ok is True
        assert fake_db.store[mac_cert_binding_key(MAC)] == original
        status = await mgr.get_transition_status(SERIAL)
        assert status["completed"] is True
        assert status["completed_at"] is not None

    async def test_helper_failures_are_logged(self, mgr, fake_db, monkeypatch):
        import api.network.firewall as fwmod
        from api.certificates.network.ip_binding import cert_ip_binding_manager as m

        monkeypatch.setattr(
            fwmod,
            "firewall_manager",
            SimpleNamespace(
                remove_certificate_rules_for_ip=AsyncMock(side_effect=RuntimeError())
            ),
        )
        monkeypatch.setattr(m, "get_binding", AsyncMock(side_effect=RuntimeError()))
        await _store(mgr)
        ok, _ = await mgr.complete_transition(SERIAL, "192.168.5.10")
        assert ok is False
        fake_db.fail.add("get")
        from api.core.exceptions import NetworkError

        with pytest.raises(NetworkError):
            await mgr._release_ip_reservation("admin", "192.168.5.10")
        assert await mgr._get_pending_transition(SERIAL) is None

    async def test_complete_unexpected_error(self, mgr, monkeypatch):
        monkeypatch.setattr(
            mgr,
            "_get_pending_transition",
            AsyncMock(return_value=SimpleNamespace(expires_at=None, token_id="t")),
        )
        ok, msg = await mgr.complete_transition(SERIAL, "192.168.5.10")
        assert ok is False and msg.startswith("Transition failed:")

    async def test_dangling_index(self, mgr, fake_db):
        fake_db.store[f"vlan_transition_cert:{SERIAL}"] = "missing"
        assert await mgr._get_pending_transition(SERIAL) is None


def test_gateway_lookup_consumes_only_first_host(mgr, monkeypatch):
    import ipaddress

    from api.network.zones.manager import zone_manager

    consumed = []

    def hosts():
        consumed.append("first")
        yield ipaddress.IPv4Address("10.0.0.1")
        consumed.append("exhausted")
        raise AssertionError("Gateway lookup must not enumerate the subnet")

    monkeypatch.setattr(
        ipaddress,
        "ip_network",
        lambda subnet, strict=False: SimpleNamespace(hosts=hosts),
    )
    zone = SimpleNamespace(
        vlan_id=20,
        subnet="10.0.0.0/8",
        dhcp_range_start=None,
        dhcp_range_end=None,
        bridge_name="br-large",
    )
    monkeypatch.setattr(zone_manager, "_initialized", True)
    monkeypatch.setattr(zone_manager, "zones", {"large": zone})

    config = mgr._get_zone_config("large")
    assert config is not None
    assert config["gateway"] == "10.0.0.1"
    assert consumed == ["first"]


@pytest.mark.parametrize(
    ("subnet", "expected"),
    [
        ("10.30.0.0/30", "10.30.0.1"),
        ("10.30.0.0/31", "10.30.0.0"),
        ("10.30.0.9/32", "10.30.0.9"),
        ("fd00::/126", "fd00::1"),
        ("fd00::/127", "fd00::"),
        ("fd00::9/128", "fd00::9"),
    ],
)
def test_gateway_lookup_preserves_small_network_semantics(
    mgr, monkeypatch, subnet, expected
):
    from api.network.zones.manager import zone_manager

    zone = SimpleNamespace(
        vlan_id=20,
        subnet=subnet,
        dhcp_range_start=None,
        dhcp_range_end=None,
        bridge_name="br-small",
    )
    monkeypatch.setattr(zone_manager, "_initialized", True)
    monkeypatch.setattr(zone_manager, "zones", {"small": zone})
    assert mgr._get_zone_config("small")["gateway"] == expected


async def test_cleanup_failure_does_not_consume_transition(mgr, fake_db, fw, binding):
    await _existing_authority(fake_db, binding)
    await _store(mgr)
    fw.remove_certificate_rules_for_ip.side_effect = RuntimeError("cleanup refused")
    ok, _ = await mgr.complete_transition(SERIAL, "192.168.5.10", mac_address=MAC)
    assert ok is False
    status = await mgr.get_transition_status(SERIAL)
    assert status["status"] == "pending"
    assert status["completed_at"] is None


@pytest.mark.parametrize("ack", [False, None, 1.0, "ok", True, -1, 0, 1])
async def test_cleanup_requires_strict_nonnegative_count(mgr, fw, ack):
    from api.core.exceptions import NetworkError

    fw.remove_certificate_rules_for_ip.return_value = ack
    if type(ack) is int and ack >= 0:
        await mgr._cleanup_old_rules("192.168.100.9", SERIAL)
    else:
        with pytest.raises(NetworkError):
            await mgr._cleanup_old_rules("192.168.100.9", SERIAL)
    fw.remove_certificate_rules_for_ip.assert_awaited_once_with(
        SERIAL, "192.168.100.9", strict=True
    )


async def test_reservation_failure_keeps_transition_pending(mgr, fake_db, fw, binding):
    await _existing_authority(fake_db, binding)
    owner = {
        "certificate_serial": "other",
        "zone": "admin",
        "reservation_id": "other-attempt",
    }
    fake_db.store["vlan_reserved_ip:admin"] = ["192.168.5.10"]
    fake_db.store["vlan_reserved_ip:ip:192.168.5.10"] = dict(owner)
    await _store(mgr, reservation_id="old-attempt")
    ok, _ = await mgr.complete_transition(SERIAL, "192.168.5.10", mac_address=MAC)
    assert ok is False
    binding.update_ip.assert_not_awaited()
    assert fake_db.store["vlan_reserved_ip:ip:192.168.5.10"] == owner
    assert fake_db.store["vlan_reserved_ip:admin"] == ["192.168.5.10"]
    status = await mgr.get_transition_status(SERIAL)
    assert status["status"] == "pending" and status["completed_at"] is None


@pytest.mark.parametrize("fault", ["future", "long", "naive_created"])
async def test_invalid_token_window_has_no_handover_effects(
    mgr, fake_db, fw, binding, fault
):
    now = datetime.now(UTC)
    changes = {
        "future": {
            "created_at": now + timedelta(seconds=10),
            "expires_at": now + timedelta(seconds=300),
        },
        "long": {"created_at": now, "expires_at": now + timedelta(hours=1)},
        "naive_created": {
            "created_at": now.replace(tzinfo=None),
            "expires_at": now + timedelta(seconds=300),
        },
    }[fault]
    await _existing_authority(fake_db, binding)
    await _store(mgr, **changes)
    ok, _ = await mgr.complete_transition(SERIAL, "192.168.5.10", mac_address=MAC)
    assert ok is False
    binding.update_ip.assert_not_awaited()
    fw.remove_certificate_rules_for_ip.assert_not_awaited()
    assert (await mgr.get_transition_status(SERIAL))["status"] == "pending"


async def test_other_address_in_target_subnet_does_not_complete(
    mgr, fake_db, fw, binding
):
    await _existing_authority(fake_db, binding)
    await _store(mgr)
    ok, _ = await mgr.complete_transition(SERIAL, "192.168.5.11", mac_address=MAC)
    assert ok is False
    binding.update_ip.assert_not_awaited()
    fw.remove_certificate_rules_for_ip.assert_not_awaited()


@pytest.mark.parametrize(
    "fault", ["expired", "future", "username", "zone", "source", "mac"]
)
async def test_issuer_does_not_reuse_another_or_invalid_intent(mgr, fake_db, fw, fault):
    result = await mgr.initiate_transition(
        SERIAL, "root", "192.168.100.9", mac_address=MAC
    )
    token = await mgr._get_pending_transition(SERIAL)
    assert result.success and token is not None
    if fault == "expired":
        token.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    elif fault == "future":
        token.created_at = datetime.now(UTC) + timedelta(seconds=30)
    elif fault == "username":
        token.username = "other"
    elif fault == "zone":
        token.target_zone = "trusted"
    elif fault == "source":
        token.source_ip = "192.168.100.8"
    else:
        token.mac_address = "aa:bb:cc:dd:ee:02"
    await mgr._store_token(token)
    again = await mgr.initiate_transition(
        SERIAL, "root", "192.168.100.9", mac_address=MAC
    )
    assert again.success is False
    assert again.token_id == ""
    assert fw.add_certificate_rule.await_count == 1
