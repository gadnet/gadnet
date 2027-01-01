from __future__ import annotations

import datetime as dt
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_certificates_helpers import CmdResult, FakeDb

from api.certificates.network import ip_binding as ib
from api.core.exceptions import NetworkError, ValidationError

UUID_A = "11111111-2222-3333-4444-555555555555"
UUID_B = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


@pytest.mark.parametrize("device_uuid", [None, UUID_A])
async def test_unbind_preserves_reverse_index_owned_by_another_device(
    fdb, fw, mgr, device_uuid
):
    await mgr.bind(
        "OLD", "192.168.1.2", device_uuid=device_uuid, create_firewall_rule=False
    )
    foreign = {"device_uuid": UUID_B, "certificate_serial": "NEW"}
    await fdb.set("ip_cert_binding:192.168.1.2", deepcopy(foreign))
    await mgr.unbind("OLD")
    assert fdb.store.get("ip_cert_binding:192.168.1.2") == foreign


@pytest.mark.parametrize("kind", ["redirect", "cert_uuid", "uuid_cert", "primary"])
async def test_unbind_preserves_reference_reassigned_before_deletion(
    fdb, fw, mgr, monkeypatch, kind
):
    await mgr.bind("OLD", "192.168.1.2", device_uuid=UUID_A, create_firewall_rule=False)
    primary = f"cert_ip_binding:device:{UUID_A}"
    replacement = deepcopy(fdb.store[primary])
    replacement["certificate_serial"] = "NEW"
    key, foreign = {
        "redirect": ("cert_ip_binding:OLD", {"device_uuid": UUID_B}),
        "cert_uuid": ("cert_device_uuid:OLD", {"device_uuid": UUID_B}),
        "uuid_cert": (f"device_uuid_cert:{UUID_A}", {"certificate_serial": "NEW"}),
        "primary": (primary, replacement),
    }[kind]
    cleanup = mgr._delete_binding_data

    async def replace_before_delete(*args, **kwargs):
        await fdb.set(key, deepcopy(foreign))
        return await cleanup(*args, **kwargs)

    monkeypatch.setattr(mgr, "_delete_binding_data", replace_before_delete)
    await mgr.unbind_by_uuid(UUID_A, expected_serial="OLD")
    assert fdb.store.get(key) == foreign


@pytest.fixture
def fdb(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(ib, "_get_db", lambda: db)
    monkeypatch.setattr(ib, "_touch_persist_throttle", ib.PersistThrottle())
    return db


@pytest.fixture
def fw(monkeypatch):
    import api.network.firewall as fwmod

    fake = MagicMock()
    fake.add_certificate_rule = AsyncMock(return_value="cert_rule_new")
    fake.remove_rule_by_id = AsyncMock(return_value=True)
    fake.update_ip_rule = AsyncMock(return_value=True)
    fake.compact_certificate_rule_index = AsyncMock(return_value=None)
    monkeypatch.setattr(fwmod, "firewall_manager", fake)
    return fake


@pytest.fixture
def mgr():
    return ib.CertificateIPBindingManager()


async def test_bind_invalid_ip_raises(fdb, mgr):
    with pytest.raises(ValidationError):
        await mgr.bind("SERIAL1", "not-an-ip", create_firewall_rule=False)


async def test_bind_legacy_without_uuid_writes_cert_key(fdb, mgr):
    binding = await mgr.bind(
        "SERIAL1", "192.168.1.20", create_firewall_rule=False, username="admin"
    )
    assert binding.ip_address == "192.168.1.20"
    assert fdb.store["cert_ip_binding:SERIAL1"]["certificate_serial"] == "SERIAL1"
    assert fdb.store["ip_cert_binding:192.168.1.20"] == {
        "device_uuid": None,
        "certificate_serial": "SERIAL1",
    }
    assert fdb.expires["cert_ip_binding:SERIAL1"] == 8 * 3600
    hist = fdb.store["cert_binding_history:SERIAL1"]
    assert hist[-1]["ip"] == "192.168.1.20"


async def test_binding_scan_does_not_drop_entries_when_scan_exceeds_count(fdb, mgr):
    for index in range(3):
        await mgr.bind(
            f"SERIAL{index}", f"192.168.1.{20 + index}", create_firewall_rule=False
        )
    keys = [f"cert_ip_binding:SERIAL{index}" for index in range(3)]
    fdb.scan = AsyncMock(return_value=(7, keys))
    bindings, cursor = await mgr.get_all_bindings(limit=1)
    assert cursor == 7
    assert {binding.certificate_serial for binding in bindings} == {
        "SERIAL0",
        "SERIAL1",
        "SERIAL2",
    }


async def test_bind_with_uuid_dual_writes_and_permanent(fdb, mgr):
    b = await mgr.bind(
        "SERIAL1",
        "192.168.1.21",
        device_uuid=UUID_A,
        duration_hours=0,
        create_firewall_rule=False,
        two_fa_verified=True,
        two_fa_method="pin",
    )
    assert b.expires_at is None
    assert b.two_fa_verified_at is not None
    assert fdb.store[f"cert_ip_binding:device:{UUID_A}"]["ip_address"] == (
        "192.168.1.21"
    )
    assert fdb.store["cert_ip_binding:SERIAL1"] == {"device_uuid": UUID_A}
    assert fdb.store["cert_device_uuid:SERIAL1"] == {"device_uuid": UUID_A}
    assert fdb.store[f"device_uuid_cert:{UUID_A}"] == {"certificate_serial": "SERIAL1"}
    assert fdb.expires[f"cert_ip_binding:device:{UUID_A}"] is None


async def test_bind_reuses_existing_uuid_and_replaces_binding(fdb, mgr):
    await mgr.bind(
        "SERIAL1", "192.168.1.21", device_uuid=UUID_A, create_firewall_rule=False
    )
    b = await mgr.bind("SERIAL1", "192.168.1.22", create_firewall_rule=False)
    assert b.device_uuid == UUID_A
    assert "ip_cert_binding:192.168.1.21" not in fdb.store
    assert fdb.store[f"cert_ip_binding:device:{UUID_A}"]["ip_address"] == (
        "192.168.1.22"
    )


async def test_bind_transition_keeps_permanent_binding(fdb, mgr):
    await mgr.bind(
        "SERIAL1",
        "192.168.1.5",
        device_uuid=UUID_A,
        duration_hours=0,
        create_firewall_rule=False,
    )
    await mgr.bind(
        "SERIAL1", "192.168.1.99", device_uuid=UUID_A, create_firewall_rule=False
    )
    assert fdb.store[f"cert_ip_binding:device:{UUID_A}"]["ip_address"] == (
        "192.168.1.5"
    )
    assert fdb.store["ip_cert_binding:192.168.1.99"]["device_uuid"] == UUID_A
    assert fdb.store["ip_cert_binding:192.168.1.5"]["device_uuid"] == UUID_A


async def test_bind_legacy_transition_keeps_permanent(fdb, mgr):
    await mgr.bind("SER", "192.168.1.5", duration_hours=0, create_firewall_rule=False)
    await mgr.bind("SER", "192.168.1.6", create_firewall_rule=False)
    assert fdb.store["cert_ip_binding:SER"]["ip_address"] == "192.168.1.5"
    assert "ip_cert_binding:192.168.1.6" in fdb.store


async def test_bind_takes_ip_from_other_device(fdb, mgr):
    await mgr.bind("S1", "192.168.1.30", device_uuid=UUID_A, create_firewall_rule=False)
    await mgr.bind("S2", "192.168.1.30", device_uuid=UUID_B, create_firewall_rule=False)
    assert f"cert_ip_binding:device:{UUID_A}" not in fdb.store
    assert fdb.store["ip_cert_binding:192.168.1.30"]["device_uuid"] == UUID_B


async def test_bind_takes_ip_from_other_legacy_cert(fdb, mgr):
    await mgr.bind("S1", "192.168.1.31", create_firewall_rule=False)
    await mgr.bind("S2", "192.168.1.31", create_firewall_rule=False)
    assert "cert_ip_binding:S1" not in fdb.store
    assert fdb.store["ip_cert_binding:192.168.1.31"]["certificate_serial"] == "S2"


async def test_bind_creates_firewall_rule_and_cleans_old(fdb, mgr, fw):
    fdb.store["firewall_cert_rules:S1"] = ["old_rule", "old_rule", "cert_rule_new"]
    b = await mgr.bind("S1", "192.168.1.40", zone="admin")
    assert b.firewall_rule_id == "cert_rule_new"
    fw.add_certificate_rule.assert_awaited_once()
    assert fw.add_certificate_rule.await_args.kwargs["current_ip"] == "192.168.1.40"
    fw.remove_rule_by_id.assert_awaited_once_with("old_rule")
    fw.compact_certificate_rule_index.assert_awaited_once_with("S1")


async def test_bind_skips_old_rule_created_after_start(fdb, mgr, fw):
    fdb.store["firewall_cert_rules:S1"] = ["recent"]
    fdb.store["firewall_rule:recent"] = {
        "created_at": (dt.datetime.now(dt.UTC) + dt.timedelta(seconds=5)).isoformat()
    }
    await mgr.bind("S1", "192.168.1.40")
    fw.remove_rule_by_id.assert_not_awaited()


async def test_bind_old_rule_removal_failure_non_fatal(fdb, mgr, fw):
    fdb.store["firewall_cert_rules:S1"] = ["old"]
    fw.remove_rule_by_id.side_effect = RuntimeError("boom")
    b = await mgr.bind("S1", "192.168.1.40")
    assert b.firewall_rule_id == "cert_rule_new"


async def test_bind_firewall_failure_raises_network_error(fdb, mgr, fw):
    fw.add_certificate_rule.side_effect = RuntimeError("iptables gone")
    with pytest.raises(NetworkError):
        await mgr.bind("S1", "192.168.1.40")


async def test_rule_created_since_variants(fdb):
    since = dt.datetime(2026, 1, 1, tzinfo=dt.UTC)
    fdb.store["firewall_rule:a"] = {"created_at": "2026-01-02T00:00:00"}
    fdb.store["firewall_rule:b"] = {"created_at": dt.datetime(2025, 1, 1)}
    fdb.store["firewall_rule:c"] = {"created_at": "garbage"}
    fdb.store["firewall_rule:d"] = {}
    m = ib.CertificateIPBindingManager
    assert await m._rule_created_since("a", since) is True
    assert await m._rule_created_since("b", since) is False
    assert await m._rule_created_since("c", since) is False
    assert await m._rule_created_since("d", since) is False
    assert await m._rule_created_since("missing", since) is False


async def test_update_ip_invalid(fdb, mgr):
    with pytest.raises(ValidationError):
        await mgr.update_ip("S1", "bad")


async def test_update_ip_no_binding(fdb, mgr):
    assert await mgr.update_ip("S1", "192.168.1.2") is False


async def test_update_ip_unchanged(fdb, mgr):
    await mgr.bind("S1", "192.168.1.2", create_firewall_rule=False)
    assert await mgr.update_ip("S1", "192.168.1.2") is True


async def test_update_ip_uuid_moves_reverse_and_firewall(fdb, mgr, fw):
    await mgr.bind("S1", "192.168.1.2", device_uuid=UUID_A)
    assert await mgr.update_ip(UUID_A, "192.168.1.3") is True
    assert "ip_cert_binding:192.168.1.2" not in fdb.store
    assert fdb.store["ip_cert_binding:192.168.1.3"]["certificate_serial"] == "S1"
    assert fdb.store[f"cert_ip_binding:device:{UUID_A}"]["ip_address"] == (
        "192.168.1.3"
    )
    fw.update_ip_rule.assert_awaited_once_with(
        rule_id="cert_rule_new", old_ip="192.168.1.2", new_ip="192.168.1.3"
    )


async def test_update_ip_legacy_firewall_failure_preserves_binding(fdb, mgr, fw):
    await mgr.bind("S1", "192.168.1.2")
    fw.update_ip_rule.side_effect = RuntimeError("x")
    before = deepcopy(fdb.store)
    assert await mgr.update_ip("S1", "192.168.1.4", identifier_type="cert") is False
    assert fdb.store == before


@pytest.mark.parametrize("ack", [False, None, 1])
async def test_update_ip_requires_confirmed_firewall_success_before_publishing(
    fdb, mgr, fw, ack
):
    await mgr.bind("S1", "192.168.1.2", device_uuid=UUID_A)
    before = deepcopy(fdb.store)
    fw.update_ip_rule.return_value = ack
    assert await mgr.update_ip(UUID_A, "192.168.1.4") is False
    assert fdb.store == before


async def test_update_ip_does_not_publish_before_firewall_confirmation(fdb, mgr, fw):
    await mgr.bind("S1", "192.168.1.2")
    checked = False

    async def confirm(**_kwargs):
        nonlocal checked
        assert fdb.store["cert_ip_binding:S1"]["ip_address"] == "192.168.1.2"
        assert "ip_cert_binding:192.168.1.2" in fdb.store
        assert "ip_cert_binding:192.168.1.4" not in fdb.store
        checked = True
        return True

    fw.update_ip_rule.side_effect = confirm
    assert await mgr.update_ip("S1", "192.168.1.4", identifier_type="cert") is True
    assert checked


async def test_unbind_missing_and_legacy_with_firewall(fdb, mgr, fw):
    assert await mgr.unbind("nope") is False
    await mgr.bind("S1", "192.168.1.2")
    fw.remove_rule_by_id.side_effect = RuntimeError("x")
    assert await mgr.unbind("S1") is False
    assert "cert_ip_binding:S1" in fdb.store
    fw.remove_rule_by_id.side_effect = None
    assert await mgr.unbind("S1") is True
    assert "cert_ip_binding:S1" not in fdb.store
    assert "ip_cert_binding:192.168.1.2" not in fdb.store


async def test_unbind_delegates_to_uuid(fdb, mgr, fw):
    await mgr.bind("S1", "192.168.1.2", device_uuid=UUID_A)
    fw.remove_rule_by_id.side_effect = RuntimeError("x")
    assert await mgr.unbind("S1") is False
    assert f"cert_ip_binding:device:{UUID_A}" in fdb.store
    fw.remove_rule_by_id.side_effect = None
    assert await mgr.unbind("S1") is True
    for key in (
        f"cert_ip_binding:device:{UUID_A}",
        "cert_ip_binding:S1",
        "cert_device_uuid:S1",
        f"device_uuid_cert:{UUID_A}",
    ):
        assert key not in fdb.store


async def test_unbind_by_uuid_edge_cases(fdb, mgr):
    assert await mgr.unbind_by_uuid("") is False
    assert await mgr.unbind_by_uuid(UUID_A) is False


@pytest.mark.parametrize("device_uuid", [None, UUID_A])
async def test_permanent_binding_is_not_kept_across_zone_change(fdb, mgr, device_uuid):
    await mgr.bind(
        "S1",
        "192.168.1.5",
        zone="admin",
        device_uuid=device_uuid,
        duration_hours=0,
        create_firewall_rule=False,
    )
    await mgr.bind(
        "S1",
        "192.168.1.99",
        zone="iot",
        device_uuid=device_uuid,
        create_firewall_rule=False,
    )
    binding = await mgr.get_binding("S1", identifier_type="cert")
    assert binding.zone == "iot"
    assert binding.ip_address == "192.168.1.99"
    assert "ip_cert_binding:192.168.1.5" not in fdb.store


@pytest.mark.parametrize("device_uuid", [None, UUID_A])
async def test_failed_firewall_removal_blocks_reassignment(fdb, mgr, fw, device_uuid):
    await mgr.bind("S1", "192.168.1.5", zone="admin", device_uuid=device_uuid)
    fw.remove_rule_by_id.return_value = False
    assert await mgr.unbind("S1") is False
    with pytest.raises(NetworkError):
        await mgr.bind("S1", "192.168.1.99", zone="iot", device_uuid=device_uuid)
    assert "ip_cert_binding:192.168.1.5" in fdb.store
    assert "ip_cert_binding:192.168.1.99" not in fdb.store


async def test_get_binding_variants(fdb, mgr):
    await mgr.bind("S1", "192.168.1.2", device_uuid=UUID_A, create_firewall_rule=False)
    assert (await mgr.get_binding(UUID_A)).certificate_serial == "S1"
    assert (await mgr.get_binding(UUID_A, "uuid")).ip_address == "192.168.1.2"
    assert (await mgr.get_binding("S1", "cert")).device_uuid == UUID_A
    assert await mgr.get_binding(UUID_B) is None
    assert await mgr.get_binding_by_uuid("") is None
    fdb.store[f"cert_ip_binding:device:{UUID_B}"] = {"junk": 1}
    assert await mgr.get_binding_by_uuid(UUID_B) is None
    fdb.store["cert_ip_binding:BAD"] = {"certificate_serial": "BAD"}
    assert await mgr._get_binding_by_cert("BAD") is None
    fdb.store["cert_ip_binding:EMPTY"] = {"device_uuid": None}
    assert await mgr._get_binding_by_cert("EMPTY") is None


async def test_identifiers_and_cert_for_ip(fdb, mgr):
    assert await mgr.get_identifiers_for_ip("10.0.0.1") == {
        "device_uuid": None,
        "certificate_serial": None,
    }
    assert await mgr.get_certificate_for_ip("10.0.0.1") is None
    await mgr.bind("S1", "192.168.1.2", device_uuid=UUID_A, create_firewall_rule=False)
    assert await mgr.get_certificate_for_ip("192.168.1.2") == "S1"
    assert await mgr.get_device_uuid_for_cert("S1") == UUID_A


async def test_resolve_device_uuid_for_cert_sources(fdb, mgr):
    fdb.store["cert_device_uuid:S1"] = {"device_uuid": UUID_A}
    assert await mgr.resolve_device_uuid_for_cert("S1") == UUID_A
    fdb.store["mac_cert_binding:aa:bb:cc:dd:ee:01"] = {
        "certificate_serial": "S1",
        "device_uuid": UUID_B,
        "created_at": "2026-01-01",
    }
    fdb.store["mac_cert_binding:aa:bb:cc:dd:ee:02"] = {
        "certificate_serial": "S1",
        "device_uuid": "older-uuid",
        "created_at": "2025-01-01",
    }
    fdb.store["mac_cert_binding:aa:bb:cc:dd:ee:03"] = "not-a-dict"
    fdb.store["mac_cert_binding:aa:bb:cc:dd:ee:04"] = {"certificate_serial": "OTHER"}
    assert await mgr.resolve_device_uuid_for_cert("S1", exclude={UUID_A}) == UUID_B
    fdb.store.pop("cert_device_uuid:S1")
    fdb.store["cert_ip_binding:S2"] = {"device_uuid": UUID_A}
    fdb.store[f"cert_ip_binding:device:{UUID_A}"] = {
        "certificate_serial": "S2",
        "ip_address": "192.168.1.3",
        "device_uuid": UUID_A,
    }
    assert await mgr.resolve_device_uuid_for_cert("S2") == UUID_A
    assert await mgr.resolve_device_uuid_for_cert("NONE") is None
    fdb.fail_get = True
    assert await mgr.resolve_device_uuid_for_cert("S1") is None


async def test_mark_and_reset_2fa(fdb, mgr):
    assert await mgr.mark_2fa_verified("missing") is False
    assert await mgr.reset_2fa_verified("missing") is False
    await mgr.bind("S1", "192.168.1.2", device_uuid=UUID_A, create_firewall_rule=False)
    await mgr.bind("S2", "192.168.1.3", duration_hours=0, create_firewall_rule=False)
    assert await mgr.mark_2fa_verified(UUID_A, method="passkey") is True
    row = fdb.store[f"cert_ip_binding:device:{UUID_A}"]
    assert row["two_fa_verified"] is True and row["two_fa_method"] == "passkey"
    assert await mgr.mark_2fa_verified("S2") is True
    assert fdb.store["cert_ip_binding:S2"]["two_fa_verified"] is True
    assert await mgr.reset_2fa_verified(UUID_A) is True
    assert fdb.store[f"cert_ip_binding:device:{UUID_A}"]["two_fa_verified"] is False
    assert await mgr.reset_2fa_verified("S2") is True
    assert fdb.store["cert_ip_binding:S2"]["two_fa_verified_at"] is None


async def test_touch_missing(fdb, mgr):
    assert await mgr.touch("missing") is False


async def test_touch_extends_ttl(fdb, mgr, monkeypatch):
    monkeypatch.setattr(ib, "_touch_persist_interval_sec", lambda: 0)
    await mgr.bind("S1", "192.168.1.2", device_uuid=UUID_A, create_firewall_rule=False)
    assert await mgr.touch(UUID_A) is True
    row = fdb.store[f"cert_ip_binding:device:{UUID_A}"]
    exp = dt.datetime.fromisoformat(row["expires_at"])
    assert exp > dt.datetime.now(dt.UTC) + dt.timedelta(hours=8, minutes=30)
    assert fdb.expires["ip_cert_binding:192.168.1.2"] >= 9 * 3600 - 5


async def test_touch_near_expiry_writes_warning_legacy(fdb, mgr):
    created = dt.datetime.now(dt.UTC) - dt.timedelta(hours=24)
    b = ib.CertificateIPBinding(
        certificate_serial="S9",
        ip_address="192.168.1.9",
        created_at=created,
        expires_at=dt.datetime.now(dt.UTC) + dt.timedelta(minutes=10),
    )
    fdb.store["cert_ip_binding:S9"] = b.model_dump(mode="json")
    assert await mgr.touch("S9") is True
    warn = fdb.store["cert_expiry_warning:S9"]
    assert warn["minutes_remaining"] <= 10
    assert fdb.expires["cert_expiry_warning:S9"] == 30 * 60


async def test_touch_permanent_without_extension(fdb, mgr):
    await mgr.bind("S3", "192.168.1.7", duration_hours=0, create_firewall_rule=False)
    assert await mgr.touch("S3", extend_ttl=False) is True
    assert fdb.expires["cert_ip_binding:S3"] is None


def test_touch_persist_interval_reads_config():
    with patch("api.core.config._get_system_value", return_value="42"):
        assert ib._touch_persist_interval_sec() == 42
    with patch("api.core.config._get_system_value", return_value="x"):
        assert ib._touch_persist_interval_sec() == 300


async def test_get_all_bindings_skips_redirects(fdb, mgr):
    await mgr.bind("S1", "192.168.1.2", create_firewall_rule=False)
    await mgr.bind("S2", "192.168.1.3", device_uuid=UUID_A, create_firewall_rule=False)
    bindings, cursor = await mgr.get_all_bindings(limit=10)
    serials = sorted(b.certificate_serial for b in bindings)
    assert serials == ["S1", "S2"]
    assert cursor == 0
    seen = set()
    cursor = 0
    while True:
        bindings, cursor = await mgr.get_all_bindings(limit=1, cursor=cursor)
        seen.update(binding.certificate_serial for binding in bindings)
        if cursor == 0:
            break
    assert seen == {"S1", "S2"}


async def test_add_to_history_trims(fdb, mgr):
    fdb.store["cert_binding_history:S1"] = [{"ip": str(i)} for i in range(100)]
    await mgr._add_to_history("S1", "192.168.1.1")
    hist = fdb.store["cert_binding_history:S1"]
    assert len(hist) == 100 and hist[-1]["ip"] == "192.168.1.1"


async def test_verify_jwt_claims(fdb, mgr):
    assert await mgr.verify_jwt_claims("A", "B", True) is False
    assert await mgr.verify_jwt_claims("S1", "S1", True) is False
    await mgr.bind("S1", "192.168.1.2", create_firewall_rule=False)
    assert await mgr.verify_jwt_claims("S1", "S1", False) is False
    assert await mgr.verify_jwt_claims("S1", "S1", True) is False
    await mgr.mark_2fa_verified("S1")
    assert await mgr.verify_jwt_claims("S1", "S1", True) is True


async def test_is_flat_mode_from_cache(mgr):
    from api.network.services import topology_detector as td

    with patch.object(
        td.TopologyDetector,
        "get_cached_topology",
        AsyncMock(return_value=td.NetworkTopology.FLAT_NETWORK),
    ):
        assert await mgr._is_flat_mode() is True
    with patch.object(
        td.TopologyDetector,
        "get_cached_topology",
        AsyncMock(return_value=td.NetworkTopology.VLAN_MANAGED),
    ):
        assert await mgr._is_flat_mode() is False


async def test_is_flat_mode_falls_back_to_zone_manager(mgr, monkeypatch):
    from api.network import zones
    from api.network.services import topology_detector as td

    monkeypatch.setattr(
        zones,
        "zone_manager",
        SimpleNamespace(_topology=td.NetworkTopology.FLAT_NETWORK),
    )
    with patch.object(
        td.TopologyDetector,
        "get_cached_topology",
        AsyncMock(side_effect=RuntimeError("no redis")),
    ):
        assert await mgr._is_flat_mode() is True
    monkeypatch.setattr(zones, "zone_manager", None)
    with patch.object(
        td.TopologyDetector, "get_cached_topology", AsyncMock(return_value=None)
    ):
        assert await mgr._is_flat_mode() is False


def _zone_mgr(start="192.168.1.2", end="192.168.1.4"):
    zm = MagicMock()
    zm.get_zone_info = AsyncMock(
        return_value=SimpleNamespace(dhcp_range_start=start, dhcp_range_end=end)
    )
    zm._topology = None
    return zm


async def test_reserve_static_ip_hash_allocation(fdb, mgr, monkeypatch):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    monkeypatch.setattr(mgr, "_check_ip_conflict", AsyncMock(return_value=False))
    ip = await mgr.reserve_static_ip_for_certificate("S1", username="admin")
    assert ip in {"192.168.1.2", "192.168.1.3", "192.168.1.4"}
    assert fdb.store["admin_static_ip:S1"]["ip_address"] == ip
    assert fdb.store[f"ip_cert_binding:{ip}"]["pending_transition"] is True
    assert await mgr.reserve_static_ip_for_certificate("S1") == ip
    assert await mgr.get_reserved_static_ip("S1") == ip
    assert await mgr.get_reserved_static_ip("none") is None


async def test_reserve_static_ip_nonce_and_conflict(fdb, mgr, monkeypatch):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    fdb.store["decline_nonce:S1"] = 3
    for ip in ("192.168.1.2", "192.168.1.3"):
        fdb.store[f"static_ip_cert:{ip}"] = {"certificate_serial": "other"}
    monkeypatch.setattr(mgr, "_check_ip_conflict", AsyncMock(return_value=True))
    ip = await mgr.reserve_static_ip_for_certificate("S1")
    assert ip == "192.168.1.4"


async def test_reserve_static_ip_conflict_exhausted(fdb, mgr, monkeypatch):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr(end="192.168.1.2"))
    fdb.store["static_ip_cert:192.168.1.2"] = {"certificate_serial": "other"}
    monkeypatch.setattr(mgr, "_check_ip_conflict", AsyncMock(return_value=True))
    assert await mgr.reserve_static_ip_for_certificate("S1") is None


async def test_reserve_static_ip_claimed_address_collision(fdb, mgr, monkeypatch):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr(end="192.168.1.3"))
    monkeypatch.setattr(mgr, "_check_ip_conflict", AsyncMock(return_value=False))
    fdb.store["static_ip_cert:192.168.1.2"] = {"certificate_serial": "x"}
    ip = await mgr.reserve_static_ip_for_certificate("S1")
    assert ip == "192.168.1.3"
    assert fdb.store["static_ip_cert:192.168.1.3"] == {"certificate_serial": "S1"}


async def test_reserve_static_ip_claimed_address_collision_exhausted(
    fdb, mgr, monkeypatch
):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr(end="192.168.1.2"))
    monkeypatch.setattr(mgr, "_check_ip_conflict", AsyncMock(return_value=False))
    fdb.store["static_ip_cert:192.168.1.2"] = {"certificate_serial": "x"}
    assert await mgr.reserve_static_ip_for_certificate("S1") is None


async def test_reserve_static_ip_preferred_collision_selects_available(
    fdb, mgr, monkeypatch
):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    fdb.store["static_ip_cert:192.168.1.50"] = {"certificate_serial": "other"}
    dhcp = AsyncMock(return_value=True)
    monkeypatch.setattr(mgr, "_create_dhcp_static_reservation", dhcp)
    ip = await mgr.reserve_static_ip_for_certificate(
        "S1",
        mac_address="aa:bb:cc:dd:ee:ff",
        preferred_ip="192.168.1.50",
        lease_time=120,
    )
    assert ip == "192.168.1.2"
    assert fdb.store["admin_static_ip:S1"]["lease_time"] == 120
    assert "S1" in fdb.sets["admin_static_ips:index"]
    dhcp.assert_awaited_once_with(
        "aa:bb:cc:dd:ee:ff", "192.168.1.2", None, lease_time=120
    )


async def test_reserve_static_ip_preferred_collision_exhausted(fdb, mgr, monkeypatch):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr(end="192.168.1.2"))
    fdb.store["static_ip_cert:192.168.1.2"] = {"certificate_serial": "other"}
    assert (
        await mgr.reserve_static_ip_for_certificate("S1", preferred_ip="192.168.1.2")
        is None
    )


async def test_reserve_static_ip_config_fallback_flat_and_vlan(fdb, mgr, monkeypatch):
    from api.network import zones

    zm = MagicMock()
    zm.get_zone_info = AsyncMock(side_effect=RuntimeError("down"))
    monkeypatch.setattr(zones, "zone_manager", zm)
    monkeypatch.setattr(mgr, "_check_ip_conflict", AsyncMock(return_value=False))
    cfg = SimpleNamespace(
        network=SimpleNamespace(
            FLAT_ADMIN_IP_START="192.168.1.2",
            FLAT_ADMIN_IP_END="192.168.1.2",
            ADMIN_STATIC_IP_START="192.168.5.10",
            ADMIN_STATIC_IP_END="192.168.5.10",
        )
    )
    monkeypatch.setattr(ib, "get_config", lambda: cfg)
    monkeypatch.setattr(mgr, "_is_flat_mode", AsyncMock(return_value=True))
    assert await mgr.reserve_static_ip_for_certificate("F1") == "192.168.1.2"
    monkeypatch.setattr(mgr, "_is_flat_mode", AsyncMock(return_value=False))
    assert await mgr.reserve_static_ip_for_certificate("V1") == "192.168.5.10"


async def test_reserve_static_ip_invalid_range(fdb, mgr, monkeypatch):
    from api.network import zones

    monkeypatch.setattr(
        zones, "zone_manager", _zone_mgr(start="192.168.1.9", end="192.168.1.2")
    )
    assert await mgr.reserve_static_ip_for_certificate("S1") is None


async def test_reserve_static_ip_unexpected_error(fdb, mgr, monkeypatch):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    fdb.fail_get = True
    assert await mgr.reserve_static_ip_for_certificate("S1") is None


async def test_check_ip_conflict(mgr):
    from api.infrastructure.system import command_executor as ce

    with patch.object(
        ce.CommandExecutor,
        "execute_validated_command",
        AsyncMock(return_value=CmdResult(1)),
    ) as m:
        assert await mgr._check_ip_conflict("192.168.1.2") is True
        assert m.await_args.kwargs["cmd"][-1] == "192.168.1.2"
    with patch.object(
        ce.CommandExecutor,
        "execute_validated_command",
        AsyncMock(return_value=CmdResult(0)),
    ):
        assert await mgr._check_ip_conflict("192.168.1.2") is False
    with patch.object(
        ce.CommandExecutor,
        "execute_validated_command",
        AsyncMock(side_effect=OSError("no arping")),
    ):
        assert await mgr._check_ip_conflict("192.168.1.2") is False


async def test_pool_utilization(fdb, mgr):
    import ipaddress

    s, e = ipaddress.IPv4Address("10.0.0.1"), ipaddress.IPv4Address("10.0.0.4")
    for ip in ("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"):
        fdb.store[f"static_ip_cert:{ip}"] = {"certificate_serial": ip}
    res = await mgr.get_pool_utilization(s, e)
    assert res["used"] == 4 and res["critical"] is True and res["available"] == 0
    fdb.store.clear()
    res = await mgr.get_pool_utilization(s, e)
    assert res["utilization_percent"] == 0.0 and res["warning"] is False


async def test_pool_utilization_range_lookup(fdb, mgr, monkeypatch):
    monkeypatch.setattr(
        mgr, "_get_admin_ip_range", AsyncMock(return_value=(None, None))
    )
    res = await mgr.get_pool_utilization()
    assert res["error"] == "Could not determine admin IP range"
    monkeypatch.setattr(
        mgr, "_get_admin_ip_range", AsyncMock(side_effect=RuntimeError("x"))
    )
    res = await mgr.get_pool_utilization()
    assert res["error"] == "x"


async def test_strict_admin_pool_batches_reservations_and_propagates_read_failure(
    mgr, monkeypatch
):
    from ipaddress import IPv4Address

    read = AsyncMock(side_effect=[[{"certificate_serial": "A"}, None], [None]])
    monkeypatch.setattr(
        ib, "_get_db", lambda: SimpleNamespace(mget_confirmed_records=read)
    )
    monkeypatch.setattr(ib, "REDIS_SCAN_BATCH_SIZE", 2)
    start = IPv4Address("192.0.2.2")
    stop = IPv4Address("192.0.2.4")

    result = await mgr.get_pool_utilization(start, stop, strict=True)

    assert result["used"] == 1 and result["available"] == 2
    assert [row.args[0] for row in read.await_args_list] == [
        ["static_ip_cert:192.0.2.2", "static_ip_cert:192.0.2.3"],
        ["static_ip_cert:192.0.2.4"],
    ]
    read.side_effect = RuntimeError("unavailable")
    result = await mgr.get_pool_utilization(start, stop, strict=True)
    assert result["error"] == "unavailable"
    result = await mgr.get_pool_utilization(stop, start, strict=True)
    assert result["error"] == "Invalid admin IP range"


async def test_get_admin_ip_range(mgr, monkeypatch):
    from api.network.zones import manager as zmgr

    zone = SimpleNamespace(
        flat_mode_ip_start="192.168.1.2",
        flat_mode_ip_end="192.168.1.10",
        dhcp_range_start=None,
        dhcp_range_end=None,
    )
    monkeypatch.setattr(zmgr, "zone_manager", SimpleNamespace(zones={"admin": zone}))
    s, e = await mgr._get_admin_ip_range()
    assert (str(s), str(e)) == ("192.168.1.2", "192.168.1.10")

    monkeypatch.setattr(zmgr, "zone_manager", SimpleNamespace(zones={}))
    cfg = SimpleNamespace(
        network=SimpleNamespace(
            FLAT_ADMIN_IP_START="192.168.1.2",
            FLAT_ADMIN_IP_END="192.168.1.3",
            ADMIN_STATIC_IP_START="192.168.5.10",
            ADMIN_STATIC_IP_END="192.168.5.50",
        )
    )
    monkeypatch.setattr("api.core.config.get_config", lambda: cfg)
    monkeypatch.setattr(mgr, "_is_flat_mode", AsyncMock(return_value=True))
    assert str((await mgr._get_admin_ip_range())[1]) == "192.168.1.3"
    monkeypatch.setattr(mgr, "_is_flat_mode", AsyncMock(return_value=False))
    assert str((await mgr._get_admin_ip_range())[1]) == "192.168.5.50"
    monkeypatch.setattr(mgr, "_is_flat_mode", AsyncMock(side_effect=RuntimeError()))
    assert await mgr._get_admin_ip_range() == (None, None)


async def test_drop_other_reservations(fdb, mgr):
    fdb.store["dhcp_reservation:AA:AA:AA:AA:AA:01"] = {"ip_address": "192.168.1.9"}
    fdb.store["dhcp_reservation:aa:aa:aa:aa:aa:02"] = {"ip_address": "192.168.1.9"}
    fdb.store["dhcp_reservation:aa:aa:aa:aa:aa:03"] = {"ip_address": "192.168.1.8"}
    removed = await mgr._drop_other_reservations_for_ip(
        "aa:aa:aa:aa:aa:01", "192.168.1.9"
    )
    assert removed == ["aa:aa:aa:aa:aa:02"]
    assert "dhcp_reservation:aa:aa:aa:aa:aa:03" in fdb.store
    fdb.fail_get = True
    fdb.store["dhcp_reservation:aa:aa:aa:aa:aa:04"] = {}
    assert await mgr._drop_other_reservations_for_ip("x", "192.168.1.9") == []


@pytest.fixture
def executor(monkeypatch):
    from api.infrastructure.system import command_executor as ce
    from api.network.zones.services.dhcp_service import DHCPService

    calls = []

    async def fake(cmd, **kw):
        calls.append(cmd)
        return CmdResult(0)

    monkeypatch.setattr(ce.CommandExecutor, "execute_validated_command", fake)
    monkeypatch.setattr(DHCPService, "restart_dnsmasq", AsyncMock(return_value=True))
    monkeypatch.setattr(DHCPService, "reload_dnsmasq", AsyncMock(return_value=True))
    return calls


async def test_dhcp_reservation_invalid_mac(fdb, mgr, executor):
    assert await mgr._create_dhcp_static_reservation("zz", "192.168.1.2") is False
    assert executor == []


async def test_dhcp_reservation_flat_mode(fdb, mgr, executor, dhcp_publication):
    ok = await mgr._create_dhcp_static_reservation(
        "aa:bb:cc:dd:ee:ff", "192.168.1.2", "phone"
    )
    assert ok is True
    dhcp_publication.generated.assert_awaited_once_with("admin", raise_on_error=True)
    dhcp_publication.reloaded.assert_awaited_once()
    assert fdb.store["dhcp_reservation:aa:bb:cc:dd:ee:ff"]["hostname"] == "phone"


async def test_dhcp_reservation_vlan_writes_file(fdb, mgr, executor, monkeypatch):
    from api.network import zones
    from api.network.zones.services.dhcp_service import DHCPService

    monkeypatch.setattr(zones, "zone_manager", SimpleNamespace(_topology=None))
    real_open = open

    def fake_open(path, *a, **kw):
        if str(path) == "/etc/dnsmasq.d/admin-static.conf":
            raise FileNotFoundError(path)
        return real_open(path, *a, **kw)

    monkeypatch.setattr("builtins.open", fake_open)
    ok = await mgr._create_dhcp_static_reservation(
        "aa:bb:cc:dd:ee:ff", "192.168.5.10", "phone", lease_time=120
    )
    assert ok is True
    assert ["mkdir", "-p", "/etc/dnsmasq.d"] in executor
    DHCPService.restart_dnsmasq.assert_awaited_once()
    mv = [c for c in executor if c[0] == "mv"]
    assert mv and mv[0][2] == "/etc/dnsmasq.d/admin-static.conf"


async def test_dhcp_reservation_mv_failure(fdb, mgr, executor, monkeypatch):
    from api.infrastructure.system import command_executor as ce
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", SimpleNamespace(_topology=None))

    async def fake(cmd, **kw):
        return CmdResult(1, stderr="denied") if cmd[0] == "mv" else CmdResult(0)

    monkeypatch.setattr(ce.CommandExecutor, "execute_validated_command", fake)
    real_open = open

    def fake_open(path, *a, **kw):
        if str(path) == "/etc/dnsmasq.d/admin-static.conf":
            raise FileNotFoundError(path)
        return real_open(path, *a, **kw)

    monkeypatch.setattr("builtins.open", fake_open)
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", "192.168.5.10")
        is False
    )


async def test_cleanup_stale_admin_static_conf(mgr, executor, monkeypatch, tmp_path):
    from api.network import zones
    from api.network.services.topology_detector import NetworkTopology

    monkeypatch.setattr("os.path.exists", lambda p: False)
    assert await mgr.cleanup_stale_admin_static_conf() is False

    monkeypatch.setattr("os.path.exists", lambda p: True)
    monkeypatch.setattr(zones, "zone_manager", SimpleNamespace(_topology=None))
    assert await mgr.cleanup_stale_admin_static_conf() is False

    monkeypatch.setattr(
        zones, "zone_manager", SimpleNamespace(_topology=NetworkTopology.FLAT_NETWORK)
    )
    conf = tmp_path / "admin-static.conf"
    conf.write_text("# header\ndhcp-host=aa:bb:cc:dd:ee:ff,192.168.1.2\n")
    real_open = open
    monkeypatch.setattr(
        "builtins.open",
        lambda p, *a, **k: real_open(
            conf if str(p) == "/etc/dnsmasq.d/admin-static.conf" else p, *a, **k
        ),
    )
    assert await mgr.cleanup_stale_admin_static_conf() is True
    assert ["rm", "-f", "/etc/dnsmasq.d/admin-static.conf"] in executor
    conf.write_text("# nothing\n")
    assert await mgr.cleanup_stale_admin_static_conf() is False


async def test_bind_with_static_ip(fdb, mgr, monkeypatch):
    monkeypatch.setattr(
        mgr, "reserve_static_ip_for_certificate", AsyncMock(return_value=None)
    )
    assert await mgr.bind_with_static_ip("S1") is None
    monkeypatch.setattr(
        mgr,
        "reserve_static_ip_for_certificate",
        AsyncMock(return_value="192.168.1.2"),
    )
    b = await mgr.bind_with_static_ip("S1", create_firewall_rule=False)
    assert b.ip_address == "192.168.1.2"


async def test_is_passkey_cert(fdb):
    assert await ib.is_passkey_cert(None) is False
    assert await ib.is_passkey_cert("webauthn:abc") is True
    fdb.store["cert_pin:S1"] = {"two_fa_method": "passkey"}
    fdb.store["cert_pin:S2"] = {"two_fa_method": "pin"}
    assert await ib.is_passkey_cert("S1") is True
    assert await ib.is_passkey_cert("S2") is False
    fdb.fail_get = True
    assert await ib.is_passkey_cert("S1") is False


@pytest.mark.parametrize("device_uuid", [None, UUID_A])
async def test_mark_2fa_refuses_failed_persistence(fdb, mgr, monkeypatch, device_uuid):
    await mgr.bind(
        "S1", "192.168.1.2", device_uuid=device_uuid, create_firewall_rule=False
    )
    monkeypatch.setattr(fdb, "set", AsyncMock(return_value=False))
    assert await mgr.mark_2fa_verified(device_uuid or "S1") is False


async def test_update_ip_preserves_a_foreign_old_reverse_lookup(fdb, mgr, fw):
    await mgr.bind("S1", "192.168.1.2")
    foreign = {"device_uuid": UUID_B, "certificate_serial": "S2"}
    await fdb.set("ip_cert_binding:192.168.1.2", foreign)
    assert await mgr.update_ip("S1", "192.168.1.4", identifier_type="cert") is True
    assert fdb.store["ip_cert_binding:192.168.1.2"] == foreign
    assert fdb.store["ip_cert_binding:192.168.1.4"]["certificate_serial"] == "S1"


@pytest.mark.parametrize("device_uuid", [None, UUID_A])
@pytest.mark.parametrize(
    "target_owner",
    [
        {"device_uuid": UUID_B, "certificate_serial": "S2"},
        {"device_uuid": UUID_B, "certificate_serial": "S1"},
        {"device_uuid": UUID_A, "certificate_serial": "S2"},
        "invalid-owner",
    ],
)
async def test_update_ip_preserves_foreign_or_invalid_target(
    fdb, mgr, fw, device_uuid, target_owner
):
    await mgr.bind("S1", "192.168.1.2", device_uuid=device_uuid)
    await fdb.set("ip_cert_binding:192.168.1.4", target_owner)
    before = deepcopy(fdb.store)
    assert await mgr.update_ip("S1", "192.168.1.4", identifier_type="cert") is False
    assert fdb.store == before
    fw.update_ip_rule.assert_not_awaited()


@pytest.mark.parametrize("device_uuid", [None, UUID_A])
@pytest.mark.parametrize("ack", [False, None, 1])
async def test_update_ip_does_not_retire_source_after_unconfirmed_target_write(
    fdb, mgr, fw, monkeypatch, device_uuid, ack
):
    await mgr.bind("S1", "192.168.1.2", device_uuid=device_uuid)
    before = deepcopy(fdb.store)
    write = fdb.set

    async def refuse_target(key, value, **kwargs):
        if key == "ip_cert_binding:192.168.1.4":
            return ack
        return await write(key, value, **kwargs)

    monkeypatch.setattr(fdb, "set", refuse_target)
    assert await mgr.update_ip("S1", "192.168.1.4", identifier_type="cert") is False
    assert fdb.store == before
    fw.update_ip_rule.assert_awaited_once()


@pytest.mark.parametrize("device_uuid", [None, UUID_A])
async def test_update_ip_accepts_a_target_lookup_already_owned_by_the_binding(
    fdb, mgr, fw, device_uuid
):
    await mgr.bind("S1", "192.168.1.2", device_uuid=device_uuid)
    await fdb.set(
        "ip_cert_binding:192.168.1.4",
        {"device_uuid": device_uuid, "certificate_serial": "S1"},
    )
    assert await mgr.update_ip("S1", "192.168.1.4", identifier_type="cert") is True
    assert "ip_cert_binding:192.168.1.2" not in fdb.store
    fw.update_ip_rule.assert_awaited_once()


@pytest.mark.parametrize(
    "device_uuid,failed_kind",
    [
        (None, "reverse"),
        (None, "primary"),
        (UUID_A, "reverse"),
        (UUID_A, "redirect"),
        (UUID_A, "cert_uuid"),
        (UUID_A, "uuid_cert"),
        (UUID_A, "primary"),
    ],
)
@pytest.mark.parametrize("ack", [None, False, 1])
async def test_unbind_requires_confirmed_deletion_and_preserves_receipt(
    fdb, mgr, fw, monkeypatch, device_uuid, ack, failed_kind
):
    await mgr.bind("S1", "192.168.1.2", device_uuid=device_uuid)
    primary = (
        "cert_ip_binding:S1"
        if device_uuid is None
        else f"cert_ip_binding:device:{device_uuid}"
    )
    failed = {
        "reverse": "ip_cert_binding:192.168.1.2",
        "primary": primary,
        "redirect": "cert_ip_binding:S1",
        "cert_uuid": "cert_device_uuid:S1",
        "uuid_cert": f"device_uuid_cert:{device_uuid}",
    }[failed_kind]
    delete, confirmed = fdb.delete, fdb.delete_durable

    async def fail_delete(key):
        if key == failed:
            return ack
        return await delete(key)

    async def fail_confirmed(key):
        if key == failed:
            return ack
        return await confirmed(key)

    monkeypatch.setattr(fdb, "delete", fail_delete)
    monkeypatch.setattr(fdb, "delete_durable", fail_confirmed)
    assert await mgr.unbind("S1") is False
    assert primary in fdb.store
    monkeypatch.setattr(fdb, "delete", delete)
    monkeypatch.setattr(fdb, "delete_durable", confirmed)
    assert await mgr.unbind("S1") is True
    assert primary not in fdb.store and failed not in fdb.store


@pytest.mark.parametrize("device_uuid", [None, UUID_A])
@pytest.mark.parametrize("ack", [None, 1])
async def test_unbind_rejects_unconfirmed_firewall_removal(
    fdb, mgr, fw, device_uuid, ack
):
    await mgr.bind("S1", "192.168.1.2", device_uuid=device_uuid)
    before = deepcopy(fdb.store)
    fw.remove_rule_by_id.return_value = ack
    assert await mgr.unbind("S1") is False
    assert fdb.store == before


async def test_binding_errors_do_not_log_record_values(fdb, mgr, caplog):
    fdb.store["cert_ip_binding:S1"] = {"username": "sensitive-binding-marker"}
    assert await mgr.get_binding("S1", identifier_type="cert") is None
    with pytest.raises(NetworkError):
        await mgr.get_binding("S1", identifier_type="cert", strict=True)
    assert "sensitive-binding-marker" not in caplog.text


@pytest.mark.parametrize("kind", ["cert", "uuid", "redirect"])
async def test_strict_binding_lookup_rejects_mismatched_identity(fdb, mgr, fw, kind):
    await mgr.bind("S1", "192.168.1.2", device_uuid=UUID_A, create_firewall_rule=False)
    await mgr.bind("S2", "192.168.1.3", device_uuid=UUID_B, create_firewall_rule=False)
    if kind == "cert":
        fdb.store["cert_ip_binding:S1"] = deepcopy(
            fdb.store[f"cert_ip_binding:device:{UUID_B}"]
        )
    elif kind == "uuid":
        fdb.store[f"cert_ip_binding:device:{UUID_A}"]["device_uuid"] = UUID_B
    else:
        fdb.store["cert_ip_binding:S1"] = {"device_uuid": UUID_B}
    before = deepcopy(fdb.store)
    with pytest.raises(NetworkError):
        await mgr.unbind("S1")
    assert fdb.store == before
    fw.remove_rule_by_id.assert_not_awaited()


@pytest.mark.parametrize("device_uuid", [None, UUID_A])
@pytest.mark.parametrize(
    "mutation", ["touch", "mark_2fa_verified", "reset_2fa_verified", "update_ip"]
)
async def test_binding_writer_and_retirement_serialize_across_managers(
    fdb, fw, mgr, monkeypatch, tmp_path, device_uuid, mutation
):
    import asyncio

    from api.auth import security_lock as lock_module

    monkeypatch.setattr(lock_module, "_lock_directory", lambda: tmp_path)
    await mgr.bind(
        "OLD", "192.168.1.2", device_uuid=device_uuid, create_firewall_rule=False
    )
    other = ib.CertificateIPBindingManager()
    captured, release = asyncio.Event(), asyncio.Event()
    get_binding = mgr.get_binding

    async def capture_binding(*args, **kwargs):
        binding = await get_binding(*args, **kwargs)
        captured.set()
        await release.wait()
        return binding

    monkeypatch.setattr(mgr, "get_binding", capture_binding)
    args = ("OLD", "192.168.1.3") if mutation == "update_ip" else ("OLD",)
    writer = asyncio.create_task(getattr(mgr, mutation)(*args))
    retirement = None
    try:
        await asyncio.wait_for(captured.wait(), 2)
        retirement = asyncio.create_task(other.unbind("OLD"))
        await asyncio.sleep(0)
        retirement_waited = not retirement.done()
    finally:
        release.set()
        await writer
        if retirement is not None:
            assert await retirement is True
    assert retirement_waited
    assert await other.get_binding("OLD", identifier_type="cert", strict=True) is None
    assert "ip_cert_binding:192.168.1.2" not in fdb.store
    assert "ip_cert_binding:192.168.1.3" not in fdb.store


async def test_binding_mutation_reenters_existing_ips_lock_for_firewall_and_replacement(
    fdb, fw, mgr, monkeypatch, tmp_path
):
    import asyncio

    from api.auth import security_lock as lock_module

    monkeypatch.setattr(lock_module, "_lock_directory", lambda: tmp_path)
    await mgr.bind("OLD", "192.168.1.2", device_uuid=UUID_A, create_firewall_rule=False)

    async def create_rule(**kwargs):
        async with lock_module.security_lock(lock_module.IPS_MUTATION_LOCK_KEY):
            return "nested-rule"

    fw.add_certificate_rule.side_effect = create_rule
    async with asyncio.timeout(2):
        async with lock_module.security_lock(lock_module.IPS_MUTATION_LOCK_KEY):
            binding = await mgr.bind("NEW", "192.168.1.3", device_uuid=UUID_A)
    assert binding.firewall_rule_id == "nested-rule"
    assert await mgr.get_binding("OLD", identifier_type="cert", strict=True) is None
    assert (
        await mgr.get_binding_by_uuid(UUID_A, strict=True)
    ).certificate_serial == "NEW"


async def test_cancelled_binding_waiter_does_not_inherit_parent_lock_or_write(
    fdb, fw, mgr, monkeypatch, tmp_path
):
    import asyncio

    from api.auth import security_lock as lock_module

    monkeypatch.setattr(lock_module, "_lock_directory", lambda: tmp_path)
    async with lock_module.security_lock(lock_module.IPS_MUTATION_LOCK_KEY):
        waiter = asyncio.create_task(
            mgr.bind("WAITING", "192.168.1.2", create_firewall_rule=False)
        )
        try:
            await asyncio.sleep(0)
            assert not waiter.done()
            assert not fdb.store
        finally:
            waiter.cancel()
            with pytest.raises(asyncio.CancelledError):
                await waiter
    assert not fdb.store
    async with asyncio.timeout(2):
        await mgr.bind("AFTER", "192.168.1.3", create_firewall_rule=False)
    assert await mgr.get_binding("AFTER", identifier_type="cert") is not None


@pytest.mark.parametrize("device_uuid", [None, UUID_A])
async def test_replacement_bind_waits_for_retirement_on_another_manager(
    fdb, fw, mgr, monkeypatch, tmp_path, device_uuid
):
    import asyncio

    from api.auth import security_lock as lock_module

    monkeypatch.setattr(lock_module, "_lock_directory", lambda: tmp_path)
    await mgr.bind(
        "OLD", "192.168.1.2", device_uuid=device_uuid, create_firewall_rule=False
    )
    other = ib.CertificateIPBindingManager()
    entered, release = asyncio.Event(), asyncio.Event()
    cleanup = mgr._delete_binding_data

    async def pause_cleanup(*args, **kwargs):
        entered.set()
        await release.wait()
        return await cleanup(*args, **kwargs)

    monkeypatch.setattr(mgr, "_delete_binding_data", pause_cleanup)
    retiring = asyncio.create_task(mgr.unbind("OLD"))
    replacing = None
    try:
        await asyncio.wait_for(entered.wait(), 2)
        replacing = asyncio.create_task(
            other.bind(
                "NEW",
                "192.168.1.2",
                device_uuid=device_uuid,
                create_firewall_rule=False,
            )
        )
        await asyncio.sleep(0)
        replacement_waited = not replacing.done()
    finally:
        release.set()
        assert await retiring is True
        if replacing is not None:
            await replacing
    assert replacement_waited
    binding = await other.get_binding("NEW", identifier_type="cert", strict=True)
    assert binding is not None and binding.ip_address == "192.168.1.2"
    assert fdb.store["ip_cert_binding:192.168.1.2"]["certificate_serial"] == "NEW"


async def test_default_reserved_ip_lookup_does_not_probe_durable_backends(
    fdb, mgr, monkeypatch
):
    fdb.store["admin_static_ip:S1"] = {"ip_address": "192.168.1.9"}
    confirm = AsyncMock(return_value=False)
    monkeypatch.setattr(fdb, "confirm_durable_value", confirm)
    assert await mgr.get_reserved_static_ip("S1") == "192.168.1.9"
    assert await mgr.get_reserved_static_ip("missing") is None
    confirm.assert_not_awaited()


@pytest.mark.parametrize("stage", ["dhcp", "transition"])
@pytest.mark.parametrize("ack", [None, False, 1])
async def test_static_reservation_retries_unconfirmed_publication_stage(
    fdb, mgr, monkeypatch, stage, ack
):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    dhcp = AsyncMock(return_value=True)
    monkeypatch.setattr(mgr, "_create_dhcp_static_reservation", dhcp)
    write = fdb.set

    async def failed_write(key, *args, **kwargs):
        if stage == "transition" and key == "ip_cert_binding:192.168.1.2":
            return ack
        return await write(key, *args, **kwargs)

    monkeypatch.setattr(fdb, "set", failed_write)
    if stage == "dhcp":
        dhcp.return_value = ack
    assert (
        await mgr.reserve_static_ip_for_certificate(
            "S1", mac_address="aa:bb:cc:dd:ee:ff", preferred_ip="192.168.1.2"
        )
        is None
    )
    monkeypatch.setattr(fdb, "set", write)
    dhcp.return_value = True
    assert (
        await mgr.reserve_static_ip_for_certificate(
            "S1", mac_address="aa:bb:cc:dd:ee:ff", preferred_ip="192.168.1.2"
        )
        == "192.168.1.2"
    )
    assert fdb.store["ip_cert_binding:192.168.1.2"]["certificate_serial"] == "S1"


async def test_static_reservation_preserves_foreign_transition_owner(
    fdb, mgr, monkeypatch
):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    foreign = {"certificate_serial": "OTHER", "device_uuid": UUID_B}
    fdb.store["ip_cert_binding:192.168.1.2"] = foreign.copy()
    assert (
        await mgr.reserve_static_ip_for_certificate("S1", preferred_ip="192.168.1.2")
        is None
    )
    assert fdb.store["ip_cert_binding:192.168.1.2"] == foreign


@pytest.mark.parametrize("ack", [None, False, 1])
async def test_static_reservation_requires_transition_readback(
    fdb, mgr, monkeypatch, ack
):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    confirm = fdb.confirm_durable_value

    async def unknown_transition(key, value):
        if key == "ip_cert_binding:192.168.1.2":
            return ack
        return await confirm(key, value)

    monkeypatch.setattr(fdb, "confirm_durable_value", unknown_transition)
    assert (
        await mgr.reserve_static_ip_for_certificate("S1", preferred_ip="192.168.1.2")
        is None
    )
    monkeypatch.setattr(fdb, "confirm_durable_value", confirm)
    assert (
        await mgr.reserve_static_ip_for_certificate("S1", preferred_ip="192.168.1.2")
        == "192.168.1.2"
    )


@pytest.mark.parametrize("ack", [None, False, 1, 2, "1"])
async def test_static_reservation_rejects_ambiguous_claim_result(
    fdb, mgr, monkeypatch, ack
):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    monkeypatch.setattr(fdb, "claim_durable", AsyncMock(return_value=ack))
    assert (
        await mgr.reserve_static_ip_for_certificate("S1", preferred_ip="192.168.1.2")
        is None
    )
    assert "ip_cert_binding:192.168.1.2" not in fdb.store


async def test_static_reservation_preserves_live_owned_reverse(fdb, mgr, monkeypatch):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    live = {
        "certificate_serial": "S1",
        "device_uuid": UUID_A,
        "live_metadata": "retained",
    }
    fdb.store["ip_cert_binding:192.168.1.2"] = live.copy()
    assert (
        await mgr.reserve_static_ip_for_certificate(
            "S1", preferred_ip="192.168.1.2", device_uuid=UUID_A
        )
        == "192.168.1.2"
    )
    assert fdb.store["ip_cert_binding:192.168.1.2"] == live


@pytest.mark.parametrize("preferred", ["not-an-ip", "192.168.1.2/24"])
async def test_static_reservation_rejects_invalid_preferred_address(
    fdb, mgr, monkeypatch, preferred
):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    claim = AsyncMock(return_value=True)
    monkeypatch.setattr(fdb, "claim_durable", claim)
    assert (
        await mgr.reserve_static_ip_for_certificate("S1", preferred_ip=preferred)
        is None
    )
    claim.assert_not_awaited()


async def test_static_reservation_serializes_publication_with_binding_move(
    fdb, fw, mgr, monkeypatch, tmp_path
):
    import asyncio

    from api.auth import security_lock as lock_module
    from api.network import zones

    monkeypatch.setattr(lock_module, "_lock_directory", lambda: tmp_path)
    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    await mgr.bind("S1", "192.168.1.3", create_firewall_rule=False)
    entered, release = asyncio.Event(), asyncio.Event()

    async def pause_dhcp(*args, **kwargs):
        entered.set()
        await release.wait()
        return True

    monkeypatch.setattr(mgr, "_create_dhcp_static_reservation", pause_dhcp)
    reserving = asyncio.create_task(
        mgr.reserve_static_ip_for_certificate(
            "S1", preferred_ip="192.168.1.2", mac_address="aa:bb:cc:dd:ee:ff"
        )
    )
    moving = None
    try:
        await asyncio.wait_for(entered.wait(), 2)
        moving = asyncio.create_task(
            ib.CertificateIPBindingManager().update_ip("S1", "192.168.1.4")
        )
        await asyncio.sleep(0)
        move_waited = not moving.done()
    finally:
        release.set()
        assert await reserving == "192.168.1.2"
        if moving is not None:
            assert await moving is True
    assert move_waited
    assert (
        await mgr.get_binding("S1", identifier_type="cert", strict=True)
    ).ip_address == "192.168.1.4"
    assert fdb.store["ip_cert_binding:192.168.1.2"]["pending_transition"] is True


@pytest.mark.parametrize("stage", ["admin_static_ip:S1", "static_ip_cert:192.168.1.2"])
@pytest.mark.parametrize("ack", [None, False, 1])
async def test_static_metadata_requires_confirmed_claim_before_dhcp_and_retries(
    fdb, mgr, monkeypatch, stage, ack
):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    dhcp = AsyncMock(return_value=True)
    monkeypatch.setattr(mgr, "_create_dhcp_static_reservation", dhcp)
    claim = fdb.claim_durable

    async def fail_claim(key, value):
        return ack if key == stage else await claim(key, value)

    monkeypatch.setattr(fdb, "claim_durable", fail_claim)
    assert (
        await mgr.reserve_static_ip_for_certificate(
            "S1", preferred_ip="192.168.1.2", mac_address="aa:bb:cc:dd:ee:ff"
        )
        is None
    )
    dhcp.assert_not_awaited()
    assert "ip_cert_binding:192.168.1.2" not in fdb.store
    monkeypatch.setattr(fdb, "claim_durable", claim)
    assert (
        await mgr.reserve_static_ip_for_certificate(
            "S1", preferred_ip="192.168.1.2", mac_address="aa:bb:cc:dd:ee:ff"
        )
        == "192.168.1.2"
    )
    assert fdb.store["static_ip_cert:192.168.1.2"] == {"certificate_serial": "S1"}
    assert fdb.store["admin_static_ip:S1"]["ip_address"] == "192.168.1.2"


@pytest.mark.parametrize(
    "record",
    [
        {},
        False,
        {"ip_address": "not-an-ip"},
        {"ip_address": "192.168.1.2", "certificate_serial": "OTHER"},
    ],
)
async def test_static_metadata_does_not_reallocate_over_invalid_existing_record(
    fdb, mgr, monkeypatch, record
):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    fdb.store["admin_static_ip:S1"] = deepcopy(record)
    assert (
        await mgr.reserve_static_ip_for_certificate("S1", preferred_ip="192.168.1.2")
        is None
    )
    assert fdb.store["admin_static_ip:S1"] == record
    assert "ip_cert_binding:192.168.1.2" not in fdb.store


async def test_static_metadata_uses_claims_without_lua_or_unconditional_metadata_writes(
    fdb, mgr, monkeypatch
):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    lua = AsyncMock(
        side_effect=AssertionError("Raw Lua must not publish allocation metadata")
    )
    monkeypatch.setattr(fdb, "execute_lua", lua)
    write = fdb.set

    async def reject_metadata_set(key, *args, **kwargs):
        if key.startswith(("admin_static_ip:", "static_ip_cert:")):
            raise AssertionError("Unconditional metadata write")
        return await write(key, *args, **kwargs)

    monkeypatch.setattr(fdb, "set", reject_metadata_set)
    assert (
        await mgr.reserve_static_ip_for_certificate("S1", preferred_ip="192.168.1.2")
        == "192.168.1.2"
    )
    lua.assert_not_awaited()


@pytest.mark.parametrize("ack", [None, False, 1])
async def test_static_metadata_requires_known_forward_absence(
    fdb, mgr, monkeypatch, ack
):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    confirm = fdb.confirm_durable_value
    claim = AsyncMock(return_value=True)
    monkeypatch.setattr(fdb, "claim_durable", claim)

    async def unknown_absence(key, value):
        return ack if key == "admin_static_ip:S1" else await confirm(key, value)

    monkeypatch.setattr(fdb, "confirm_durable_value", unknown_absence)
    assert (
        await mgr.reserve_static_ip_for_certificate("S1", preferred_ip="192.168.1.2")
        is None
    )
    claim.assert_not_awaited()


async def test_static_metadata_rechecks_pair_after_claims(fdb, mgr, monkeypatch):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    monkeypatch.setattr(fdb, "claim_durable", AsyncMock(return_value=True))
    assert (
        await mgr.reserve_static_ip_for_certificate("S1", preferred_ip="192.168.1.2")
        is None
    )
    assert "ip_cert_binding:192.168.1.2" not in fdb.store


@pytest.fixture
def dhcp_publication(fdb, executor, monkeypatch):
    from api.network import zones
    from api.network.services.topology_detector import NetworkTopology
    from api.network.zones.services import dhcp_service

    topology = SimpleNamespace(_topology=NetworkTopology.FLAT_NETWORK)
    monkeypatch.setattr(zones, "zone_manager", topology)
    generated = AsyncMock(return_value=True)
    reloaded = AsyncMock(return_value=True)
    restarted = AsyncMock(return_value=True)
    monkeypatch.setattr(dhcp_service.DHCPService, "generate_flat_mode_hosts", generated)
    monkeypatch.setattr(dhcp_service.DHCPService, "reload_dnsmasq", reloaded)
    monkeypatch.setattr(dhcp_service.DHCPService, "restart_dnsmasq", restarted)
    real_open = open

    def absent_config(path, *args, **kwargs):
        if str(path) in (
            "/etc/dnsmasq.d/admin-static.conf",
            f"{dhcp_service.DHCPService.DHCP_HOSTS_DIR}/admin.conf",
        ):
            raise FileNotFoundError(path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", absent_config)
    monkeypatch.setattr("os.path.exists", lambda path: False)
    return SimpleNamespace(
        generated=generated, reloaded=reloaded, restarted=restarted, topology=topology
    )


@pytest.mark.parametrize("stage", ["store", "reload", "restart"])
@pytest.mark.parametrize("ack", [None, False, 1])
async def test_dhcp_publication_requires_exact_stage_ack(
    fdb, mgr, executor, dhcp_publication, monkeypatch, stage, ack
):
    if stage == "store":
        monkeypatch.setattr(fdb, "set", AsyncMock(return_value=ack))
    elif stage == "reload":
        dhcp_publication.reloaded.return_value = ack
    else:
        dhcp_publication.topology._topology = None
        dhcp_publication.restarted.return_value = ack
    assert (
        await mgr._create_dhcp_static_reservation(
            "aa:bb:cc:dd:ee:ff", "192.168.1.2", "phone"
        )
        is False
    )
    if stage == "store":
        dhcp_publication.generated.assert_not_awaited()
        assert executor == []


@pytest.mark.parametrize("ack", [None, 1])
async def test_dhcp_publication_rejects_unknown_generation_ack(
    fdb, mgr, dhcp_publication, ack
):
    dhcp_publication.generated.return_value = ack
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", "192.168.1.2")
        is False
    )
    dhcp_publication.reloaded.assert_not_awaited()


async def test_dhcp_publication_generation_failure_does_not_fall_through_to_vlan(
    fdb, mgr, executor, dhcp_publication
):
    dhcp_publication.generated.side_effect = RuntimeError("generation failed")
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", "192.168.1.2")
        is False
    )
    assert not any(cmd[0] == "mv" for cmd in executor)
    dhcp_publication.restarted.assert_not_awaited()


@pytest.mark.parametrize("address", ["not-an-ip", "192.168.1.2\nserver=192.0.2.1"])
async def test_dhcp_publication_rejects_invalid_ip_before_mutation(
    fdb, mgr, executor, dhcp_publication, address
):
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", address) is False
    )
    assert fdb.store == {} and executor == []


@pytest.mark.parametrize("lease", [False, 0, -1, "120\nserver=192.0.2.1", 1.5])
async def test_dhcp_publication_rejects_invalid_lease_before_mutation(
    fdb, mgr, executor, dhcp_publication, lease
):
    assert (
        await mgr._create_dhcp_static_reservation(
            "aa:bb:cc:dd:ee:ff", "192.168.1.2", lease_time=lease
        )
        is False
    )
    assert fdb.store == {} and executor == []


async def test_dhcp_publication_sanitizes_hostname_fields_and_directives(
    fdb, mgr, dhcp_publication, monkeypatch
):
    from api.infrastructure.system.command_executor import CommandExecutor

    dhcp_publication.topology._topology = None
    installed = []

    async def command(cmd, **kwargs):
        if cmd[0] == "mv":
            with open(cmd[1]) as stream:
                installed.append(stream.read())
        return CmdResult(0)

    monkeypatch.setattr(CommandExecutor, "execute_validated_command", command)
    assert (
        await mgr._create_dhcp_static_reservation(
            "aa:bb:cc:dd:ee:ff", "192.168.1.2", "phone,extra\nserver=192.0.2.1"
        )
        is True
    )
    assert len(installed) == 1 and "server=" not in installed[0]
    assert "\n" not in fdb.store["dhcp_reservation:aa:bb:cc:dd:ee:ff"]["hostname"]


async def test_dhcp_publication_accepts_unchanged_strict_generation(
    fdb, mgr, dhcp_publication
):
    dhcp_publication.generated.return_value = False
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", "192.168.1.2")
        is True
    )
    dhcp_publication.generated.assert_awaited_once_with("admin", raise_on_error=True)
    dhcp_publication.reloaded.assert_awaited_once()


@pytest.mark.parametrize("ack", [None, False, 1])
async def test_dhcp_publication_retries_unconfirmed_duplicate_retirement(
    fdb, mgr, dhcp_publication, monkeypatch, ack
):
    duplicate = "dhcp_reservation:aa:bb:cc:dd:ee:00"
    fdb.store[duplicate] = {"ip_address": "192.168.1.2"}
    delete = fdb.delete_matching_durable
    monkeypatch.setattr(fdb, "delete_matching_durable", AsyncMock(return_value=ack))
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", "192.168.1.2")
        is False
    )
    dhcp_publication.generated.assert_not_awaited()
    assert duplicate in fdb.store
    monkeypatch.setattr(fdb, "delete_matching_durable", delete)
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", "192.168.1.2")
        is True
    )
    assert duplicate not in fdb.store


@pytest.mark.parametrize("stage", ["readback", "inventory"])
async def test_dhcp_publication_requires_metadata_and_inventory_confirmation(
    fdb, mgr, dhcp_publication, monkeypatch, stage
):
    method = (
        "confirm_durable_value" if stage == "readback" else "confirm_durable_keyset"
    )
    monkeypatch.setattr(fdb, method, AsyncMock(return_value=False))
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", "192.168.1.2")
        is False
    )
    dhcp_publication.generated.assert_not_awaited()


async def test_dhcp_publication_requires_legacy_removal_ack(
    fdb, mgr, dhcp_publication, monkeypatch
):
    from api.infrastructure.system.command_executor import CommandExecutor

    monkeypatch.setattr(
        "os.path.exists", lambda path: str(path) == "/etc/dnsmasq.d/admin-static.conf"
    )

    async def failed_remove(cmd, **kwargs):
        return CmdResult(1 if cmd[0] == "rm" else 0)

    monkeypatch.setattr(CommandExecutor, "execute_validated_command", failed_remove)
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", "192.168.1.2")
        is False
    )
    dhcp_publication.reloaded.assert_not_awaited()
    dhcp_publication.restarted.assert_not_awaited()


@pytest.mark.parametrize(
    "address,expected", [("192.168.1.9", False), ("192.168.1.2", True)]
)
async def test_dhcp_publication_checks_tagged_mac_and_address(
    fdb, mgr, dhcp_publication, monkeypatch, address, expected
):
    import io

    from api.network.zones.services.dhcp_service import DHCPService

    dhcp_publication.topology._topology = None
    config = f"{DHCPService.DHCP_HOSTS_DIR}/admin.conf"
    real_open = open

    def tagged_file(path, *args, **kwargs):
        if str(path) == config:
            return io.StringIO(f"set:zone_admin,aa:bb:cc:dd:ee:ff,{address}\n")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", tagged_file)
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", "192.168.1.2")
        is expected
    )
    if expected:
        dhcp_publication.reloaded.assert_awaited_once()
    else:
        dhcp_publication.reloaded.assert_not_awaited()


async def test_dhcp_file_install_drains_worker_and_cleans_temp_on_cancellation(
    mgr, executor, monkeypatch, tmp_path
):
    import asyncio
    import tempfile
    import threading
    from pathlib import Path

    entered, release = threading.Event(), threading.Event()
    written = []
    write = mgr._write_dhcp_reservation_temp
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))

    def paused_write(lines):
        path = write(lines)
        written.append(path)
        entered.set()
        release.wait(5)
        return path

    monkeypatch.setattr(mgr, "_write_dhcp_reservation_temp", paused_write)
    task = asyncio.create_task(
        mgr._install_dhcp_reservation_lines(
            ["# test\n"], "/etc/dnsmasq.d/admin-static.conf"
        )
    )
    try:
        assert await asyncio.to_thread(entered.wait, 2)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert written and all(not Path(path).exists() for path in written)


async def test_dhcp_publication_preserves_duplicate_reassigned_during_retirement(
    fdb, mgr, dhcp_publication, monkeypatch
):
    duplicate = "dhcp_reservation:aa:bb:cc:dd:ee:00"
    fdb.store[duplicate] = {"ip_address": "192.168.1.2"}
    foreign = {"ip_address": "192.168.1.9", "hostname": "other-owner"}
    get = fdb.get

    async def changed_after_read(key, *args, **kwargs):
        value = await get(key, *args, **kwargs)
        if key == duplicate:
            await fdb.set(key, foreign)
        return value

    monkeypatch.setattr(fdb, "get", changed_after_read)
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", "192.168.1.2")
        is False
    )
    assert fdb.store[duplicate] == foreign
    dhcp_publication.generated.assert_not_awaited()


@pytest.mark.parametrize("lease", [False, 0, -1, "120\nserver=192.0.2.1", 1.5])
async def test_static_reservation_validates_lease_before_claiming_metadata(
    fdb, mgr, monkeypatch, lease
):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    assert (
        await mgr.reserve_static_ip_for_certificate(
            "S1", preferred_ip="192.168.1.2", lease_time=lease
        )
        is None
    )
    assert fdb.store == {}


@pytest.mark.parametrize("lease", [True, -1, "120"])
async def test_static_reservation_rejects_invalid_retained_lease(
    fdb, mgr, monkeypatch, lease
):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    data = {
        "certificate_serial": "S1",
        "ip_address": "192.168.1.2",
        "lease_time": lease,
    }
    fdb.store["admin_static_ip:S1"] = dict(data)
    assert await mgr.reserve_static_ip_for_certificate("S1") is None
    assert fdb.store == {"admin_static_ip:S1": data}


async def test_static_reservation_publishes_retained_lease_policy(
    fdb, mgr, monkeypatch
):
    from api.network import zones

    monkeypatch.setattr(zones, "zone_manager", _zone_mgr())
    fdb.store["admin_static_ip:S1"] = {
        "certificate_serial": "S1",
        "ip_address": "192.168.1.2",
        "lease_time": 120,
    }
    dhcp = AsyncMock(return_value=True)
    monkeypatch.setattr(mgr, "_create_dhcp_static_reservation", dhcp)
    assert (
        await mgr.reserve_static_ip_for_certificate(
            "S1", mac_address="aa:bb:cc:dd:ee:ff", lease_time=240
        )
        == "192.168.1.2"
    )
    dhcp.assert_awaited_once_with(
        "aa:bb:cc:dd:ee:ff", "192.168.1.2", None, lease_time=120
    )


async def test_dhcp_publication_does_not_reinstall_unexpected_legacy_directives(
    fdb, mgr, executor, dhcp_publication, monkeypatch
):
    import io

    real_open = open

    def legacy_file(path, *args, **kwargs):
        if str(path) == "/etc/dnsmasq.d/admin-static.conf":
            return io.StringIO("# legacy\nserver=192.0.2.1\n")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", legacy_file)
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", "192.168.1.2")
        is False
    )
    assert executor == []
    dhcp_publication.generated.assert_not_awaited()


@pytest.mark.parametrize("suffix,expected", [("infinite", False), ("120s", True)])
async def test_dhcp_tagged_publication_requires_requested_lease(
    fdb, mgr, dhcp_publication, monkeypatch, suffix, expected
):
    import io

    from api.network.zones.services.dhcp_service import DHCPService

    dhcp_publication.topology._topology = None
    config = f"{DHCPService.DHCP_HOSTS_DIR}/admin.conf"
    real_open = open

    def tagged_file(path, *args, **kwargs):
        if str(path) == config:
            return io.StringIO(
                f"set:zone_admin,aa:bb:cc:dd:ee:ff,192.168.1.2,{suffix}\n"
            )
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", tagged_file)
    assert (
        await mgr._create_dhcp_static_reservation(
            "aa:bb:cc:dd:ee:ff", "192.168.1.2", lease_time=120
        )
        is expected
    )


async def test_dhcp_tagged_publication_rejects_duplicate_mac_entries(
    fdb, mgr, dhcp_publication, monkeypatch
):
    import io

    from api.network.zones.services.dhcp_service import DHCPService

    dhcp_publication.topology._topology = None
    config = f"{DHCPService.DHCP_HOSTS_DIR}/admin.conf"
    real_open = open

    def duplicated_file(path, *args, **kwargs):
        if str(path) == config:
            return io.StringIO("set:zone_admin,aa:bb:cc:dd:ee:ff,192.168.1.2\n" * 2)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("builtins.open", duplicated_file)
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", "192.168.1.2")
        is False
    )
    dhcp_publication.reloaded.assert_not_awaited()


async def test_dhcp_publication_rejects_inconsistent_other_reservation_values(
    fdb, mgr, dhcp_publication, monkeypatch
):
    other = "dhcp_reservation:aa:bb:cc:dd:ee:00"
    fdb.store[other] = {"ip_address": "192.168.1.9"}
    confirm = fdb.confirm_durable_value

    async def disagreeing_copy(key, value):
        return False if key == other else await confirm(key, value)

    monkeypatch.setattr(fdb, "confirm_durable_value", disagreeing_copy)
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", "192.168.1.2")
        is False
    )
    dhcp_publication.generated.assert_not_awaited()


async def test_dhcp_publication_rechecks_active_record_after_deduplication(
    fdb, mgr, dhcp_publication, monkeypatch
):
    dedupe = mgr._drop_other_reservations_for_ip

    async def changed_after_dedupe(*args, **kwargs):
        removed = await dedupe(*args, **kwargs)
        await fdb.set(
            "dhcp_reservation:aa:bb:cc:dd:ee:ff",
            {"ip_address": "192.168.1.9", "hostname": "changed"},
        )
        return removed

    monkeypatch.setattr(mgr, "_drop_other_reservations_for_ip", changed_after_dedupe)
    assert (
        await mgr._create_dhcp_static_reservation("aa:bb:cc:dd:ee:ff", "192.168.1.2")
        is False
    )
    dhcp_publication.generated.assert_not_awaited()
