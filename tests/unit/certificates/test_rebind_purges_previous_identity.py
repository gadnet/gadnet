from __future__ import annotations

import fnmatch
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.certificates.network import rebind_cleanup
from api.certificates.network.ip_binding import cert_ip_binding_manager
from api.network.firewall import firewall_manager

SERIAL = "201924901223145798886493672590169265955619843909"
DEVICE = "4325e825-2531-43e7-b7a5-7e3a91ca2858"
OLD_MAC = "ae:6a:67:00:53:42"
NEW_MAC = "c2:a8:21:00:53:c2"
RESERVED = "192.168.1.9"


class _FakeDB:
    def __init__(self, values: dict) -> None:
        self.values = dict(values)
        self.expire: dict = {}

    async def get(self, key, *a, **k):
        return self.values.get(key)

    async def set(self, key, value, expire=None, **k):
        self.values[key] = value
        self.expire[key] = expire
        return True

    async def delete(self, key, *a, **k):
        return self.values.pop(key, None) is not None

    async def delete_matching_durable(self, key, expected):
        if key in self.values and self.values[key] != expected:
            return False
        self.values.pop(key, None)
        return True

    async def confirm_durable_value(self, key, expected):
        return (
            key not in self.values
            if expected is None
            else self.values.get(key) == expected
        )

    async def keys(self, pattern="*", **k):
        return [key for key in list(self.values) if fnmatch.fnmatchcase(key, pattern)]

    async def sadd(self, key, *members):
        s = self.values.setdefault(key, set())
        before = len(s)
        s.update(members)
        return len(s) - before

    async def srem(self, key, *members):
        s = self.values.get(key)
        if not isinstance(s, set):
            return 0
        before = len(s)
        s.difference_update(members)
        return before - len(s)

    async def smembers(self, key, *a, **k):
        s = self.values.get(key)
        return set(s) if isinstance(s, set) else set()

    async def zrem(self, key, member):
        s = self.values.get(key)
        if isinstance(s, set) and member in s:
            s.discard(member)
            return 1
        return 0

    async def incr(self, key, amount=1):
        self.values[key] = int(self.values.get(key) or 0) + amount
        return self.values[key]

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in list(self.values) if fnmatch.fnmatchcase(k, match)]


def _rule(rule_id: str, *, mac: str | None = None, hours: int | None = 8) -> dict:
    exp = (datetime.now(UTC) + timedelta(hours=hours)).isoformat() if hours else None
    return {
        "rule_id": rule_id,
        "chain": "FORWARD",
        "action": "ACCEPT",
        "source_ip": RESERVED,
        "source_mac": mac,
        "expires_at": exp,
        "created_at": "2026-10-01 17:10:23+00:00",
    }


def _card() -> dict:
    live_fwd = "cert_2019249012231457_admin_1790874623"
    live_in = "cert_admin_2019249012231457_1790874623"
    old_mac_rule = "ip_192_168_1_9_admin_dhcp_admin_bind_192_168_1_9_1790872582"
    new_mac_rule = "ip_192_168_1_9_admin_dhcp_admin_bind_192_168_1_9_1790874647"
    dead = [f"cert_2019249012231457_admin_17908724{n:02d}" for n in range(40, 47)]
    return {
        f"admin_static_ip:{SERIAL}": {
            "certificate_serial": SERIAL,
            "ip_address": RESERVED,
        },
        f"cert_ip_binding:{SERIAL}": {"device_uuid": DEVICE},
        f"cert_ip_binding:device:{DEVICE}": {
            "device_uuid": DEVICE,
            "certificate_serial": SERIAL,
            "ip_address": RESERVED,
            "username": "admin",
            "zone": "admin",
        },
        "ip_cert_binding:192.168.1.216": {
            "device_uuid": DEVICE,
            "certificate_serial": SERIAL,
        },
        "ip_cert_binding:192.168.1.23": {
            "device_uuid": DEVICE,
            "certificate_serial": SERIAL,
        },
        f"ip_cert_binding:{RESERVED}": {
            "device_uuid": DEVICE,
            "certificate_serial": SERIAL,
        },
        "ip_cert_binding:192.168.1.240": {
            "device_uuid": "x",
            "certificate_serial": "other",
        },
        f"mac_cert_binding:{OLD_MAC}": {
            "certificate_serial": SERIAL,
            "device_uuid": DEVICE,
        },
        f"mac_cert_binding:cid:01:{OLD_MAC}": {"certificate_serial": SERIAL},
        f"mac_cert_binding:{NEW_MAC}": {
            "certificate_serial": SERIAL,
            "device_uuid": DEVICE,
        },
        f"mac_cert_binding:cid:01:{NEW_MAC}": {"certificate_serial": SERIAL},
        f"dhcp_reservation:{OLD_MAC}": {"mac_address": OLD_MAC, "ip_address": RESERVED},
        f"dhcp_reservation:{NEW_MAC}": {"mac_address": NEW_MAC, "ip_address": RESERVED},
        f"firewall_rule:{live_fwd}": _rule(live_fwd),
        f"firewall_rule:{live_in}": _rule(live_in),
        f"firewall_rule:{old_mac_rule}": _rule(old_mac_rule, mac=OLD_MAC, hours=None),
        f"firewall_rule:{new_mac_rule}": _rule(new_mac_rule, mac=NEW_MAC, hours=None),
        f"firewall_cert_rules:{SERIAL}": dead + [live_fwd, live_in] + dead + [live_fwd],
    }


@pytest.fixture
def card(monkeypatch):
    db = _FakeDB(_card())
    monkeypatch.setattr("api.core.database.db", db)
    monkeypatch.setattr("api.network.firewall.db", db)

    async def _remove(rule_id):
        db.values.pop(f"firewall_rule:{rule_id}", None)
        return True

    monkeypatch.setattr(firewall_manager, "remove_rule_by_id", _remove)
    regen = AsyncMock(return_value=True)
    monkeypatch.setattr(
        "api.network.zones.services.dhcp_service.DHCPService.generate_flat_mode_hosts",
        regen,
    )
    monkeypatch.setattr(
        "api.network.zones.services.dhcp_service.DHCPService.reload_dnsmasq_debounced",
        AsyncMock(return_value=True),
    )
    return db, regen


@pytest.mark.asyncio
async def test_shared_certificate_does_not_fold_independently_approved_phone(card):
    db, _ = card
    info_key = f"device_info:{OLD_MAC}"
    marker_key = f"device_discovered:{OLD_MAC}"
    assignment_key = f"zone_assignment:{OLD_MAC.replace(':', '')}_trusted"
    db.values.update(
        {
            info_key: {"hostname": "Mi-10T", "zone": "trusted"},
            marker_key: {"isolated": False},
            assignment_key: {
                "device_mac": OLD_MAC,
                "zone_id": "trusted",
                "assigned_by": "admin",
                "is_active": True,
            },
        }
    )
    result = await rebind_cleanup.purge_stale_certificate_artifacts(
        SERIAL, current_ip=RESERVED, current_mac=NEW_MAC
    )
    assert result["devices"] == []
    assert db.values[info_key]["hostname"] == "Mi-10T"
    assert db.values[marker_key] == {"isolated": False}
    assert db.values[assignment_key]["zone_id"] == "trusted"
    assert f"mac_cert_binding:{OLD_MAC}" not in db.values
    assert f"dhcp_reservation:{OLD_MAC}" not in db.values
    assert not [
        row
        for row in db.values.values()
        if isinstance(row, dict)
        and row.get("source_mac") == OLD_MAC
        and row.get("action") == "ACCEPT"
    ]


@pytest.mark.asyncio
async def test_rebind_purges_old_mac_and_old_addresses(card):
    db, regen = card
    result = await rebind_cleanup.purge_stale_certificate_artifacts(
        SERIAL, current_ip=RESERVED, current_mac=NEW_MAC
    )

    v = db.values
    assert "ip_cert_binding:192.168.1.216" not in v
    assert "ip_cert_binding:192.168.1.23" not in v
    assert f"ip_cert_binding:{RESERVED}" in v
    assert "ip_cert_binding:192.168.1.240" in v
    assert f"mac_cert_binding:{OLD_MAC}" not in v
    assert f"mac_cert_binding:cid:01:{OLD_MAC}" not in v
    assert f"mac_cert_binding:{NEW_MAC}" in v
    assert f"mac_cert_binding:cid:01:{NEW_MAC}" in v
    assert f"dhcp_reservation:{OLD_MAC}" not in v
    assert f"dhcp_reservation:{NEW_MAC}" in v
    assert not [
        k
        for k, r in v.items()
        if isinstance(r, dict) and r.get("source_mac") == OLD_MAC
    ]
    assert [
        k
        for k, r in v.items()
        if isinstance(r, dict) and r.get("source_mac") == NEW_MAC
    ]

    index = v[f"firewall_cert_rules:{SERIAL}"]
    assert index == [
        "cert_2019249012231457_admin_1790874623",
        "cert_admin_2019249012231457_1790874623",
    ]
    assert 0 < db.expire[f"firewall_cert_rules:{SERIAL}"] <= 8 * 3600
    regen.assert_awaited()
    assert result["macs"] == [OLD_MAC]


def _device_rows(db: _FakeDB) -> None:
    from api.core.database_keys import DatabaseKeys

    old_clean = OLD_MAC.replace(":", "")
    db.values.update(
        {
            DatabaseKeys.device_info_key(OLD_MAC): {
                "mac_address": OLD_MAC,
                "ip_address": RESERVED,
                "hostname": "Mi-10T",
                "device_type": "phone",
                "zone": "admin",
                "first_seen": "2026-10-02T15:25:26+00:00",
                "last_seen": "2026-10-02T15:30:53+00:00",
            },
            DatabaseKeys.device_info_key(NEW_MAC): {
                "mac_address": NEW_MAC,
                "ip_address": RESERVED,
                "hostname": "unknown",
                "device_type": "laptop",
                "zone": "admin",
                "first_seen": "2026-10-02T15:30:38+00:00",
                "last_seen": "2026-10-02T15:31:08+00:00",
            },
            DatabaseKeys.device_key(OLD_MAC): {"name": "My phone", "tags": ["admin"]},
            f"device_discovered:{OLD_MAC}": "1",
            f"zone_assignment:{old_clean}_admin": {
                "assignment_id": f"{old_clean}_admin",
                "device_mac": OLD_MAC,
                "zone_id": "admin",
            },
            "index:zone_assignment": {f"zone_assignment:{old_clean}_admin"},
            "index:device_info": {
                DatabaseKeys.device_info_key(OLD_MAC),
                DatabaseKeys.device_info_key(NEW_MAC),
            },
            "index:device_info:by_last_seen": {
                DatabaseKeys.device_info_key(OLD_MAC),
                DatabaseKeys.device_info_key(NEW_MAC),
            },
            f"dhcp_lease_by_ip:{RESERVED}": {"mac_address": OLD_MAC},
            "zone:dhcp_count:admin": 2,
        }
    )


@pytest.mark.asyncio
async def test_rebind_folds_the_old_macs_device_row(card, monkeypatch):
    from api.core.database_keys import DatabaseKeys
    from api.network.ui import network_map
    from api.network.zones import manager as zone_manager_module
    from api.network.zones.services import device_service as ds

    db, regen = card
    _device_rows(db)
    monkeypatch.setattr(ds, "db", db)
    monkeypatch.setattr(network_map, "db", db)
    svc = ds.DeviceService({}, firewall_svc=None)
    monkeypatch.setattr(zone_manager_module.zone_manager, "_device_svc", svc)

    result = await rebind_cleanup.purge_stale_certificate_artifacts(
        SERIAL, current_ip=RESERVED, current_mac=NEW_MAC
    )

    v = db.values
    old_info = DatabaseKeys.device_info_key(OLD_MAC)
    new_info = DatabaseKeys.device_info_key(NEW_MAC)
    assert result["devices"] == [OLD_MAC]
    assert old_info not in v
    assert old_info not in v["index:device_info"]
    assert old_info not in v["index:device_info:by_last_seen"]
    assert f"device_discovered:{OLD_MAC}" not in v
    assert DatabaseKeys.device_key(OLD_MAC) not in v
    assert f"dhcp_lease_by_ip:{RESERVED}" not in v
    old_clean = OLD_MAC.replace(":", "")
    assert f"zone_assignment:{old_clean}_admin" not in v
    assert f"zone_assignment:{old_clean}_admin" not in v["index:zone_assignment"]
    folded = v[new_info]
    assert folded["hostname"] == "Mi-10T"
    assert folded["device_type"] == "laptop"
    assert folded["first_seen"] == "2026-10-02T15:25:26+00:00"
    assert folded["previous_macs"] == [OLD_MAC]
    assert v[DatabaseKeys.device_key(NEW_MAC)]["name"] == "My phone"
    regen.assert_awaited()


@pytest.mark.asyncio
async def test_purge_without_old_macs_folds_nothing(card):
    db, _ = card
    _device_rows(db)
    db.values.pop(f"mac_cert_binding:{OLD_MAC}")
    db.values.pop(f"mac_cert_binding:cid:01:{OLD_MAC}")
    result = await rebind_cleanup.purge_stale_certificate_artifacts(
        SERIAL, current_ip=RESERVED, current_mac=NEW_MAC
    )
    assert result["devices"] == []
    from api.core.database_keys import DatabaseKeys

    assert DatabaseKeys.device_info_key(OLD_MAC) in db.values


@pytest.mark.asyncio
async def test_ip_only_purge_keeps_every_mac_record(card):
    db, _ = card
    await rebind_cleanup.purge_stale_certificate_artifacts(
        SERIAL, current_ip="192.168.1.23", current_mac=None
    )
    v = db.values
    assert "ip_cert_binding:192.168.1.23" in v
    assert f"ip_cert_binding:{RESERVED}" in v
    assert "ip_cert_binding:192.168.1.216" not in v
    assert f"mac_cert_binding:{OLD_MAC}" in v
    assert f"dhcp_reservation:{OLD_MAC}" in v


@pytest.mark.asyncio
async def test_new_reservation_removes_the_other_mac_holding_the_ip(card):
    db, _ = card
    removed = await cert_ip_binding_manager._drop_other_reservations_for_ip(
        NEW_MAC, RESERVED
    )
    assert removed == [OLD_MAC]
    assert f"dhcp_reservation:{OLD_MAC}" not in db.values
    assert f"dhcp_reservation:{NEW_MAC}" in db.values


@pytest.mark.asyncio
async def test_rule_index_is_deduplicated_and_permanent_rules_drop_the_ttl(card):
    db, _ = card
    ids, ttl = await firewall_manager._live_cert_rule_ids(
        [
            "ip_192_168_1_9_admin_dhcp_admin_bind_192_168_1_9_1790874647",
            "cert_2019249012231457_admin_1790874623",
            "cert_2019249012231457_admin_1790874623",
            "gone",
        ]
    )
    assert ids == [
        "ip_192_168_1_9_admin_dhcp_admin_bind_192_168_1_9_1790874647",
        "cert_2019249012231457_admin_1790874623",
    ]
    assert ttl is None


@pytest.mark.asyncio
async def test_same_second_rebind_does_not_retire_the_grant_it_just_made(
    card, monkeypatch
):
    db, _ = card
    same_id = "cert_2019249012231457_admin_1790874623"
    db.values[f"firewall_cert_rules:{SERIAL}"] = [same_id]

    async def _add(**kwargs):
        rule = _rule(same_id)
        rule["created_at"] = datetime.now(UTC).isoformat()
        db.values[f"firewall_rule:{same_id}"] = rule
        db.values[f"firewall_cert_rules:{SERIAL}"] = [same_id, same_id]
        return same_id

    monkeypatch.setattr(firewall_manager, "add_certificate_rule", _add)
    await cert_ip_binding_manager._create_firewall_rule(SERIAL, RESERVED, "admin", 8)
    assert f"firewall_rule:{same_id}" in db.values
    assert db.values[f"firewall_cert_rules:{SERIAL}"] == [same_id]


@pytest.mark.asyncio
async def test_verify_pin_rebind_purges_old_addresses(monkeypatch):
    from api.registration.certificate import verification_routes as vr

    purge = AsyncMock(return_value={})
    monkeypatch.setattr(rebind_cleanup, "purge_stale_certificate_artifacts", purge)
    manager = AsyncMock()
    from api.certificates.network.ip_binding import CertificateIPBinding

    manager.bind.side_effect = lambda **kw: CertificateIPBinding(**kw)
    manager.mark_2fa_verified.return_value = True
    manager.get_binding.return_value = SimpleNamespace(
        certificate_serial=SERIAL, device_uuid=DEVICE, ip_address=RESERVED
    )
    manager.get_identifiers_for_ip.return_value = {}

    async def owned_binding(identifier, **kwargs):
        return await manager.get_binding(identifier)

    manager.get_owned_binding = AsyncMock(side_effect=owned_binding)

    await vr._ensure_binding_for_caller(manager, SERIAL, "192.168.1.216", "admin")

    manager.bind.assert_awaited_once()
    purge.assert_awaited_once_with(SERIAL, current_ip="192.168.1.216", current_mac=None)


@pytest.mark.asyncio
async def test_deferred_provisioning_purges_the_previous_mac(monkeypatch):
    from api.registration.certificate import verification_routes as vr
    from api.registration.certificate._helpers import token_utils

    monkeypatch.setattr(
        token_utils,
        "db",
        SimpleNamespace(
            get_user_safe=AsyncMock(
                return_value={
                    "uuid": "test-account",
                    "username": "admin",
                    "full_name": "Admin",
                    "email": "admin@example.com",
                    "hashed_password": "x",
                    "roles": ["admin"],
                    "is_active": True,
                }
            )
        ),
    )
    purge = AsyncMock()
    monkeypatch.setattr(rebind_cleanup, "purge_for_caller", purge)
    import importlib

    za = importlib.import_module("api.auth.services.zone_assigner")
    monkeypatch.setattr(za.zone_assigner, "assign_admin_device", AsyncMock())
    monkeypatch.setattr(vr, "handle_vlan_transition", AsyncMock())

    await vr._run_admin_provisioning(
        device_uuid=DEVICE,
        cert_serial=SERIAL,
        username="admin",
        client_ip="192.168.1.216",
        is_on_setup_ap=False,
        vlan_lookup_key=SERIAL,
    )
    purge.assert_awaited_once_with(SERIAL, "192.168.1.216")
