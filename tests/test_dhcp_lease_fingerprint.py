from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.devices.device_fingerprint import compute_dhcp_fingerprint
from api.network.infrastructure import dhcp_events
from api.network.infrastructure.dhcp_events import (
    DHCPEvent,
    DHCPEventHandler,
    _merge_fingerprint,
)

_MAC = "aa:bb:cc:dd:ee:01"
_IP = "192.0.2.42"
_OLD_IP = "192.0.2.41"
_WINDOWS_PRL = "1,3,6,15,31,33,43,44,46,47,119,121,249,252"


class _FakeDB:
    def __init__(self, values: dict | None = None) -> None:
        self._values = dict(values or {})
        self.sets: dict = {}
        self.set_calls: list[str] = []
        self.sadds: list[tuple[str, str]] = []

    async def get(self, key, *args, **kwargs):
        value = self._values.get(key)
        return dict(value) if isinstance(value, dict) else value

    async def set(self, key, value, *args, **kwargs):
        self.sets[key] = value
        self.set_calls.append(key)
        self._values[key] = value
        return True

    async def sadd(self, key, member, *args, **kwargs):
        self.sadds.append((key, member))
        return 1

    async def delete(self, key, *args, **kwargs):
        self._values.pop(key, None)


def _stub_downstream(handler: DHCPEventHandler, monkeypatch) -> None:
    for name in (
        "_apply_mac_ip_pinning",
        "_match_isolation_fingerprint",
        "_auto_isolate_device",
        "_process_zone_transitions",
        "_refresh_returning_device_neighbor",
    ):
        monkeypatch.setattr(handler, name, AsyncMock(return_value=None))
    monkeypatch.setattr(
        handler, "_find_certificate_for_mac", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(handler, "_is_setup_ap_ip", lambda ip: False)

    def _swallow_spawn(coro, name):
        coro.close()
        return MagicMock()

    monkeypatch.setattr(dhcp_events, "_spawn_bg", _swallow_spawn)
    monkeypatch.setattr(dhcp_events, "_invalidate_device_caches", MagicMock())
    monkeypatch.setattr(
        "api.admin.routes.websocket.notify_device_change", AsyncMock(return_value=None)
    )


def _classifier(device_type="desktop", vendor="Dell", nic_vendor="Dell"):
    return AsyncMock(return_value=(device_type, vendor, nic_vendor))


class TestRequestedOptionsValidator:
    def test_keeps_only_option_codes(self):
        event = DHCPEvent(
            action="add",
            mac_address=_MAC,
            ip_address=_IP,
            requested_options="1,3,6;rm -rf /,15",
        )
        assert event.requested_options == "1,3,6,15"

    def test_empty_becomes_none(self):
        event = DHCPEvent(
            action="add", mac_address=_MAC, ip_address=_IP, requested_options=""
        )
        assert event.requested_options is None
        assert (
            DHCPEvent(action="add", mac_address=_MAC, ip_address=_IP).requested_options
            is None
        )


class TestMergeFingerprint:
    def test_builds_sub_object_and_mirrors_hash(self):
        record = {"hostname": "DESKTOP-7Q2", "nic_vendor": "Dell"}
        changed = _merge_fingerprint(
            record,
            mac=_MAC,
            client_id=None,
            vendor_class="MSFT 5.0",
            requested_options=_WINDOWS_PRL,
        )
        assert changed is True
        fp = record["fingerprint"]
        assert fp["dhcp_vendor_class"] == "MSFT 5.0"
        assert fp["dhcp_param_list"] == _WINDOWS_PRL
        assert fp.get("dhcp_client_id_present") is not True
        assert fp["dhcp_fp"] == compute_dhcp_fingerprint(
            mac=_MAC, hostname="DESKTOP-7Q2", vendor_class="MSFT 5.0", nic_vendor="Dell"
        )
        assert record["dhcp_fp"] == fp["dhcp_fp"]
        assert fp["last_updated"]

    def test_client_id_value_is_not_stored(self):
        record = {"hostname": "phone"}
        _merge_fingerprint(
            record,
            mac=_MAC,
            client_id="01:aa:bb:cc:dd:ee:01:ff:ff",
            vendor_class=None,
            requested_options=None,
        )
        assert record["fingerprint"]["dhcp_client_id_present"] is True
        assert "01:aa:bb" not in str(record)

    def test_empty_replay_never_erases(self):
        record = {"hostname": "DESKTOP-7Q2", "nic_vendor": "Dell"}
        _merge_fingerprint(
            record,
            mac=_MAC,
            client_id=None,
            vendor_class="MSFT 5.0",
            requested_options=_WINDOWS_PRL,
        )
        before = dict(record["fingerprint"])
        changed = _merge_fingerprint(
            record, mac=_MAC, client_id=None, vendor_class="", requested_options=None
        )
        assert changed is False
        assert record["fingerprint"] == before

    def test_nothing_to_record_is_noop(self):
        record = {"hostname": "unknown"}
        assert (
            _merge_fingerprint(
                record,
                mac=_MAC,
                client_id=None,
                vendor_class=None,
                requested_options=None,
            )
            is False
        )
        assert "fingerprint" not in record


@pytest.mark.asyncio
async def test_new_device_is_classified_and_fingerprinted_in_stage_1(monkeypatch):
    fake_db = _FakeDB()
    monkeypatch.setattr(dhcp_events, "db", fake_db)
    handler = DHCPEventHandler()
    _stub_downstream(handler, monkeypatch)
    monkeypatch.setattr(handler, "_classify_new_device", _classifier())
    admin_probe = AsyncMock(return_value=True)
    monkeypatch.setattr("api.core.admin_state.pre_admin_access_confirmed", admin_probe)

    await handler._handle_lease(
        _MAC,
        _IP,
        "DESKTOP-7Q2",
        client_id=None,
        vendor_class="MSFT 5.0",
        requested_options=_WINDOWS_PRL,
    )

    key = dhcp_events.DatabaseKeys.device_info_key(_MAC)
    record = fake_db.sets[key]
    assert record["vendor"] == "Dell"
    assert record["nic_vendor"] == "Dell"
    assert record["device_type"] == "desktop"
    assert record["discovery_method"] == "dhcp"
    assert record["zone"] == "trusted"
    assert record["fingerprint"]["dhcp_vendor_class"] == "MSFT 5.0"
    assert record["fingerprint"]["dhcp_param_list"] == _WINDOWS_PRL
    assert record["os"] == "Windows"
    assert record["dhcp_fp"] == record["fingerprint"]["dhcp_fp"]


@pytest.mark.asyncio
async def test_printer_override_only_when_classifier_unknown(monkeypatch):
    fake_db = _FakeDB()
    monkeypatch.setattr(dhcp_events, "db", fake_db)
    handler = DHCPEventHandler()
    _stub_downstream(handler, monkeypatch)
    monkeypatch.setattr(
        handler, "_classify_new_device", _classifier("unknown", None, "Brother")
    )
    monkeypatch.setattr(
        "api.core.admin_state.pre_admin_access_confirmed", AsyncMock(return_value=False)
    )

    await handler._handle_lease(_MAC, _IP, "BRW-printer-1")
    record = fake_db.sets[dhcp_events.DatabaseKeys.device_info_key(_MAC)]
    assert record["device_type"] == "printer"
    assert record["zone"] == "isolation"


@pytest.mark.asyncio
async def test_classifier_failure_never_blocks_lease(monkeypatch):
    fake_db = _FakeDB()
    monkeypatch.setattr(dhcp_events, "db", fake_db)
    handler = DHCPEventHandler()
    _stub_downstream(handler, monkeypatch)
    monkeypatch.setattr(
        "api.core.admin_state.pre_admin_access_confirmed", AsyncMock(return_value=True)
    )
    with patch(
        "api.devices.device_manager._classify_device",
        new=AsyncMock(side_effect=RuntimeError("iot db exploded")),
    ):
        await handler._handle_lease(_MAC, _IP, "host-x", vendor_class="MSFT 5.0")
    record = fake_db.sets[dhcp_events.DatabaseKeys.device_info_key(_MAC)]
    assert record["vendor"] is None
    assert record["fingerprint"]["dhcp_vendor_class"] == "MSFT 5.0"


@pytest.mark.asyncio
async def test_renewal_with_same_ip_records_fingerprint(monkeypatch):
    key = dhcp_events.DatabaseKeys.device_info_key(_MAC)
    fake_db = _FakeDB(
        {
            key: {
                "mac_address": _MAC,
                "ip_address": _IP,
                "hostname": "Mi-10T",
                "zone": "trusted",
            }
        }
    )
    monkeypatch.setattr(dhcp_events, "db", fake_db)
    handler = DHCPEventHandler()
    _stub_downstream(handler, monkeypatch)

    await handler._handle_lease(
        _MAC,
        _IP,
        "Mi-10T",
        vendor_class="android-dhcp-14",
        requested_options="1,3,6,15,26,28,51,58,59,43",
    )
    assert fake_db.set_calls.count(key) == 1
    record = fake_db.sets[key]
    assert record["fingerprint"]["dhcp_vendor_class"] == "android-dhcp-14"
    assert record["os"] == "Android"
    assert record["device_type"] == "mobile"

    fake_db.set_calls.clear()
    await handler._handle_lease(_MAC, _IP, "Mi-10T")
    assert key not in fake_db.set_calls
    assert fake_db._values[key]["fingerprint"]["dhcp_vendor_class"] == "android-dhcp-14"


@pytest.mark.asyncio
async def test_ip_change_path_records_fingerprint(monkeypatch):
    key = dhcp_events.DatabaseKeys.device_info_key(_MAC)
    fake_db = _FakeDB(
        {key: {"mac_address": _MAC, "ip_address": _OLD_IP, "hostname": "Mi-10T"}}
    )
    monkeypatch.setattr(dhcp_events, "db", fake_db)
    handler = DHCPEventHandler()
    _stub_downstream(handler, monkeypatch)

    await handler._handle_lease(_MAC, _IP, "Mi-10T", vendor_class="android-dhcp-14")
    record = fake_db.sets[key]
    assert record["ip_address"] == _IP
    assert record["fingerprint"]["dhcp_vendor_class"] == "android-dhcp-14"


@pytest.mark.asyncio
async def test_collection_flag_off_writes_no_fingerprint(monkeypatch):
    fake_db = _FakeDB()
    monkeypatch.setattr(dhcp_events, "db", fake_db)
    handler = DHCPEventHandler()
    _stub_downstream(handler, monkeypatch)
    monkeypatch.setattr(handler, "_classify_new_device", _classifier())
    monkeypatch.setattr(
        "api.core.admin_state.pre_admin_access_confirmed", AsyncMock(return_value=True)
    )
    with patch(
        "api.core.config.get_config",
        return_value=SimpleNamespace(
            network=SimpleNamespace(DEVICE_FINGERPRINT_COLLECTION_ENABLED=False)
        ),
    ):
        await handler._handle_lease(_MAC, _IP, "DESKTOP-7Q2", vendor_class="MSFT 5.0")
    record = fake_db.sets[dhcp_events.DatabaseKeys.device_info_key(_MAC)]
    assert "fingerprint" not in record
    assert "os" not in record
    assert record["vendor"] == "Dell"


@pytest.mark.asyncio
async def test_hash_is_stable_across_worker_enrichment(monkeypatch):
    from api.devices.manager import DeviceInfo, DeviceManager

    key = dhcp_events.DatabaseKeys.device_info_key(_MAC)
    fake_db = _FakeDB()
    monkeypatch.setattr(dhcp_events, "db", fake_db)
    handler = DHCPEventHandler()
    _stub_downstream(handler, monkeypatch)
    monkeypatch.setattr(
        handler, "_classify_new_device", _classifier("mobile", "Apple", "Apple")
    )
    monkeypatch.setattr(
        "api.core.admin_state.pre_admin_access_confirmed", AsyncMock(return_value=True)
    )

    await handler._handle_lease(
        _MAC, _IP, "Michals-iPhone", requested_options="1,121,3,6,15,119,252"
    )
    first_hash = fake_db.sets[key]["fingerprint"]["dhcp_fp"]
    assert first_hash

    with patch("api.devices.manager.db") as mgr_db:
        mgr_db.get = AsyncMock(side_effect=lambda k: fake_db._values.get(k))
        mgr_db.set = AsyncMock(side_effect=fake_db.set)
        mgr_db.sadd = AsyncMock(return_value=1)
        mgr_db.zadd = AsyncMock(return_value=1)
        await DeviceManager()._store_device_info(
            DeviceInfo(
                mac_address=_MAC,
                ip_address=_IP,
                hostname="Michals-iPhone",
                vendor="Apple",
                nic_vendor="Apple",
                device_type="mobile",
            )
        )
    assert fake_db._values[key]["fingerprint"]["dhcp_fp"] == first_hash

    await handler._handle_lease(
        _MAC, _IP, "Michals-iPhone", requested_options="1,121,3,6,15,119,252"
    )
    assert fake_db._values[key]["fingerprint"]["dhcp_fp"] == first_hash
    assert fake_db._values[key]["os"].startswith("iOS")


@pytest.mark.asyncio
async def test_reisolation_uses_stored_fingerprint(monkeypatch):
    from api.core import database

    stored_fp = "deadbeef" * 8
    flagged: list[str] = []

    values = {}

    async def fake_get(key):
        if key in values:
            return values[key]
        if key == f"device_isolation_fp:{stored_fp}":
            return {"mac": "aa:bb:cc:dd:ee:99", "flagged_at": "x"}
        if key.startswith("device_info:"):
            return {"hostname": "unknown", "fingerprint": {"dhcp_fp": stored_fp}}
        return None

    async def fake_set(key, value, *a, **k):
        flagged.append(key)
        values[key] = value
        return True

    fake_db = MagicMock()
    fake_db.get = AsyncMock(side_effect=fake_get)
    fake_db.set = AsyncMock(side_effect=fake_set)
    fake_db.set_durable = fake_db.set

    async def confirm(key, value):
        return await fake_db.get(key) == value

    fake_db.confirm_durable_value = AsyncMock(side_effect=confirm)
    prev = database._db_instance
    database.set_db(fake_db)
    zone_manager = SimpleNamespace(
        get_device_zone=AsyncMock(return_value="trusted"),
        assign_device_to_zone=AsyncMock(),
        _firewall_svc=MagicMock(reconcile_isolation_rules=AsyncMock()),
    )
    try:
        with (
            patch(
                "api.core.config.get_config",
                return_value=SimpleNamespace(
                    network=SimpleNamespace(ISOLATION_FINGERPRINT_ENABLED=True)
                ),
            ),
            patch(
                "api.core.admin_state.pre_admin_access_confirmed",
                new=AsyncMock(return_value=False),
            ),
            patch("api.network.zones.zone_manager", zone_manager),
            patch(
                "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
                new=AsyncMock(),
            ),
        ):
            await DHCPEventHandler()._match_isolation_fingerprint(
                _MAC, _IP, "unknown", None
            )
    finally:
        database._db_instance = prev

    zone_manager.assign_device_to_zone.assert_awaited_once()
    assert f"device_isolation_fp_mac:{stored_fp}" in flagged
