from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest

from api.devices import manager as manager_mod
from api.devices.manager import DeviceManager

IP = "192.168.1.9"
OLD = "ae:6a:67:00:53:42"
NEW = "c2:a8:21:00:53:c2"
SERIAL = "201924901223145798886493672590169265955619843909"


class _FakeDB:
    def __init__(self, values: dict) -> None:
        self.values = dict(values)

    async def get(self, key, *a, **k):
        return self.values.get(key)

    async def set(self, key, value, *a, **k):
        self.values[key] = value
        return True


def _history() -> list[dict]:
    when = (datetime.now(UTC) - timedelta(seconds=30)).isoformat()
    return [{"mac": OLD, "hostname": "x", "timestamp": when, "source": "arp_table"}]


@pytest.fixture
def dm(monkeypatch):
    m = DeviceManager()
    monkeypatch.setattr(m, "_generate_device_fingerprint", AsyncMock(return_value={}))
    monkeypatch.setattr(m, "_validate_mac_vendor", lambda mac, ip=None: True)
    monkeypatch.setattr(
        m, "_cross_reference_dhcp", AsyncMock(return_value={"valid": True})
    )
    anomaly = AsyncMock()
    monkeypatch.setattr(m, "_record_arp_anomaly", anomaly)
    return m, anomaly


@pytest.mark.asyncio
async def test_reservation_holder_taking_its_ip_is_not_an_anomaly(dm, monkeypatch):
    m, anomaly = dm
    monkeypatch.setattr(
        manager_mod,
        "db",
        _FakeDB(
            {
                f"arp_history:{IP}": _history(),
                f"dhcp_reservation:{NEW}": {"mac_address": NEW, "ip_address": IP},
            }
        ),
    )
    result = await m._validate_arp_entry(IP, NEW, "Mi-10T")
    assert result["valid"] is True
    anomaly.assert_not_awaited()


@pytest.mark.asyncio
async def test_certificate_reserved_address_is_a_known_rebind(dm, monkeypatch):
    m, anomaly = dm
    monkeypatch.setattr(
        manager_mod,
        "db",
        _FakeDB(
            {
                f"arp_history:{IP}": _history(),
                f"mac_cert_binding:{NEW}": {"certificate_serial": SERIAL},
                f"admin_static_ip:{SERIAL}": {"ip_address": IP},
            }
        ),
    )
    result = await m._validate_arp_entry(IP, NEW, "Mi-10T")
    assert result["valid"] is True
    anomaly.assert_not_awaited()


@pytest.mark.asyncio
async def test_unknown_mac_taking_the_ip_still_alerts(dm, monkeypatch):
    m, anomaly = dm
    monkeypatch.setattr(
        manager_mod,
        "db",
        _FakeDB(
            {
                f"arp_history:{IP}": _history(),
                f"dhcp_reservation:{OLD}": {"mac_address": OLD, "ip_address": IP},
            }
        ),
    )
    result = await m._validate_arp_entry(IP, "de:ad:be:ef:00:01", "x")
    assert result["valid"] is False
    assert result["reason"] == "rapid_mac_change"
    anomaly.assert_awaited_once()
    assert anomaly.await_args.args[3] == "mac_change"
