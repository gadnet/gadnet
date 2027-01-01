from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from api.network.infrastructure import dhcp_events
from api.network.infrastructure.dhcp_events import DHCPEventHandler

_MAC = "ae:6a:67:00:53:42"
_IP = "192.0.2.23"


class _FakeDB:
    def __init__(self) -> None:
        self.sets: dict = {}

    async def get(self, key, *a, **k):
        return self.sets.get(key)

    async def set(self, key, value, *a, **k):
        self.sets[key] = value
        return True

    async def sadd(self, *a, **k):
        return 1

    async def delete(self, key, *a, **k):
        self.sets.pop(key, None)


def _handler(monkeypatch) -> DHCPEventHandler:
    handler = DHCPEventHandler()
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
    monkeypatch.setattr(
        handler,
        "_classify_new_device",
        AsyncMock(return_value=("phone", "Xiaomi", "Xiaomi")),
    )
    monkeypatch.setattr(handler, "_is_setup_ap_ip", lambda ip: False)

    def _swallow(coro, name):
        coro.close()
        return MagicMock()

    monkeypatch.setattr(dhcp_events, "_spawn_bg", _swallow)
    monkeypatch.setattr(dhcp_events, "_invalidate_device_caches", MagicMock())
    monkeypatch.setattr(
        "api.admin.routes.websocket.notify_device_change", AsyncMock(return_value=None)
    )
    return handler


@pytest.mark.asyncio
@pytest.mark.parametrize("admin, zone", [(False, "trusted"), (True, "isolation")])
async def test_zone_ignores_first_boot_marker(monkeypatch, admin, zone):
    fake_db = _FakeDB()
    monkeypatch.setattr(dhcp_events, "db", fake_db)
    handler = _handler(monkeypatch)
    monkeypatch.setattr(
        "api.core.admin_state.pre_admin_access_confirmed",
        AsyncMock(return_value=not admin),
    )
    monkeypatch.setattr("os.path.exists", lambda _p: not admin)
    audit = AsyncMock()
    monkeypatch.setattr(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        audit,
    )

    await handler._handle_lease(_MAC, _IP, "Mi-10T")

    record = fake_db.sets[dhcp_events.DatabaseKeys.device_info_key(_MAC)]
    assert record["zone"] == zone
    drift = [
        c
        for c in audit.await_args_list
        if c.kwargs.get("event_type") == "admin_flag_drift"
    ]
    assert drift == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "current,expected",
    [
        (["192.168.1.44"], True),
        (["192.168.1.245"], False),
        ([], False),
    ],
)
async def test_a_stale_event_address_does_not_release_a_correct_lease(
    monkeypatch, current, expected
):
    from api.network.infrastructure import lease_lookup

    handler = DHCPEventHandler.__new__(DHCPEventHandler)
    monkeypatch.setattr(
        lease_lookup, "resolve_ips_for_mac", AsyncMock(return_value=current)
    )
    monkeypatch.setattr(
        handler,
        "_is_ip_in_zone_range",
        AsyncMock(side_effect=lambda ip, zone: ip == "192.168.1.44"),
    )
    assert (
        await handler._lease_already_in_zone_range(
            "38:fc:98:00:53:1a", "192.168.1.245", "trusted"
        )
        is expected
    )
