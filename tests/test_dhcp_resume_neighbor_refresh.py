from __future__ import annotations

from unittest.mock import AsyncMock

import pytest

from api.network.infrastructure import dhcp_events
from api.network.infrastructure.dhcp_events import DHCPEventHandler

_MAC = "aa:bb:cc:dd:ee:ff"
_IP = "192.168.1.42"


class _FakeDB:

    def __init__(self, values: dict | None = None) -> None:
        self._values = values or {}
        self.sets: dict = {}

    async def get(self, key, *args, **kwargs):
        return self._values.get(key)

    async def set(self, key, value, *args, **kwargs):
        self.sets[key] = value
        return True

    async def delete(self, key, *args, **kwargs):
        self._values.pop(key, None)

    async def keys(self, *args, **kwargs):
        return []

    async def scan(self, *args, **kwargs):
        return 0, []


class _Net:
    ROUTER_INTERFACE = "br-lan"


class _Cfg:
    network = _Net()


class _RecordingExecutor:

    calls: list[list[str]] = []

    class _Result:
        return_code = 0
        stdout = ""
        stderr = ""

    @classmethod
    async def execute_validated_command(cls, *, cmd, **kwargs):  # noqa: ARG003
        cls.calls.append(list(cmd))
        return cls._Result()


@pytest.fixture
def executor(monkeypatch):
    _RecordingExecutor.calls = []
    monkeypatch.setattr(
        "api.infrastructure.system.command_executor.CommandExecutor",
        _RecordingExecutor,
    )
    monkeypatch.setattr("api.core.config.get_config", lambda: _Cfg())
    return _RecordingExecutor


@pytest.mark.asyncio
async def test_refresh_arpings_for_flat_trusted_device(executor, monkeypatch):
    monkeypatch.setattr(
        dhcp_events, "db", _FakeDB({"system:network_topology": {"mode": "flat"}})
    )
    handler = DHCPEventHandler()

    await handler._refresh_returning_device_neighbor(_MAC, _IP, "trusted")

    assert executor.calls == [["arping", "-c", "2", "-I", "br-lan", _IP]]


@pytest.mark.asyncio
async def test_refresh_skips_isolation_zone(executor, monkeypatch):
    monkeypatch.setattr(
        dhcp_events, "db", _FakeDB({"system:network_topology": {"mode": "flat"}})
    )
    handler = DHCPEventHandler()

    await handler._refresh_returning_device_neighbor(_MAC, _IP, "isolation")

    assert executor.calls == []


@pytest.mark.asyncio
async def test_refresh_skips_unknown_zone(executor, monkeypatch):
    monkeypatch.setattr(
        dhcp_events, "db", _FakeDB({"system:network_topology": {"mode": "flat"}})
    )
    handler = DHCPEventHandler()

    await handler._refresh_returning_device_neighbor(_MAC, _IP, None)

    assert executor.calls == []


@pytest.mark.asyncio
async def test_refresh_skips_non_flat_topology(executor, monkeypatch):
    monkeypatch.setattr(
        dhcp_events, "db", _FakeDB({"system:network_topology": {"mode": "vlan"}})
    )
    handler = DHCPEventHandler()

    await handler._refresh_returning_device_neighbor(_MAC, _IP, "trusted")

    assert executor.calls == []


@pytest.mark.asyncio
async def test_refresh_never_raises_on_executor_failure(monkeypatch):
    monkeypatch.setattr(
        dhcp_events, "db", _FakeDB({"system:network_topology": {"mode": "flat"}})
    )
    monkeypatch.setattr("api.core.config.get_config", lambda: _Cfg())

    class _Boom:
        @classmethod
        async def execute_validated_command(cls, **kwargs):  # noqa: ARG003
            raise RuntimeError("arping exploded")

    monkeypatch.setattr(
        "api.infrastructure.system.command_executor.CommandExecutor", _Boom
    )
    handler = DHCPEventHandler()

    await handler._refresh_returning_device_neighbor(_MAC, _IP, "trusted")


def _stub_post_spawn(handler, monkeypatch):

    async def _noop(*args, **kwargs):
        return None

    for name in (
        "_apply_mac_ip_pinning",
        "_match_isolation_fingerprint",
        "_process_zone_transitions",
        "_auto_isolate_device",
        "_restore_webauthn_admin_zone",
    ):
        monkeypatch.setattr(handler, name, _noop)

    async def _no_cert(*args, **kwargs):
        return None

    monkeypatch.setattr(handler, "_find_certificate_for_mac", _no_cert)
    monkeypatch.setattr(handler, "_find_webauthn_admin_for_mac", _no_cert)
    monkeypatch.setattr(
        "api.core.admin_state.pre_admin_access_confirmed", AsyncMock(return_value=True)
    )


@pytest.mark.asyncio
async def test_handle_lease_spawns_refresh_for_returning_device(monkeypatch):
    from api.core.database_keys import DatabaseKeys

    info_key = DatabaseKeys.device_info_key(_MAC)
    monkeypatch.setattr(
        dhcp_events,
        "db",
        _FakeDB(
            {
                info_key: {"ip_address": _IP, "zone": "trusted", "hostname": "lap"},
                "system:admin_configured": {"configured": True},
            }
        ),
    )

    spawned: list[tuple] = []

    def _capture(coro, name):
        spawned.append((name, getattr(coro, "cr_code", None)))
        coro.close()

        class _T:
            pass

        return _T()

    monkeypatch.setattr(dhcp_events, "_spawn_bg", _capture)

    handler = DHCPEventHandler()
    _stub_post_spawn(handler, monkeypatch)

    await handler._handle_lease(_MAC, _IP, "lap")

    assert any(name.startswith(f"neigh_refresh:{_MAC}") for name, _ in spawned)


@pytest.mark.asyncio
async def test_handle_lease_does_not_spawn_for_new_device(monkeypatch):
    setup_ip = "192.168.100.50"
    monkeypatch.setattr(
        dhcp_events, "db", _FakeDB({"system:admin_configured": {"configured": True}})
    )

    spawned: list[str] = []

    def _capture(coro, name):
        spawned.append(name)
        coro.close()
        return object()

    monkeypatch.setattr(dhcp_events, "_spawn_bg", _capture)

    handler = DHCPEventHandler()
    _stub_post_spawn(handler, monkeypatch)

    await handler._handle_lease(_MAC, setup_ip, "lap")

    assert not any(name.startswith("neigh_refresh:") for name in spawned)


@pytest.mark.asyncio
async def test_handle_lease_syncs_device_session_ip(monkeypatch):
    from api.core.database_keys import DatabaseKeys

    info_key = DatabaseKeys.device_info_key(_MAC)
    session_key = DatabaseKeys.device_session_key(_MAC)
    old_ip, new_ip = "192.168.1.42", "192.168.1.99"

    db = _FakeDB(
        {
            info_key: {"ip_address": old_ip, "zone": "trusted", "hostname": "lap"},
            session_key: {"mac_address": _MAC, "ip_address": old_ip, "zone": "trusted"},
            "system:admin_configured": {"configured": True},
        }
    )
    monkeypatch.setattr(dhcp_events, "db", db)
    monkeypatch.setattr(dhcp_events, "_spawn_bg", lambda coro, name: coro.close())

    handler = DHCPEventHandler()
    _stub_post_spawn(handler, monkeypatch)

    await handler._handle_lease(_MAC, new_ip, "lap")

    assert db.sets[info_key]["ip_address"] == new_ip
    assert db.sets[session_key]["ip_address"] == new_ip


@pytest.mark.asyncio
async def test_handle_lease_no_session_write_when_no_session(monkeypatch):
    from api.core.database_keys import DatabaseKeys

    info_key = DatabaseKeys.device_info_key(_MAC)
    session_key = DatabaseKeys.device_session_key(_MAC)

    db = _FakeDB(
        {
            info_key: {"ip_address": "192.168.1.42", "zone": "trusted"},
            "system:admin_configured": {"configured": True},
        }
    )
    monkeypatch.setattr(dhcp_events, "db", db)
    monkeypatch.setattr(dhcp_events, "_spawn_bg", lambda coro, name: coro.close())

    handler = DHCPEventHandler()
    _stub_post_spawn(handler, monkeypatch)

    await handler._handle_lease(_MAC, "192.168.1.99", "lap")

    assert db.sets[info_key]["ip_address"] == "192.168.1.99"
    assert session_key not in db.sets
