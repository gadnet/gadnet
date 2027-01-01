from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

import api.admin.routes.switch as sw
from api.network.switch import orchestrator
from api.network.switch.models import SwitchCapability, SwitchCredentials, SwitchInfo

MAC = "BC:AE:C5:01:02:03"


@pytest.fixture(autouse=True)
def _no_real_ping(monkeypatch):

    async def _none(ip):
        return None

    monkeypatch.setattr("api.network.utilities.refresh_arp_entry", _none)


class _Db:
    def __init__(self) -> None:
        self.data: dict[str, object] = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, expire=None):
        self.data[key] = value
        return True

    async def delete(self, key):
        return self.data.pop(key, None) is not None


class _Driver:

    DRIVER_ID = "snmp_qbridge"
    outcome: str | None = None
    ports = 8
    mac = MAC
    instances: list[_Driver] = []

    def __init__(self) -> None:
        self.last_error: str | None = None
        self.closed = False
        self.credentials: SwitchCredentials | None = None
        _Driver.instances.append(self)

    async def connect_with(self, ip, credentials):
        self.credentials = credentials
        if _Driver.outcome:
            self.last_error = _Driver.outcome
            return False
        return True

    async def get_info(self):
        return SwitchInfo(
            ip="192.168.1.2",
            mac=_Driver.mac,
            manufacturer="Zyxel",
            model="GS1900-8",
            ports=_Driver.ports,
            capabilities=[SwitchCapability.VLAN_802_1Q],
            driver_id="snmp_qbridge",
            managed=True,
        )

    async def disconnect(self):
        self.closed = True


def _creds() -> SwitchCredentials:
    return SwitchCredentials(
        ip="192.168.1.2",
        username="gadnet",
        password="",
        snmp_auth_protocol="sha256",
        snmp_auth_key="auth-key-123",
        snmp_priv_protocol="aes128",
        snmp_priv_key="priv-key-123",
    )


@pytest.fixture
def env(monkeypatch):
    db = _Db()
    monkeypatch.setattr(orchestrator, "db", db)
    monkeypatch.setattr(orchestrator, "SnmpQBridgeDriver", _Driver)
    monkeypatch.setitem(orchestrator.DRIVER_REGISTRY, "snmp_qbridge", _Driver)
    _Driver.outcome, _Driver.ports, _Driver.mac = None, 8, MAC
    _Driver.instances = []
    return SimpleNamespace(db=db, orch=orchestrator.SwitchOrchestrator())


async def test_register_stores_keys_and_record(env) -> None:
    info = await env.orch.register_snmp_switch("192.168.1.2", 1, _creds())

    assert info.mac == MAC and info.uplink_port == 1
    stored = env.db.data[orchestrator.SWITCH_CREDENTIALS_KEY.format(mac=MAC)]
    assert stored["snmp_auth_key"] == "auth-key-123" and stored["ip"] == "192.168.1.2"
    assert env.db.data[orchestrator.SWITCH_REGISTERED_KEY][MAC]["driver_id"] == (
        "snmp_qbridge"
    )
    assert [s.mac for s in await env.orch.get_all_switches()] == [MAC]
    assert env.orch.has_managed_switch is True


async def test_registered_switch_comes_back_after_a_restart(env, monkeypatch) -> None:
    await env.orch.register_snmp_switch("192.168.1.2", 3, _creds())
    monkeypatch.setattr(
        orchestrator.SwitchDiscovery, "scan", AsyncMock(return_value=[])
    )

    fresh = orchestrator.SwitchOrchestrator()
    await fresh.initialize()

    assert [(s.mac, s.uplink_port) for s in await fresh.get_all_switches()] == [
        (MAC, 3)
    ]
    assert MAC in fresh._drivers
    assert _Driver.instances[-1].credentials.snmp_auth_key == "auth-key-123"

    assert [s.mac for s in await fresh.rediscover()] == [MAC]


@pytest.mark.parametrize(
    ("outcome", "ports", "mac", "uplink", "code"),
    [
        ("unreachable", 8, MAC, 1, "unreachable"),
        ("no_qbridge", 8, MAC, 1, "no_qbridge"),
        (None, 8, "", 1, "no_bridge_address"),
        (None, 8, MAC, 9, "uplink_out_of_range"),
    ],
)
async def test_register_refusals_store_nothing(env, outcome, ports, mac, uplink, code):
    _Driver.outcome, _Driver.ports, _Driver.mac = outcome, ports, mac
    with pytest.raises(orchestrator.SwitchRegistrationError) as err:
        await env.orch.register_snmp_switch("192.168.1.2", uplink, _creds())
    assert err.value.code == code
    assert env.db.data == {}
    assert await env.orch.get_all_switches() == []


async def test_unregister_forgets_record_and_keys(env) -> None:
    await env.orch.register_snmp_switch("192.168.1.2", 1, _creds())
    driver = env.orch._drivers[MAC]

    assert await env.orch.unregister_switch(MAC) is True
    assert driver.closed is True
    assert env.db.data[orchestrator.SWITCH_REGISTERED_KEY] == {}
    assert orchestrator.SWITCH_CREDENTIALS_KEY.format(mac=MAC) not in env.db.data
    assert await env.orch.unregister_switch(MAC) is False


async def test_a_password_never_reaches_an_snmp_switch(env) -> None:
    await env.orch.register_snmp_switch("192.168.1.2", 1, _creds())
    assert await env.orch.update_credentials(MAC, "admin", "admin") is False


def _request(**over) -> dict:
    body = {
        "ip": "192.168.1.2",
        "uplink_port": 1,
        "username": "gadnet",
        "auth_protocol": "sha256",
        "auth_key": "auth-key-123",
        "priv_protocol": "aes128",
        "priv_key": "priv-key-123",
    }
    body.update(over)
    return body


@pytest.mark.parametrize(
    "over",
    [
        {"ip": "8.8.8.8"},
        {"ip": "127.0.0.1"},
        {"auth_protocol": "md5"},
        {"priv_protocol": "des"},
        {"auth_key": "short"},
        {"username": "has space"},
    ],
)
def test_request_refuses_public_targets_and_weak_protocols(over) -> None:
    with pytest.raises(ValidationError):
        sw.SnmpSwitchRequest(**_request(**over))


@pytest.fixture
def routes(monkeypatch):
    async def allowed(*_a, **_k):
        return None

    monkeypatch.setattr(sw, "_require_fresh_proof", allowed)
    orch = SimpleNamespace(
        register_snmp_switch=AsyncMock(),
        unregister_switch=AsyncMock(return_value=True),
        get_all_switches=AsyncMock(
            return_value=[SimpleNamespace(mac=MAC, driver_id="snmp_qbridge")]
        ),
        update_credentials=AsyncMock(return_value=True),
    )
    monkeypatch.setattr(sw, "switch_orchestrator", orch)
    return orch


_USER = SimpleNamespace(username="admin")


@pytest.mark.parametrize(
    ("code", "status"),
    [
        ("unreachable", 503),
        ("no_qbridge", 422),
        ("uplink_out_of_range", 422),
        ("storage_failed", 500),
    ],
)
async def test_add_route_maps_refusals(routes, code, status) -> None:
    routes.register_snmp_switch.side_effect = orchestrator.SwitchRegistrationError(code)
    with pytest.raises(HTTPException) as exc:
        await sw.add_snmp_switch.__wrapped__(  # type: ignore[attr-defined]
            request=sw.SnmpSwitchRequest(**_request()),
            http_request=None,
            current_user=_USER,
        )
    assert exc.value.status_code == status
    assert exc.value.detail["code"] == f"switch.error.{code}"


async def test_add_route_passes_snmp_keys(routes) -> None:
    routes.register_snmp_switch.return_value = SwitchInfo(
        ip="192.168.1.2", mac=MAC, model="GS1900-8", driver_id="snmp_qbridge"
    )
    out = await sw.add_snmp_switch.__wrapped__(  # type: ignore[attr-defined]
        request=sw.SnmpSwitchRequest(**_request()),
        http_request=None,
        current_user=_USER,
    )
    assert out["count"] == 1 and out["data"][0]["mac"] == MAC
    ip, uplink, creds = routes.register_snmp_switch.await_args.args
    assert (ip, uplink, creds.snmp_priv_protocol, creds.password) == (
        "192.168.1.2",
        1,
        "aes128",
        "",
    )
    assert "auth-key-123" not in str(out)


async def test_remove_and_password_routes(routes) -> None:
    out = await sw.remove_switch.__wrapped__(  # type: ignore[attr-defined]
        mac=MAC.lower(), http_request=None, current_user=_USER
    )
    assert out["success"] is True
    routes.unregister_switch.assert_awaited_once_with(MAC)

    routes.unregister_switch.return_value = False
    with pytest.raises(HTTPException) as exc:
        await sw.remove_switch.__wrapped__(  # type: ignore[attr-defined]
            mac=MAC, http_request=None, current_user=_USER
        )
    assert exc.value.status_code == 404

    with pytest.raises(HTTPException) as exc:
        await sw.update_switch_credentials.__wrapped__(  # type: ignore[attr-defined]
            mac=MAC,
            request=sw.SwitchCredentialsRequest(username="admin", password="pw"),
            http_request=None,
            current_user=_USER,
        )
    assert exc.value.status_code == 409
    assert exc.value.detail["code"] == "switch.error.snmp_use_register"
    routes.update_credentials.assert_not_called()


async def test_register_and_unregister_refresh_the_firewall_pins(
    env, monkeypatch
) -> None:
    from api.network.zones.services import firewall_service

    calls: list[str] = []

    async def _refresh() -> tuple[bool, str]:
        calls.append("refresh")
        return (True, "ok")

    monkeypatch.setattr(firewall_service, "refresh_infrastructure_pins", _refresh)
    await env.orch.register_snmp_switch("192.168.1.2", 1, _creds())
    assert calls == ["refresh"]
    assert await env.orch.unregister_switch(MAC) is True
    assert calls == ["refresh", "refresh"]
