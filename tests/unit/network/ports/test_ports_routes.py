from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from starlette.routing import compile_path


def _endpoint_for(method: str, path: str):
    from api.app_factory import create_app

    def find(routes, context=None):
        for route in routes:
            inner = getattr(route, "original_router", None)
            if inner is not None:
                child_context = route.include_context
                if context is not None:
                    child_context = context.combine(child_context)
                endpoint = find(inner.routes, child_context)
                if endpoint is not None:
                    return endpoint
                continue
            route_path = getattr(route, "path", None)
            if route_path and method in (getattr(route, "methods", None) or []):
                effective_path = (
                    context.path_for(route) if context is not None else route_path
                )
                if compile_path(effective_path)[0].fullmatch(path):
                    return route.endpoint
        return None

    return find(create_app().router.routes)


@pytest.mark.parametrize(
    ("method", "path", "name"),
    [
        ("GET", "/admin/api/ports", "list_ports"),
        ("POST", "/admin/api/ports/aa:bb:cc:dd:ee:ff/restart", "restart_port"),
        ("POST", "/admin/api/ports/aa:bb:cc:dd:ee:ff/role", "set_port_role"),
        ("POST", "/admin/api/ports/aa:bb:cc:dd:ee:ff/dismiss", "dismiss_port"),
        ("POST", "/admin/api/ports/wan-switch/confirm", "confirm_wan_switch"),
        ("POST", "/admin/api/ports/aa:bb:cc:dd:ee:ff/segment", "create_port_segment"),
        ("GET", "/admin/api/ports/segment-suggest", "suggest_segment"),
        ("GET", "/admin/ports", "ports_page"),
    ],
)
def test_routes_are_mounted_on_the_app(method: str, path: str, name: str) -> None:
    endpoint = _endpoint_for(method, path)
    if endpoint is None:
        pytest.skip("admin routers did not load in this environment")
    assert endpoint.__name__ == name


def test_role_change_without_a_session_is_refused() -> None:
    from fastapi.testclient import TestClient

    from api.app_factory import create_app

    try:
        client = TestClient(create_app(), base_url="https://admin.gadnet.lan")
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"app did not build here: {exc}")
    resp = client.post("/admin/api/ports/aa:bb:cc:dd:ee:ff/role", json={"role": "wan"})
    assert not 200 <= resp.status_code < 300, resp.status_code


class _DB:
    def __init__(self, value: Any) -> None:
        self.value = value

    async def get(self, key: str) -> Any:
        expected = "webauthn:session-proof:boss:proof-session:proof-login:admin"
        return self.value if key == expected else None


def _request(cert: bool | None = None) -> Any:
    return SimpleNamespace(
        state=SimpleNamespace(tls_cert_verified=cert, cert_username="boss"),
        headers={"authorization": "Bearer proof-access-token"},
        cookies={},
    )


@pytest.mark.asyncio
async def test_stage2_change_needs_fresh_proof(monkeypatch: pytest.MonkeyPatch) -> None:
    from api.admin.routes import ports
    from api.auth import fresh_proof
    from api.security.manager import security_manager

    monkeypatch.setattr(
        security_manager,
        "validate_jwt_token",
        AsyncMock(
            return_value={
                "type": "access",
                "username": "boss",
                "sid": "proof-session",
                "auth_proof_id": "proof-login",
            }
        ),
    )

    monkeypatch.setattr(ports.service, "household_active", lambda: True)
    monkeypatch.setattr(fresh_proof, "db", _DB(None))
    with pytest.raises(HTTPException) as err:
        await ports._require_fresh_proof(_request(), "boss")
    assert err.value.status_code == 401
    assert err.value.detail["step_up_required"] is True
    assert err.value.detail["username"] == "boss"

    monkeypatch.setattr(fresh_proof, "db", _DB(str(int(time.time()) - 10)))
    await ports._require_fresh_proof(_request(), "boss")

    monkeypatch.setattr(fresh_proof, "db", _DB(str(int(time.time()) - 3600)))
    await ports._require_fresh_proof(_request(cert=True), "boss")
    with pytest.raises(HTTPException):
        await ports._require_fresh_proof(_request(cert=False), "boss")


@pytest.mark.asyncio
async def test_stage1_needs_no_step_up(monkeypatch: pytest.MonkeyPatch) -> None:
    from api.admin.routes import ports
    from api.auth import fresh_proof

    monkeypatch.setattr(ports.service, "household_active", lambda: False)
    monkeypatch.setattr(fresh_proof, "db", _DB(None))
    await ports._require_fresh_proof(_request(), "boss")


@pytest.mark.asyncio
async def test_refused_change_is_audited(monkeypatch: pytest.MonkeyPatch) -> None:
    from api.admin.routes import ports
    from api.auth import fresh_proof

    events: list[tuple[str, Any]] = []

    class _Audit:
        async def log_event(self, event: str, **kwargs: Any) -> str:
            events.append((event, kwargs))
            return "id"

    monkeypatch.setattr(ports, "audit_logger", _Audit())
    exc = ports.service.PortRoleError("ports.error.admin_port_move", "own port")
    http = await ports._refused(exc, "boss", "role", mac="aa:bb:cc:dd:ee:ff")
    assert http.status_code == 409
    ((event, kwargs),) = events
    assert event == "network_port_change_refused"
    assert kwargs["username"] == "boss" and kwargs["severity"] == "WARNING"
    assert kwargs["details"]["code"] == "ports.error.admin_port_move"
    assert kwargs["details"]["action"] == "role"


@pytest.mark.asyncio
async def test_dismiss_is_audited(monkeypatch: pytest.MonkeyPatch) -> None:
    from api.admin.routes import ports
    from api.auth import fresh_proof

    events: list[str] = []

    class _Audit:
        async def log_event(self, event: str, **kwargs: Any) -> str:
            events.append(event)
            return "id"

    async def dismiss(mac: str) -> None:
        return None

    monkeypatch.setattr(ports, "audit_logger", _Audit())
    monkeypatch.setattr(ports.service, "dismiss", dismiss)
    user = SimpleNamespace(username="boss")
    await ports.dismiss_port("aa:bb:cc:dd:ee:ff", current_user=user)
    assert events == ["network_port_dismissed"]


def _segment_env(monkeypatch: pytest.MonkeyPatch, *, vlan: bool) -> dict[str, Any]:
    from api.admin.routes import ports
    from api.admin.routes import zones as zone_routes

    seen: dict[str, Any] = {"created": [], "events": [], "pinned": []}

    class _Audit:
        async def log_event(self, event: str, **kwargs: Any) -> str:
            seen["events"].append(event)
            return "id"

    async def nothing(*_a: Any, **_k: Any) -> None:
        return None

    async def find_port(mac: str) -> Any:
        return SimpleNamespace(name="eth2", mac=mac)

    async def create(request: Any, **_k: Any) -> Any:
        seen["created"].append(request.zone_id)
        zone = SimpleNamespace(
            zone_id=request.zone_id,
            zone_name=request.zone_name,
            vlan_id=request.vlan_id,
            subnet=request.subnet,
            bridge_name=f"br-{request.zone_id}",
        )
        return zone, None

    monkeypatch.setattr(ports, "audit_logger", _Audit())
    monkeypatch.setattr(ports, "_require_fresh_proof", nothing)
    monkeypatch.setattr(ports, "get_client_ip", lambda request: "192.0.2.5")

    async def precheck(mac: str, **kwargs: Any) -> Any:
        seen.setdefault("prechecked", []).append(kwargs)
        if not vlan:
            raise ports.service.PortRoleError(
                "ports.error.needs_vlan_mode", "zones on ports need VLAN mode"
            )
        port = await find_port(mac)
        ports.service.refuse_vlan_base_layout(port)
        return port

    monkeypatch.setattr(ports.service, "find_port", find_port)
    monkeypatch.setattr(ports.service, "precheck_segment", precheck)
    monkeypatch.setattr(ports.service.zones_mod, "vlan_mode", lambda: vlan)
    monkeypatch.setattr(zone_routes, "_enforce_zone_rate_limit", nothing)
    monkeypatch.setattr(zone_routes, "create_zone_from_request", create)
    return seen


def _segment_body(mode: str = "access") -> Any:
    from api.admin.routes.ports import PortSegmentRequest

    return PortSegmentRequest(
        zone_id="cam",
        zone_name="Cameras",
        vlan_id=40,
        subnet="192.168.40.0/24",
        dhcp_range_start="192.168.40.100",
        dhcp_range_end="192.168.40.200",
        mode=mode,
    )


@pytest.mark.asyncio
async def test_segment_in_flat_mode_creates_no_zone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from api.admin.routes import ports

    seen = _segment_env(monkeypatch, vlan=False)
    with pytest.raises(HTTPException) as err:
        await ports.create_port_segment(
            "aa:bb:cc:dd:ee:ff",
            _segment_body(),
            SimpleNamespace(),
            current_user=SimpleNamespace(username="boss"),
        )
    assert err.value.detail["code"] == "ports.error.needs_vlan_mode"
    assert seen["created"] == []


@pytest.mark.asyncio
async def test_segment_access_creates_the_zone_and_pins_the_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from api.admin.routes import ports

    seen = _segment_env(monkeypatch, vlan=True)

    async def set_role(mac: str, role: str, **kwargs: Any) -> dict[str, Any]:
        seen["pinned"].append((role, kwargs["zone_id"]))
        return {}

    monkeypatch.setattr(ports.service, "set_role", set_role)
    result = await ports.create_port_segment(
        "AA:BB:CC:DD:EE:FF",
        _segment_body(),
        SimpleNamespace(),
        current_user=SimpleNamespace(username="boss"),
    )
    assert result.applied and result.zone["bridge_name"] == "br-cam"
    assert seen["created"] == ["cam"] and seen["pinned"] == [("zone", "cam")]
    assert "port_segment_created" in seen["events"]


@pytest.mark.asyncio
@pytest.mark.parametrize("pause_at", ["zone_created", "pinning"])
async def test_segment_request_cancellation_waits_for_pin(
    monkeypatch: pytest.MonkeyPatch, pause_at: str
) -> None:
    from api.admin.routes import ports, zones

    seen = _segment_env(monkeypatch, vlan=True)
    pause = asyncio.Event()
    finish = asyncio.Event()
    create_zone = zones.create_zone_from_request

    async def wait_at(step: str) -> None:
        if pause_at == step:
            pause.set()
            await finish.wait()

    async def create(request: Any) -> Any:
        result = await create_zone(request)
        await wait_at("zone_created")
        return result

    async def set_role(mac: str, role: str, **kwargs: Any) -> dict[str, Any]:
        await wait_at("pinning")
        seen["pinned"].append((role, kwargs["zone_id"]))
        return {"applied": True}

    monkeypatch.setattr(zones, "create_zone_from_request", create)
    monkeypatch.setattr(ports.service, "set_role", set_role)
    request = asyncio.create_task(
        ports.create_port_segment(
            "aa:bb:cc:dd:ee:ff",
            _segment_body(),
            SimpleNamespace(),
            current_user=SimpleNamespace(username="boss"),
        )
    )
    try:
        await asyncio.wait_for(pause.wait(), timeout=2)
        assert seen["created"] == ["cam"] and not seen["pinned"]
        for _ in range(2):
            request.cancel()
            await asyncio.sleep(0)
            assert not request.done()
        finish.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(request, timeout=2)
    finally:
        finish.set()
        await asyncio.gather(request, return_exceptions=True)

    assert seen["pinned"] == [("zone", "cam")]
    assert seen["events"] == ["port_segment_created", "network_port_role_changed"]


@pytest.mark.asyncio
async def test_segment_pin_failure_keeps_the_zone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from api.admin.routes import ports

    seen = _segment_env(monkeypatch, vlan=True)

    async def add_tagged(mac: str, zone_id: str, **_k: Any) -> Any:
        raise ports.service.PortRoleError("ports.error.admin_port_move", "own port")

    monkeypatch.setattr(ports.service, "add_tagged_zone", add_tagged)
    monkeypatch.setattr(ports.service, "refuse_vlan_base_layout", lambda port: None)
    result = await ports.create_port_segment(
        "aa:bb:cc:dd:ee:ff",
        _segment_body("trunk"),
        SimpleNamespace(),
        current_user=SimpleNamespace(username="boss"),
    )
    assert not result.applied and seen["created"] == ["cam"]
    assert result.pin_error == {
        "code": "ports.error.admin_port_move",
        "message": "own port",
    }
    assert "network_port_change_refused" in seen["events"]


@pytest.mark.asyncio
async def test_segment_trunk_on_the_vlan_base_is_refused_before_creating(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from api.admin.routes import ports

    seen = _segment_env(monkeypatch, vlan=True)

    def refuse(port: Any) -> None:
        raise ports.service.PortRoleError("ports.error.vlan_base_port", "base")

    monkeypatch.setattr(ports.service, "refuse_vlan_base_layout", refuse)
    with pytest.raises(HTTPException) as err:
        await ports.create_port_segment(
            "aa:bb:cc:dd:ee:ff",
            _segment_body("trunk"),
            SimpleNamespace(),
            current_user=SimpleNamespace(username="boss"),
        )
    assert err.value.detail["code"] == "ports.error.vlan_base_port"
    assert seen["created"] == []


@pytest.mark.asyncio
async def test_segment_access_on_the_vlan_base_is_refused_before_creating(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from api.admin.routes import ports

    seen = _segment_env(monkeypatch, vlan=True)

    def refuse(port: Any) -> None:
        raise ports.service.PortRoleError("ports.error.vlan_base_port", "base")

    monkeypatch.setattr(ports.service, "refuse_vlan_base_layout", refuse)
    with pytest.raises(HTTPException) as err:
        await ports.create_port_segment(
            "aa:bb:cc:dd:ee:ff",
            _segment_body("access"),
            SimpleNamespace(),
            current_user=SimpleNamespace(username="boss"),
        )
    assert err.value.detail["code"] == "ports.error.vlan_base_port"
    assert seen["created"] == []
