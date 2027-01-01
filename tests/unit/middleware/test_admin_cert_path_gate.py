from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from api.infrastructure.errors.envelope import ErrorEnvelope
from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

if TYPE_CHECKING:
    from starlette.requests import Request


async def _echo(request: Request):
    return JSONResponse(
        {"cert_verified": getattr(request.state, "cert_verified", False)}
    )


def _client(host: str) -> TestClient:
    app = Starlette(
        routes=[
            Route("/admin/api/x", _echo),
            Route("/admin", _echo),
            Route("/admin/emergency-recovery", _echo, methods=["GET", "POST"]),
            Route("/administrator", _echo),
            Route("/dashboard/", _echo),
        ]
    )
    app.add_middleware(AdminCertificateMiddleware)
    return TestClient(app, base_url=f"https://{host}", follow_redirects=False)


def _run(path: str, *, host: str = "10.0.0.1", stage2: bool = True):
    no_ids = AsyncMock(return_value={"device_uuid": None, "certificate_serial": None})
    with (
        patch("api.core.admin_state.household_surface_active", return_value=stage2),
        patch("api.certificates.network.cert_ip_binding_manager") as binding,
        patch.object(
            AdminCertificateMiddleware,
            "_check_pending_transition",
            AsyncMock(return_value=None),
        ),
    ):
        binding.get_identifiers_for_ip = no_ids
        return _client(host).get(
            path, headers={"host": host, "accept": "application/json"}
        )


@pytest.mark.parametrize("host", ["10.0.0.1", "192.168.50.1", "pki.gadnet.lan"])
def test_admin_api_on_another_host_needs_the_certificate(host):
    resp = _run("/admin/api/x", host=host)
    assert resp.status_code == 401
    body = resp.json()
    envelope = ErrorEnvelope.model_validate(body)
    assert envelope.detail.message == body["message"]
    assert envelope.detail.error_reference.startswith("AUTH-001-")
    assert body["error"] == "certificate_required"
    assert body["login_url"] == "/auth/login"


def test_bare_admin_path_is_gated_too():
    assert _run("/admin").status_code == 401


def test_stage1_leaves_other_hosts_alone():
    resp = _run("/admin/api/x", stage2=False)
    assert resp.status_code == 200
    assert resp.json() == {"cert_verified": False}


def test_non_admin_paths_on_other_hosts_pass():
    assert _run("/dashboard/").status_code == 200
    assert _run("/administrator").status_code == 200


def test_emergency_recovery_stays_public():
    assert _run("/admin/emergency-recovery").status_code == 200


def test_auto_reauth_rescue_is_gone():
    from api.infrastructure.middleware.domain_routing import DomainRoutingMiddleware

    assert not hasattr(DomainRoutingMiddleware, "_try_admin_auto_reauth")


def _logout_request(headers: dict | None = None) -> MagicMock:
    req = MagicMock()
    req.state = SimpleNamespace()
    req.headers = headers or {}
    req.cookies = {}
    req.scope = {}
    return req


def _manager(ids: dict, owner: str = "root") -> SimpleNamespace:
    return SimpleNamespace(
        get_identifiers_for_ip=AsyncMock(return_value=ids),
        get_binding_by_uuid=AsyncMock(return_value=SimpleNamespace(username=owner)),
        get_binding=AsyncMock(return_value=SimpleNamespace(username=owner)),
        unbind=AsyncMock(return_value=True),
        unbind_by_uuid=AsyncMock(return_value=True),
    )


async def _logout(req, manager, caller: str | None = None):
    from api.auth.endpoints import _revoke_cert_binding_on_logout

    with (
        patch("api.certificates.network.ip_binding.cert_ip_binding_manager", manager),
        patch("api.auth.endpoints.security_manager", None),
        patch("api.auth.endpoints.get_client_ip", return_value="192.168.1.4"),
        patch("api.auth.endpoints._logout_token_username", return_value=caller),
    ):
        return await _revoke_cert_binding_on_logout(req, "logout")


@pytest.mark.asyncio
async def test_logout_unbinds_the_certificate_bound_to_the_caller_address():
    manager = _manager({"device_uuid": None, "certificate_serial": "ABC123"})
    assert await _logout(_logout_request(), manager) is True
    manager.get_identifiers_for_ip.assert_awaited_once_with("192.168.1.4")
    manager.unbind.assert_awaited_once_with("ABC123")


@pytest.mark.asyncio
async def test_logout_prefers_the_device_uuid_binding():
    manager = _manager({"device_uuid": "dev-1", "certificate_serial": "ABC123"})
    assert await _logout(_logout_request(), manager, caller="root") is True
    manager.unbind_by_uuid.assert_awaited_once_with("dev-1")
    manager.unbind.assert_not_awaited()


@pytest.mark.asyncio
async def test_member_logout_on_the_admin_phone_keeps_the_admin_binding():
    manager = _manager({"device_uuid": None, "certificate_serial": "ABC123"})
    assert await _logout(_logout_request(), manager, caller="kid") is False
    manager.unbind.assert_not_awaited()


@pytest.mark.asyncio
async def test_cross_site_logout_does_not_unbind():
    manager = _manager({"device_uuid": None, "certificate_serial": "ABC123"})
    req = _logout_request({"sec-fetch-site": "cross-site"})
    assert await _logout(req, manager) is False
    manager.get_identifiers_for_ip.assert_not_awaited()
    manager.unbind.assert_not_awaited()


@pytest.mark.asyncio
async def test_logout_lookup_failure_never_raises():
    manager = _manager({})
    manager.get_identifiers_for_ip = AsyncMock(side_effect=RuntimeError("redis"))
    assert await _logout(_logout_request(), manager) is False
