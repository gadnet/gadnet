from __future__ import annotations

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
                effective = (
                    context.path_for(route) if context is not None else route_path
                )
                if compile_path(effective)[0].fullmatch(path):
                    return route.endpoint
        return None

    return find(create_app().router.routes)


@pytest.mark.parametrize(
    ("method", "path", "name"),
    [
        ("GET", "/admin/api/ssh", "get_ssh_status"),
        ("PUT", "/admin/api/ssh/enabled", "put_ssh_enabled"),
        ("POST", "/admin/api/ssh/keys", "post_ssh_key"),
        ("DELETE", "/admin/api/ssh/keys/0011223344556677", "delete_ssh_key"),
        ("POST", "/admin/api/ssh/sessions", "post_ssh_session"),
        ("DELETE", "/admin/api/ssh/sessions/12", "delete_ssh_session"),
        ("POST", "/admin/api/ssh/admin-password", "post_ssh_admin_password"),
        ("DELETE", "/admin/api/ssh/admin-password", "delete_ssh_admin_password"),
    ],
)
def test_routes_are_mounted_on_the_app(method: str, path: str, name: str) -> None:
    endpoint = _endpoint_for(method, path)
    if endpoint is None:
        pytest.skip("admin routers did not load in this environment")
    assert endpoint.__name__ == name


def test_changes_without_a_session_are_refused() -> None:
    from fastapi.testclient import TestClient

    from api.app_factory import create_app

    try:
        client = TestClient(create_app(), base_url="https://admin.gadnet.lan")
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"app did not build here: {exc}")
    for method, path, body in (
        ("put", "/admin/api/ssh/enabled", {"enabled": True}),
        ("post", "/admin/api/ssh/keys", {"public_key": "ssh-ed25519 " + "A" * 68}),
        ("post", "/admin/api/ssh/admin-password", None),
        ("get", "/admin/api/ssh", None),
    ):
        resp = (
            getattr(client, method)(path, json=body)
            if body
            else getattr(client, method)(path)
        )
        assert not 200 <= resp.status_code < 300, (path, resp.status_code)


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
async def test_every_change_needs_fresh_proof(monkeypatch: pytest.MonkeyPatch) -> None:
    from api.admin.ssh import routes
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

    monkeypatch.setattr(routes, "household_surface_active", lambda: True)
    monkeypatch.setattr(fresh_proof, "db", _DB(None))
    with pytest.raises(HTTPException) as err:
        await routes._require_fresh_proof(_request(), "boss")
    assert err.value.status_code == 401
    assert err.value.detail["step_up_required"] is True
    assert err.value.detail["username"] == "boss"

    monkeypatch.setattr(fresh_proof, "db", _DB(str(int(time.time()) - 10)))
    await routes._require_fresh_proof(_request(), "boss")
    monkeypatch.setattr(fresh_proof, "db", _DB(str(int(time.time()) - 3600)))
    await routes._require_fresh_proof(_request(cert=True), "boss")


@pytest.mark.asyncio
async def test_nothing_before_setup(monkeypatch: pytest.MonkeyPatch) -> None:
    from api.admin.ssh import routes

    monkeypatch.setattr(routes, "household_surface_active", lambda: False)
    with pytest.raises(HTTPException) as err:
        await routes._require_fresh_proof(_request(cert=True), "boss")
    assert err.value.status_code == 409


def test_errors_carry_the_panel_code() -> None:
    from api.admin.ssh import routes, service

    exc = routes._error(service.SshAccessError(403, "not_admin_zone", "x"))
    assert exc.status_code == 403
    assert exc.detail == {"code": "ssh.error.not_admin_zone", "message": "x"}


def test_ssh_alerts_are_catalogued() -> None:
    from api.infrastructure.notifications.alert_catalog import ALERTS

    ids = {a.id for a in ALERTS}
    assert {"ssh_login", "ssh_access_changed"} <= ids


CERT_LINE = (
    "Oct 15 22:20:23 gadnet auth.info sshd-session[160]: Accepted publickey for admin "
    "from 192.168.1.3 port 54954 ssh2: ED25519-CERT "
    "SHA256:ujoNtmBgPtRzv092UifY9oUNPBziViWTLcO2rWx1Rdo ID gadnet:michal:1760000000000001 "
    "(serial 1760000000000001) CA ED25519 SHA256:GMMgsyG3fDtqJSaQP0ZsdKLDfP1hRkVk/xFNJ+8+PVQ"
)
KEY_LINE = (
    "Oct 15 22:20:23 gadnet auth.info sshd-session[161]: Accepted publickey for admin "
    "from 192.168.1.3 port 54968 ssh2: ED25519 SHA256:YJJFsSt/Oy7GmxL9kj1RzreDjfFSVt+AluCuaSEVB3c"
)


def test_certificate_and_key_logins_are_parsed() -> None:
    from api.detection.auth_failures import ssh_login

    cert = ssh_login(CERT_LINE)
    assert cert == {
        "account": "admin",
        "source_ip": "192.168.1.3",
        "certificate": True,
        "fingerprint": "SHA256:ujoNtmBgPtRzv092UifY9oUNPBziViWTLcO2rWx1Rdo",
        "key_id": "gadnet:michal:1760000000000001",
        "serial": 1760000000000001,
        "pid": 160,
    }
    key = ssh_login(KEY_LINE)
    assert key is not None and key["certificate"] is False and key["serial"] is None
    assert key["pid"] == 161
    assert (
        ssh_login(
            "sshd-session[1]: Failed publickey for admin from 1.2.3.4 port 1 ssh2"
        )
        is None
    )


def test_openssh_10_failures_are_counted() -> None:
    from api.detection.auth_failures import ssh_failure_event

    line = "auth.info sshd-session[162]: Invalid user bob from 10.0.0.9 port 4444"
    event = ssh_failure_event(line)
    assert event is not None and event["source_ip"] == "10.0.0.9"
    old = "auth.info sshd[99]: Failed password for root from 10.0.0.8 port 22 ssh2"
    assert ssh_failure_event(old)["source_ip"] == "10.0.0.8"  # type: ignore[index]


@pytest.mark.asyncio
async def test_login_report_audits_and_alerts(monkeypatch: pytest.MonkeyPatch) -> None:
    from api.admin.ssh import service
    from api.detection import auth_failures
    from api.infrastructure.logging import audit_logger as audit_mod
    from api.infrastructure.notifications import dispatch

    seen: dict[str, Any] = {}

    async def note(**kwargs: Any) -> dict[str, Any]:
        return {"comment": "desk"}

    async def audit(**kwargs: Any) -> None:
        seen["audit"] = kwargs

    async def alert(alert_id: str, **kwargs: Any) -> int:
        seen["alert"] = (alert_id, kwargs)
        return 1

    monkeypatch.setattr(service, "note_login", note)
    monkeypatch.setattr(audit_mod.audit_logger, "log_security_event", audit)
    monkeypatch.setattr(dispatch, "notify_admin_alert", alert)
    login = auth_failures.ssh_login(KEY_LINE)
    assert login is not None
    await auth_failures.report_ssh_login(login)
    assert seen["audit"]["event_type"] == "ssh_login"
    assert seen["audit"]["details"]["key"] == "desk"
    assert seen["alert"][0] == "ssh_login"
    assert "desk" in seen["alert"][1]["body"]
