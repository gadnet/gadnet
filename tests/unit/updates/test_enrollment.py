from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.updates import enrollment


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    updates = SimpleNamespace(
        MANIFEST_URL="https://mirror.example.test:8443/dist/beta/manifest.json",
        ENROLLMENT_URL="",
        ENROLLMENT_ENABLED=True,
        STAGING_DIR=str(tmp_path),
        DEVICE_CERT_PATH=str(tmp_path / "device.pem"),
        DEVICE_KEY_PATH=str(tmp_path / "device.key"),
    )
    monkeypatch.setattr(
        enrollment, "get_config", lambda: SimpleNamespace(updates=updates)
    )
    return updates


def test_configured_origin_and_override(cfg):
    assert (
        enrollment.enrollment_url()
        == "https://mirror.example.test:8443/api/v1/devices/enroll"
    )
    cfg.ENROLLMENT_URL = "https://mirror.example.test:8443/custom/enroll"
    assert enrollment.enrollment_url().endswith("/custom/enroll")


@pytest.mark.parametrize(
    "url",
    [
        "http://mirror.example.test:8443/enroll",
        "https://foreign.example.test/enroll",
        "https://user:secret@mirror.example.test:8443/enroll",
        "https://mirror.example.test:8443/enroll?secret=x",
        "https://mirror.example.test:8443/enroll#x",
    ],
)
def test_refuse_invalid_override(cfg, url):
    cfg.ENROLLMENT_URL = url
    with pytest.raises(ValueError):
        enrollment.enrollment_url()


def test_status_is_scoped_to_current_config(cfg):
    enrollment._save(
        {
            "status": "approved",
            "server_url": enrollment.enrollment_url(),
            "fingerprint": "abc",
        }
    )
    assert enrollment.status()["status"] == "approved"
    cfg.MANIFEST_URL = "https://another.example.test/v1/manifest.json"
    assert enrollment.status()["status"] == "disconnected"


async def test_no_network_without_admin_action(cfg, monkeypatch):
    connect = AsyncMock()
    monkeypatch.setattr(enrollment, "connect", connect)
    await enrollment.retry_if_authorized()
    connect.assert_not_awaited()


async def test_retry_only_for_authorized_pending_origin(cfg, monkeypatch):
    connect = AsyncMock()
    monkeypatch.setattr(enrollment, "connect", connect)
    enrollment._save({"status": "pending", "server_url": enrollment.enrollment_url()})
    await enrollment.retry_if_authorized()
    connect.assert_awaited_once()
    connect.reset_mock()
    cfg.MANIFEST_URL = "https://another.example.test/v1/manifest.json"
    await enrollment.retry_if_authorized()
    connect.assert_not_awaited()


async def test_rejected_key_is_not_reenrolled_automatically(cfg, monkeypatch):
    connect = AsyncMock()
    monkeypatch.setattr(enrollment, "connect", connect)
    enrollment._save({"status": "rejected", "server_url": enrollment.enrollment_url()})
    await enrollment.retry_if_authorized()
    connect.assert_not_awaited()


async def test_stage1_does_not_need_fleet_key_or_create_identity(tmp_path, monkeypatch):
    from api.certificates import device_identity as di

    monkeypatch.setattr(
        di,
        "get_config",
        lambda: SimpleNamespace(updates=SimpleNamespace(ENROLLMENT_ENABLED=True)),
    )
    monkeypatch.setattr(
        di,
        "_config_paths",
        lambda: (tmp_path / "cert", tmp_path / "key", tmp_path / "missing-fleet"),
    )
    result = await di.ensure_device_identity(SimpleNamespace())
    assert result["action"] == "deferred"
    assert not list(tmp_path.iterdir())


def test_private_origin_requires_explicit_setting(cfg):
    cfg.MANIFEST_URL = "https://127.0.0.1:8443/v1/manifest.json"
    with pytest.raises(ValueError):
        enrollment.enrollment_url()
    cfg.ALLOW_PRIVATE_MIRROR = True
    assert enrollment.enrollment_url() == "https://127.0.0.1:8443/api/v1/devices/enroll"


async def test_approved_identity_renews_locally_without_enrollment_request(
    cfg, monkeypatch
):
    from api.certificates import device_identity, internal_ca
    from api.infrastructure.system import lbu_debounce

    enrollment._save({"status": "approved", "server_url": enrollment.enrollment_url()})
    issue = AsyncMock(return_value={"action": "unchanged"})
    monkeypatch.setattr(device_identity, "ensure_device_identity", issue)
    monkeypatch.setattr(internal_ca, "InternalCAManager", lambda: "local-ca")
    monkeypatch.setattr(
        lbu_debounce, "schedule_lbu_commit_debounced", lambda reason: None
    )
    connect = AsyncMock()
    monkeypatch.setattr(enrollment, "connect", connect)
    await enrollment.retry_if_authorized()
    issue.assert_awaited_once_with("local-ca", server_enrollment=True)
    connect.assert_not_awaited()


@pytest.mark.parametrize(
    "server_status,code",
    [
        ("approved", None),
        ("pending", None),
        ("rejected", None),
        ("approved", "GAD-ABCD-EFGH-JKLM-NPQR"),
        ("pending", "GAD-ABCD-EFGH-JKLM-NPQR"),
    ],
)
async def test_connect_records_configured_server_reply(
    cfg, monkeypatch, server_status, code
):
    import json

    from api.certificates import device_identity, internal_ca
    from api.infrastructure.system import lbu_debounce
    from api.updates import manifest

    cfg.ENROLLMENT_TIMEOUT_SECONDS = 20
    cfg.ALLOW_PRIVATE_MIRROR = False
    expected = "a" * 64
    body = {"certificate": "PUBLIC CERTIFICATE", "csr": "SIGNED PUBLIC CSR"}
    monkeypatch.setattr(
        device_identity,
        "ensure_device_identity",
        AsyncMock(return_value={"success": True}),
    )
    monkeypatch.setattr(internal_ca, "InternalCAManager", lambda: None)
    monkeypatch.setattr(enrollment, "_request_material", lambda: (body, expected))
    monkeypatch.setattr(manifest, "_make_connector", lambda allow_private: None)
    monkeypatch.setattr(
        lbu_debounce, "schedule_lbu_commit_debounced", lambda reason: None
    )
    accepted = server_status == "approved"
    reply = json.dumps(
        {"status": server_status, "fingerprint": expected}
        | ({"code_accepted": accepted} if code else {})
    ).encode()
    sent = {**body, "code": code} if code else body

    class Content:
        async def iter_chunked(self, size):
            yield reply[:4]
            yield reply[4:]

    class Response:
        status = 200
        content = Content()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

    class Session:
        def __init__(self, **kwargs):
            assert kwargs["trust_env"] is False

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        def post(self, url, **kwargs):
            assert url == "https://mirror.example.test:8443/api/v1/devices/enroll"
            assert kwargs == {"json": sent, "allow_redirects": False}
            return Response()

    monkeypatch.setattr(enrollment.aiohttp, "ClientSession", Session)
    result = await enrollment.connect(code)
    assert result["status"] == server_status
    assert result.pop("code_accepted", None) == (accepted if code else None)
    assert enrollment.status() == result
    if code:
        assert code not in enrollment._state_path().read_text()


@pytest.mark.parametrize("role,csrf_allowed", [("user", True), ("admin", False)])
def test_connect_endpoint_requires_admin_and_csrf(monkeypatch, role, csrf_allowed):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from api.admin.routes import updates
    from api.auth.dependencies import (
        get_current_user_from_request,
        rate_limit_dependency,
        verify_csrf_token_state_changing,
    )
    from api.core.exceptions import HTTPAuthorizationError

    async def csrf():
        if not csrf_allowed:
            raise HTTPAuthorizationError("CSRF rejected")
        return True

    app = FastAPI()
    app.include_router(updates.updates_router, prefix="/admin/api")
    app.dependency_overrides[get_current_user_from_request] = lambda: SimpleNamespace(
        username="tester", roles=[role]
    )
    app.dependency_overrides[rate_limit_dependency] = lambda: None
    app.dependency_overrides[verify_csrf_token_state_changing] = csrf
    connect = AsyncMock()
    monkeypatch.setattr(enrollment, "connect", connect)
    with TestClient(app) as client:
        assert client.post("/admin/api/updates/connect").status_code == 403
    connect.assert_not_awaited()


async def test_disabled_updates_never_retry_authorized_registration(cfg, monkeypatch):
    cfg.ENABLED = False
    enrollment._save({"status": "pending", "server_url": enrollment.enrollment_url()})
    connect = AsyncMock()
    monkeypatch.setattr(enrollment, "connect", connect)
    await enrollment.retry_if_authorized()
    connect.assert_not_awaited()


@pytest.mark.parametrize(
    "body,sent,reply,message",
    [
        (None, None, {"status": "approved"}, "registered"),
        ({}, None, {"status": "pending"}, "waiting for approval on"),
        (
            {"code": " GAD-ABCD-EFGH-JKLM-NPQR "},
            "GAD-ABCD-EFGH-JKLM-NPQR",
            {"status": "pending", "code_accepted": False},
            "wrong, already used or expired",
        ),
    ],
)
def test_connect_endpoint_passes_the_access_code(
    monkeypatch, caplog, body, sent, reply, message
):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from api.admin.routes import updates
    from api.auth.dependencies import (
        rate_limit_dependency,
        require_admin,
        verify_csrf_token_state_changing,
    )

    app = FastAPI()
    app.include_router(updates.updates_router, prefix="/admin/api")
    app.dependency_overrides[require_admin] = lambda: SimpleNamespace(username="admin")
    app.dependency_overrides[rate_limit_dependency] = lambda: None
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
    monkeypatch.setattr(
        updates,
        "get_config",
        lambda: SimpleNamespace(updates=SimpleNamespace(ENABLED=True)),
    )
    monkeypatch.setattr(
        updates.state,
        "load",
        lambda _dir: SimpleNamespace(phase_enum=SimpleNamespace(is_in_flight=False)),
    )
    monkeypatch.setattr(updates, "_staging_dir", lambda: None)
    log_event = AsyncMock()
    monkeypatch.setattr(updates.audit_logger, "log_event", log_event)
    connect = AsyncMock(return_value={"fingerprint": "a" * 64, **reply})
    monkeypatch.setattr(enrollment, "connect", connect)
    with TestClient(app) as client:
        response = client.post("/admin/api/updates/connect", json=body)
        too_long = client.post("/admin/api/updates/connect", json={"code": "X" * 65})
    assert response.status_code == 200, response.text
    assert response.json()["success"] is (reply["status"] == "approved")
    assert message in response.json()["message"]
    connect.assert_awaited_once_with(sent)
    assert too_long.status_code == 422
    if sent:
        assert sent not in caplog.text
        assert sent not in str(log_event.await_args)
