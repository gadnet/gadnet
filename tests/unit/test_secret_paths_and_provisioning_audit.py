from __future__ import annotations

from types import SimpleNamespace

import pytest

from api.auth.models import User
from api.infrastructure.middleware.access_log import _redact_path, redact_secrets

TOKEN = "0f1e2d3c-4b5a-6978-8a9b-acbdcedf0011"


@pytest.mark.parametrize(
    "path",
    [
        f"/api/v1/provisioning/download/{TOKEN}",
        f"/registration/certificate/mobile/{TOKEN}/status",
        f"/auth/enrol/{TOKEN}",
    ],
)
def test_secret_segment_never_reaches_the_log(path: str) -> None:
    assert TOKEN not in _redact_path(path)
    assert TOKEN not in redact_secrets(f'GET {path} HTTP/1.1"')


def test_suffix_after_the_secret_is_kept() -> None:
    assert _redact_path(f"/registration/certificate/mobile/{TOKEN}/status").endswith(
        "/status"
    )


@pytest.fixture
def member() -> User:
    return User(
        username="zosia",
        full_name="Zosia",
        email="zosia@example.invalid",
        hashed_password="x",
        roles=["user"],
    )


@pytest.fixture
def env(monkeypatch):
    from api.infrastructure.logging import audit_logger as audit_module
    from api.routes import provisioning

    events: list[dict] = []
    owner: dict = {}

    async def _log(**kwargs):
        events.append(kwargs)
        return "id"

    class _Db:
        async def get(self, key):
            return owner.get("row")

    async def _issue(**kwargs):
        return {
            "success": True,
            "token": TOKEN,
            "common_name": "zosia-phone",
            "certificate": "PEM",
        }

    monkeypatch.setattr(audit_module.audit_logger, "log_security_event", _log)
    monkeypatch.setattr(provisioning, "db", _Db())
    monkeypatch.setattr(
        provisioning.provisioning_manager, "issue_device_certificate", _issue
    )
    return provisioning, events, owner


def _call(provisioning, user):
    request = SimpleNamespace(client=SimpleNamespace(host="192.0.2.10"), headers={})
    body = provisioning.CertificateRequest(
        device_mac="aa:bb:cc:dd:ee:01", csr_pem="CSR"
    )
    return provisioning.request_certificate(request, body, current_user=user)


@pytest.mark.asyncio
async def test_refusal_is_audited(env, member) -> None:
    provisioning, events, owner = env
    owner["row"] = {"owner": "someone-else"}
    with pytest.raises(Exception):
        await _call(provisioning, member)
    assert events[-1]["event_type"] == "device_certificate_request_refused"
    assert events[-1]["details"]["device_mac"] == "aa:bb:cc:dd:ee:01"


@pytest.mark.asyncio
async def test_issue_is_audited(env, member) -> None:
    provisioning, events, owner = env
    owner["row"] = {"owner_uuid": member.uuid}
    await _call(provisioning, member)
    assert events[-1]["event_type"] == "device_certificate_issued"
    assert events[-1]["username"] == "zosia"
    assert TOKEN not in str(events[-1]["details"])
