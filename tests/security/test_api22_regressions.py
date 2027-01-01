from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient

from api.auth import fresh_proof
from api.auth.dependencies import require_key_export_proof
from api.auth.models import User
from api.auth.session.manager import EnhancedSessionManager, SessionInfo, SessionStatus
from api.auth.tokens.manager import TokenManager
from api.core.config import get_config
from api.core.exceptions import AuthenticationError
from api.infrastructure.middleware.body_size import BodySizeLimitMiddleware
from api.infrastructure.middleware.http_conformance import HttpConformanceMiddleware
from api.infrastructure.middleware.security import SecurityMiddleware
from api.infrastructure.security.crypto_utils import CryptoUtils

ROOT = Path(__file__).resolve().parents[2]


class Store:
    def __init__(self):
        self.data = {}
        self.writes = []

    async def get(self, key, default=None):
        return self.data.get(key, default)

    async def set(self, key, value, expire=None):
        self.data[key] = value
        self.writes.append((key, expire))
        return True


@pytest.fixture
def rotation():
    signer = TokenManager()
    mgr = EnhancedSessionManager()
    now = datetime.now(UTC).isoformat()
    salt = "public-test-salt"
    fingerprint = "a" * 64
    claim = {"sub": "boss", "username": "boss", "sid": "session-1", "dfp": fingerprint}
    a, b, c = [signer.create_token({**claim, "type": "refresh"}) for _ in range(3)]
    access = signer.create_token({**claim, "type": "access"})

    def hashed(token):
        return CryptoUtils.hash_string(token, salt)

    session = SessionInfo(
        session_id="session-1",
        user_id="boss",
        device_fingerprint=fingerprint,
        ip_address="192.168.1.50",
        user_agent="test",
        created_at=now,
        last_activity=now,
        expires_at=(datetime.now(UTC) + timedelta(days=1)).isoformat(),
        status=SessionStatus.ACTIVE,
        access_token_hash=hashed(access),
        refresh_token_hash=hashed(c),
        session_salt=salt,
    )
    store = Store()
    store.data[f"refresh_replay:{hashed(a)}"] = {
        "access": access,
        "refresh": b,
        "sid": session.session_id,
        "expires_at": time.time() + 10,
    }
    store.data[f"refresh_replay:{hashed(b)}"] = {
        "access": access,
        "refresh": c,
        "sid": session.session_id,
        "expires_at": time.time() + 10,
    }
    revoked = AsyncMock()
    with (
        patch("api.auth.session.manager.db", store),
        patch.object(mgr, "_get_session", AsyncMock(return_value=session)),
        patch.object(mgr, "_revoke_session_locked", revoked),
        patch(
            "api.auth.session.manager.security_manager.validate_jwt_token",
            AsyncMock(return_value={**claim, "type": "access"}),
        ) as validated,
    ):
        yield SimpleNamespace(
            mgr=mgr,
            store=store,
            a=a,
            b=b,
            c=c,
            access=access,
            fp=fingerprint,
            session=session,
            hashed=hashed,
            revoked=revoked,
            validated=validated,
        )


async def test_stolen_consumed_token_cannot_follow_rotation_chain(rotation):
    r = rotation
    with pytest.raises(AuthenticationError):
        await r.mgr.refresh_tokens(r.a, "203.0.113.25")
    r.revoked.assert_awaited_once_with("session-1", "security_token_reuse")
    assert not r.store.writes


@pytest.mark.parametrize(
    "wrong", ["ip", "fingerprint", "revoked-access", "wrong-session"]
)
async def test_retry_requires_independent_valid_same_client_access(rotation, wrong):
    r = rotation
    address = "203.0.113.25" if wrong == "ip" else r.session.ip_address
    fingerprint = None if wrong == "fingerprint" else r.fp
    if wrong == "revoked-access":
        r.validated.return_value = None
    if wrong == "wrong-session":
        r.validated.return_value = {"type": "access", "sid": "other"}
    with pytest.raises(AuthenticationError):
        await r.mgr.refresh_tokens(r.b, address, fingerprint, r.access)
    r.revoked.assert_awaited_once()


async def test_parallel_tabs_receive_one_current_pair_without_extending_deadline(
    rotation,
):
    r = rotation
    before = dict(r.store.data[f"refresh_replay:{r.hashed(r.b)}"])
    pairs = await asyncio.gather(
        *[
            r.mgr.refresh_tokens(r.b, r.session.ip_address, r.fp, r.access)
            for _ in range(2)
        ]
    )
    assert pairs == [(r.access, r.c), (r.access, r.c)]
    assert r.store.data[f"refresh_replay:{r.hashed(r.b)}"] == before
    assert not r.store.writes
    r.revoked.assert_not_awaited()


@pytest.mark.parametrize("case", ["expired", "legacy", "chain", "wrong-sid", "nan"])
async def test_stale_or_legacy_retry_never_returns_tokens(rotation, case):
    r = rotation
    entry = r.store.data[f"refresh_replay:{r.hashed(r.b)}"]
    token = r.b
    if case == "expired":
        entry["expires_at"] = time.time() - 1
    elif case == "legacy":
        entry.pop("expires_at")
    elif case == "chain":
        token = r.a
    elif case == "wrong-sid":
        entry["sid"] = "other"
    else:
        entry["expires_at"] = float("nan")
    with pytest.raises(AuthenticationError):
        await r.mgr.refresh_tokens(token, r.session.ip_address, r.fp, r.access)
    assert not r.store.writes
    r.revoked.assert_not_awaited()


async def test_new_retry_records_have_fixed_deadline_and_single_window(rotation):
    r = rotation
    with patch("api.auth.session.manager.time.time", return_value=1000):
        await r.mgr._record_replay_grace("old", r.access, r.c, "session-1")
    window = get_config().security.REFRESH_REPLAY_GRACE_SECONDS
    assert r.store.data["refresh_replay:old"]["expires_at"] == 1000 + window
    assert r.store.writes[-1] == ("refresh_replay:old", window)


@pytest.mark.parametrize(
    "method,content_type",
    [
        ("POST", "application/json"),
        ("PUT", "text/plain"),
        ("PATCH", "application/x-www-form-urlencoded"),
        ("DELETE", "application/octet-stream"),
    ],
)
async def test_body_limit_stops_stream_before_buffering_even_when_error_is_caught(
    method, content_type
):
    app = FastAPI()

    async def consume(request: Request):
        try:
            await request.body()
        except Exception:
            return JSONResponse(status_code=503, content={"caught": True})
        return {"ok": True}

    app.add_api_route("/consume", consume, methods=[method])
    security = SecurityMiddleware.__new__(SecurityMiddleware)
    security.security_monitor = security.request_validator = None
    security._is_secure_mode = True
    app.middleware("http")(security)
    app.add_middleware(BodySizeLimitMiddleware, max_body_size=128, max_json_size=128)
    consumed = 0

    async def chunks():
        nonlocal consumed
        for _ in range(64):
            consumed += 64
            yield b"x" * 64

    async with AsyncClient(
        transport=ASGITransport(app), base_url="https://testserver"
    ) as client:
        response = await client.request(
            method, "/consume", content=chunks(), headers={"content-type": content_type}
        )
    assert response.status_code == 413
    assert consumed == 192


async def test_production_middleware_order_rejects_before_security_buffering(
    monkeypatch,
):
    from api.app_factory import create_app

    monkeypatch.setattr(get_config().security, "MAX_JSON_BODY_SIZE", 128)
    monkeypatch.setattr("api.core.admin_state.household_surface_active", lambda: True)
    app = create_app()
    consumed = 0

    async def chunks():
        nonlocal consumed
        for _ in range(64):
            consumed += 64
            yield b"x" * 64

    async with AsyncClient(
        transport=ASGITransport(app), base_url="https://admin.gadnet.lan:8443"
    ) as client:
        response = await client.post(
            "/auth/refresh",
            content=chunks(),
            headers={
                "content-type": "application/json",
                "origin": "https://admin.gadnet.lan:8443",
            },
        )
    assert response.status_code == 413
    assert consumed <= 192


def proof_request(token):
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/",
            "headers": [(b"authorization", f"Bearer {token}".encode())],
            "client": ("192.168.1.50", 1),
        }
    )


async def test_step_up_bound_to_session_and_login_generation_and_purpose():
    store = Store()
    claims = {
        "username": "boss",
        "type": "access",
        "sid": "one",
        "auth_proof_id": "login-A",
    }
    with (
        patch.object(fresh_proof, "db", store),
        patch(
            "api.security.manager.security_manager.verify_jwt_token",
            return_value=claims,
        ),
        patch(
            "api.security.manager.security_manager.validate_jwt_token",
            AsyncMock(return_value=claims),
        ),
    ):
        await fresh_proof.record_fresh_proof("boss", "token")
        assert await fresh_proof.has_fresh_proof(proof_request("token"), "boss")
        assert await fresh_proof.has_fresh_proof(
            proof_request("token"), "boss", purpose="key-export"
        )
        assert not await fresh_proof.has_fresh_proof(
            proof_request("token"), "boss", purpose="unissued"
        )
        for field, value in (
            ("sid", "two"),
            ("auth_proof_id", "login-B"),
            ("username", "someone-else"),
        ):
            other = {**claims, field: value}
            with patch(
                "api.security.manager.security_manager.validate_jwt_token",
                AsyncMock(return_value=other),
            ):
                assert not await fresh_proof.has_fresh_proof(
                    proof_request("other"), "boss"
                )


@pytest.mark.parametrize(
    "value",
    [None, "garbage", True, "future", "expired"],
    ids=["missing", "malformed", "boolean", "future", "expired"],
)
async def test_step_up_fails_closed_for_invalid_old_or_future_marker(value):
    if value == "future":
        value = time.time() + 600
    elif value == "expired":
        value = time.time() - 600
    claims = {"username": "boss", "sid": "one", "auth_proof_id": "A"}
    with (
        patch.object(
            fresh_proof, "db", SimpleNamespace(get=AsyncMock(return_value=value))
        ),
        patch(
            "api.security.manager.security_manager.validate_jwt_token",
            AsyncMock(return_value=claims),
        ),
    ):
        assert not await fresh_proof.has_fresh_proof(proof_request("token"), "boss")


async def test_live_tls_proof_cannot_elevate_different_user():
    request = proof_request("unused")
    request.state.tls_cert_verified = True
    request.state.cert_username = "boss"
    assert await fresh_proof.has_fresh_proof(request, "boss", purpose="key-export")
    assert not await fresh_proof.has_fresh_proof(request, "other")


def test_key_exports_reject_without_proof_before_running_handler():
    from api.admin.routes.escrow import escrow_router

    app = FastAPI()
    app.include_router(escrow_router)
    from api.auth.dependencies import (
        require_admin,
        verify_csrf_token,
        verify_csrf_token_state_changing,
    )

    user = User(
        username="boss",
        full_name="Boss",
        email="b@example.com",
        hashed_password="x",
        roles=["admin"],
    )
    app.dependency_overrides[require_admin] = lambda: user
    app.dependency_overrides[verify_csrf_token] = lambda: None
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: None
    with patch(
        "api.admin.routes.escrow.asyncio.create_subprocess_exec", AsyncMock()
    ) as execute:
        response = TestClient(app).post(
            "/admin/escrow/generate", json={"passphrase": "strong-enough-password"}
        )
    assert response.status_code == 401
    assert response.json()["detail"]["step_up_required"] is True
    execute.assert_not_awaited()


@pytest.mark.parametrize(
    "path", ["/certificates/ca/backup", "/certificates/ca/restore/backup-2026"]
)
def test_ca_key_operations_require_fresh_proof(path):
    from api.admin.routes import certificates
    from api.auth.dependencies import require_admin, verify_csrf_token_state_changing

    app = FastAPI()
    app.include_router(certificates.certificates_router)
    user = User(
        username="boss",
        full_name="Boss",
        email="b@example.com",
        hashed_password="x",
        roles=["admin"],
    )
    app.dependency_overrides[require_admin] = lambda: user
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: None
    with patch.object(certificates, "get_internal_ca_manager") as ca:
        response = TestClient(app).post(path, json={})
    assert response.status_code == 401
    ca.assert_not_called()


def test_recovery_seed_requires_proof_before_secret_generation():
    from api.admin.routes import recovery
    from api.auth.dependencies import require_admin, verify_csrf_token_state_changing

    app = FastAPI()
    app.include_router(recovery.recovery_router)
    user = User(
        username="boss",
        full_name="Boss",
        email="b@example.com",
        hashed_password="x",
        roles=["admin"],
    )
    app.dependency_overrides[require_admin] = lambda: user
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: None
    with patch.object(
        recovery.admin_recovery_manager, "generate_admin_seed_phrase", AsyncMock()
    ) as generate:
        response = TestClient(app).post(
            "/admin/generate-recovery-seed", json={"username": "boss"}
        )
    assert response.status_code == 401
    generate.assert_not_awaited()


@pytest.mark.parametrize(
    "path,existing,expected",
    [
        ("/admin/api/users", None, "Bearer"),
        ("/browser/remote/resources", None, "DPoP"),
        ("/other", 'Basic realm="camera"', 'Basic realm="camera"'),
    ],
)
def test_401_challenges_cover_early_responses_and_preserve_resource_scheme(
    path, existing, expected
):
    app = FastAPI()

    @app.get(path)
    async def refused():
        return JSONResponse(
            {},
            status_code=401,
            headers={"WWW-Authenticate": existing} if existing else {},
        )

    app.add_middleware(HttpConformanceMiddleware)
    response = TestClient(app).get(path)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == expected


@pytest.mark.skipif(os.name == "nt" or not shutil.which("sh"), reason="POSIX shell")
@pytest.mark.parametrize(
    "args",
    [
        ("write", "/etc/conf.d/hostapd"),
        ("write", "/etc/conf.d/hostapd.default"),
        ("chmod", "755", "/etc/conf.d/hostapd"),
        ("hostapd_ordering", "unexpected"),
        ("tls_capture", "-Z", "dual"),
        ("tls_capture", "br-lan", "-z"),
        ("tls_capture", "br-lan", "dual", "-z", "/tmp/evil"),
        ("tls_capture", "a;id", "dual"),
    ],
)
def test_root_helper_rejects_dangerous_paths_and_capture_arguments(args):
    result = subprocess.run(
        ["sh", str(ROOT / "scripts/security/gadnet-priv.sh"), *args],
        input=b"malicious",
        capture_output=True,
        timeout=10,
    )
    assert result.returncode != 0


def test_no_direct_root_tcpdump_permit_remains():
    permits = [
        line
        for line in (ROOT / "scripts/deployment/doas.conf").read_text().splitlines()
        if line.startswith("permit ")
    ]
    assert not any("tcpdump" in line for line in permits)


@pytest.mark.skipif(os.name == "nt" or not shutil.which("sh"), reason="POSIX shell")
def test_fixed_root_operations_preserve_valid_capture_and_ordering(tmp_path):
    from api.network.tls_fingerprint.capture import _BPF_FILTER, _BPF_FILTER_V4

    conf = tmp_path / "conf.d"
    conf.mkdir(mode=0o755)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    capture = bindir / "record-capture"
    capture.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    capture.chmod(0o755)
    for command in ("logger", "chown"):
        tool = bindir / command
        tool.write_text("#!/bin/sh\nexit 0\n")
        tool.chmod(0o755)
    stat = bindir / "stat"
    stat.write_text(
        '#!/bin/sh\nif [ "$2" = "%u" ]; then echo 0; else /usr/bin/stat "$@"; fi\n'
    )
    stat.chmod(0o755)
    source = (ROOT / "scripts/security/gadnet-priv.sh").read_text()
    source = source.replace("/etc/conf.d", conf.as_posix())
    source = source.replace("/usr/bin/tcpdump", capture.as_posix()).replace(
        "/usr/sbin/tcpdump", capture.as_posix()
    )
    helper = tmp_path / "helper.sh"
    helper.write_text(source)
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}"}
    subprocess.run(
        ["sh", str(helper), "hostapd_ordering"],
        check=True,
        env=env,
        capture_output=True,
        timeout=10,
    )
    assert (conf / "hostapd").read_text() == '# Managed by GADNET\nrc_after="gadnet"\n'
    for profile, bpf in (("dual", _BPF_FILTER), ("ipv4", _BPF_FILTER_V4)):
        result = subprocess.run(
            ["sh", str(helper), "tls_capture", "br-lan", profile],
            check=True,
            env=env,
            capture_output=True,
            timeout=10,
        )
        assert result.stdout.decode().splitlines() == [
            "-Z",
            "gadnet",
            "-i",
            "br-lan",
            "-w",
            "-",
            "-U",
            "-s",
            "0",
            "--immediate-mode",
            bpf,
        ]
