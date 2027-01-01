from __future__ import annotations

import asyncio
import base64
import datetime as _dt
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from _cov_auth_helpers import install_db, make_user
from pydantic import ValidationError

from api.auth import models, refusal_counters, schemas, security_lock, validators
from api.core.exceptions import HTTPValidationError

PEM = "-----BEGIN CERTIFICATE-----\n" + "A" * 120 + "\n-----END CERTIFICATE-----"
MAC = "aa:bb:cc:dd:ee:01"


def test_user_validators_and_roles():
    with pytest.raises(ValidationError):
        make_user("bad name")
    with pytest.raises(ValidationError):
        make_user("boss", roles=["superuser"])
    user = make_user(
        "boss",
        roles=["admin", "viewer"],
        policy_roles=[" Child ", "child", 5, "!!", "assisted"],
    )
    assert user.policy_roles == ["child", "assisted"]
    assert user.has_role("viewer") and user.is_admin()
    assert user.has_policy_role("child") and not user.has_policy_role("guest")
    assert make_user("abc", policy_roles=None).policy_roles == []
    assert make_user("abc", policy_roles="child").policy_roles == []


def test_auth_request_password_policy():
    cfg = SimpleNamespace(
        security=SimpleNamespace(MIN_PASSWORD_LENGTH=8, MAX_PASSWORD_LENGTH=12)
    )
    with patch("api.core.config.get_config", return_value=cfg):
        ok = models.AuthRequest(username="boss", password="longenough")
        assert ok.password == "longenough"
        with pytest.raises(ValidationError):
            models.AuthRequest(username="boss", password="short")
        with pytest.raises(ValidationError):
            models.AuthRequest(username="boss", password="x" * 13)


def test_device_models():
    req = models.SecureDeviceRequest(device_name="My Phone", device_type="mobile")
    assert req.device_name == "My Phone"
    dev = models.Device(
        device_id="device_0001",
        mac_address=MAC,
        device_name="phone",
        owner_username="boss",
        device_fingerprint="ab" * 8,
        allowed_zones=["trusted"],
    )
    assert dev.allowed_zones == ["trusted"]
    with pytest.raises(ValidationError):
        models.Device(
            device_id="bad id here",
            mac_address=MAC,
            device_name="p",
            owner_username="boss",
            device_fingerprint="ab" * 8,
        )
    with pytest.raises(ValidationError):
        models.Device(
            device_id="device_0001",
            mac_address=MAC,
            device_name="p",
            owner_username="boss",
            device_fingerprint="ab" * 8,
            allowed_zones=["no such zone!"],
        )


def test_session_models():
    s = models.Session(user_id="u", ip_address="1.1.1.1", expires_at=None)
    assert s.expires_at - s.created_at == _dt.timedelta(hours=8)

    ds = models.DeviceSession(
        username="u",
        zone="admin",
        ip_address="ip",
        expires_at=_dt.datetime.now(_dt.UTC),
    )
    assert ds.device_identifier == f"session:{ds.session_id}"
    ds.mac_address = MAC
    assert ds.device_identifier == f"mac:{MAC}"
    ds.device_uuid = "u1"
    assert ds.device_identifier == "device:u1"

    tok = models.AuthorizationToken(device_mac=MAC, device_ip="ip", device_hostname="h")
    assert tok.is_valid and not tok.is_expired
    tok.expires_at = _dt.datetime.now(_dt.UTC) - _dt.timedelta(seconds=1)
    assert tok.is_expired and not tok.is_valid

    qr = models.QRSetupRequest(device_info={}, ip_address="ip")
    assert qr.is_expired is False and len(qr.request_id) >= 40

    au = models.ActiveUserSession(
        device_mac=MAC, username="u", zone="guest", ip_address="ip", policy_id="p"
    )
    assert au.is_expired is False and au.heartbeat_expired is False
    au.last_heartbeat = _dt.datetime.now(_dt.UTC) - _dt.timedelta(minutes=11)
    au.expires_at = _dt.datetime.now(_dt.UTC) - _dt.timedelta(seconds=1)
    assert au.heartbeat_expired and au.is_expired


def test_webauthn_credential_dict_roundtrip():
    cred = models.WebAuthnCredential(
        credential_id="c1",
        public_key="pk",
        name="Phone",
        last_used=_dt.datetime(2026, 1, 1, tzinfo=_dt.UTC),
    )
    assert cred.credential_name == "Phone"
    data = cred.to_dict()
    assert isinstance(data["created_at"], str)
    assert data["last_used"] == "2026-01-01T00:00:00+00:00"
    back = models.WebAuthnCredential.from_dict(
        dict(data, last_used="2026-01-02T00:00:00Z")
    )
    assert back.device_name == "Phone"
    assert back.last_used == _dt.datetime(2026, 1, 2, tzinfo=_dt.UTC)


def test_schedule_models():
    with patch("api.core.config._get_system_value", side_effect=RuntimeError()):
        assert models._default_schedule_timezone() == "Europe/Warsaw"
    sched = models.WeeklySchedule(monday=["08:00-10:00"], timezone="UTC")
    assert sched.monday[0].start == "08:00"
    with pytest.raises(ValidationError):
        models.WeeklySchedule(timezone="Mars/Olympus")
    with pytest.raises(ValidationError):
        models.TimeRange(start="10:00", end="09:00")
    with patch(
        "api.scheduling.schedule_validator.ScheduleValidator.is_access_allowed",
        return_value=(True, "ok"),
    ) as allowed:
        assert sched.is_active(_dt.datetime(2026, 1, 5, 9, 0, tzinfo=_dt.UTC))
    assert allowed.call_args.kwargs["schedule"] is sched

    with pytest.raises(ValidationError):
        models.DateRange(start_date=_dt.date(2026, 2, 1), end_date=_dt.date(2026, 1, 1))
    cal = models.CalendarRestrictions(
        blocked_dates=[_dt.date(2026, 3, 1), _dt.date(2026, 1, 1), _dt.date(2026, 3, 1)]
    )
    assert cal.blocked_dates == [_dt.date(2026, 1, 1), _dt.date(2026, 3, 1)]
    with pytest.raises(ValidationError):
        models.UserSessionPolicy(
            username="kid", device_name="d", created_by="a", allowed_zones=["nope!"]
        )


def test_secure_certificate_request():
    req = schemas.SecureCertificateRequest(username=" Boss ", certificate=f"  {PEM}  ")
    assert req.username == "boss" and req.certificate == PEM
    with pytest.raises(ValidationError):
        schemas.SecureCertificateRequest(username="boss", certificate="   ")
    with pytest.raises(ValidationError):
        schemas.SecureCertificateRequest(username="boss", certificate="x" * 200)


def test_webauthn_schemas():
    resp = {"clientDataJSON": "x"}
    req = schemas.SecureWebAuthnRequest(id="c" * 16, rawId="c" * 16, response=resp)
    assert req.raw_id == "c" * 16
    for bad in ("not-a-dict", {}, {"clientDataJSON": "x", "__class__": 1}):
        with pytest.raises(ValidationError):
            schemas.SecureWebAuthnRequest(id="c" * 16, rawId="c" * 16, response=bad)

    for cls in (
        schemas.WebAuthnRegistrationResponse,
        schemas.WebAuthnAuthenticationResponse,
    ):
        assert cls(id="i", rawId="r", response={}).raw_id == "r"
        assert cls(id="i", rawId="", raw_id="s", response={}).rawId == "s"


def test_refresh_token_request():
    assert schemas.RefreshTokenRequest(refresh_token=None).refresh_token is None
    assert schemas.RefreshTokenRequest(refresh_token=" " * 25).refresh_token is None
    tok = "a" * 10 + "." + "b" * 10 + "." + "c" * 10
    assert schemas.RefreshTokenRequest(refresh_token=f" {tok} ").refresh_token == tok
    with pytest.raises(ValidationError):
        schemas.RefreshTokenRequest(refresh_token="a" * 30)


def test_validate_setup_id():
    good = base64.urlsafe_b64encode(b"x" * 24).decode().rstrip("=")
    assert validators.validate_setup_id(good) == good
    for bad in ("", "short", "a" * 51, "../" * 8):
        with pytest.raises(HTTPValidationError):
            validators.validate_setup_id(bad)


def test_lock_directory_created_under_data_dir(tmp_path):
    cfg = SimpleNamespace(database=SimpleNamespace(DATA_DIR=str(tmp_path)))
    with patch.object(security_lock, "get_config", return_value=cfg):
        directory = security_lock._lock_directory()
    assert directory == tmp_path / ".security-locks" and directory.is_dir()


async def test_security_lock_is_reentrant_and_exclusive(tmp_path, monkeypatch):
    monkeypatch.setattr(security_lock, "_lock_directory", lambda: tmp_path)
    order: list[str] = []

    async with security_lock.account_lock(" Boss "):
        async with security_lock.account_lock("boss"):
            order.append("inner")

        async def _other():
            with pytest.raises(TimeoutError):
                async with security_lock.security_lock("account:boss", timeout=0.05):
                    order.append("never")

        await asyncio.create_task(_other())
    assert order == ["inner"]

    async with security_lock.device_session_lock(MAC.upper()):
        order.append("device")
    async with security_lock.security_lock("plainkey"):
        order.append("generic")
    assert order[-2:] == ["device", "generic"]


async def test_refusal_counters(monkeypatch):
    db = install_db(monkeypatch)
    now = time.time()
    await refusal_counters.record_refusal(refusal_counters.THREAT)
    await refusal_counters.record_refusal(refusal_counters.THREAT)
    hour = int(now // 3600)
    key = f"dashboard:refused:threat:{hour}"
    assert db.store[key] == 2 and db.expires[key] == 8 * 24 * 3600

    db.store[f"dashboard:refused:rate_limited:{hour}"] = b"3"
    db.store[f"dashboard:refused:network_denied:{hour}"] = "garbage"
    totals = await refusal_counters.count_refusals(hour * 3600, now)
    assert totals == {"threat": 2, "rate_limited": 3, "network_denied": 0}

    db.store[f"dashboard:refused:threat:{hour - 1}"] = 10
    half = (hour - 1) * 3600 + 1800
    assert (await refusal_counters.count_refusals(half, now))["threat"] == 7

    db.incr = AsyncMock(side_effect=RuntimeError())
    await refusal_counters.record_refusal(refusal_counters.THREAT)
    db.mget = AsyncMock(side_effect=RuntimeError())
    assert await refusal_counters.count_refusals(now - 1, now) == {
        "threat": 0,
        "rate_limited": 0,
        "network_denied": 0,
    }
