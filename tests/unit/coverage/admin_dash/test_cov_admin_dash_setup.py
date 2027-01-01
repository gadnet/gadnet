from __future__ import annotations

import base64
import contextlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_dash_helpers import FakeDb, audit_mock, event_types, make_user
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

import api.infrastructure.setup as infra_setup
import api.infrastructure.setup.pin_manager as pin_manager_module
from api.admin import setup as setup_mod
from api.core.exceptions import QRCodeError
from api.infrastructure.middleware.rate_limiting import (
    RateLimitStatus,
    unified_rate_limiter,
)

SETUP_ID = "setup-abc"
PIN = "123456"
NONCE = "nonce-xyz"


def _pem(public_key) -> str:
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _sign(key, message: bytes) -> str:
    sig = key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256(),
    )
    return base64.b64encode(sig).decode()


@pytest.fixture
def env(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(setup_mod, "db", db)
    audit = audit_mock(monkeypatch)
    pin_mgr = SimpleNamespace(
        validate_pin=AsyncMock(return_value=(True, "ok", None)),
        stop_pin_rotation=AsyncMock(),
        _display_admin_registered_message=AsyncMock(),
    )
    monkeypatch.setattr(infra_setup, "setup_pin_manager", pin_mgr)
    monkeypatch.setattr(pin_manager_module, "setup_pin_manager", pin_mgr)
    monkeypatch.setattr(infra_setup, "is_pre_admin_phase", AsyncMock(return_value=True))
    return SimpleNamespace(
        db=db, audit=audit, pin=pin_mgr, mgr=setup_mod.SetupManager()
    )


async def test_generate_setup_qr_persists_session(env):
    qr = await env.mgr.generate_setup_qr(
        {"hostname": "phone", "ip_address": "192.168.1.9"}, "boss"
    )
    png = base64.b64decode(qr.qr_data)
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    assert qr.setup_url == f"{env.mgr.base_url}/admin/setup/{qr.request_id}"
    challenge = env.db.store[f"setup_challenge:{qr.request_id}"]
    assert challenge["admin_username"] == "boss"
    assert len(challenge["nonce"]) >= 32
    assert env.db.expires[f"setup_challenge:{qr.request_id}"] == (
        env.mgr.setup_timeout_minutes * 60
    )
    stored = env.db.store[f"setup_request:{qr.request_id}"]
    assert stored["ip_address"] == "192.168.1.9"
    assert event_types(env.audit) == ["setup_session_created"]
    assert env.audit.await_args.kwargs["details"]["device_name"] == "phone"


async def test_generate_setup_qr_failure_raises_qr_error(env, monkeypatch):
    monkeypatch.setattr(env.db, "set", AsyncMock(side_effect=OSError("redis ro")))
    with pytest.raises(QRCodeError):
        await env.mgr.generate_setup_qr({"hostname": "x"}, "boss")


async def test_branded_qr_falls_back_to_plain(env, monkeypatch):
    branded = await env.mgr._create_branded_qr_code({"a": 1})

    def _no_font(*_a, **_k):
        raise OSError("no fonts")

    monkeypatch.setattr(setup_mod.ImageFont, "truetype", _no_font)
    monkeypatch.setattr(setup_mod.ImageFont, "load_default", _no_font)
    plain = await env.mgr._create_branded_qr_code({"a": 1})
    assert branded.size[0] > plain.size[0]


async def test_verify_pin_and_public_key_success(env, rsa_key):
    env.db.store[f"setup_challenge:{SETUP_ID}"] = {"nonce": NONCE}
    sig = _sign(rsa_key, f"{NONCE}:{PIN}".encode())
    ok, msg = await env.mgr.verify_pin_and_public_key(
        SETUP_ID, PIN, _pem(rsa_key.public_key()), sig, client_ip="192.168.1.9"
    )
    assert (ok, msg) == (True, "PIN and public key verified successfully")
    verified = env.db.store[f"setup_verified_key:{SETUP_ID}"]
    assert verified["pin_verified"] is True
    assert verified["client_ip"] == "192.168.1.9"
    assert env.db.expires[f"setup_verified_key:{SETUP_ID}"] == 300
    assert event_types(env.audit) == ["device_key_verified"]


async def test_verify_rejects_bad_signature(env, rsa_key):
    env.db.store[f"setup_challenge:{SETUP_ID}"] = {"nonce": NONCE}
    wrong = _sign(rsa_key, f"{NONCE}:000000".encode())
    ok, msg = await env.mgr.verify_pin_and_public_key(
        SETUP_ID, PIN, _pem(rsa_key.public_key()), wrong
    )
    assert ok is False and "Signature verification failed" in msg
    assert event_types(env.audit) == ["device_key_verification_failed"]
    assert f"setup_verified_key:{SETUP_ID}" not in env.db.store

    env.audit.side_effect = RuntimeError("audit down")
    ok, _ = await env.mgr.verify_pin_and_public_key(
        SETUP_ID, PIN, _pem(rsa_key.public_key()), wrong
    )
    assert ok is False


async def test_verify_key_policy(env):
    env.db.store[f"setup_challenge:{SETUP_ID}"] = {"nonce": NONCE}
    ec_key = ec.generate_private_key(ec.SECP256R1())
    assert await env.mgr.verify_pin_and_public_key(
        SETUP_ID, PIN, _pem(ec_key.public_key()), "x"
    ) == (False, "Only RSA keys are supported")

    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    assert await env.mgr.verify_pin_and_public_key(
        SETUP_ID, PIN, _pem(weak.public_key()), "x"
    ) == (False, "RSA key must be at least 2048 bits")

    assert await env.mgr.verify_pin_and_public_key(SETUP_ID, PIN, "not a pem", "x") == (
        False,
        "Invalid device public key format",
    )


async def test_verify_pin_and_challenge_gates(env, rsa_key, monkeypatch):
    pem = _pem(rsa_key.public_key())
    env.pin.validate_pin.return_value = (False, "Wrong PIN", 30)
    assert await env.mgr.verify_pin_and_public_key(SETUP_ID, PIN, pem, "x") == (
        False,
        "Wrong PIN",
    )
    env.pin.validate_pin.return_value = (True, "ok", None)
    assert await env.mgr.verify_pin_and_public_key(SETUP_ID, PIN, pem, "x") == (
        False,
        "Setup challenge not found or expired",
    )
    monkeypatch.setattr(env.db, "get", AsyncMock(side_effect=OSError))
    ok, msg = await env.mgr.verify_pin_and_public_key(SETUP_ID, PIN, pem, "x")
    assert ok is False and "temporarily unavailable" in msg

    env.pin.validate_pin.side_effect = RuntimeError("boom")
    assert await env.mgr.verify_pin_and_public_key(SETUP_ID, PIN, pem, "x") == (
        False,
        "Verification failed",
    )


async def test_verify_stores_failure(env, rsa_key, monkeypatch):
    env.db.store[f"setup_challenge:{SETUP_ID}"] = {"nonce": NONCE}
    monkeypatch.setattr(env.db, "set", AsyncMock(side_effect=OSError))
    sig = _sign(rsa_key, f"{NONCE}:{PIN}".encode())
    ok, msg = await env.mgr.verify_pin_and_public_key(
        SETUP_ID, PIN, _pem(rsa_key.public_key()), sig
    )
    assert ok is False and "Failed to store verification" in msg


async def test_verify_rate_limited_after_admin_exists(env, monkeypatch):
    monkeypatch.setattr(
        infra_setup, "is_pre_admin_phase", AsyncMock(return_value=False)
    )
    calls = []

    async def _check(identifier, max_requests, window_seconds):
        calls.append(identifier)
        if identifier.startswith("setup_pin_per_session"):
            return RateLimitStatus.BLOCKED, {"retry_after_seconds": 42}
        return RateLimitStatus.ALLOWED, {}

    monkeypatch.setattr(unified_rate_limiter, "check_rate_limit", _check)
    ok, msg = await env.mgr.verify_pin_and_public_key(
        SETUP_ID, PIN, "pem", "sig", client_ip="10.0.0.5"
    )
    assert ok is False and "42" in msg
    assert calls == [
        f"setup_pin_per_ip:10.0.0.5:{SETUP_ID}",
        f"setup_pin_per_session:{SETUP_ID}",
    ]
    env.pin.validate_pin.assert_not_awaited()


def _setup_row(**kw):
    row = {
        "request_id": SETUP_ID,
        "device_info": {"hostname": "phone"},
        "ip_address": "192.168.1.9",
        "expires_at": datetime.now(UTC) + timedelta(minutes=5),
    }
    row.update(kw)
    return row


REG = {
    "device_name": "Kid Phone",
    "mac_address": "AA:BB:CC:DD:EE:01",
    "device_fingerprint": "ab" * 16,
}


async def test_complete_device_setup(env):
    user = make_user("boss")
    mgr = env.mgr
    assert await mgr.complete_device_setup(SETUP_ID, REG, user) == (
        False,
        "Setup request not found or expired",
    )
    env.db.store[f"setup_request:{SETUP_ID}"] = _setup_row(completed=True)
    assert (await mgr.complete_device_setup(SETUP_ID, REG, user))[1] == (
        "Setup already completed"
    )
    env.db.store[f"setup_request:{SETUP_ID}"] = _setup_row(
        expires_at=datetime.now(UTC) - timedelta(seconds=1)
    )
    assert (await mgr.complete_device_setup(SETUP_ID, REG, user))[1] == (
        "Setup request expired"
    )
    assert f"setup_request:{SETUP_ID}" not in env.db.store

    env.db.store[f"setup_request:{SETUP_ID}"] = _setup_row()
    ok, msg = await mgr.complete_device_setup(SETUP_ID, REG, user)
    assert ok is False and "verification required" in msg

    env.db.store[f"setup_verified_key:{SETUP_ID}"] = {"pin_verified": True}
    ok, msg = await mgr.complete_device_setup(SETUP_ID, {"device_name": "x"}, user)
    assert (ok, msg) == (False, "Missing required fields: mac_address")

    ok, msg = await mgr.complete_device_setup(SETUP_ID, REG, user)
    assert ok is True and "Kid Phone" in msg
    device = env.db.store[f"devices:setup_{SETUP_ID}"]
    assert device["owner_username"] == "boss"
    assert device["allowed_zones"] == ["guest"]
    assert device["is_trusted"] is False
    assert env.db.store[f"setup_request:{SETUP_ID}"]["completed"] is True

    env.db.store[f"setup_request:{SETUP_ID}"] = _setup_row()
    ok, msg = await mgr.complete_device_setup(
        SETUP_ID, {**REG, "mac_address": "nope"}, user
    )
    assert ok is False and msg.startswith("Setup failed:")


async def test_get_setup_status(env):
    assert await env.mgr.get_setup_status(SETUP_ID) is None
    env.db.store[f"setup_request:{SETUP_ID}"] = _setup_row()
    status = await env.mgr.get_setup_status(SETUP_ID)
    assert status["setup_id"] == SETUP_ID
    assert status["completed"] is False and status["is_expired"] is False
    env.db.store[f"setup_request:{SETUP_ID}"] = {"bogus": 1}
    assert await env.mgr.get_setup_status(SETUP_ID) is None


async def test_authenticator_gate(env, monkeypatch):
    from api.auth import webauthn

    creds = AsyncMock(return_value=[])
    monkeypatch.setattr(
        webauthn, "WebAuthnManager", lambda: SimpleNamespace(get_user_credentials=creds)
    )
    mgr = env.mgr

    with pytest.raises(RuntimeError, match="user row not retrievable"):
        await mgr._verify_admin_authenticator_or_raise("boss")
    assert event_types(env.audit) == ["admin_authenticator_missing"]

    env.db.users["boss"] = {"uuid": "u-1"}
    with pytest.raises(RuntimeError, match="no usable authenticator"):
        await mgr._verify_admin_authenticator_or_raise("boss")

    creds.return_value = [{"id": "c"}]
    await mgr._verify_admin_authenticator_or_raise("boss")

    creds.side_effect = OSError("lookup")
    env.db.users["boss"] = {
        "uuid": "u-1",
        "auth_method": "certificate",
        "certificate_serial": "ABC",
    }
    env.db.store["cert_pin:ABC"] = {"hash": "x"}
    await mgr._verify_admin_authenticator_or_raise("boss")

    env.audit.side_effect = RuntimeError("audit down")
    del env.db.store["cert_pin:ABC"]
    with pytest.raises(RuntimeError):
        await mgr._verify_admin_authenticator_or_raise("boss")


async def test_write_admin_mac_cert_binding(env, monkeypatch):
    from api.certificates.network import ip_binding
    from api.network import utilities
    from api.network.infrastructure import lease_lookup

    mgr = env.mgr
    assert await mgr._write_admin_mac_cert_binding("boss", None) is True
    assert await mgr._write_admin_mac_cert_binding("boss", "127.0.0.1") is True

    lease = AsyncMock(return_value=None)
    arp = AsyncMock(return_value=None)
    monkeypatch.setattr(lease_lookup, "resolve_mac_from_ip", lease)
    monkeypatch.setattr(utilities, "get_mac_from_ip", arp)
    assert await mgr._write_admin_mac_cert_binding("boss", "192.168.1.9") is True
    arp.assert_awaited_with("192.168.1.9")

    arp.return_value = "aa:bb:cc:dd:ee:09"
    assert await mgr._write_admin_mac_cert_binding("boss", "192.168.1.9") is True
    env.db.users["boss"] = {"uuid": "u-1"}
    assert await mgr._write_admin_mac_cert_binding("boss", "192.168.1.9") is True
    assert not [k for k in env.db.store if "binding" in k]

    env.db.users["boss"] = {"uuid": "u-1", "certificate_serial": "SER123"}
    resolve = AsyncMock(return_value="dev-uuid")
    monkeypatch.setattr(
        ip_binding.cert_ip_binding_manager, "resolve_device_uuid_for_cert", resolve
    )
    assert await mgr._write_admin_mac_cert_binding("boss", "192.168.1.9") is True
    key = setup_mod.mac_cert_binding_key("aa:bb:cc:dd:ee:09")
    row = env.db.store[key]
    assert row["certificate_serial"] == "SER123"
    assert row["device_uuid"] == "dev-uuid"
    assert row["zone"] == "admin"
    assert resolve.await_args.kwargs["exclude"] == {"u-1"}
    assert "admin_mac_cert_bound" in event_types(env.audit)

    lease.side_effect = OSError("leases unreadable")
    assert await mgr._write_admin_mac_cert_binding("boss", "192.168.1.9") is False


@pytest.fixture
def ap(monkeypatch):
    from api.network import setup_ap_manager

    fake = {
        "setup_ap_mode": "isolated",
        "is_client_on_setup_ap": lambda ip: ip.startswith("192.168.100."),
        "begin_deferred_lbu_commits": lambda: None,
        "_mark_admin_flag": AsyncMock(return_value=True),
        "_create_zones_background": AsyncMock(),
        "_stop_unified_pre_admin_dnsmasq": AsyncMock(return_value=True),
        "enable_post_registration_internet": AsyncMock(return_value=True),
        "stop_setup_ap": AsyncMock(return_value=True),
        "flush_deferred_lbu_commits": AsyncMock(),
    }
    for name, value in fake.items():
        monkeypatch.setattr(setup_ap_manager, name, value)
    return setup_ap_manager


@pytest.fixture
def gate_ok(env, monkeypatch):
    monkeypatch.setattr(env.mgr, "_verify_admin_authenticator_or_raise", AsyncMock())
    monkeypatch.setattr(
        env.mgr, "_write_admin_mac_cert_binding", AsyncMock(return_value=True)
    )


async def _drain_bg():
    import asyncio

    tasks = [t for t in setup_mod._BACKGROUND_TASKS if not t.done()]
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


async def test_finalize_lan_admin_stops_setup_ap(env, ap, gate_ok):
    env.db.store["setup:finalize_incomplete"] = {"stale": True}
    assert await env.mgr.complete_initial_admin_setup("boss", "192.168.1.9") is True
    await _drain_bg()
    assert env.db.store["setup:admin_connection_type"] == "lan"
    assert env.db.expires["setup:admin_connection_type"] == 86400
    ap._mark_admin_flag.assert_awaited_with("boss")
    ap._create_zones_background.assert_awaited_with("boss")
    ap.stop_setup_ap.assert_awaited_with(reason="admin_on_lan")
    ap.enable_post_registration_internet.assert_not_awaited()
    ap.flush_deferred_lbu_commits.assert_awaited_with("admin finalize")
    env.pin.stop_pin_rotation.assert_awaited_once()
    assert "setup:finalize_incomplete" not in env.db.store


@pytest.mark.parametrize(
    ("client_ip", "mode", "expected"),
    [
        (None, "isolated", "wifi"),
        ("192.168.1.9", "bridged", "wifi-bridged"),
        ("192.168.100.20", "isolated", "wifi"),
    ],
)
async def test_finalize_wifi_admin_keeps_ap(
    env, ap, gate_ok, monkeypatch, client_ip, mode, expected
):
    monkeypatch.setattr(ap, "setup_ap_mode", mode)
    assert await env.mgr.complete_initial_admin_setup("boss", client_ip) is True
    await _drain_bg()
    assert env.db.store["setup:admin_connection_type"] == expected
    ap.enable_post_registration_internet.assert_awaited_once()
    ap.stop_setup_ap.assert_not_awaited()


async def test_finalize_records_incomplete_state(env, ap, gate_ok, monkeypatch):
    monkeypatch.setattr(
        env.mgr, "_write_admin_mac_cert_binding", AsyncMock(return_value=False)
    )
    ap._stop_unified_pre_admin_dnsmasq.side_effect = OSError("rc-service")
    ap.stop_setup_ap.side_effect = OSError("hostapd")
    ap.flush_deferred_lbu_commits.side_effect = OSError("lbu")
    env.pin.stop_pin_rotation.side_effect = RuntimeError("tui")
    assert (
        await env.mgr.complete_initial_admin_setup(
            "boss", "192.168.1.9", connection_type="lan"
        )
        is True
    )
    await _drain_bg()
    marker = env.db.store["setup:finalize_incomplete"]
    assert marker["username"] == "boss"
    assert marker["reason"] == "post_flag_step_failed"
    assert "setup_finalize_incomplete" in event_types(env.audit)


async def test_finalize_post_flag_exception_marks_incomplete(
    env, ap, gate_ok, monkeypatch
):
    ap.enable_post_registration_internet.side_effect = OSError("iptables")
    monkeypatch.setattr(
        setup_mod, "_spawn_bg", lambda coro, name: (coro.close(), 1 / 0)
    )
    assert await env.mgr.complete_initial_admin_setup("boss", "wifi-ip", "wifi")
    assert env.db.store["setup:finalize_incomplete"]["username"] == "boss"


async def test_finalize_never_spawns_zones_without_admin_flag(env, ap, gate_ok):
    ap._mark_admin_flag.return_value = False
    with contextlib.suppress(RuntimeError):
        await env.mgr.complete_initial_admin_setup("boss", "192.168.1.9")
    assert "admin_flag_write_failed" in event_types(env.audit)
    ap._create_zones_background.assert_not_called()
    ap.stop_setup_ap.assert_not_awaited()

    ap._mark_admin_flag.side_effect = OSError("redis")
    env.audit.side_effect = RuntimeError("audit down")
    with contextlib.suppress(RuntimeError):
        await env.mgr.complete_initial_admin_setup("boss", "192.168.1.9")
    ap._create_zones_background.assert_not_called()


async def test_finalize_aborts_when_admin_flag_not_written(env, ap, gate_ok):
    ap._mark_admin_flag.return_value = False
    with pytest.raises(RuntimeError, match="admin flag"):
        await env.mgr.complete_initial_admin_setup("boss", "192.168.1.9")


async def test_finalize_gate_refusal_propagates(env, ap, monkeypatch):
    monkeypatch.setattr(
        env.mgr,
        "_verify_admin_authenticator_or_raise",
        AsyncMock(side_effect=RuntimeError("no authenticator")),
    )
    with pytest.raises(RuntimeError, match="no authenticator"):
        await env.mgr.complete_initial_admin_setup("boss", "192.168.1.9")
    ap._mark_admin_flag.assert_not_awaited()

    monkeypatch.setattr(env.db, "set", AsyncMock(side_effect=OSError("redis")))
    assert await env.mgr.complete_initial_admin_setup("boss", "192.168.1.9") is False


@pytest.fixture
def real_deferral(ap, monkeypatch):
    from api.network.wireless.setup_ap import SetupAPManager

    monkeypatch.setattr(ap, "_lbu_defer_depth", 0)
    monkeypatch.setattr(ap, "_lbu_commit_pending", "admin enrollment")
    monkeypatch.setattr(ap, "_commit_lbu_now", AsyncMock(return_value=True))
    monkeypatch.setattr(
        ap,
        "begin_deferred_lbu_commits",
        SetupAPManager.begin_deferred_lbu_commits.__get__(ap),
    )
    monkeypatch.setattr(
        ap,
        "flush_deferred_lbu_commits",
        SetupAPManager.flush_deferred_lbu_commits.__get__(ap),
    )
    return ap


@pytest.mark.parametrize("outer_depth", [0, 1])
@pytest.mark.parametrize("phase", ["flag", "pin", "binding", "dns", "lan", "wifi"])
async def test_finalize_cancellation_closes_only_its_deferral(
    env, real_deferral, gate_ok, monkeypatch, phase, outer_depth
):
    import asyncio

    ap = real_deferral
    monkeypatch.setattr(ap, "_lbu_defer_depth", outer_depth)
    targets = {
        "flag": ap._mark_admin_flag,
        "pin": env.pin.stop_pin_rotation,
        "binding": env.mgr._write_admin_mac_cert_binding,
        "dns": ap._stop_unified_pre_admin_dnsmasq,
        "lan": ap.stop_setup_ap,
        "wifi": ap.enable_post_registration_internet,
    }
    targets[phase].side_effect = asyncio.CancelledError()
    connection = "wifi" if phase == "wifi" else "lan"
    try:
        with pytest.raises(asyncio.CancelledError):
            await env.mgr.complete_initial_admin_setup(
                "boss", "192.168.1.9", connection
            )
    finally:
        await _drain_bg()
    assert ap._lbu_defer_depth == outer_depth
    assert ap._commit_lbu_now.await_count == (0 if outer_depth else 1)
    assert ap._lbu_commit_pending == ("admin enrollment" if outer_depth else None)


@pytest.mark.parametrize("cancel_cleanup", [False, True])
async def test_task_cancel_during_finalize_unwinds_before_commit_await(
    env, real_deferral, gate_ok, monkeypatch, cancel_cleanup
):
    import asyncio

    reached_binding = asyncio.Event()
    reached_commit = asyncio.Event()

    async def wait_at_binding(*_args):
        reached_binding.set()
        await asyncio.Event().wait()

    async def commit(_reason):
        reached_commit.set()
        if cancel_cleanup:
            await asyncio.Event().wait()
        return True

    monkeypatch.setattr(
        env.mgr, "_write_admin_mac_cert_binding", AsyncMock(side_effect=wait_at_binding)
    )
    real_deferral._commit_lbu_now.side_effect = commit
    task = asyncio.create_task(
        env.mgr.complete_initial_admin_setup("boss", "192.168.1.9", "lan")
    )
    try:
        await asyncio.wait_for(reached_binding.wait(), 1)
        task.cancel()
        await asyncio.wait_for(reached_commit.wait(), 1)
        if cancel_cleanup:
            task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 1)
        assert real_deferral._lbu_defer_depth == 0
        assert real_deferral._commit_lbu_now.await_count == 1
        assert real_deferral._lbu_commit_pending == (
            "admin enrollment" if cancel_cleanup else None
        )
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await _drain_bg()


async def test_finalize_does_not_close_an_outer_deferral_when_begin_fails(
    env, real_deferral, gate_ok, monkeypatch
):
    monkeypatch.setattr(real_deferral, "_lbu_defer_depth", 1)

    def fail_begin():
        raise OSError("window unavailable")

    monkeypatch.setattr(real_deferral, "begin_deferred_lbu_commits", fail_begin)
    await env.mgr.complete_initial_admin_setup("boss", "192.168.1.9", "lan")
    assert real_deferral._lbu_defer_depth == 1
    real_deferral._commit_lbu_now.assert_not_awaited()


@pytest.mark.parametrize("new_pending", [None, "concurrent enrollment"])
async def test_cancelled_flush_retains_pending_commit_intent(
    real_deferral, monkeypatch, new_pending
):
    import asyncio

    monkeypatch.setattr(real_deferral, "_lbu_defer_depth", 1)

    async def cancel_commit(_reason):
        real_deferral._lbu_commit_pending = new_pending
        raise asyncio.CancelledError()

    real_deferral._commit_lbu_now.side_effect = cancel_commit
    with pytest.raises(asyncio.CancelledError):
        await real_deferral.flush_deferred_lbu_commits("test cancellation")
    assert real_deferral._lbu_defer_depth == 0
    assert real_deferral._lbu_commit_pending == (
        f"admin enrollment, {new_pending}" if new_pending else "admin enrollment"
    )
    real_deferral._commit_lbu_now.side_effect = None
    assert await real_deferral.flush_deferred_lbu_commits("retry") is True
    assert real_deferral._lbu_commit_pending is None
    assert real_deferral._commit_lbu_now.await_count == 2


@pytest.mark.parametrize(
    ("step", "connection"),
    [("dns", "lan"), ("dns", "wifi"), ("ap", "lan"), ("ap", "wifi")],
)
@pytest.mark.parametrize("outcome", [False, None, 1, "ok"])
async def test_finalize_marks_unconfirmed_connectivity_incomplete(
    env, ap, gate_ok, caplog, step, connection, outcome
):
    action = (
        ap.stop_setup_ap
        if connection == "lan"
        else ap.enable_post_registration_internet
    )
    failed = ap._stop_unified_pre_admin_dnsmasq if step == "dns" else action
    failed.return_value = outcome
    assert await env.mgr.complete_initial_admin_setup("boss", "192.168.1.9", connection)
    await _drain_bg()
    marker = env.db.store["setup:finalize_incomplete"]
    assert marker["username"] == "boss"
    assert marker["reason"] == "post_flag_step_failed"
    assert env.db.expires["setup:finalize_incomplete"] == 604800
    assert "setup_finalize_incomplete" in event_types(env.audit)
    assert "Initial admin setup incomplete after flag transition" in caplog.text
    assert "Initial admin setup completed" not in caplog.text
    if step == "ap":
        success_message = (
            "Setup AP stopped after LAN admin registration"
            if connection == "lan"
            else "Internet enabled on Setup AP after admin registration"
        )
        assert success_message not in caplog.text
    action.assert_awaited_once()
    ap.flush_deferred_lbu_commits.assert_awaited_once_with("admin finalize")


@pytest.mark.parametrize(
    ("step", "connection"),
    [("dns", "lan"), ("dns", "wifi"), ("ap", "lan"), ("ap", "wifi")],
)
async def test_finalize_marks_connectivity_exception_incomplete(
    env, ap, gate_ok, step, connection
):
    action = (
        ap.stop_setup_ap
        if connection == "lan"
        else ap.enable_post_registration_internet
    )
    failed = ap._stop_unified_pre_admin_dnsmasq if step == "dns" else action
    failed.side_effect = OSError("network service unavailable")
    assert await env.mgr.complete_initial_admin_setup("boss", "192.168.1.9", connection)
    await _drain_bg()
    assert (
        env.db.store["setup:finalize_incomplete"]["reason"] == "post_flag_step_failed"
    )
    action.assert_awaited_once()
    ap.flush_deferred_lbu_commits.assert_awaited_once()


async def test_confirmed_connectivity_does_not_clear_binding_failure(env, ap, gate_ok):
    env.mgr._write_admin_mac_cert_binding.return_value = False
    assert await env.mgr.complete_initial_admin_setup("boss", "192.168.1.9", "lan")
    await _drain_bg()
    assert "setup:finalize_incomplete" in env.db.store


@pytest.fixture
def healthy_readiness(env, monkeypatch):
    from api.core import admin_state, database
    from api.monitoring import admin_readiness, health_check
    from api.startup import lifespan

    monkeypatch.setattr(database, "db", env.db)
    monkeypatch.setattr(
        admin_state, "is_admin_configured", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(admin_state, "admin_at_process_start", lambda: True)
    monkeypatch.setattr(
        health_check, "_read_restart_in_progress", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(
        health_check,
        "collect_health_snapshot",
        AsyncMock(
            return_value={
                "status": "healthy",
                "degraded_subsystems": [],
                "services": {},
            }
        ),
    )
    monkeypatch.setattr(health_check, "read_last_restart_verdict", lambda: None)
    monkeypatch.setattr(lifespan, "STARTUP_PHASES", {})
    return admin_readiness.collect_admin_readiness


@pytest.mark.parametrize("connection", ["lan", "wifi"])
async def test_finalize_retry_clears_connectivity_failure(
    env, ap, gate_ok, healthy_readiness, connection
):
    action = (
        ap.stop_setup_ap
        if connection == "lan"
        else ap.enable_post_registration_internet
    )
    action.return_value = False
    assert await env.mgr.complete_initial_admin_setup("boss", "192.168.1.9", connection)
    await _drain_bg()
    assert "setup:finalize_incomplete" in env.db.store
    verdict = await healthy_readiness()
    assert verdict.ready is False
    issue = next(i for i in verdict.issues if i.code == "finalize_incomplete")
    assert issue.blocking and issue.heal == "finalize"
    action.return_value = True
    assert await env.mgr.complete_initial_admin_setup("boss", "192.168.1.9", connection)
    await _drain_bg()
    assert "setup:finalize_incomplete" not in env.db.store
    assert (await healthy_readiness()).ready is True
