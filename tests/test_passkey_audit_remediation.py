from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest


def _run(coro):
    return asyncio.run(coro)


def test_dsar_export_route_uses_renamed_integrity_field(monkeypatch):
    from api.admin.routes import gdpr as route_mod
    from api.infrastructure.gdpr.dsar import Subject

    fake_subject = Subject(
        username="alice",
        user_uuid="uid-1",
        keys={"users:uid-1"},
    )
    fake_payload: dict[str, Any] = {
        "schema_version": "1",
        "subject": {"username": "alice"},
        "records": {"users:uid-1": {"username": "alice"}},
        "integrity": {"hmac_sha256": "deadbeef" * 8, "algorithm": "HMAC-SHA256"},
    }

    monkeypatch.setattr(
        route_mod, "resolve_subject", AsyncMock(return_value=fake_subject)
    )
    monkeypatch.setattr(
        route_mod, "export_subject", AsyncMock(return_value=fake_payload)
    )
    record_audit_mock = AsyncMock()
    monkeypatch.setattr(route_mod, "record_audit", record_audit_mock)

    audit_logger_mock = MagicMock()
    audit_logger_mock.log_security_event = AsyncMock()
    import api.infrastructure.logging.audit_logger as audit_mod

    monkeypatch.setattr(audit_mod, "audit_logger", audit_logger_mock)

    user_stub = MagicMock(username="admin-user")

    body = route_mod._SubjectRequest(user="alice")
    result = _run(route_mod.gdpr_export(body=body, current_user=user_stub, _csrf=None))

    assert result is fake_payload
    record_audit_mock.assert_awaited_once()
    record_audit_args = record_audit_mock.await_args.args
    assert record_audit_args[0] == "dsar.export.executed"
    assert (
        record_audit_args[1]["hmac_sha256"] == fake_payload["integrity"]["hmac_sha256"]
    )
    assert "sha256" not in record_audit_args[1] or record_audit_args[1].get(
        "hmac_sha256"
    )

    audit_logger_mock.log_security_event.assert_awaited_once()
    audit_kwargs = audit_logger_mock.log_security_event.await_args.kwargs
    assert audit_kwargs["event_type"] == "dsar_export"
    assert (
        audit_kwargs["details"]["hmac_sha256"]
        == fake_payload["integrity"]["hmac_sha256"]
    )


def _make_backend(tmp_path: Path):
    from api.infrastructure.persistence.encrypted_file_backend import (
        EncryptedFileBackend,
    )

    backend = EncryptedFileBackend.__new__(EncryptedFileBackend)
    backend.data_dir = tmp_path
    return backend


def test_find_user_files_does_not_match_sibling_usernames(tmp_path):
    backend = _make_backend(tmp_path)

    users_dir = tmp_path / "users"
    users_dir.mkdir()
    (users_dir / "users_admin.enc").write_bytes(b"x")
    (users_dir / "users_admin2.enc").write_bytes(b"x")
    (users_dir / "users_administrator.enc").write_bytes(b"x")

    sessions_dir = tmp_path / "sessions"
    sessions_dir.mkdir()
    (sessions_dir / "sessions_admin_abc.enc").write_bytes(b"x")
    (sessions_dir / "sessions_admin2_xyz.enc").write_bytes(b"x")

    general_dir = tmp_path / "general"
    general_dir.mkdir()
    (general_dir / "webauthn_credentials_admin_cred1.enc").write_bytes(b"x")
    (general_dir / "webauthn_credentials_administrator_cred9.enc").write_bytes(b"x")

    found = _run(backend.find_user_files("admin"))
    found_names = sorted(p.name for p in found)

    assert found_names == sorted(
        [
            "users_admin.enc",
            "sessions_admin_abc.enc",
            "webauthn_credentials_admin_cred1.enc",
        ]
    )
    assert (users_dir / "users_admin2.enc").exists()
    assert (users_dir / "users_administrator.enc").exists()
    assert (sessions_dir / "sessions_admin2_xyz.enc").exists()
    assert (general_dir / "webauthn_credentials_administrator_cred9.enc").exists()


def test_find_user_files_returns_compound_key_files(tmp_path):
    backend = _make_backend(tmp_path)
    devices_dir = tmp_path / "devices"
    devices_dir.mkdir()
    (devices_dir / "devices_alice.enc").write_bytes(b"x")
    (devices_dir / "devices_alice_laptop.enc").write_bytes(b"x")
    (devices_dir / "devices_alice_phone.enc").write_bytes(b"x")
    (devices_dir / "devices_bob_laptop.enc").write_bytes(b"x")

    found_names = sorted(p.name for p in _run(backend.find_user_files("alice")))

    assert found_names == sorted(
        ["devices_alice.enc", "devices_alice_laptop.enc", "devices_alice_phone.enc"]
    )


@pytest.mark.parametrize(
    "malicious_header",
    [
        "foo\nbar",
        "id\rwith\rcr",
        "abc\x00def",
        "<script>alert(1)</script>",
        "drop table users;--",
        "short",
        "a" * 65,
        "valid-but-with space",
        "",
    ],
)
def test_correlation_middleware_rejects_malformed_upstream_header(malicious_header):
    from api.infrastructure.middleware.correlation import (
        _VALID_CORRELATION_ID,
        CorrelationIdMiddleware,
    )

    assert not _VALID_CORRELATION_ID.match(
        malicious_header
    ), f"regex must reject {malicious_header!r}"

    middleware = CorrelationIdMiddleware(app=lambda *a, **kw: None)

    request = MagicMock()
    request.headers = {CorrelationIdMiddleware.HEADER_NAME: malicious_header}
    request.state = MagicMock()

    captured: dict[str, str] = {}

    async def call_next(req):
        from api.infrastructure.middleware.correlation import correlation_id_var

        captured["cid"] = correlation_id_var.get()
        response = MagicMock()
        response.headers = {}
        return response

    _run(middleware.dispatch(request, call_next))

    assert captured["cid"] != malicious_header
    assert _VALID_CORRELATION_ID.match(captured["cid"])


def test_correlation_middleware_accepts_valid_upstream_header():
    from api.infrastructure.middleware.correlation import (
        _VALID_CORRELATION_ID,
        CorrelationIdMiddleware,
    )

    valid_id = "550e8400-e29b-41d4-a716-446655440000"
    assert _VALID_CORRELATION_ID.match(valid_id)

    middleware = CorrelationIdMiddleware(app=lambda *a, **kw: None)
    request = MagicMock()
    request.headers = {CorrelationIdMiddleware.HEADER_NAME: valid_id}
    request.state = MagicMock()

    captured: dict[str, str] = {}

    async def call_next(req):
        from api.infrastructure.middleware.correlation import correlation_id_var

        captured["cid"] = correlation_id_var.get()
        response = MagicMock()
        response.headers = {}
        return response

    _run(middleware.dispatch(request, call_next))

    assert captured["cid"] == valid_id


def _audit_call_kwargs(mock: AsyncMock) -> dict[str, Any]:
    assert (
        mock.await_count == 1
    ), f"expected exactly one audit emission, got {mock.await_count}"
    args, kwargs = mock.await_args
    if args:
        raise AssertionError(
            f"audit emission used positional args {args!r}; expected kwargs only"
        )
    return kwargs


_CANONICAL_SEVERITIES = {"low", "medium", "high", "critical"}
_FORBIDDEN_LEGACY_KWARGS = {
    "level",
    "user_id",
    "client_ip",
    "success",
    "method",
    "correlation_id",
}


def _assert_canonical(kwargs: dict[str, Any]) -> None:
    assert (
        kwargs.get("severity") in _CANONICAL_SEVERITIES
    ), f"non-canonical severity {kwargs.get('severity')!r}"
    leaked = _FORBIDDEN_LEGACY_KWARGS.intersection(kwargs)
    assert not leaked, f"legacy kwargs leaked into audit emission: {leaked}"


def test_r6_certificates_manager_emits_to_audit_logger(monkeypatch):
    from api.certificates.manager import CertificateManager

    mock = AsyncMock()
    monkeypatch.setattr(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        mock,
    )

    mgr = CertificateManager.__new__(CertificateManager)
    _run(mgr._log_certificate_event("cert_renewed", {"serial": "abcdef"}))

    kwargs = _audit_call_kwargs(mock)
    assert kwargs["event_type"] == "cert_renewed"
    assert kwargs["details"] == {"serial": "abcdef"}
    _assert_canonical(kwargs)


def _non_comment_lines(src: str) -> str:
    return "\n".join(
        line for line in src.splitlines() if not line.lstrip().startswith("#")
    )


def test_r8_vlan_transition_uses_canonical_kwargs():
    src = Path("router/api/network/infrastructure/vlan_transition.py").read_text(
        encoding="utf-8"
    )
    code = _non_comment_lines(src)
    assert "security_logger.log_event(" not in code
    assert src.count('event_type="vlan_transition_initiated"') == 1
    assert src.count('event_type="vlan_transition_completed"') == 1
    assert "audit_logger.log_security_event(" in code


def test_r7_scep_route_uses_canonical_kwargs():
    src = Path("router/api/routes/scep.py").read_text(encoding="utf-8")
    code = _non_comment_lines(src)
    assert "security_logger.log_event(" not in code
    assert "_sign_csr" not in code


def test_r9_pin_validator_uses_canonical_kwargs():
    src = Path("router/api/auth/services/pin_validator.py").read_text(encoding="utf-8")
    code = _non_comment_lines(src)
    assert "security_logger.log_auth_event(" not in code
    assert src.count('"certificate_pin_failed"') == 1
    assert src.count('"certificate_pin_success"') == 1


def test_no_security_logger_log_event_callsites_outside_module():
    api_dir = Path("router/api")
    excluded = (Path("router/api/infrastructure/logging/security.py"),)
    offenders = []
    for path in api_dir.rglob("*.py"):
        if path in excluded:
            continue
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            if "security_logger.log_event(" in line:
                offenders.append(f"{path.as_posix()}:{lineno}")
    assert offenders == [], (
        "security_logger.log_event() callsites must be migrated to "
        f"audit_logger.log_security_event(): {offenders}"
    )


def test_no_security_logger_log_auth_event_callsites_outside_module():
    api_dir = Path("router/api")
    excluded = (Path("router/api/infrastructure/logging/security.py"),)
    offenders = []
    for path in api_dir.rglob("*.py"):
        if path in excluded:
            continue
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            if "security_logger.log_auth_event(" in line:
                offenders.append(f"{path.as_posix()}:{lineno}")
    assert offenders == [], (
        "security_logger.log_auth_event() callsites must be migrated to "
        f"audit_logger.log_security_event(): {offenders}"
    )


def test_seed_phrase_generation_emits_canonical_audit_event(monkeypatch):
    from api.auth.recovery import manager as rec_mod

    db_state: dict[str, Any] = {}

    fake_db = MagicMock()
    fake_db.get = AsyncMock(
        side_effect=lambda key, default=None: db_state.get(key, default)
    )

    async def _set(key, value, expire=None):  # noqa: ARG001
        db_state[key] = value
        return True

    fake_db.set = AsyncMock(side_effect=_set)
    fake_db.get_user_safe = AsyncMock(
        side_effect=lambda username: {
            "username": username,
            "roles": ["admin"],
            "is_admin": True,
        }
    )

    monkeypatch.setattr(rec_mod, "db", fake_db)

    audit_mock = AsyncMock()
    monkeypatch.setattr(rec_mod.audit_logger, "log_security_event", audit_mock)

    mgr = rec_mod.AdminRecoveryManager()
    seed_words, _instructions = _run(mgr.generate_admin_seed_phrase("alice"))

    assert len(seed_words) == 12
    audit_mock.assert_awaited()
    canonical_calls = [
        c
        for c in audit_mock.await_args_list
        if c.kwargs.get("event_type") == "seed_phrase_generated"
    ]
    assert canonical_calls, (
        "seed_phrase_generated must be emitted via audit_logger; got "
        f"{[c.kwargs.get('event_type') for c in audit_mock.await_args_list]}"
    )
    assert canonical_calls[0].kwargs["severity"] == "critical"
    details = canonical_calls[0].kwargs.get("details") or {}
    assert "seed_words" not in details
    assert "seed_hash" not in details


def test_recovery_event_mirrors_to_canonical_sink(monkeypatch):
    from api.auth.recovery import manager as rec_mod

    fake_db = MagicMock()
    fake_db.set = AsyncMock()
    monkeypatch.setattr(rec_mod, "db", fake_db)

    audit_mock = AsyncMock()
    monkeypatch.setattr(rec_mod.audit_logger, "log_security_event", audit_mock)

    mgr = rec_mod.AdminRecoveryManager()
    _run(mgr._log_recovery_event("alice", "admin_recovery_failed", "bad seed"))

    db_keys = [c.args[0] for c in fake_db.set.await_args_list]
    assert any(
        k.startswith("audit_log:") for k in db_keys
    ), f"custom audit_log:* prefix must be preserved; got {db_keys}"
    audit_mock.assert_awaited_once()
    call = audit_mock.await_args
    assert call.kwargs["event_type"] == "admin_recovery_failed"
    assert call.kwargs["username"] == "alice"
    assert call.kwargs["severity"] == "critical"


def test_r14a_transfer_ownership_mirrors_to_canonical_sink(monkeypatch):
    from api.devices import ownership as own_mod

    db_state: dict[str, Any] = {
        "device_ownership:aa:bb:cc:dd:ee:ff": {
            "owner": "alice",
            "owner_uuid": "uuid-alice",
            "mac_address": "aa:bb:cc:dd:ee:ff",
        },
        "user_devices:uuid-alice": ["aa:bb:cc:dd:ee:ff"],
    }

    fake_db = MagicMock()
    fake_db.get = AsyncMock(
        side_effect=lambda key, default=None: db_state.get(key, default)
    )
    fake_db.mget_confirmed_records = AsyncMock(
        side_effect=lambda keys: [db_state.get(key) for key in keys]
    )

    async def _set(key, value, expire=None):  # noqa: ARG001
        db_state[key] = value
        return True

    async def _delete(key):
        db_state.pop(key, None)
        return True

    fake_db.set = AsyncMock(side_effect=_set)
    fake_db.delete = AsyncMock(side_effect=_delete)
    fake_db.get_user_safe = AsyncMock(
        side_effect=lambda username: {"username": username, "uuid": f"uuid-{username}"}
    )

    monkeypatch.setattr(own_mod, "db", fake_db)

    audit_mock = AsyncMock()
    monkeypatch.setattr(own_mod.audit_logger, "log_security_event", audit_mock)

    mgr = own_mod.DeviceOwnershipManager()
    ok = _run(mgr.transfer_ownership("AA:BB:CC:DD:EE:FF", "bob", "admin"))

    assert ok is True

    db_keys = [c.args[0] for c in fake_db.set.await_args_list]
    assert any(
        k.startswith("device_transfer:") for k in db_keys
    ), f"custom device_transfer:* prefix must be preserved; got {db_keys}"

    canonical_calls = [
        c
        for c in audit_mock.await_args_list
        if c.kwargs.get("event_type") == "device_ownership_transferred"
    ]
    assert canonical_calls, (
        "device_ownership_transferred must be emitted via audit_logger; got "
        f"{[c.kwargs.get('event_type') for c in audit_mock.await_args_list]}"
    )
    call = canonical_calls[0]
    assert call.kwargs["severity"] == "high"
    assert call.kwargs["username"] == "admin"
    details = call.kwargs.get("details") or {}
    assert details["mac_address"] == "aa:bb:cc:dd:ee:ff"
    assert details["new_owner"] == "bob"
    assert details["old_owner"] == "alice"


def test_r14b_remove_ownership_mirrors_to_canonical_sink(monkeypatch):
    from api.devices import ownership as own_mod

    db_state: dict[str, Any] = {
        "device_ownership:aa:bb:cc:dd:ee:ff": {
            "owner": "alice",
            "owner_uuid": "uuid-alice",
            "mac_address": "aa:bb:cc:dd:ee:ff",
        },
        "user_devices:uuid-alice": ["aa:bb:cc:dd:ee:ff"],
    }

    fake_db = MagicMock()
    fake_db.get = AsyncMock(
        side_effect=lambda key, default=None: db_state.get(key, default)
    )
    fake_db.mget_confirmed_records = AsyncMock(
        side_effect=lambda keys: [db_state.get(key) for key in keys]
    )

    async def _set(key, value, expire=None):  # noqa: ARG001
        db_state[key] = value
        return True

    async def _delete(key):
        db_state.pop(key, None)
        return True

    fake_db.set = AsyncMock(side_effect=_set)
    fake_db.delete = AsyncMock(side_effect=_delete)
    fake_db.get_user_safe = AsyncMock(
        side_effect=lambda username: {"username": username, "uuid": f"uuid-{username}"}
    )

    monkeypatch.setattr(own_mod, "db", fake_db)

    audit_mock = AsyncMock()
    monkeypatch.setattr(own_mod.audit_logger, "log_security_event", audit_mock)

    mgr = own_mod.DeviceOwnershipManager()
    ok = _run(mgr.remove_ownership("AA:BB:CC:DD:EE:FF", "admin"))

    assert ok is True

    db_keys = [c.args[0] for c in fake_db.set.await_args_list]
    assert any(
        k.startswith("device_ownership_removal:") for k in db_keys
    ), f"custom device_ownership_removal:* prefix must be preserved; got {db_keys}"

    canonical_calls = [
        c
        for c in audit_mock.await_args_list
        if c.kwargs.get("event_type") == "device_ownership_removed"
    ]
    assert canonical_calls, (
        "device_ownership_removed must be emitted via audit_logger; got "
        f"{[c.kwargs.get('event_type') for c in audit_mock.await_args_list]}"
    )
    call = canonical_calls[0]
    assert call.kwargs["severity"] == "high"
    assert call.kwargs["username"] == "admin"
    details = call.kwargs.get("details") or {}
    assert details["mac_address"] == "aa:bb:cc:dd:ee:ff"
    assert details["previous_owner"] == "alice"


def test_r15_process_threat_mirrors_to_canonical_sink(monkeypatch):
    try:
        asyncio.get_event_loop()
    except RuntimeError:
        asyncio.set_event_loop(asyncio.new_event_loop())
    from api.security import monitor as mon_mod

    fake_db = MagicMock()
    fake_db.set = AsyncMock()
    monkeypatch.setattr(mon_mod, "db", fake_db)

    legacy_mock = MagicMock()
    monkeypatch.setattr(mon_mod.security_logger, "log_security_threat", legacy_mock)

    audit_mock = AsyncMock()
    monkeypatch.setattr(mon_mod.audit_logger, "log_security_event", audit_mock)

    mgr = mon_mod.RealTimeSecurityMonitor()
    threat = mon_mod.SecurityThreat(
        threat_id="t-123",
        threat_type=mon_mod.ThreatType.BRUTE_FORCE,
        threat_level=mon_mod.ThreatLevel.HIGH,
        source_ip="203.0.113.5",
        target_endpoint="/admin/login",
        user_agent="curl/7.0",
        timestamp=datetime.now(UTC).isoformat(),
        details={"endpoint": "/admin/login", "attempts": 11},
        confidence_score=0.5,
    )

    _run(mgr._process_threat(threat))

    legacy_mock.assert_called_once()

    canonical_calls = [
        c
        for c in audit_mock.await_args_list
        if c.kwargs.get("event_type") == "security_threat_detected"
    ]
    assert canonical_calls, (
        "security_threat_detected must be emitted via audit_logger; got "
        f"{[c.kwargs.get('event_type') for c in audit_mock.await_args_list]}"
    )
    call = canonical_calls[0]
    assert call.kwargs["severity"] == "high"
    assert call.kwargs["ip_address"] == "203.0.113.5"
    details = call.kwargs.get("details") or {}
    assert details["threat_id"] == "t-123"
    assert details["threat_type"] == "brute_force"
    assert details["threat_level"] == "high"
    assert details["endpoint"] == "/admin/login"


def test_r16_setup_signature_failure_mirrors_to_canonical_sink():
    setup_path = Path(__file__).resolve().parents[1] / "router/api/admin/setup.py"
    src = setup_path.read_text(encoding="utf-8")

    assert 'event_type="device_key_verification_failed"' in src, (
        "R-16 mirror missing: api/admin/setup.py must emit "
        'audit_logger.log_security_event(event_type="device_key_verification_failed", ...) '
        "in the signature-verification failure branch."
    )
    assert 'severity="medium"' in src

    assert "security_logger.log_security_threat(" not in src, (
        "OBS-LOG-01: the failure path must emit once, through audit_logger; "
        "the legacy security_logger call would duplicate the event."
    )

    failure_block_start = src.find('event_type="device_key_verification_failed"')
    surrounding = src[max(0, failure_block_start - 200) : failure_block_start + 600]
    assert "try:" in surrounding and "except Exception" in surrounding, (
        "Canonical mirror must be wrapped in its own try/except to honour "
        "the R-13b dual-emit invariant."
    )
