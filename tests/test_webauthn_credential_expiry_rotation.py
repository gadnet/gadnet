from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.auth.credentials.manager import CredentialManager
from api.auth.models import User, WebAuthnCredential
from api.auth.webauthn.manager import WebAuthnManager
from api.core.exceptions import WebAuthnError


def _run(coro):
    return asyncio.run(coro)


def _cred(cred_id: str, *, age_seconds: float = 0.0, aaguid=None, name="passkey"):
    return WebAuthnCredential(
        credential_id=cred_id,
        public_key="AAAA",
        user_id="admin",
        name=name,
        aaguid=aaguid,
        created_at=datetime.now(UTC) - timedelta(seconds=age_seconds),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", ["confirmed", "rejected", "wrong-owner"])
async def test_reset_discovers_orphaned_records_and_keeps_lists_until_confirmed(
    monkeypatch, tmp_path, outcome
):
    target = "webauthn_credential:orphan"
    other = "webauthn_credential:other"
    primary = {
        other: {"credential_id": "other", "user_id": "another"},
    }
    backup = {**primary, target: {"credential_id": "orphan", "user_id": "admin"}}
    if outcome == "wrong-owner":
        primary[target] = {"credential_id": "orphan", "user_id": "another"}
    database = SimpleNamespace(
        get_user_safe=AsyncMock(return_value={"uuid": "account-id"}),
        redis_backend=SimpleNamespace(scan=AsyncMock(return_value=(0, list(primary)))),
        file_backend=SimpleNamespace(
            keys=AsyncMock(return_value=list(backup)),
            read_confirmed_values=AsyncMock(
                side_effect=lambda keys: [backup.get(k) for k in keys]
            ),
        ),
        mget_primary=AsyncMock(side_effect=lambda keys: [primary.get(k) for k in keys]),
        delete_confirmed=AsyncMock(
            side_effect=lambda key, **_opts: key != target or outcome != "rejected"
        ),
    )
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    monkeypatch.setattr("api.auth.credentials.manager.db", database)
    monkeypatch.setattr("api.auth.credentials.manager.audit_logger", AsyncMock())
    manager = CredentialManager()

    if outcome == "wrong-owner":
        with pytest.raises(WebAuthnError, match="copies disagree on ownership"):
            await manager.wipe_user_credentials("admin")
        database.delete_confirmed.assert_not_awaited()
    elif outcome == "rejected":
        with pytest.raises(WebAuthnError, match="removal was not confirmed"):
            await manager.wipe_user_credentials("admin")
        database.delete_confirmed.assert_awaited_once_with(target, file_first=True)
    else:
        assert await manager.wipe_user_credentials("admin") == 1
        assert [call.args[0] for call in database.delete_confirmed.await_args_list] == [
            target,
            "user_webauthn_creds:admin",
            "user_webauthn_creds:account-id",
            "webauthn_user_index:admin",
        ]


def test_config_default_credential_age_is_zero():
    from api.core.config import SecurityConfig

    factory = SecurityConfig.model_fields["WEBAUTHN_MAX_CREDENTIAL_AGE"].default_factory
    assert factory is not None
    assert factory() == 0


def test_age_gate_disabled_never_expires_even_old_credential():
    old = _cred("c1", age_seconds=10 * 365 * 24 * 3600)
    assert WebAuthnManager._is_credential_age_expired(old, 0) is False


def test_age_gate_enabled_expires_credential_past_window():
    old = _cred("c1", age_seconds=7200)
    assert WebAuthnManager._is_credential_age_expired(old, 3600) is True


def test_age_gate_enabled_keeps_credential_within_window():
    fresh = _cred("c1", age_seconds=600)
    assert WebAuthnManager._is_credential_age_expired(fresh, 3600) is False


def test_revoke_credential_hard_deletes_key_and_list_entry():
    mgr = WebAuthnManager()
    user = User(
        username="admin",
        full_name="Admin",
        email="admin@example.com",
        hashed_password="x",
    )

    fake_db = AsyncMock()
    fake_db.get.return_value = {
        "credential_id": "cred-x",
        "public_key": "AAAA",
        "user_id": "admin",
    }
    fake_db.delete_confirmed.return_value = True

    with (
        patch("api.auth.webauthn.manager.db", fake_db),
        patch(
            "api.auth.webauthn.manager.apply_backward_compatibility",
            side_effect=lambda d: d,
        ),
        patch.object(
            mgr,
            "_get_user_credentials",
            AsyncMock(return_value=[_cred("cred-x"), _cred("cred-keep")]),
        ),
        patch.object(mgr, "_save_user_credentials", AsyncMock()) as save,
    ):
        ok = _run(mgr.revoke_credential(user, "cred-x"))

    assert ok is True
    fake_db.delete_confirmed.assert_awaited_once_with(
        "webauthn_credential:cred-x", file_first=True
    )
    fake_db.set.assert_not_awaited()
    saved_list = save.await_args.args[1]
    assert [c.credential_id for c in saved_list] == ["cred-keep"]


@pytest.mark.asyncio
@pytest.mark.parametrize("record_state", ["unconfirmed", "missing", "other-owner"])
async def test_revocation_cleans_list_only_after_confirmed_removal(
    monkeypatch, tmp_path, record_state
):
    manager = WebAuthnManager()
    user = User(
        username="admin",
        uuid="current-account",
        full_name="Admin",
        email="admin@example.com",
        hashed_password="x",
    )
    credential = _cred("cred-x")
    credential.account_uuid = (
        "old-account" if record_state == "other-owner" else user.uuid
    )
    key = "webauthn_credential:cred-x"
    database = AsyncMock()
    database.get.return_value = (
        None if record_state == "missing" else credential.to_dict()
    )
    database.confirm_durable_value.return_value = True
    database.delete_confirmed.return_value = False
    save = AsyncMock()
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    monkeypatch.setattr("api.auth.webauthn.manager.db", database)
    monkeypatch.setattr(
        manager, "_get_user_credentials", AsyncMock(return_value=[credential])
    )
    monkeypatch.setattr(manager, "_save_user_credentials", save)

    assert await manager.revoke_credential(user, "cred-x") is (
        record_state == "missing"
    )
    if record_state == "missing":
        database.confirm_durable_value.assert_awaited_once_with(key, None)
        save.assert_awaited_once_with("admin", [], expected_uuid=user.uuid)
    else:
        database.confirm_durable_value.assert_not_awaited()
        save.assert_not_awaited()
    if record_state == "unconfirmed":
        database.delete_confirmed.assert_awaited_once_with(key, file_first=True)
    else:
        database.delete_confirmed.assert_not_awaited()


def test_persist_credential_prunes_expired_and_dedups_same_device():
    mgr = WebAuthnManager()
    user = User(
        username="admin",
        full_name="Admin",
        email="admin@example.com",
        hashed_password="x",
    )

    new_cred = _cred("cred-new", aaguid="AAGUID-1", name="Phone")
    existing = [
        _cred("cred-expired", age_seconds=7200),
        _cred("cred-dup", aaguid="AAGUID-1", name="Phone"),
        _cred("cred-keep", aaguid="AAGUID-2", name="Yubikey"),
        _cred("cred-new", aaguid="AAGUID-1", name="Phone"),
    ]

    fake_db = AsyncMock()
    fake_db.set_nx.return_value = True
    fake_db.get_user_safe.return_value = {"uuid": "u-1"}
    save = AsyncMock()

    async def delete_retired(_key, *, file_first):
        assert file_first is True
        save.assert_awaited_once()
        return True

    fake_db.delete_confirmed.side_effect = delete_retired
    fake_db.get.side_effect = {
        f"webauthn_credential:{credential.credential_id}": credential.to_dict()
        for credential in existing
    }.get
    fake_cfg = SimpleNamespace(
        security=SimpleNamespace(WEBAUTHN_MAX_CREDENTIAL_AGE=3600)
    )

    with (
        patch("api.auth.webauthn.manager.db", fake_db),
        patch("api.auth.webauthn.manager.get_config", return_value=fake_cfg),
        patch("api.auth.webauthn.manager.audit_logger", AsyncMock()),
        patch.object(mgr, "_get_user_credentials", AsyncMock(return_value=existing)),
        patch.object(mgr, "_save_user_credentials", save),
    ):
        _run(mgr.persist_credential(user, new_cred))

    deleted = {c.args[0] for c in fake_db.delete_confirmed.await_args_list}
    assert deleted == {
        "webauthn_credential:cred-expired",
        "webauthn_credential:cred-dup",
    }
    saved_list = save.await_args.args[1]
    assert [c.credential_id for c in saved_list] == ["cred-keep", "cred-new"]


@pytest.mark.asyncio
@pytest.mark.parametrize("has_canonical_list", [False, True])
async def test_refused_passkey_publication_preserves_previous_passkey(
    monkeypatch, tmp_path, has_canonical_list
):
    manager = WebAuthnManager()
    user = User(
        username="admin",
        uuid="account-id",
        full_name="Admin",
        email="admin@example.com",
        hashed_password="x",
        roles=["admin"],
    )
    old = _cred("previous", aaguid="same-authenticator", name="Key")
    replacement = _cred("candidate", aaguid="same-authenticator", name="Key")
    old_key = "webauthn_credential:previous"
    candidate_key = "webauthn_credential:candidate"
    canonical = "user_webauthn_creds:account-id"
    legacy = "user_webauthn_creds:admin"
    store = {old_key: old.to_dict()}
    store[canonical if has_canonical_list else legacy] = [old.to_dict()]

    async def claim(key, record):
        if key == canonical:
            return False
        store[key] = record
        return True

    database = SimpleNamespace(
        get=AsyncMock(side_effect=store.get),
        get_user_safe=AsyncMock(return_value=user.model_dump()),
        set_nx=AsyncMock(side_effect=claim),
        set=AsyncMock(return_value=False),
        delete=AsyncMock(),
        delete_matching_durable=AsyncMock(return_value=False),
    )
    monkeypatch.setattr("api.auth.security_lock._lock_directory", lambda: tmp_path)
    monkeypatch.setattr("api.auth.webauthn.manager.db", database)
    monkeypatch.setattr(
        "api.auth.webauthn.manager.atomic_update_with_retry",
        AsyncMock(side_effect=WebAuthnError("List transaction failed")),
    )
    mark_admin = AsyncMock()
    monkeypatch.setattr(
        "api.network.setup_ap_manager.mark_admin_configured", mark_admin
    )

    with pytest.raises(WebAuthnError):
        await manager.persist_credential(user, replacement)

    assert old_key in store and store[candidate_key]["account_uuid"] == user.uuid
    database.delete_matching_durable.assert_awaited_once_with(
        candidate_key, store[candidate_key]
    )
    database.delete.assert_not_awaited()
    mark_admin.assert_not_awaited()
    with pytest.raises(WebAuthnError, match="not published"):
        await manager._load_authentication_credential("candidate", "admin")
    assert (
        await manager._load_authentication_credential("previous", "admin")
    ).user_id == "admin"


@pytest.mark.asyncio
async def test_published_passkey_stays_bound_to_account_uuid(monkeypatch):
    manager = WebAuthnManager()
    credential = _cred("key")
    credential.account_uuid = "original-account"
    store = {
        "webauthn_credential:key": credential.to_dict(),
        "user_webauthn_creds:original-account": [credential.to_dict()],
    }
    user = User(
        uuid="original-account",
        username="admin",
        full_name="Admin",
        email="admin@example.com",
        hashed_password="x",
    )
    user_data = user.model_dump()
    database = SimpleNamespace(
        get=AsyncMock(side_effect=store.get),
        get_user_safe=AsyncMock(return_value=user_data),
    )
    monkeypatch.setattr("api.auth.webauthn.manager.db", database)

    loaded = await manager._load_authentication_credential("key", "admin")
    assert (await manager._load_authenticated_user(loaded)).uuid == "original-account"
    user_data["uuid"] = "replacement-account"
    with pytest.raises(WebAuthnError, match="identity changed"):
        await manager._load_authenticated_user(loaded)


def test_passkey_reminder_inert_when_gate_disabled():
    from api.scheduling import scheduler as sched

    fake_db = AsyncMock()
    fake_cfg = SimpleNamespace(security=SimpleNamespace(WEBAUTHN_MAX_CREDENTIAL_AGE=0))
    fake_audit = AsyncMock()

    with (
        patch("api.core.config.get_config", return_value=fake_cfg),
        patch("api.core.database.db", fake_db),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger",
            fake_audit,
        ),
    ):
        _run(sched.check_passkey_expiration())

    fake_db.keys.assert_not_awaited()
    fake_audit.log_security_event.assert_not_awaited()


def test_passkey_reminder_emits_warning_within_threshold():
    from api.scheduling import scheduler as sched

    created = (datetime.now(UTC) - timedelta(seconds=800)).isoformat()
    fake_db = AsyncMock()
    fake_db.keys.return_value = ["user_webauthn_creds:u-1"]
    fake_db.mget.return_value = [
        [
            {
                "credential_id": "cred-aaaa",
                "user_id": "admin",
                "name": "Phone",
                "is_active": True,
                "created_at": created,
            }
        ]
    ]
    fake_db.get.return_value = None
    fake_cfg = SimpleNamespace(
        security=SimpleNamespace(WEBAUTHN_MAX_CREDENTIAL_AGE=1000)
    )
    fake_audit = AsyncMock()

    with (
        patch("api.core.config.get_config", return_value=fake_cfg),
        patch("api.core.database.db", fake_db),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger",
            fake_audit,
        ),
    ):
        _run(sched.check_passkey_expiration())

    fake_audit.log_security_event.assert_awaited_once()
    kwargs = fake_audit.log_security_event.await_args.kwargs
    assert kwargs["event_type"] == "passkey_expiring_soon"
    assert kwargs["username"] == "admin"
    fake_db.set.assert_awaited_once()
