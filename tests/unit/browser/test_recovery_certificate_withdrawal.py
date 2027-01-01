from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.browser import certs, store


@pytest.mark.parametrize(
    "outcome",
    [
        {"success": False},
        {"success": True, "enforcement_pending": True},
        RuntimeError("CA unavailable"),
    ],
)
async def test_failed_certificate_revocation_preserves_retry_index(
    fake_db, monkeypatch, outcome
):
    from api.certificates import internal_ca

    monkeypatch.setattr(certs, "db", fake_db)
    if isinstance(outcome, Exception):
        revoke = AsyncMock(side_effect=outcome)
    else:
        revoke = AsyncMock(return_value=outcome)
    monkeypatch.setattr(
        internal_ca,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(revoke_certificate=revoke),
    )
    index = certs._SESSION_CERTS_PREFIX + "session"
    await fake_db.sadd(index, "123")
    await fake_db.set(certs._CERT_PREFIX + "123", {"session_id": "session"})
    with pytest.raises(RuntimeError, match="incomplete"):
        await certs.revoke_session_certs("session", strict=True)
    assert await fake_db.smembers(index) == {"123"}
    assert await fake_db.get(certs._CERT_PREFIX + "123") is not None

    revoke.side_effect = None
    revoke.return_value = {"success": True}
    assert await certs.revoke_session_certs("session", strict=True) == 1
    assert await fake_db.smembers(index) == set()
    assert await fake_db.get(certs._CERT_PREFIX + "123") is None


async def test_strict_browser_revocation_checks_marker_write(fake_db, monkeypatch):
    await fake_db.set(
        "browser:session:session", {"username": "kid", "session_id": "session"}
    )
    monkeypatch.setattr(fake_db, "set_durable", AsyncMock(return_value=False))
    with pytest.raises(RuntimeError, match="marker"):
        await store.revoke_session("session", strict=True)


@pytest.mark.parametrize("indexed", [False, True])
async def test_certificate_withdrawal_retries_unconfirmed_mapping_removal(
    fake_db, monkeypatch, indexed
):
    from api.certificates import internal_ca

    monkeypatch.setattr(certs, "db", fake_db)
    key = f"{certs._CERT_PREFIX}123"
    index = f"{certs._SESSION_CERTS_PREFIX}session"
    await fake_db.set(key, {"session_id": "session"})
    if indexed:
        await fake_db.sadd(index, "123")
    revoke = AsyncMock(return_value={"success": True})
    monkeypatch.setattr(
        internal_ca,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(revoke_certificate=revoke),
    )
    remove = fake_db.delete_confirmed
    monkeypatch.setattr(fake_db, "delete_confirmed", AsyncMock(return_value=False))

    with pytest.raises(RuntimeError, match="withdrawal incomplete"):
        await certs.revoke_session_certs("session", strict=True)
    assert await fake_db.get(key) == {"session_id": "session"}
    assert await fake_db.smembers(index) == ({"123"} if indexed else set())

    monkeypatch.setattr(fake_db, "delete_confirmed", remove)
    assert await certs.revoke_session_certs("session", strict=True) == 1
    assert revoke.await_count == 2
    assert await fake_db.get(key) is None
    assert await fake_db.smembers(index) == set()


async def test_strict_pairing_withdrawal_checks_failed_deletion(fake_db, monkeypatch):
    await store.issue_enrol_code(username="kid", user_uuid="u-kid")
    monkeypatch.setattr(fake_db, "delete", AsyncMock(return_value=False))
    with pytest.raises(RuntimeError, match="code withdrawal incomplete"):
        await store.void_enrol_code("kid", strict=True)
