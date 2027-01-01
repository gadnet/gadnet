import os
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
import pytest_asyncio
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from redis.asyncio import Redis
from tests.unit.browser.test_browser_certificate import _csr, ca  # noqa: F401

from api.auth import guardian
from api.auth.roles import store as role_store_module
from api.auth.user_context import auth as user_context_auth
from api.browser import certs, gateway, remote_routes, routes, store
from api.certificates import certificate_manager
from api.certificates.network.ip_binding import cert_ip_binding_manager
from api.core import config, database
from api.core.database_keys import DatabaseKeys
from api.devices import ownership
from api.infrastructure.persistence.encrypted_file_backend import EncryptedFileBackend


@pytest_asyncio.fixture
async def redis_storage(tmp_path, monkeypatch):
    socket = os.environ.get("GADNET_TEST_REDIS_SOCKET")
    if not socket:
        pytest.skip("GADNET_TEST_REDIS_SOCKET must point to a private test Redis")

    monkeypatch.setattr(config, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(config, "IS_WINDOWS", False)
    async with Redis(unix_socket_path=socket) as redis:
        assert await redis.ping()
        storage = database.UnifiedDatabase()
        storage.redis_backend.client = redis
        storage.redis_backend._initialized = True
        storage.use_redis = True
        backup = EncryptedFileBackend(tmp_path)
        storage.file_backend = backup
        monkeypatch.setattr(database, "db", storage)
        monkeypatch.setattr(store, "db", storage)
        monkeypatch.setattr(certs, "db", storage)
        monkeypatch.setattr(guardian, "db", storage)
        monkeypatch.setattr(user_context_auth, "db", storage)
        monkeypatch.setattr(ownership, "db", storage)
        monkeypatch.setattr(role_store_module, "db", storage)

        yield storage, redis, backup


async def _paired_session(storage, public_key):
    user_uuid = str(uuid4())
    username = f"audit-{user_uuid}"
    assert await storage.set_durable(
        DatabaseKeys.user_key_by_uuid(user_uuid),
        {"uuid": user_uuid, "username": username, "is_active": True},
    )
    assert await storage.set_durable(
        DatabaseKeys.username_index_key(username), user_uuid
    )
    return await store.create_session(
        username=username,
        user_uuid=user_uuid,
        app_public_key_jwk=certs.public_key_jwk(public_key),
        device_label="Integration test",
        ip=None,
    )


async def test_strict_withdrawal_removes_a_published_tunnel_token(redis_storage):
    storage, redis, backup = redis_storage
    public_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    session = await _paired_session(storage, public_key)
    session_id = session["session_id"]
    token, ttl = await store.issue_token(
        session_id, expected_thumbprint=session["key_thumbprint"]
    )
    digest = store._sha256_hex(token)
    index = f"browser:session_tokens:{session_id}"
    assert 0 < await redis.ttl(index) <= ttl
    assert await redis.sismember(index, digest)
    assert digest in await backup.smembers(index)
    assert await store.verify_tunnel_token(token, "192.0.2.10") is not None
    mapped = (session["username"], "192.0.2.10")
    assert mapped in await store.live_browser_addresses(require_complete=True)

    assert await store.revoke_session(session_id, strict=True)
    assert mapped not in await store.live_browser_addresses(require_complete=True)
    assert not await store.tunnel_token_live(token)
    assert not await redis.exists(
        f"browser:token:{digest}", f"browser:token_ip:{digest}", index
    )
    assert not await storage.smembers_confirmed(index)
    assert await storage.confirm_durable_value(
        f"browser:session_revoked:{session_id}", {"revoked": True}
    )
    records = await storage.read_durable_records(f"browser:session:{session_id}")
    assert records is not None and all(record["revoked"] for record in records)


async def test_confirmed_grants_exclude_entry_grants_and_propagate_failed_scan(
    redis_storage, monkeypatch
):
    storage, _redis, backup = redis_storage
    user = f"audit-{uuid4()}"
    for name, target_type in (
        ("example.test", "domain"),
        ("entry.test", "youtube_video"),
    ):
        assert await storage.set(
            f"guardian:grant:{user}:{name}",
            {"username": user, "domain": name, "target_type": target_type},
            expire=60,
        )
    assert await backup.set(
        f"guardian:grant:{user}:retired",
        {"username": user, "domain": "retired.test", "target_type": "domain"},
    )
    assert (await guardian.active_grants(require_complete=True))[user] == {
        "example.test"
    }

    monkeypatch.setattr(storage.redis_backend, "scan", AsyncMock(side_effect=OSError))
    with pytest.raises(database.StorageError, match="Redis scan unavailable"):
        await guardian.active_grants(require_complete=True)
    with pytest.raises(database.StorageError, match="Redis scan unavailable"):
        await store.live_browser_addresses(require_complete=True)


async def test_dns_browser_inventory_includes_file_only_sessions_and_revocations(
    redis_storage,
):
    storage, _redis, backup = redis_storage
    user_uuid = str(uuid4())
    username = f"audit-{user_uuid}"
    now = datetime.now(UTC)
    assert await storage.set_durable(
        DatabaseKeys.user_key_by_uuid(user_uuid),
        {"uuid": user_uuid, "is_active": True},
    )
    assert await storage.set_durable(
        DatabaseKeys.username_index_key(username), user_uuid
    )
    live_id, file_id = uuid4().hex, uuid4().hex
    for session_id, ip, save in (
        (live_id, "192.0.2.41", storage.set_durable),
        (file_id, "192.0.2.42", backup.set),
    ):
        assert await save(
            f"browser:session:{session_id}",
            {"session_id": session_id, "username": username, "user_uuid": user_uuid},
        )
        assert await save(
            f"browser:session_seen:{session_id}", {"at": now.isoformat(), "ip": ip}
        )

    addresses = await store.live_browser_addresses(now, require_complete=True)
    assert {ip for owner, ip in addresses if owner == username} == {
        "192.0.2.41",
        "192.0.2.42",
    }
    assert await backup.set(f"browser:session_revoked:{live_id}", {"revoked": True})

    addresses = await store.live_browser_addresses(now, require_complete=True)
    assert {ip for owner, ip in addresses if owner == username} == {"192.0.2.42"}


async def test_confirmed_portal_read_keeps_index_if_storage_is_unavailable(
    redis_storage, monkeypatch
):
    storage, redis, backup = redis_storage
    read = user_context_auth.user_context_authenticator.get_active_session_records
    mac = "02:00:00:00:00:32"
    record = {"username": "audit", "device_mac": mac, "ip_address": "192.0.2.32"}
    assert await storage.sadd(DatabaseKeys.ACTIVE_SESSIONS_INDEX, mac) == 1
    assert await storage.set(
        DatabaseKeys.active_user_session_key(mac), record, expire=60
    )
    retired_mac = "02:00:00:00:00:33"
    retired = {**record, "device_mac": retired_mac}
    assert await backup.sadd(DatabaseKeys.ACTIVE_SESSIONS_INDEX, retired_mac)
    assert await backup.set(DatabaseKeys.active_user_session_key(retired_mac), retired)
    records = await read(require_complete=True)
    assert record in records and retired not in records
    monkeypatch.setattr(storage.redis_backend, "mget", AsyncMock(side_effect=OSError))
    with pytest.raises(database.StorageError, match="Redis batch read unavailable"):
        await read(require_complete=True)
    assert await redis.sismember(DatabaseKeys.ACTIVE_SESSIONS_INDEX, mac)


async def test_confirmed_device_tag_metadata_reports_unavailable_storage(
    redis_storage, monkeypatch
):
    storage, _redis, _backup = redis_storage
    mac = "02:00:00:00:ab:24"
    serial = "624"
    uuid = str(uuid4())
    owner = ownership.device_ownership_manager
    username = f"renamed-{uuid}"
    assert await storage.set_durable(
        DatabaseKeys.user_key_by_uuid(uuid),
        {"uuid": uuid, "username": username, "is_active": True},
    )
    assert await storage.set_durable(DatabaseKeys.username_index_key(username), uuid)
    assert await storage.set_durable(
        "device_ownership:" + DatabaseKeys.normalize_mac_for_key(mac),
        {"owner": "previous-name", "owner_uuid": uuid},
    )
    assert await storage.set_durable(
        f"cert_device_uuid:{serial}", {"device_uuid": uuid}
    )
    assert await owner.get_device_owner_usernames(
        [mac, mac.upper()], require_complete=True
    ) == {mac: username, mac.upper(): username}
    assert await cert_ip_binding_manager.get_device_uuids_for_certs(
        [serial, serial], require_complete=True
    ) == {serial: uuid}

    monkeypatch.setattr(storage.redis_backend, "mget", AsyncMock(side_effect=OSError))
    with pytest.raises(database.StorageError, match="Redis batch read unavailable"):
        await owner.get_device_owner_usernames([mac], require_complete=True)
    with pytest.raises(database.StorageError, match="Redis batch read unavailable"):
        await cert_ip_binding_manager.get_device_uuids_for_certs(
            [serial], require_complete=True
        )


async def test_dns_ownership_omits_inactive_accounts_and_reused_names(redis_storage):
    storage, _redis, _backup = redis_storage
    uuid = str(uuid4())
    username = f"legacy-{uuid}"
    account_key = DatabaseKeys.user_key_by_uuid(uuid)
    row = {
        "uuid": uuid,
        "username": username,
        "is_active": True,
        "created_at": "2026-02-01T00:00:00Z",
    }
    assert await storage.set_durable(account_key, row)
    assert await storage.set_durable(DatabaseKeys.username_index_key(username), uuid)
    records = {
        "02:00:00:00:ab:31": {"owner": username, "assigned_at": "2026-03-01T00:00:00Z"},
        "02:00:00:00:ab:32": {"owner": username, "assigned_at": "2026-01-01T00:00:00Z"},
        "02:00:00:00:ab:33": {"owner": username},
        "02:00:00:00:ab:34": {"owner": username, "owner_uuid": uuid},
    }
    for mac, record in records.items():
        assert await storage.set_durable(
            "device_ownership:" + DatabaseKeys.normalize_mac_for_key(mac), record
        )
    read = ownership.device_ownership_manager.get_device_owner_usernames
    assert await read(list(records), require_complete=True) == {
        "02:00:00:00:ab:31": username,
        "02:00:00:00:ab:34": username,
    }
    assert await storage.set_durable(account_key, {**row, "is_active": False})
    assert await read(list(records), require_complete=True) == {}


async def test_dns_roles_follow_active_accounts_and_existing_definitions(redis_storage):
    storage, _redis, _backup = redis_storage
    public_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    session = await _paired_session(storage, public_key)
    username = session["username"]
    uuid = session["user_uuid"]
    account_key = DatabaseKeys.user_key_by_uuid(uuid)
    account = {
        "uuid": uuid,
        "username": username,
        "is_active": True,
        "roles": ["admin"],
        "policy_roles": ["audit-current", "audit-deleted"],
    }
    for slug in ("audit-current", "audit-stale", "admin"):
        assert await storage.set_durable(
            DatabaseKeys.role_key(slug), {"slug": slug, "name": slug}
        )
    assert await storage.set_durable(account_key, account)
    assert await storage.sadd(DatabaseKeys.role_members_key("audit-stale"), username)
    read = role_store_module.role_store.dns_members_by_role
    assert await read([username, "unmapped-user"]) == {"audit-current": {username}}

    assert await storage.set_durable(account_key, {**account, "is_active": False})
    assert await read([username]) == {}


async def test_short_remote_grant_keeps_long_grant_discoverable(redis_storage):
    storage, redis, _backup = redis_storage
    public_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    session = await _paired_session(storage, public_key)
    session_id = session["session_id"]
    index = remote_routes.SESSION_GRANTS_PREFIX + session_id
    pending = remote_routes.PENDING_PREFIX + session_id
    grant_keys = []
    for mode, ttl in (("device", 3600), ("app", 300)):
        ticket = uuid4().hex
        ticket_digest = remote_routes.digest(ticket)
        assert await storage.set(pending, ticket_digest, expire=120)
        await remote_routes._publish_remote_grant(
            ticket, {"session_id": session_id, "mode": mode}, session, ttl
        )
        result = await storage.get(remote_routes.RESULT_PREFIX + ticket_digest)
        grant_digest = remote_routes.digest(result["grant"])
        grant_keys.append(remote_routes.GRANT_PREFIX + grant_digest)
        assert await redis.sismember(index, grant_digest)
    assert 3_500_000 < await redis.pttl(index) <= 3_600_000
    assert await store.revoke_session(session_id, strict=True)
    assert not await redis.exists(index, *grant_keys)
    for key in grant_keys:
        assert await storage.confirm_durable_value(key, None)


async def test_strict_withdrawal_removes_remote_token_and_pending_ticket(redis_storage):
    storage, redis, _backup = redis_storage
    public_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    session = await _paired_session(storage, public_key)
    token, nonce = await remote_routes._publish_remote_token(session)
    assert await store.nonce_matches(session["session_id"], nonce)
    ticket = await remote_routes._publish_unlock_ticket(session, "integration", "app")
    token_digest = remote_routes.digest(token)
    ticket_digest = remote_routes.digest(ticket)
    token_key = remote_routes.TOKEN_PREFIX + token_digest
    ticket_key = remote_routes.TICKET_PREFIX + ticket_digest
    pending_key = remote_routes.PENDING_PREFIX + session["session_id"]
    index = remote_routes.SESSION_TOKENS_PREFIX + session["session_id"]
    assert 0 < await redis.ttl(index) <= remote_routes.TOKEN_TTL
    assert await redis.sismember(index, token_digest)
    token_record, ticket_record, pending = await storage.mget_confirmed_records(
        [token_key, ticket_key, pending_key]
    )
    assert token_record["key_thumbprint"] == session["key_thumbprint"]
    assert ticket_record["key_thumbprint"] == session["key_thumbprint"]
    assert pending == ticket_digest
    assert await store.revoke_session(session["session_id"], strict=True)
    assert not await redis.exists(token_key, ticket_key, pending_key, index)
    assert not await storage.smembers_confirmed(index)


@pytest.mark.parametrize("legacy", [False, True])
async def test_certificate_paths_follow_the_current_session_key(
    redis_storage, ca, monkeypatch, legacy
):
    storage, _redis, _backup = redis_storage
    manager, _root, _intermediate = ca
    monkeypatch.setattr(
        "api.certificates.internal_ca.get_internal_ca_manager", lambda: manager
    )
    monkeypatch.setattr(
        certificate_manager, "verify_certificate", AsyncMock(return_value=True)
    )

    key = ec.generate_private_key(ec.SECP256R1())
    session = await _paired_session(storage, key.public_key())
    session_id = session["session_id"]
    issued = await certs.issue_certificate(session, _csr(key))
    serial = issued["serial"]
    mapping_key = f"browser:cert:{serial}"
    entries = await storage.read_durable_records(mapping_key)
    assert entries is not None and entries[0] == entries[1]
    mapping = entries[0]
    assert mapping["key_thumbprint"] == session["key_thumbprint"]
    index = f"browser:session_certs:{session_id}"
    assert await storage.smembers_confirmed(index) == {serial}
    if legacy:
        del mapping["key_thumbprint"]
        assert await storage.set_durable(mapping_key, mapping, expire=3600)

    certificate = x509.load_pem_x509_certificate(issued["certificate_pem"].encode())
    der = certificate.public_bytes(serialization.Encoding.DER)
    tls = SimpleNamespace(getpeercert=lambda *, binary_form: der)
    auth = gateway.Authenticator()
    principal = await auth.from_certificate(tls, "192.0.2.10")
    assert principal is not None
    request = SimpleNamespace(
        state=SimpleNamespace(
            browser_cert_serial=serial,
            browser_cert_thumbprint=principal.key_thumbprint,
        )
    )
    assert await auth.principal_alive(principal)
    assert await routes._certificate_still_valid(request)

    manager.revoke_certificate.return_value = {
        "success": True,
        "enforcement_pending": True,
    }
    next_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    await store.rekey_session(
        session_id=session_id,
        old_thumbprint=session["key_thumbprint"],
        new_public_key_jwk=certs.public_key_jwk(next_key),
    )
    assert await storage.get(mapping_key) is not None
    assert await auth.from_certificate(tls, "192.0.2.10") is None
    assert not await auth.principal_alive(principal)
    assert not await routes._certificate_still_valid(request)

    manager.revoke_certificate.return_value = {"success": True}
    assert await store.revoke_session(session_id, strict=True)
    assert await storage.confirm_durable_value(mapping_key, None)
    assert not await storage.smembers_confirmed(index)


async def test_partial_rotation_restores_previous_key_in_both_stores(
    redis_storage, monkeypatch
):
    storage, _redis, backup = redis_storage
    old_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    session = await _paired_session(storage, old_key)
    session_id = session["session_id"]
    next_jwk = certs.public_key_jwk(
        ec.generate_private_key(ec.SECP256R1()).public_key()
    )
    next_thumbprint = store.jwk_thumbprint(next_jwk)
    failure = AsyncMock(return_value=False)
    monkeypatch.setattr(backup, "replace_matching_confirmed", failure)

    with pytest.raises(store.PairingRefused, match="rekey_unavailable"):
        await store.rekey_session(
            session_id=session_id,
            old_thumbprint=session["key_thumbprint"],
            new_public_key_jwk=next_jwk,
        )

    failure.assert_awaited_once()
    assert await storage.confirm_durable_value("browser:session:" + session_id, session)
    assert await storage.confirm_durable_value(
        "browser:session_by_thumbprint:" + session["key_thumbprint"], session_id
    )
    assert await storage.confirm_durable_value(
        "browser:session_by_thumbprint:" + next_thumbprint, None
    )


async def test_unconfirmed_rotation_rollback_closes_access_until_withdrawal(
    redis_storage, monkeypatch
):
    storage, redis, backup = redis_storage
    old_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    session = await _paired_session(storage, old_key)
    session_id = session["session_id"]
    session_key = "browser:session:" + session_id
    marker = "browser:session_revoked:" + session_id
    token, _ = await store.issue_token(session_id)
    next_jwk = certs.public_key_jwk(
        ec.generate_private_key(ec.SECP256R1()).public_key()
    )
    next_thumbprint = store.jwk_thumbprint(next_jwk)
    write = storage.set_durable

    async def refuse_rollback(key, value, expire=None):
        if key == session_key:
            return False
        return await write(key, value, expire=expire)

    with monkeypatch.context() as failed:
        failed.setattr(
            backup, "replace_matching_confirmed", AsyncMock(return_value=False)
        )
        failed.setattr(storage, "set_durable", refuse_rollback)
        with pytest.raises(store.PairingRefused, match="rekey_unavailable"):
            await store.rekey_session(
                session_id=session_id,
                old_thumbprint=session["key_thumbprint"],
                new_public_key_jwk=next_jwk,
            )
        assert await store.session_by_thumbprint(session["key_thumbprint"]) is None
        assert await store.session_by_thumbprint(next_thumbprint) is None

    assert (await storage.redis_backend.get(session_key))[
        "key_thumbprint"
    ] == next_thumbprint
    assert await backup.get(session_key) == session
    assert await redis.ttl(marker) == -1
    pending = await storage.get(marker)
    assert pending["revoked"] and pending["key_rotation"]["previous"] == session
    assert await storage.confirm_durable_value(marker, pending)
    assert (await store.get_session(session_id))["revoked"]
    assert not await store.tunnel_token_live(token)

    assert await store.revoke_session(session_id, strict=True)
    expiry = await redis.ttl(marker)
    assert 0 < expiry <= store.revoked_session_retention_seconds()
    copies = await storage.read_durable_records(session_key)
    assert copies is not None and all(copy["revoked"] for copy in copies)


async def test_proof_lookup_recovers_rotation_interrupted_between_storage_writes(
    redis_storage, monkeypatch
):
    class SimulatedProcessExit(BaseException):
        pass

    storage, redis, backup = redis_storage
    old_key = ec.generate_private_key(ec.SECP256R1()).public_key()
    session = await _paired_session(storage, old_key)
    sid = session["session_id"]
    old_thumbprint = session["key_thumbprint"]
    next_jwk = certs.public_key_jwk(
        ec.generate_private_key(ec.SECP256R1()).public_key()
    )
    next_thumbprint = store.jwk_thumbprint(next_jwk)
    marker_key = f"browser:session_revoked:{sid}"
    session_key = f"browser:session:{sid}"

    with monkeypatch.context() as failed:
        failed.setattr(
            backup,
            "replace_matching_confirmed",
            AsyncMock(side_effect=SimulatedProcessExit),
        )
        with pytest.raises(SimulatedProcessExit):
            await store.rekey_session(
                session_id=sid,
                old_thumbprint=old_thumbprint,
                new_public_key_jwk=next_jwk,
            )

    assert await redis.ttl(marker_key) == -1
    assert (await storage.redis_backend.get(session_key))[
        "key_thumbprint"
    ] == next_thumbprint
    assert (await store.get_session(sid))["revoked"]
    recovered = await store.session_by_thumbprint(old_thumbprint)
    assert recovered == session
    assert await storage.confirm_durable_value(session_key, session)
    assert await storage.confirm_durable_value(marker_key, None)
    assert await storage.confirm_durable_value(
        f"browser:session_by_thumbprint:{next_thumbprint}", None
    )
