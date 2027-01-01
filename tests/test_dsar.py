from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest


class _FakeDB:

    def __init__(self, seed: dict[str, Any] | None = None):
        self.store: dict[str, Any] = dict(seed or {})
        self.get_calls = 0
        self.mget_calls = 0

    async def get(self, key: str) -> Any:
        self.get_calls += 1
        return self.store.get(key)

    async def mget(self, keys: list[str]) -> list[Any]:
        self.mget_calls += 1
        return [self.store.get(k) for k in keys]

    async def set(self, key: str, value: Any, *, expire: int | None = None) -> bool:
        self.store[key] = value
        return True

    async def delete(self, key: str) -> bool:
        return self.store.pop(key, None) is not None

    async def delete_confirmed(self, key: str) -> bool:
        await self.delete(key)
        return key not in self.store

    async def transform_existing_records(self, key, transform):
        current = self.store.get(key)
        if current is None:
            return None
        if not isinstance(current, dict):
            return False
        updated = transform(current)
        if updated == current:
            return None
        self.store[key] = updated
        return True

    async def exists(self, key: str) -> bool:
        return key in self.store

    async def scan(self, cursor: int, match: str | None = None, count: int = 100):
        import fnmatch

        keys = [
            k for k in self.store.keys() if match is None or fnmatch.fnmatch(k, match)
        ]
        return 0, keys


@pytest.fixture
def fake_db(monkeypatch):
    fake = _FakeDB()
    from api.infrastructure.gdpr import dsar as dsar_mod
    from api.wp_agent import store as wp_agent_store

    monkeypatch.setattr(dsar_mod, "db", fake)
    monkeypatch.setattr(wp_agent_store, "db", fake)
    return fake


def _run(coro):
    return asyncio.run(coro)


def test_resolve_subject_requires_exactly_one_identifier(fake_db):
    from api.infrastructure.gdpr.dsar import DSARError, resolve_subject

    with pytest.raises(DSARError, match="No subject identifier"):
        _run(resolve_subject())

    with pytest.raises(DSARError, match="Multiple subject identifiers"):
        _run(resolve_subject(mac="aa:bb:cc:dd:ee:ff", username="alice"))


def test_resolve_subject_by_username(fake_db):
    from api.infrastructure.gdpr.dsar import resolve_subject

    fake_db.store["username_index:alice"] = "user-uuid-123"
    fake_db.store["users:user-uuid-123"] = {
        "username": "alice",
        "email": "alice@example.com",
    }
    fake_db.store["email_index:alice@example.com"] = "user-uuid-123"
    fake_db.store["webauthn_credential:abc"] = {
        "user_uuid": "user-uuid-123",
        "credential_id": "abc",
    }
    fake_db.store["webauthn_credential:other"] = {
        "user_uuid": "someone-else",
    }
    fake_db.store["session:aaa"] = {"user_uuid": "user-uuid-123", "ip": "10.0.0.1"}

    subj = _run(resolve_subject(username="alice"))

    assert subj.user_uuid == "user-uuid-123"
    assert subj.username == "alice"
    assert subj.email == "alice@example.com"
    assert "users:user-uuid-123" in subj.keys
    assert "email_index:alice@example.com" in subj.keys
    assert "username_index:alice" in subj.keys
    assert "webauthn_credential:abc" in subj.keys
    assert "webauthn_credential:other" not in subj.keys
    assert "session:aaa" in subj.keys


def test_email_request_excludes_unowned_and_conflicting_dns_records(fake_db):
    from api.infrastructure.gdpr.dsar import (
        erase_subject,
        export_subject,
        resolve_subject,
    )

    fake_db.store.update(
        {
            "email_index:alice@example.com": "uid-alice",
            "users:uid-alice": {"email": "alice@example.com"},
            "dns:device_override:alice": {"user_uuid": "uid-alice"},
            "dns:device_override:other": {"user_uuid": "uid-other"},
            "dns:conditional:activation:device": {"device_id": "device-assignment"},
            "dns:list_assignment:global": {"scope": "global"},
            "dns:list_assignment:alice": {"user_uuid": "uid-alice"},
        }
    )

    subject = _run(resolve_subject(email="alice@example.com", mac=""))
    excluded = {
        "dns:device_override:other",
        "dns:conditional:activation:device",
        "dns:list_assignment:global",
    }
    assert "dns:device_override:alice" in subject.keys
    assert "dns:list_assignment:alice" in subject.keys
    assert not excluded.intersection(_run(export_subject(subject))["records"])
    _run(erase_subject(subject))
    assert "dns:device_override:alice" not in fake_db.store
    assert excluded.issubset(fake_db.store)


def test_resolve_user_rejects_index_that_points_to_another_profile(fake_db):
    from api.infrastructure.gdpr.dsar import DSARError, resolve_subject

    fake_db.store["username_index:alice"] = "uid-bob"
    fake_db.store["users:uid-bob"] = {"username": "bob"}

    with pytest.raises(DSARError, match="Subject index conflicts"):
        _run(resolve_subject(username="alice"))


def test_resolve_user_requires_alias_and_dns_owner_to_agree(fake_db):
    from api.infrastructure.gdpr.dsar import resolve_subject

    fake_db.store.update(
        {
            "username_index:alice": "uid-alice",
            "users:uid-alice": {"username": "alice", "email": "reused@example.com"},
            "email_index:reused@example.com": "uid-other",
            "dns_list_assignment:legacy": {"username": "alice"},
            "dns_list_assignment:other": {
                "username": "alice",
                "user_uuid": "uid-other",
            },
        }
    )

    subject = _run(resolve_subject(username="alice"))

    assert subject.email is None
    assert "email_index:reused@example.com" not in subject.keys
    assert "dns_list_assignment:legacy" in subject.keys
    assert "dns_list_assignment:other" not in subject.keys


def test_resolve_subject_batches_scanned_reads_with_mget(fake_db, monkeypatch):
    from api.infrastructure.gdpr import dsar
    from api.infrastructure.gdpr.dsar import resolve_subject

    monkeypatch.setattr(dsar, "_READ_BATCH_SIZE", 2)
    batch_get = AsyncMock(wraps=fake_db.mget)
    monkeypatch.setattr(fake_db, "mget", batch_get)
    fake_db.store["username_index:carol"] = "uid-carol"
    fake_db.store["users:uid-carol"] = {"username": "carol"}
    for i in range(5):
        fake_db.store[f"webauthn_credential:c{i}"] = {"user_uuid": "uid-carol"}
    for i in range(5):
        fake_db.store[f"session:s{i}"] = {"user_uuid": "uid-carol"}

    fake_db.mget_calls = 0
    subj = _run(resolve_subject(username="carol"))

    assert sum(1 for k in subj.keys if k.startswith("webauthn_credential:")) == 5
    assert sum(1 for k in subj.keys if k.startswith("session:")) == 5
    assert [len(call.args[0]) for call in batch_get.await_args_list] == [
        2,
        2,
        1,
        2,
        2,
        1,
    ]


def test_resolve_subject_aborts_on_repeated_storage_cursor(fake_db, monkeypatch):
    from api.core.exceptions import StorageError
    from api.infrastructure.gdpr.dsar import resolve_subject

    fake_db.store["username_index:alice"] = "uid-alice"
    fake_db.store["users:uid-alice"] = {"username": "alice"}
    scan = AsyncMock(return_value=(5, []))
    monkeypatch.setattr(fake_db, "scan", scan)

    with pytest.raises(StorageError, match="enumeration could not be confirmed"):
        _run(resolve_subject(username="alice"))
    assert scan.await_count == 2


def test_resolve_subject_aborts_if_batch_read_fails(fake_db, monkeypatch):
    from api.core.exceptions import StorageError
    from api.infrastructure.gdpr.dsar import resolve_subject

    fake_db.store["username_index:alice"] = "uid-alice"
    fake_db.store["users:uid-alice"] = {"username": "alice"}
    fake_db.store["webauthn_credential:one"] = {"user_uuid": "uid-alice"}
    monkeypatch.setattr(fake_db, "mget", AsyncMock(side_effect=OSError("unavailable")))

    with pytest.raises(StorageError, match="record reads could not be confirmed"):
        _run(resolve_subject(username="alice"))


def test_export_contains_hmac_and_all_records(fake_db):
    from api.infrastructure.gdpr.dsar import export_subject, resolve_subject

    fake_db.store["username_index:bob"] = "uid-bob"
    fake_db.store["users:uid-bob"] = {"username": "bob", "email": "bob@example.com"}

    subj = _run(resolve_subject(username="bob"))
    payload = _run(export_subject(subj))

    assert payload["schema_version"] == "2"
    assert payload["subject"]["username"] == "bob"
    assert "users:uid-bob" in payload["records"]
    assert payload["integrity"]["algorithm"] == "HMAC-SHA256"
    assert payload["integrity"]["hmac_sha256"]
    assert payload["integrity"]["key_derivation"] == (
        "hkdf-sha256:gadnet/gdpr/dsar_export/v1"
    )
    import hashlib
    import hmac
    import json

    from api.core.config import get_config

    raw = hmac.new(
        get_config().security.JWT_SECRET_KEY.encode(),
        json.dumps(payload["records"], sort_keys=True, default=str).encode(),
        hashlib.sha256,
    ).hexdigest()
    assert payload["integrity"]["hmac_sha256"] != raw
    payload2 = _run(export_subject(subj))
    assert payload["integrity"]["hmac_sha256"] == payload2["integrity"]["hmac_sha256"]


@pytest.mark.parametrize(
    "identifier", [{"username": "alice"}, {"email": "alice@example.com"}]
)
def test_user_export_uses_persisted_identity_fields_and_filters_secrets(
    fake_db, identifier
):
    from api.infrastructure.gdpr.dsar import export_subject, resolve_subject

    mac = "aa:bb:cc:dd:ee:ff"
    recent = "2026-09-02T11:00:00+00:00"
    fake_db.store.update(
        {
            "username_index:alice": "current-id",
            "email_index:alice@example.com": "current-id",
            "users:current-id": {
                "username": "alice",
                "email": "alice@example.com",
                "hashed_password": "fixture-hash",
                "created_at": "2026-09-01T11:00:00+00:00",
            },
            "user_devices:current-id": [mac],
            "session:current": {
                "user_id": "alice",
                "created_at": recent,
                "access_token_hash": "fixture-token",
            },
            "session:previous-owner": {
                "user_id": "alice",
                "created_at": "2026-07-01T11:00:00+00:00",
            },
            "webauthn_credential:mine": {
                "user_id": "alice",
                "account_uuid": "current-id",
                "created_at": recent,
                "public_key": "fixture-key",
                "device_name": "My keys",
            },
            "webauthn_credential:someone-else": {
                "user_id": "alice",
                "account_uuid": "previous-id",
                "created_at": recent,
            },
            "user_webauthn_creds:current-id": [
                {"credential_id": "mine"},
                {"credential_id": "someone-else"},
            ],
            f"active_user_session:{mac}": {"username": "alice", "login_time": recent},
            f"device_ownership:{mac}": {
                "owner_uuid": "current-id",
                "owner": "alice",
                "mac_address": mac,
                "assigned_by": "another-user",
            },
            f"device_info:{mac}": {"mac_address": mac, "hostname": "alice-laptop"},
            "auth_attempt:mine": {
                "username": "alice",
                "user_uuid": "current-id",
                "success": False,
            },
            "security_event:mine": {
                "username": "alice",
                "user_uuid": "current-id",
                "event_type": "login",
            },
            "security_event:unknown": {
                "username": "alice",
                "details": {"secret": "fixture-secret"},
            },
        }
    )

    subject = _run(resolve_subject(**identifier))
    records = _run(export_subject(subject))["records"]

    assert set(records) == set(fake_db.store) - {
        "session:previous-owner",
        "webauthn_credential:someone-else",
        "security_event:unknown",
    }
    assert records["device_info:" + mac]["hostname"] == "alice-laptop"
    assert records["user_webauthn_creds:current-id"] == [
        records["webauthn_credential:mine"],
    ]
    assert "hashed_password" not in records["users:current-id"]
    assert "access_token_hash" not in records["session:current"]
    assert "public_key" not in records["webauthn_credential:mine"]
    assert "assigned_by" not in records["device_ownership:" + mac]
    assert fake_db.store["users:current-id"]["hashed_password"] == "fixture-hash"
    assert f"device_info:{mac}" not in subject.keys


def test_export_rejects_unconfirmed_record(fake_db, monkeypatch):
    from api.core.exceptions import StorageError
    from api.infrastructure.gdpr.dsar import Subject, export_subject

    monkeypatch.setattr(fake_db, "get", AsyncMock(side_effect=OSError("read failed")))
    with pytest.raises(StorageError, match="could not be confirmed"):
        _run(export_subject(Subject(keys={"users:example"})))


def test_admin_export_returns_service_unavailable_on_unconfirmed_data(monkeypatch):
    from api.admin.routes import gdpr
    from api.core.exceptions import HTTPServiceUnavailableError, StorageError

    export = AsyncMock(side_effect=StorageError("read failed"))
    audit = AsyncMock()
    monkeypatch.setattr(gdpr, "resolve_subject", AsyncMock())
    monkeypatch.setattr(gdpr, "export_subject", export)
    monkeypatch.setattr(gdpr, "record_audit", audit)

    with pytest.raises(HTTPServiceUnavailableError):
        _run(
            gdpr.gdpr_export(
                gdpr._SubjectRequest(user="alice"), current_user=None, _csrf=None
            )
        )
    audit.assert_not_awaited()


def test_export_reads_native_traffic_hash_and_index(fake_db):
    from api.infrastructure.gdpr.dsar import Subject, export_subject

    destination = "traffic:dest:aa:bb:cc:dd:ee:ff:tag"
    index = "traffic:dest:index:aa:bb:cc:dd:ee:ff"
    client = SimpleNamespace(
        type=AsyncMock(side_effect=[b"hash", b"zset"]),
        hgetall=AsyncMock(return_value={b"bytes_out": b"18", b"ip_enc": b"cipher"}),
        zrange=AsyncMock(return_value=[(b"tag", 18.0)]),
    )
    fake_db.redis_backend = SimpleNamespace(client=client)
    fake_db._should_attempt_redis = AsyncMock(return_value=True)
    payload = _run(export_subject(Subject(keys={destination, index})))

    assert payload["records"] == {
        destination: {"bytes_out": "18", "ip_enc": "cipher"},
        index: [["tag", 18.0]],
    }
    client.zrange.assert_awaited_once_with(index, 0, -1, withscores=True)


def test_export_reads_records_from_confirmed_file_fallback(fake_db):
    from api.infrastructure.gdpr.dsar import Subject, export_subject

    key = "session:saved"
    fake_db.mget_confirmed_records = AsyncMock(return_value=[{"user_uuid": "alice"}])

    payload = _run(export_subject(Subject(keys={key})))

    assert payload["records"] == {key: {"user_uuid": "alice"}}
    fake_db.mget_confirmed_records.assert_awaited_once_with([key])


def test_erase_delete_mode_removes_keys(fake_db):
    from api.infrastructure.gdpr.dsar import (
        EraseMode,
        erase_subject,
        resolve_subject,
    )

    fake_db.store["username_index:carol"] = "uid-carol"
    fake_db.store["users:uid-carol"] = {"username": "carol"}

    subj = _run(resolve_subject(username="carol"))
    manifest = _run(erase_subject(subj, mode=EraseMode.delete))

    assert "users:uid-carol" in manifest["deleted"]
    assert "users:uid-carol" not in fake_db.store
    assert "username_index:carol" not in fake_db.store


def test_erase_reports_unconfirmed_deletion_as_partial(fake_db, monkeypatch):
    from api.infrastructure.gdpr.dsar import Subject, erase_subject

    failed_key = "users:failed"
    deleted_key = "users:deleted"
    fake_db.store.update({failed_key: {}, deleted_key: {}})
    delete = fake_db.delete_confirmed

    async def delete_confirmed(key):
        return key != failed_key and await delete(key)

    monkeypatch.setattr(fake_db, "delete_confirmed", delete_confirmed)
    manifest = _run(erase_subject(Subject(keys={failed_key, deleted_key})))

    assert manifest["deleted"] == [deleted_key]
    assert set(manifest["failed"]) == {failed_key}
    assert manifest["complete"] is False
    assert failed_key in fake_db.store


def test_erase_reports_a_failed_file_deletion(fake_db, monkeypatch):
    from api.infrastructure.gdpr.dsar import Subject, erase_subject
    from api.infrastructure.persistence.encrypted_file_backend import (
        encrypted_file_backend,
    )

    monkeypatch.setattr(
        encrypted_file_backend,
        "delete_user_files",
        AsyncMock(return_value={"failed_deletions": [{"file": "saved"}]}),
    )
    manifest = _run(erase_subject(Subject(username="alice")))

    assert manifest["complete"] is False
    assert manifest["file_deletion"]["failed_deletions"] == [{"file": "saved"}]


def test_erase_pseudonymize_mode_keeps_keys_but_masks_pii(fake_db):
    from api.infrastructure.gdpr.dsar import (
        EraseMode,
        erase_subject,
        resolve_subject,
    )

    fake_db.store["username_index:dave"] = "uid-dave"
    fake_db.store["users:uid-dave"] = {
        "username": "dave",
        "email": "dave@example.com",
        "role": "user",
    }

    subj = _run(resolve_subject(username="dave"))
    manifest = _run(erase_subject(subj, mode=EraseMode.pseudonymize))

    assert "users:uid-dave" in manifest["pseudonymized"]
    after = fake_db.store["users:uid-dave"]
    assert after["username"].startswith("pseudonym:")
    assert after["email"].startswith("pseudonym:")
    assert after["role"] == "user"
    original_pseudonym = after["username"]
    retry = _run(resolve_subject(username="dave"))
    manifest = _run(erase_subject(retry, mode=EraseMode.pseudonymize))
    assert manifest["pseudonymized"] == []
    assert fake_db.store["users:uid-dave"]["username"] == original_pseudonym


def test_failed_pseudonymization_is_not_reported_as_a_write(fake_db, monkeypatch):
    from api.infrastructure.gdpr.dsar import EraseMode, Subject, erase_subject

    key = "users:uid-dave"
    fake_db.store[key] = {"username": "dave"}
    monkeypatch.setattr(
        fake_db, "transform_existing_records", AsyncMock(return_value=False)
    )
    manifest = _run(erase_subject(Subject(keys={key}), mode=EraseMode.pseudonymize))

    assert manifest["pseudonymized"] == []
    assert key in manifest["failed"]
    assert manifest["complete"] is False


def test_legacy_pseudonym_can_be_upgraded_and_resolved_again(fake_db):
    import hashlib

    from api.infrastructure.gdpr.dsar import EraseMode, erase_subject, resolve_subject

    key = "users:uid-dave"
    legacy = hashlib.sha256(b"dave").hexdigest()[:16]
    fake_db.store["username_index:dave"] = "uid-dave"
    fake_db.store[key] = {"username": f"pseudonym:{legacy}"}
    subject = _run(resolve_subject(username="dave"))
    assert _run(erase_subject(subject, mode=EraseMode.pseudonymize))[
        "pseudonymized"
    ] == [key]
    assert fake_db.store[key]["username"].startswith("pseudonym:v2:")
    assert _run(resolve_subject(username="dave")).user_uuid == "uid-dave"


def test_resolve_by_mac_requires_existing_device(fake_db):
    from api.infrastructure.gdpr.dsar import DSARError, resolve_subject

    with pytest.raises(DSARError, match="No records for MAC"):
        _run(resolve_subject(mac="aa:bb:cc:dd:ee:ff"))


def test_resolve_by_mac_picks_up_per_device_keys(fake_db):
    from api.infrastructure.gdpr.dsar import resolve_subject

    mac = "aa:bb:cc:dd:ee:ff"
    fake_db.store[f"device_info:{mac}"] = {"mac_address": mac, "hostname": "kitchen"}
    fake_db.store[f"device_session:{mac}"] = {"last": "now"}
    fake_db.store[f"nmap_scan:{mac}"] = {"ports": [80]}

    subj = _run(resolve_subject(mac=mac))
    assert subj.mac == mac
    assert f"device_info:{mac}" in subj.keys
    assert f"device_session:{mac}" in subj.keys
    assert f"nmap_scan:{mac}" in subj.keys


def test_device_uuid_matches_conditional_dns_by_persisted_assignment(fake_db):
    from api.infrastructure.gdpr.dsar import resolve_subject

    fake_db.store.update(
        {
            "zone_assignment:device:device-uid": {
                "assignment_id": "assignment-id",
                "device_uuid": "device-uid",
                "current_ip": "10.0.0.9",
            },
            "dns:device_override:device-uid": {"device_uuid": "device-uid"},
            "dns:conditional:activation:mine": {"device_id": "assignment-id"},
            "dns:conditional:activation:other": {
                "device_id": "other",
                "source_ip": "10.0.0.9",
            },
        }
    )

    subject = _run(resolve_subject(device_uuid="device-uid"))

    assert subject.keys == {
        "zone_assignment:device:device-uid",
        "dns:device_override:device-uid",
        "dns:conditional:activation:mine",
    }


def test_resolve_by_mac_reverse_resolves_traffic_ip_fallback(fake_db):
    from api.infrastructure.gdpr.dsar import resolve_subject

    mac = "aa:bb:cc:dd:ee:ff"
    fake_db.store[f"device_info:{mac}"] = {"mac_address": mac, "hostname": "kitchen"}
    fake_db.store[f"traffic:dest:{mac}:tag0"] = {"bytes_out": "1"}
    fake_db.store[f"traffic:dest:index:{mac}"] = {"tag0": 1}
    fake_db.store[f"dhcp_lease:{mac}"] = {"ip_address": "10.0.0.5"}
    fake_db.store[f"network_behavior:{mac}"] = {
        "ip_history": [{"ip": "10.0.0.5"}, {"ip": "10.0.0.6"}]
    }
    fake_db.store["traffic:dest:ip:10.0.0.5:tagA"] = {"bytes_out": "2"}
    fake_db.store["traffic:dest:index:ip:10.0.0.5"] = {"tagA": 2}
    fake_db.store["traffic:dest:ip:10.0.0.6:tagB"] = {"bytes_in": "3"}

    subj = _run(resolve_subject(mac=mac))

    assert f"traffic:dest:{mac}:tag0" in subj.keys
    assert f"traffic:dest:index:{mac}" in subj.keys
    assert "traffic:dest:ip:10.0.0.5:tagA" in subj.keys
    assert "traffic:dest:index:ip:10.0.0.5" in subj.keys
    assert "traffic:dest:ip:10.0.0.6:tagB" in subj.keys


def test_resolve_by_mac_ignores_invalid_and_reassigned_traffic_ips(fake_db):
    from api.infrastructure.gdpr.dsar import resolve_subject

    mac = "aa:bb:cc:dd:ee:ff"
    fake_db.store.update(
        {
            f"device_info:{mac}": {"mac_address": mac},
            f"network_behavior:{mac}": {
                "ip_history": [{"ip": "*"}, {"ip": "fe80::1%*"}, {"ip": "10.0.0.7"}],
            },
            "dhcp_lease_by_ip:10.0.0.7": {"mac_address": "aa:bb:cc:dd:ee:01"},
            "traffic:dest:ip:10.0.0.7:tagA": {},
            "traffic:dest:ip:10.0.0.8:tagB": {},
            "traffic:dest:ip:fe80::1%wlan0:tagC": {},
        }
    )

    subject = _run(resolve_subject(mac=mac))

    assert subject.keys == {f"device_info:{mac}"}


_WP_AGENT = "550e8400-e29b-41d4-a716-446655440777"


def _seed_wp_agent(fake_db):
    import json
    from datetime import UTC, datetime

    from api.wp_agent.models import AgentAlertRecord, WPAgentRecord

    now = datetime.now(UTC).isoformat()
    record = WPAgentRecord(
        agent_id=_WP_AGENT,
        label="shop",
        site_url="https://shop.example",
        cert_serial="AA",
        cert_fingerprint="a" * 64,
        cert_expires_at=now,
        created_at=now,
        created_by="carol",
    )
    alerts = [
        AgentAlertRecord(
            event_id=event_id,
            agent_id=_WP_AGENT,
            category="db",
            severity="critical",
            summary=f"DB anomaly new_admin_user ({login})",
            user_login=login,
            user_id=7,
            email_sha256_16="b" * 16,
            observed_at=now,
            received_at=now,
            acknowledged_by=ack,
        ).model_dump()
        for event_id, login, ack in (("e1", "Carol", None), ("e2", "dave", "carol"))
    ]
    fake_db.store["username_index:carol"] = "uid-carol"
    fake_db.store["users:uid-carol"] = {"username": "carol"}
    fake_db.store["wp_agent:registry"] = json.dumps([_WP_AGENT])
    fake_db.store[f"wp_agent:record:{_WP_AGENT}"] = record.model_dump_json()
    fake_db.store[f"wp_agent:alerts:{_WP_AGENT}"] = json.dumps(alerts)


def test_export_names_wordpress_agent_alerts_of_the_subject(fake_db):
    from api.infrastructure.gdpr.dsar import export_subject, resolve_subject

    _seed_wp_agent(fake_db)
    records = _run(export_subject(_run(resolve_subject(username="carol"))))["records"]

    alerts = records[f"wp_agent:alerts:{_WP_AGENT}"]["alerts"]
    assert [a["event_id"] for a in alerts] == ["e1", "e2"]
    assert records[f"wp_agent:record:{_WP_AGENT}"]["person_is"] == ["created_by"]


@pytest.mark.parametrize("mode_name", ["delete", "pseudonymize"])
def test_erase_keeps_the_wordpress_alert_without_the_person(fake_db, mode_name):
    import json

    from api.infrastructure.gdpr.dsar import EraseMode, erase_subject, resolve_subject

    _seed_wp_agent(fake_db)
    subject = _run(resolve_subject(username="carol"))
    manifest = _run(erase_subject(subject, mode=EraseMode(mode_name)))

    key = f"wp_agent:alerts:{_WP_AGENT}"
    assert key in (manifest["deleted"] + manifest["pseudonymized"])
    assert "wp_agent" not in manifest["failed"]
    first, second = json.loads(fake_db.store[key])
    assert first["severity"] == "critical" and first["email_sha256_16"] is None
    assert second["user_login"] == "dave" and second["user_id"] == 7
    for stored in (key, f"wp_agent:record:{_WP_AGENT}"):
        assert "carol" not in fake_db.store[stored].casefold()


def test_erase_reports_a_failed_wordpress_agent_write(fake_db, monkeypatch):
    from api.infrastructure.gdpr.dsar import EraseMode, erase_subject, resolve_subject

    _seed_wp_agent(fake_db)
    subject = _run(resolve_subject(username="carol"))

    async def refuse(key, value, *, expire=None, durable=True):
        return False

    monkeypatch.setattr(fake_db, "set", refuse)
    manifest = _run(erase_subject(subject, mode=EraseMode.delete))
    assert "wp_agent" in manifest["failed"] and not manifest["complete"]
