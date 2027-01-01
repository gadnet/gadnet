import fnmatch
import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from tests.fingerprint_storage import fingerprint_db

from api.auth.services.zone_assigner import ZoneAssigner, _AdminAssignmentContext
from api.core.database import UnifiedDatabase, _EphemeralCache
from api.network.infrastructure import dhcp_events, vlan_transition

za_module = importlib.import_module("api.auth.services.zone_assigner")

SERIAL = "SERIAL-TRANSITION"
UUID = "00000000-0000-4000-8000-000000000001"


@pytest.fixture
def native_store():
    database = object.__new__(UnifiedDatabase)
    database._get_operation_lock = lambda: None
    database._should_attempt_redis = AsyncMock(return_value=True)
    database._record_redis_success = AsyncMock()
    database._record_redis_failure = AsyncMock()
    database._ephemeral_cache = _EphemeralCache()
    database.redis_backend = fingerprint_db()
    database.file_backend = fingerprint_db()
    for backend in (database.redis_backend, database.file_backend):

        async def keys(pattern="*", strict=False, *, store=backend):
            return [key for key in store.store if fnmatch.fnmatchcase(key, pattern)]

        backend.keys = AsyncMock(side_effect=keys)

        async def scan(cursor=0, match="*", count=100, *, store=backend):
            found = await store.keys(match)
            end = min(cursor + count, len(found))
            return (0 if end == len(found) else end), found[cursor:end]

        backend.scan = AsyncMock(side_effect=scan)

        async def delete_confirmed(key, *, store=backend):
            await store.delete(key)
            return await store.get(key) is None

        backend.delete_confirmed = AsyncMock(side_effect=delete_confirmed)

        async def delete_matching_confirmed(key, expected, *, store=backend):
            current = await store.get(key)
            if current is not None and current != expected:
                return False
            await store.delete(key)
            return await store.get(key) is None

        backend.delete_matching_confirmed = AsyncMock(
            side_effect=delete_matching_confirmed
        )

        async def claim_confirmed(key, value, *, store=backend):
            current = await store.get(key)
            if current is not None:
                return current == value
            await store.set(key, value)
            return await store.get(key) == value

        backend.claim_confirmed = AsyncMock(side_effect=claim_confirmed)

    return database


@pytest.mark.parametrize("ttl", [600, 1800, 3600])
async def test_ordinary_short_ttl_control_has_no_file_copy(native_store, ttl):
    key = f"zone_transition:{SERIAL}"
    token = {"status": "pending"}
    assert await native_store.set(key, token, expire=ttl) is True
    assert await native_store.file_backend.get(key) is None
    assert await native_store.confirm_durable_value(key, token) is False


@pytest.mark.parametrize("ttl", [600, 1800, 3600])
async def test_zone_token_publisher_persists_both_copies(
    native_store, monkeypatch, ttl
):
    monkeypatch.setattr(za_module, "db", native_store)
    key = f"zone_transition:{SERIAL}"
    token = {"status": "pending"}
    await ZoneAssigner()._persist_admin_record(
        key, token, operation="test token", expire=ttl
    )
    assert await native_store.file_backend.get(key) == token
    assert await native_store.confirm_durable_value(key, token) is True


async def test_native_issuer_aliases_are_accepted_by_confirmed_consumer(
    native_store, monkeypatch
):
    monkeypatch.setattr(za_module, "db", native_store)
    monkeypatch.setattr(dhcp_events, "db", native_store)
    context = _AdminAssignmentContext(
        device_uuid=UUID,
        cert_serial=SERIAL,
        username="root",
        client_ip="192.168.100.9",
        zone="admin",
        device_mac="aa:bb:cc:dd:ee:01",
        reserved_static_ip="192.168.1.5",
    )
    firewall = SimpleNamespace(
        success=True, setup_ap_rule_ok=True, static_ip_rule_ok=True
    )
    issuer = ZoneAssigner()
    token = await issuer._create_admin_transition(context, firewall)
    pending = await dhcp_events.DHCPEventHandler()._read_pending_zone_transition(
        SERIAL, token, "192.168.1.5"
    )
    assert pending is not None
    for key in (f"zone_transition:{SERIAL}", f"zone_transition:device:{UUID}"):
        assert await native_store.confirm_durable_value(key, token) is True
    assert await issuer.extend_transition_token(SERIAL, "cert") is True
    extended = await native_store.get(f"zone_transition:{SERIAL}")
    assert (
        await native_store.confirm_durable_value(
            f"zone_transition:device:{UUID}", extended
        )
        is True
    )
    await issuer._complete_admin_transition(UUID, SERIAL, extended, True, True)
    completed = await native_store.get(f"zone_transition:{SERIAL}")
    assert completed["status"] == "completed"
    assert (
        await native_store.confirm_durable_value(
            f"zone_transition:device:{UUID}", completed
        )
        is True
    )


async def test_vlan_token_and_index_persist_despite_short_ttl(
    native_store, monkeypatch
):
    monkeypatch.setattr(vlan_transition, "db", native_store)
    token = vlan_transition.VLANTransitionToken(
        certificate_serial=SERIAL,
        username="root",
        source_ip="192.168.100.9",
        target_zone="admin",
        target_ip="192.168.5.10",
    )
    await vlan_transition.VLANTransitionManager()._store_token(token)
    assert (
        await native_store.confirm_durable_value(
            f"vlan_transition:{token.token_id}", token.model_dump_json()
        )
        is True
    )
    assert (
        await native_store.confirm_durable_value(
            f"vlan_transition_cert:{SERIAL}", token.token_id
        )
        is True
    )


@pytest.mark.parametrize("existing", [False, True])
async def test_passkey_issuer_makes_short_token_readable_by_consumer(
    native_store, monkeypatch, existing
):
    from api.registration.certificate import verification_routes

    monkeypatch.setattr(verification_routes, "db", native_store)
    monkeypatch.setattr(dhcp_events, "db", native_store)
    key = f"zone_transition:{SERIAL}"
    if existing:
        await native_store.set(
            key, {"status": "pending", "from_ip": "192.168.100.9"}, expire=1800
        )
        assert await native_store.file_backend.get(key) is None
    await verification_routes._store_passkey_transition(SERIAL, "root", "192.168.100.9")
    token = await native_store.get(key)
    assert await native_store.confirm_durable_value(key, token) is True
    assert token["two_fa_verified"] is True
    assert (
        await dhcp_events.DHCPEventHandler()._read_pending_zone_transition(
            SERIAL, token, "192.168.1.5"
        )
        is not None
    )


@pytest.mark.parametrize("producer", ["zone", "vlan", "passkey"])
@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("ack", [False, None, 1, "ok", True])
async def test_publishers_reject_missing_write_or_readback(
    native_store, monkeypatch, producer, backend, ack
):
    from api.core.exceptions import NetworkError
    from api.registration.certificate import verification_routes

    monkeypatch.setattr(za_module, "db", native_store)
    monkeypatch.setattr(vlan_transition, "db", native_store)
    monkeypatch.setattr(verification_routes, "db", native_store)
    getattr(native_store, backend).set = AsyncMock(return_value=ack)
    with pytest.raises((NetworkError, RuntimeError)):
        if producer == "zone":
            await ZoneAssigner()._persist_admin_record(
                f"zone_transition:{SERIAL}",
                {"status": "pending"},
                expire=1800,
                operation="test token",
            )
        elif producer == "passkey":
            await verification_routes._store_passkey_transition(
                SERIAL, "root", "192.168.100.9"
            )
        else:
            token = vlan_transition.VLANTransitionToken(
                certificate_serial=SERIAL,
                username="root",
                source_ip="192.168.100.9",
                target_zone="admin",
                target_ip="192.168.5.10",
            )
            await vlan_transition.VLANTransitionManager()._store_token(token)


async def test_transition_token_reaches_native_encrypted_backend(
    native_store, monkeypatch, tmp_path
):
    from api.infrastructure.persistence.encrypted_file_backend import (
        EncryptedFileBackend,
    )

    native_store.file_backend = EncryptedFileBackend(data_dir=tmp_path)
    monkeypatch.setattr(za_module, "db", native_store)
    key = f"zone_transition:{SERIAL}"
    token = {"status": "pending"}
    await ZoneAssigner()._persist_admin_record(
        key, token, operation="encrypted token", expire=1800
    )
    assert await native_store.file_backend.get(key) == token
    assert await native_store.confirm_durable_value(key, token) is True


@pytest.mark.parametrize("ack", [False, None, 1, "ok", True])
async def test_vlan_index_must_be_confirmed_after_body(native_store, monkeypatch, ack):
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(vlan_transition, "db", native_store)
    original = native_store.file_backend.set

    async def save(key, value, **kwargs):
        if key == f"vlan_transition_cert:{SERIAL}":
            return ack
        return await original(key, value, **kwargs)

    native_store.file_backend.set = save
    token = vlan_transition.VLANTransitionToken(
        certificate_serial=SERIAL,
        username="root",
        source_ip="192.168.100.9",
        target_zone="admin",
        target_ip="192.168.5.10",
    )
    with pytest.raises(NetworkError):
        await vlan_transition.VLANTransitionManager()._store_token(token)
    assert (
        await native_store.confirm_durable_value(
            f"vlan_transition:{token.token_id}", token.model_dump_json()
        )
        is True
    )
    assert (
        await native_store.confirm_durable_value(
            f"vlan_transition_cert:{SERIAL}", token.token_id
        )
        is False
    )


async def test_static_transition_lookup_has_both_durable_copies(
    native_store, monkeypatch
):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    assert await manager._publish_static_transition(SERIAL, "192.168.1.5", UUID) is True
    key = "ip_cert_binding:192.168.1.5"
    value = {
        "certificate_serial": SERIAL,
        "device_uuid": UUID,
        "pending_transition": True,
    }
    assert await native_store.confirm_durable_value(key, value) is True


@pytest.mark.parametrize("part", ["index", "body"])
@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("change", ["missing", "different"])
async def test_vlan_reader_rejects_unconfirmed_token_copies(
    native_store, monkeypatch, part, backend, change
):
    monkeypatch.setattr(vlan_transition, "db", native_store)
    manager = vlan_transition.VLANTransitionManager()
    token = vlan_transition.VLANTransitionToken(
        certificate_serial=SERIAL,
        username="root",
        source_ip="192.168.100.9",
        target_zone="admin",
    )
    await manager._store_token(token)
    key = (
        f"vlan_transition_cert:{SERIAL}"
        if part == "index"
        else f"vlan_transition:{token.token_id}"
    )
    store = getattr(native_store, backend)
    if change == "missing":
        await store.delete(key)
    else:
        value = (
            "other-token"
            if part == "index"
            else token.model_copy(update={"username": "other"}).model_dump_json()
        )
        await store.set(key, value)
    assert await manager._get_pending_transition(SERIAL) is None


@pytest.mark.parametrize("field", ["certificate_serial", "token_id"])
async def test_vlan_reader_rejects_confirmed_cross_identity_body(
    native_store, monkeypatch, field
):
    monkeypatch.setattr(vlan_transition, "db", native_store)
    manager = vlan_transition.VLANTransitionManager()
    token = vlan_transition.VLANTransitionToken(
        certificate_serial=SERIAL,
        username="root",
        source_ip="192.168.100.9",
        target_zone="admin",
    )
    await manager._store_token(token)
    changed = token.model_copy(update={field: "other-identity"})
    assert (
        await native_store.set_durable(
            f"vlan_transition:{token.token_id}", changed.model_dump_json(), expire=600
        )
        is True
    )
    assert await manager._get_pending_transition(SERIAL) is None


@pytest.mark.parametrize("status", ["completed", "expired", "failed", "in_progress"])
async def test_vlan_completion_rejects_non_pending_token(
    native_store, monkeypatch, status
):
    monkeypatch.setattr(vlan_transition, "db", native_store)
    manager = vlan_transition.VLANTransitionManager()
    token = vlan_transition.VLANTransitionToken(
        certificate_serial=SERIAL,
        username="root",
        source_ip="192.168.100.9",
        target_zone="admin",
        status=status,
    )
    await manager._store_token(token)
    update = AsyncMock()
    monkeypatch.setattr(manager, "_update_cert_ip_binding", update)
    monkeypatch.setattr(manager, "_cleanup_old_rules", AsyncMock())
    monkeypatch.setattr(manager, "_release_ip_reservation", AsyncMock())
    monkeypatch.setattr(vlan_transition.audit_logger, "log_security_event", AsyncMock())
    ok, _ = await manager.complete_transition(SERIAL, "192.168.5.10")
    assert ok is False
    update.assert_not_awaited()
    stored = await manager._get_pending_transition(SERIAL)
    assert stored is not None and stored.status == status


async def test_vlan_confirmed_reader_keeps_completed_polling(native_store, monkeypatch):
    monkeypatch.setattr(vlan_transition, "db", native_store)
    manager = vlan_transition.VLANTransitionManager()
    token = vlan_transition.VLANTransitionToken(
        certificate_serial=SERIAL,
        username="root",
        source_ip="192.168.100.9",
        target_zone="admin",
        status="completed",
    )
    await manager._store_token(token)
    status = await manager.get_transition_status(SERIAL)
    assert status is not None and status["completed"] is True


@pytest.mark.parametrize("part", ["index", "body"])
@pytest.mark.parametrize("ack", [False, None, 1, "ok"])
async def test_vlan_reader_requires_exact_confirmation_ack(
    native_store, monkeypatch, part, ack
):
    monkeypatch.setattr(vlan_transition, "db", native_store)
    manager = vlan_transition.VLANTransitionManager()
    token = vlan_transition.VLANTransitionToken(
        certificate_serial=SERIAL,
        username="root",
        source_ip="192.168.100.9",
        target_zone="admin",
    )
    await manager._store_token(token)
    confirm = native_store.confirm_durable_value
    key = (
        f"vlan_transition_cert:{SERIAL}"
        if part == "index"
        else f"vlan_transition:{token.token_id}"
    )

    async def confirm_selected(candidate, value):
        if candidate == key:
            return ack
        return await confirm(candidate, value)

    monkeypatch.setattr(native_store, "confirm_durable_value", confirm_selected)
    assert await manager._get_pending_transition(SERIAL) is None


@pytest.mark.parametrize("fault", ["missing", "username", "zone", "expired", "serial"])
async def test_vlan_binding_update_cannot_create_or_change_authority(
    native_store, monkeypatch, fault
):
    from datetime import UTC, datetime, timedelta

    from api.certificates.network.ip_binding import (
        CertificateIPBinding,
        cert_ip_binding_manager,
    )
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(vlan_transition, "db", native_store)
    binding = CertificateIPBinding(
        certificate_serial=SERIAL,
        username="root",
        zone="admin",
        ip_address="192.168.100.9",
    )
    changes = {"username": "other", "zone": "trusted", "serial": "other"}
    if fault in changes:
        field = "certificate_serial" if fault == "serial" else fault
        binding = binding.model_copy(update={field: changes[fault]})
    if fault == "expired":
        binding.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    if fault != "missing":
        await native_store.set_durable(
            f"cert_ip_binding:{SERIAL}", binding.model_dump(mode="json")
        )
    monkeypatch.setattr(
        cert_ip_binding_manager,
        "get_binding",
        AsyncMock(return_value=None if fault == "missing" else binding),
    )
    create = AsyncMock(return_value=True)
    update = AsyncMock(return_value=True)
    monkeypatch.setattr(cert_ip_binding_manager, "bind", create)
    monkeypatch.setattr(cert_ip_binding_manager, "update_ip", update)
    with pytest.raises(NetworkError):
        await vlan_transition.VLANTransitionManager()._update_cert_ip_binding(
            SERIAL, "192.168.5.10", "admin", "root"
        )
    create.assert_not_awaited()
    update.assert_not_awaited()


async def _seed_vlan_authority(database, *, device_uuid=None):
    from api.certificates.network.ip_binding import CertificateIPBinding

    binding = CertificateIPBinding(
        certificate_serial=SERIAL,
        device_uuid=device_uuid,
        username="root",
        zone="admin",
        ip_address="192.168.100.9",
    )
    cert_key = f"cert_ip_binding:{SERIAL}"
    primary = f"cert_ip_binding:device:{device_uuid}" if device_uuid else cert_key
    await database.set_durable(primary, binding.model_dump(mode="json"))
    if device_uuid:
        await database.set_durable(cert_key, {"device_uuid": device_uuid})
    return binding, primary


@pytest.mark.parametrize("device_uuid", [None, UUID])
@pytest.mark.parametrize("outcome", ["ok", "no_write", "one_copy", False, None, 1])
async def test_vlan_move_requires_ack_and_both_primary_readbacks(
    native_store, monkeypatch, device_uuid, outcome
):
    from api.certificates.network.ip_binding import cert_ip_binding_manager
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(vlan_transition, "db", native_store)
    binding, primary = await _seed_vlan_authority(native_store, device_uuid=device_uuid)

    async def move(identifier, new_ip, identifier_type):
        assert identifier == SERIAL and identifier_type == "cert"
        binding.ip_address = new_ip
        if outcome == "ok":
            await native_store.set_durable(primary, binding.model_dump(mode="json"))
        elif outcome == "one_copy":
            await native_store.redis_backend.set(
                primary, binding.model_dump(mode="json")
            )
        return True if isinstance(outcome, str) else outcome

    monkeypatch.setattr(
        cert_ip_binding_manager, "update_ip", AsyncMock(side_effect=move)
    )
    create = AsyncMock()
    monkeypatch.setattr(cert_ip_binding_manager, "bind", create)
    call = vlan_transition.VLANTransitionManager()._update_cert_ip_binding(
        SERIAL, "192.168.5.10", "admin", "root"
    )
    if outcome == "ok":
        await call
    else:
        with pytest.raises(NetworkError):
            await call
    create.assert_not_awaited()


@pytest.mark.parametrize(
    "fault", ["missing", "serial", "username", "zone", "uuid", "one_copy"]
)
async def test_vlan_mac_requires_existing_confirmed_owner(
    native_store, monkeypatch, fault
):
    from api.certificates.network.ip_binding import cert_ip_binding_manager
    from api.core.db_utils.constants import mac_cert_binding_key
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(vlan_transition, "db", native_store)
    await _seed_vlan_authority(native_store, device_uuid=UUID)
    row = {
        "certificate_serial": SERIAL,
        "username": "root",
        "zone": "admin",
        "device_uuid": UUID,
    }
    key = mac_cert_binding_key("aa:bb:cc:dd:ee:01")
    if fault in ["serial", "username", "zone", "uuid"]:
        field = {"serial": "certificate_serial", "uuid": "device_uuid"}.get(
            fault, fault
        )
        row[field] = "other"
    if fault == "one_copy":
        await native_store.redis_backend.set(key, row)
    elif fault != "missing":
        await native_store.set_durable(key, row)
    update = AsyncMock()
    monkeypatch.setattr(cert_ip_binding_manager, "update_ip", update)
    with pytest.raises(NetworkError):
        await vlan_transition.VLANTransitionManager()._update_cert_ip_binding(
            SERIAL, "192.168.5.10", "admin", "root", "aa:bb:cc:dd:ee:01"
        )
    update.assert_not_awaited()


async def test_vlan_waiting_completion_observes_withdrawn_primary(
    native_store, monkeypatch
):
    import asyncio

    from api.auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock
    from api.certificates.network.ip_binding import cert_ip_binding_manager

    monkeypatch.setattr(vlan_transition, "db", native_store)
    _, primary = await _seed_vlan_authority(native_store)
    manager = vlan_transition.VLANTransitionManager()
    token = vlan_transition.VLANTransitionToken(
        certificate_serial=SERIAL,
        username="root",
        source_ip="192.168.100.9",
        target_zone="admin",
        target_ip="192.168.5.10",
    )
    await manager._store_token(token)
    update = AsyncMock()
    monkeypatch.setattr(cert_ip_binding_manager, "update_ip", update)
    entered = asyncio.Event()

    async def complete():
        entered.set()
        return await manager.complete_transition(SERIAL, "192.168.5.10")

    async with security_lock(IPS_MUTATION_LOCK_KEY):
        task = asyncio.create_task(complete())
        await asyncio.wait_for(entered.wait(), timeout=2)
        await native_store.redis_backend.delete(primary)
        await native_store.file_backend.delete(primary)
    ok, message = await asyncio.wait_for(task, timeout=2)
    assert ok is False
    assert "certificate identity is unconfirmed" in message
    update.assert_not_awaited()
    assert (await manager._get_pending_transition(SERIAL)).status == "pending"


@pytest.mark.parametrize("device_uuid", [None, UUID])
@pytest.mark.parametrize("lifetime", [900, 7200])
async def test_vlan_uses_native_ip_move_with_expiring_primary(
    native_store, monkeypatch, device_uuid, lifetime
):
    from datetime import UTC, datetime, timedelta

    from api.certificates.network import ip_binding

    monkeypatch.setattr(vlan_transition, "db", native_store)
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    binding, primary = await _seed_vlan_authority(native_store, device_uuid=device_uuid)
    binding.expires_at = datetime.now(UTC) + timedelta(seconds=lifetime)
    await native_store.set_durable(primary, binding.model_dump(mode="json"))
    await vlan_transition.VLANTransitionManager()._update_cert_ip_binding(
        SERIAL, "192.168.5.10", "admin", "root"
    )
    rows = await native_store.read_durable_records(primary)
    assert rows is not None
    assert all(row["ip_address"] == "192.168.5.10" for row in rows)


@pytest.mark.parametrize("stage", ["reverse", "primary"])
@pytest.mark.parametrize("ack", [False, None, 1, "ok"])
async def test_native_ip_move_rejects_unconfirmed_publication(
    native_store, monkeypatch, stage, ack
):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    binding, primary = await _seed_vlan_authority(native_store)
    old_key = "ip_cert_binding:192.168.100.9"
    owner = {"device_uuid": None, "certificate_serial": SERIAL}
    await native_store.set_durable(old_key, owner)
    publish = native_store.set_durable

    async def selected(key, value, *, expire=None):
        if key == (primary if stage == "primary" else "ip_cert_binding:192.168.5.10"):
            return ack
        return await publish(key, value, expire=expire)

    monkeypatch.setattr(native_store, "set_durable", selected)
    manager = ip_binding.CertificateIPBindingManager()
    assert (
        await manager.update_ip(SERIAL, "192.168.5.10", identifier_type="cert") is False
    )
    assert await native_store.confirm_durable_value(old_key, owner) is True
    assert (
        await native_store.confirm_durable_value(
            primary, binding.model_dump(mode="json")
        )
        is True
    )


async def test_native_strict_cleanup_keeps_new_address_and_is_idempotent(
    native_store, monkeypatch
):
    from datetime import UTC, datetime

    from api.network import firewall
    from api.network.firewall_models import FirewallRule

    monkeypatch.setattr(firewall, "db", native_store)
    monkeypatch.setattr(
        firewall.FirewallManager, "enabled", property(lambda self: True)
    )
    manager = firewall.FirewallManager()
    removed = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_remove_rule", removed)
    ids = ["cert_old", "cert_new"]
    for rid, ip in zip(ids, ["192.168.100.9", "192.168.5.10"], strict=True):
        rule = FirewallRule(
            rule_id=rid,
            chain="INPUT",
            action="ACCEPT",
            source_ip=ip,
            created_at=datetime.now(UTC),
            created_by="certificate_auth",
        )
        await native_store.set_durable(
            f"firewall_rule:{rid}", rule.model_dump(mode="json")
        )
    await native_store.set_durable(f"firewall_cert_rules:{SERIAL}", ids, expire=600)
    assert (
        await manager.remove_certificate_rules_for_ip(
            SERIAL, "192.168.100.9", strict=True
        )
        == 1
    )
    assert (
        await native_store.confirm_durable_value(
            f"firewall_cert_rules:{SERIAL}", ["cert_new"]
        )
        is True
    )
    assert (
        await native_store.confirm_durable_value("firewall_rule:cert_old", None) is True
    )
    new = await native_store.get("firewall_rule:cert_new")
    assert isinstance(new, dict) and new["source_ip"] == "192.168.5.10"
    assert (
        await native_store.confirm_durable_value("firewall_rule:cert_new", new) is True
    )
    assert (
        await manager.remove_certificate_rules_for_ip(
            SERIAL, "192.168.100.9", strict=True
        )
        == 0
    )
    removed.assert_awaited_once()


@pytest.mark.parametrize("part", ["index", "record"])
@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
async def test_native_strict_cleanup_rejects_missing_copy(
    native_store, monkeypatch, part, backend
):
    from datetime import UTC, datetime

    from api.core.exceptions import NetworkError
    from api.network import firewall
    from api.network.firewall_models import FirewallRule

    monkeypatch.setattr(firewall, "db", native_store)
    manager = firewall.FirewallManager()
    rule = FirewallRule(
        rule_id="cert_old",
        chain="INPUT",
        action="ACCEPT",
        source_ip="192.168.100.9",
        created_at=datetime.now(UTC),
        created_by="certificate_auth",
    )
    index = f"firewall_cert_rules:{SERIAL}"
    record = "firewall_rule:cert_old"
    await native_store.set_durable(index, [rule.rule_id])
    await native_store.set_durable(record, rule.model_dump(mode="json"))
    await getattr(native_store, backend).delete(index if part == "index" else record)
    remove = AsyncMock()
    monkeypatch.setattr(manager, "remove_rule_by_id", remove)
    with pytest.raises(NetworkError):
        await manager.remove_certificate_rules_for_ip(
            SERIAL, "192.168.100.9", strict=True
        )
    remove.assert_not_awaited()


async def test_native_certificate_publisher_confirms_short_lived_index(
    native_store, monkeypatch
):
    from api.network import firewall
    from api.network.firewall_models import FirewallAction

    monkeypatch.setattr(firewall, "db", native_store)
    manager = firewall.FirewallManager()
    monkeypatch.setattr(manager, "_apply_rule", AsyncMock(return_value=True))
    monkeypatch.setattr(manager, "_supersede_by_reference", AsyncMock())
    await manager._add_certificate_grant_locked(
        SERIAL, "192.168.100.9", "admin", FirewallAction.ACCEPT, 1
    )
    key = f"firewall_cert_rules:{SERIAL}"
    ids = await native_store.get(key)
    assert ids
    assert await native_store.confirm_durable_value(key, ids) is True


async def test_native_strict_cleanup_retires_managed_grant_journal(
    native_store, monkeypatch
):
    from api.network import firewall
    from api.network.firewall_models import FirewallAction

    monkeypatch.setattr(firewall, "db", native_store)
    manager = firewall.FirewallManager()
    monkeypatch.setattr(manager, "_apply_rule", AsyncMock(return_value=True))
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=True))
    monkeypatch.setattr(manager, "_supersede_by_reference", AsyncMock())
    await manager._add_certificate_grant_locked(
        SERIAL, "192.168.100.9", "admin", FirewallAction.ACCEPT, 1
    )
    index = f"firewall_cert_rules:{SERIAL}"
    old = await native_store.get(index)
    assert old
    count = await manager.remove_certificate_rules_for_ip(
        SERIAL, "192.168.100.9", strict=True
    )
    assert count == len(old)
    assert await native_store.confirm_durable_value(index, None) is True
    for rid in old:
        assert (
            await native_store.confirm_durable_value(f"firewall_rule:{rid}", None)
            is True
        )
    assert (
        await manager.remove_certificate_rules_for_ip(
            SERIAL, "192.168.100.9", strict=True
        )
        == 0
    )


async def test_vlan_release_without_owner_proof_preserves_reservation(
    native_store, monkeypatch
):
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(vlan_transition, "db", native_store)
    index = "vlan_reserved_ip:admin"
    reverse = "vlan_reserved_ip:ip:192.168.5.10"
    owner = {
        "certificate_serial": "other",
        "zone": "admin",
        "reservation_id": "other-attempt",
    }
    await native_store.set_durable(index, ["192.168.5.10"], expire=600)
    await native_store.set_durable(reverse, owner, expire=600)
    with pytest.raises(NetworkError):
        await vlan_transition.VLANTransitionManager()._release_ip_reservation(
            "admin", "192.168.5.10"
        )
    assert await native_store.confirm_durable_value(reverse, owner) is True
    assert await native_store.confirm_durable_value(index, ["192.168.5.10"]) is True


async def test_vlan_allocator_preserves_owner_missing_from_index(
    native_store, monkeypatch
):
    monkeypatch.setattr(vlan_transition, "db", native_store)
    manager = vlan_transition.VLANTransitionManager()
    monkeypatch.setattr(
        manager, "_get_zone_config", lambda zone: vlan_transition.VLAN_CONFIG["admin"]
    )
    key = "vlan_reserved_ip:ip:192.168.5.10"
    owner = {
        "certificate_serial": "other",
        "zone": "admin",
        "reservation_id": "other-attempt",
    }
    await native_store.set_durable(key, owner, expire=600)
    assert await manager._reserve_ip("admin", SERIAL) != "192.168.5.10"
    assert await native_store.confirm_durable_value(key, owner) is True


async def test_vlan_reservation_publisher_persists_short_ttl(native_store, monkeypatch):
    monkeypatch.setattr(vlan_transition, "db", native_store)
    manager = vlan_transition.VLANTransitionManager()
    monkeypatch.setattr(
        manager, "_get_zone_config", lambda zone: vlan_transition.VLAN_CONFIG["admin"]
    )
    ip = await manager._reserve_ip("admin", SERIAL)
    assert ip is not None
    for key in ("vlan_reserved_ip:admin", f"vlan_reserved_ip:ip:{ip}"):
        value = await native_store.get(key)
        assert await native_store.confirm_durable_value(key, value) is True


async def _seed_vlan_reservation(
    database, *, reservation_id="attempt-one", other=False
):
    owner = {
        "certificate_serial": SERIAL,
        "zone": "admin",
        "reservation_id": reservation_id,
    }
    ips = ["192.168.5.10", "192.168.5.11"] if other else ["192.168.5.10"]
    await database.set_durable("vlan_reserved_ip:admin", ips, expire=600)
    await database.set_durable("vlan_reserved_ip:ip:192.168.5.10", owner, expire=600)
    return owner, ips


@pytest.mark.parametrize("field", ["certificate_serial", "zone", "reservation_id"])
async def test_vlan_release_rejects_other_owner_attempt(
    native_store, monkeypatch, field
):
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(vlan_transition, "db", native_store)
    owner, ips = await _seed_vlan_reservation(native_store)
    owner[field] = "other"
    reverse = "vlan_reserved_ip:ip:192.168.5.10"
    await native_store.set_durable(reverse, owner, expire=600)
    with pytest.raises(NetworkError):
        await vlan_transition.VLANTransitionManager()._release_ip_reservation(
            "admin", "192.168.5.10", SERIAL, reservation_id="attempt-one"
        )
    assert await native_store.confirm_durable_value(reverse, owner) is True
    assert (
        await native_store.confirm_durable_value("vlan_reserved_ip:admin", ips) is True
    )


@pytest.mark.parametrize("reservation_id", [None, "attempt-one"])
async def test_vlan_owned_release_preserves_other_ips_and_repeats(
    native_store, monkeypatch, reservation_id
):
    monkeypatch.setattr(vlan_transition, "db", native_store)
    await _seed_vlan_reservation(
        native_store, reservation_id=reservation_id, other=True
    )
    manager = vlan_transition.VLANTransitionManager()
    for _ in range(2):
        await manager._release_ip_reservation(
            "admin", "192.168.5.10", SERIAL, reservation_id=reservation_id
        )
        assert (
            await native_store.confirm_durable_value(
                "vlan_reserved_ip:ip:192.168.5.10", None
            )
            is True
        )
        assert (
            await native_store.confirm_durable_value(
                "vlan_reserved_ip:admin", ["192.168.5.11"]
            )
            is True
        )


@pytest.mark.parametrize("part", ["index", "owner"])
@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
async def test_vlan_release_requires_both_copies(
    native_store, monkeypatch, part, backend
):
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(vlan_transition, "db", native_store)
    owner, _ = await _seed_vlan_reservation(native_store)
    key = (
        "vlan_reserved_ip:admin"
        if part == "index"
        else "vlan_reserved_ip:ip:192.168.5.10"
    )
    await getattr(native_store, backend).delete(key)
    with pytest.raises(NetworkError):
        await vlan_transition.VLANTransitionManager()._release_ip_reservation(
            "admin", "192.168.5.10", SERIAL, reservation_id=owner["reservation_id"]
        )


@pytest.mark.parametrize("stage", ["index", "owner"])
@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("ack", [False, None, 1, "ok", True])
async def test_vlan_allocator_rejects_unconfirmed_publication(
    native_store, monkeypatch, stage, backend, ack
):
    monkeypatch.setattr(vlan_transition, "db", native_store)
    manager = vlan_transition.VLANTransitionManager()
    monkeypatch.setattr(
        manager, "_get_zone_config", lambda zone: vlan_transition.VLAN_CONFIG["admin"]
    )
    store = getattr(native_store, backend)
    write = store.set
    key = (
        "vlan_reserved_ip:admin"
        if stage == "index"
        else "vlan_reserved_ip:ip:192.168.5.10"
    )

    async def selected(candidate, value, **options):
        if candidate == key:
            return ack
        return await write(candidate, value, **options)

    monkeypatch.setattr(store, "set", AsyncMock(side_effect=selected))
    assert (
        await manager._reserve_ip("admin", SERIAL, reservation_id="attempt-one") is None
    )


@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("ack", [False, None, 1, "ok", True])
async def test_vlan_release_rejects_unconfirmed_conditional_delete(
    native_store, monkeypatch, backend, ack
):
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(vlan_transition, "db", native_store)
    await _seed_vlan_reservation(native_store)
    monkeypatch.setattr(
        getattr(native_store, backend),
        "delete_matching_confirmed",
        AsyncMock(return_value=ack),
    )
    with pytest.raises(NetworkError):
        await vlan_transition.VLANTransitionManager()._release_ip_reservation(
            "admin", "192.168.5.10", SERIAL, reservation_id="attempt-one"
        )


async def test_vlan_conditional_release_preserves_reassigned_backend_owner(
    native_store, monkeypatch
):
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(vlan_transition, "db", native_store)
    await _seed_vlan_reservation(native_store)
    backend = native_store.redis_backend
    delete = backend.delete_matching_confirmed
    foreign = {"certificate_serial": "other", "zone": "admin", "reservation_id": "new"}

    async def reassign(key, expected):
        await backend.set(key, foreign)
        return await delete(key, expected)

    monkeypatch.setattr(
        backend, "delete_matching_confirmed", AsyncMock(side_effect=reassign)
    )
    with pytest.raises(NetworkError):
        await vlan_transition.VLANTransitionManager()._release_ip_reservation(
            "admin", "192.168.5.10", SERIAL, reservation_id="attempt-one"
        )
    assert await backend.get("vlan_reserved_ip:ip:192.168.5.10") == foreign


async def test_vlan_allocators_serialize_across_instances(
    native_store, monkeypatch, tmp_path
):
    import asyncio

    import api.auth.security_lock as locks

    monkeypatch.setattr(locks, "_lock_directory", lambda: tmp_path)
    monkeypatch.setattr(vlan_transition, "db", native_store)
    first = vlan_transition.VLANTransitionManager()
    second = vlan_transition.VLANTransitionManager()
    for manager in (first, second):
        monkeypatch.setattr(
            manager,
            "_get_zone_config",
            lambda zone: vlan_transition.VLAN_CONFIG["admin"],
        )
    started, finish = asyncio.Event(), asyncio.Event()
    publish = native_store.set_durable

    async def delayed(key, value, **options):
        if (
            key == "vlan_reserved_ip:ip:192.168.5.10"
            and value["reservation_id"] == "first"
        ):
            started.set()
            await finish.wait()
        return await publish(key, value, **options)

    monkeypatch.setattr(native_store, "set_durable", delayed)
    tasks = []
    try:
        tasks.append(
            asyncio.create_task(
                first._reserve_ip("admin", SERIAL, reservation_id="first")
            )
        )
        await asyncio.wait_for(started.wait(), 2)
        tasks.append(
            asyncio.create_task(
                second._reserve_ip("admin", "other", reservation_id="second")
            )
        )
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(asyncio.shield(tasks[1]), 0.05)
        finish.set()
        ips = await asyncio.wait_for(asyncio.gather(*tasks), 2)
        assert ips == ["192.168.5.10", "192.168.5.11"]
    finally:
        finish.set()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("ack", [False, None, 1, "ok", True])
async def test_vlan_release_index_delete_requires_confirmation(
    native_store, monkeypatch, backend, ack
):
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(vlan_transition, "db", native_store)
    owner, _ = await _seed_vlan_reservation(native_store)
    monkeypatch.setattr(
        getattr(native_store, backend), "delete_confirmed", AsyncMock(return_value=ack)
    )
    with pytest.raises(NetworkError):
        await vlan_transition.VLANTransitionManager()._release_ip_reservation(
            "admin", "192.168.5.10", SERIAL, reservation_id="attempt-one"
        )
    assert (
        await native_store.confirm_durable_value(
            "vlan_reserved_ip:ip:192.168.5.10", owner
        )
        is True
    )


@pytest.mark.parametrize("precreated", [False, True])
async def test_native_vlan_issuer_carries_reservation_attempt(
    native_store, monkeypatch, precreated
):
    monkeypatch.setattr(vlan_transition, "db", native_store)
    monkeypatch.setattr(vlan_transition.audit_logger, "log_security_event", AsyncMock())
    manager = vlan_transition.VLANTransitionManager()
    monkeypatch.setattr(
        manager, "_get_zone_config", lambda zone: vlan_transition.VLAN_CONFIG["admin"]
    )
    monkeypatch.setattr(
        manager, "_pre_create_firewall_rules", AsyncMock(return_value=precreated)
    )
    result = await manager.initiate_transition(SERIAL, "root", "192.168.100.9")
    assert result.success is precreated
    key = "vlan_reserved_ip:ip:192.168.5.10"
    if precreated:
        token = await manager._get_pending_transition(SERIAL)
        assert token is not None and token.reservation_id
        assert (token.expires_at - token.created_at).total_seconds() == 300
        owner = await native_store.get(key)
        assert owner["reservation_id"] == token.reservation_id
        assert owner["certificate_serial"] == SERIAL
        assert await native_store.confirm_durable_value(key, owner) is True
    else:
        assert await native_store.confirm_durable_value(key, None) is True
        assert (
            await native_store.confirm_durable_value("vlan_reserved_ip:admin", None)
            is True
        )


@pytest.mark.parametrize(
    ("local_ip", "static_ip"),
    [("192.168.5.10", None), ("192.168.5.10", "192.168.5.11"), (None, "192.168.5.11")],
)
async def test_native_vlan_completion_uses_confirmed_current_address(
    native_store, monkeypatch, local_ip, static_ip
):
    from api.certificates.network import ip_binding
    from api.network import firewall

    monkeypatch.setattr(vlan_transition, "db", native_store)
    monkeypatch.setattr(firewall, "db", native_store)
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    monkeypatch.setattr(vlan_transition.audit_logger, "log_security_event", AsyncMock())
    _, primary = await _seed_vlan_authority(native_store)
    reservation_id = "attempt-one" if local_ip else None
    if local_ip:
        await _seed_vlan_reservation(native_store, reservation_id=reservation_id)
    if static_ip:
        assert (
            await ip_binding.CertificateIPBindingManager()._claim_static_allocation(
                SERIAL, {"certificate_serial": SERIAL, "ip_address": static_ip}
            )
            is True
        )
    token = vlan_transition.VLANTransitionToken(
        certificate_serial=SERIAL,
        username="root",
        source_ip="192.168.100.9",
        target_zone="admin",
        target_ip=local_ip,
        reservation_id=reservation_id,
    )
    manager = vlan_transition.VLANTransitionManager()
    monkeypatch.setattr(
        manager, "_get_zone_config", lambda zone: vlan_transition.VLAN_CONFIG["admin"]
    )
    await manager._store_token(token)
    expected = static_ip or local_ip
    ok, message = await manager.complete_transition(SERIAL, expected)
    assert ok is True, message
    rows = await native_store.read_durable_records(primary)
    assert rows is not None and all(row["ip_address"] == expected for row in rows)
    status = await manager.get_transition_status(SERIAL)
    assert status["completed"] is True
    if local_ip:
        assert (
            await native_store.confirm_durable_value(
                f"vlan_reserved_ip:ip:{local_ip}", None
            )
            is True
        )


def _address_test_token(**changes):
    fields = {
        "certificate_serial": SERIAL,
        "username": "root",
        "source_ip": "192.168.100.9",
        "target_zone": "admin",
        "target_ip": "192.168.5.10",
    }
    fields.update(changes)
    return vlan_transition.VLANTransitionToken(**fields)


@pytest.mark.parametrize(
    ("age", "lifetime", "outcome"),
    [
        (1, 300, False),
        (1, 301, False),
        (1, 302, "invalid"),
        (-30, 300, "invalid"),
        (600, 300, True),
    ],
)
def test_vlan_transition_window_bounds(age, lifetime, outcome):
    from datetime import UTC, datetime, timedelta

    from api.core.exceptions import NetworkError

    created = datetime.now(UTC) - timedelta(seconds=age)
    token = _address_test_token(
        created_at=created, expires_at=created + timedelta(seconds=lifetime)
    )
    if outcome == "invalid":
        with pytest.raises(NetworkError):
            vlan_transition.VLANTransitionManager._transition_window_expired(token)
    else:
        assert (
            vlan_transition.VLANTransitionManager._transition_window_expired(token)
            is outcome
        )


@pytest.mark.parametrize("field", ["created_at", "expires_at"])
def test_vlan_transition_window_rejects_naive_dates(field):
    from datetime import UTC, datetime

    from api.core.exceptions import NetworkError

    token = _address_test_token(**{field: datetime.now(UTC).replace(tzinfo=None)})
    with pytest.raises(NetworkError):
        vlan_transition.VLANTransitionManager._transition_window_expired(token)


@pytest.mark.parametrize("part", ["forward", "reverse"])
@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
async def test_vlan_static_override_requires_both_copies(
    native_store, monkeypatch, part, backend
):
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(vlan_transition, "db", native_store)
    forward = f"admin_static_ip:{SERIAL}"
    reverse = "static_ip_cert:192.168.5.11"
    await native_store.set_durable(
        forward, {"certificate_serial": SERIAL, "ip_address": "192.168.5.11"}
    )
    await native_store.set_durable(reverse, {"certificate_serial": SERIAL})
    await getattr(native_store, backend).delete(
        forward if part == "forward" else reverse
    )
    with pytest.raises(NetworkError):
        await vlan_transition.VLANTransitionManager()._confirm_transition_address(
            _address_test_token(), "192.168.5.10"
        )


@pytest.mark.parametrize(
    "fault",
    ["forward_serial", "forward_ip", "forward_type", "reverse_serial", "reverse_type"],
)
async def test_vlan_static_override_rejects_invalid_pair(
    native_store, monkeypatch, fault
):
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(vlan_transition, "db", native_store)
    row = {"certificate_serial": SERIAL, "ip_address": "192.168.5.11"}
    owner = {"certificate_serial": SERIAL}
    if fault == "forward_serial":
        row["certificate_serial"] = "other"
    elif fault == "forward_ip":
        row["ip_address"] = "bad"
    elif fault == "reverse_serial":
        owner["certificate_serial"] = "other"
    await native_store.set_durable(
        f"admin_static_ip:{SERIAL}", [] if fault == "forward_type" else row
    )
    await native_store.set_durable(
        "static_ip_cert:192.168.5.11", SERIAL if fault == "reverse_type" else owner
    )
    with pytest.raises(NetworkError):
        await vlan_transition.VLANTransitionManager()._confirm_transition_address(
            _address_test_token(), "192.168.5.10"
        )


@pytest.mark.parametrize("incoming", ["192.168.5.10", "192.168.5.12"])
async def test_vlan_current_static_allocation_overrides_old_token_address(
    native_store, monkeypatch, incoming
):
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(vlan_transition, "db", native_store)
    await native_store.set_durable(
        f"admin_static_ip:{SERIAL}",
        {"certificate_serial": SERIAL, "ip_address": "192.168.5.11"},
    )
    await native_store.set_durable(
        "static_ip_cert:192.168.5.11", {"certificate_serial": SERIAL}
    )
    with pytest.raises(NetworkError):
        await vlan_transition.VLANTransitionManager()._confirm_transition_address(
            _address_test_token(), incoming
        )


@pytest.mark.parametrize(
    "fault", ["no_target", "foreign_static_reverse", "orphan_static_reverse"]
)
async def test_vlan_fallback_has_explicit_unclaimed_target(
    native_store, monkeypatch, fault
):
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(vlan_transition, "db", native_store)
    token = _address_test_token(
        target_ip=None if fault == "no_target" else "192.168.5.10"
    )
    if fault != "no_target":
        owner = SERIAL if fault == "orphan_static_reverse" else "other"
        await native_store.set_durable(
            "static_ip_cert:192.168.5.10", {"certificate_serial": owner}
        )
    with pytest.raises(NetworkError):
        await vlan_transition.VLANTransitionManager()._confirm_transition_address(
            token, "192.168.5.10"
        )


@pytest.mark.parametrize("fault", ["missing", "new_attempt", "missing_index"])
async def test_vlan_attempt_preflight_blocks_binding_move(
    native_store, monkeypatch, fault
):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(vlan_transition, "db", native_store)
    await _seed_vlan_authority(native_store)
    if fault != "missing":
        await _seed_vlan_reservation(
            native_store,
            reservation_id="new" if fault == "new_attempt" else "attempt-one",
        )
    if fault == "missing_index":
        await native_store.delete_durable("vlan_reserved_ip:admin")
    manager = vlan_transition.VLANTransitionManager()
    token = _address_test_token(reservation_id="attempt-one")
    await manager._store_token(token)
    update = AsyncMock()
    monkeypatch.setattr(ip_binding.cert_ip_binding_manager, "update_ip", update)
    ok, _ = await manager.complete_transition(SERIAL, "192.168.5.10")
    assert ok is False
    update.assert_not_awaited()
    assert (await manager.get_transition_status(SERIAL))["status"] == "pending"


@pytest.mark.parametrize("field", ["created_at", "expires_at", "status"])
async def test_vlan_reader_does_not_reissue_missing_token_fields(
    native_store, monkeypatch, field
):
    import json

    monkeypatch.setattr(vlan_transition, "db", native_store)
    manager = vlan_transition.VLANTransitionManager()
    token = _address_test_token()
    await manager._store_token(token)
    row = json.loads(token.model_dump_json())
    row.pop(field)
    assert (
        await native_store.set_durable(
            f"vlan_transition:{token.token_id}", json.dumps(row), expire=600
        )
        is True
    )
    assert await manager._get_pending_transition(SERIAL) is None


async def test_native_issuer_and_reuse_share_static_intended_ip(
    native_store, monkeypatch
):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(vlan_transition, "db", native_store)
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    monkeypatch.setattr(vlan_transition.audit_logger, "log_security_event", AsyncMock())
    assert (
        await ip_binding.CertificateIPBindingManager()._claim_static_allocation(
            SERIAL, {"certificate_serial": SERIAL, "ip_address": "192.168.5.11"}
        )
        is True
    )
    manager = vlan_transition.VLANTransitionManager()
    monkeypatch.setattr(
        manager, "_get_zone_config", lambda zone: vlan_transition.VLAN_CONFIG["admin"]
    )
    prepare = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_pre_create_firewall_rules", prepare)
    first = await manager.initiate_transition(SERIAL, "root", "192.168.100.9")
    assert first.success and first.reserved_ip == "192.168.5.11"
    token = await manager._get_pending_transition(SERIAL)
    assert token.target_ip == "192.168.5.10"
    again = await manager.initiate_transition(SERIAL, "root", "192.168.100.9")
    assert again.success and again.token_id == first.token_id
    assert again.reserved_ip == "192.168.5.11"
    prepare.assert_awaited_once_with(SERIAL, "192.168.5.11", "admin")


async def test_expired_issuer_refuses_then_allows_new_verified_attempt(
    native_store, monkeypatch
):
    from datetime import UTC, datetime, timedelta

    monkeypatch.setattr(vlan_transition, "db", native_store)
    monkeypatch.setattr(vlan_transition.audit_logger, "log_security_event", AsyncMock())
    manager = vlan_transition.VLANTransitionManager()
    monkeypatch.setattr(
        manager, "_get_zone_config", lambda zone: vlan_transition.VLAN_CONFIG["admin"]
    )
    prepare = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_pre_create_firewall_rules", prepare)
    first = await manager.initiate_transition(SERIAL, "root", "192.168.100.9")
    token = await manager._get_pending_transition(SERIAL)
    expired = token.model_copy(
        update={"expires_at": datetime.now(UTC) - timedelta(seconds=1)}
    )
    await manager._store_token(expired)
    refused = await manager.initiate_transition(SERIAL, "root", "192.168.100.9")
    assert not refused.success and refused.token_id == ""
    assert (await manager.get_transition_status(SERIAL))["status"] == "expired"
    assert prepare.await_count == 1
    fresh = await manager.initiate_transition(SERIAL, "root", "192.168.100.9")
    assert fresh.success and fresh.token_id != first.token_id
    assert prepare.await_count == 2


async def test_native_issuers_serialize_and_reuse_one_intent(
    native_store, monkeypatch, tmp_path
):
    import asyncio

    import api.auth.security_lock as locks

    monkeypatch.setattr(locks, "_lock_directory", lambda: tmp_path)
    monkeypatch.setattr(vlan_transition, "db", native_store)
    monkeypatch.setattr(vlan_transition.audit_logger, "log_security_event", AsyncMock())
    started, finish = asyncio.Event(), asyncio.Event()

    async def delay(*args):
        started.set()
        await finish.wait()
        return True

    prepare = AsyncMock(side_effect=delay)
    managers = [
        vlan_transition.VLANTransitionManager(),
        vlan_transition.VLANTransitionManager(),
    ]
    for manager in managers:
        monkeypatch.setattr(
            manager,
            "_get_zone_config",
            lambda zone: vlan_transition.VLAN_CONFIG["admin"],
        )
        monkeypatch.setattr(manager, "_pre_create_firewall_rules", prepare)
    tasks = []
    try:
        tasks.append(
            asyncio.create_task(
                managers[0].initiate_transition(SERIAL, "root", "192.168.100.9")
            )
        )
        await asyncio.wait_for(started.wait(), 2)
        tasks.append(
            asyncio.create_task(
                managers[1].initiate_transition(SERIAL, "root", "192.168.100.9")
            )
        )
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(asyncio.shield(tasks[1]), 0.05)
        finish.set()
        results = await asyncio.wait_for(asyncio.gather(*tasks), 2)
        assert all(result.success for result in results)
        assert results[0].token_id == results[1].token_id
        prepare.assert_awaited_once()
        assert await native_store.get("vlan_reserved_ip:admin") == ["192.168.5.10"]
    finally:
        finish.set()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@pytest.mark.parametrize(
    "fault", ["dangling", "missing_fields", "missing_index_copy", "body_serial"]
)
async def test_issuer_preserves_unknown_existing_intent(
    native_store, monkeypatch, fault
):
    import json

    monkeypatch.setattr(vlan_transition, "db", native_store)
    manager = vlan_transition.VLANTransitionManager()
    monkeypatch.setattr(
        manager, "_get_zone_config", lambda zone: vlan_transition.VLAN_CONFIG["admin"]
    )
    token = _address_test_token()
    await manager._store_token(token)
    body_key = f"vlan_transition:{token.token_id}"
    index_key = f"vlan_transition_cert:{SERIAL}"
    if fault == "dangling":
        await native_store.delete_durable(body_key)
    elif fault == "missing_index_copy":
        await native_store.file_backend.delete(index_key)
    else:
        row = json.loads(token.model_dump_json())
        if fault == "missing_fields":
            row.pop("created_at")
        else:
            row["certificate_serial"] = "other"
        await native_store.set_durable(body_key, json.dumps(row), expire=600)
    reserve = AsyncMock()
    monkeypatch.setattr(manager, "_reserve_ip", reserve)
    result = await manager.initiate_transition(SERIAL, "root", "192.168.100.9")
    assert result.success is False and result.token_id == ""
    reserve.assert_not_awaited()
    assert await native_store.redis_backend.get(index_key) == token.token_id


async def test_native_issuer_reenters_native_firewall_lock(
    native_store, monkeypatch, tmp_path
):
    import asyncio

    import api.auth.security_lock as locks
    from api.network import firewall
    from api.network.firewall_models import ZoneConfig

    monkeypatch.setattr(locks, "_lock_directory", lambda: tmp_path)
    monkeypatch.setattr(vlan_transition, "db", native_store)
    monkeypatch.setattr(firewall, "db", native_store)
    monkeypatch.setattr(vlan_transition.audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(
        firewall.FirewallManager, "enabled", property(lambda self: True)
    )
    fwm = firewall.firewall_manager
    monkeypatch.setattr(
        fwm,
        "zones",
        {
            "admin": ZoneConfig(
                zone_name="admin", interface="br-admin", subnet="192.168.5.0/24"
            )
        },
    )
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(fwm, "_apply_rule", apply)
    monkeypatch.setattr(fwm, "_supersede_by_reference", AsyncMock())
    manager = vlan_transition.VLANTransitionManager()
    monkeypatch.setattr(
        manager, "_get_zone_config", lambda zone: vlan_transition.VLAN_CONFIG["admin"]
    )
    result = await asyncio.wait_for(
        manager.initiate_transition(SERIAL, "root", "192.168.100.9"), 2
    )
    assert result.success, result.instructions
    assert apply.await_count == 2
    ids = await native_store.get(f"firewall_cert_rules:{SERIAL}")
    assert len(ids) == 2
    for rid in ids:
        row = await native_store.get(f"firewall_rule:{rid}")
        assert row["source_ip"] == result.reserved_ip
        assert (
            await native_store.confirm_durable_value(f"firewall_rule:{rid}", row)
            is True
        )


@pytest.mark.parametrize("prefix", ["ip_cert_binding", "static_ip_cert"])
async def test_vlan_allocator_skips_other_certificate_address(
    native_store, monkeypatch, prefix
):
    monkeypatch.setattr(vlan_transition, "db", native_store)
    manager = vlan_transition.VLANTransitionManager()
    monkeypatch.setattr(
        manager, "_get_zone_config", lambda zone: vlan_transition.VLAN_CONFIG["admin"]
    )
    key = f"{prefix}:192.168.5.10"
    owner = {"certificate_serial": "other", "device_uuid": None}
    await native_store.set_durable(key, owner)
    ip = await manager._reserve_ip("admin", SERIAL, reservation_id="new")
    assert ip == "192.168.5.11"
    assert await native_store.confirm_durable_value(key, owner) is True
    assert (
        await native_store.confirm_durable_value(
            "vlan_reserved_ip:ip:192.168.5.10", None
        )
        is True
    )


@pytest.mark.parametrize("prefix", ["ip_cert_binding", "static_ip_cert"])
@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
async def test_vlan_allocator_skips_uncertain_global_owner(
    native_store, monkeypatch, prefix, backend
):
    monkeypatch.setattr(vlan_transition, "db", native_store)
    manager = vlan_transition.VLANTransitionManager()
    monkeypatch.setattr(
        manager, "_get_zone_config", lambda zone: vlan_transition.VLAN_CONFIG["admin"]
    )
    key = f"{prefix}:192.168.5.10"
    owner = {"certificate_serial": "other"}
    await getattr(native_store, backend).set(key, owner)
    assert await manager._reserve_ip("admin", SERIAL) == "192.168.5.11"
    assert await getattr(native_store, backend).get(key) == owner


@pytest.mark.parametrize("kind", ["legacy", "uuid", "static"])
async def test_vlan_allocator_reuses_only_confirmed_own_resource(
    native_store, monkeypatch, kind
):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(vlan_transition, "db", native_store)
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    if kind == "static":
        assert (
            await ip_binding.CertificateIPBindingManager()._claim_static_allocation(
                SERIAL, {"certificate_serial": SERIAL, "ip_address": "192.168.5.10"}
            )
            is True
        )
    else:
        device_uuid = UUID if kind == "uuid" else None
        binding, key = await _seed_vlan_authority(native_store, device_uuid=device_uuid)
        binding.ip_address = "192.168.5.10"
        await native_store.set_durable(key, binding.model_dump(mode="json"))
        await native_store.set_durable(
            "ip_cert_binding:192.168.5.10",
            {"certificate_serial": SERIAL, "device_uuid": device_uuid},
        )
    manager = vlan_transition.VLANTransitionManager()
    monkeypatch.setattr(
        manager, "_get_zone_config", lambda zone: vlan_transition.VLAN_CONFIG["admin"]
    )
    assert await manager._reserve_ip("admin", SERIAL) == "192.168.5.10"


@pytest.mark.parametrize("fault", ["missing", "wrong_ip", "expired", "copy_conflict"])
async def test_vlan_allocator_does_not_trust_own_reverse_alone(
    native_store, monkeypatch, fault
):
    from datetime import UTC, datetime, timedelta

    monkeypatch.setattr(vlan_transition, "db", native_store)
    binding, key = await _seed_vlan_authority(native_store)
    if fault == "missing":
        await native_store.delete_durable(key)
    else:
        binding.ip_address = "192.168.5.10" if fault != "wrong_ip" else "192.168.5.20"
        if fault == "expired":
            binding.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await native_store.set_durable(key, binding.model_dump(mode="json"))
        if fault == "copy_conflict":
            changed = binding.model_copy(update={"certificate_serial": "other"})
            await native_store.file_backend.set(key, changed.model_dump(mode="json"))
    await native_store.set_durable(
        "ip_cert_binding:192.168.5.10",
        {"certificate_serial": SERIAL, "device_uuid": None},
    )
    manager = vlan_transition.VLANTransitionManager()
    monkeypatch.setattr(
        manager, "_get_zone_config", lambda zone: vlan_transition.VLAN_CONFIG["admin"]
    )
    assert await manager._reserve_ip("admin", SERIAL) == "192.168.5.11"


async def test_native_static_candidate_preserves_foreign_vlan_owner(
    native_store, monkeypatch
):
    from ipaddress import IPv4Address

    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    foreign = {
        "certificate_serial": "other",
        "zone": "admin",
        "reservation_id": "other",
    }
    await native_store.set_durable(
        "vlan_reserved_ip:ip:192.168.5.10", foreign, expire=600
    )
    manager = ip_binding.CertificateIPBindingManager()
    result = await manager._reserve_static_metadata(
        SERIAL,
        "192.168.5.10",
        None,
        "root",
        None,
        IPv4Address("192.168.5.10"),
        IPv4Address("192.168.5.11"),
    )
    assert result == "192.168.5.11"
    assert (
        await native_store.confirm_durable_value(
            "vlan_reserved_ip:ip:192.168.5.10", foreign
        )
        is True
    )
    assert (
        await native_store.confirm_durable_value("static_ip_cert:192.168.5.10", None)
        is True
    )
    allocation = await native_store.get(f"admin_static_ip:{SERIAL}")
    assert allocation["ip_address"] == result
    assert (
        await native_store.confirm_durable_value(
            f"admin_static_ip:{SERIAL}", allocation
        )
        is True
    )


async def test_native_static_retries_own_pending_publication(native_store, monkeypatch):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    data = {"certificate_serial": SERIAL, "ip_address": "192.168.5.10"}
    assert await manager._claim_static_allocation(SERIAL, data) is True
    assert (
        await manager._publish_static_transition(SERIAL, "192.168.5.10", None) is True
    )
    assert await manager._claim_static_allocation(SERIAL, data) is True


async def test_vlan_and_native_static_allocators_share_mutation_lock(
    native_store, monkeypatch, tmp_path
):
    import asyncio
    from ipaddress import IPv4Address

    import api.auth.security_lock as locks
    from api.certificates.network import ip_binding

    monkeypatch.setattr(locks, "_lock_directory", lambda: tmp_path)
    monkeypatch.setattr(vlan_transition, "db", native_store)
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    vlan = vlan_transition.VLANTransitionManager()
    monkeypatch.setattr(
        vlan, "_get_zone_config", lambda zone: vlan_transition.VLAN_CONFIG["admin"]
    )
    native = ip_binding.CertificateIPBindingManager()
    monkeypatch.setattr(
        native,
        "_admin_static_ip_range",
        AsyncMock(
            return_value=(IPv4Address("192.168.5.10"), IPv4Address("192.168.5.11"))
        ),
    )

    monkeypatch.setattr(
        native, "_choose_admin_static_ip", AsyncMock(return_value="192.168.5.10")
    )

    async def finish_reservation(serial, address, *args):
        return address

    monkeypatch.setattr(native, "_finish_static_ip_reservation", finish_reservation)
    started, finish = asyncio.Event(), asyncio.Event()
    publish = native_store.set_durable

    async def delay(key, value, **options):
        if key == "vlan_reserved_ip:ip:192.168.5.10":
            started.set()
            await finish.wait()
        return await publish(key, value, **options)

    monkeypatch.setattr(native_store, "set_durable", delay)
    tasks = []
    try:
        tasks.append(
            asyncio.create_task(
                vlan._reserve_ip("admin", SERIAL, reservation_id="vlan")
            )
        )
        await asyncio.wait_for(started.wait(), 2)
        tasks.append(
            asyncio.create_task(native.reserve_static_ip_for_certificate("other"))
        )
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(asyncio.shield(tasks[1]), 0.05)
        finish.set()
        assert await asyncio.wait_for(asyncio.gather(*tasks), 2) == [
            "192.168.5.10",
            "192.168.5.11",
        ]
    finally:
        finish.set()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def test_native_explicit_address_does_not_relocate_after_collision(
    native_store, monkeypatch
):
    from ipaddress import IPv4Address

    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    foreign = {
        "certificate_serial": "other",
        "zone": "admin",
        "reservation_id": "other",
    }
    await native_store.set_durable("ip_cert_binding:192.168.5.10", foreign, expire=600)
    manager = ip_binding.CertificateIPBindingManager()
    monkeypatch.setattr(
        manager,
        "_admin_static_ip_range",
        AsyncMock(
            return_value=(IPv4Address("192.168.5.10"), IPv4Address("192.168.5.11"))
        ),
    )
    finish = AsyncMock()
    monkeypatch.setattr(manager, "_finish_static_ip_reservation", finish)
    assert (
        await manager.reserve_static_ip_for_certificate(
            SERIAL, preferred_ip="192.168.5.10"
        )
        is None
    )
    finish.assert_not_awaited()
    assert (
        await native_store.confirm_durable_value(
            "ip_cert_binding:192.168.5.10", foreign
        )
        is True
    )
    assert (
        await native_store.confirm_durable_value(f"admin_static_ip:{SERIAL}", None)
        is True
    )


@pytest.mark.parametrize("device_uuid", [None, UUID])
@pytest.mark.parametrize("hours", [0, 1, 2])
async def test_native_binding_publisher_persists_every_identity_copy(
    native_store, monkeypatch, device_uuid, hours
):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    await manager.bind(
        SERIAL,
        "192.168.5.10",
        device_uuid=device_uuid,
        username="root",
        zone="admin",
        duration_hours=hours,
        create_firewall_rule=False,
    )
    keys = [f"cert_ip_binding:{SERIAL}", "ip_cert_binding:192.168.5.10"]
    if device_uuid:
        keys += [
            f"cert_ip_binding:device:{device_uuid}",
            f"cert_device_uuid:{SERIAL}",
            f"device_uuid_cert:{device_uuid}",
        ]
    for key in keys:
        value = await native_store.get(key)
        assert value is not None
        assert await native_store.confirm_durable_value(key, value) is True


@pytest.mark.parametrize(
    "kind",
    [
        "legacy_primary",
        "uuid_primary",
        "cert_alias",
        "uuid_alias",
        "redirect",
        "reverse",
    ],
)
@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("ack", [False, None, 1, "ok", True])
async def test_native_binding_rejects_unconfirmed_identity_publication(
    native_store, monkeypatch, kind, backend, ack
):
    from api.certificates.network import ip_binding
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    device_uuid = None if kind == "legacy_primary" else UUID
    key = {
        "legacy_primary": f"cert_ip_binding:{SERIAL}",
        "uuid_primary": f"cert_ip_binding:device:{UUID}",
        "cert_alias": f"cert_device_uuid:{SERIAL}",
        "uuid_alias": f"device_uuid_cert:{UUID}",
        "redirect": f"cert_ip_binding:{SERIAL}",
        "reverse": "ip_cert_binding:192.168.5.10",
    }[kind]
    store = getattr(native_store, backend)
    write = store.set

    async def selected(candidate, value, **options):
        if candidate == key:
            return ack
        return await write(candidate, value, **options)

    monkeypatch.setattr(store, "set", AsyncMock(side_effect=selected))
    with pytest.raises(NetworkError):
        await ip_binding.CertificateIPBindingManager().bind(
            SERIAL,
            "192.168.5.10",
            device_uuid=device_uuid,
            username="root",
            zone="admin",
            duration_hours=1,
            create_firewall_rule=False,
        )


@pytest.mark.parametrize("device_uuid", [None, UUID])
async def test_native_one_hour_bind_is_accepted_by_confirmed_consumer(
    native_store, monkeypatch, device_uuid
):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    monkeypatch.setattr(vlan_transition, "db", native_store)
    await ip_binding.CertificateIPBindingManager().bind(
        SERIAL,
        "192.168.5.10",
        device_uuid=device_uuid,
        username="root",
        zone="admin",
        duration_hours=1,
        create_firewall_rule=False,
    )
    binding = (
        await vlan_transition.VLANTransitionManager()._confirmed_transition_binding(
            SERIAL, "admin", "root", expected_ip="192.168.5.10"
        )
    )
    assert binding.device_uuid == device_uuid


@pytest.mark.parametrize("device_uuid", [None, UUID])
async def test_native_transition_bind_preserves_permanent_primary(
    native_store, monkeypatch, device_uuid
):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    original = await manager.bind(
        SERIAL,
        "192.168.5.10",
        device_uuid=device_uuid,
        username="root",
        zone="admin",
        duration_hours=0,
        create_firewall_rule=False,
    )
    temporary = await manager.bind(
        SERIAL,
        "192.168.100.9",
        device_uuid=device_uuid,
        username="root",
        zone="admin",
        duration_hours=1,
        create_firewall_rule=False,
    )
    key = (
        f"cert_ip_binding:device:{device_uuid}"
        if device_uuid
        else f"cert_ip_binding:{SERIAL}"
    )
    assert (
        await native_store.confirm_durable_value(key, original.model_dump(mode="json"))
        is True
    )
    assert temporary.ip_address == "192.168.100.9"
    owner = {"certificate_serial": SERIAL, "device_uuid": device_uuid}
    assert (
        await native_store.confirm_durable_value("ip_cert_binding:192.168.100.9", owner)
        is True
    )


@pytest.mark.parametrize("device_uuid", [None, UUID])
@pytest.mark.parametrize("ack", [False, None, 1, "ok"])
async def test_binding_requires_confirmed_previous_primary_retirement(
    native_store, monkeypatch, device_uuid, ack
):
    from datetime import UTC, datetime, timedelta

    from api.certificates.network import ip_binding
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    original, key = await _seed_vlan_authority(native_store, device_uuid=device_uuid)
    original.expires_at = datetime.now(UTC) + timedelta(hours=2)
    snapshot = original.model_dump(mode="json")
    await native_store.set_durable(key, snapshot)
    manager = ip_binding.CertificateIPBindingManager()
    method = "unbind_by_uuid" if device_uuid else "unbind"
    monkeypatch.setattr(manager, method, AsyncMock(return_value=ack))
    with pytest.raises(NetworkError):
        await manager.bind(
            SERIAL,
            "192.168.5.10",
            device_uuid=device_uuid,
            username="root",
            zone="admin",
            create_firewall_rule=False,
        )
    assert await native_store.confirm_durable_value(key, snapshot) is True
    assert (
        await native_store.confirm_durable_value("ip_cert_binding:192.168.5.10", None)
        is True
    )


@pytest.mark.parametrize("device_uuid", [None, UUID])
@pytest.mark.parametrize("ack", [False, None, 1, "ok"])
async def test_binding_requires_confirmed_foreign_owner_retirement(
    native_store, monkeypatch, device_uuid, ack
):
    from api.certificates.network import ip_binding
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    foreign = {
        "certificate_serial": "other",
        "device_uuid": "00000000-0000-4000-8000-000000000002" if device_uuid else None,
    }
    manager = ip_binding.CertificateIPBindingManager()
    await manager.bind(
        "other",
        "192.168.5.10",
        device_uuid=foreign["device_uuid"],
        create_firewall_rule=False,
    )
    method = "unbind_by_uuid" if device_uuid else "unbind"
    monkeypatch.setattr(manager, method, AsyncMock(return_value=ack))
    with pytest.raises(NetworkError):
        await manager.bind(
            SERIAL,
            "192.168.5.10",
            device_uuid=device_uuid,
            username="root",
            zone="admin",
            create_firewall_rule=False,
        )
    getattr(manager, method).assert_awaited_once()
    assert (
        await native_store.confirm_durable_value(
            "ip_cert_binding:192.168.5.10", foreign
        )
        is True
    )


async def test_binding_certificate_serial_cannot_select_device_namespace(
    native_store, monkeypatch
):
    from datetime import UTC, datetime, timedelta

    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    victim = ip_binding.CertificateIPBinding(
        certificate_serial="other",
        device_uuid=UUID,
        ip_address="192.168.5.20",
        username="other",
        zone="admin",
        expires_at=datetime.now(UTC) + timedelta(hours=2),
    )
    key = f"cert_ip_binding:device:{UUID}"
    snapshot = victim.model_dump(mode="json")
    await native_store.set_durable(key, snapshot)
    result = await ip_binding.CertificateIPBindingManager().bind(
        UUID,
        "192.168.5.10",
        username="root",
        zone="admin",
        duration_hours=1,
        create_firewall_rule=False,
    )
    assert result.certificate_serial == UUID and result.device_uuid is None
    assert await native_store.confirm_durable_value(key, snapshot) is True
    assert (
        await native_store.confirm_durable_value(
            f"cert_ip_binding:{UUID}", result.model_dump(mode="json")
        )
        is True
    )


@pytest.mark.parametrize("device_uuid", [None, UUID])
@pytest.mark.parametrize("operation", ["mark_2fa_verified", "reset_2fa_verified"])
@pytest.mark.parametrize("hours", [0, 1])
async def test_second_factor_update_confirms_both_primary_copies(
    native_store, monkeypatch, device_uuid, operation, hours
):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    await manager.bind(
        SERIAL,
        "192.168.5.10",
        device_uuid=device_uuid,
        duration_hours=hours,
        create_firewall_rule=False,
    )
    if operation == "reset_2fa_verified":
        assert await manager.mark_2fa_verified(SERIAL) is True
    assert await getattr(manager, operation)(SERIAL) is True
    primary = (
        f"cert_ip_binding:device:{UUID}" if device_uuid else f"cert_ip_binding:{SERIAL}"
    )
    value = await native_store.get(primary)
    assert value["two_fa_verified"] is (operation == "mark_2fa_verified")
    assert await native_store.confirm_durable_value(primary, value) is True


@pytest.mark.parametrize("device_uuid", [None, UUID])
@pytest.mark.parametrize("operation", ["mark_2fa_verified", "reset_2fa_verified"])
@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("ack", [False, None, 1, "ok", True])
async def test_second_factor_update_refuses_unconfirmed_publication(
    native_store, monkeypatch, device_uuid, operation, backend, ack
):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    await manager.bind(
        SERIAL,
        "192.168.5.10",
        device_uuid=device_uuid,
        create_firewall_rule=False,
    )
    if operation == "reset_2fa_verified":
        assert await manager.mark_2fa_verified(SERIAL) is True
    monkeypatch.setattr(
        getattr(native_store, backend), "set", AsyncMock(return_value=ack)
    )
    assert await getattr(manager, operation)(SERIAL) is False


@pytest.mark.parametrize("device_uuid", [None, UUID])
@pytest.mark.parametrize("operation", ["mark_2fa_verified", "reset_2fa_verified"])
async def test_second_factor_update_cannot_resurrect_expired_primary(
    native_store, monkeypatch, device_uuid, operation
):
    from datetime import UTC, datetime, timedelta

    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    binding = await manager.bind(
        SERIAL,
        "192.168.5.10",
        device_uuid=device_uuid,
        create_firewall_rule=False,
    )
    binding.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    primary = (
        f"cert_ip_binding:device:{UUID}" if device_uuid else f"cert_ip_binding:{SERIAL}"
    )
    snapshot = binding.model_dump(mode="json")
    assert await native_store.set_durable(primary, snapshot) is True
    assert await getattr(manager, operation)(SERIAL) is False
    assert await native_store.confirm_durable_value(primary, snapshot) is True


@pytest.mark.parametrize("device_uuid", [None, UUID])
@pytest.mark.parametrize("operation", ["mark_2fa_verified", "reset_2fa_verified"])
async def test_second_factor_update_preserves_subminute_expiry(
    native_store, monkeypatch, device_uuid, operation
):
    from datetime import UTC, datetime, timedelta

    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    binding = await manager.bind(
        SERIAL,
        "192.168.5.10",
        device_uuid=device_uuid,
        create_firewall_rule=False,
    )
    binding.expires_at = datetime.now(UTC) + timedelta(seconds=30)
    primary = (
        f"cert_ip_binding:device:{UUID}" if device_uuid else f"cert_ip_binding:{SERIAL}"
    )
    snapshot = binding.model_dump(mode="json")
    assert await native_store.set_durable(primary, snapshot) is True
    assert await getattr(manager, operation)(SERIAL) is True
    current = await native_store.get(primary)
    assert current["expires_at"] == snapshot["expires_at"]
    assert await native_store.confirm_durable_value(primary, current) is True
    redis_call = native_store.redis_backend.set.call_args
    assert 0 < redis_call.kwargs["expire"] <= 30


@pytest.mark.parametrize("device_uuid", [None, UUID])
@pytest.mark.parametrize(
    "fault", [None, "redis_backend", "file_backend", "missing", "expired"]
)
async def test_passkey_route_observes_native_second_factor_publication(
    native_store, monkeypatch, device_uuid, fault
):
    from fastapi.responses import JSONResponse
    from starlette.requests import Request

    from api.auth import webauthn
    from api.certificates.network import ip_binding
    from api.core.database_keys import DatabaseKeys
    from api.registration.certificate import verification_routes as routes
    from api.registration.certificate._helpers import token_utils
    from api.registration.certificate.schemas import CertificatePasskeyVerifyRequest

    account_uuid = "00000000-0000-4000-8000-000000000009"
    await native_store.set_durable(
        DatabaseKeys.username_index_key("root"), account_uuid
    )
    await native_store.set_durable(
        DatabaseKeys.user_key_by_uuid(account_uuid),
        {
            "uuid": account_uuid,
            "username": "root",
            "full_name": "Root",
            "email": "root@example.com",
            "hashed_password": "x",
            "roles": ["admin"],
            "is_active": True,
        },
    )
    monkeypatch.setattr(token_utils, "db", native_store)
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    binding = await manager.bind(
        SERIAL,
        "192.168.5.10",
        device_uuid=device_uuid,
        username="root",
        zone="admin",
        duration_hours=1,
        create_firewall_rule=False,
    )
    key = (
        f"cert_ip_binding:device:{UUID}" if device_uuid else f"cert_ip_binding:{SERIAL}"
    )
    if fault == "missing":
        assert await native_store.delete_durable(key) is True
    elif fault == "expired":
        from datetime import UTC, datetime, timedelta

        binding.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        assert (
            await native_store.set_durable(key, binding.model_dump(mode="json")) is True
        )
    monkeypatch.setattr(ip_binding, "cert_ip_binding_manager", manager)
    bind = AsyncMock(wraps=manager.bind)
    monkeypatch.setattr(manager, "bind", bind)
    partial = "p" * 40
    partial_key = f"cert_partial_auth:{partial}"
    await native_store.set(
        partial_key,
        {
            "certificate_serial": SERIAL,
            "two_fa_method": "passkey",
            "username": "root",
            "roles": ["admin"],
        },
        expire=300,
    )
    monkeypatch.setattr(routes, "db", native_store)
    monkeypatch.setattr(
        webauthn,
        "webauthn_manager",
        SimpleNamespace(
            verify_authentication_enhanced=AsyncMock(
                return_value={
                    "success": True,
                    "user": SimpleNamespace(username="root"),
                }
            ),
        ),
    )
    monkeypatch.setattr("api.core.config.is_setup_ap_ip", lambda ip: False)
    monkeypatch.setattr(routes, "handle_vlan_transition", AsyncMock(return_value=None))
    monkeypatch.setattr(
        routes, "audit_logger", SimpleNamespace(log_security_event=AsyncMock())
    )
    mint = AsyncMock(
        return_value=(
            JSONResponse({"success": True}),
            SimpleNamespace(access_token="access", refresh_token="refresh"),
        )
    )
    monkeypatch.setattr(routes, "create_2fa_complete_response", mint)
    if fault in ("redis_backend", "file_backend"):
        monkeypatch.setattr(
            getattr(native_store, fault), "set", AsyncMock(return_value=True)
        )
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/registration/certificate/verify-passkey",
            "headers": [],
            "client": ("192.168.5.10", 12345),
            "scheme": "https",
        }
    )
    body = CertificatePasskeyVerifyRequest(
        device_uuid=SERIAL,
        partial_token=partial,
        credential={"id": "c", "rawId": "c", "type": "public-key", "response": {}},
    )
    response = await routes.verify_certificate_passkey(request, body)
    bind.assert_not_awaited()
    if fault:
        assert response.status_code == 503
        assert response.headers["retry-after"]
        mint.assert_not_awaited()
        assert await native_store.get(partial_key) is not None
        assert "set-cookie" not in response.headers
    else:
        assert response.status_code == 200
        mint.assert_awaited_once()
        assert mint.await_args.kwargs["cert_serial"] == SERIAL
        key = (
            f"cert_ip_binding:device:{UUID}"
            if device_uuid
            else f"cert_ip_binding:{SERIAL}"
        )
        value = await native_store.get(key)
        assert value["two_fa_verified"] is True
        assert await native_store.confirm_durable_value(key, value) is True
        assert await native_store.get(partial_key) is None
        assert "set-cookie" in response.headers


@pytest.mark.parametrize("device_uuid", [None, UUID])
@pytest.mark.parametrize("stage", [None, "bind_redis", "bind_file", "mark_file"])
async def test_pin_route_requires_native_publication_confirmation(
    native_store, monkeypatch, device_uuid, stage
):
    from fastapi.responses import JSONResponse
    from starlette.requests import Request

    from api.auth.services import admin_alerts
    from api.auth.services.pin_validator import PINValidationResult
    from api.certificates.network import ip_binding, rebind_cleanup
    from api.core.database_keys import DatabaseKeys
    from api.registration.certificate import verification_routes as routes
    from api.registration.certificate._helpers import token_utils
    from api.registration.certificate.schemas import CertificatePinVerifyRequest

    account_uuid = "00000000-0000-4000-8000-000000000009"
    await native_store.set_durable(
        DatabaseKeys.username_index_key("root"), account_uuid
    )
    await native_store.set_durable(
        DatabaseKeys.user_key_by_uuid(account_uuid),
        {
            "uuid": account_uuid,
            "username": "root",
            "full_name": "Root",
            "email": "root@example.com",
            "hashed_password": "x",
            "roles": ["admin"],
        },
    )
    monkeypatch.setattr(token_utils, "db", native_store)
    monkeypatch.setattr(routes, "db", native_store)
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    await manager.bind(
        SERIAL,
        "192.168.5.8",
        username="root",
        zone="admin",
        device_uuid=device_uuid,
        duration_hours=0,
        create_firewall_rule=False,
    )
    monkeypatch.setattr(ip_binding, "cert_ip_binding_manager", manager)
    monkeypatch.setattr("api.certificates.mtls_mode.mtls_active", lambda: False)
    monkeypatch.setattr(
        routes,
        "pin_validator",
        SimpleNamespace(
            validate_certificate_pin=AsyncMock(
                return_value=PINValidationResult(is_valid=True, username="root")
            ),
        ),
    )
    monkeypatch.setattr(
        routes,
        "_PIN_RATE_LIMITER",
        SimpleNamespace(
            check_auth_rate_limit=AsyncMock(return_value=(True, {})),
            record_auth_failure=AsyncMock(),
            record_auth_success=AsyncMock(),
        ),
    )
    purge = AsyncMock(return_value={})
    monkeypatch.setattr(rebind_cleanup, "purge_stale_certificate_artifacts", purge)
    monkeypatch.setattr(
        routes, "audit_logger", SimpleNamespace(log_security_event=AsyncMock())
    )
    monkeypatch.setattr(admin_alerts, "announce_admin_sign_in", AsyncMock())
    monkeypatch.setattr(
        routes,
        "build_admin_migration_descriptor",
        AsyncMock(return_value={"pending": True}),
    )
    mint = AsyncMock(
        return_value=(
            JSONResponse({"success": True}),
            SimpleNamespace(
                access_token="access",
                refresh_token="refresh",
            ),
        )
    )
    monkeypatch.setattr(routes, "create_2fa_complete_response", mint)
    identifier = device_uuid or SERIAL
    partial = "p" * 40
    partial_key = f"cert_partial_auth:{partial}"
    await native_store.set(
        partial_key,
        {
            "certificate_serial": identifier,
            "username": "root",
            "roles": ["admin"],
        },
        expire=300,
    )
    primary = (
        f"cert_ip_binding:device:{UUID}" if device_uuid else f"cert_ip_binding:{SERIAL}"
    )
    if stage:
        backend = (
            native_store.redis_backend
            if stage == "bind_redis"
            else native_store.file_backend
        )
        write = backend.set
        target = primary if stage == "mark_file" else "ip_cert_binding:192.168.5.20"

        async def no_write(key, value, **options):
            if key == target:
                return True
            return await write(key, value, **options)

        monkeypatch.setattr(backend, "set", AsyncMock(side_effect=no_write))
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/registration/certificate/verify-pin",
            "headers": [],
            "client": ("192.168.5.20", 12345),
            "scheme": "https",
        }
    )
    response = await routes.verify_certificate_pin(
        request,
        CertificatePinVerifyRequest(
            device_uuid=identifier,
            cert_pin="1234",
            partial_token=partial,
        ),
    )
    if stage:
        assert response.status_code == 503
        mint.assert_not_awaited()
        purge.assert_not_awaited()
        assert await native_store.get(partial_key) is not None
        assert "set-cookie" not in response.headers
    else:
        assert response.status_code == 200
        assert mint.await_args.kwargs["cert_serial"] == SERIAL
        purge.assert_awaited_once()
        row = await native_store.get(primary)
        assert row["two_fa_verified"] is True
        assert row["ip_address"] == "192.168.5.8"
        assert await native_store.confirm_durable_value(primary, row) is True
        reverse = await native_store.get("ip_cert_binding:192.168.5.20")
        assert (
            await native_store.confirm_durable_value(
                "ip_cert_binding:192.168.5.20", reverse
            )
            is True
        )
        assert await native_store.get(partial_key) is None
        assert "set-cookie" in response.headers


@pytest.mark.parametrize("device_uuid", [None, UUID])
@pytest.mark.parametrize("already_here", [False, True])
async def test_pin_cannot_mark_or_replace_another_account_primary(
    native_store, monkeypatch, device_uuid, already_here
):
    from api.certificates.network import ip_binding, rebind_cleanup
    from api.core.exceptions import NetworkError
    from api.registration.certificate import verification_routes as routes

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    binding = await manager.bind(
        SERIAL,
        "192.168.5.20" if already_here else "192.168.5.8",
        username="other",
        device_uuid=device_uuid,
        zone="admin",
        create_firewall_rule=False,
    )
    primary = (
        f"cert_ip_binding:device:{UUID}" if device_uuid else f"cert_ip_binding:{SERIAL}"
    )
    snapshot = binding.model_dump(mode="json")
    purge = AsyncMock()
    monkeypatch.setattr(rebind_cleanup, "purge_stale_certificate_artifacts", purge)
    with pytest.raises(NetworkError):
        await routes._ensure_binding_for_caller(
            manager, device_uuid or SERIAL, "192.168.5.20", "root"
        )
    assert await native_store.confirm_durable_value(primary, snapshot) is True
    purge.assert_not_awaited()


@pytest.mark.parametrize("device_uuid", [None, UUID])
@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
@pytest.mark.parametrize(
    "field",
    [
        "username",
        "user_uuid",
        "certificate_serial",
        "device_uuid",
        "ip_address",
        "zone",
    ],
)
async def test_owned_binding_rejects_divergent_primary_authority(
    native_store, monkeypatch, device_uuid, backend, field
):
    from api.certificates.network import ip_binding
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    owner = "00000000-0000-4000-8000-000000000009"
    binding = await manager.bind(
        SERIAL,
        "192.168.5.8",
        username="root",
        user_uuid=owner,
        device_uuid=device_uuid,
        zone="admin",
        duration_hours=0,
        create_firewall_rule=False,
    )
    key = (
        f"cert_ip_binding:device:{UUID}" if device_uuid else f"cert_ip_binding:{SERIAL}"
    )
    row = binding.model_dump(mode="json")
    row[field] = {
        "username": "other",
        "user_uuid": "other-account",
        "certificate_serial": "other",
        "device_uuid": "other-device",
        "ip_address": "192.168.5.99",
        "zone": "isolated",
    }[field]
    await getattr(native_store, backend).set(key, row)
    snapshots = [
        await store.get(key)
        for store in (native_store.redis_backend, native_store.file_backend)
    ]
    with pytest.raises(NetworkError):
        await manager.get_owned_binding(
            device_uuid or SERIAL, username="root", user_uuid=owner
        )
    assert [
        await store.get(key)
        for store in (native_store.redis_backend, native_store.file_backend)
    ] == snapshots


@pytest.mark.parametrize("backend", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("alias", ["redirect", "cert_to_uuid", "uuid_to_cert"])
async def test_owned_binding_rejects_divergent_device_alias(
    native_store, monkeypatch, backend, alias
):
    from api.certificates.network import ip_binding
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    await manager.bind(
        SERIAL,
        "192.168.5.8",
        username="root",
        device_uuid=UUID,
        zone="admin",
        duration_hours=0,
        create_firewall_rule=False,
    )
    key = {
        "redirect": f"cert_ip_binding:{SERIAL}",
        "cert_to_uuid": f"cert_device_uuid:{SERIAL}",
        "uuid_to_cert": f"device_uuid_cert:{UUID}",
    }[alias]
    value = (
        {"certificate_serial": "other"}
        if alias == "uuid_to_cert"
        else {"device_uuid": "other-device"}
    )
    await getattr(native_store, backend).set(key, value)
    with pytest.raises(NetworkError):
        await manager.get_owned_binding(UUID, identifier_type="uuid", username="root")


@pytest.mark.parametrize("device_uuid", [None, UUID])
@pytest.mark.parametrize("tagged", [False, True])
async def test_owned_binding_accepts_activity_snapshot_drift(
    native_store, monkeypatch, device_uuid, tagged
):
    from datetime import UTC, datetime, timedelta

    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    owner = "00000000-0000-4000-8000-000000000009"
    binding = await manager.bind(
        SERIAL,
        "192.168.5.8",
        username="root",
        user_uuid=owner if tagged else None,
        device_uuid=device_uuid,
        zone="admin",
        create_firewall_rule=False,
    )
    key = (
        f"cert_ip_binding:device:{UUID}" if device_uuid else f"cert_ip_binding:{SERIAL}"
    )
    row = binding.model_dump(mode="json")
    row["last_activity"] = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    row["expires_at"] = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    await native_store.file_backend.set(key, row)
    result = await manager.get_owned_binding(
        device_uuid or SERIAL, username="root", user_uuid=owner
    )
    assert result.model_dump(mode="json") == binding.model_dump(mode="json")
    assert await native_store.file_backend.get(key) == row


@pytest.mark.parametrize("device_uuid", [None, UUID])
async def test_owned_binding_rejects_recreated_account_uuid(
    native_store, monkeypatch, device_uuid
):
    from api.certificates.network import ip_binding
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    await manager.bind(
        SERIAL,
        "192.168.5.8",
        username="root",
        user_uuid="old-account",
        device_uuid=device_uuid,
        zone="admin",
        create_firewall_rule=False,
    )
    with pytest.raises(NetworkError):
        await manager.get_owned_binding(
            device_uuid or SERIAL, username="root", user_uuid="new-account"
        )


async def test_missing_primary_alias_cannot_select_foreign_device(
    native_store, monkeypatch
):
    from api.certificates.network import ip_binding
    from api.core.exceptions import NetworkError
    from api.registration.certificate import verification_routes as routes

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    foreign = await manager.bind(
        "FOREIGN",
        "192.168.5.8",
        username="other",
        device_uuid=UUID,
        zone="admin",
        create_firewall_rule=False,
    )
    await native_store.set_durable(f"cert_device_uuid:{SERIAL}", {"device_uuid": UUID})
    with pytest.raises(NetworkError):
        await routes._ensure_binding_for_caller(manager, SERIAL, "192.168.5.20", "root")
    assert (
        await native_store.confirm_durable_value(
            f"cert_ip_binding:device:{UUID}", foreign.model_dump(mode="json")
        )
        is True
    )


async def test_owned_mark_uses_confirmed_snapshot_without_second_cached_read(
    native_store, monkeypatch
):
    from api.certificates.network import ip_binding

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    binding = await manager.bind(
        SERIAL,
        "192.168.5.8",
        username="root",
        user_uuid="account",
        zone="admin",
        create_firewall_rule=False,
    )
    cached = AsyncMock(
        side_effect=[binding, binding.model_copy(update={"username": "other"})]
    )
    monkeypatch.setattr(manager, "get_binding", cached)
    assert (
        await manager.mark_2fa_verified(
            SERIAL, expected_username="root", expected_user_uuid="account"
        )
        is True
    )
    assert cached.await_count == 1
    row = await native_store.get(f"cert_ip_binding:{SERIAL}")
    assert row["username"] == "root" and row["two_fa_verified"] is True
    assert (
        await native_store.confirm_durable_value(f"cert_ip_binding:{SERIAL}", row)
        is True
    )


async def test_owned_binding_reads_native_encrypted_primary(
    native_store, monkeypatch, tmp_path
):
    from api.certificates.network import ip_binding
    from api.infrastructure.persistence.encrypted_file_backend import (
        EncryptedFileBackend,
    )

    native_store.file_backend = EncryptedFileBackend(data_dir=tmp_path)
    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    binding = await manager.bind(
        SERIAL,
        "192.168.5.8",
        username="root",
        user_uuid="account",
        zone="admin",
        create_firewall_rule=False,
    )
    owned = await manager.get_owned_binding(
        SERIAL, username="root", user_uuid="account"
    )
    assert owned.model_dump(mode="json") == binding.model_dump(mode="json")
    assert (
        await manager.mark_2fa_verified(
            SERIAL, expected_username="root", expected_user_uuid="account"
        )
        is True
    )
    row = await native_store.file_backend.get(f"cert_ip_binding:{SERIAL}")
    assert row["username"] == "root" and row["two_fa_verified"] is True


@pytest.mark.parametrize("operation", ["passkey", "install_cert", "install_device"])
async def test_certificate_completions_cannot_mutate_foreign_primary(
    native_store, monkeypatch, operation
):
    from api.auth.models import User
    from api.certificates.network import ip_binding
    from api.registration.certificate import verification_routes as routes
    from api.registration.certificate.schemas import VerifyInstallationRequest

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    binding = await manager.bind(
        SERIAL,
        "192.168.5.8",
        username="other",
        user_uuid="other-account",
        device_uuid=UUID,
        zone="admin",
        create_firewall_rule=False,
    )
    monkeypatch.setattr(ip_binding, "cert_ip_binding_manager", manager)
    account = User(
        username="root",
        uuid="root-account",
        full_name="Root",
        email="root@example.com",
        hashed_password="x",
        roles=["admin"],
    )
    try:
        if operation == "passkey":
            from api.core.exceptions import NetworkError

            with pytest.raises(NetworkError):
                await routes._confirm_passkey_binding_owner(manager, SERIAL, account)
        else:
            body = VerifyInstallationRequest(
                device_uuid=UUID, verification_token="v" * 40, challenge="c" * 32
            )
            response = await routes._create_installation_binding(
                {
                    "cert_serial": SERIAL if operation == "install_cert" else "NEW",
                    "username": "root",
                    "context": "first_boot_setup",
                },
                body,
                "192.168.5.20",
                account,
            )
            assert response.status_code == 503
    finally:
        assert (
            await native_store.confirm_durable_value(
                f"cert_ip_binding:device:{UUID}", binding.model_dump(mode="json")
            )
            is True
        )


async def test_pin_keeps_legacy_namespace_when_ephemeral_alias_points_elsewhere(
    native_store, monkeypatch
):
    from api.certificates.network import ip_binding, rebind_cleanup
    from api.registration.certificate import verification_routes as routes

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    manager = ip_binding.CertificateIPBindingManager()
    foreign = await manager.bind(
        "FOREIGN",
        "192.168.5.99",
        username="other",
        user_uuid="other-account",
        device_uuid=UUID,
        zone="admin",
        duration_hours=0,
        create_firewall_rule=False,
    )
    await manager.bind(
        SERIAL,
        "192.168.5.8",
        username="root",
        user_uuid="root-account",
        zone="admin",
        duration_hours=0,
        create_firewall_rule=False,
    )
    native_store._ephemeral_cache.set(
        f"cert_device_uuid:{SERIAL}", {"device_uuid": UUID}, expire=600
    )
    monkeypatch.setattr(
        rebind_cleanup, "purge_stale_certificate_artifacts", AsyncMock()
    )
    result = await routes._ensure_binding_for_caller(
        manager,
        SERIAL,
        "192.168.5.20",
        "root",
        user_uuid="root-account",
    )
    assert result == (True, SERIAL, None)
    assert (
        await native_store.confirm_durable_value(
            f"cert_ip_binding:device:{UUID}", foreign.model_dump(mode="json")
        )
        is True
    )


@pytest.mark.parametrize("account_uuid", [None, "account-1"])
@pytest.mark.parametrize("defect", [None, "redis-owner", "file-owner", "old-account"])
async def test_passkey_refresh_confirms_native_primary_owner(
    native_store, monkeypatch, account_uuid, defect
):
    from api.auth.services import passkey_binding
    from api.certificates.network import ip_binding
    from api.core import database
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    monkeypatch.setattr(database, "db", native_store)

    kernel = AsyncMock(return_value=True)
    monkeypatch.setattr(passkey_binding, "_confirm_live_grant_rules", kernel)
    manager = ip_binding.CertificateIPBindingManager()
    binding = await manager.bind(
        SERIAL,
        "192.168.5.8",
        username="root",
        user_uuid=account_uuid,
        device_uuid=SERIAL,
        zone="admin",
        create_firewall_rule=False,
    )
    binding.firewall_rule_id = "forward"
    key = f"cert_ip_binding:device:{SERIAL}"
    await native_store.set_durable(key, binding.model_dump(mode="json"))
    await native_store.set_durable(
        f"cert_pin:{SERIAL}",
        {"username": "root", "two_fa_method": "passkey", "status": "active"},
    )
    await native_store.set_durable(
        f"firewall_cert_rules:{SERIAL}", ["forward", "admin"]
    )
    if defect in {"redis-owner", "file-owner"}:
        backend = (
            native_store.redis_backend
            if defect == "redis-owner"
            else native_store.file_backend
        )
        row = binding.model_dump(mode="json")
        row["username"] = "other"
        await backend.set(key, row)
    before = await native_store.read_durable_records(key)
    expected_uuid = "new-account" if defect == "old-account" else account_uuid
    if defect == "old-account" and account_uuid is None:
        expected_uuid = None
    denied = defect in {"redis-owner", "file-owner"} or (
        defect == "old-account" and account_uuid is not None
    )
    if denied:
        with pytest.raises(NetworkError):
            await passkey_binding.refresh_current_grant(
                manager, SERIAL, "root", "192.168.5.8", user_uuid=expected_uuid
            )
        assert await native_store.read_durable_records(key) == before
        kernel.assert_not_awaited()
    else:
        assert (
            await passkey_binding.refresh_current_grant(
                manager, SERIAL, "root", "192.168.5.8", user_uuid=expected_uuid
            )
            is True
        )
        copies = await native_store.read_durable_records(key)
        assert copies[0] == copies[1]
        assert copies[0]["two_fa_verified"] is True
        assert copies[0]["expires_at"] == before[0]["expires_at"]
        kernel.assert_awaited_once()


@pytest.mark.parametrize("tagged", [False, True])
@pytest.mark.parametrize(
    "collision", ["device-other-user", "device-other-cert", "cert-other-device"]
)
async def test_new_passkey_publication_preserves_foreign_namespace(
    native_store, monkeypatch, tagged, collision
):
    from copy import deepcopy

    from api.auth import endpoints
    from api.certificates.network import ip_binding
    from api.core import database

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    monkeypatch.setattr(database, "db", native_store)
    manager = ip_binding.CertificateIPBindingManager()
    await manager.bind(
        SERIAL if collision == "cert-other-device" else "FOREIGN",
        "192.168.5.8",
        device_uuid=UUID if collision == "cert-other-device" else SERIAL,
        username="other" if collision == "device-other-user" else "alice",
        user_uuid="account" if tagged else None,
        zone="admin",
        create_firewall_rule=False,
    )
    firewall = AsyncMock(return_value="forward")
    monkeypatch.setattr(manager, "_create_firewall_rule", firewall)
    before = [
        deepcopy(backend.store)
        for backend in (native_store.redis_backend, native_store.file_backend)
    ]
    out = {"cert_serial": SERIAL}
    await endpoints._publish_current_passkey_grant(
        SimpleNamespace(username="alice", uuid="account"),
        manager,
        SERIAL,
        "192.168.5.20",
        out,
    )
    firewall.assert_not_awaited()
    assert [
        backend.store
        for backend in (native_store.redis_backend, native_store.file_backend)
    ] == before
    assert out == {}


@pytest.mark.parametrize("backend_name", ["redis_backend", "file_backend"])
async def test_new_passkey_publication_preserves_orphan_reverse_alias(
    native_store, monkeypatch, backend_name
):
    from api.auth import endpoints
    from api.certificates.network import ip_binding
    from api.core import database

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    monkeypatch.setattr(database, "db", native_store)
    manager = ip_binding.CertificateIPBindingManager()
    alias_key = f"device_uuid_cert:{SERIAL}"
    backend = getattr(native_store, backend_name)
    await backend.set(alias_key, {"certificate_serial": "FOREIGN"})
    firewall = AsyncMock(return_value="forward")
    monkeypatch.setattr(manager, "_create_firewall_rule", firewall)
    out = {"cert_serial": SERIAL}
    await endpoints._publish_current_passkey_grant(
        SimpleNamespace(username="alice", uuid="account"),
        manager,
        SERIAL,
        "192.168.5.20",
        out,
    )
    firewall.assert_not_awaited()
    assert await backend.get(alias_key) == {"certificate_serial": "FOREIGN"}
    assert out == {}


async def test_passkey_preflight_and_new_publication_hold_ips(
    native_store, monkeypatch
):
    import asyncio

    from api.auth import endpoints
    from api.auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock
    from api.certificates.network import ip_binding
    from api.core import database

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    monkeypatch.setattr(database, "db", native_store)
    manager = ip_binding.CertificateIPBindingManager()
    monkeypatch.setattr(
        manager, "_create_firewall_rule", AsyncMock(return_value="forward")
    )
    original = manager.bind
    entered, release, competing = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def publish(**kwargs):
        entered.set()
        await release.wait()
        return await original(**kwargs)

    async def competitor():
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            copies = await native_store.read_durable_records(
                f"cert_ip_binding:device:{SERIAL}"
            )
            assert copies[0] == copies[1] and copies[0]["username"] == "alice"
            competing.set()

    monkeypatch.setattr(manager, "bind", publish)
    out = {"cert_serial": SERIAL}
    publishing = asyncio.create_task(
        endpoints._publish_current_passkey_grant(
            SimpleNamespace(username="alice", uuid="account"),
            manager,
            SERIAL,
            "192.168.5.20",
            out,
        )
    )
    await asyncio.wait_for(entered.wait(), 2)
    waiting = asyncio.create_task(competitor())
    try:
        await asyncio.sleep(0.03)
        assert not competing.is_set()
    finally:
        release.set()
        await asyncio.wait_for(asyncio.gather(publishing, waiting), 2)
    assert competing.is_set()
    assert out == {"cert_serial": SERIAL}


@pytest.mark.parametrize("backend_name", ["redis_backend", "file_backend"])
@pytest.mark.parametrize("selector", ["uuid", "auto"])
async def test_missing_owned_binding_requires_reverse_alias_absence(
    native_store, monkeypatch, backend_name, selector
):
    from api.certificates.network import ip_binding
    from api.core.exceptions import NetworkError

    monkeypatch.setattr(ip_binding, "_get_db", lambda: native_store)
    alias = f"device_uuid_cert:{SERIAL}"
    backend = getattr(native_store, backend_name)
    await backend.set(alias, {"certificate_serial": "FOREIGN"})
    manager = ip_binding.CertificateIPBindingManager()
    with pytest.raises(NetworkError):
        await manager.get_owned_binding(
            SERIAL, identifier_type=selector, username="alice", user_uuid="account"
        )
    assert await backend.get(alias) == {"certificate_serial": "FOREIGN"}
