import asyncio
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from fnmatch import fnmatch
from unittest.mock import AsyncMock

import pytest

from api.core.db_utils.bytes_json import sync_values_equal
from api.core.exceptions import NetworkError
from api.network import firewall as fwmod
from api.network.firewall import FirewallChain, FirewallManager

SERIAL = "ABCDEF0123456789FFFF"
JOURNALS = "firewall_cert_grant:"


class JournalDb:
    def __init__(self):
        self.live = {}
        self.disk = {}
        self.failed_deletes = set()

    async def get(self, key):
        return deepcopy(self.live.get(key))

    async def set(self, key, value, **_kwargs):
        self.live[key] = deepcopy(value)
        self.disk[key] = deepcopy(value)
        return True

    async def set_durable(self, key, value, expire=None):
        return await self.set(key, value, expire=expire)

    async def confirm_durable_candidates(self, key, candidates):
        return all(
            any(
                (candidate is None and key not in store)
                or (
                    candidate is not None
                    and key in store
                    and sync_values_equal(store[key], candidate)
                )
                for candidate in candidates
            )
            for store in (self.live, self.disk)
        )

    async def confirm_durable_value(self, key, value):
        return all(
            (
                key not in store
                if value is None
                else key in store and sync_values_equal(store[key], value)
            )
            for store in (self.live, self.disk)
        )

    async def delete(self, key):
        self.live.pop(key, None)
        self.disk.pop(key, None)
        return True

    async def delete_durable(self, key):
        if key in self.failed_deletes:
            return False
        return await self.delete(key)

    async def delete_matching_durable(self, key, expected):
        if expected is None:
            raise ValueError("Expected value must not be None")
        if key in self.failed_deletes:
            return False
        for store in (self.live, self.disk):
            if key in store and not sync_values_equal(store[key], expected):
                return False
            store.pop(key, None)
        return True

    async def keys(self, pattern="*", **_kwargs):
        return [key for key in self.live if fnmatch(key, pattern)]

    async def scan(self, cursor=0, match="*", count=200):
        keys = sorted(k for k in self.live if fnmatch(k, match))
        end = cursor + count
        return (end if end < len(keys) else 0), keys[cursor:end]


@pytest.fixture
def env(monkeypatch):
    database = JournalDb()
    monkeypatch.setattr(fwmod, "db", database)
    monkeypatch.setattr(FirewallManager, "enabled", property(lambda self: True))

    monkeypatch.setattr(fwmod.audit_logger, "log_security_event", AsyncMock())
    manager = FirewallManager()
    manager.zones = {"admin": object()}
    monkeypatch.setattr(manager, "_apply_rule", AsyncMock(return_value=True))
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=True))
    return manager, database


async def create_grant(manager):
    return await manager.add_certificate_rule(SERIAL, "192.168.1.5", zone="admin")


@pytest.mark.asyncio
async def test_pending_journal_is_confirmed_before_first_effect(env, monkeypatch):
    manager, database = env

    async def apply(rule):
        key = JOURNALS + rule.rule_id.rsplit("_", 1)[-1]
        journal = await database.get(key)
        assert journal is not None
        assert journal["state"] == "pending"
        assert len(journal["rules"]) == 2
        assert await database.confirm_durable_value(key, journal)
        return True

    monkeypatch.setattr(manager, "_apply_rule", apply)
    rule_id = await create_grant(manager)
    key = JOURNALS + rule_id.rsplit("_", 1)[-1]
    assert database.live[key]["state"] == "active"
    assert await database.confirm_durable_value(key, database.live[key])


@pytest.mark.asyncio
async def test_failed_compensation_is_cleaned_without_replay(env, monkeypatch):
    manager, database = env
    monkeypatch.setattr(manager, "_apply_rule", AsyncMock(side_effect=[True, False]))
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
    with pytest.raises(NetworkError):
        await create_grant(manager)
    assert any(k.startswith(JOURNALS) for k in database.live)
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=True))
    assert await manager._replay_persisted_rules() == 0
    apply.assert_not_awaited()
    assert not any(k.startswith((JOURNALS, "firewall_rule:")) for k in database.live)


@pytest.mark.asyncio
async def test_crash_after_kernel_effect_before_rule_record_is_recoverable(
    env, monkeypatch
):
    manager, database = env
    installed = set()

    class PowerLoss(BaseException):
        pass

    async def apply(rule):
        installed.add(rule.rule_id)
        raise PowerLoss

    async def remove(rule):
        installed.discard(rule.rule_id)
        return True

    monkeypatch.setattr(manager, "_apply_rule", apply)
    with pytest.raises(PowerLoss):
        await create_grant(manager)
    assert installed
    assert not any(k.startswith("firewall_rule:") for k in database.live)
    monkeypatch.setattr(manager, "_remove_rule", remove)
    apply_after_restart = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply_after_restart)
    assert await manager._replay_persisted_rules() == 0
    assert not installed
    apply_after_restart.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault",
    [
        "missing_live",
        "missing_disk",
        "pending_disk",
        "invalid_version",
        "invalid_state",
        "foreign_token",
    ],
)
async def test_active_replay_rejects_unconfirmed_or_invalid_journal(
    env, monkeypatch, fault
):
    manager, database = env
    rid = await create_grant(manager)
    key = JOURNALS + rid.rsplit("_", 1)[-1]
    if fault == "missing_live":
        database.live.pop(key)
    elif fault == "missing_disk":
        database.disk.pop(key)
    elif fault == "pending_disk":
        database.disk[key]["state"] = "pending"
    else:
        bad = deepcopy(database.live[key])
        if fault == "invalid_version":
            bad["version"] = True
        elif fault == "invalid_state":
            bad["state"] = "unknown"
        else:
            bad["rules"][0]["rule_id"] = "cert_other_admin_g" + "0" * 32
        await database.set(key, bad)
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager._replay_persisted_rules() == 0
    apply.assert_not_awaited()


@pytest.mark.asyncio
async def test_active_replay_rejects_a_divergent_rule_copy(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    database.disk[f"firewall_rule:{rid}"]["source_ip"] = "192.168.1.9"
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager._replay_persisted_rules() == 1
    assert all(call.args[0].rule_id != rid for call in apply.await_args_list)


@pytest.mark.asyncio
async def test_nft_staged_cleanup_preserves_the_durable_journal(env, monkeypatch):
    manager, database = env
    monkeypatch.setattr(manager, "_apply_rule", AsyncMock(side_effect=[True, False]))
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
    with pytest.raises(NetworkError):
        await create_grant(manager)
    before = deepcopy(database.live)
    monkeypatch.setattr(fwmod, "in_batch", lambda: True)
    remove = AsyncMock(return_value=True)
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_remove_rule", remove)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager._replay_persisted_rules() == 0
    assert remove.await_count == 2
    apply.assert_not_awaited()
    assert database.live == before


@pytest.mark.asyncio
async def test_creation_cannot_commit_a_staged_nft_grant(env, monkeypatch):
    manager, database = env
    monkeypatch.setattr(fwmod, "in_batch", lambda: True)
    with pytest.raises(NetworkError):
        await create_grant(manager)
    manager._apply_rule.assert_not_awaited()
    assert database.live == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("ack", [False, None, 1])
async def test_unconfirmed_pending_journal_has_no_network_effect(env, monkeypatch, ack):
    manager, database = env
    save = database.set_durable

    async def unconfirmed(key, value):
        await save(key, value)
        return ack

    monkeypatch.setattr(database, "set_durable", unconfirmed)
    with pytest.raises(NetworkError):
        await create_grant(manager)
    manager._apply_rule.assert_not_awaited()
    manager._remove_rule.assert_not_awaited()
    assert database.live == {}


@pytest.mark.asyncio
async def test_partial_activation_and_failed_phase_reset_cannot_replay(
    env, monkeypatch
):
    manager, database = env
    save = database.set_durable
    activated = False

    async def partial_commit(key, value):
        nonlocal activated
        if key.startswith(JOURNALS):
            if value["state"] == "active":
                activated = True
                database.live[key] = deepcopy(value)
                return False
            if activated:
                return False
        return await save(key, value)

    monkeypatch.setattr(database, "set_durable", partial_commit)
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
    with pytest.raises(NetworkError):
        await create_grant(manager)
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager._replay_persisted_rules() == 0
    apply.assert_not_awaited()


@pytest.mark.asyncio
async def test_superseding_all_members_retires_the_old_active_journal(env):
    manager, database = env
    first = await create_grant(manager)
    first_key = JOURNALS + first.rsplit("_", 1)[-1]
    second = await manager.add_certificate_rule(SERIAL, "192.168.1.6", zone="admin")
    second_key = JOURNALS + second.rsplit("_", 1)[-1]
    assert first_key not in database.live and first_key not in database.disk
    assert database.live[second_key]["state"] == "active"
    assert [k for k in database.live if k.startswith(JOURNALS)] == [second_key]


@pytest.mark.asyncio
async def test_pending_cleanup_preserves_a_changed_member(env, monkeypatch):
    manager, database = env
    monkeypatch.setattr(manager, "_apply_rule", AsyncMock(side_effect=[True, False]))
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
    with pytest.raises(NetworkError):
        await create_grant(manager)
    row_key = next(k for k in database.live if k.startswith("firewall_rule:"))
    changed = deepcopy(database.live[row_key])
    changed["source_ip"] = "192.168.1.9"
    await database.set(row_key, changed)
    apply = AsyncMock(return_value=True)
    remove = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    monkeypatch.setattr(manager, "_remove_rule", remove)
    assert await manager._replay_persisted_rules() == 0
    apply.assert_not_awaited()
    remove.assert_not_awaited()
    assert database.live[row_key] == changed
    assert any(k.startswith(JOURNALS) for k in database.live)


@pytest.mark.asyncio
async def test_pending_cleanup_retries_after_record_deletion_failure(env, monkeypatch):
    manager, database = env
    monkeypatch.setattr(manager, "_apply_rule", AsyncMock(side_effect=[True, False]))
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
    with pytest.raises(NetworkError):
        await create_grant(manager)
    row_key = next(k for k in database.live if k.startswith("firewall_rule:"))
    database.failed_deletes.add(row_key)
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=True))
    assert await manager._replay_persisted_rules() == 0
    assert row_key in database.live
    assert any(k.startswith(JOURNALS) for k in database.live)
    database.failed_deletes.clear()
    assert await manager._replay_persisted_rules() == 0
    assert not any(k.startswith((JOURNALS, "firewall_rule:")) for k in database.live)
    apply.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("naive", [False, True])
async def test_legacy_uuid_grants_keep_their_replay_path(env, monkeypatch, naive):
    manager, database = env
    rid = await create_grant(manager)
    row = deepcopy(database.live[f"firewall_rule:{rid}"])
    old_id = "cert_ABCDEF0123456789_admin_" + "a" * 32
    row["rule_id"] = old_id
    expiry = datetime.now(UTC) + timedelta(hours=1)
    row["expires_at"] = expiry.replace(tzinfo=None) if naive else expiry
    database.live = {f"firewall_rule:{old_id}": deepcopy(row)}
    database.disk = deepcopy(database.live)
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager._replay_persisted_rules() == 1
    apply.assert_awaited_once()


@pytest.mark.asyncio
@pytest.mark.parametrize("naive", [False, True])
async def test_expired_legacy_grants_cannot_replay(env, monkeypatch, naive):
    manager, database = env
    rid = await create_grant(manager)
    row = deepcopy(database.live[f"firewall_rule:{rid}"])
    old_id = "cert_ABCDEF0123456789_admin_" + "a" * 32
    row["rule_id"] = old_id
    expiry = datetime.now(UTC) - timedelta(seconds=1)
    row["expires_at"] = expiry.replace(tzinfo=None) if naive else expiry
    database.live = {f"firewall_rule:{old_id}": deepcopy(row)}
    database.disk = deepcopy(database.live)
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager._replay_persisted_rules() == 0
    apply.assert_not_awaited()


@pytest.mark.asyncio
async def test_nft_initialization_finishes_cleanup_only_after_commit(env, monkeypatch):
    manager, database = env
    monkeypatch.setattr(manager, "_apply_rule", AsyncMock(side_effect=[True, False]))
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
    with pytest.raises(NetworkError):
        await create_grant(manager)
    in_transaction = False
    monkeypatch.setattr(fwmod, "in_batch", lambda: in_transaction)

    monkeypatch.setattr(manager, "_apply_rule", AsyncMock(return_value=True))
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=True))

    async def initialize_transaction():
        nonlocal in_transaction
        in_transaction = True
        await manager._replay_persisted_rules()
        assert any(k.startswith(JOURNALS) for k in database.live)
        assert any(k.startswith("firewall_rule:") for k in database.live)
        in_transaction = False

    monkeypatch.setattr(manager, "_nft_initialize_firewall", initialize_transaction)
    await manager.initialize_firewall()
    assert not any(k.startswith((JOURNALS, "firewall_rule:")) for k in database.live)
    manager._apply_rule.assert_not_awaited()


@pytest.mark.asyncio
async def test_retirement_intent_is_confirmed_before_kernel_removal(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)

    async def remove(rule):
        key = f"firewall_cert_retire:{rule.rule_id}"
        marker = await database.get(key)
        assert marker is not None
        assert marker["rule_id"] == rule.rule_id
        assert await database.confirm_durable_value(key, marker)
        return True

    monkeypatch.setattr(manager, "_remove_rule", remove)
    assert await manager.remove_rule_by_id(rid) is True


@pytest.mark.asyncio
async def test_failed_retirement_cannot_replay_the_revoked_member(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
    assert await manager.remove_rule_by_id(rid) is False
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager._replay_persisted_rules() == 1
    assert all(call.args[0].rule_id != rid for call in apply.await_args_list)
    assert f"firewall_cert_retire:{rid}" in database.live


@pytest.mark.asyncio
async def test_unconfirmed_retirement_record_delete_remains_retryable(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    key = f"firewall_rule:{rid}"
    database.failed_deletes.add(key)
    monkeypatch.setattr(database, "delete", AsyncMock(return_value=False))
    assert await manager.remove_rule_by_id(rid) is False
    assert key in database.live
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager._replay_persisted_rules() == 1
    assert all(call.args[0].rule_id != rid for call in apply.await_args_list)


@pytest.mark.asyncio
async def test_replay_waits_for_a_rule_retirement(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    entered = asyncio.Event()
    resume = asyncio.Event()
    replay_started = asyncio.Event()

    async def remove(rule):
        entered.set()
        await resume.wait()
        return True

    async def replay():
        replay_started.set()
        return await manager._replay_persisted_rules()

    monkeypatch.setattr(manager, "_remove_rule", remove)
    removal = asyncio.create_task(manager.remove_rule_by_id(rid))
    replay_task = None
    try:
        await asyncio.wait_for(entered.wait(), timeout=2)
        replay_task = asyncio.create_task(replay())
        await asyncio.wait_for(replay_started.wait(), timeout=2)
        assert not replay_task.done()
    finally:
        resume.set()
        await asyncio.wait_for(
            asyncio.gather(removal, *([replay_task] if replay_task else [])), timeout=3
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("ack", [False, None, 1])
async def test_unconfirmed_retirement_intent_does_not_touch_kernel(
    env, monkeypatch, ack
):
    manager, database = env
    rid = await create_grant(manager)
    save = database.set_durable

    async def unconfirmed(key, value):
        if key.startswith("firewall_cert_retire:"):
            await save(key, value)
            return ack
        return await save(key, value)

    monkeypatch.setattr(database, "set_durable", unconfirmed)
    assert await manager.remove_rule_by_id(rid) is False
    manager._remove_rule.assert_not_awaited()
    assert f"firewall_rule:{rid}" in database.live


@pytest.mark.asyncio
@pytest.mark.parametrize("fault", ["changed_disk", "missing_live", "intent_disk_only"])
async def test_ambiguous_retirement_preserves_kernel_and_records(
    env, monkeypatch, fault
):
    manager, database = env
    rid = await create_grant(manager)
    key = f"firewall_rule:{rid}"
    if fault == "changed_disk":
        database.disk[key]["source_ip"] = "192.168.1.9"
    elif fault == "missing_live":
        database.live.pop(key)
    else:
        database.disk[f"firewall_cert_retire:{rid}"] = deepcopy(database.disk[key])
    before_live, before_disk = deepcopy(database.live), deepcopy(database.disk)
    assert await manager.remove_rule_by_id(rid) is False
    manager._remove_rule.assert_not_awaited()
    assert database.live == before_live
    assert database.disk == before_disk


@pytest.mark.asyncio
async def test_retirement_cannot_delete_a_changed_holder(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
    assert await manager.remove_rule_by_id(rid) is False
    key = f"firewall_rule:{rid}"
    changed = deepcopy(database.live[key])
    changed["source_ip"] = "192.168.1.9"
    await database.set(key, changed)
    remove = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_remove_rule", remove)
    assert await manager.remove_rule_by_id(rid) is False
    assert await manager._replay_persisted_rules() == 1
    remove.assert_not_awaited()
    assert database.live[key] == changed


@pytest.mark.asyncio
async def test_disabling_firewall_does_not_confirm_retirement(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    monkeypatch.setattr(FirewallManager, "enabled", property(lambda self: False))
    remove = AsyncMock(return_value=False)
    monkeypatch.setattr(manager, "_remove_rule", remove)
    assert await manager.remove_rule_by_id(rid) is False
    remove.assert_awaited_once()
    assert f"firewall_rule:{rid}" in database.live
    assert f"firewall_cert_retire:{rid}" in database.live


@pytest.mark.asyncio
async def test_retirement_in_open_batch_has_no_effect(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    before = deepcopy(database.live)
    monkeypatch.setattr(fwmod, "in_batch", lambda: True)
    assert await manager.remove_rule_by_id(rid) is False
    manager._remove_rule.assert_not_awaited()
    assert database.live == before


@pytest.mark.asyncio
async def test_cancelled_retirement_remains_revoked_and_recoverable(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    started = asyncio.Event()
    never_resume = asyncio.Event()

    async def remove(rule):
        started.set()
        await never_resume.wait()
        return True

    monkeypatch.setattr(manager, "_remove_rule", remove)
    task = asyncio.create_task(manager.remove_rule_by_id(rid))
    try:
        await asyncio.wait_for(started.wait(), timeout=2)
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=3)
    assert f"firewall_cert_retire:{rid}" in database.live
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=True))
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await asyncio.wait_for(manager._replay_persisted_rules(), timeout=3) == 1
    assert all(call.args[0].rule_id != rid for call in apply.await_args_list)
    assert f"firewall_rule:{rid}" not in database.live


@pytest.mark.asyncio
async def test_last_member_removal_retires_journal_and_all_tombstones(env):
    manager, database = env
    rid = await create_grant(manager)
    key = JOURNALS + rid.rsplit("_", 1)[-1]
    members = [row["rule_id"] for row in database.live[key]["rules"]]
    assert await manager.remove_rule_by_id(members[0]) is True
    assert key in database.live
    assert f"firewall_cert_retire:{members[0]}" in database.live
    assert await manager.remove_rule_by_id(members[1]) is True
    assert not any(
        k.startswith((JOURNALS, "firewall_cert_retire:", "firewall_rule:"))
        for k in database.live
    )
    assert not any(
        k.startswith((JOURNALS, "firewall_cert_retire:", "firewall_rule:"))
        for k in database.disk
    )


@pytest.mark.asyncio
async def test_missing_member_record_is_retired_using_its_confirmed_journal(
    env, monkeypatch
):
    manager, database = env
    rid = await create_grant(manager)
    await database.delete(f"firewall_rule:{rid}")
    remove = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_remove_rule", remove)
    assert await manager.remove_rule_by_id(rid) is True
    assert remove.await_args.args[0].rule_id == rid
    assert f"firewall_cert_retire:{rid}" in database.live


@pytest.mark.asyncio
async def test_expiry_uses_the_confirmed_retirement_path(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    key = f"firewall_rule:{rid}"
    expired = deepcopy(database.live[key])
    expired["expires_at"] = datetime.now(UTC) - timedelta(seconds=1)
    await database.set(key, expired)
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
    await manager.cleanup_expired_rules()
    assert key in database.live
    assert f"firewall_cert_retire:{rid}" in database.live
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager._replay_persisted_rules() == 1
    assert all(call.args[0].rule_id != rid for call in apply.await_args_list)


@pytest.mark.asyncio
async def test_nft_retirement_keeps_intent_until_commit_and_preserves_other_member(
    env, monkeypatch
):
    manager, database = env
    rid = await create_grant(manager)
    key = f"firewall_rule:{rid}"
    marker = f"firewall_cert_retire:{rid}"
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
    assert await manager.remove_rule_by_id(rid) is False
    in_transaction = False
    monkeypatch.setattr(fwmod, "in_batch", lambda: in_transaction)

    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=True))
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)

    async def transaction():
        nonlocal in_transaction
        in_transaction = True
        assert await manager._replay_persisted_rules() == 1
        assert key in database.live
        assert marker in database.live
        in_transaction = False

    monkeypatch.setattr(manager, "_nft_initialize_firewall", transaction)
    await manager.initialize_firewall()
    assert key not in database.live
    assert marker in database.live
    assert all(call.args[0].rule_id != rid for call in apply.await_args_list)


@pytest.mark.asyncio
async def test_expiry_scan_allows_an_independent_certificate_mutation(env, monkeypatch):
    manager, database = env
    mutation_finished = False

    async def keys_without_holding_mutation_lock(pattern="*", **_kwargs):
        nonlocal mutation_finished
        task = asyncio.create_task(create_grant(manager))
        await asyncio.wait_for(task, timeout=2)
        mutation_finished = True
        return []

    monkeypatch.setattr(database, "keys", keys_without_holding_mutation_lock)
    await manager.cleanup_expired_rules()
    assert mutation_finished


@pytest.mark.asyncio
async def test_missing_records_do_not_prune_unconfirmed_kernel_retirement(
    env, monkeypatch
):
    manager, database = env
    rid = await create_grant(manager)
    journal_key = JOURNALS + rid.rsplit("_", 1)[-1]
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
    assert await manager.remove_rule_by_id(rid) is False
    for member in database.live[journal_key]["rules"]:
        await database.delete(f"firewall_rule:{member['rule_id']}")
    monkeypatch.setattr(manager, "_apply_rule", AsyncMock(return_value=True))
    assert await manager._replay_persisted_rules() == 0
    assert f"firewall_cert_retire:{rid}" in database.live
    assert journal_key in database.live


@pytest.mark.asyncio
async def test_ip_update_cannot_resurrect_a_retired_rule(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
    assert await manager.remove_rule_by_id(rid) is False
    apply = AsyncMock(return_value=True)
    remove = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    monkeypatch.setattr(manager, "_remove_rule", remove)
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is False
    apply.assert_not_awaited()
    remove.assert_not_awaited()
    assert database.live[f"firewall_rule:{rid}"]["source_ip"] == "192.168.1.5"


@pytest.mark.asyncio
async def test_ip_update_does_not_clone_a_retired_input_member(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    key = JOURNALS + rid.rsplit("_", 1)[-1]
    input_id = next(
        r["rule_id"] for r in database.live[key]["rules"] if r["chain"] == "INPUT"
    )
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
    assert await manager.remove_rule_by_id(input_id) is False
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=True))
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is True
    assert [c.args[0].chain for c in apply.await_args_list] == [FirewallChain.FORWARD]


@pytest.mark.asyncio
async def test_ip_update_rejects_a_stale_source_address(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    before = deepcopy(database.live)
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager.update_ip_rule(rid, "192.168.1.9", "192.168.1.6") is False
    manager._remove_rule.assert_not_awaited()
    apply.assert_not_awaited()
    assert database.live == before


@pytest.mark.asyncio
async def test_ip_update_stops_after_unconfirmed_old_rule_removal(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    before = deepcopy(database.live)
    monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is False
    assert all(c.args[0].source_ip == "192.168.1.5" for c in apply.await_args_list)
    assert sync_values_equal(database.live, before)


@pytest.mark.asyncio
async def test_ip_update_preserves_a_foreign_reverse_lookup(env):
    manager, database = env
    rid = await create_grant(manager)
    foreign = {"rule_id": "other-rule", "certificate_serial": "OTHER-CERT"}
    await database.set("firewall_ip_rule:192.168.1.5", foreign)
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is True
    assert database.live["firewall_ip_rule:192.168.1.5"] == foreign
    pointer = database.live.get("firewall_ip_rule:192.168.1.6")
    assert pointer is None or pointer.get("certificate_serial") != "OTHER-CERT"


@pytest.mark.asyncio
async def test_disabled_firewall_does_not_claim_a_managed_ip_move(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    monkeypatch.setattr(FirewallManager, "enabled", property(lambda self: False))
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is False
    manager._remove_rule.assert_not_awaited()


@pytest.mark.asyncio
async def test_ip_move_waits_for_retirement_and_cannot_undo_it(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    entered = asyncio.Event()
    resume = asyncio.Event()
    move_started = asyncio.Event()

    async def remove(rule):
        entered.set()
        await resume.wait()
        return True

    async def move():
        move_started.set()
        return await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6")

    monkeypatch.setattr(manager, "_remove_rule", remove)
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    retirement = asyncio.create_task(manager.remove_rule_by_id(rid))
    moving = None
    results = None
    try:
        await asyncio.wait_for(entered.wait(), timeout=2)
        moving = asyncio.create_task(move())
        await asyncio.wait_for(move_started.wait(), timeout=2)
    finally:
        resume.set()
        results = await asyncio.wait_for(
            asyncio.gather(retirement, *([moving] if moving else [])), timeout=3
        )
    assert results == [True, False]
    apply.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "fault",
    [
        "pending",
        "missing_journal",
        "missing_disk_journal",
        "divergent_record",
        "disk_retirement",
        "wrong_identity",
    ],
)
async def test_ip_update_requires_a_current_confirmed_authorization(
    env, monkeypatch, fault
):
    manager, database = env
    rid = await create_grant(manager)
    key = f"firewall_rule:{rid}"
    journal_key = JOURNALS + rid.rsplit("_", 1)[-1]
    if fault == "pending":
        journal = deepcopy(database.live[journal_key])
        journal["state"] = "pending"
        await database.set(journal_key, journal)
    elif fault == "missing_journal":
        database.live.pop(journal_key)
    elif fault == "missing_disk_journal":
        database.disk.pop(journal_key)
    elif fault == "divergent_record":
        database.disk[key]["source_ip"] = "192.168.1.9"
    elif fault == "disk_retirement":
        database.disk[f"firewall_cert_retire:{rid}"] = deepcopy(database.disk[key])
    else:
        wrong = deepcopy(database.live[key])
        wrong["rule_id"] = "another-rule"
        await database.set(key, wrong)
    before_live, before_disk = deepcopy(database.live), deepcopy(database.disk)
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is False
    manager._remove_rule.assert_not_awaited()
    apply.assert_not_awaited()
    assert database.live == before_live
    assert database.disk == before_disk


@pytest.mark.asyncio
async def test_managed_ip_move_in_open_batch_has_no_effect(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    before = deepcopy(database.live)
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    monkeypatch.setattr(fwmod, "in_batch", lambda: True)
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is False
    manager._remove_rule.assert_not_awaited()
    apply.assert_not_awaited()
    assert database.live == before


@pytest.mark.asyncio
async def test_ip_move_does_not_clone_an_input_with_mismatched_identity(
    env, monkeypatch
):
    manager, database = env
    rid = await create_grant(manager)
    journal_key = JOURNALS + rid.rsplit("_", 1)[-1]
    input_id = next(
        row["rule_id"]
        for row in database.live[journal_key]["rules"]
        if row["chain"] == "INPUT"
    )
    key = f"firewall_rule:{input_id}"
    wrong = deepcopy(database.live[key])
    wrong["rule_id"] = "another-input"
    await database.set(key, wrong)
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is False
    apply.assert_not_awaited()
    assert database.live[key] == wrong


@pytest.mark.asyncio
@pytest.mark.parametrize("retired", [False, True])
async def test_binding_migration_obeys_the_real_firewall_authorization(
    env, monkeypatch, retired
):
    from api.certificates.network import ip_binding as ib

    manager, database = env
    rid = await create_grant(manager)
    binding_manager = ib.CertificateIPBindingManager()
    binding = ib.CertificateIPBinding(
        certificate_serial=SERIAL,
        ip_address="192.168.1.5",
        zone="admin",
        firewall_rule_id=rid,
    )
    binding_key = f"cert_ip_binding:{SERIAL}"
    await database.set(binding_key, binding.model_dump(mode="json"))
    await database.set(
        "ip_cert_binding:192.168.1.5",
        {"device_uuid": None, "certificate_serial": SERIAL},
    )
    monkeypatch.setattr(ib, "_get_db", lambda: database)
    monkeypatch.setattr(fwmod, "firewall_manager", manager)
    if retired:
        monkeypatch.setattr(manager, "_remove_rule", AsyncMock(return_value=False))
        assert await manager.remove_rule_by_id(rid) is False
    before = deepcopy(database.live)
    result = await asyncio.wait_for(
        binding_manager.update_ip(SERIAL, "192.168.1.6", identifier_type="cert"),
        timeout=3,
    )
    assert result is (not retired)
    if retired:
        assert database.live == before
        assert database.live[binding_key]["ip_address"] == "192.168.1.5"
    else:
        assert database.live[binding_key]["ip_address"] == "192.168.1.6"
        assert "ip_cert_binding:192.168.1.5" not in database.live
        assert (
            database.live["ip_cert_binding:192.168.1.6"]["certificate_serial"] == SERIAL
        )


@pytest.mark.asyncio
async def test_failed_input_migration_restores_both_original_packet_rules(
    env, monkeypatch
):
    manager, database = env
    rid = await create_grant(manager)
    members = [
        row["rule_id"]
        for row in database.live[JOURNALS + rid.rsplit("_", 1)[-1]]["rules"]
    ]
    installed = {(member, "192.168.1.5") for member in members}

    async def remove(rule):
        installed.discard((rule.rule_id, rule.source_ip))
        return True

    target_attempts = []

    async def apply(rule):
        if rule.source_ip == "192.168.1.6":
            target_attempts.append(rule.chain)
        if rule.chain == FirewallChain.INPUT and rule.source_ip == "192.168.1.6":
            return False
        installed.add((rule.rule_id, rule.source_ip))
        return True

    monkeypatch.setattr(manager, "_remove_rule", remove)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is False
    assert target_attempts == [FirewallChain.FORWARD, FirewallChain.INPUT]
    assert installed == {(member, "192.168.1.5") for member in members}
    assert all(
        database.live[f"firewall_rule:{member}"]["source_ip"] == "192.168.1.5"
        for member in members
    )


@pytest.mark.asyncio
async def test_ip_migration_keeps_managed_input_identity(env):
    manager, database = env
    rid = await create_grant(manager)
    key = JOURNALS + rid.rsplit("_", 1)[-1]
    members = [row["rule_id"] for row in database.live[key]["rules"]]
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is True
    assert all(
        database.live[f"firewall_rule:{member}"]["source_ip"] == "192.168.1.6"
        for member in members
    )
    assert {row["rule_id"] for row in database.live[key]["rules"]} == set(members)


@pytest.mark.asyncio
async def test_pending_migration_is_written_before_kernel_effect(env, monkeypatch):
    manager, database = env
    rid = await create_grant(manager)
    observed = False

    async def remove(rule):
        nonlocal observed
        key = "firewall_cert_move:" + rid.rsplit("_", 1)[-1]
        value = await database.get(key)
        assert value is not None
        assert value["phase"] == "prepared"
        assert await database.confirm_durable_value(key, value)
        observed = True
        return True

    monkeypatch.setattr(manager, "_remove_rule", remove)
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is True
    assert observed


class _MigrationPowerLoss(BaseException):
    pass


class _PacketState:
    def __init__(self, members, tagged):
        self.installed = {(member, "192.168.1.5") for member in members}
        self.tagged = tagged
        self.events = []
        self.crash_target = False
        self.fail_input = False
        self.fail_target_cleanup = False

    async def remove(self, rule):
        self.events.append(("remove", rule.rule_id, rule.source_ip))
        if self.fail_target_cleanup and rule.source_ip == "192.168.1.6":
            return False
        self.installed = {
            value
            for value in self.installed
            if not (
                value[0] == rule.rule_id
                if self.tagged
                else value == (rule.rule_id, rule.source_ip)
            )
        }
        return True

    async def apply(self, rule):
        self.events.append(("apply", rule.rule_id, rule.source_ip))
        if (
            self.fail_input
            and rule.chain == FirewallChain.INPUT
            and rule.source_ip == "192.168.1.6"
        ):
            return False
        if self.tagged:
            self.installed = {
                value for value in self.installed if value[0] != rule.rule_id
            }
        self.installed.add((rule.rule_id, rule.source_ip))
        if self.crash_target and rule.source_ip == "192.168.1.6":
            self.crash_target = False
            raise _MigrationPowerLoss
        return True


async def _packet_migration(env, monkeypatch, tagged=False):
    manager, database = env
    rid = await create_grant(manager)
    journal = JOURNALS + rid.rsplit("_", 1)[-1]
    members = [row["rule_id"] for row in database.live[journal]["rules"]]
    state = _PacketState(members, tagged)
    monkeypatch.setattr(manager, "_remove_rule", state.remove)
    monkeypatch.setattr(manager, "_apply_rule", state.apply)
    return rid, journal, members, state


@pytest.mark.asyncio
@pytest.mark.parametrize("tagged", [False, True])
async def test_migration_recovers_old_group_after_process_loss(
    env, monkeypatch, tagged
):
    manager, database = env
    rid, journal, members, state = await _packet_migration(env, monkeypatch, tagged)
    state.crash_target = True
    with pytest.raises(_MigrationPowerLoss):
        await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6")
    move_key = "firewall_cert_move:" + rid.rsplit("_", 1)[-1]
    assert database.live[move_key]["phase"] == "applying"
    assert state.installed != {(member, "192.168.1.5") for member in members}
    assert await manager._replay_persisted_rules() == 2
    assert state.installed == {(member, "192.168.1.5") for member in members}
    assert all(
        database.live[f"firewall_rule:{member}"]["source_ip"] == "192.168.1.5"
        for member in members
    )
    assert move_key not in database.live and move_key not in database.disk
    assert "firewall_ip_rule:192.168.1.6" not in database.live


@pytest.mark.asyncio
@pytest.mark.parametrize("tagged", [False, True])
async def test_committed_migration_recovers_forward_and_supports_binding_retry(
    env, monkeypatch, tagged
):
    manager, database = env
    rid, journal, members, state = await _packet_migration(env, monkeypatch, tagged)
    move_key = "firewall_cert_move:" + rid.rsplit("_", 1)[-1]
    delete = database.delete_durable
    interrupted = False

    async def lose_process_after_commit(key):
        nonlocal interrupted
        if key == move_key and not interrupted:
            interrupted = True
            raise _MigrationPowerLoss
        return await delete(key)

    monkeypatch.setattr(database, "delete_durable", lose_process_after_commit)
    with pytest.raises(_MigrationPowerLoss):
        await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6")
    assert database.live[move_key]["phase"] == "committed"
    assert await manager._replay_persisted_rules() == 2
    assert state.installed == {(member, "192.168.1.6") for member in members}
    assert move_key not in database.live
    before = list(state.events)
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is True
    assert state.events == before
    assert await manager.update_ip_rule(rid, "192.168.1.9", "192.168.1.6") is False
    assert state.events == before


@pytest.mark.asyncio
@pytest.mark.parametrize("slot", ["rule", "grant", "pointer"])
async def test_migration_reconciles_known_partial_copy_writes(env, monkeypatch, slot):
    manager, database = env
    rid, journal, members, state = await _packet_migration(env, monkeypatch)
    state.crash_target = True
    with pytest.raises(_MigrationPowerLoss):
        await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6")
    move_key = "firewall_cert_move:" + rid.rsplit("_", 1)[-1]
    plan = database.live[move_key]
    if slot == "rule":
        database.disk[f"firewall_rule:{members[0]}"] = deepcopy(
            plan["target_records"][0]
        )
    elif slot == "grant":
        database.disk[journal] = deepcopy(plan["target_grant"])
    else:
        database.disk["firewall_ip_rule:192.168.1.6"] = deepcopy(
            plan["pointers"][1]["after"]
        )
    assert await manager._replay_persisted_rules() == 2
    assert state.installed == {(member, "192.168.1.5") for member in members}
    assert move_key not in database.live
    assert database.live == database.disk


@pytest.mark.asyncio
async def test_migration_preserves_an_unexpected_holder_in_either_copy(
    env, monkeypatch
):
    manager, database = env
    rid, journal, members, state = await _packet_migration(env, monkeypatch)
    state.crash_target = True
    with pytest.raises(_MigrationPowerLoss):
        await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6")
    move_key = "firewall_cert_move:" + rid.rsplit("_", 1)[-1]
    key = f"firewall_rule:{rid}"
    foreign = deepcopy(database.disk[key])
    foreign["source_ip"] = "192.168.1.9"
    database.disk[key] = foreign
    before_live, before_disk, events = (
        deepcopy(database.live),
        deepcopy(database.disk),
        list(state.events),
    )
    assert await manager._replay_persisted_rules() == 0
    assert database.live == before_live
    assert database.disk == before_disk
    assert state.events == events
    assert move_key in database.live


@pytest.mark.asyncio
async def test_failed_migration_rollback_remains_retryable(env, monkeypatch):
    manager, database = env
    rid, journal, members, state = await _packet_migration(env, monkeypatch)
    state.fail_input = True
    state.fail_target_cleanup = True
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is False
    move_key = "firewall_cert_move:" + rid.rsplit("_", 1)[-1]
    assert database.live[move_key]["phase"] == "rollback"
    assert await manager.remove_rule_by_id(rid) is False
    assert f"firewall_cert_retire:{rid}" not in database.live
    state.fail_input = False
    state.fail_target_cleanup = False
    assert await manager._replay_persisted_rules() == 2
    assert state.installed == {(member, "192.168.1.5") for member in members}
    assert move_key not in database.live


@pytest.mark.asyncio
async def test_cancelled_group_migration_restores_source_and_releases_lock(
    env, monkeypatch
):
    manager, database = env
    rid, journal, members, state = await _packet_migration(env, monkeypatch)
    started = asyncio.Event()
    never_resume = asyncio.Event()
    paused = False

    async def apply(rule):
        nonlocal paused
        result = await state.apply(rule)
        if not paused and rule.source_ip == "192.168.1.6":
            paused = True
            started.set()
            await never_resume.wait()
        return result

    monkeypatch.setattr(manager, "_apply_rule", apply)
    task = asyncio.create_task(
        manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6")
    )
    try:
        await asyncio.wait_for(started.wait(), timeout=2)
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=3)
    assert state.installed == {(member, "192.168.1.5") for member in members}
    assert not any(key.startswith("firewall_cert_move:") for key in database.live)
    assert (
        await asyncio.wait_for(
            manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6"), timeout=3
        )
        is True
    )


@pytest.mark.asyncio
async def test_expired_migration_snapshots_are_never_reapplied(env, monkeypatch):
    from api.network import certificate_ip_migration as migration

    manager, database = env
    rid, journal, members, state = await _packet_migration(env, monkeypatch)
    state.crash_target = True
    with pytest.raises(_MigrationPowerLoss):
        await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6")
    monkeypatch.setattr(migration, "expired", lambda rule: True)
    state.events.clear()
    assert await manager._replay_persisted_rules() == 0
    assert not state.installed
    assert not any(event[0] == "apply" for event in state.events)
    assert not any(
        key.startswith(("firewall_rule:", "firewall_cert_move:"))
        for key in database.live
    )


@pytest.mark.asyncio
async def test_nft_migration_recovery_keeps_metadata_until_batch_commit(
    env, monkeypatch
):
    manager, database = env
    rid, journal, members, state = await _packet_migration(
        env, monkeypatch, tagged=True
    )
    state.crash_target = True
    with pytest.raises(_MigrationPowerLoss):
        await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6")
    move_key = "firewall_cert_move:" + rid.rsplit("_", 1)[-1]
    before = deepcopy(database.live)
    in_transaction = False
    monkeypatch.setattr(fwmod, "in_batch", lambda: in_transaction)

    async def transaction():
        nonlocal in_transaction
        in_transaction = True
        assert await manager._replay_persisted_rules() == 0
        assert database.live == before
        in_transaction = False

    monkeypatch.setattr(manager, "_nft_initialize_firewall", transaction)
    await manager.initialize_firewall()
    assert state.installed == {(member, "192.168.1.5") for member in members}
    assert move_key not in database.live


@pytest.mark.asyncio
async def test_binding_can_retry_after_a_committed_packet_migration_crash(
    env, monkeypatch
):
    from api.certificates.network import ip_binding as ib

    manager, database = env
    rid, journal, members, state = await _packet_migration(env, monkeypatch)
    binding = ib.CertificateIPBinding(
        certificate_serial=SERIAL,
        ip_address="192.168.1.5",
        zone="admin",
        firewall_rule_id=rid,
    )
    await database.set(f"cert_ip_binding:{SERIAL}", binding.model_dump(mode="json"))
    await database.set(
        "ip_cert_binding:192.168.1.5",
        {"device_uuid": None, "certificate_serial": SERIAL},
    )
    monkeypatch.setattr(ib, "_get_db", lambda: database)
    monkeypatch.setattr(fwmod, "firewall_manager", manager)
    binding_manager = ib.CertificateIPBindingManager()
    move_key = "firewall_cert_move:" + rid.rsplit("_", 1)[-1]
    delete = database.delete_durable
    lost = False

    async def lose_process(key):
        nonlocal lost
        if key == move_key and not lost:
            lost = True
            raise _MigrationPowerLoss
        return await delete(key)

    monkeypatch.setattr(database, "delete_durable", lose_process)
    with pytest.raises(_MigrationPowerLoss):
        await binding_manager.update_ip(SERIAL, "192.168.1.6", identifier_type="cert")
    assert database.live[f"cert_ip_binding:{SERIAL}"]["ip_address"] == "192.168.1.5"
    assert await manager._replay_persisted_rules() == 2
    assert (
        await binding_manager.update_ip(SERIAL, "192.168.1.6", identifier_type="cert")
        is True
    )
    assert database.live[f"cert_ip_binding:{SERIAL}"]["ip_address"] == "192.168.1.6"
    assert state.installed == {(member, "192.168.1.6") for member in members}


@pytest.mark.asyncio
async def test_mixed_migration_phases_do_not_authorize_replay(env, monkeypatch):
    manager, database = env
    rid, journal, members, state = await _packet_migration(env, monkeypatch)
    state.crash_target = True
    with pytest.raises(_MigrationPowerLoss):
        await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6")
    key = "firewall_cert_move:" + rid.rsplit("_", 1)[-1]
    database.disk[key]["phase"] = "prepared"
    database.disk[key]["targets_possible"] = False
    before_live, before_disk, events = (
        deepcopy(database.live),
        deepcopy(database.disk),
        list(state.events),
    )
    assert await manager._replay_persisted_rules() == 0
    assert database.live == before_live and database.disk == before_disk
    assert state.events == events


@pytest.mark.asyncio
async def test_phase_writes_preserve_an_unexpected_migration_owner(env, monkeypatch):
    manager, database = env
    rid, journal, members, state = await _packet_migration(env, monkeypatch)
    key = "firewall_cert_move:" + rid.rsplit("_", 1)[-1]
    foreign = {"owner": "another-operation"}
    injected = False

    async def remove(rule):
        nonlocal injected
        result = await state.remove(rule)
        if not injected:
            injected = True
            await database.set(key, foreign)
        return result

    monkeypatch.setattr(manager, "_remove_rule", remove)
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is False
    assert database.live[key] == foreign and database.disk[key] == foreign
    assert not any(
        event[0] == "apply" and event[2] == "192.168.1.6" for event in state.events
    )


@pytest.mark.asyncio
async def test_expiry_during_migration_write_keeps_unremoved_kernel_rule_record(
    env, monkeypatch
):
    from api.network import certificate_ip_migration as migration

    manager, database = env
    rid, journal, members, state = await _packet_migration(env, monkeypatch)
    save = database.set_durable
    deadline_passed = False
    first_target_write = False

    async def persist_across_expiry(key, value, expire=None):
        nonlocal deadline_passed, first_target_write
        result = await save(key, value, expire=expire)
        if (
            key.startswith("firewall_rule:")
            and value.get("source_ip") == "192.168.1.6"
            and not first_target_write
        ):
            first_target_write = True
            deadline_passed = True
            state.fail_target_cleanup = True
        return result

    monkeypatch.setattr(database, "set_durable", persist_across_expiry)
    monkeypatch.setattr(migration, "expired", lambda rule: deadline_passed)
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is False
    input_id = next(member for member in members if member.startswith("cert_admin_"))
    assert f"firewall_rule:{input_id}" in database.live
    assert (input_id, "192.168.1.6") in state.installed
    assert any(key.startswith("firewall_cert_move:") for key in database.live)
    state.fail_target_cleanup = False
    assert await manager._replay_persisted_rules() == 0
    assert not state.installed
    assert not any(
        key.startswith(("firewall_rule:", "firewall_cert_move:"))
        for key in database.live
    )


@pytest.mark.asyncio
async def test_expired_managed_grants_do_not_replay_without_a_move_journal(
    env, monkeypatch
):
    manager, database = env
    rid = await create_grant(manager)
    key = JOURNALS + rid.rsplit("_", 1)[-1]
    for member in database.live[key]["rules"]:
        record_key = f"firewall_rule:{member['rule_id']}"
        value = deepcopy(database.live[record_key])
        value["expires_at"] = datetime.now(UTC) - timedelta(seconds=1)
        await database.set(record_key, value)
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager._replay_persisted_rules() == 0
    apply.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("corruption", ["policy", "phase_type", "identity", "trace"])
async def test_corrupt_migration_journal_cannot_change_policy_or_authorize_replay(
    env, monkeypatch, corruption
):
    manager, database = env
    rid, journal, members, state = await _packet_migration(env, monkeypatch)
    state.crash_target = True
    with pytest.raises(_MigrationPowerLoss):
        await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6")
    key = "firewall_cert_move:" + rid.rsplit("_", 1)[-1]
    value = deepcopy(database.live[key])
    if corruption == "policy":
        value["targets"][0]["dest_port"] = "443"
        value["target_records"][0]["dest_port"] = "443"
    elif corruption == "identity":
        value["pointers"][1]["after"]["certificate_serial"] = "OTHER-CERT"
    elif corruption == "trace":
        value["target_grant"]["last_ip_move"]["from"] = "192.168.1.9"
    else:
        value["targets_possible"] = "true"
    await database.set(key, value)
    before_live, before_disk, events = (
        deepcopy(database.live),
        deepcopy(database.disk),
        list(state.events),
    )
    assert await manager._replay_persisted_rules() == 0
    assert database.live == before_live and database.disk == before_disk
    assert state.events == events


@pytest.mark.asyncio
@pytest.mark.parametrize("foreign_source", [False, True])
async def test_migration_never_claims_another_certificate_target(
    env, monkeypatch, foreign_source
):
    manager, database = env
    rid = await create_grant(manager)
    if foreign_source:
        await database.set(
            "firewall_ip_rule:192.168.1.5",
            {"rule_id": "other-source", "certificate_serial": "OTHER-SOURCE"},
        )
    await database.set(
        "firewall_ip_rule:192.168.1.6",
        {"rule_id": "other-target", "certificate_serial": "OTHER-TARGET"},
    )
    before_live, before_disk = deepcopy(database.live), deepcopy(database.disk)
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    assert await manager.update_ip_rule(rid, "192.168.1.5", "192.168.1.6") is False
    apply.assert_not_awaited()
    manager._remove_rule.assert_not_awaited()
    assert database.live == before_live and database.disk == before_disk


@pytest.mark.asyncio
@pytest.mark.parametrize("zone", ["trusted", "admin"])
async def test_setup_ap_returns_the_persisted_input_identity(env, zone):
    manager, database = env
    manager.zones[zone] = object()
    rule_id = await manager.add_certificate_rule(SERIAL, "192.168.100.7", zone=zone)
    assert rule_id.startswith(f"cert_admin_{SERIAL[:16]}_")
    record = database.live[f"firewall_rule:{rule_id}"]
    assert record["chain"] == FirewallChain.INPUT
    assert database.live["firewall_ip_rule:192.168.100.7"]["rule_id"] == rule_id
    assert database.live[f"firewall_cert_rules:{SERIAL}"] == [rule_id]
    journal = database.live[JOURNALS + rule_id.rsplit("_", 1)[-1]]
    assert [r["rule_id"] for r in journal["rules"]] == [rule_id]
    assert (
        await manager.update_ip_rule(rule_id, "192.168.100.7", "192.168.100.8") is True
    )
    assert database.live[f"firewall_rule:{rule_id}"]["source_ip"] == "192.168.100.8"
    assert database.live["firewall_ip_rule:192.168.100.8"]["rule_id"] == rule_id


@pytest.mark.asyncio
async def test_setup_ap_without_an_owned_rule_cannot_publish_a_phantom(
    env, monkeypatch
):
    manager, database = env
    manager.zones["wan"] = object()
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(manager, "_apply_rule", apply)
    with pytest.raises(NetworkError):
        await manager.add_certificate_rule(SERIAL, "192.168.100.7", zone="wan")
    assert database.live == database.disk == {}
    apply.assert_not_awaited()


@pytest.mark.asyncio
async def test_binding_retries_target_publication_after_a_confirmed_packet_move(
    env, monkeypatch
):
    from api.certificates.network import ip_binding as ib

    manager, database = env
    rid, journal, members, state = await _packet_migration(env, monkeypatch)
    binding = ib.CertificateIPBinding(
        certificate_serial=SERIAL,
        ip_address="192.168.1.5",
        zone="admin",
        firewall_rule_id=rid,
    )
    await database.set(f"cert_ip_binding:{SERIAL}", binding.model_dump(mode="json"))
    owner = {"device_uuid": None, "certificate_serial": SERIAL}
    await database.set("ip_cert_binding:192.168.1.5", owner)
    monkeypatch.setattr(ib, "_get_db", lambda: database)
    monkeypatch.setattr(fwmod, "firewall_manager", manager)
    binding_manager = ib.CertificateIPBindingManager()
    write = database.set
    refused = False

    async def refuse_once(key, value, **kwargs):
        nonlocal refused
        if key == "ip_cert_binding:192.168.1.6" and not refused:
            refused = True
            return False
        return await write(key, value, **kwargs)

    monkeypatch.setattr(database, "set", refuse_once)
    assert await binding_manager.update_ip(SERIAL, "192.168.1.6", "cert") is False
    assert database.live[f"cert_ip_binding:{SERIAL}"]["ip_address"] == "192.168.1.5"
    assert database.live["ip_cert_binding:192.168.1.5"] == owner
    assert "ip_cert_binding:192.168.1.6" not in database.live
    assert state.installed == {(member, "192.168.1.6") for member in members}
    state.events.clear()
    assert await binding_manager.update_ip(SERIAL, "192.168.1.6", "cert") is True
    assert not state.events
    assert database.live[f"cert_ip_binding:{SERIAL}"]["ip_address"] == "192.168.1.6"
    assert "ip_cert_binding:192.168.1.5" not in database.live
