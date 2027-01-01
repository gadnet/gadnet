import asyncio
import copy
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.routes import internet_access
from api.admin.voice import assistant_context, device_access
from api.admin.voice import assistant_session as sessions
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.device_access import internet_pause_snapshot
from api.auth import security_lock as security_locks
from api.auth.roles.store import role_store
from api.network.internet_access import planner, service, temporary
from api.network.internet_access.models import (
    InternetPolicy,
    InternetProfile,
    InternetRule,
)


class Store:
    def __init__(self, values):
        self.values = copy.deepcopy(values)

    async def get(self, key):
        return copy.deepcopy(self.values.get(key))

    async def set(self, key, value, **kwargs):
        self.values[key] = copy.deepcopy(value)
        return True

    async def confirm_durable_value(self, key, value):
        return self.values.get(key) == value

    async def mget_primary(self, keys):
        return [await self.get(key) for key in keys]


@asynccontextmanager
async def no_lock(*args, **kwargs):
    yield


@pytest.fixture
def setup(monkeypatch):
    profile = InternetProfile(profile_id="a" * 16, name="School")
    original = InternetRule(
        scope="device",
        target="02:ab:cd:00:00:01",
        mode="allowlist",
        profiles=[profile.profile_id],
    )
    policy = InternetPolicy(profiles=[profile], rules=[original])
    store = Store({service.POLICY_KEY: policy.model_dump(mode="json")})
    monkeypatch.setattr(service, "db", store)
    monkeypatch.setattr(temporary, "db", store)
    monkeypatch.setattr(service, "security_lock", no_lock)
    monkeypatch.setattr(temporary, "security_lock", no_lock)
    monkeypatch.setattr(service, "reconcile", AsyncMock(return_value="digest"))
    return store, original


@pytest.mark.asyncio
async def test_expiry_restores_persisted_prior_policy(setup):
    store, original = setup
    blocked = InternetRule(scope="device", target=original.target, mode="block_all")
    await temporary.upsert_temporary(blocked, 60, "admin")
    assert (await service.load_policy()).rules[0].mode == "block_all"
    journal = await store.get(temporary.JOURNAL_KEY)
    assert journal[original.rule_id]["before"] == original.model_dump(mode="json")
    restored = await temporary.expire_temporary_rules(
        await service.load_policy(), datetime.now(UTC) + timedelta(hours=2)
    )
    assert restored.rules[0].model_dump(mode="json") == original.model_dump(mode="json")
    assert await store.get(temporary.JOURNAL_KEY) == {}


@pytest.mark.asyncio
async def test_newer_manual_rule_is_never_overwritten(setup):
    _, original = setup
    await temporary.upsert_temporary(
        InternetRule(scope="device", target=original.target, mode="block_all"),
        15,
        "admin",
    )
    await service.upsert_rule(
        InternetRule(
            scope="device",
            target=original.target,
            mode="allow_all",
            note="manual change",
        ),
        "other-admin",
    )
    restored = await temporary.expire_temporary_rules(
        await service.load_policy(), datetime.now(UTC) + timedelta(hours=2)
    )
    assert restored.rules[0].mode == "allow_all"
    assert restored.rules[0].note == "manual change"


@pytest.mark.asyncio
async def test_extending_temporary_pause_preserves_original_baseline(setup):
    _, original = setup
    await temporary.upsert_temporary(
        InternetRule(scope="device", target=original.target, mode="block_all"),
        15,
        "admin",
    )
    await temporary.upsert_temporary(
        InternetRule(scope="device", target=original.target, mode="block_all"),
        60,
        "admin",
    )
    restored = await temporary.expire_temporary_rules(
        await service.load_policy(), datetime.now(UTC) + timedelta(hours=2)
    )
    assert restored.rules[0].mode == "allowlist"
    assert restored.rules[0].profiles == original.profiles


@pytest.mark.asyncio
async def test_profile_in_use_by_saved_baseline_cannot_be_deleted(setup):
    _, original = setup
    profile_id = original.profiles[0]
    blocked = InternetRule(scope="device", target=original.target, mode="block_all")
    await temporary.upsert_temporary(blocked, 60, "admin")
    assert await service.delete_profile(profile_id, "admin") == [original.rule_id]
    await service.upsert_rule(
        blocked.model_copy(update={"note": "Panel edit"}), "other"
    )
    assert await service.delete_profile(profile_id, "admin") == []


@pytest.mark.asyncio
async def test_failed_extension_keeps_original_expiry(setup, monkeypatch):
    store, original = setup
    blocked = InternetRule(scope="device", target=original.target, mode="block_all")
    await temporary.upsert_temporary(blocked, 15, "admin")
    written = await store.get(temporary.JOURNAL_KEY)
    original_deadline = datetime.fromtimestamp(
        written[original.rule_id]["expires"], UTC
    )
    retry = blocked.model_copy()
    with monkeypatch.context() as override:

        async def fail_policy_write(key, value):
            if key == service.POLICY_KEY:
                return False
            return await Store.set(store, key, value)

        override.setattr(store, "set", fail_policy_write)
        with pytest.raises(RuntimeError, match="persist internet access policy"):
            await temporary.upsert_temporary(retry, 60, "admin")
    assert await service.delete_profile(original.profiles[0], "admin") == [
        original.rule_id
    ]
    assert (
        await temporary.pause_deadline("device", original.target.upper())
        == original_deadline
    )
    restored = await temporary.expire_temporary_rules(
        await service.load_policy(), original_deadline + timedelta(seconds=1)
    )
    assert restored.rules == [original]
    assert await store.get(temporary.JOURNAL_KEY) == {}


@pytest.mark.asyncio
async def test_legacy_missing_profile_leaves_block_and_does_not_stop_other_expiries(
    setup,
):
    store, original = setup
    other_target = "02:00:00:00:00:02"
    for target in (original.target, other_target):
        await temporary.upsert_temporary(
            InternetRule(scope="device", target=target, mode="block_all"), 30, "admin"
        )
    raw = await store.get(service.POLICY_KEY)
    raw["profiles"] = []
    await store.set(service.POLICY_KEY, raw)
    restored = await temporary.expire_temporary_rules(
        await service.load_policy(), datetime.now(UTC) + timedelta(hours=2)
    )
    assert restored.rule_for("device", original.target).mode == "block_all"
    assert restored.rule_for("device", other_target) is None
    assert await store.get(temporary.JOURNAL_KEY) == {}


@pytest.fixture
def chat(setup, monkeypatch):
    _, rule = setup
    inventory = Inventory(
        devices=[{"id": "laptop", "name": "Laptop", "mac": rule.target}],
        profiles=[{"id": rule.profiles[0], "name": "School"}],
        zones=[{"id": "guest", "name": "Goście"}],
        users=[{"id": "ania", "name": "Ania"}],
        roles=[{"id": "children", "name": "Dzieci"}],
    )
    monkeypatch.setattr(sessions, "_conversations", sessions.OrderedDict())
    monkeypatch.setattr(sessions, "_pending", sessions.OrderedDict())
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    monkeypatch.setattr(
        sessions, "load_zone_inventory", AsyncMock(return_value=inventory)
    )

    async def fixture_users(result):
        result.users = list(inventory.users)

    monkeypatch.setattr(assistant_context, "_load_users", fixture_users)
    monkeypatch.setattr(
        assistant_context,
        "_cached_user_directory",
        AsyncMock(return_value=list(inventory.users)),
    )
    monkeypatch.setattr(
        role_store,
        "list_roles",
        AsyncMock(return_value=[SimpleNamespace(slug="children", name="Dzieci")]),
    )
    monkeypatch.setattr(sessions._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(internet_access.audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(internet_access, "_apply", AsyncMock(return_value=True))
    monkeypatch.setattr(service, "status", AsyncMock(return_value={}))
    user, conversation = SimpleNamespace(username="admin"), uuid4()

    def unexpected_model(*args):
        pytest.fail("A direct change must work without the planning model")

    async def plan(prompt, language, identifier=conversation):
        engine = SimpleNamespace(interpret_routine=unexpected_model)
        return await sessions.plan(engine, prompt, identifier, None, user, language)

    async def confirm(proposal, language):
        return await sessions.confirm(
            proposal["confirmation_token"], conversation, None, user, language
        )

    return plan, confirm


@pytest.mark.parametrize(
    ("language", "pause", "named", "followup"),
    [
        (
            "pl",
            "Wstrzymaj internet dla urządzenia Laptop na 30 minut",
            "Do kiedy Laptop ma wstrzymany internet?",
            "Do kiedy ten laptop ma wstrzymany internet?",
        ),
        (
            "en",
            "Pause internet for device Laptop for 30 minutes",
            "When does the internet pause for Laptop end?",
            "When will this laptop get internet back?",
        ),
    ],
)
@pytest.mark.asyncio
async def test_chat_reads_the_redis_deadline_for_a_named_or_recent_device(
    setup, chat, language, pause, named, followup
):
    store, original = setup
    plan, confirm = chat
    assert (await confirm(await plan(pause, language), language))["success"]
    before = copy.deepcopy(store.values)
    expected = await temporary.pause_deadline("device", original.target)
    same = await plan(followup, language)
    explicit = await plan(named, language)
    for reply in (same, explicit):
        assert reply["success"] and not reply.get("requires_confirmation")
        data = reply["details"]["results"][0]["data"]
        assert data["pause_status"] == "scheduled"
        assert data["expires_at"] == expected.isoformat()
        assert "_device_mac" not in repr(reply)
    unrelated = await plan(followup, language, uuid4())
    assert unrelated["needs_clarification"]
    assert store.values == before

    inventory = sessions.load_inventory.return_value
    inventory.devices[0]["mac"] = "02:00:00:00:00:31"
    renamed_identity = await plan(followup, language)
    assert renamed_identity["needs_clarification"]


@pytest.mark.asyncio
async def test_pending_pause_keeps_policy_versions_out_of_model_context(chat):
    plan, _ = chat
    result = await plan("Pause internet for device Laptop for 30 minutes", "en")
    pending = sessions._pending[result["confirmation_token"]]
    context = sessions._pending_model_context(pending.owner)
    parameters = context["proposed_plan"][0]["parameters"]
    assert parameters["name"] == "Laptop"
    assert parameters["minutes"] == 30
    assert {
        "previous_rule",
        "restore_rule",
        "undo_rule",
        "expected_profiles",
    }.isdisjoint(parameters)


@pytest.mark.parametrize(
    ("scope", "target", "pl", "en"),
    [
        (
            "zone",
            "guest",
            "Do kiedy strefa Goście ma wstrzymany internet?",
            "When does the internet pause for zone Goście end?",
        ),
        (
            "user",
            "ania",
            "Kiedy wróci internet dla konta Ani?",
            "When does the internet pause for account Ania end?",
        ),
        (
            "role",
            "children",
            "Do kiedy trwa pauza internetu dla roli Dzieci?",
            "When will role Dzieci get internet back?",
        ),
    ],
)
@pytest.mark.asyncio
async def test_chat_reads_the_pause_for_each_explicit_scope(
    setup, chat, scope, target, pl, en
):
    store, original = setup
    plan, _ = chat
    blocked = InternetRule(scope=scope, target=target, mode="block_all")
    await temporary.upsert_temporary(blocked, 25, "admin")
    before = copy.deepcopy(store.values)
    deadline = await temporary.pause_deadline(scope, target)
    for language, prompt in (("pl", pl), ("en", en)):
        reply = await plan(prompt, language)
        assert reply["success"] and not reply.get("requires_confirmation"), reply
        data = reply["details"]["results"][0]["data"]
        assert data["scope"] == scope
        assert data["pause_status"] == "scheduled"
        assert data["expires_at"] == deadline.isoformat()
    assert store.values == before
    assert await temporary.pause_deadline("device", original.target) is None


@pytest.mark.parametrize(
    ("source", "expected", "other_blocker"),
    [
        ("zone", {"zone"}, True),
        ("account", {"user"}, False),
        ("roles", {"role"}, True),
        ("own_rule", set(), False),
    ],
)
@pytest.mark.asyncio
async def test_device_pause_uses_applied_precedence(
    setup, chat, monkeypatch, source, expected, other_blocker
):
    store, original = setup
    plan, _ = chat
    if source != "own_rule":
        await service.delete_rule(original.rule_id, "admin")
    blocked = [("zone", "guest")]
    members = {"school": {"ania"}, "family": {"ania"}, "night": {"ania"}}
    if source in {"roles", "account"}:
        blocked.extend([("role", "school"), ("role", "family")])
    if source == "account":
        blocked.append(("user", "ania"))
    if source == "roles":
        await service.upsert_rule(
            InternetRule(scope="role", target="night", mode="block_all"), "admin"
        )
    for offset, (scope, target) in enumerate(blocked):
        await temporary.upsert_temporary(
            InternetRule(scope=scope, target=target, mode="block_all"),
            15 + offset,
            "admin",
        )
    zones = {"guest": SimpleNamespace(internet_access=source != "zone")}
    rendered = planner.build_plan(
        await service.load_policy(),
        datetime.now(UTC),
        user_macs={"ania": [original.target]},
        role_members=members,
    )
    monkeypatch.setattr(service, "stable_applied_plan", lambda: rendered)
    monkeypatch.setattr(service, "_zones", AsyncMock(return_value=zones))
    monkeypatch.setattr(
        device_access, "_pause_device_zone", AsyncMock(return_value="guest")
    )
    await store.set(
        service.STATE_KEY, {"digest": rendered.digest(service._zone_inputs(zones))}
    )
    for language, prompt in (
        ("pl", "Kiedy wróci internet dla Laptop?"),
        ("en", "When will Laptop get internet back?"),
    ):
        reply = await plan(prompt, language)
        assert reply["success"], reply
        data = reply["details"]["results"][0]["data"]
        rows = data.get("inherited_pauses", [])
        assert {row["scope"] for row in rows} == expected
        assert data.get("other_blocker", False) is other_blocker
        assert "expires_at" not in data
        if source == "roles":
            assert {row["target"] for row in rows} == {"school", "family"}
        if source == "own_rule":
            assert data["pause_status"] == "absent"
            continue
        for row in rows:
            deadline = await temporary.pause_deadline(row["scope"], row["target"])
            assert row["expires_at"] == deadline.isoformat()


@pytest.mark.parametrize("reason", ["zone", "digest", "revision"])
@pytest.mark.asyncio
async def test_unverified_inherited_pause_returns_no_deadline(
    setup, monkeypatch, reason
):
    store, original = setup
    await service.delete_rule(original.rule_id, "admin")
    rule = InternetRule(scope="zone", target="guest", mode="block_all")
    await temporary.upsert_temporary(rule, 30, "admin")
    zones = {"guest": SimpleNamespace(internet_access=True)}
    rendered = planner.build_plan(await service.load_policy(), datetime.now(UTC))
    monkeypatch.setattr(service, "stable_applied_plan", lambda: rendered)
    monkeypatch.setattr(service, "_zones", AsyncMock(return_value=zones))
    monkeypatch.setattr(
        device_access,
        "_pause_device_zone",
        AsyncMock(return_value=None if reason == "zone" else "guest"),
    )
    digest = rendered.digest(service._zone_inputs(zones))
    await store.set(
        service.STATE_KEY, {"digest": "stale" if reason == "digest" else digest}
    )
    if reason == "revision":
        await temporary.upsert_temporary(rule.model_copy(), 60, "admin")
    result = await internet_pause_snapshot("Laptop", original.target, "en")
    assert not result["success"]
    assert result["data"]["pause_status"] == "unavailable"
    assert "expires_at" not in result["data"]


@pytest.mark.asyncio
async def test_elapsed_deadline_is_reported_until_policy_restores(setup):
    store, original = setup
    await temporary.upsert_temporary(
        InternetRule(scope="device", target=original.target, mode="block_all"),
        30,
        "admin",
    )
    records = await store.get(temporary.JOURNAL_KEY)
    deadline = datetime.now(UTC) - timedelta(minutes=1)
    records[original.rule_id]["expires"] = deadline.timestamp()
    await store.set(temporary.JOURNAL_KEY, records)
    due = await internet_pause_snapshot("Laptop", original.target, "en")
    assert due["data"]["pause_status"] == "due"
    assert due["data"]["expires_at"] == deadline.isoformat()
    assert await store.get(temporary.JOURNAL_KEY) == records

    await temporary.expire_temporary_rules(
        await service.load_policy(), datetime.now(UTC)
    )
    absent = await internet_pause_snapshot("Laptop", original.target, "en")
    assert absent["success"] and absent["data"]["pause_status"] == "absent"
    assert "expires_at" not in absent["data"]


@pytest.mark.parametrize("reason", ["missing", "outage", "malformed"])
@pytest.mark.asyncio
async def test_pause_deadline_reports_unavailable_when_unverified(
    setup, monkeypatch, reason
):
    store, original = setup
    await temporary.upsert_temporary(
        InternetRule(scope="device", target=original.target, mode="block_all"),
        30,
        "admin",
    )
    if reason == "outage":
        monkeypatch.setattr(store, "mget_primary", AsyncMock(side_effect=OSError))
    else:
        records = await store.get(temporary.JOURNAL_KEY)
        if reason == "missing":
            records = None
        else:
            records[original.rule_id]["expires"] = float("nan")
        await store.set(temporary.JOURNAL_KEY, records)
    result = await internet_pause_snapshot("Laptop", original.target, "pl")
    assert not result["success"]
    assert result["data"]["pause_status"] == "unavailable"
    assert "expires_at" not in result["data"]


@pytest.mark.asyncio
async def test_restore_after_extending_pause_recovers_the_baseline(setup, chat):
    _, original = setup
    plan, confirm = chat
    for duration in (15, 60):
        proposal = await plan(
            f"Pause internet for device Laptop for {duration} minutes", "en"
        )
        response = await confirm(proposal, "en")
        assert response["success"]
        assert "_internet_restore" not in repr(response)
    restore = await plan("Restore previous internet access for device Laptop", "en")
    assert (await confirm(restore, "en"))["success"]
    rule = (await service.load_policy()).rule_for(original.scope, original.target)
    assert rule.mode == original.mode and rule.profiles == original.profiles
    assert not (
        await plan("Restore previous internet access for device Laptop", "en")
    ).get("requires_confirmation")


@pytest.mark.asyncio
async def test_resume_then_restore_recovers_rule_from_before_the_pause(setup, chat):
    _, original = setup
    plan, confirm = chat
    for prompt in (
        "Pause internet for device Laptop for 30 minutes",
        "Allow internet for device Laptop",
        "Restore previous internet access for device Laptop",
    ):
        assert (await confirm(await plan(prompt, "en"), "en"))["success"]
    rule = (await service.load_policy()).rule_for(original.scope, original.target)
    assert rule.mode == original.mode and rule.profiles == original.profiles


@pytest.mark.parametrize(
    ("language", "pause", "restore"),
    [
        (
            "en",
            "Pause internet for device Laptop for 30 minutes",
            "Restore previous internet access for device Laptop",
        ),
        (
            "pl",
            "Wstrzymaj internet dla urządzenia Laptop na 30 minut",
            "Przywróć poprzedni dostęp do internetu dla urządzenia Laptop",
        ),
    ],
)
@pytest.mark.parametrize("panel_edit", ["before_pause", "before_restore", None])
@pytest.mark.asyncio
async def test_confirmed_pause_and_restore_respect_live_panel_edits(
    setup, chat, language, pause, restore, panel_edit
):
    store, original = setup
    plan, confirm = chat
    paused = await plan(pause, language)
    if panel_edit == "before_pause":
        await internet_access.put_internet_rule(
            internet_access.InternetRuleInput(
                scope="device", target=original.target, mode="allow_all", note="Panel"
            ),
            current_user=SimpleNamespace(username="other"),
        )
        response = await confirm(paused, language)
        assert not response["success"]
        assert "profile changed" in response["message"]
        assert (await service.load_policy()).rules[0].note == "Panel"
        assert await store.get(temporary.JOURNAL_KEY) is None
        service.reconcile.assert_not_awaited()
        return

    response = await confirm(paused, language)
    assert response["success"] and "_internet_rule" not in repr(response)
    assert (await service.load_policy()).rules[0].mode == "block_all"
    unrelated = await plan(restore, language, uuid4())
    assert not unrelated.get("requires_confirmation")
    proposed = await plan(restore, language)
    if panel_edit == "before_restore":
        await service.delete_rule(original.rule_id, "other")
        response = await confirm(proposed, language)
        assert not response["success"]
        assert (await service.load_policy()).rules == []
        stale = await plan(restore, language)
        assert not stale.get("requires_confirmation")
        return

    response = await confirm(proposed, language)
    assert response["success"]
    restored = (await service.load_policy()).rules[0]
    assert restored.mode == original.mode and restored.profiles == original.profiles


@pytest.mark.asyncio
async def test_profile_changed_after_confirmation_was_prepared(setup, chat):
    _, original = setup
    plan, confirm = chat
    proposed = await plan("Allow only internet profile School for device Laptop", "en")
    profile = (await service.load_policy()).profiles[0]
    await service.upsert_profile(
        profile.model_copy(update={"domains": ["elsewhere.test"]}), "other"
    )
    response = await confirm(proposed, "en")
    assert not response["success"]
    assert "profile changed" in response["message"]
    assert (await service.load_policy()).rules == [original]
    internet_access._apply.assert_not_awaited()


@pytest.mark.asyncio
async def test_restore_cannot_delete_a_new_rule_with_the_same_id(setup, chat):
    store, original = setup
    plan, confirm = chat
    await service.delete_rule(original.rule_id, "other")
    proposed = await plan("Allow internet for device Laptop", "en")
    assert (await confirm(proposed, "en"))["success"]
    restore = await plan("Restore previous internet access for device Laptop", "en")
    panel = await service.upsert_rule(
        InternetRule(scope="device", target=original.target, mode="block_all"),
        "other",
    )
    assert not (await confirm(restore, "en"))["success"]
    assert await store.get(service.POLICY_KEY) == panel.model_dump(mode="json")


@pytest.mark.asyncio
async def test_confirmation_stops_when_the_durable_policy_cannot_be_verified(
    setup, chat, monkeypatch
):
    store, original = setup
    plan, confirm = chat
    prompt = "Allow internet for device Laptop"
    proposed = await plan(prompt, "en")
    monkeypatch.setattr(store, "confirm_durable_value", AsyncMock(return_value=False))
    response = await confirm(proposed, "en")
    assert not response["success"]
    assert "could not be verified" in response["message"]
    assert (await service.load_policy()).rules == [original]
    internet_access._apply.assert_not_awaited()
    assert not (await plan(prompt, "en")).get("requires_confirmation")


@pytest.mark.asyncio
async def test_waiting_confirmation_checks_policy_after_the_panel_writer(
    setup, chat, monkeypatch, tmp_path
):
    _, original = setup
    plan, confirm = chat
    monkeypatch.setattr(security_locks, "_lock_directory", lambda: tmp_path)
    monkeypatch.setattr(service, "security_lock", security_locks.security_lock)
    monkeypatch.setattr(temporary, "security_lock", security_locks.security_lock)
    proposed = await plan("Allow internet for device Laptop", "en")
    panel_rule = InternetRule(
        scope="device", target=original.target, mode="block_all", note="Panel"
    )
    async with security_locks.security_lock("internet-policy:all"):
        confirming = asyncio.create_task(confirm(proposed, "en"))
        await asyncio.sleep(0)
        assert not confirming.done()
        await service.upsert_rule(panel_rule, "other")
    response = await asyncio.wait_for(confirming, timeout=1)
    assert not response["success"]
    assert (await service.load_policy()).rules == [panel_rule]
    internet_access._apply.assert_not_awaited()
