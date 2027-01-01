import asyncio
import copy
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from api.admin.voice import assistant_actions as actions
from api.admin.voice import assistant_session as sessions
from api.admin.voice.assistant_context import Clarification, Inventory
from api.admin.voice.assistant_models import RoutineCommand, RoutinePlan
from api.admin.voice.help_catalog import READ_EXAMPLES


@pytest.fixture
def inventory():
    return Inventory(
        devices=[
            {
                "id": "phone1",
                "name": "Telefon admina",
                "mac": "02:00:00:00:00:01",
                "zone": "admin",
                "owner": "admin",
            }
        ],
        users=[
            {"id": "admin", "name": "Administrator", "roles": ["admin"]},
            {"id": "ania", "name": "Ania", "roles": ["user"]},
        ],
        zones=[{"id": "admin", "name": "Admin"}, {"id": "trusted", "name": "Zaufana"}],
    )


@pytest.fixture(autouse=True)
def isolated_context(monkeypatch):
    monkeypatch.setattr(sessions, "_conversations", sessions.OrderedDict())
    monkeypatch.setattr(sessions, "_pending", sessions.OrderedDict())
    monkeypatch.setattr(sessions._audit, "_safe_log_audit", AsyncMock())


def test_references_and_ambiguity_are_resolved_from_inventory(inventory):
    assert inventory.resolve("device", "mu", {"device": "phone1"})["id"] == "phone1"
    assert inventory.resolve("zone", "zaufanej", {})["id"] == "trusted"
    inventory.devices.append(
        {"id": "phone2", "name": "Telefon admina", "mac": "02:00:00:00:00:02"}
    )
    with pytest.raises(Clarification):
        inventory.resolve("device", "telefon admina", {})
    with pytest.raises(Clarification):
        inventory.resolve("device", "mu", {})


def test_model_context_omits_duplicate_addresses_but_execution_inventory_keeps_them(
    inventory,
):
    inventory.devices[0].update(
        ip="192.0.2.10", hostname="Telefon admina", type="mobile"
    )
    context = inventory.model_context("phone address", {})
    assert "ip" not in context["devices"][0]
    assert "mac" not in context["devices"][0]
    assert context["devices"][0]["id"] == "phone1"
    assert inventory.resolve("device", "phone1", {})["ip"] == "192.0.2.10"


def test_device_typo_requires_a_unique_near_match(inventory):
    assert inventory.resolve("device", "telefo admina", {})["id"] == "phone1"
    inventory.devices.append(
        {"id": "phone2", "name": "Telefon adminb", "mac": "02:00:00:00:00:02"}
    )
    with pytest.raises(Clarification, match="Choose"):
        inventory.resolve("device", "telefo admina", {})
    assert inventory.resolve("device", "Telefon admina", {})["id"] == "phone1"


def test_model_read_prefers_full_device_names_and_keeps_distinct_mentions():
    inventory = Inventory(
        devices=[
            {"id": "laptop1", "name": "Laptop", "type": "laptop"},
            {"id": "laptop2", "name": "Laptop Pro", "type": "laptop"},
        ]
    )
    assert inventory.mentioned_read_devices("Which zone has Laptop Pro?", "admin") == {
        "laptop2"
    }
    assert inventory.mentioned_read_devices(
        "Traffic from Laptop to Laptop Pro", "admin"
    ) == {"laptop1", "laptop2"}
    inventory.devices.append({"id": "laptop3", "name": "Laptop Pro", "type": "laptop"})
    assert (
        inventory.mentioned_read_devices("Which zone has Laptop Pro?", "admin") == set()
    )


def test_phone_owner_description_resolves_real_hostname_without_guessing(inventory):
    phone = inventory.devices[0]
    phone.update(name="Mi-10T", hostname="Mi-10T", type="unknown", owner="admin")
    inventory.devices.append(
        {"id": "laptop1", "name": "MICHAL-LAPTOP", "type": "laptop", "owner": "admin"}
    )
    for query in ["telefon admina", "telefo admina", "phone admin"]:
        assert inventory.resolve("device", query, {})["id"] == "phone1"
    with pytest.raises(Clarification):
        inventory.resolve("device", "telefon Ani", {})
    inventory.devices.append(
        {"id": "phone2", "name": "Other phone", "type": "phone", "owner": "admin"}
    )
    with pytest.raises(Clarification, match="Choose"):
        inventory.resolve("device", "telefon admina", {})


def test_context_keeps_owner_devices_beyond_the_inventory_window(inventory):
    inventory.devices = [
        {"id": f"device{i}", "name": f"Device {i}", "owner": "admin"} for i in range(60)
    ] + [{"id": "anias_phone", "name": "Pixel", "owner": "ania", "type": "phone"}]
    context = inventory.model_context("Wyłącz internet w telefonie Ani", {})
    assert "anias_phone" in {row["id"] for row in context["devices"]}
    assert context["inventory_is_partial"] is True
    assert context["counts"]["devices"] == 61
    assert len(context["devices"]) <= 16


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Pokaż listę urządzeń.", "list_devices"),
        ("Czy możesz wymienić moje urządzenia?", "list_devices"),
        ("List all users", "list_users"),
        ("Pokaż strefy", "list_zones"),
        ("Sprawdź stan internetu", "get_status"),
        ("Ile urządzeń jest w sieci?", "list_devices"),
        ("Ile jest urządzeń w sieci?", "list_devices"),
        ("Ile mam urządzeń?", "list_devices"),
        ("How many devices are on the network?", "list_devices"),
    ],
)
def test_simple_reads_do_not_start_a_model(prompt, operation, monkeypatch):
    from api.admin.voice.engine import VoiceEngine

    engine = VoiceEngine()
    monkeypatch.setattr(engine, "is_available", lambda: pytest.fail("Model started"))
    result = engine.interpret_routine(prompt, {}, [])
    assert len(result.steps) == 1
    assert result.steps[0].operation == operation


@pytest.mark.parametrize(
    "prompt",
    [
        "admin what devices has",
        "What devices does admin have?",
        "Which devices does admin own?",
        "List devices owned by admin",
        "Jakie urządzenia ma admin?",
        "admin jakie ma urządzenia?",
        "Ile admin ma urzadznia?",
        "Pokaż urządzenia użytkownika admin",
    ],
)
@pytest.mark.asyncio
async def test_owner_device_question_skips_model_and_filters_full_inventory(
    prompt, inventory, monkeypatch
):
    from api.admin.voice import maintenance
    from api.admin.voice.engine import VoiceEngine

    inventory.devices += [
        {"id": "other", "name": "Other", "owner": "ania"},
        {"id": "unowned", "name": "Unowned"},
    ] + [{"id": f"owned{i}", "name": f"Owned {i}", "owner": "admin"} for i in range(20)]
    load = AsyncMock(return_value=inventory)
    monkeypatch.setattr(sessions, "load_inventory", load)
    monkeypatch.setattr(
        maintenance, "status", lambda: pytest.fail("Model context was loaded")
    )
    engine = VoiceEngine()
    monkeypatch.setattr(engine, "is_available", lambda: pytest.fail("Model started"))
    result = await sessions.plan(
        engine, prompt, "session", None, SimpleNamespace(username="admin"), "en"
    )
    load.assert_awaited_once_with(read_only=True)
    assert result["success"] is True
    rows = result["details"]["results"][0]["data"]
    assert len(rows) == 21
    assert all(row["owner"] == "admin" for row in rows)
    assert not result.get("requires_confirmation")


@pytest.mark.parametrize(
    "prompt",
    [
        "admin what devices has and block phone",
        "List devices owned by admin then delete user",
        "Do not list devices owned by admin",
    ],
)
def test_owner_read_shortcut_rejects_extra_instructions(prompt):
    from api.admin.voice.intent import owned_devices_request

    assert owned_devices_request(prompt) is None


def test_owner_read_shortcut_preserves_account_identifier():
    from api.admin.voice.intent import owned_devices_request

    command = owned_devices_request("What devices does Alex.Smith_2 have?")
    assert command is not None
    assert command.target == "Alex.Smith_2"


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Sieci status sprawdź", "get_status"),
        ("Urządzenia w sieci pokaż", "list_devices"),
        ("Domowników wyświetl", "list_household_members"),
        ("Strefy jakie są?", "list_zones"),
        ("Jakie mam strefy?", "list_zones"),
        ("Jak mam strefy?", "list_zones"),
        ("Pokaż strefy z urządzeniami", "list_zone_devices"),
        ("jakie ma strefy i jakie są urzadzenia w nich", "list_zone_devices"),
        ("Urządzenia w każdej strefie pokaż", "list_zone_devices"),
        ("Show zones and the devices in them", "list_zone_devices"),
        ("Show devices in each zone", "list_zone_devices"),
        ("What zones do I have and what devices are in them?", "list_zone_devices"),
        ("What zones do I have?", "list_zones"),
        ("DNS polityki pokaż", "list_policies"),
        ("Reguły internetu wyświetl", "list_internet_rules"),
        ("Czy działa pośrednik IPP?", "get_printing_status"),
        ("Czy proxy IPP nasłuchuje?", "get_printing_status"),
        ("Is the IPP proxy listening?", "get_printing_status"),
        ("Telefon jakie ma IP?", "get_device"),
        ("mój adres ip", "get_device"),
        ("Jak mam adres", "get_device"),
        ("A w jakiej jest strefie?", "get_device"),
    ],
)
def test_quick_reads_use_the_topic_regardless_of_word_order(prompt, operation):
    from api.admin.voice.intent import quick_read_request

    command = quick_read_request(prompt, "admin")
    assert command is not None
    assert command.operation == operation


_CHANGE_EXAMPLES = {
    "create_user": "Utwórz użytkownika «Nowa Osoba»",
    "disable_user": "Wyłącz konto użytkownika Ania",
    "enable_user": "Włącz konto użytkownika Ania",
    "assign_owner": "Przypisz urządzenie Laptop do użytkownika Ania",
    "clear_owner": "Usuń właściciela urządzenia Laptop",
    "move_device": "Przenieś urządzenie Laptop do strefy Zaufana",
    "authorize_device": "Autoryzuj urządzenie Laptop w strefie Zaufana",
    "rename_device": "Zmień nazwę urządzenia Laptop na «Laptop Ani»",
    "block_device": "Zablokuj urządzenie Laptop na 60 minut",
    "assign_policy": "Przypisz politykę DNS «Dla dzieci» do strefy Gościnna",
    "remove_policy": "Usuń przypisanie polityki DNS dla urządzenia Laptop",
    "restore_policy": "Przywróć poprzednią politykę DNS dla urządzenia Laptop",
    "pause_internet": "Wstrzymaj internet dla urządzenia Laptop na 30 minut",
    "resume_internet": "Włącz internet dla urządzenia Laptop",
    "restore_internet": "Przywróć poprzedni dostęp do internetu dla urządzenia Laptop",
    "apply_internet_profile": "Ustaw dostęp tylko do profilu Nauka dla urządzenia Laptop",
    "create_one_way_connection": "Utwórz jednokierunkowe połączenie z «Laptop Admina» do «Drukarka Dom» TCP 631",
}

_READ_EXAMPLES = {
    operation: examples[0] for operation, examples in READ_EXAMPLES.items()
}
_ENGLISH_EXAMPLES = {
    **{operation: examples[1] for operation, examples in READ_EXAMPLES.items()},
    "create_user": "Create a person «New Person»",
    "disable_user": "Disable account for Ania",
    "enable_user": "Enable account for Ania",
    "assign_owner": "Assign device Laptop to person Ania",
    "clear_owner": "Clear owner of device Laptop",
    "move_device": "Move device Laptop to zone Trusted",
    "authorize_device": "Authorize device Laptop in zone Trusted",
    "rename_device": "Rename device Laptop to «Ania and Bo Laptop»",
    "block_device": "Block device Laptop for 60 minutes",
    "assign_policy": "Assign DNS policy «For children» to zone Guest",
    "remove_policy": "Remove DNS policy assignment for device Laptop",
    "restore_policy": "Restore previous DNS policy for device Laptop",
    "pause_internet": "Pause internet for device Laptop for 30 minutes",
    "resume_internet": "Allow internet for device Laptop",
    "restore_internet": "Restore previous internet access for device Laptop",
    "apply_internet_profile": "Allow only internet profile Study for device Laptop",
    "create_one_way_connection": "Create a one-way connection from «Admin Laptop» to «Home Printer» TCP 631",
}


def test_every_supported_operation_has_a_quick_path():
    from api.admin.voice.assistant_models import OPERATIONS, READ_OPERATIONS
    from api.admin.voice.command_intent import quick_change_request
    from api.admin.voice.intent import quick_read_request

    assert set(_READ_EXAMPLES) == READ_OPERATIONS
    assert set(_READ_EXAMPLES) | _CHANGE_EXAMPLES.keys() == set(OPERATIONS)
    for operation, prompt in _READ_EXAMPLES.items():
        command = quick_read_request(prompt, "admin")
        assert command is not None and command.operation == operation, prompt
    for operation, prompt in _CHANGE_EXAMPLES.items():
        command = quick_change_request(prompt)
        assert command is not None and command.operation == operation, prompt


def test_read_help_examples_reach_the_admin_chat_read_dispatch():
    for operation, prompts in READ_EXAMPLES.items():
        for language, prompt in zip(("pl", "en"), prompts, strict=True):
            conversation = uuid4()
            reply = sessions.informational_reply(
                prompt, "admin", conversation, language
            )
            assert reply is None, (language, prompt)
            command = sessions.direct_request(prompt, "admin", conversation)
            assert (
                isinstance(command, RoutineCommand) and command.operation == operation
            ), (
                language,
                prompt,
            )


@pytest.mark.parametrize(
    "prompt",
    [
        "Gdzie jestem zalogowana?",
        "Show my active sessions",
        "Ile mam sesji?",
        "How many active sessions do I have?",
    ],
)
def test_own_sessions_target_the_current_account(prompt):
    from api.admin.voice.assistant_models import REQUEST_ACCOUNT
    from api.admin.voice.intent import quick_read_request

    command = quick_read_request(prompt, "admin")
    assert (command.operation, command.target) == (
        "get_account_sessions",
        REQUEST_ACCOUNT,
    )


@pytest.mark.parametrize(
    "prompt",
    [
        "Ile mam sesji? Ile sesji ma Ola?",
        "How many sessions do I have? Show active sessions for Ola",
    ],
)
def test_own_and_named_account_reads_keep_distinct_targets(prompt):
    from api.admin.voice.assistant_models import REQUEST_ACCOUNT
    from api.admin.voice.command_intent import quick_plan_request

    plan = quick_plan_request(prompt, "admin")
    assert isinstance(plan, RoutinePlan)
    assert [(step.operation, step.target) for step in plan.steps] == [
        ("get_account_sessions", REQUEST_ACCOUNT),
        ("get_account_sessions", "Ola"),
    ]


def test_named_device_presence_keeps_explicit_compound_boundaries():
    from api.admin.voice.command_intent import quick_plan_request

    plan = quick_plan_request(
        'Is "Office and Lab" online? Is the Browser relay connected?', "admin"
    )
    assert isinstance(plan, RoutinePlan)
    device, relay = plan.steps
    assert (device.operation, device.target, device.presence_only) == (
        "get_device",
        "Office and Lab",
        True,
    )
    assert relay.operation == "get_browser_relay_status"


def test_ca_download_question_keeps_a_following_zone_question_separate():
    from api.admin.voice.command_intent import quick_plan_request

    plan = quick_plan_request(
        'Does the setup portal serve the correct Root CA and does the "Office and Lab" zone have internet access?',
        "admin",
    )
    assert isinstance(plan, RoutinePlan)
    ca, internet = plan.steps
    assert ca.operation == "get_distributed_ca_status"
    assert (internet.operation, internet.target) == (
        "get_zone_internet_access",
        "Office and Lab",
    )


@pytest.mark.parametrize(
    "prompt",
    [
        "Pokaż strefy i ile urządzeń jest w każdej strefie?",
        "List zones and how many devices are in each zone?",
    ],
)
def test_zone_inventory_and_zone_statistics_are_distinct_steps(prompt):
    from api.admin.voice.command_intent import quick_plan_request

    plan = quick_plan_request(prompt, "admin")
    assert isinstance(plan, RoutinePlan)
    assert [step.operation for step in plan.steps] == [
        "list_zones",
        "get_zone_statistics",
    ]


@pytest.mark.parametrize(
    ("prompt", "operations"),
    [
        ("Czy WAN ma IPv4 i IPv6?", ["get_wan_address", "get_wan_ipv6_address"]),
        (
            "Pokaż adresy IPv6 oraz IPv4 na wanie",
            ["get_wan_ipv6_address", "get_wan_address"],
        ),
        (
            "Mam IPv4 i IPv6 na W A N-ie?",
            ["get_wan_address", "get_wan_ipv6_address"],
        ),
        (
            "What are my WAN IPv4 and IPv6 addresses?",
            ["get_wan_address", "get_wan_ipv6_address"],
        ),
        (
            "Does the WAN have IPv4 and IPv6?",
            ["get_wan_address", "get_wan_ipv6_address"],
        ),
        (
            "IPv6 and IPv4 on the WAN",
            ["get_wan_ipv6_address", "get_wan_address"],
        ),
        (
            "What are my WAN IPv4 and IPv6 addresses? Then show Redis status.",
            ["get_wan_address", "get_wan_ipv6_address", "get_redis_health"],
        ),
        (
            "Pokaż bramy domyślne IPv6 oraz IPv4 na wanie",
            ["get_wan_ipv6_gateway", "get_wan_ipv4_gateway"],
        ),
        (
            "What are my WAN IPv4 and IPv6 gateways? Then show Redis status.",
            ["get_wan_ipv4_gateway", "get_wan_ipv6_gateway", "get_redis_health"],
        ),
        (
            "Show IPv6 and IPv4 default gateways on the WAN",
            ["get_wan_ipv6_gateway", "get_wan_ipv4_gateway"],
        ),
        ("Obie bramy WAN", ["get_wan_ipv4_gateway", "get_wan_ipv6_gateway"]),
        ("Both WAN gateways", ["get_wan_ipv4_gateway", "get_wan_ipv6_gateway"]),
    ],
)
def test_wan_both_address_families_expand_to_ordered_live_reads(prompt, operations):
    from api.admin.voice.command_intent import quick_plan_request

    plan = quick_plan_request(prompt, "admin")
    assert isinstance(plan, RoutinePlan) and plan.question is None
    assert [step.operation for step in plan.steps] == operations
    assert all(step.target is None for step in plan.steps)


def test_dual_wan_read_preserves_following_confirmation_step():
    from api.admin.voice.command_intent import quick_plan_request

    plan = quick_plan_request(
        "Pokaż IPv4 i IPv6 na WAN, potem zablokuj urządzenie «Laptop»", "admin"
    )
    assert isinstance(plan, RoutinePlan) and plan.question is None
    assert [step.operation for step in plan.steps] == [
        "get_wan_address",
        "get_wan_ipv6_address",
        "block_device",
    ]
    assert plan.steps[-1].target == "Laptop"


def test_pairs_of_supported_operations_keep_every_step_in_order():
    from itertools import permutations

    from api.admin.voice.command_intent import quick_plan_request

    cases = (
        ({**_READ_EXAMPLES, **_CHANGE_EXAMPLES}, ("; ", ", a następnie ", " i ")),
        (_ENGLISH_EXAMPLES, ("; ", ", and then ", " and ")),
    )
    for examples, separators in cases:
        assert examples.keys() == _ENGLISH_EXAMPLES.keys()
        for first, second in permutations(examples, 2):
            for separator in separators:
                prompt = separator.join(
                    examples[op].rstrip("?") for op in (first, second)
                )
                plan = quick_plan_request(prompt, "admin")
                assert isinstance(plan, RoutinePlan), prompt
                assert [step.operation for step in plan.steps] == [
                    first,
                    second,
                ], prompt


@pytest.mark.parametrize(
    ("prompt", "operations"),
    [
        (
            "Pokaż strefy, użytkowników i polityki DNS",
            ["list_zones", "list_users", "list_policies"],
        ),
        (
            "Show devices and users; check network status",
            ["list_devices", "list_users", "get_status"],
        ),
        (
            "Pokaż strefy i urządzenia w nich, sprawdź status sieci",
            ["list_zone_devices", "get_status"],
        ),
        ("Włącz konto Ania; jeśli router działa, wyłącz konto Ania", []),
        ("Show zones and disable Ania or disable Bo", []),
        (
            "Is my WAN using DHCP or PPPoE, then block device Laptop",
            ["get_wan_connection_status", "block_device"],
        ),
        (
            "If my WAN uses DHCP or PPPoE, block device Laptop",
            [],
        ),
        (
            "Is my WAN using DHCP or PPPoE; block device Laptop or block device Phone",
            [],
        ),
        ("Pokaż strefy; pokaż strefy", []),
    ],
)
def test_compound_clauses_support_lists_and_refuse_ambiguous_changes(
    prompt, operations
):
    from api.admin.voice.command_intent import quick_plan_request

    plan = quick_plan_request(prompt, "admin")
    assert isinstance(plan, RoutinePlan)
    assert [step.operation for step in plan.steps] == operations
    assert bool(plan.question) == (not operations)


def test_compound_plan_is_bounded():
    from api.admin.voice.command_intent import quick_plan_request

    prompts = list(_READ_EXAMPLES.values())[:7]
    plan = quick_plan_request("; ".join(prompts[:6]), "admin")
    assert isinstance(plan, RoutinePlan) and len(plan.steps) == 6
    plan = quick_plan_request("; ".join(prompts), "admin")
    assert isinstance(plan, RoutinePlan) and plan.question and not plan.steps


@pytest.mark.parametrize("operation,prompt", _CHANGE_EXAMPLES.items())
@pytest.mark.parametrize("language", ["pl", "en"])
@pytest.mark.asyncio
async def test_quick_changes_dispatch_once_after_confirmation(
    operation, prompt, language, inventory, monkeypatch
):
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    prepare = AsyncMock(
        return_value=actions.PreparedStep(
            operation=operation, label=operation, params={"username": "new"}
        )
    )
    execute = AsyncMock(return_value={"success": True, "message": "Completed"})
    monkeypatch.setattr(actions, "prepare", prepare)
    monkeypatch.setattr(actions, "execute", execute)
    engine = SimpleNamespace(
        interpret_routine=lambda *args: pytest.fail("Model started")
    )
    prompt = _ENGLISH_EXAMPLES[operation] if language == "en" else prompt
    identifier, user = uuid4(), SimpleNamespace(username="admin")
    prefix = "Proszę, " if language == "pl" else "Could you please "
    result = await sessions.plan(
        engine, prefix + prompt, identifier, None, user, language
    )
    assert result["requires_confirmation"]
    assert result["confirmation_token"]
    assert prepare.await_args.args[0].operation == operation
    execute.assert_not_awaited()
    token = result["confirmation_token"]
    confirmed = await sessions.confirm(token, identifier, None, user, language)
    assert confirmed["success"]
    assert await sessions.confirm(token, identifier, None, user, language) == confirmed
    execute.assert_awaited_once()
    assert execute.await_args.args[0].operation == operation


@pytest.mark.parametrize(
    "prompt",
    [
        "Nie blokuj urządzenia Laptop",
        "Zablokuj urządzenie Laptop i zmień strefę",
        "Zablokuj urządzenie Laptop na 0 minut",
        "Block device Laptop for 12 seconds",
    ],
)
def test_quick_changes_require_an_unambiguous_action_and_duration(prompt):
    from api.admin.voice.command_intent import quick_change_request

    assert quick_change_request(prompt) is None


@pytest.mark.parametrize(
    ("operation", "handler", "params", "expected"),
    [
        (
            "create_user",
            "users.create_user",
            {"username": "family", "roles": ["user"]},
            {"username": "family", "roles": ["user"]},
        ),
        (
            "disable_user",
            "users.disable_user",
            {"target": "ania"},
            {"username": "ania"},
        ),
        ("enable_user", "users.enable_user", {"target": "ania"}, {"username": "ania"}),
        (
            "assign_owner",
            "devices.set_device_owner",
            {"target": "phone1", "owner": "ania"},
            {"device_id": "phone1", "username": "ania"},
        ),
        (
            "clear_owner",
            "devices.set_device_owner",
            {"target": "phone1", "owner": None},
            {"device_id": "phone1", "username": None},
        ),
        (
            "rename_device",
            "devices.update_device_name",
            {"target": "phone1", "new_name": "Family phone"},
            {"device_id": "phone1", "name": "Family phone"},
        ),
        (
            "move_device",
            "devices.assign_device_to_zone",
            {
                "target": "phone1",
                "mac": "02:00:00:00:00:01",
                "name": "Phone",
                "zone": "trusted",
            },
            {"device_mac": "02:00:00:00:00:01", "zone_id": "trusted"},
        ),
        (
            "authorize_device",
            "devices.authorize_device",
            {"mac": "02:00:00:00:00:01", "zone": "trusted"},
            {"mac_address": "02:00:00:00:00:01", "zone": "trusted"},
        ),
        (
            "block_device",
            "devices.block_device",
            {"mac": "02:00:00:00:00:01", "duration": "1h"},
            {"mac_address": "02:00:00:00:00:01", "duration": "1h", "reason": "policy"},
        ),
        (
            "assign_policy",
            "dns_categories.create_policy_assignment",
            {"scope": "zone", "target": "trusted", "policy": "family"},
            {"scope": "zone", "zone_id": "trusted", "policy_id": "family"},
        ),
        (
            "remove_policy",
            "dns_categories.delete_policy_assignment",
            {"assignment_ids": ["assignment-1"]},
            {},
        ),
        (
            "pause_internet",
            "temporary.upsert_temporary",
            {"scope": "device", "rule_target": "02:00:00:00:00:01", "minutes": 30},
            {"mode": "block_all", "target": "02:00:00:00:00:01"},
        ),
        (
            "resume_internet",
            "internet_access.put_internet_rule",
            {"scope": "device", "rule_target": "02:00:00:00:00:01", "minutes": None},
            {"mode": "allow_all", "target": "02:00:00:00:00:01"},
        ),
        (
            "apply_internet_profile",
            "internet_access.put_internet_rule",
            {
                "scope": "device",
                "rule_target": "02:00:00:00:00:01",
                "minutes": None,
                "profile": "school",
            },
            {"mode": "allowlist", "profiles": ["school"]},
        ),
        (
            "restore_internet",
            "internet_access.put_internet_rule",
            {
                "restore_rule": {
                    "scope": "device",
                    "target": "02:00:00:00:00:01",
                    "mode": "allowlist",
                    "profiles": ["school"],
                }
            },
            {"mode": "allowlist", "profiles": ["school"]},
        ),
    ],
)
async def test_change_routing_sends_the_expected_schema(
    monkeypatch, inventory, operation, handler, params, expected
):
    from api.admin.routes import devices, dns_categories, internet_access, users
    from api.network.internet_access import temporary

    modules = {
        "devices": devices,
        "dns_categories": dns_categories,
        "internet_access": internet_access,
        "temporary": temporary,
        "users": users,
    }
    namespace, function = handler.split(".")
    endpoint = AsyncMock(return_value={"success": True, "private_payload": "redacted"})
    monkeypatch.setattr(modules[namespace], function, endpoint)
    user, request = SimpleNamespace(username="admin"), object()
    if namespace in {"internet_access", "temporary"}:
        params = {
            "scope": "device",
            "rule_target": "02:00:00:00:00:01",
            "previous_rule": None,
            "expected_profiles": {},
            **params,
        }
    step = actions.PreparedStep(operation=operation, label=operation, params=params)
    if operation == "assign_policy":
        step.preconditions.append(
            {"kind": "policy", "id": params["policy"], "definition_digest": "confirmed"}
        )
    result = await actions.execute(step, inventory, request, user)
    assert result["success"]
    assert "private_payload" not in result
    endpoint.assert_awaited_once()

    call = endpoint.await_args
    assert call.kwargs.get("current_user") is user or call.args[-1] == user.username
    actual = dict(call.kwargs)
    for argument in (*call.args, *call.kwargs.values()):
        if hasattr(argument, "model_dump"):
            actual.update(argument.model_dump(mode="json"))
    assert {key: actual[key] for key in expected} == expected
    if operation == "remove_policy":
        assert call.args == ("assignment-1",)
    if operation == "move_device":
        assert call.args[0] == params["target"]
    if operation == "pause_internet":
        assert call.args[1] == 30


@pytest.mark.parametrize(
    "saved_policy, expected", [("family", "assign_policy"), (None, "remove_policy")]
)
async def test_restore_dns_policy_prepares_the_corresponding_handler(
    monkeypatch, inventory, saved_policy, expected
):
    from api.core.database import db
    from api.network.dns_filter.category_manager import category_manager
    from api.network.dns_filter.models import PolicyAssignment

    inventory.policies = [{"id": "family", "name": "Family"}]
    monkeypatch.setattr(
        db,
        "mget_primary",
        AsyncMock(return_value=[{"policy_id": "family", "name": "Family"}]),
    )
    monkeypatch.setattr(
        category_manager,
        "list_policy_assignments",
        AsyncMock(
            return_value=[
                PolicyAssignment(
                    assignment_id="current-1",
                    policy_id="previous",
                    scope="device",
                    device_uuid="phone1",
                )
            ]
        ),
    )
    command = RoutineCommand(
        operation="restore_policy", scope="device", target="phone1"
    )
    previous = {
        "previous_policy": {
            "scope": "device",
            "target": "phone1",
            "policy": saved_policy,
            "options": {"enabled": False, "allow_user_override": False},
        }
    }
    step = await actions.prepare(
        command, inventory, previous, None, SimpleNamespace(username="admin")
    )
    assert step.operation == expected
    assert step.params["assignment_ids"] == ["current-1"]
    assert step.dns_revision
    if saved_policy:
        assert step.params["policy"] == saved_policy
        assert step.dns_restore_options == previous["previous_policy"]["options"]


@pytest.mark.parametrize("changed", [False, True])
async def test_dns_policy_confirmation_checks_definition_beyond_its_name(
    monkeypatch, inventory, changed
):
    from api.core.database import db
    from api.core.database_keys import DatabaseKeys
    from api.network.dns_filter.category_manager import category_manager

    inventory.policies = [{"id": "family", "name": "Family"}]
    record = {"policy_id": "family", "name": "Family", "custom_blacklist": []}
    current = {
        "custom_blacklist": ["example.test"] if changed else [],
        "name": "Family",
        "policy_id": "family",
    }
    primary = AsyncMock(side_effect=[[record], [current]])
    monkeypatch.setattr(db, "mget_primary", primary)
    monkeypatch.setattr(
        category_manager, "read_target_assignments", AsyncMock(return_value=[])
    )
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    execute = AsyncMock(return_value={"success": True, "message": "Assigned"})
    monkeypatch.setattr(actions, "execute", execute)
    identifier = uuid4()
    user = SimpleNamespace(username="admin")
    command = RoutineCommand(
        operation="assign_policy", scope="zone", target="trusted", policy="family"
    )
    proposed = await sessions.plan(
        None,
        "Assign DNS policy Family to zone Trusted",
        identifier,
        None,
        user,
        "en",
        direct=command,
    )
    assert proposed["requires_confirmation"]
    token = proposed["confirmation_token"]
    context = sessions._pending_model_context((user.username, str(identifier)))
    assert "definition_digest" not in repr(context)
    if changed:
        with pytest.raises(HTTPException) as conflict:
            await sessions.confirm(token, identifier, None, user, "en")
        assert conflict.value.status_code == 409
        assert token not in sessions._pending
        execute.assert_not_awaited()
    else:
        assert (await sessions.confirm(token, identifier, None, user, "en"))["success"]
        execute.assert_awaited_once()
    assert [call.args[0] for call in primary.await_args_list] == [
        [DatabaseKeys.dns_policy_key("family")],
        [DatabaseKeys.dns_policy_key("family")],
    ]


async def test_dns_restore_passes_prior_options_without_exposing_them_to_planning(
    monkeypatch, inventory
):
    from api.admin.routes import dns_categories

    endpoint = AsyncMock(return_value={"success": True})
    monkeypatch.setattr(dns_categories, "create_policy_assignment", endpoint)
    step = actions.PreparedStep(
        operation="assign_policy",
        label="Restore DNS policy",
        params={"scope": "zone", "target": "guest", "policy": "family"},
        dns_revision="",
        preconditions=[
            {"kind": "policy", "id": "family", "definition_digest": "confirmed"}
        ],
        dns_restore_options={
            "enabled": False,
            "excluded_usernames": ["member"],
            "excluded_device_uuids": ["02:00:00:00:00:01"],
            "allow_user_override": False,
            "allow_device_override": False,
            "override_direction": "restrictive_only",
        },
    )
    result = await actions.execute(
        step, inventory, None, SimpleNamespace(username="admin")
    )
    assert result["success"]
    body = endpoint.await_args.args[0]
    assert body._restored_enabled is False and body._expected_revision == ""
    assert body._expected_policy_digest == "confirmed"
    options = body.model_dump(
        mode="json", include=set(step.dns_restore_options) - {"enabled"}
    )
    assert options == {
        key: value
        for key, value in step.dns_restore_options.items()
        if key != "enabled"
    }
    user, identifier, token = "admin", uuid4(), uuid4().hex
    sessions._pending[token] = sessions.Pending(
        (user, str(identifier)), [step], "Restore DNS policy"
    )
    assert (
        sessions._pending_model_context((user, str(identifier)))["proposed_plan"][0][
            "parameters"
        ]
        == step.params
    )


async def test_two_dns_changes_for_one_target_request_separate_confirmations(
    monkeypatch, inventory
):
    user, identifier = SimpleNamespace(username="admin"), uuid4()
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    execute = AsyncMock()
    monkeypatch.setattr(actions, "execute", execute)
    rename = RoutineCommand(operation="assign_policy", scope="zone", target="trusted")
    remove = RoutineCommand(operation="remove_policy", scope="zone", target="trusted")
    monkeypatch.setattr(
        actions,
        "prepare",
        AsyncMock(
            side_effect=[
                actions.PreparedStep(
                    operation=command.operation,
                    label=command.operation,
                    params={"scope": "zone", "target": "trusted"},
                    dns_revision="revision",
                )
                for command in (rename, remove)
            ]
        ),
    )
    result = await sessions.plan(
        None,
        "Two DNS changes",
        identifier,
        None,
        user,
        "en",
        direct=RoutinePlan(steps=[rename, remove]),
    )
    assert result["needs_clarification"]
    assert "one DNS policy change" in result["message"]
    assert not sessions._pending
    execute.assert_not_awaited()


def test_quick_changes_preserve_quoted_values_and_support_scope_first():
    from api.admin.voice.command_intent import quick_change_request

    command = quick_change_request(
        "urządzenie «Dell i Asus»: wstrzymaj internet na 2 godziny"
    )
    assert command is not None
    assert command.scope == "device"
    assert command.target == "Dell i Asus"
    assert command.minutes == 120


@pytest.mark.parametrize(
    "prompt",
    [
        "Jakie IP ma telefon i zablokuj go",
        "Nie pokazuj IP telefonu",
        "Pokaż urządzenia w strefie gościnnej",
    ],
)
def test_quick_reads_do_not_silently_drop_other_requirements(prompt):
    from api.admin.voice.intent import quick_read_request

    assert quick_read_request(prompt, "admin") is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("language", "prompt", "outside_zone", "message"),
    [
        (
            "pl",
            "jakie ma strefy i jakie są urzadzenia w nich",
            "Poza znanymi strefami",
            "Urządzenia według stref.",
        ),
        (
            "en",
            "Show zones and the devices in them",
            "Outside known zones",
            "Devices by zone.",
        ),
    ],
)
async def test_zone_inventory_groups_devices_and_keeps_empty_zones(
    inventory, monkeypatch, language, prompt, outside_zone, message
):
    inventory.zones += [
        {"id": "guest", "name": "Dla gości"},
        {"id": "isolation", "name": "Izolacja"},
    ]
    inventory.devices += [
        {"id": "switch", "name": "Przełącznik", "zone": "trusted"},
        {"id": "camera", "name": "Kamera", "zone": "quarantine"},
        {"id": "unknown", "name": "Bez strefy", "zone": "removed"},
    ]
    inventory.loaded_reads = frozenset(
        {"list_devices", "list_zones", "list_zone_devices"}
    )
    load = AsyncMock(return_value=inventory)
    monkeypatch.setattr(sessions, "load_inventory", load)
    engine = SimpleNamespace(
        interpret_routine=lambda *args: pytest.fail("Model started")
    )
    result = await sessions.plan(
        engine,
        prompt,
        uuid4(),
        None,
        SimpleNamespace(username="admin"),
        language,
    )
    assert result["success"]
    assert result["message"] == message
    assert not result.get("requires_confirmation")
    rows = result["details"]["results"][0]["data"]
    assert {
        row["name"]: [device["id"] for device in row["devices"]] for row in rows
    } == {
        "Admin": ["phone1"],
        "Zaufana": ["switch"],
        "Dla gości": [],
        "Izolacja": ["camera"],
        outside_zone: ["unknown"],
    }
    assert all("devices" not in zone for zone in inventory.zones)
    load.assert_awaited_once_with(read_only=True)


@pytest.mark.asyncio
async def test_quick_device_detail_and_followup_use_the_same_reference(
    inventory, monkeypatch
):
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    engine = SimpleNamespace(
        interpret_routine=lambda *args: pytest.fail("Model started")
    )
    user = SimpleNamespace(username="admin")
    conversation_id = uuid4()
    first = await sessions.plan(
        engine, "Jakie IP ma mój telefon?", conversation_id, None, user, "pl"
    )
    followup = await sessions.plan(
        engine, "A w jakiej jest strefie?", conversation_id, None, user, "pl"
    )
    assert first["success"] and followup["success"]
    assert (
        sessions.conversation(user.username, conversation_id).references["device"]
        == "phone1"
    )


@pytest.mark.parametrize(
    ("language", "prompt", "observed_label", "fallback_label"),
    [
        (
            "pl",
            "Jakie IP ma mój telefon?",
            "Ostatnio zaobserwowany adres IP",
            "Ostatni znany adres IP",
        ),
        (
            "en",
            "What is the IP address of «Telefon admina»?",
            "Last observed IP address",
            "Last known IP address",
        ),
    ],
)
async def test_named_device_ip_refreshes_without_replacing_cached_inventory(
    inventory,
    monkeypatch,
    language,
    prompt,
    observed_label,
    fallback_label,
):
    from api.admin.voice import device_observations
    from api.core.database_keys import DatabaseKeys

    row = inventory.devices[0]
    row["ip"] = "192.0.2.10"
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    stamps = ["2026-01-03T12:00:00+00:00", "2026-01-03T12:00:01+00:00"]
    primary = AsyncMock(
        side_effect=[
            [{"ip_address": "192.0.2.11", "last_seen": stamps[0]}],
            [{"ip_address": "192.0.2.12", "last_seen": stamps[1]}],
            OSError("private"),
            [
                {
                    "mac_address": "02:00:00:00:00:02",
                    "ip_address": "192.0.2.13",
                    "last_seen": stamps[1],
                }
            ],
        ]
    )
    monkeypatch.setattr(
        device_observations, "get_db", lambda: SimpleNamespace(mget_primary=primary)
    )
    identifier = uuid4()
    user = SimpleNamespace(username="admin")
    engine = SimpleNamespace(
        interpret_routine=lambda *args: pytest.fail("Model started")
    )
    for address, stamp in zip(("192.0.2.11", "192.0.2.12"), stamps, strict=True):
        reply = await sessions.plan(engine, prompt, identifier, None, user, language)
        data = reply["details"]["results"][0]["data"]
        assert reply["success"] and observed_label in reply["message"]
        assert (data["ip"], data["ip_basis"], data["ip_observed_at"]) == (
            address,
            "device_discovery",
            stamp,
        )
    for _ in range(2):
        reply = await sessions.plan(engine, prompt, identifier, None, user, language)
        data = reply["details"]["results"][0]["data"]
        assert fallback_label in reply["message"] and "private" not in repr(reply)
        assert (data["ip"], data["ip_basis"]) == ("192.0.2.10", "cached_inventory")
    assert row["ip"] == "192.0.2.10" and "ip_basis" not in row
    key = DatabaseKeys.device_info_key(row["mac"])
    assert [call.args for call in primary.await_args_list] == [([key],)] * 4


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("language", "first_prompt", "followup"),
    [
        (
            "pl",
            "Czy Telefon admina wymaga raportu ochrony GADNET Browser?",
            "A czy to urządzenie wymaga raportu ochrony GADNET Browser?",
        ),
        (
            "en",
            "Does Telefon admina require a GADNET Browser security report?",
            "And does it require a GADNET Browser security report?",
        ),
    ],
)
async def test_device_posture_followup_requires_the_same_known_device(
    inventory, monkeypatch, language, first_prompt, followup
):
    from api.browser import posture

    mac = inventory.devices[0]["mac"]
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    monkeypatch.setattr(sessions._audit, "_safe_log_audit", AsyncMock())
    select = AsyncMock(return_value=posture.PostureSelection(devices=[mac]))
    monkeypatch.setattr(posture, "selection", select)
    engine = SimpleNamespace(
        interpret_routine=lambda *args: pytest.fail("Model started")
    )
    user = SimpleNamespace(username="admin")
    identifier = uuid4()

    first = await sessions.plan(engine, first_prompt, identifier, None, user, language)
    assert first["success"]
    assert first["details"]["results"][0]["data"]["required_for_device"] is True
    select.return_value = posture.PostureSelection()
    result = await sessions.plan(engine, followup, identifier, None, user, language)
    assert result["success"]
    assert result["details"]["results"][0]["data"]["required_for_device"] is False

    for other_user, other_id in (
        (user, uuid4()),
        (SimpleNamespace(username="other"), identifier),
    ):
        isolated = await sessions.plan(
            engine, followup, other_id, None, other_user, language
        )
        assert isolated["needs_clarification"]
    inventory.devices[0]["mac"] = "02:00:00:00:00:11"
    changed = await sessions.plan(engine, followup, identifier, None, user, language)
    assert changed["needs_clarification"]
    assert select.await_count == 2


@pytest.mark.asyncio
async def test_device_reads_share_the_directory_and_preserve_owner_aliases(monkeypatch):
    from api.admin.voice import assistant_context
    from api.browser import posture

    personal = "02:00:00:00:00:11"
    administrator = "02:00:00:00:00:12"
    devices = [
        {
            "id": "personal",
            "name": "Pixel",
            "mac": personal,
            "owner": "account1",
            "type": "phone",
        },
        {
            "id": "managed",
            "name": "Pixel",
            "mac": administrator,
            "owner": "account2",
            "type": "phone",
        },
    ]

    async def inventory(*, read_only):
        assert read_only
        return Inventory(devices=devices, loaded_reads=frozenset())

    account_rows = AsyncMock(
        return_value=[
            {
                "id": "account1",
                "username": "account1",
                "name": "Ania",
                "roles": ["user"],
            },
            {
                "id": "account2",
                "username": "account2",
                "name": "Marek",
                "roles": ["admin"],
            },
        ]
    )
    monkeypatch.setattr(assistant_context, "read_primary_user_rows", account_rows)
    monkeypatch.setattr(sessions, "load_inventory", inventory)
    cache_module = import_module("api.cache.advanced_cache")
    cache = cache_module.AdvancedCache()
    monkeypatch.setattr(cache_module, "advanced_cache", cache)
    selected = AsyncMock(return_value=posture.PostureSelection(devices=[personal]))
    monkeypatch.setattr(posture, "selection", selected)
    engine = SimpleNamespace(
        interpret_routine=lambda *args: pytest.fail("Model started")
    )

    for language, prompt, expected in (
        ("pl", "Czy telefon Ani wymaga raportu ochrony GADNET Browser?", True),
        (
            "pl",
            "Czy telefon administratora wymaga raportu ochrony GADNET Browser?",
            False,
        ),
        ("en", "Does Ania's phone require a GADNET Browser security report?", True),
        (
            "en",
            "Does the administrator's phone require a GADNET Browser security report?",
            False,
        ),
    ):
        reply = await sessions.plan(
            engine, prompt, uuid4(), None, SimpleNamespace(username="admin"), language
        )
        assert reply["success"], reply
        assert reply["details"]["results"][0]["data"]["required_for_device"] is expected
    ambiguous = await sessions.plan(
        engine,
        "Does Pixel require a GADNET Browser security report?",
        uuid4(),
        None,
        SimpleNamespace(username="admin"),
        "en",
    )
    assert ambiguous["needs_clarification"]
    assert not ambiguous["success"]
    account_rows.assert_awaited_once_with()
    assert selected.await_count == 4


@pytest.mark.asyncio
async def test_own_ip_comes_from_the_connection_without_guessing_an_owned_device(
    inventory, monkeypatch
):
    from starlette.requests import Request

    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    engine = SimpleNamespace(
        interpret_routine=lambda *args: pytest.fail("Model started")
    )
    user = SimpleNamespace(username="admin")
    request = Request({"type": "http", "client": ("192.0.2.55", 1234), "headers": []})
    result = await sessions.plan(engine, "mój adres ip", uuid4(), request, user, "pl")
    assert result["success"]
    assert result["details"]["results"][0]["data"] == {
        "ip": "192.0.2.55",
        "ip_basis": "request_peer",
    }

    from api.admin.voice import device_observations

    observation = AsyncMock(return_value=("192.0.2.56", None))
    monkeypatch.setattr(device_observations, "device_address_observation", observation)
    inventory.devices[0]["ip"] = "192.0.2.55"
    result = await sessions.plan(engine, "mój adres ip", uuid4(), request, user, "pl")
    data = result["details"]["results"][0]["data"]
    assert result["success"] and data["ip"] == "192.0.2.55"
    assert data["ip_basis"] == "request_peer"
    observation.assert_not_awaited()


@pytest.mark.asyncio
async def test_read_question_cannot_propose_model_invented_changes(
    inventory, monkeypatch
):
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    engine = SimpleNamespace(
        interpret_routine=lambda *args: RoutinePlan(
            steps=[
                RoutineCommand(operation="move_device", target="phone1", zone="trusted")
            ]
        )
    )
    prepare = AsyncMock()
    monkeypatch.setattr(actions, "prepare", prepare)
    result = await sessions.plan(
        engine,
        "Pokaż urządzenia z poprzedniego pytania",
        uuid4(),
        None,
        SimpleNamespace(username="admin"),
        "pl",
    )
    assert result["success"] is False
    assert result["needs_clarification"] is True
    assert not sessions._pending
    prepare.assert_not_awaited()


@pytest.mark.asyncio
async def test_negated_change_followed_by_read_never_proposes_a_mutation(
    inventory, monkeypatch
):
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    captured = {}

    def interpret(prompt, context, turns):
        captured.update(context)
        return RoutinePlan(
            steps=[RoutineCommand(operation="block_device", target="phone1")]
        )

    prepare = AsyncMock()
    monkeypatch.setattr(actions, "prepare", prepare)
    result = await sessions.plan(
        SimpleNamespace(interpret_routine=interpret),
        "Nie blokuj telefonu, pokaż jego dane",
        uuid4(),
        None,
        SimpleNamespace(username="admin"),
        "pl",
    )
    assert captured["read_only"] is True
    assert result["needs_clarification"] is True
    prepare.assert_not_awaited()
    assert not sessions._pending


def test_negative_access_state_is_not_confused_with_a_read_request():
    assert not sessions.read_only_request(
        "Niech telefon Ani nie ma internetu przez pół godziny"
    )


@pytest.mark.parametrize(
    "prompt",
    [
        "Where is my phone? Which zone?",
        "Which zone is my phone in?",
        "Gdzie jest mój telefon? W jakiej strefie?",
    ],
)
def test_device_location_questions_are_read_only(prompt):
    assert sessions.read_only_request(prompt)


@pytest.mark.asyncio
async def test_phone_zone_answer_includes_zone_and_requester(inventory, monkeypatch):
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    captured = {}

    def interpret(prompt, context, turns):
        captured.update(context)
        return RoutinePlan(
            steps=[RoutineCommand(operation="get_device", target="phone1")]
        )

    result = await sessions.plan(
        SimpleNamespace(interpret_routine=interpret),
        "Where is my phone? Which zone?",
        uuid4(),
        None,
        SimpleNamespace(username="admin"),
        "en",
    )
    assert captured["read_only"] is True
    assert captured["requester"] == "admin"
    assert "Zone: Admin" in result["message"]
    assert not result.get("requires_confirmation")


@pytest.mark.parametrize(
    ("prompt", "language", "command"),
    [
        (
            "Recommend a film to watch tonight",
            "en",
            RoutineCommand(operation="get_device"),
        ),
        (
            "Interesuje mnie strefa Laptopu",
            "pl",
            RoutineCommand(operation="get_device", target="phone1"),
        ),
        (
            "What can you tell me about Laptop's connection?",
            "en",
            RoutineCommand(
                operation="get_device_pair_traffic", target="laptop1", peer="phone1"
            ),
        ),
    ],
)
async def test_model_cannot_read_an_unmentioned_device(
    inventory, monkeypatch, prompt, language, command
):
    inventory.devices.append(
        {"id": "laptop1", "name": "Laptop", "mac": "02:00:00:00:00:02"}
    )
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    prepare = AsyncMock()
    monkeypatch.setattr(actions, "prepare", prepare)
    user, identifier = SimpleNamespace(username="admin"), uuid4()
    state = sessions.conversation(user.username, identifier)
    state.references.update(device="phone1", _device_mac=inventory.devices[0]["mac"])
    state.last_device_read = (
        "phone1",
        inventory.devices[0]["mac"],
        sessions.time.monotonic(),
    )
    engine = SimpleNamespace(
        interpret_routine=lambda *args: RoutinePlan(steps=[command])
    )
    result = await sessions.plan(engine, prompt, identifier, None, user, language)
    assert result["needs_clarification"] and not result.get("confirmation_token")
    prepare.assert_not_awaited()


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_model_device_followup_requires_fresh_matching_previous_read(
    inventory, monkeypatch, language
):
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    user, identifier = SimpleNamespace(username="admin"), uuid4()
    model = Mock(
        return_value=RoutinePlan(steps=[RoutineCommand(operation="get_device")])
    )
    engine = SimpleNamespace(interpret_routine=model)
    prompt = (
        "Interesuje mnie jego strefa"
        if language == "pl"
        else "Which zone is that phone in?"
    )
    direct = RoutineCommand(operation="get_device", target="Telefon admina")
    opening = "Sprawdź Telefon admina" if language == "pl" else "Check Telefon admina"
    await sessions.plan(
        engine, opening, identifier, None, user, language, direct=direct
    )
    state = sessions.conversation(user.username, identifier)
    confirmed = state.last_device_read
    assert confirmed is not None
    named = await sessions.plan(engine, prompt, identifier, None, user, language)
    assert named["success"]
    assert (await sessions.plan(engine, prompt, uuid4(), None, user, language))[
        "needs_clarification"
    ]
    state.last_device_read = (
        confirmed[0],
        confirmed[1],
        sessions.time.monotonic() - sessions._DEVICE_DIAGNOSTIC_TTL_SECONDS,
    )
    assert (await sessions.plan(engine, prompt, identifier, None, user, language))[
        "needs_clarification"
    ]
    state.last_device_read = (
        confirmed[0],
        "02:00:00:00:00:09",
        sessions.time.monotonic(),
    )
    assert (await sessions.plan(engine, prompt, identifier, None, user, language))[
        "needs_clarification"
    ]


def test_category_and_operation_must_agree():
    with pytest.raises(ValidationError):
        RoutinePlan(
            category="inventory", steps=[RoutineCommand(operation="block_device")]
        )


def test_repeated_identical_operations_are_rejected_before_execution():
    with pytest.raises(ValidationError, match="Repeated assistant operation"):
        RoutinePlan(
            steps=[
                RoutineCommand(
                    operation="pause_internet",
                    scope="device",
                    target="phone1",
                    minutes=30,
                )
            ]
            * 2
        )


@pytest.mark.asyncio
async def test_revised_proposal_invalidates_the_previous_confirmation(
    inventory, monkeypatch
):
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    contexts = []

    def interpret(prompt, context, turns):
        contexts.append(context)
        return RoutinePlan(
            steps=[
                RoutineCommand(operation="rename_device", target="phone1", name=prompt)
            ]
        )

    user, identifier = SimpleNamespace(username="admin"), uuid4()
    engine = SimpleNamespace(interpret_routine=interpret)
    first = await sessions.plan(engine, "First name", identifier, None, user, "en")
    second = await sessions.plan(engine, "Second name", identifier, None, user, "en")
    assert first["confirmation_token"] not in sessions._pending
    assert second["confirmation_token"] in sessions._pending
    assert contexts[-1]["proposed_plan"][0]["parameters"]["new_name"] == "First name"
    assert sessions.conversation(user.username, identifier).references == {}


@pytest.mark.asyncio
async def test_typo_move_is_prepared_without_model_but_keeps_admin_guard(
    inventory, monkeypatch
):
    from api.admin.routes import devices
    from api.admin.voice.engine import VoiceEngine

    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    own_guard = AsyncMock()
    monkeypatch.setattr(devices, "_refuse_own_admin_device", own_guard)
    monkeypatch.setattr(devices, "_require_admin_zone_device", AsyncMock())
    monkeypatch.setattr(devices, "_refuse_port_fixed_zone", AsyncMock())
    engine = VoiceEngine()
    monkeypatch.setattr(
        engine, "is_available", lambda: pytest.fail("Simple move started the model")
    )
    user = SimpleNamespace(username="admin")
    request = object()
    identifier = uuid4()
    result = await sessions.plan(
        engine,
        "Przenieś telefo admina do strefy zaufanej.",
        identifier,
        request,
        user,
        "pl",
    )
    assert result["requires_confirmation"] is True
    pending = sessions._pending[result["confirmation_token"]]
    assert pending.steps[0].params["target"] == "phone1"
    assert pending.steps[0].params["zone"] == "trusted"
    own_guard.assert_awaited_once_with(request, "phone1", "trusted", "admin")
    own_guard.side_effect = HTTPException(409, "This is your current admin device")
    with pytest.raises(HTTPException) as denied:
        await sessions.plan(
            engine,
            "Przenieś telefo admina do strefy zaufanej.",
            identifier,
            request,
            user,
            "pl",
        )
    assert denied.value.status_code == 409


def test_critical_and_arbitrary_operations_are_not_in_schema():
    for operation in (
        "factory_reset",
        "shell",
        "change_password",
        "grant_admin",
        "reboot",
    ):
        with pytest.raises(ValidationError):
            RoutineCommand(operation=operation)
    with pytest.raises(ValidationError):
        RoutineCommand(operation="create_user", user="alice", roles=["admin"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "prompt",
    [
        "zresetuj router do ustawień fabrycznych",
        "reboot the router",
        "zrestartuj router",
        "When was the last automatic service restart? And restart the router",
        "Did the last settings save require a restart? And restart the router",
        "Restart the service guard",
        "Enable SSH access",
        "Can I connect over SSH? And enable SSH access",
        "Show SSH logins and enable SSH access",
        "Show active SSH connections and disable SSH",
        "Czy SSH działa? Włącz logowanie root",
        "wyłącz ruter",
        "zmień hasło administratora",
        "dodaj role admin",
        '__import__("os").system("reboot")',
    ],
)
async def test_critical_intent_is_refused_before_model_interpretation(
    prompt, monkeypatch
):
    inventory = AsyncMock()
    monkeypatch.setattr(sessions, "load_inventory", inventory)
    engine = SimpleNamespace(
        interpret_routine=lambda *args: pytest.fail("Critical request reached model")
    )
    result = await sessions.plan(
        engine, prompt, uuid4(), None, SimpleNamespace(username="admin"), "pl"
    )
    assert result["success"] is False
    inventory.assert_not_awaited()
    assert not sessions._pending


@pytest.mark.asyncio
async def test_administrator_accounts_cannot_be_disabled(inventory):
    with pytest.raises(Clarification, match="administrator"):
        await actions.prepare(
            RoutineCommand(operation="disable_user", target="admin"),
            inventory,
            {},
            None,
            SimpleNamespace(username="admin"),
        )


@pytest.mark.asyncio
async def test_new_users_are_always_ordinary_users(inventory):
    step = await actions.prepare(
        RoutineCommand(operation="create_user", user="kasia", name="Kasia"),
        inventory,
        {},
        None,
        SimpleNamespace(username="admin"),
    )
    assert step.params["roles"] == ["user"]
    assert step.references["user"] == "kasia"


@pytest.mark.asyncio
async def test_plans_require_confirmation_and_replay_is_idempotent(
    monkeypatch, inventory
):
    monkeypatch.setattr(
        sessions,
        "load_inventory",
        AsyncMock(side_effect=lambda **kwargs: copy.deepcopy(inventory)),
    )
    execute = AsyncMock(return_value={"success": True, "message": "renamed"})
    monkeypatch.setattr(actions, "execute", execute)
    engine = SimpleNamespace(
        interpret_routine=lambda *args: RoutinePlan(
            steps=[
                RoutineCommand(
                    operation="rename_device", target="phone1", name="Nowa nazwa"
                )
            ]
        )
    )
    user, identifier = SimpleNamespace(username="admin"), uuid4()
    result = await sessions.plan(
        engine, "nazwij go inaczej", identifier, None, user, "pl"
    )
    assert result["requires_confirmation"] is True
    execute.assert_not_awaited()
    token = result["confirmation_token"]
    with pytest.raises(HTTPException):
        await sessions.confirm(
            token, identifier, None, SimpleNamespace(username="other"), "pl"
        )
    with pytest.raises(HTTPException):
        await sessions.confirm(token, uuid4(), None, user, "pl")
    confirmed = await sessions.confirm(token, identifier, None, user, "pl")
    assert confirmed["success"] is True
    assert await sessions.confirm(token, identifier, None, user, "pl") == confirmed
    execute.assert_awaited_once()
    assert sessions.conversation("other", identifier).references == {}
    state = sessions.conversation(user.username, identifier)
    await sessions.cancel(token, identifier, user)
    assert state.turns[-1]["status"] == "executed"
    assert await sessions.confirm(token, identifier, None, user, "pl") == confirmed
    execute.assert_awaited_once()


async def test_stale_confirmation_is_consumed_even_if_inventory_returns_to_original(
    monkeypatch, inventory
):
    user, identifier, token = SimpleNamespace(username="admin"), uuid4(), "stale-plan"
    original = copy.deepcopy(inventory.devices[0])
    step = actions.PreparedStep(
        operation="rename_device",
        label="Rename device",
        preconditions=[{"kind": "device", "id": original["id"], "row": original}],
    )
    sessions._pending[token] = sessions.Pending(
        (user.username, str(identifier)), [step], "Rename device"
    )
    stale = copy.deepcopy(inventory)
    stale.devices[0]["zone"] = "trusted"
    read = AsyncMock(side_effect=[stale, inventory])
    monkeypatch.setattr(sessions, "load_inventory", read)
    execute = AsyncMock()
    monkeypatch.setattr(actions, "execute", execute)

    with pytest.raises(HTTPException) as changed:
        await sessions.confirm(token, identifier, None, user, "en")
    assert changed.value.status_code == 409
    assert "Data changed" in changed.value.detail["message"]
    assert token not in sessions._pending
    with pytest.raises(HTTPException) as replay:
        await sessions.confirm(token, identifier, None, user, "en")
    assert replay.value.status_code == 409
    read.assert_awaited_once()
    execute.assert_not_awaited()
    sessions._audit._safe_log_audit.assert_awaited_once_with(
        "assistant_refused", "admin", {"reason": "confirmation_target_changed"}
    )


@pytest.mark.parametrize("source", ["inventory", "primary"])
async def test_confirmation_expiring_during_state_read_cannot_dispatch(
    monkeypatch, inventory, source
):
    user, identifier, token = SimpleNamespace(username="admin"), uuid4(), "timed-plan"
    step = actions.PreparedStep(operation="rename_device", label="Rename device")
    now = [1000.0]
    monkeypatch.setattr(sessions, "time", SimpleNamespace(monotonic=lambda: now[0]))
    sessions._pending[token] = sessions.Pending(
        (user.username, str(identifier)), [step], "Rename device", created=now[0]
    )
    execute = AsyncMock()
    monkeypatch.setattr(actions, "execute", execute)

    async def slow_read():
        now[0] += sessions._CONFIRMATION_TTL_SECONDS
        return inventory

    if source == "inventory":
        monkeypatch.setattr(sessions, "load_inventory", slow_read)
    else:
        from api.core.database import db
        from api.core.database_keys import DatabaseKeys

        zone = inventory.zones[1]
        step.preconditions.append(
            {"kind": "zone", "id": zone["id"], "row": zone, "primary": True}
        )

        async def primary_read(keys):
            assert keys == [DatabaseKeys.network_zone_key(zone["id"])]
            now[0] += sessions._CONFIRMATION_TTL_SECONDS
            return [{"zone_id": zone["id"], "zone_name": zone["name"]}]

        monkeypatch.setattr(
            sessions, "load_inventory", AsyncMock(return_value=inventory)
        )
        monkeypatch.setattr(db, "mget_primary", primary_read)
    with pytest.raises(HTTPException) as expired:
        await sessions.confirm(token, identifier, None, user, "en")
    assert expired.value.status_code == 409
    assert token not in sessions._pending
    execute.assert_not_awaited()


async def test_confirmation_can_retry_a_temporary_inventory_error(
    monkeypatch, inventory
):
    user, identifier, token = SimpleNamespace(username="admin"), uuid4(), "retry-plan"
    step = actions.PreparedStep(operation="rename_device", label="Rename device")
    sessions._pending[token] = sessions.Pending(
        (user.username, str(identifier)), [step], "Rename device"
    )
    read = AsyncMock(side_effect=[OSError("Temporary inventory error"), inventory])
    monkeypatch.setattr(sessions, "load_inventory", read)
    execute = AsyncMock(return_value={"success": True, "message": "Renamed"})
    monkeypatch.setattr(actions, "execute", execute)

    with pytest.raises(OSError, match="Temporary inventory error"):
        await sessions.confirm(token, identifier, None, user, "en")
    execute.assert_not_awaited()
    assert (await sessions.confirm(token, identifier, None, user, "en"))["success"]
    execute.assert_awaited_once()


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_interrupted_confirmation_preserves_known_steps(
    monkeypatch, inventory, language
):
    user, identifier, token = SimpleNamespace(username="admin"), uuid4(), "test-plan"
    rename = actions.PreparedStep(operation="rename_device", label="Rename device")
    read = actions.PreparedStep(operation="get_wan_address", label="Read WAN")
    sessions._pending[token] = sessions.Pending(
        (user.username, str(identifier)), [rename, read], "Rename and check WAN"
    )
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    execute = AsyncMock(
        side_effect=[
            {"success": True, "message": "Renamed"},
            asyncio.CancelledError(),
        ]
    )
    monkeypatch.setattr(actions, "execute", execute)

    with pytest.raises(asyncio.CancelledError):
        await sessions.confirm(token, identifier, None, user, language)
    result = await sessions.confirm(token, identifier, None, user, language)
    assert result["success"] is False
    assert result["details"]["execution_interrupted"] is True
    assert [row["operation"] for row in result["details"]["results"]] == [
        "rename_device"
    ]
    assert "Renamed" in result["message"]
    assert execute.await_count == 2


async def test_cancelled_confirmation_before_dispatch_can_be_completed(
    monkeypatch, inventory
):
    user, identifier, token = SimpleNamespace(username="admin"), uuid4(), "test-plan"
    step = actions.PreparedStep(operation="rename_device", label="Rename device")
    sessions._pending[token] = sessions.Pending(
        (user.username, str(identifier)), [step], "Rename device"
    )
    monkeypatch.setattr(
        sessions,
        "load_inventory",
        AsyncMock(side_effect=[asyncio.CancelledError(), inventory]),
    )
    execute = AsyncMock(return_value={"success": True, "message": "Renamed"})
    monkeypatch.setattr(actions, "execute", execute)

    with pytest.raises(asyncio.CancelledError):
        await sessions.confirm(token, identifier, None, user, "en")
    execute.assert_not_awaited()
    result = await sessions.confirm(token, identifier, None, user, "en")
    assert result["success"]
    execute.assert_awaited_once()


async def test_interrupted_action_without_a_result_stays_unconfirmed(
    monkeypatch, inventory
):
    user, identifier, token = SimpleNamespace(username="admin"), uuid4(), "test-plan"
    step = actions.PreparedStep(operation="rename_device", label="Rename device")
    sessions._pending[token] = sessions.Pending(
        (user.username, str(identifier)), [step], "Rename device"
    )
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    execute = AsyncMock(side_effect=asyncio.CancelledError())
    monkeypatch.setattr(actions, "execute", execute)

    with pytest.raises(asyncio.CancelledError):
        await sessions.confirm(token, identifier, None, user, "en")
    result = await sessions.confirm(token, identifier, None, user, "en")
    assert result["success"] is False
    assert result["details"] == {"results": [], "execution_interrupted": True}
    execute.assert_awaited_once()


async def test_interruption_after_the_last_completed_action_keeps_the_outcome(
    monkeypatch, inventory
):
    user, identifier, token = SimpleNamespace(username="admin"), uuid4(), "test-plan"
    step = actions.PreparedStep(operation="rename_device", label="Rename device")
    sessions._pending[token] = sessions.Pending(
        (user.username, str(identifier)), [step], "Rename device"
    )
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    execute = AsyncMock(return_value={"success": True, "message": "Renamed"})
    monkeypatch.setattr(actions, "execute", execute)
    sessions._audit._safe_log_audit.side_effect = asyncio.CancelledError()

    with pytest.raises(asyncio.CancelledError):
        await sessions.confirm(token, identifier, None, user, "en")
    result = await sessions.confirm(token, identifier, None, user, "en")
    assert result["success"] and result["details"]["results"][0]["message"] == "Renamed"
    assert "execution_interrupted" not in result["details"]
    execute.assert_awaited_once()


@pytest.mark.asyncio
async def test_only_one_confirmation_can_load_the_plan(monkeypatch, inventory):
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    user, identifier = SimpleNamespace(username="admin"), uuid4()
    command = RoutineCommand(operation="rename_device", target="phone1", name="Phone")
    planned = await sessions.plan(
        SimpleNamespace(interpret_routine=lambda *_: RoutinePlan(steps=[command])),
        "rename",
        identifier,
        None,
        user,
        "en",
    )
    token = planned["confirmation_token"]
    started = asyncio.Event()
    release = asyncio.Event()

    async def load():
        started.set()
        await release.wait()
        return inventory

    monkeypatch.setattr(sessions, "load_inventory", load)
    execute = AsyncMock(return_value={"success": True, "message": "renamed"})
    monkeypatch.setattr(actions, "execute", execute)
    first = asyncio.create_task(sessions.confirm(token, identifier, None, user, "en"))
    try:
        await asyncio.wait_for(started.wait(), timeout=1)
        with pytest.raises(HTTPException) as exc:
            await asyncio.wait_for(
                sessions.confirm(token, identifier, None, user, "en"), timeout=1
            )
        assert exc.value.status_code == 409
        execute.assert_not_awaited()
    finally:
        release.set()
        confirmed = await first
    assert confirmed["success"]
    execute.assert_awaited_once()


@pytest.mark.asyncio
async def test_changed_catalog_rejects_model_changes_and_invalidates_cache(
    monkeypatch, inventory
):
    from api.admin.voice import assistant_context

    planned = copy.deepcopy(inventory)
    planned.policies = [{"id": "family", "name": "Dzieci"}]
    inventory.policies = [{"id": "other", "name": "Dzieci"}]
    load = AsyncMock(side_effect=[planned, inventory])
    invalidate = Mock()
    monkeypatch.setattr(sessions, "load_inventory", load)
    monkeypatch.setattr(assistant_context._planning_catalog, "invalidate", invalidate)
    prepare = AsyncMock()
    monkeypatch.setattr(actions, "prepare", prepare)
    engine = SimpleNamespace(
        interpret_routine=lambda *args: RoutinePlan(
            steps=[
                RoutineCommand(operation="rename_device", target="phone1", name="Phone")
            ]
        )
    )

    result = await sessions.plan(
        engine, "rename", uuid4(), None, SimpleNamespace(username="admin"), "pl"
    )

    assert result["needs_clarification"]
    assert "Konfiguracja routera się zmieniła" in result["message"]
    assert not sessions._pending
    invalidate.assert_called_once()
    prepare.assert_not_awaited()


@pytest.mark.asyncio
async def test_changed_inventory_invalidates_confirmation(monkeypatch, inventory):
    monkeypatch.setattr(
        sessions,
        "load_inventory",
        AsyncMock(side_effect=lambda **kwargs: copy.deepcopy(inventory)),
    )
    execute = AsyncMock()
    monkeypatch.setattr(actions, "execute", execute)
    engine = SimpleNamespace(
        interpret_routine=lambda *args: RoutinePlan(
            steps=[
                RoutineCommand(operation="rename_device", target="phone1", name="Phone")
            ]
        )
    )
    user, identifier = SimpleNamespace(username="admin"), uuid4()
    planned = await sessions.plan(engine, "rename", identifier, None, user, "en")
    inventory.devices[0]["owner"] = "ania"
    with pytest.raises(HTTPException):
        await sessions.confirm(
            planned["confirmation_token"], identifier, None, user, "en"
        )
    execute.assert_not_awaited()


@pytest.mark.asyncio
async def test_cancel_and_expiry_execute_nothing(monkeypatch, inventory):
    monkeypatch.setattr(
        sessions,
        "load_inventory",
        AsyncMock(side_effect=lambda **kwargs: copy.deepcopy(inventory)),
    )
    execute = AsyncMock()
    monkeypatch.setattr(actions, "execute", execute)
    engine = SimpleNamespace(
        interpret_routine=lambda *args: RoutinePlan(
            steps=[
                RoutineCommand(operation="rename_device", target="phone1", name="Phone")
            ]
        )
    )
    user, identifier = SimpleNamespace(username="admin"), uuid4()
    planned = await sessions.plan(engine, "rename", identifier, None, user, "en")
    token = planned["confirmation_token"]
    await sessions.cancel(token, identifier, user)
    with pytest.raises(HTTPException):
        await sessions.confirm(token, identifier, None, user, "en")
    planned = await sessions.plan(engine, "rename", identifier, None, user, "en")
    token = planned["confirmation_token"]
    sessions._pending[token].created -= 601
    with pytest.raises(HTTPException):
        await sessions.confirm(token, identifier, None, user, "en")
    execute.assert_not_awaited()


@pytest.mark.asyncio
async def test_proposed_or_cancelled_change_does_not_replace_committed_references(
    monkeypatch, inventory
):
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    engine = SimpleNamespace(
        interpret_routine=lambda *args: RoutinePlan(
            steps=[
                RoutineCommand(operation="rename_device", target="phone1", name="Phone")
            ]
        )
    )
    user, identifier = SimpleNamespace(username="admin"), uuid4()
    state = sessions.conversation(user.username, identifier)
    state.references.update(device="previous_device", previous_zone="guest")
    result = await sessions.plan(engine, "rename phone", identifier, None, user, "en")
    assert state.references == {"device": "previous_device", "previous_zone": "guest"}
    await sessions.cancel(result["confirmation_token"], identifier, user)
    assert state.references == {"device": "previous_device", "previous_zone": "guest"}


@pytest.mark.asyncio
async def test_create_user_then_assign_device_has_grounded_proposal(
    monkeypatch, inventory
):
    monkeypatch.setattr(
        sessions, "load_inventory", AsyncMock(return_value=copy.deepcopy(inventory))
    )
    engine = SimpleNamespace(
        interpret_routine=lambda *args: RoutinePlan(
            steps=[
                RoutineCommand(operation="create_user", user="kasia", name="Kasia"),
                RoutineCommand(operation="assign_owner", target="phone1", user="kasia"),
            ]
        )
    )
    user, identifier = SimpleNamespace(username="admin"), uuid4()
    result = await sessions.plan(
        engine, "utwórz Kasię i przypisz jej telefon", identifier, None, user, "pl"
    )
    pending = sessions._pending[result["confirmation_token"]]
    assert pending.steps[0].params["roles"] == ["user"]
    assert pending.steps[1].params["owner"] == "kasia"
    assert len(pending.steps) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("prompt", "name", "device_name", "username", "zone"),
    [
        (
            "Utwórzu profil dziecka Jaś i przypisz mu komputer bravo przenieś do zaufanych",
            "Jaś",
            "bravo",
            "jas",
            "trusted",
        ),
        (
            "Utwórz profil dziecka Łucja Maria, przypisz jej komputer «Dell i Asus», a następnie przenieś go do strefy gościnnej",
            "Łucja Maria",
            "Dell i Asus",
            "lucja_maria",
            "guest",
        ),
        (
            "Create a child profile for Bo and assign computer bravo to them, then move it to the trusted zone",
            "Bo",
            "bravo",
            "user_bo",
            "trusted",
        ),
        (
            "Create a child profile for Zoë and assign computer «Dell and Asus» to them; then move it to the guest zone",
            "Zoë",
            "Dell and Asus",
            "zoe",
            "guest",
        ),
        (
            "Utwórz profil dziecka Tymon i przypisz mu komputer «Mały serwer» przenieś go do strefy «Pracownia Piętro»",
            "Tymon",
            "Mały serwer",
            "tymon",
            "z-workshop",
        ),
    ],
)
async def test_child_profile_and_device_changes_require_one_confirmation(
    prompt, name, device_name, username, zone, monkeypatch, inventory
):
    from api.admin.routes import devices
    from api.auth.roles.store import role_store

    inventory.devices.append(
        {"id": "pc", "name": device_name, "mac": "02:00:00:00:00:03", "zone": "admin"}
    )
    inventory.zones.append({"id": "guest", "name": "Gościnna"})
    inventory.zones.append({"id": "z-workshop", "name": "Pracownia Piętro"})
    monkeypatch.setattr(sessions, "load_inventory", AsyncMock(return_value=inventory))
    monkeypatch.setattr(role_store, "get_role", AsyncMock(return_value=object()))
    for guard in (
        "_refuse_own_admin_device",
        "_require_admin_zone_device",
        "_refuse_port_fixed_zone",
    ):
        monkeypatch.setattr(devices, guard, AsyncMock())
    execute = AsyncMock()
    monkeypatch.setattr(actions, "execute", execute)
    result = await sessions.plan(
        SimpleNamespace(interpret_routine=lambda *args: pytest.fail("Model started")),
        prompt,
        uuid4(),
        None,
        SimpleNamespace(username="admin"),
        "pl",
    )
    assert result["requires_confirmation"]
    create, assign, move = sessions._pending[result["confirmation_token"]].steps
    assert create.operation == "create_user"
    assert create.params["display_name"] == name
    assert create.params["roles"] == ["user"]
    assert create.params["policy_roles"] == ["child"]
    assert assign.operation == "assign_owner" and assign.params["owner"] == username
    assert move.operation == "move_device" and move.params["zone"] == zone
    assert assign.params["target"] == move.params["target"] == "pc"
    execute.assert_not_awaited()


@pytest.mark.asyncio
async def test_mixed_plan_reads_device_after_the_confirmed_change(
    monkeypatch, inventory
):
    from api.admin.routes import devices
    from api.core.database import db
    from api.core.database_keys import DatabaseKeys

    inventory.devices.append(
        {
            "id": "pc",
            "name": "bravo",
            "mac": "02:00:00:00:00:03",
            "zone": "guest",
            "ip": "192.0.2.3",
        }
    )
    updated = copy.deepcopy(inventory)
    updated.devices[-1].update(zone="trusted", ip="192.0.2.9")
    monkeypatch.setattr(
        sessions,
        "load_inventory",
        AsyncMock(side_effect=[inventory, inventory, updated]),
    )
    zone_key = DatabaseKeys.network_zone_key("trusted")

    def primary_rows(keys):
        return [
            {"zone_id": "trusted", "zone_name": "Zaufana"} if key == zone_key else None
            for key in keys
        ]

    primary = AsyncMock(side_effect=primary_rows)
    monkeypatch.setattr(db, "mget_primary", primary)
    for guard in (
        "_refuse_own_admin_device",
        "_require_admin_zone_device",
        "_refuse_port_fixed_zone",
    ):
        monkeypatch.setattr(devices, guard, AsyncMock())
    original_execute = actions.execute

    async def execute(step, *args, **kwargs):
        if step.operation == "move_device":
            return {"success": True, "message": "Moved"}
        return await original_execute(step, *args, **kwargs)

    runner = AsyncMock(side_effect=execute)
    monkeypatch.setattr(actions, "execute", runner)
    identifier, user = uuid4(), SimpleNamespace(username="admin")
    proposal = await sessions.plan(
        SimpleNamespace(interpret_routine=lambda *args: pytest.fail("Model started")),
        "Przenieś urządzenie bravo do strefy Zaufanej, a potem pokaż IP bravo",
        identifier,
        None,
        user,
        "pl",
    )
    assert proposal["requires_confirmation"]
    runner.assert_not_awaited()
    reply = await sessions.confirm(
        proposal["confirmation_token"], identifier, None, user, "pl"
    )
    moved, read = reply["details"]["results"]
    assert moved["operation"] == "move_device"
    assert read["operation"] == "get_device"
    assert read["data"]["zone"] == "trusted"
    assert read["data"]["ip"] == "192.0.2.9"
    assert [call.args[0] for call in primary.await_args_list].count([zone_key]) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "prompt",
    [
        "Zrób połaczenie żeby laptop admina widział laptop jasia, ale nie na odwrót",
        "Odblokuj komunikacje od Laptopa michała do bravo w jednym kierunku",
    ],
)
@pytest.mark.parametrize(
    ("service", "protocols", "ports", "all_traffic"),
    [
        ("TCP 445", ["tcp"], [445], False),
        ("cały ruch", ["tcp", "udp", "icmp"], [], True),
        ("ping", ["icmp"], [], False),
    ],
)
async def test_one_way_connection_asks_for_service_and_requires_confirmation(
    prompt, service, protocols, ports, all_traffic, monkeypatch, inventory
):
    from api.network.ui import network_map

    inventory.users.append({"id": "jas", "name": "Jaś", "roles": ["user"]})
    inventory.devices.extend(
        [
            {
                "id": "admin-laptop",
                "name": "MICHAL-LAPTOP",
                "type": "laptop",
                "owner": "admin",
                "mac": "02:00:00:00:10:01",
                "zone": "admin",
            },
            {
                "id": "child-laptop",
                "name": "BRAVO",
                "type": "desktop",
                "owner": "jas",
                "mac": "02:00:00:00:10:02",
                "zone": "trusted",
            },
        ]
    )
    load = AsyncMock(return_value=inventory)
    monkeypatch.setattr(sessions, "load_inventory", load)
    reverse = AsyncMock()
    monkeypatch.setattr(actions, "_check_one_way_connection", reverse)
    validator = AsyncMock(return_value=SimpleNamespace(is_valid=True))
    monkeypatch.setattr(
        network_map.network_map_service.security_validator,
        "validate_connection_rule",
        validator,
    )
    create = AsyncMock(
        return_value=SimpleNamespace(enforced=True, unresolved_peers=[], rule_id="r1")
    )
    monkeypatch.setattr(network_map, "create_connection_rule", create)
    engine = SimpleNamespace(
        interpret_routine=lambda *args: pytest.fail("Model started")
    )
    identifier, user = uuid4(), SimpleNamespace(username="admin")
    result = await sessions.plan(
        engine,
        prompt,
        identifier,
        None,
        user,
        "pl",
    )
    assert result["needs_clarification"] and "port" in result["message"]
    assert "details" not in result
    load.assert_not_awaited()
    assert sessions.direct_request("TCP 445", user.username, uuid4()) is None
    proposal = await sessions.plan(engine, service, identifier, None, user, "pl")
    assert proposal["requires_confirmation"]
    assert "MICHAL-LAPTOP → BRAVO" in proposal["steps"][0]
    create.assert_not_awaited()
    reply = await sessions.confirm(
        proposal["confirmation_token"], identifier, None, user, "pl"
    )
    assert reply["success"]
    assert "Zapisano regułę połączenia" in reply["message"]
    assert reply["details"]["results"][0]["data"]["rule_id"] == "r1"
    body = create.await_args.args[0]
    assert (body.from_device, body.to_device) == (
        "02:00:00:00:10:01",
        "02:00:00:00:10:02",
    )
    assert body.direction.value == "from_to"
    assert [protocol.value for protocol in body.protocols] == protocols
    assert body.ports == ports
    assert body.all_traffic is all_traffic
    assert reverse.await_count == 2

    if all_traffic:
        assert proposal["steps"] == [
            "Zezwól jednostronnie: MICHAL-LAPTOP → BRAVO (Cały ruch)"
        ]
        english_conversation = uuid4()
        english = await sessions.plan(
            engine,
            "Create a one-way connection from MICHAL-LAPTOP to bravo all traffic",
            english_conversation,
            None,
            user,
            "en",
        )
        english_label = "Allow one-way traffic: MICHAL-LAPTOP → BRAVO (All traffic)"
        assert english["steps"] == [english_label]
        saved = await sessions.confirm(
            english["confirmation_token"], english_conversation, None, user, "en"
        )
        assert f"Connection rule saved. {english_label}" in saved["message"]


@pytest.mark.asyncio
async def test_one_way_connection_detects_an_existing_reverse_path(monkeypatch):
    from api.network import reachability

    admin, child = "02:00:AA:00:10:01", "02:00:AB:00:10:02"
    source = SimpleNamespace(
        mac=admin, ip="192.0.2.1", enforced_zone="admin", name="Admin PC"
    )
    peer = SimpleNamespace(
        mac=child, ip="192.0.2.2", enforced_zone="trusted", name="BRAVO"
    )
    context = SimpleNamespace(
        enforced=True,
        peers={admin: source, child: peer},
        notes=set(),
        browser_only=set(),
    )
    monkeypatch.setattr(
        reachability, "build_reachability_context", AsyncMock(return_value=context)
    )

    def evaluate(src, dst, found_context):
        assert (src, dst, found_context) == (peer, source, context)
        return SimpleNamespace(access="limited")

    monkeypatch.setattr(reachability, "evaluate_path", evaluate)
    with pytest.raises(Clarification, match="reverse connections"):
        await actions._check_one_way_connection(admin.lower(), child.lower())


@pytest.mark.parametrize(
    ("prompt", "expected"),
    [
        (
            "Czy możesz zmienić nazwę urządzenia Laptop na «Laptop Ani i Bo»?",
            ("rename_device", "Laptop", "Laptop Ani i Bo"),
        ),
        (
            "Czy mogłabyś mi utworzyć użytkownika «Łukasz i Ania»?",
            ("create_user", None, "Łukasz i Ania"),
        ),
    ],
)
def test_modal_infinitive_preserves_change_and_quoted_identifiers(prompt, expected):
    command = sessions.direct_request(prompt, "admin", uuid4())
    assert (command.operation, command.target, command.name) == expected


@pytest.mark.parametrize(
    "prompt",
    [
        "Proszę, pokaż strefy, a następnie wyłącz konto Ania",
        "Please, show zones and then disable user Ania",
    ],
)
def test_polite_mixed_plan_keeps_read_before_change(prompt):
    plan = sessions.direct_request(prompt, "admin", uuid4())
    assert isinstance(plan, RoutinePlan)
    assert [step.operation for step in plan.steps] == ["list_zones", "disable_user"]
