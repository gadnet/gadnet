import asyncio
import copy
import json
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest

from api.admin.voice import assistant_context, assistant_session
from api.admin.voice.assistant_context import Clarification, Inventory, PlanningCatalog
from api.admin.voice.assistant_models import RoutineCommand, RoutinePlan
from api.admin.voice.assistant_prompt import (
    DNS_UPSTREAM_TRANSPORT_READ,
    appliance_read_candidates,
    dns_assignment_scopes,
    routine_messages,
    short_account_read_candidates,
    short_router_read_candidates,
)
from api.admin.voice.assistant_session import read_only_request
from api.admin.voice.help_catalog import READ_EXAMPLES


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Jaką temperaturę osiąga teraz procesor routera?", "get_hardware_status"),
        (
            "What temperature is the router's CPU reporting right now?",
            "get_hardware_status",
        ),
        (
            "Ile RAM na routerze jest do dyspozycji w tej chwili?",
            "get_router_memory_status",
        ),
        (
            "What free RAM on this router is still available for new processes?",
            "get_router_memory_status",
        ),
        ("Ile teraz pamięci zużywa lokalny Redis?", "get_redis_memory_status"),
        (
            "What does the Redis memory footprint look like right now?",
            "get_redis_memory_status",
        ),
        (
            "Ile wolnego miejsca zostało na dysku routera na aktualizacje?",
            "get_router_storage_status",
        ),
        (
            "What free space remains on the router's root filesystem for updates?",
            "get_router_storage_status",
        ),
        (
            "Jaką wartość pokazuje MTU interfejsu WAN w tej chwili?",
            "get_wan_interface_mtu",
        ),
        (
            "What value is the WAN port MTU reporting right now?",
            "get_wan_interface_mtu",
        ),
    ],
)
async def test_appliance_read_is_interpreted_before_inventory(
    monkeypatch, question, expected
):
    assert set(appliance_read_candidates(question)) == {expected}
    assert read_only_request(question)
    assert assistant_session.direct_request(question, "admin", uuid4()) is None
    load = AsyncMock(
        side_effect=AssertionError("Unscoped appliance reads need no inventory")
    )
    monkeypatch.setattr(assistant_session, "load_inventory", load)
    engine = SimpleNamespace(select_appliance_read=Mock(return_value=expected))
    owner = ("admin", str(uuid4()))
    state = assistant_session.conversation(*owner)
    plan_input = assistant_session._PlanningInput(
        question, owner, None, SimpleNamespace(username=owner[0]), "en"
    )
    inventory, plan, read_only = await assistant_session._interpret_plan(
        engine, plan_input, state, None
    )
    assert inventory == Inventory() and read_only
    assert [step.operation for step in plan.steps] == [expected]
    engine.select_appliance_read.assert_called_once_with(
        question, appliance_read_candidates(question)
    )
    load.assert_not_awaited()


@pytest.mark.parametrize(
    "question",
    [
        "How much free RAM does my laptop have?",
        "What was the router's CPU temperature last hour?",
        "What free space is on the router's SD card?",
        "What is the router's RAM usage and disable the VPN",
        "What is the WAN's public IP address?",
    ],
)
def test_qualified_appliance_questions_are_not_reduced_to_a_single_unscoped_read(
    question,
):
    assert appliance_read_candidates(question) == {}


@pytest.mark.parametrize("selection", [None, "get_egress_ipv4"])
async def test_declined_appliance_selection_keeps_the_normal_planning_path(
    monkeypatch, selection
):
    question = "What temperature is the router's CPU reporting right now?"
    inventory = Inventory()
    load = AsyncMock(return_value=inventory)
    monkeypatch.setattr(assistant_session, "load_inventory", load)
    owner = ("admin", str(uuid4()))
    state = assistant_session.conversation(*owner)
    plan_input = assistant_session._PlanningInput(
        question, owner, None, SimpleNamespace(username=owner[0]), "en"
    )
    fallback = RoutinePlan(steps=[RoutineCommand(operation="get_hardware_status")])
    engine = SimpleNamespace(
        select_appliance_read=Mock(return_value=selection),
        interpret_routine=Mock(return_value=fallback),
    )
    resolved, plan, read_only = await assistant_session._interpret_plan(
        engine, plan_input, state, None
    )
    assert resolved is inventory and plan is fallback and read_only
    load.assert_awaited_once_with(planning=True)
    engine.interpret_routine.assert_called_once()


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Which zones are currently recognized by this box?", "list_zones"),
        ("Jakie strefy widać aktualnie w konfiguracji?", "list_zones"),
        ("Which channel does this Wi-Fi operate on?", "get_wifi_radio"),
        ("Jaką kondycję pokazuje dziś zapora?", "get_firewall_health"),
        ("Which DNS service is currently responding?", "get_dns_runtime"),
        ("When did the most recent backup finish?", "get_backup_status"),
        ("Jaka jest kondycja filtrowania DNS obecnie?", "get_dns_policy_path"),
        ("What upstream servers is DNS talking to?", "get_dns_upstream_resolvers"),
        ("What is happening with lease allocation on the router?", "get_dhcp_runtime"),
        ("Does the firewall have a working ruleset right now?", "get_firewall_health"),
        ("How fast is the WAN port link right now?", "get_wan_connection_status"),
        ("Was the latest configuration backup successful?", "get_backup_status"),
        ("How soon is the WAN IP lease expiring?", "get_wan_dhcp_lease"),
    ],
)
async def test_short_questions_offer_the_model_relevant_reads_without_inventory(
    monkeypatch, question, expected
):
    assert assistant_session.direct_request(question, "admin", uuid4()) is None
    assert read_only_request(question)
    candidates = short_router_read_candidates(question)
    assert expected in candidates and len(candidates) <= 5
    assert "list_zone_devices" not in candidates
    engine = SimpleNamespace(select_appliance_read=Mock(return_value=expected))
    inventory_read = AsyncMock(side_effect=AssertionError("Unexpected inventory"))
    monkeypatch.setattr(assistant_session, "load_inventory", inventory_read)
    owner = ("admin", str(uuid4()))
    state = assistant_session.conversation(*owner)
    plan_input = assistant_session._PlanningInput(
        question, owner, None, SimpleNamespace(username=owner[0]), "en"
    )
    inventory, plan, read_only = await assistant_session._interpret_plan(
        engine, plan_input, state, None
    )
    assert inventory == Inventory() and read_only
    assert [step.operation for step in plan.steps] == [expected]
    engine.select_appliance_read.assert_called_once_with(question, candidates)
    inventory_read.assert_not_awaited()


@pytest.mark.parametrize(
    "question",
    [
        "Is DNS using encryption when it forwards requests?",
        "Czy DNS od routera do nadrzędnych resolverów jest szyfrowany?",
    ],
)
async def test_short_upstream_dns_read_keeps_transport_selector(monkeypatch, question):
    assert assistant_session.direct_request(question, "admin", uuid4()) is None
    assert read_only_request(question)
    candidates = short_router_read_candidates(question)
    assert (
        DNS_UPSTREAM_TRANSPORT_READ in candidates
        and "get_dns_protection" not in candidates
    )
    engine = SimpleNamespace(
        select_appliance_read=Mock(return_value=DNS_UPSTREAM_TRANSPORT_READ)
    )
    read = AsyncMock(side_effect=AssertionError("Unexpected inventory"))
    monkeypatch.setattr(assistant_session, "load_inventory", read)
    owner = ("admin", str(uuid4()))
    state = assistant_session.conversation(*owner)
    plan_input = assistant_session._PlanningInput(
        question, owner, None, SimpleNamespace(username=owner[0]), "en"
    )
    inventory, plan, read_only = await assistant_session._interpret_plan(
        engine, plan_input, state, None
    )
    assert inventory == Inventory() and read_only
    assert plan.steps == [
        RoutineCommand(operation="get_dns_protection", target="transport")
    ]
    read.assert_not_awaited()


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Has the WAN port received an IP via DHCP?", {"get_wan_connection_status"}),
        ("Czy IP na WAN pochodzi z DHCP?", {"get_wan_connection_status"}),
        (
            "What IP did DHCP give WAN?",
            {"get_wan_connection_status", "get_wan_address"},
        ),
        ("How long is the WAN IP lease?", {"get_wan_dhcp_lease"}),
        ("Is WAN reporting dropped packets?", {"get_wan_packet_status"}),
    ],
)
def test_short_wan_reads_separate_addresses_modes_leases_and_counters(
    question, expected
):
    assert set(short_router_read_candidates(question)) == expected


@pytest.mark.parametrize(
    "question",
    [
        'Which device is in the "Guest" zone?',
        "Which DNS policy applies in Guest?",
        "How much free space does my laptop have?",
        "Disable Wi-Fi and list zones",
        "What about its Wi-Fi signal?",
        "What was the CPU temperature last hour?",
        "Which firewall rules govern Guest?",
        "What DNS settings apply to visitors?",
    ],
)
def test_short_read_selection_preserves_scoped_and_compound_requests(question):
    assert short_router_read_candidates(question) == {}


@pytest.mark.parametrize(
    ("prompt", "proposed", "expected"),
    [
        (
            "Jaka konfiguracja obowiązuje w strefie gościnnej?",
            {"operation": "get_zone_configuration", "target": "trusted"},
            None,
        ),
        (
            "Jaka konfiguracja obowiązuje w strefie gościnnej?",
            {"operation": "get_zone_configuration", "target": "gościnnej"},
            ("guest", None),
        ),
        (
            "What is the configuration of this zone?",
            {"operation": "get_zone_configuration", "target": "guest"},
            None,
        ),
        (
            "What happened in Guest Office recently?",
            {"operation": "get_zone_history", "target": "guest"},
            None,
        ),
        (
            "What happened in Guest Office recently?",
            {"operation": "get_zone_history"},
            ("guest-office", None),
        ),
        (
            "How many devices are online in the Guest zone?",
            {"operation": "get_online_device_count"},
            None,
        ),
        (
            "How many devices are online in the Guest zone?",
            {"operation": "get_zone_online_devices"},
            ("guest", None),
        ),
        (
            "How many devices are online right now?",
            {"operation": "get_zone_online_devices", "target": "guest"},
            None,
        ),
        (
            "What access do visitors and trusted devices have?",
            {"operation": "get_zone_access", "target": "guest", "peer": "trusted"},
            None,
        ),
        (
            "Is traffic allowed from Guest to Trusted?",
            {"operation": "get_zone_access", "target": "trusted", "peer": "guest"},
            None,
        ),
        (
            "Is traffic allowed from Guest to Trusted?",
            {"operation": "get_zone_access", "target": "guest", "peer": "trusted"},
            ("guest", "trusted"),
        ),
        (
            "Show internet restrictions in Shared",
            {
                "operation": "get_scoped_internet_pause",
                "scope": "zone",
                "target": "shared-a",
            },
            None,
        ),
    ],
)
def test_model_zone_reads_require_a_matching_target_and_direction(
    prompt, proposed, expected
):
    inventory = Inventory(
        zones=[
            {"id": "guest", "name": "Guest"},
            {"id": "guest-office", "name": "Guest Office"},
            {"id": "trusted", "name": "Trusted"},
            {"id": "shared-a", "name": "Shared"},
            {"id": "shared-b", "name": "Shared"},
        ]
    )
    owner = ("admin", str(uuid4()))
    plan = assistant_session._PlanningInput(
        prompt, owner, None, SimpleNamespace(username="admin"), "en"
    )
    command = RoutineCommand.model_validate(proposed)
    if expected is None:
        with pytest.raises(Clarification):
            assistant_session._ground_model_zone_reads(plan, inventory, [command])
    else:
        [selected] = assistant_session._ground_model_zone_reads(
            plan, inventory, [command]
        )
        assert (selected.target, selected.peer) == expected


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Could you tell me what DNS lists go to the Guest zone?", {"zone"}),
        ("Które polityki DNS zapisano na koncie Ani?", {"user"}),
        ("Which DNS lists are assigned to the Family Tablet device?", {"device"}),
        ("Wymień listy DNS dla roli Rodzina.", {"role"}),
        ("Which DNS list assignments exist for every role?", set()),
        ("What is the DNS service status in the Guest zone?", set()),
    ],
)
def test_dns_assignment_scope_only_marks_an_explicit_subject(question, expected):
    assert dns_assignment_scopes(question) == expected
    if expected:
        assert short_router_read_candidates(question) == {}


@pytest.mark.parametrize(
    ("question", "proposal", "expected"),
    [
        (
            "Which DNS lists cover the Family role?",
            {"operation": "get_dns_list_assignments"},
            None,
        ),
        (
            "Które listy DNS przypisano bezpośrednio w strefie gościnnej?",
            {"operation": "list_policies"},
            None,
        ),
        (
            "Które listy DNS zapisano dla roli Rodziny?",
            {"operation": "get_dns_policy_scope_assignments", "target": "role"},
            None,
        ),
        (
            "Which DNS lists cover the Family role?",
            {
                "operation": "get_scoped_dns_list_assignments",
                "scope": "zone",
                "target": "family",
            },
            None,
        ),
        (
            "Which DNS lists cover the Family role?",
            {
                "operation": "get_scoped_dns_list_assignments",
                "scope": "role",
                "target": "visitors",
            },
            None,
        ),
        (
            "Which DNS lists cover the Family role?",
            {"operation": "get_scoped_dns_list_assignments", "scope": "role"},
            "family",
        ),
        (
            "Które listy DNS zapisano dla roli Rodziny?",
            {
                "operation": "get_scoped_dns_list_assignments",
                "scope": "role",
                "target": "family",
            },
            "family",
        ),
        (
            "Which DNS lists does this role inherit?",
            {
                "operation": "get_scoped_dns_list_assignments",
                "scope": "role",
                "target": "family",
            },
            None,
        ),
        (
            "What are the effective DNS lists for zone Family?",
            {
                "operation": "get_scoped_dns_list_assignments",
                "scope": "zone",
                "target": "family",
            },
            None,
        ),
        (
            "What DNS lists cover role Shared?",
            {
                "operation": "get_scoped_dns_list_assignments",
                "scope": "role",
                "target": "shared-a",
            },
            None,
        ),
        (
            "Is internet paused for the Family role?",
            {
                "operation": "get_scoped_internet_pause",
                "scope": "role",
                "target": "visitors",
            },
            None,
        ),
        (
            "Is internet paused for the Family role?",
            {
                "operation": "get_scoped_internet_pause",
                "scope": "role",
                "target": "family",
            },
            "family",
        ),
        (
            "Które listy DNS są zapisane na koncie Ani?",
            {
                "operation": "get_scoped_dns_list_assignments",
                "scope": "role",
                "target": "family",
            },
            None,
        ),
        (
            "Show DNS list assignments for every role",
            {"operation": "get_dns_list_assignments"},
            "unscoped",
        ),
    ],
)
async def test_dns_assignment_and_role_plans_validate_scope_before_dispatch(
    question, proposal, expected
):
    inventory = Inventory(
        roles=[
            {"id": "family", "name": "Rodzina"},
            {"id": "visitors", "name": "Visitors"},
            {"id": "shared-a", "name": "Shared"},
            {"id": "shared-b", "name": "Shared"},
        ],
        zones=[{"id": "family", "name": "Family"}],
    )
    plan = assistant_session._PlanningInput(
        question, ("admin", str(uuid4())), None, SimpleNamespace(username="admin"), "en"
    )
    command = RoutineCommand.model_validate(proposal)
    if expected is None:
        with pytest.raises(Clarification):
            await assistant_session._prepare_plan_steps(
                plan, inventory, [command], {}, None
            )
    else:
        [step] = await assistant_session._prepare_plan_steps(
            plan, inventory, [command], {}, None
        )
        assert step.params.get("target", "unscoped") == expected


@pytest.mark.parametrize(
    ("operation", "scope"),
    [
        ("get_scoped_dns_list_assignments", "zone"),
        ("get_scoped_dns_list_assignments", "role"),
        ("get_scoped_dns_list_assignments", "user"),
        ("get_scoped_dns_list_assignments", "device"),
        ("get_dns_list_assignments", None),
        ("list_policies", None),
    ],
)
async def test_full_planner_cannot_pick_an_untyped_dns_name_shared_between_scopes(
    operation, scope
):
    inventory = Inventory(
        zones=[{"id": "family-zone", "name": "Family"}],
        roles=[{"id": "family-role", "name": "Family"}],
        users=[{"id": "family-user", "name": "Family"}],
        devices=[{"id": "family-device", "name": "Family", "mac": "02:00:00:00:00:01"}],
    )
    plan = assistant_session._PlanningInput(
        "Which DNS lists cover Family?",
        ("admin", str(uuid4())),
        None,
        SimpleNamespace(username="admin"),
        "en",
    )
    target = f"family-{scope}" if scope else None
    command = RoutineCommand(operation=operation, scope=scope, target=target)
    with pytest.raises(Clarification, match="Several types"):
        await assistant_session._prepare_plan_steps(
            plan, inventory, [command], {}, None
        )


@pytest.mark.parametrize(
    ("question", "language", "operation", "target"),
    [
        (
            "Czy Marta Nowak może się jeszcze zalogować?",
            "pl",
            "get_account_status",
            "marta",
        ),
        (
            "Do we still have an enabled account for Marta Nowak?",
            "en",
            "get_account_status",
            "marta",
        ),
        (
            "Chcę wiedzieć, czy dostęp do konta Marty Nowak nadal jest włączony.",
            "pl",
            "get_account_status",
            "marta",
        ),
        ("Can Marta Nowak sign in?", "en", "get_account_status", "marta"),
        (
            "Which roles does the account of Marta Nowak have?",
            "en",
            "get_account_roles",
            "marta",
        ),
        (
            "Czy są nadal aktywne sesje na koncie Marty Nowak?",
            "pl",
            "get_account_sessions",
            "marta",
        ),
        (
            "Is enrolment pending for my account?",
            "en",
            "get_account_enrolment",
            "@request_account",
        ),
        ("Does Marta Nowak have any active account sessions?", "en", None, None),
        ("Can they sign in?", "en", "get_account_status", None),
        ("Czy Anna może się zalogować?", "pl", "get_account_status", None),
    ],
)
@pytest.mark.asyncio
async def test_short_account_read_uses_current_directory_before_inference(
    monkeypatch, question, language, operation, target
):
    users = [
        {"id": "marta", "name": "Marta Nowak"},
        {"id": "anna", "name": "Anna Kowalska"},
        {"id": "ania", "name": "Anna Mazur"},
    ]
    monkeypatch.setattr(
        assistant_context, "_cached_user_directory", AsyncMock(return_value=users)
    )
    full = AsyncMock(side_effect=AssertionError("Unexpected full inventory"))
    monkeypatch.setattr(assistant_session, "load_inventory", full)
    engine = SimpleNamespace(select_account_read=Mock(return_value=operation))
    owner = ("operator", str(uuid4()))
    state = assistant_session.conversation(*owner)
    request = assistant_session._PlanningInput(
        question, owner, None, SimpleNamespace(username=owner[0]), language
    )
    if operation and target is None:
        with pytest.raises(Clarification, match=r"account name|nazwę konta"):
            await assistant_session._interpret_plan(engine, request, state, None)
        engine.select_account_read.assert_not_called()
    else:
        inventory, plan, read_only = await assistant_session._interpret_plan(
            engine, request, state, None
        )
        assert read_only and inventory.users == users
        if operation:
            assert len(plan.steps) == 1
            assert plan.steps[0].operation == operation
            assert plan.steps[0].target == target
        else:
            assert plan.question and not plan.steps
        candidates = short_account_read_candidates(question)
        if len(candidates) == 1:
            engine.select_account_read.assert_not_called()
        else:
            engine.select_account_read.assert_called_once_with(question, candidates)
    full.assert_not_awaited()


@pytest.mark.asyncio
async def test_named_account_directory_uses_primary_names_and_evicts_renames(
    monkeypatch,
):
    from api.core.database import db

    cache_module = import_module("api.cache.advanced_cache")
    cache = cache_module.AdvancedCache()
    monkeypatch.setattr(cache_module, "advanced_cache", cache)
    monkeypatch.setattr(
        cache_module,
        "db",
        SimpleNamespace(
            smembers=AsyncMock(return_value=set()),
            pipeline=Mock(
                return_value=SimpleNamespace(delete=Mock(), execute=AsyncMock())
            ),
        ),
    )
    row = {
        "username": "member",
        "full_name": "Marta Nowak",
        "display_name": "Legacy Name",
        "roles": ["user"],
        "email": "member@example.test",
    }
    scan = AsyncMock(return_value=(0, ["users:fixture-id"]))
    monkeypatch.setattr(db, "scan_primary", scan)
    monkeypatch.setattr(
        db, "mget_primary", AsyncMock(side_effect=lambda _: [dict(row)])
    )
    legacy = AsyncMock(side_effect=AssertionError("Legacy directory used"))
    monkeypatch.setattr(assistant_context, "_read_user_rows", legacy)

    async def resolve(name, language="en"):
        owner = ("operator", str(uuid4()))
        question = (
            f"Czy {name} może się jeszcze zalogować?"
            if language == "pl"
            else f"Can {name} still sign in?"
        )
        request = assistant_session._PlanningInput(
            question,
            owner,
            None,
            SimpleNamespace(username=owner[0]),
            language,
        )
        inventory, plan, _ = await assistant_session._short_account_plan(
            None, request, True
        )
        return inventory.users, plan.steps[0].target

    users, target = await resolve("Marta Nowak")
    assert target == "member"
    assert users == [
        {"id": "member", "username": "member", "name": "Marta Nowak", "roles": []},
    ]
    assert (await resolve("Marta Nowak"))[1] == "member"
    scan.assert_awaited_once()

    row.update(full_name="Marta Lis", roles=["admin"])
    assert await cache.invalidate_by_tags(["users"]) == 1
    for language in ("en", "pl"):
        with pytest.raises(
            Clarification, match=r"Specify the account name|nazwę konta"
        ):
            await resolve("Marta Nowak", language)
        users, target = await resolve("Marta Lis", language)
        assert target == "member" and users[0]["roles"] == ["admin"]
        assert (await resolve("Marta", language))[1] == "member"
    assert scan.await_count == 2
    legacy.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "question", "operation"),
    [
        ("en", "Do we still have an enabled account for {}?", "get_account_status"),
        ("en", "Is the account of {} still enabled?", "get_account_status"),
        ("pl", "Czy konto {} jest nadal aktywne?", "get_account_status"),
        ("pl", "Czy dostęp do konta {} nadal jest włączony?", "get_account_status"),
        ("en", "Which login roles does the account of {} have?", "get_account_roles"),
        ("pl", "Jakie role ma konto {}?", "get_account_roles"),
        ("en", "Does {} have any active account sessions?", "get_account_sessions"),
        ("pl", "Czy są nadal aktywne sesje na koncie {}?", "get_account_sessions"),
    ],
)
@pytest.mark.asyncio
async def test_named_account_facts_preserve_the_entire_subject(
    monkeypatch, language, question, operation
):
    directory = [
        {"id": "member", "name": "Marta Lis", "roles": []},
        {"id": "other", "name": "Marta Zielińska", "roles": []},
    ]
    monkeypatch.setattr(
        assistant_context, "_cached_user_directory", AsyncMock(return_value=directory)
    )
    reads = AsyncMock(return_value=[{"success": True, "message": "Read"}])
    monkeypatch.setattr(assistant_session.actions, "execute_reads", reads)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    engine = SimpleNamespace(
        select_account_read=Mock(side_effect=AssertionError("Model needed")),
        interpret_routine=Mock(side_effect=AssertionError("Model needed")),
    )
    requester = SimpleNamespace(username="operator")
    for name in ("Marta Nowak", "Marta", "Marta Lis"):
        prompt = question.format(name)
        identifier = uuid4()
        direct = assistant_session.direct_request(
            prompt, requester.username, identifier
        )
        assert direct.operation == operation
        assert direct.target == name
        reply = await assistant_session.plan(
            engine, prompt, identifier, None, requester, language, direct=direct
        )
        if name != "Marta Lis":
            assert reply["needs_clarification"]
            reads.assert_not_awaited()
        else:
            assert reply["success"]
            (step,) = reads.await_args.args[0]
            assert step.operation == operation and step.params["username"] == "member"


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Which access roles does my account have?", "get_account_roles"),
        ("Does my account have any active login sessions?", "get_account_sessions"),
        ("Czy są nadal aktywne sesje na moim koncie?", "get_account_sessions"),
    ],
)
def test_current_account_questions_keep_the_requester_scope(prompt, operation):
    direct = assistant_session.direct_request(prompt, "operator", uuid4())
    assert direct.operation == operation and direct.target == "@request_account"


@pytest.mark.parametrize(
    "prompt",
    [
        "Which login roles does the account of admin have?",
        "Jakie role ma konto admin?",
    ],
)
def test_standalone_admin_role_reads_use_the_regular_read_route(prompt):
    assert not assistant_session.is_critical_request(prompt)
    command = assistant_session.direct_request(prompt, "operator", uuid4())
    assert command.operation == "get_account_roles" and command.target == "admin"


@pytest.mark.parametrize(
    "prompt",
    [
        "Grant role admin to Marta",
        "Grant the admin role to Marta",
        "Dodaj rolę admin dla konta Marty",
        "Which roles does admin have and grant admin access to Marta",
        "Jakie role ma konto admin i zrestartuj router",
    ],
)
def test_admin_role_read_exception_does_not_cover_changes(prompt):
    assert assistant_session.is_critical_request(prompt)


@pytest.mark.parametrize(
    "question",
    [
        "How many active accounts do we have?",
        "Can the laptop sign in to the account?",
        "Can Marta sign in to Netflix?",
        "Can Marta sign in without an enrolled passkey?",
        "Czy konto Marty pozwala zalogować się o 22?",
        "Can Marta sign in based on the account schedule?",
        "Why can't Marta use her account?",
        "Show previous login history for Marta's account",
        "What roles are active for Marta's account and turn off Wi-Fi",
        "Czy konto Marty jest aktywne i wyłącz konto Oli",
        "What is the DNS policy for Marta's account?",
    ],
)
def test_short_account_selector_preserves_other_scope_and_compound_requests(question):
    assert short_account_read_candidates(question) == {}


@pytest.mark.parametrize(
    ("question", "operation", "target", "scope", "expected"),
    [
        (
            "Could you tell whether Marta Nowak can still sign in?",
            "get_account_status",
            "ola",
            None,
            None,
        ),
        (
            "Could you tell whether Marta Nowak can still sign in?",
            "get_account_status",
            None,
            None,
            "marta",
        ),
        (
            "Czy dostęp Anny Kowalskiej jest jeszcze ważny?",
            "get_account_status",
            "anna",
            None,
            "anna",
        ),
        ("Czy uprawnienia Anny się zmieniły?", "get_account_roles", "ania", None, None),
        ("Can they still sign in?", "get_account_status", "anna", None, None),
        (
            "What is the status of my account?",
            "get_account_status",
            "@request_account",
            None,
            "operator",
        ),
        (
            "Why is Marta listed on my account?",
            "get_account_status",
            "@request_account",
            None,
            None,
        ),
        (
            "Check if internet for Marta is paused",
            "get_scoped_internet_pause",
            "ola",
            "user",
            None,
        ),
        (
            "Which DNS lists cover Marta Nowak?",
            "get_scoped_dns_list_assignments",
            "marta",
            "user",
            "marta",
        ),
        (
            "May Marta Nowak use the assistant?",
            "get_scoped_ai_access",
            "marta",
            "user",
            "marta",
        ),
    ],
)
@pytest.mark.parametrize("preloaded", [False, True])
@pytest.mark.asyncio
async def test_model_account_reads_use_current_question(
    monkeypatch, question, operation, target, scope, expected, preloaded
):
    users = [
        {"id": "marta", "name": "Marta Nowak"},
        {"id": "ola", "name": "Ola Wiśniewska"},
        {"id": "anna", "name": "Anna Kowalska"},
        {"id": "ania", "name": "Anna Mazur"},
    ]
    inventory = Inventory(
        users=users if preloaded else [],
        loaded_reads=frozenset({"list_users"}) if preloaded else frozenset(),
    )

    async def load_directory(inventory):
        inventory.users = users

    directory = AsyncMock(side_effect=load_directory)
    monkeypatch.setattr(assistant_context, "_load_users", directory)
    owner = ("operator", str(uuid4()))
    plan = assistant_session._PlanningInput(
        question, owner, None, SimpleNamespace(username=owner[0]), "en"
    )
    command = RoutineCommand(operation=operation, target=target, scope=scope)
    if expected is None:
        with pytest.raises(Clarification, match="account"):
            await assistant_session._prepare_plan_steps(
                plan, inventory, [command], {"user": "anna"}, None
            )
    else:
        [step] = await assistant_session._prepare_plan_steps(
            plan, inventory, [command], {"user": "anna"}, None
        )
        result = step.params["username"] if scope is None else step.params["target"]
        assert result == expected
    assert directory.await_count == (0 if preloaded else 1)


@pytest.mark.asyncio
async def test_context_is_built_from_each_routers_current_inventory(monkeypatch):
    from api.admin.routes import devices, users
    from api.admin.voice.assistant_context import load_inventory
    from api.auth.roles.store import role_store
    from api.devices.manager import device_manager
    from api.network.dns_filter.category_manager import category_manager
    from api.network.internet_access import service
    from api.network.zones.manager import zone_manager

    router_names = (
        ("Sójka", "Pracownia", "marta"),
        ("Pixel Żółty", "Strych", "blanka"),
    )
    for router, (name, zone, owner) in enumerate(router_names):
        zone_id = f"local-{router}"
        device_rows = [
            {
                "uuid": f"admin-{i}",
                "mac_address": f"02:00:00:00:01:{i:02x}",
                "name": f"Panel {i}",
                "owner": "admin",
            }
            for i in range(20)
        ]
        device_rows.append(
            {
                "uuid": f"unit-{router}",
                "mac_address": "02:00:00:00:02:ff",
                "hostname": name,
                "owner": owner,
                "zone": zone_id,
            }
        )
        monkeypatch.setattr(
            device_manager, "get_all_devices", AsyncMock(return_value=device_rows)
        )
        monkeypatch.setattr(
            devices, "_with_owners", AsyncMock(return_value=device_rows)
        )
        monkeypatch.setattr(
            zone_manager,
            "list_zones",
            AsyncMock(return_value=[SimpleNamespace(zone_id=zone_id, zone_name=zone)]),
        )
        monkeypatch.setattr(
            users,
            "_fetch_all_users_batch",
            AsyncMock(
                return_value=[{"username": owner, "display_name": owner.title()}]
            ),
        )
        monkeypatch.setattr(
            category_manager,
            "list_policies",
            AsyncMock(
                return_value=[
                    SimpleNamespace(policy_id=f"p{i}", name=f"Polityka {i}")
                    for i in range(35)
                ]
                + [SimpleNamespace(policy_id=f"custom-{router}", name=f"Filtr {zone}")]
            ),
        )
        monkeypatch.setattr(
            service,
            "load_policy",
            AsyncMock(return_value=SimpleNamespace(profiles=[], rules=[])),
        )
        monkeypatch.setattr(role_store, "list_roles", AsyncMock(return_value=[]))
        inventory = await load_inventory()
        prompt = f"Znajdź {name}, sprawdź osobę {owner} i filtr {zone}"
        context = inventory.model_context(prompt, {}, requester="admin")
        messages = routine_messages(prompt, context, [])
        payload = json.loads(messages[-1]["content"].split("\nRequest: ")[0])[
            "inventory"
        ]
        assert any(
            row["id"] == f"unit-{router}" and row["hostname"] == name
            for row in payload["devices"]
        )
        assert payload["zones"] == [{"id": zone_id, "name": zone}]
        assert payload["users"][0]["id"] == owner
        assert any(row["id"] == f"custom-{router}" for row in payload["policies"])


def test_planning_omits_telemetry_and_preserves_grounding_and_pending_plan():
    context = {
        "devices": [{"id": "phone", "name": "Pixel", "owner": "admin"}],
        "requester": "admin",
        "ui_language": "en",
        "references": {"device": "phone"},
        "proposed_plan": [
            {"operation": "rename_device", "parameters": {"new_name": "First"}}
        ],
        "router_state": {"updated_at": 100, "load_average": 1.0},
    }
    before = copy.deepcopy(context)
    messages = routine_messages("Instead use Second", context, [])
    context["router_state"] = {"updated_at": 200, "load_average": 2.0}
    assert routine_messages("Instead use Second", context, []) == messages
    payload = json.loads(messages[-1]["content"].split("\nRequest: ")[0])
    assert payload["inventory"]["references"] == {"device": "phone"}
    assert payload["inventory"]["proposed_plan"] == before["proposed_plan"]
    assert before["devices"] == context["devices"]


def test_rank_order_does_not_invalidate_prompt_for_the_same_candidates():
    context = {"devices": [{"id": "b"}, {"id": "a"}]}
    first = routine_messages("Where is my phone?", context, [])
    context["devices"].reverse()
    assert routine_messages("Where is my phone?", context, []) == first


def test_history_does_not_repeat_old_reference_snapshots():
    turns = [
        {
            "request": "Old",
            "reply": "Done",
            "status": "executed",
            "references": {"device": "old"},
        }
    ]
    context = {"references": {"device": "current"}}
    messages = routine_messages("Move it", context, turns)
    content = json.loads(messages[-1]["content"].split("\nRequest: ")[0])
    assert "references" not in content["conversation"][0]
    assert content["inventory"]["references"]["device"] == "current"
    assert len(messages) == 10


def test_subject_first_questions_use_read_model_but_changes_still_use_planner():
    for prompt in (
        "Ania, which devices belong to her?",
        "Admin jakie ma urządzenia?",
        "Tell me about my phone",
    ):
        assert read_only_request(prompt)
    assert not read_only_request("Ania, which phone should I block? Block her phone")


def test_reads_and_changes_share_the_same_cacheable_instructions():
    read = routine_messages("Where is the phone?", {"read_only": True}, [])
    change = routine_messages("Move the phone", {"read_only": False}, [])
    assert read[:-1] == change[:-1]
    assert '"read_only":true' in read[-1]["content"]
    assert '"read_only":false' in change[-1]["content"]


@pytest.mark.parametrize(
    "question",
    [
        "Jaki adres dostał router od operatora?",
        "Which address did the router get from its uplink?",
    ],
)
def test_planner_fetches_relevant_hints_with_a_short_static_prefix(question):
    messages = routine_messages(question, {"read_only": True}, [])
    payload = json.loads(messages[-1]["content"].split("\nRequest: ")[0])
    assert len(messages[0]["content"].encode("utf-8")) < 4000
    hints = payload["read_hints"]
    assert 0 < len(hints) <= 32
    assert any(row.startswith("get_wan_address=") for row in hints)
    assert not any(row.startswith("get_account_call_protection=") for row in hints)
    assert "Negated actions" in messages[0]["content"]


def test_oversized_inventory_keeps_ranked_targets_and_marks_partial():
    devices = [{"id": "requested", "name": "Telefon"}] + [
        {"id": f"other-{index:02}", "name": "ą" * 100} for index in range(80)
    ]
    history = [{"request": "x" * 1024, "reply": "x" * 320}] * 4
    context = {"devices": devices, "references": {"device": "requested"}}
    messages = routine_messages("Co z telefonem?", context, history)
    payload = json.loads(messages[-1]["content"].split("\nRequest: ")[0])
    inventory = payload["inventory"]
    assert inventory["inventory_is_partial"] is True
    assert inventory["references"] == {"device": "requested"}
    assert (
        devices[0] in inventory["devices"] and devices[-1] not in inventory["devices"]
    )
    assert len(context["devices"]) == 81 and len(history) == 4
    assert len(json.dumps(inventory, ensure_ascii=False).encode("utf-8")) < 9500


@pytest.mark.asyncio
async def test_planning_reuses_catalog_until_redis_generation_changes_or_ttl_expires(
    monkeypatch,
):
    from api.auth.roles.store import role_store
    from api.browser import policy_generation
    from api.network.dns_filter.category_manager import category_manager
    from api.network.internet_access import service

    now = 100.0
    redis_generation = AsyncMock(return_value=4)
    monkeypatch.setattr(policy_generation, "read", redis_generation)
    monkeypatch.setattr(policy_generation, "check_seconds", lambda: 1)
    monkeypatch.setattr(
        assistant_context, "time", SimpleNamespace(monotonic=lambda: now)
    )
    monkeypatch.setattr(
        policy_generation, "time", SimpleNamespace(monotonic=lambda: now)
    )
    monkeypatch.setattr(assistant_context, "context_refresh_seconds", lambda: 60)
    monkeypatch.setattr(assistant_context, "_planning_catalog", PlanningCatalog())

    async def devices(inventory):
        inventory.devices = [{"id": "laptop", "ip": f"192.0.2.{int(now)}"}]

    load_devices = AsyncMock(side_effect=devices)
    load_users = AsyncMock()
    policies = AsyncMock(return_value=[SimpleNamespace(policy_id="p", name="School")])
    internet = AsyncMock(return_value=SimpleNamespace(profiles=[], rules=[object()]))
    roles = AsyncMock(return_value=[])
    monkeypatch.setattr(assistant_context, "_load_devices_and_zones", load_devices)
    monkeypatch.setattr(assistant_context, "_load_users", load_users)
    monkeypatch.setattr(category_manager, "list_policies", policies)
    monkeypatch.setattr(service, "load_policy", internet)
    monkeypatch.setattr(role_store, "list_roles", roles)

    first, concurrent = await asyncio.gather(
        assistant_context.load_inventory(planning=True),
        assistant_context.load_inventory(planning=True),
    )
    first.policies[0]["name"] = "Local edit"
    assert concurrent.policies == [{"id": "p", "name": "School"}]
    assert not concurrent.model_context("List policies", {})["inventory_is_partial"]
    policies.assert_awaited_once()
    internet.assert_awaited_once()
    roles.assert_awaited_once()
    redis_generation.assert_awaited_once()

    now = 105.0
    warm = await assistant_context.load_inventory(planning=True)
    assert warm.devices[0]["ip"] == "192.0.2.105"
    assert load_devices.await_count == load_users.await_count == 3
    policies.assert_awaited_once()

    now = 106.0
    redis_generation.return_value = 5
    policies.return_value = [SimpleNamespace(policy_id="p", name="Homework")]
    changed = await assistant_context.load_inventory(planning=True)
    assert changed.policies == [{"id": "p", "name": "Homework"}]
    assert policies.await_count == internet.await_count == roles.await_count == 2

    now = 166.0
    policies.return_value = [SimpleNamespace(policy_id="p2", name="Games")]
    expired = await assistant_context.load_inventory(planning=True)
    assert expired.policies == [{"id": "p2", "name": "Games"}]
    assert policies.await_count == internet.await_count == roles.await_count == 3


@pytest.mark.parametrize("language,index", [("pl", 0), ("en", 1)])
@pytest.mark.parametrize("operation", ["list_policies", "list_internet_rules"])
async def test_policy_list_distinguishes_primary_read_failures_from_empty_storage(
    monkeypatch, language, index, operation
):
    from api.network.dns_filter import _storage
    from api.network.internet_access import service

    read = AsyncMock()
    scan = AsyncMock(return_value=(0, ["dns:policy:current"]))
    absence = AsyncMock(return_value=False)
    store = SimpleNamespace(
        mget_primary=read, scan_primary=scan, absence_confirmed_primary=absence
    )
    monkeypatch.setattr(_storage, "db", store)
    monkeypatch.setattr(service, "db", store)
    inventory = AsyncMock(side_effect=AssertionError("Unrelated inventory read"))
    monkeypatch.setattr(assistant_session, "load_inventory", inventory)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    identifier = uuid4()
    admin = SimpleNamespace(username="admin")

    async def ask():
        return await assistant_session.plan(
            None, READ_EXAMPLES[operation][index], identifier, None, admin, language
        )

    dns = operation == "list_policies"
    read.return_value = (
        [{"policy_id": "current", "name": "Current DNS policy"}]
        if dns
        else [{"rules": [{"scope": "zone", "target": "guest", "mode": "block_all"}]}]
    )
    result = await ask()
    assert result["success"] and not result.get("requires_confirmation")
    (row,) = result["details"]["results"][0]["data"]
    assert row["id" if dns else "target"] == ("current" if dns else "guest")

    read.return_value = [{}] if dns else [{"rules": "invalid"}]
    result = await ask()
    assert not result["success"] and "data" not in result["details"]["results"][0]

    read.side_effect = OSError("private storage path")
    result = await ask()
    assert not result["success"] and "data" not in result["details"]["results"][0]
    assert "private" not in result["message"]
    assert (
        "niedostępne" in result["message"]
        if language == "pl"
        else "verify" in result["message"]
    )

    read.side_effect = None
    read.return_value = [None]
    if not dns:
        result = await ask()
        assert not result["success"] and "data" not in result["details"]["results"][0]
        absence.assert_awaited_once_with(service.POLICY_KEY)
    absence.return_value = True
    scan.return_value = (0, [])
    result = await ask()
    assert result["success"] and result["details"]["results"][0]["data"] == []
    assert read.await_count == (3 if dns else 5)
    inventory.assert_not_awaited()


@pytest.mark.parametrize("language,index", [("pl", 0), ("en", 1)])
async def test_user_list_reads_primary_accounts_without_duplicates_or_credentials(
    monkeypatch, language, index
):
    from api.core import database

    scan = AsyncMock()
    read = AsyncMock()
    monkeypatch.setattr(
        database, "db", SimpleNamespace(scan_primary=scan, mget_primary=read)
    )
    inventory = AsyncMock(side_effect=AssertionError("Unrelated inventory read"))
    monkeypatch.setattr(assistant_session, "load_inventory", inventory)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    identifier = uuid4()
    admin = SimpleNamespace(username="admin")

    async def ask():
        return await assistant_session.plan(
            None, READ_EXAMPLES["list_users"][index], identifier, None, admin, language
        )

    scan.side_effect = [
        (42, ["users:username_index:alex", "users:alex"]),
        (0, ["users:alex", "users:member"]),
    ]
    read.side_effect = [
        [{"username": "alex", "role": "admin", "hashed_password": "private"}],
        [{"username": "member", "roles": ["user"], "is_active": False}],
    ]
    result = await ask()
    assert result["success"] and "private" not in repr(result)
    rows = result["details"]["results"][0]["data"]
    assert [(row["id"], row["roles"], row["disabled"]) for row in rows] == [
        ("alex", ["admin"], False),
        ("member", ["user"], True),
    ]
    assert [call.args[0] for call in read.await_args_list] == [
        ["users:alex"],
        ["users:member"],
    ]

    scan.side_effect = None
    scan.return_value = (0, ["users:alex"])
    read.side_effect = [[], [None], OSError("private"), [{"username": "updated"}]]
    for _ in range(3):
        result = await ask()
        assert not result["success"] and "data" not in result["details"]["results"][0]
        assert "private" not in result["message"]
    result = await ask()
    assert result["details"]["results"][0]["data"][0]["username"] == "updated"

    scan.return_value = (0, [])
    result = await ask()
    assert result["success"] and result["details"]["results"][0]["data"] == []
    scan.side_effect = [(42, []), (42, [])]
    result = await ask()
    assert not result["success"] and "data" not in result["details"]["results"][0]
    inventory.assert_not_awaited()
