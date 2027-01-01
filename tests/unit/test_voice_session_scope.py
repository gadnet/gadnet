import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from fastapi import HTTPException, Request

from api.admin.voice import assistant_session, session_scope
from api.admin.voice.assistant_models import RoutinePlan
from api.admin.voice.command_intent import quick_plan_request
from api.security.manager import security_manager


def test_english_dhcp_gateway_then_wan_preserves_both_subjects():
    plan = quick_plan_request(
        "What gateway did I get from DHCP? And show the WAN IP", "admin"
    )
    assert isinstance(plan, RoutinePlan)
    assert [(step.operation, step.target) for step in plan.steps] == [
        ("get_device", "@request_device"),
        ("get_wan_address", None),
    ]
    assert plan.steps[0].device_view == "dhcp_gateway"


@pytest.mark.parametrize(
    ("language", "ambiguous", "own"),
    [
        ("pl", "Jaka jest moja brama?", "Jaką bramę dostałem z DHCP?"),
        ("en", "What is my default gateway?", "What gateway did I get from DHCP?"),
    ],
)
async def test_requester_dhcp_gateway_requires_a_live_lease_for_the_connection(
    monkeypatch, language, ambiguous, own
):
    from scripts.audit.voice_coverage import _fixture_admin_request

    from api.admin.routes import voice
    from api.admin.voice import device_network_state
    from api.admin.voice.assistant_context import Inventory

    address = "192.0.2.9"
    mac = "02:00:00:00:00:09"
    device = {"id": "laptop", "name": "Laptop", "ip": address, "mac": mac}
    inventory = AsyncMock(return_value=Inventory(devices=[device]))
    lease = AsyncMock(return_value={"lease_status": "present", "lease_ip": address})
    log_read = Mock(return_value=None)
    monkeypatch.setattr(assistant_session, "load_inventory", inventory)
    monkeypatch.setattr(device_network_state, "_lease_details", lease)
    monkeypatch.setattr(device_network_state, "_read_logged_dhcp_gateway", log_read)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: False)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    admin, request = _fixture_admin_request(sid=str(uuid4()))
    identifier = uuid4()

    async def ask(prompt):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
            request,
            admin,
        )

    async with voice._voice_job:
        assert (await ask(ambiguous))["needs_clarification"]
        inventory.assert_not_awaited()
        answer = await ask(own)
        assert not answer["success"] and not answer.get("needs_clarification")
        assert answer["details"]["results"][0]["data"]["lease_ip"] == address
        lease.assert_awaited_once_with(mac)
        log_read.assert_called_once()

        lease.return_value = {"lease_status": "present", "lease_ip": "192.0.2.19"}
        answer = await ask(own)
        assert answer["needs_clarification"]
        assert "192.0.2.19" not in str(answer) and "Laptop" not in str(answer)
        log_read.assert_called_once()

        request = Request(
            {
                **request.scope,
                "client": ("192.0.2.100", 1234),
                "headers": [(b"x-forwarded-for", address.encode())],
            }
        )
        answer = await ask(own)
        assert answer["needs_clarification"]
        assert "Laptop" not in str(answer)
        assert lease.await_count == 2


async def test_confirmed_plan_rechecks_the_peer_before_own_gateway_read(monkeypatch):
    from scripts.audit.voice_coverage import _fixture_admin_request

    from api.admin.voice.assistant_actions import PreparedStep
    from api.admin.voice.assistant_context import Inventory

    admin, request = _fixture_admin_request()
    gateway = PreparedStep(
        operation="get_device",
        label="My DHCP gateway",
        params={
            "target": "other-device",
            "device_view": "dhcp_gateway",
            "diagnostic_requester_ip": "192.0.2.19",
        },
    )
    pending = assistant_session.Pending(
        (admin.username, str(uuid4())), [gateway], "My DHCP gateway"
    )
    execute = AsyncMock(side_effect=AssertionError("The connection changed"))
    monkeypatch.setattr(assistant_session.actions, "execute", execute)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    response = await assistant_session._execute_confirmed_plan(
        pending,
        Inventory(),
        assistant_session.Conversation(),
        request,
        admin,
        "en",
        assistant_session._ConfirmationProgress(),
    )
    assert not response["success"]
    assert "Specify the device" in response["message"]
    execute.assert_not_awaited()


@pytest.mark.parametrize(
    ("language", "question", "answer", "scope"),
    [
        ("pl", "Które listy DNS zapisano dla «Shared»?", "Strefa", "zone"),
        ("en", 'Which DNS lists were assigned directly to "Shared"?', "Role", "role"),
    ],
)
async def test_dns_assignment_type_replies_keep_name_and_require_same_login(
    monkeypatch, language, question, answer, scope
):
    from scripts.audit.voice_coverage import _fixture_admin_request

    from api.admin.routes import voice
    from api.admin.voice.assistant_context import Inventory
    from api.auth.roles.store import role_store
    from api.network.dns_filter.manager import dns_filter_manager

    zones = AsyncMock(
        return_value=Inventory(zones=[{"id": "shared-zone", "name": "Shared"}])
    )
    roles = AsyncMock(return_value=[SimpleNamespace(slug="shared-role", name="Shared")])
    assignments = AsyncMock(return_value=[])
    monkeypatch.setattr(assistant_session, "load_zone_inventory", zones)
    monkeypatch.setattr(role_store, "list_roles", roles)
    monkeypatch.setattr(dns_filter_manager, "list_assignments", assignments)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: False)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    model = Mock(side_effect=AssertionError("Unexpected inference"))
    monkeypatch.setattr(voice._engine, "interpret_routine", model)
    user, request = _fixture_admin_request(sid="dns-subject-scope")
    _, other_login = _fixture_admin_request(sid="dns-subject-scope")
    other_login.state.verified_passkey_claims["auth_proof_id"] = "second"
    identifier = uuid4()

    async def ask(prompt):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
            request,
            user,
        )

    current = await session_scope.scoped_conversation_id(request, user, identifier)
    foreign = await session_scope.scoped_conversation_id(other_login, user, identifier)
    async with voice._voice_job:
        clarification = await ask(question)
        assert clarification["needs_clarification"]
        zones.assert_not_awaited()
        roles.assert_not_awaited()
        assignments.assert_not_awaited()
        assert assistant_session.direct_request(answer, user.username, foreign) is None
        assert assistant_session.direct_request(answer, user.username, uuid4()) is None
        result = await ask(answer)
    assert result["success"]
    [result_row] = result["details"]["results"]
    assert result_row["data"]["scope"] == scope
    assignments.assert_awaited_once_with(scope, f"shared-{scope}", primary_only=True)
    assert assistant_session.direct_request(answer, user.username, current) is None
    model.assert_not_called()


def test_dns_assignment_type_choice_expires_and_is_cleared_when_topic_changes():
    username, identifier = "admin", uuid4()
    question = "Which DNS lists were configured for X?"
    assert assistant_session.informational_reply(question, username, identifier, "en")
    state = assistant_session.conversation(username, identifier)
    state.dns_assignment_question = (
        "X",
        time.monotonic() - assistant_session._DNS_QUESTION_TTL_SECONDS,
    )
    assert assistant_session.direct_request("Role", username, identifier) is None
    assert assistant_session.informational_reply(question, username, identifier, "en")
    other = "What addresses do the zones have?"
    assert assistant_session.informational_reply(other, username, identifier, "en")
    assert assistant_session.direct_request("Role", username, identifier) is None


@pytest.mark.parametrize(
    "unexpected",
    [
        {"success": False},
        {"needs_clarification": True},
        {"requires_confirmation": True},
        {"confirmation_token": "fixture"},
        {"details": {"results": [{"data": {}}, {"data": {}}]}},
    ],
)
def test_live_scope_audit_rejects_replies_that_are_not_single_reads(unexpected):
    from scripts.audit.voice_coverage import _scope_read_data

    reply = {"success": True, "details": {"results": [{"data": {"is_active": False}}]}}
    assert _scope_read_data(reply, "account") == {"is_active": False}
    with pytest.raises(ValueError, match="expected one successful read"):
        _scope_read_data({**reply, **unexpected}, "account")


@pytest.mark.parametrize(
    "unexpected",
    [
        {"message": "Strefy: 5."},
        {"success": True},
        {"needs_clarification": False},
        {"confirmation_token": "fixture"},
        {"details": {"results": [{"data": []}]}},
    ],
)
def test_live_scope_audit_requires_clarification_without_dispatched_data(unexpected):
    from scripts.audit.voice_coverage import _check_scope_clarification

    reply = {
        "success": False,
        "needs_clarification": True,
        "message": "Czy chodzi o podsieci stref, zapisane adresy bram, adresy routera na mostach czy adresy urządzeń?",
    }
    words = ("podsieci", "bram", "urządzeń")
    _check_scope_clarification(reply, "pl", words)
    with pytest.raises(ValueError, match="expected clarification"):
        _check_scope_clarification({**reply, **unexpected}, "pl", words)


@pytest.mark.parametrize(
    ("language", "question", "subnets", "gateways", "explicit"),
    [
        (
            "pl",
            "Jakie strefy mają adresy",
            "Podsieci",
            "Adresy bram",
            "Podaj podsieci wszystkich stref",
        ),
        (
            "en",
            "What addresses do the zones have?",
            "Subnets",
            "Gateway addresses",
            "What are the subnets in each zone?",
        ),
    ],
)
async def test_zone_address_ambiguity_can_be_resolved_in_the_same_login(
    monkeypatch, language, question, subnets, gateways, explicit
):
    from scripts.audit.voice_coverage import _fixture_admin_request

    from api.admin.routes import voice
    from api.admin.voice import lan_address_status
    from api.network.zones.manager import zone_manager

    zone = SimpleNamespace(
        zone_id="test-zone",
        zone_name="Test zone",
        subnet="192.0.2.0/24",
        subnet_v6="2001:db8::/64",
        default_gateway="192.0.2.1",
        gateway_v6=None,
        bridge_name="br-test",
    )
    source = AsyncMock(return_value=[zone])
    monkeypatch.setattr(zone_manager, "list_primary_zone_definitions", source)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: False)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    inventory = AsyncMock(side_effect=AssertionError("Unexpected inventory load"))
    monkeypatch.setattr(assistant_session, "load_inventory", inventory)

    sid = str(uuid4())
    user, request = _fixture_admin_request(sid=sid)
    _, other_login = _fixture_admin_request(sid=sid)
    other_login.state.verified_passkey_claims["auth_proof_id"] = "second"
    identifier = uuid4()

    async def ask(prompt):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=identifier),
            request,
            user,
        )

    async with voice._voice_job:
        ambiguity = await ask(question)
        assert ambiguity["needs_clarification"] and not ambiguity["success"]
        source.assert_not_awaited()
        sibling = await voice.scoped_conversation_id(other_login, user, identifier)
        assert assistant_session.direct_request(subnets, user.username, sibling) is None
        reply = await ask(subnets)
        assert reply["success"] and not reply.get("confirmation_token")
        assert reply["details"]["results"][0]["data"] == [
            {
                "id": "test-zone",
                "name": "Test zone",
                "ipv4": zone.subnet,
                "ipv6": zone.subnet_v6,
            }
        ]
        assert (await ask(question))["needs_clarification"]
        reply = await ask(gateways)
        assert reply["success"]
        assert reply["details"]["results"][0]["data"][0]["ipv4"] == zone.default_gateway
        assert (await ask(question))["needs_clarification"]
        observed = AsyncMock(return_value={"br-test": []})
        monkeypatch.setattr(lan_address_status, "read_zone_bridge_addresses", observed)
        choice = "Adresy na mostach" if language == "pl" else "Bridge addresses"
        foreign = await voice.scoped_conversation_id(other_login, user, identifier)
        assert assistant_session.direct_request(choice, user.username, foreign) is None
        reply = await ask(choice)
        assert reply["success"]
        assert reply["details"]["results"][0]["data"][0]["bridge"] == "br-test"
        observed.assert_awaited_once_with({"br-test"})
        zone.subnet = "198.51.100.0/24"
        assert zone.subnet in (await ask(explicit))["message"]
        assert (await ask(question))["needs_clarification"]
        scope = await voice.scoped_conversation_id(request, user, identifier)
        state = assistant_session.conversation(user.username, scope)
        state.zone_address_question_at = (
            time.monotonic() - assistant_session._ZONE_ADDRESS_QUESTION_TTL_SECONDS
        )
        assert assistant_session.direct_request(subnets, user.username, scope) is None
    assert source.await_count == 4
    inventory.assert_not_awaited()


@pytest.mark.parametrize(
    "question",
    [
        "Jakie adresy routera są faktycznie przypisane w każdej strefie?",
        "Pokaż adresy mostów wszystkich stref",
        "Which gateway addresses are actually bound in each zone?",
        "Show router addresses on the bridges of all zones",
    ],
)
def test_explicit_live_zone_addresses_use_the_bridge_scope(question):
    direct = assistant_session.direct_request(question, "admin", uuid4())
    assert direct.operation == "list_zones" and direct.target == "assigned"


def test_assigned_addresses_without_a_subject_require_clarification():
    question = "Which IP addresses are assigned in each zone?"
    reply = assistant_session.informational_reply(question, "admin", uuid4(), "en")
    assert reply["needs_clarification"]


@pytest.mark.parametrize(
    ("language", "semantic_opening", "redis_followup", "ram_followup"),
    [
        ("pl", True, "A Redis?", "A RAM?"),
        ("en", False, "What about Redis?", "And the router RAM?"),
    ],
)
async def test_memory_followups_read_again_only_in_the_current_login_and_topic(
    monkeypatch, language, semantic_opening, redis_followup, ram_followup
):
    from scripts.audit.voice_coverage import _fixture_admin_request

    from api.admin.routes import voice
    from api.admin.voice import status_reads
    from api.admin.voice.dispatcher import ExecutionResult

    def reader(operation, key, values):
        result = ExecutionResult(
            action=operation, success=True, message=operation, speech_text=operation
        )
        read = AsyncMock(
            side_effect=[
                result.model_copy(
                    update={"details": {key: value}, "success": value > 0}
                )
                for value in values
            ]
        )
        monkeypatch.setitem(status_reads._STATUS_READERS, operation, read)
        return read

    ram_op = "get_router_memory_status"
    redis_op = "get_redis_memory_status"
    ram = reader(ram_op, "available_gib", [3.2, 2.8, 3.1, 0])
    redis = reader(redis_op, "used_bytes", [2_000, 3_000])
    selector = Mock(return_value=ram_op)
    monkeypatch.setattr(voice._engine, "select_appliance_read", selector)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: False)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    inventory = AsyncMock(side_effect=AssertionError("Unexpected inventory load"))
    monkeypatch.setattr(assistant_session, "load_inventory", inventory)

    sid = str(uuid4())
    user, request = _fixture_admin_request(sid=sid)
    _, other_login = _fixture_admin_request(sid=sid)
    other_login.state.verified_passkey_claims["auth_proof_id"] = "second"
    identifier = uuid4()

    async def ask(prompt, *, login=request, browser=identifier):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=browser), login, user
        )

    async def observed(prompt, key, value):
        reply = await ask(prompt)
        assert reply["success"] and not reply.get("confirmation_token")
        assert reply["details"]["results"][0]["data"] == {key: value}

    first = "Ile RAM na routerze jest do dyspozycji w tej chwili?"
    direct = (
        "Ile pamięci RAM ma router?"
        if language == "pl"
        else "How much free RAM does the router have?"
    )
    if semantic_opening:
        await observed(first, "available_gib", 3.2)
        selector.assert_called_once()
    else:
        await observed(direct, "available_gib", 3.2)
        selector.assert_not_called()
    selector.reset_mock()

    async with voice._voice_job:
        assert (await ask(redis_followup, login=other_login))["needs_clarification"]
        assert (await ask(redis_followup, browser=uuid4()))["needs_clarification"]
        await observed(redis_followup, "used_bytes", 2_000)
        await observed(ram_followup, "available_gib", 2.8)
        await observed(redis_followup, "used_bytes", 3_000)
        scope = await voice.scoped_conversation_id(request, user, identifier)
        state = assistant_session.conversation(user.username, scope)
        state.memory_status_seen_at = (
            time.monotonic() - assistant_session._MEMORY_CONTEXT_TTL_SECONDS
        )
        assert (await ask(ram_followup))["needs_clarification"]

        await observed(direct, "available_gib", 3.1)
        assert (await ask("What is CGNAT?"))["success"]
        assert (await ask(redis_followup))["needs_clarification"]
        assert not (await ask(direct))["success"]
        assert (await ask(redis_followup))["needs_clarification"]

    assert ram.await_count == 4 and redis.await_count == 2
    selector.assert_not_called()
    inventory.assert_not_awaited()


def request_with_state(**state):
    return Request({"type": "http", "headers": [], "state": state})


async def test_context_survives_refresh_but_stays_inside_login_generation(monkeypatch):
    user = SimpleNamespace(username="admin", uuid=str(uuid4()))
    claims = {
        "type": "access",
        "username": "admin",
        "sid": "same-session-id",
        "auth_proof_id": "first-login",
        "jti": "initial-token",
    }
    browser_id = uuid4()
    identifier = session_scope.scoped_conversation_id
    original = await identifier(
        request_with_state(verified_passkey_claims=claims), user, browser_id
    )
    state = assistant_session.conversation(user.username, original)
    state.references["device"] = "Laptop"
    verifier = AsyncMock(side_effect=AssertionError)
    monkeypatch.setattr(security_manager, "validate_jwt_token", verifier)
    refresh = await identifier(
        request_with_state(user={**claims, "jti": "refresh-token-id"}), user, browser_id
    )
    assert refresh == original
    assert (
        assistant_session.conversation(user.username, refresh).references["device"]
        == "Laptop"
    )
    for other in (
        {**claims, "sid": "other-session"},
        {**claims, "auth_proof_id": "new-login"},
    ):
        scoped = await identifier(request_with_state(user=other), user, browser_id)
        assert scoped != original
        assert not assistant_session.conversation(user.username, scoped).references
    verifier.assert_not_awaited()


async def test_certificate_scope_changes_with_verified_certificate_or_proof():
    user = SimpleNamespace(username="admin", uuid=str(uuid4()))
    now = datetime.now(UTC)
    identifier = uuid4()

    async def scoped(serial, proof):
        request = request_with_state(
            cert_verified=True,
            cert_serial=serial,
            cert_binding=SimpleNamespace(
                username=user.username, two_fa_verified_at=proof
            ),
        )
        return await session_scope.scoped_conversation_id(request, user, identifier)

    original = await scoped("cert-1", now)
    assert original == await scoped("cert-1", now)
    assert original != await scoped("cert-2", now)
    assert original != await scoped("cert-1", now + timedelta(seconds=1))


async def test_cookie_namespace_requires_live_validation(monkeypatch):
    user = SimpleNamespace(username="admin", uuid=str(uuid4()))
    request = Request(
        {
            "type": "http",
            "headers": [(b"cookie", b"gadnet_access_token=expired-session")],
        }
    )
    validator = AsyncMock(return_value=None)
    monkeypatch.setattr(security_manager, "validate_jwt_token", validator)
    monkeypatch.setattr(session_scope, "ENVIRONMENT", "production")
    with pytest.raises(HTTPException) as refused:
        await session_scope.scoped_conversation_id(request, user, uuid4())
    assert refused.value.status_code == 401
    validator.assert_awaited_once_with("expired-session", "access")
