from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, call
from uuid import uuid4

import pytest
from fastapi import Request

from api.admin.routes import voice
from api.admin.voice import access_status, assistant_session, panel_guide
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.assistant_models import read_grammar
from api.admin.voice.dispatcher import ExecutionResult
from api.network.ai_access import catalog as ai_catalog
from api.network.ai_access import service as ai_service
from api.network.ai_access import usage as ai_usage
from api.network.ai_access.models import AIAccessPolicy, AIAccessRule
from api.network.internet_access import service as internet_service
from api.network.internet_access.models import InternetPolicy, InternetRule
from api.network.zones.manager import zone_manager


@pytest.mark.parametrize(
    ("prompt", "period"),
    [
        ("Pokaż statystyki usług AI", None),
        ("Ile razy zablokowano dostęp do AI dzisiaj?", "today"),
        ("How many AI service requests were blocked today?", "today"),
        ("Show AI usage over the last 7 days", "week"),
    ],
)
def test_ai_usage_intent_is_read_only(prompt, period):
    intent = assistant_session.direct_request(prompt, "admin", "ai-usage-intent")
    assert intent.operation == "get_ai_usage"
    assert intent.name == period


def test_ai_usage_navigation_points_to_the_panel_dashboard():
    result = panel_guide.answer("Gdzie sprawdzę statystyki usług AI?", "pl")
    assert result["details"]["navigation"]["path"] == "/admin/ai-access"


@pytest.mark.parametrize(
    ("language", "prompt"),
    [
        ("pl", "Pokaż statystyki AI na urządzeniu Laptop"),
        ("en", "Show AI usage for device Laptop"),
    ],
)
def test_ai_device_activity_points_to_address_based_report(language, prompt):
    result = assistant_session.informational_reply(
        prompt, "admin", "device-ai", language
    )
    assert (
        result["details"]["navigation"]["path"] == "/admin/ai-access#ai-activity-title"
    )
    assert "IP" in result["message"]


@pytest.fixture
def catalogue_lookup(monkeypatch):
    async def run_local_call(callback):
        return callback()

    monkeypatch.setattr(
        access_status, "asyncio", SimpleNamespace(to_thread=run_local_call)
    )
    return ai_catalog


@pytest.mark.parametrize(
    ("language", "prompt", "days"),
    [
        ("pl", "Ile odmów AI dla ChatGPT dzisiaj?", 1),
        ("en", "Show AI usage for ChatGPT over the last 7 days", 7),
    ],
)
@pytest.mark.asyncio
async def test_named_ai_usage_reads_only_the_requested_catalogue_service(
    monkeypatch, catalogue_lookup, language, prompt, days
):
    catalog = catalogue_lookup.parse_catalog(
        {"services": [{"id": "chatgpt", "name": "ChatGPT", "domains": ["chatgpt.com"]}]}
    )
    monkeypatch.setattr(catalogue_lookup, "load_catalog", lambda: catalog)
    read = AsyncMock(
        return_value=(
            [{"ip": "192.0.2.4", "service": "chatgpt"}],
            [{"day": "2026-12-03", "queries": 5, "blocked": 2}],
        )
    )
    monkeypatch.setattr(ai_usage, "read_usage_with_daily", read)
    monkeypatch.setattr(ai_usage, "usage_enabled", lambda: True)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    result = await assistant_session.plan(
        None, prompt, "usage-service", None, SimpleNamespace(username="admin"), language
    )

    assert result["success"] and not result.get("confirmation_token")
    assert result["details"]["results"][0]["data"]["service"] == "ChatGPT"
    assert "192.0.2.4" not in str(result)
    if days == 7:
        assert "Calendar days covered — 1" in result["message"]
        assert "requests today" not in result["message"]
    else:
        assert "dzisiaj" in result["message"]
        assert "Liczba dni objętych odczytem" not in result["message"]
    read.assert_awaited_once_with(
        days, confirmed=True, service_id="chatgpt", include_rows=False
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("catalogue_available", [True, False])
async def test_unresolved_ai_service_does_not_read_aggregate(
    monkeypatch, catalogue_lookup, catalogue_available
):
    def load_catalog():
        if not catalogue_available:
            raise OSError("private disk path")
        return catalogue_lookup.parse_catalog({"services": []})

    monkeypatch.setattr(catalogue_lookup, "load_catalog", load_catalog)
    read = AsyncMock()
    monkeypatch.setattr(ai_usage, "read_usage_with_daily", read)
    result = await access_status.ai_usage_snapshot("en", "unknown private service")
    assert not result.success and not result.details
    assert ("catalogue is unavailable" in result.message) is not catalogue_available
    assert "private disk path" not in result.message
    assert "unknown private service" not in result.message
    read.assert_not_awaited()


@pytest.mark.parametrize("entry", ["planner", "http"])
@pytest.mark.parametrize(("suffix", "days"), [("", 7), (" today", 1)])
@pytest.mark.asyncio
async def test_ai_usage_uses_confirmed_aggregate_and_keeps_raw_rows_private(
    monkeypatch, entry, suffix, days
):
    daily = [
        {"day": "2026-12-02", "queries": 12, "blocked": 3},
        {"day": "2026-12-03", "queries": 5, "blocked": 2},
    ]
    read = AsyncMock(
        return_value=(
            [{"ip": "192.0.2.4", "service": "unpublished-service-id"}],
            daily[-days:],
        )
    )
    monkeypatch.setattr(ai_usage, "read_usage_with_daily", read)
    monkeypatch.setattr(ai_usage, "usage_enabled", lambda: False)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())

    admin = SimpleNamespace(username="admin")
    prompt = "Show me AI usage" + suffix
    if entry == "http":
        monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
        monkeypatch.setattr("api.i18n.get_configured_language", lambda: "en")
        monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
        request = Request(
            {
                "type": "http",
                "headers": [],
                "state": {
                    "verified_passkey_claims": {
                        "type": "access",
                        "sid": "fixture",
                        "username": admin.username,
                        "auth_proof_id": "first-login",
                    },
                },
            }
        )
        result = await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=uuid4()),
            request,
            admin,
        )
    else:
        result = await assistant_session.plan(
            None, prompt, "usage-aggregate", None, admin, "en"
        )

    assert result["success"]
    assert not result.get("confirmation_token")
    details = result["details"]["results"][0]["data"]
    assert details["calendar_days"] == len(daily[-days:])
    assert (details["queries"], details["blocked"]) == (
        (5, 2) if days == 1 else (17, 5)
    )
    assert details["today"]["blocked"] == 2
    assert details["recording_enabled"] is False
    assert "Recording is currently disabled" in result["message"]
    assert "192.0.2.4" not in str(result) and "unpublished-service-id" not in str(
        result
    )
    read.assert_awaited_once_with(
        days, confirmed=True, service_id=None, include_rows=False
    )


@pytest.mark.asyncio
async def test_ai_usage_distinguishes_no_events_from_a_storage_failure(monkeypatch):
    monkeypatch.setattr(ai_usage, "usage_enabled", lambda: True)
    monkeypatch.setattr(
        ai_usage,
        "read_usage_with_daily",
        AsyncMock(
            side_effect=[
                ([], [{"day": "2026-12-03", "queries": 0, "blocked": 0}]),
                OSError("private storage diagnostics"),
            ]
        ),
    )

    empty = await access_status.ai_usage_snapshot("pl")
    unavailable = await access_status.ai_usage_snapshot("pl")

    assert empty.success and empty.details["queries"] == 0
    assert not unavailable.success and not unavailable.details
    assert "niedostępne" in unavailable.message
    assert "private storage diagnostics" not in unavailable.message


@pytest.mark.asyncio
async def test_combined_ai_usage_preserves_each_calendar_period(monkeypatch):
    read = AsyncMock(
        return_value=([], [{"day": "2026-12-03", "queries": 0, "blocked": 0}])
    )
    monkeypatch.setattr(ai_usage, "read_usage_with_daily", read)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    result = await assistant_session.plan(
        None,
        "Show AI usage today, then show AI usage over the last 7 days",
        "usage-combined",
        None,
        SimpleNamespace(username="admin"),
        "en",
    )
    assert result["success"] and not result.get("confirmation_token")
    assert read.await_args_list == [
        call(1, confirmed=True, service_id=None, include_rows=False),
        call(7, confirmed=True, service_id=None, include_rows=False),
    ]


@pytest.mark.parametrize(
    ("language", "first_prompt", "week_prompt", "today_prompt", "wan_prompt"),
    [
        (
            "pl",
            "Ile odmów AI dla ChatGPT dzisiaj?",
            "A w ostatnich 7 dniach?",
            "A dziś?",
            "Jaki jest adres WAN?",
        ),
        (
            "en",
            "Show AI usage for ChatGPT today",
            "What about the last 7 days?",
            "And today?",
            "What is the WAN IP?",
        ),
    ],
)
async def test_ai_usage_followup_is_scoped_to_the_verified_login_and_topic(
    monkeypatch,
    catalogue_lookup,
    language,
    first_prompt,
    week_prompt,
    today_prompt,
    wan_prompt,
):
    tick = [1_000.0]
    monkeypatch.setattr(
        assistant_session, "time", SimpleNamespace(monotonic=lambda: tick[0])
    )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    catalog = catalogue_lookup.parse_catalog(
        {"services": [{"id": "chatgpt", "name": "ChatGPT", "domains": ["chatgpt.com"]}]}
    )
    monkeypatch.setattr(catalogue_lookup, "load_catalog", lambda: catalog)
    read = AsyncMock(
        return_value=([], [{"day": "2026-12-03", "queries": 5, "blocked": 2}])
    )
    monkeypatch.setattr(ai_usage, "read_usage_with_daily", read)
    read_status = assistant_session.read_status

    async def report_status(operation, *args, **kwargs):
        if operation == "get_wan_address":
            return ExecutionResult(
                action=operation, success=True, message="WAN", speech_text="WAN"
            )
        return await read_status(operation, *args, **kwargs)

    monkeypatch.setattr(assistant_session, "read_status", report_status)
    identifier = uuid4()
    admin = SimpleNamespace(username="admin")

    async def ask(prompt, *, proof="first", conversation_id=identifier):
        request = Request(
            {
                "type": "http",
                "headers": [],
                "state": {
                    "verified_passkey_claims": {
                        "type": "access",
                        "sid": "fixture",
                        "username": admin.username,
                        "auth_proof_id": proof,
                    },
                },
            }
        )
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation_id),
            request,
            admin,
        )

    first = await ask(first_prompt)
    assert first["success"]
    assert (await ask(week_prompt, proof="second"))["needs_clarification"]
    assert (await ask(week_prompt, conversation_id=uuid4()))["needs_clarification"]
    followup = await ask(week_prompt)
    assert followup["success"] and "ChatGPT" in followup["message"]
    assert "catalogue-id" not in str(followup)
    assert read.await_args_list == [
        call(1, confirmed=True, service_id="chatgpt", include_rows=False),
        call(7, confirmed=True, service_id="chatgpt", include_rows=False),
    ]
    assert (await ask(wan_prompt))["success"]
    assert (await ask(today_prompt))["needs_clarification"]
    assert read.await_count == 2
    assert (await ask(first_prompt))["success"]
    tick[0] += 300
    assert (await ask(week_prompt))["needs_clarification"]
    assert read.await_count == 3


async def test_ai_usage_followup_does_not_switch_to_a_replacement_service(
    monkeypatch, catalogue_lookup
):
    catalog = catalogue_lookup.parse_catalog(
        {"services": [{"id": "chatgpt", "name": "ChatGPT", "domains": ["chatgpt.com"]}]}
    )
    monkeypatch.setattr(catalogue_lookup, "load_catalog", lambda: catalog)
    read = AsyncMock(
        return_value=([], [{"day": "2026-12-03", "queries": 5, "blocked": 2}])
    )
    monkeypatch.setattr(ai_usage, "read_usage_with_daily", read)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    user = SimpleNamespace(username="admin")
    identifier = uuid4()

    async def ask(prompt):
        return await assistant_session.plan(None, prompt, identifier, None, user, "en")

    assert (await ask("Show AI usage for ChatGPT today"))["success"]
    catalog = catalogue_lookup.parse_catalog(
        {
            "services": [
                {"id": "replacement", "name": "chatgpt", "domains": ["example.com"]}
            ]
        }
    )
    assert not (await ask("And the last 7 days?"))["success"]
    assert (await ask("And today?"))["needs_clarification"]
    assert read.await_count == 1
    assert (await ask("Show AI usage today"))["success"]
    assert (await ask("And the last 7 days?"))["success"]
    assert read.await_args_list[-2:] == [
        call(1, confirmed=True, service_id=None, include_rows=False),
        call(7, confirmed=True, service_id=None, include_rows=False),
    ]


@pytest.mark.asyncio
async def test_ai_policy_distinguishes_scheduled_rules_from_last_apply(monkeypatch):
    never = {
        day: []
        for day in (
            "monday",
            "tuesday",
            "wednesday",
            "thursday",
            "friday",
            "saturday",
            "sunday",
        )
    }
    policy = AIAccessPolicy(
        rules=[
            AIAccessRule(scope="all", mode="block_all"),
            AIAccessRule(
                scope="user", target="private-name", mode="block_all", schedule=never
            ),
            AIAccessRule(
                scope="zone", target="private-zone", mode="block_all", enabled=False
            ),
        ]
    )
    before = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
    monkeypatch.setattr(ai_service, "load_policy", AsyncMock(return_value=policy))
    monkeypatch.setattr(
        ai_service,
        "status",
        AsyncMock(
            return_value={
                "applied_at": before,
                "active_rules": ["private-id", "old-id"],
            }
        ),
    )

    snapshot = await access_status.ai_access_snapshot("en")

    assert snapshot.details["configured_rules"] == 3
    assert snapshot.details["currently_applicable_rules"] == 1
    assert snapshot.details["currently_applicable_by_scope"] == {"all": 1}
    assert snapshot.details["rules_at_last_apply"] == 2
    assert "private-" not in snapshot.model_dump_json()


@pytest.mark.asyncio
async def test_invalid_internet_policy_is_unavailable_in_assistant(monkeypatch):
    monkeypatch.setattr(
        internet_service,
        "db",
        SimpleNamespace(get=AsyncMock(return_value={"rules": "invalid"})),
    )

    snapshot = await access_status.internet_access_snapshot("pl")

    assert not snapshot.success
    assert "niedostępna" in snapshot.message
    assert "configured_rules" not in snapshot.details


@pytest.mark.asyncio
async def test_named_zone_question_uses_zone_policy_without_loading_model(monkeypatch):
    zone = SimpleNamespace(
        zone_id="guest", zone_name="Goście i dom", internet_access=True
    )
    monkeypatch.setattr(zone_manager, "zones", {"guest": zone})
    policy = InternetPolicy(
        rules=[InternetRule(scope="zone", target="guest", mode="block_all")]
    )
    load_policy = AsyncMock(return_value=policy)
    monkeypatch.setattr(internet_service, "load_policy", load_policy)
    monkeypatch.setattr(
        assistant_session,
        "load_inventory",
        AsyncMock(
            return_value=Inventory(zones=[{"id": "guest", "name": zone.zone_name}])
        ),
    )
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())

    result = await assistant_session.plan(
        None,
        "Czy strefa Goście i dom ma internet?",
        "zone-preview",
        None,
        SimpleNamespace(username="admin"),
        "pl",
    )

    assert result["success"]
    assert result["details"]["results"][0]["data"]["state"] == "blocked"
    assert "Goście i dom" in result["message"]
    assert not result.get("confirmation_token")
    load_policy.assert_awaited_once_with(raise_on_invalid=True)


def test_zone_read_grammar_requires_a_zone_target():
    rules = read_grammar((), (), ("guest",))
    assert r'zone-target ::= "null" | "\"guest\""' in rules
    command = next(
        line for line in rules.splitlines() if line.startswith("zone-internet-read")
    )
    assert r'"\"target\":" ws zone-target' in command


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("guest", [False, True]),
        ("trusted", [True, False]),
        ("isolation", [False]),
    ],
)
def test_zone_access_preserves_direction_and_intra_zone_isolation(source, expected):
    from api.admin.voice.access_status import zone_access_snapshot

    zones = [
        SimpleNamespace(
            zone_id="guest",
            zone_name="Guest",
            internet_access=True,
            inter_zone_access={"trusted": False},
        ),
        SimpleNamespace(
            zone_id="trusted",
            zone_name="Trusted",
            internet_access=True,
            inter_zone_access={"guest": True},
        ),
        SimpleNamespace(
            zone_id="isolation",
            zone_name="Isolation",
            internet_access=False,
            inter_zone_access={},
        ),
    ]
    target = {"guest": "trusted", "trusted": "guest", "isolation": "isolation"}[source]
    reply = zone_access_snapshot(source, target, zones, "en")
    assert reply.success
    assert [row["allowed"] for row in reply.details["directions"]] == expected
    assert reply.details["directions"][0]["source_zone"] == source
    assert reply.details["directions"][0]["destination_zone"] == target
    assert "observed connectivity" in reply.message
