import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.security_news import SecurityNewsService
from api.admin.voice import assistant_session, news_status
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.assistant_models import (
    ROUTINE_GRAMMAR,
    RoutineCommand,
    RoutinePlan,
    read_grammar,
)
from api.admin.voice.status_reads import read_status
from api.auth import User

STAMP = "2026-12-01T10:00:00+00:00"


@pytest.fixture
def admin():
    return User(
        username="test-admin",
        full_name="Test Admin",
        email="admin@example.org",
        hashed_password="fixture",
        roles=["admin"],
    )


def _feed(items):
    return {"items": items, "fetched_at": STAMP, "stale": False}


def _item(title, url, date="2026-11-30"):
    return {"title": title, "url": url, "date": date}


@pytest.mark.asyncio
async def test_named_publisher_and_article_links_stay_out_of_planner_history(
    admin, monkeypatch
):
    titles = [
        _item("Older item", "https://example.org/older", "2026-11-21"),
        _item("Example untrusted headline", "https://example.org/newer"),
        _item("Unsafe URL", "javascript:void(0)"),
    ]
    client = SimpleNamespace(
        cached=lambda _: None, get=AsyncMock(return_value=_feed(titles))
    )
    monkeypatch.setattr(news_status, "security_news_service", client)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    identifier = uuid4()
    request = SimpleNamespace(state=SimpleNamespace(user_obj=admin))
    for language, prompt in (
        ("pl", "Pokaż aktualności bezpieczeństwa z CERT Polska"),
        ("en", "Show security news from CERT Polska"),
    ):
        wan_question = (
            "Jaki jest adres WAN?" if language == "pl" else "What is the WAN IP?"
        )
        wan = assistant_session.direct_request(wan_question, admin.username, identifier)
        assert wan and wan.operation == "get_wan_address"
        command = assistant_session.direct_request(prompt, admin.username, identifier)
        assert (
            command
            and command.operation == "get_security_news"
            and command.target == "cert"
        )
        reply = await assistant_session.plan_status(
            prompt,
            identifier,
            admin,
            language,
            operation=command.operation,
            request=request,
            target=command.target,
        )
        assert reply["success"]
        assert [link["url"] for link in reply["details"]["sources"]] == [
            "https://example.org/newer",
            "https://example.org/older",
        ]
        assert "Example untrusted headline" not in reply["message"]
        assert "Example untrusted headline" not in reply["speech_text"]
        assert (
            "Example untrusted headline"
            not in assistant_session.conversation(admin.username, identifier).turns[-1][
                "reply"
            ]
        )
    assert client.get.await_count == 2
    client.get.assert_awaited_with("https://moje.cert.pl/advisories/feed/", admin.uuid)


@pytest.mark.asyncio
async def test_catalog_and_confirmation_paths_never_fetch_a_user_url(
    admin, monkeypatch
):
    read = AsyncMock(side_effect=AssertionError("unexpected outbound request"))
    monkeypatch.setattr(news_status, "security_news_service", SimpleNamespace(get=read))
    command = assistant_session.direct_request(
        "Show security news from https://example.org", admin.username, uuid4()
    )
    assert command is None
    operation = json.dumps(json.dumps("get_security_news"))
    assert operation not in ROUTINE_GRAMMAR
    assert operation not in read_grammar((), ())
    names = await read_status("get_security_news_sources", "en")
    assert names.success and len(names.details["news_links"]) == len(
        news_status.SOURCE_ALIASES
    )
    request = SimpleNamespace(
        state=SimpleNamespace(user_obj=admin.model_copy(update={"roles": ["viewer"]}))
    )
    assert not (await read_status("get_security_news", "en", request=request)).success
    household = SimpleNamespace(
        state=SimpleNamespace(user_obj=admin, household_listener=True)
    )
    assert not (await read_status("get_security_news", "en", request=household)).success
    assert not (await read_status("get_security_news", "en")).success
    read.assert_not_awaited()


@pytest.mark.parametrize(
    "prompt", ["Co nowego w cyberbezpieczeństwie?", "What's new in cyber security?"]
)
def test_short_news_questions_choose_the_feed_read(prompt):
    command = assistant_session.direct_request(prompt, "test-admin", uuid4())
    assert (
        command and command.operation == "get_security_news" and command.target is None
    )


@pytest.mark.asyncio
async def test_fallback_plan_cannot_start_a_news_fetch(admin, monkeypatch):
    proposed = RoutinePlan(steps=[RoutineCommand(operation="get_security_news")])
    monkeypatch.setattr(
        assistant_session, "_check_direct_plan", AsyncMock(return_value=(None, None))
    )
    monkeypatch.setattr(
        assistant_session,
        "_interpret_plan",
        AsyncMock(return_value=(Inventory(), proposed, True)),
    )
    prepare = AsyncMock(side_effect=AssertionError("unexpected outbound plan"))
    monkeypatch.setattr(assistant_session, "_prepare_plan_steps", prepare)
    reply = await assistant_session.plan(
        None, "Explain how the internet works", uuid4(), None, admin, "en"
    )
    assert not reply["success"] and reply["needs_clarification"]
    prepare.assert_not_awaited()


@pytest.mark.asyncio
async def test_fresh_cache_and_delayed_refresh_report_partial_results(
    admin, monkeypatch
):
    request = SimpleNamespace(state=SimpleNamespace(user_obj=admin))
    cached = _feed([_item("Cached headline", "https://example.org/article")])
    clock = 2000
    service = SecurityNewsService(clock=lambda: clock)
    cert = "https://moje.cert.pl/advisories/feed/"
    service.cache[cert] = (clock - 100, cached)

    async def delayed(*_):
        await asyncio.sleep(10)

    get = AsyncMock(side_effect=delayed)
    monkeypatch.setattr(service, "get", get)
    monkeypatch.setattr(news_status, "_FEED_WAIT_SECONDS", 0.02)
    monkeypatch.setattr(news_status, "security_news_service", service)
    fresh = await read_status("get_security_news", "pl", target="cert", request=request)
    assert fresh.success and fresh.details["feeds"][0]["stale"] is False
    get.assert_not_awaited()
    service.cache[cert] = (clock - 901, cached)
    partial = await read_status("get_security_news", "pl", request=request)
    assert partial.success and len(partial.details["news_links"]) == 1
    assert partial.details["feeds"][0]["stale"] is True
    assert partial.details["feeds"][1]["stale"] is None
    assert get.await_count == 2
    service.cache[cert] = (clock - 86400, cached)
    assert service.cached(cert) is None
