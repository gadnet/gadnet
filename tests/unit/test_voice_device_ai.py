from datetime import UTC, datetime
from unittest.mock import AsyncMock

import pytest

from api.admin.voice import device_ai
from api.admin.voice.assistant_models import read_grammar
from api.auth.roles.store import role_store
from api.network.ai_access import service
from api.network.ai_access.catalog import AICatalog, AIService
from api.network.ai_access.models import AIAccessPolicy, AIAccessRule
from api.network.ai_access.planner import build_plan


@pytest.mark.parametrize("conflict", [False, True])
async def test_named_service_reports_scope_or_alias_conflict(monkeypatch, conflict):
    chat = AIService("chatgpt", "ChatGPT", "OpenAI", "chat", ("chat.example",))
    browser = AIService("search-ai", "Search AI", "Test", "search", ())
    catalog = AICatalog(
        "1", {}, (chat, browser), _by_id={s.service_id: s for s in (chat, browser)}
    )
    mac = "02:aa:00:00:00:01"
    uuid = "00000000-0000-0000-0000-000000000001"
    rules = [
        AIAccessRule(scope="zone", target="trusted", mode="block_all"),
        AIAccessRule(
            scope="device", target=mac, mode="allow_selected", services=["chatgpt"]
        ),
    ]
    if conflict:
        rules.append(AIAccessRule(scope="device", target=uuid, mode="block_all"))
    plan = build_plan(AIAccessPolicy(rules=rules), catalog, datetime.now(UTC))
    monkeypatch.setattr(
        device_ai,
        "_inputs",
        AsyncMock(
            return_value=(
                device_ai._PolicySubject("trusted", uuid, mac),
                plan,
                catalog,
                [],
                {rule.rule_id: rule.scope for rule in rules},
            )
        ),
    )

    named = await device_ai.device_ai_snapshot("Laptop", uuid, mac, "en", "ChatGPT")
    assert named["success"] is not conflict
    assert named["data"]["services"] == [
        {
            "name": "ChatGPT",
            "allowed": None if conflict else True,
            "scope": None if conflict else "device",
            "channel": "dns",
        },
    ]
    overview = await device_ai.device_ai_snapshot("Laptop", uuid, mac, "en")
    assert overview["data"]["services"][1]["channel"] == "browser"
    assert overview["data"]["services"][1]["allowed"] is False
    assert mac not in str(overview)
    unknown = await device_ai.device_ai_snapshot(
        "Laptop", uuid, mac, "en", "fake service"
    )
    assert unknown["success"] is False


@pytest.mark.parametrize(
    ("subject", "target", "allowed", "scope"),
    [("zone", "guest", False, "zone"), ("user", "ola", True, "role")],
)
async def test_scoped_preview_uses_only_applicable_rules(
    monkeypatch, subject, target, allowed, scope
):
    chat = AIService("chatgpt", "ChatGPT", "OpenAI", "chat", ("chat.example",))
    catalog = AICatalog("1", {}, (chat,), _by_id={"chatgpt": chat})
    policy = AIAccessPolicy(
        rules=[
            AIAccessRule(scope="all", mode="block_all"),
            AIAccessRule(scope="zone", target="guest", mode="block_all"),
            AIAccessRule(
                scope="role",
                target="adult",
                mode="allow_selected",
                services=["chatgpt"],
            ),
        ]
    )
    plan = build_plan(policy, catalog, datetime.now(UTC))
    read = AsyncMock(return_value=(policy, catalog, plan))
    roles = AsyncMock(return_value={"adult": {"ola"}})
    monkeypatch.setattr(service, "current_plan", read)
    monkeypatch.setattr(role_store, "dns_members_by_role", roles)

    result = await device_ai.scoped_ai_snapshot(
        target, subject, target, "en", "ChatGPT"
    )

    assert result["success"]
    assert result["data"]["subject"] == subject
    assert result["data"]["services"][0]["allowed"] is allowed
    assert result["data"]["services"][0]["scope"] == scope
    read.assert_awaited_once_with(require_complete=True)
    if subject == "user":
        roles.assert_awaited_once_with(["ola"])
    else:
        roles.assert_not_awaited()


def test_scoped_read_grammar_binds_target_to_subject_inventory():
    rules = read_grammar((), ("ola",), ("guest",))
    scoped = next(
        line for line in rules.splitlines() if line.startswith("scoped-ai-read")
    )
    assert r'"\"zone\"" ws "," ws "\"target\":" ws zone-target' in scoped
    assert r'"\"user\"" ws "," ws "\"target\":" ws owner-target' in scoped
    simple = next(
        line for line in rules.splitlines() if line.startswith("simple-operation")
    )
    assert "get_scoped_ai_access" not in simple


async def test_complete_plan_refuses_invalid_policy(monkeypatch):
    monkeypatch.setattr(
        service.db, "mget_confirmed_records", AsyncMock(return_value=["invalid"])
    )
    with pytest.raises(ValueError):
        await service.current_plan(require_complete=True)
