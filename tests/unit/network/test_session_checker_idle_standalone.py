import ast
import asyncio
import logging
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

SOURCE = (
    Path(__file__).resolve().parents[3]
    / "router/scripts/maintenance/runtime/check_active_sessions.py"
)


def checker(db):
    tree = ast.parse(SOURCE.read_text())
    nodes = [
        n
        for n in tree.body
        if isinstance(n, ast.AsyncFunctionDef)
        and n.name in {"check_session_schedule_compliance", "cleanup_stale_data"}
    ]
    namespace = {
        "database": SimpleNamespace(db=db),
        "DatabaseKeys": SimpleNamespace(
            ACTIVE_SESSIONS_INDEX="index",
            ACTIVE_USER_SESSION_PREFIX="session:",
            active_user_session_key=lambda mac: "session:" + mac,
        ),
        "logger": logging.getLogger(__name__),
    }
    exec(  # noqa: S102
        compile(ast.Module(body=nodes, type_ignores=[]), str(SOURCE), "exec"), namespace
    )
    return SimpleNamespace(**namespace)


def test_idle_does_not_import_authentication_graph(monkeypatch):
    for name in (
        "api.auth.models",
        "api.auth.user_context",
        "api.scheduling.schedule_validator",
    ):
        monkeypatch.setitem(sys.modules, name, None)
    db = SimpleNamespace(
        smembers=AsyncMock(return_value=[]), keys=AsyncMock(return_value=[])
    )
    obj = checker(db)
    asyncio.run(obj.check_session_schedule_compliance())
    asyncio.run(obj.cleanup_stale_data())
    db.smembers.assert_awaited_once_with("index")
    db.keys.assert_awaited_once_with("session:*")


@pytest.mark.parametrize(
    "reason", ["expired", "heartbeat", "missing_policy", "schedule", "allowed"]
)
def test_active_sessions_keep_timeout_policy_and_isolation_checks(monkeypatch, reason):
    session = SimpleNamespace(
        is_expired=reason == "expired",
        heartbeat_expired=reason == "heartbeat",
        session_id="test",
        username="user",
        device_mac="mac",
    )
    policy = SimpleNamespace(
        session_mode="per_user_with_schedule",
        schedule={},
        calendar_restrictions={},
        unauthorized_action="isolate",
    )
    auth = SimpleNamespace(
        terminate_session=AsyncMock(),
        _handle_unauthorized_access=AsyncMock(),
        _get_user_session_policy=AsyncMock(
            return_value=None if reason == "missing_policy" else policy
        ),
    )
    imports = {
        "api.auth.models": {"ActiveUserSession": lambda **_: session},
        "api.auth.user_context": {"user_context_authenticator": auth},
        "api.scheduling.schedule_validator": {
            "ScheduleValidator": SimpleNamespace(
                is_access_allowed=Mock(return_value=(reason != "schedule", "test"))
            )
        },
    }
    for name, fields in imports.items():
        module = ModuleType(name)
        module.__dict__.update(fields)
        monkeypatch.setitem(sys.modules, name, module)
    db = SimpleNamespace(
        smembers=AsyncMock(return_value=["mac"]),
        get=AsyncMock(return_value={"test": True}),
    )
    asyncio.run(checker(db).check_session_schedule_compliance())
    assert auth.terminate_session.await_count == (reason != "allowed")
    assert auth._handle_unauthorized_access.await_count == (reason == "schedule")
    if reason == "schedule":
        auth._handle_unauthorized_access.assert_awaited_once_with("mac", "isolate")


def test_stale_inactive_session_still_expires(monkeypatch):
    module = ModuleType("api.auth.models")
    module.ActiveUserSession = lambda **_: SimpleNamespace(
        is_active=False, device_mac="mac", session_id="test"
    )
    monkeypatch.setitem(sys.modules, "api.auth.models", module)
    db = SimpleNamespace(
        keys=AsyncMock(return_value=["session:mac"]),
        get=AsyncMock(return_value={"test": True}),
        srem=AsyncMock(),
        expire=AsyncMock(),
    )
    asyncio.run(checker(db).cleanup_stale_data())
    db.srem.assert_awaited_once_with("index", "mac")
    db.expire.assert_awaited_once_with("session:mac", 86400)
