from ipaddress import IPv4Address
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.admin.pwa import pwa_router
from api.admin.routes import devices, voice
from api.admin.voice import (
    api_listener_status,
    assistant_session,
    dispatcher,
    household_status,
)
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.panel_guide import answer
from api.admin.voice.status_reads import read_status
from api.auth.dependencies import get_current_user_from_request
from api.auth.models import User
from api.core import database
from api.onboarding import hosting


@pytest.mark.parametrize("account_read", ["available", "failed", "short_batch"])
@pytest.mark.parametrize(
    "listener", [{"listening_port": 8445}, {"listening_port": None}, None]
)
async def test_household_status_keeps_address_and_never_issues_invites(
    monkeypatch, account_read, listener
):
    db = SimpleNamespace(
        scan_primary=AsyncMock(
            return_value=(0, ["member-key", "admin-key", "disabled-key"])
        ),
        mget_primary=AsyncMock(
            return_value=[
                {"uuid": "member-id", "is_active": True, "roles": ["user"]},
                {"uuid": "admin-id", "is_active": True, "roles": [], "is_admin": True},
                {"uuid": "disabled-id", "is_active": False, "roles": ["user"]},
            ]
        ),
    )
    if account_read == "failed":
        db.scan_primary.side_effect = RuntimeError("private error")
    elif account_read == "short_batch":
        db.mget_primary.return_value = []
    monkeypatch.setattr(
        household_status, "observe_household_listener", AsyncMock(return_value=listener)
    )
    monkeypatch.setattr(database, "get_db", lambda: db)
    monkeypatch.setattr(
        hosting, "onboarding_https_url", lambda path: "https://portal.example.test/"
    )
    result = await read_status("get_household_status", "en")
    assert result.details["configured_portal_url"] == "https://portal.example.test/"
    assert result.details["configured_sign_in_url"] == hosting.household_sign_in_url()
    assert result.details["configured_sign_in_url"] in result.message
    assert result.details.get("active_member_accounts") == (
        1 if account_read == "available" else None
    )
    expected_port = listener.get("listening_port") if listener is not None else None
    assert result.details["listening_port"] == expected_port
    assert result.details["listener_status"] == (
        "listening"
        if expected_port
        else "not_observed" if listener is not None else "unavailable"
    )
    assert "Users panel" in result.message
    for private in ("member-id", "admin-id", "disabled-id", "private error"):
        assert private not in result.model_dump_json()


async def test_household_observation_requires_an_owned_running_socket(monkeypatch):
    monkeypatch.setattr(api_listener_status, "browser_api_port", lambda: 8445)
    monkeypatch.setattr(api_listener_status, "running_browser_api_port", lambda: 8446)
    sockets = {8445: {"127.0.0.1"}}
    monkeypatch.setattr(api_listener_status, "process_tcp_listeners", lambda: sockets)
    assert (await api_listener_status.observe_household_listener())[
        "listening_port"
    ] is None
    sockets[8446] = {"::"}
    assert (await api_listener_status.observe_household_listener())[
        "listening_port"
    ] == 8446


@pytest.mark.parametrize(
    "prompt", ["Czy portal domowników działa?", "Is the household portal up?"]
)
def test_short_household_portal_status_questions(prompt):
    assert quick_plan_request(prompt, "admin").operation == "get_household_status"


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Pokaż wszystkich użytkowników", "list_users"),
        ("List all users", "list_users"),
        ("Pokaż domowników", "list_household_members"),
        ("Kto ma konto domownika?", "list_household_members"),
        ("Ile mamy kont domowników?", "list_household_members"),
        ("How many member accounts do we have?", "list_household_members"),
        ("Who are our household members?", "list_household_members"),
        ("Ile mamy aktywnych kont domowników?", "get_household_status"),
        ("How many active member accounts are there?", "get_household_status"),
    ],
)
def test_distinguishes_account_directory_intents(prompt, operation):
    assert quick_plan_request(prompt, "admin").operation == operation


@pytest.mark.parametrize(
    ("prompt", "language"),
    [
        ("Gdzie zaloguje się domownik?", "pl"),
        ("Where does a household member sign in?", "en"),
    ],
)
def test_member_sign_in_link_redirects_only_for_an_administrator(
    monkeypatch, prompt, language
):
    from api.infrastructure.logging.audit_logger import audit_logger

    app = FastAPI()
    app.include_router(pwa_router)
    user = User(
        username="parent",
        full_name="Parent",
        email="parent@example.test",
        hashed_password="unused",
        roles=["admin"],
    )
    app.dependency_overrides[get_current_user_from_request] = lambda: user
    monkeypatch.setattr(audit_logger, "log_authorization_failure", AsyncMock())
    monkeypatch.setattr(hosting, "router_hostname", lambda: "router.example.test")
    monkeypatch.setattr(
        hosting,
        "_get_system_value",
        lambda name, default: "9445" if name == "BROWSER_API_PORT" else default,
    )
    assert (
        quick_plan_request("Check account status for Ania", "admin").operation
        == "get_account_status"
    )
    path = answer(prompt, language)["details"]["navigation"]["path"]
    with TestClient(app, follow_redirects=False) as client:
        response = client.get(path)
        assert response.status_code == 302
        assert (
            response.headers["location"]
            == "https://router.example.test:9445/auth/member-login"
        )
        response = client.get(
            "/admin/onboarding-page", params={"view": "https://example.test/"}
        )
        assert (
            response.headers["location"]
            == "https://onboarding.router.example.test:9445/"
        )
        user = user.model_copy(update={"roles": ["user"]})
        assert client.get(path).status_code == 403


@pytest.mark.parametrize(
    ("language", "questions", "rename_question"),
    [
        (
            "pl",
            (
                "Jaki mam adres IP?",
                "Jaki jest adres WAN?",
                "Czy portal domowników działa?",
                "Gdzie zaloguje się domownik?",
            ),
            "Czy możesz zmienić nazwę urządzenia Laptop na «Home Laptop»?",
        ),
        (
            "en",
            (
                "What is my IP address?",
                "What is the WAN address?",
                "Is the household portal up?",
                "Where does a member sign in?",
            ),
            "Could you please rename device Laptop to «Home Laptop»?",
        ),
    ],
)
def test_admin_http_conversation_reads_and_confirms_a_device_change(
    monkeypatch, language, questions, rename_question
):
    from api.infrastructure.logging.audit_logger import audit_logger

    user = User(
        username="parent",
        full_name="Parent",
        email="parent@example.test",
        hashed_password="unused",
        roles=["admin"],
        is_active=True,
    )
    caller = user
    app = FastAPI()
    app.include_router(voice.voice_router, prefix="/admin/api")
    app.dependency_overrides[voice.get_current_user_from_request] = lambda: caller
    generation = "original-login"

    @app.middleware("http")
    async def verified_claims(request, call_next):
        request.state.verified_passkey_claims = {
            "username": caller.username,
            "type": "access",
            "sid": "fixture-session",
            "auth_proof_id": generation,
            "jti": str(uuid4()),
        }
        return await call_next(request)

    monkeypatch.setattr(audit_logger, "log_authorization_failure", AsyncMock())
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: False)
    fresh_proof = AsyncMock(return_value=False)
    rename = AsyncMock(return_value={"success": True, "message": "Renamed"})
    monkeypatch.setattr(voice, "has_fresh_proof", fresh_proof)
    monkeypatch.setattr(devices, "update_device_name", rename)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    device = {
        "id": "laptop",
        "name": "Laptop",
        "ip": "192.0.2.9",
        "mac": "02:00:00:00:00:09",
    }
    monkeypatch.setattr(
        assistant_session,
        "load_inventory",
        AsyncMock(return_value=Inventory(devices=[device])),
    )
    monkeypatch.setattr(assistant_session, "complete_read_inventory", AsyncMock())
    monkeypatch.setattr(
        dispatcher,
        "_read_local_wan_ipv4s",
        lambda: ("wan-test", [IPv4Address("198.51.100.27")]),
    )
    monkeypatch.setattr(
        household_status,
        "observe_household_listener",
        AsyncMock(return_value={"listening_port": 8445}),
    )
    monkeypatch.setattr(
        database,
        "get_db",
        lambda: SimpleNamespace(
            scan_primary=AsyncMock(return_value=(0, [])), mget_primary=AsyncMock()
        ),
    )
    account_records = [
        {"username": "member", "roles": ["user"], "email": "private@example.test"},
        {"username": "paused", "roles": ["user"], "is_active": False},
        {"username": "admin", "roles": ["admin"]},
        {"username": "legacy", "is_admin": True},
        {"username": "older", "role": "admin"},
    ]
    account_keys = [f"users:{row['username']}" for row in account_records]
    account_scan = AsyncMock(return_value=(0, account_keys))
    account_fetch = AsyncMock(return_value=account_records)
    monkeypatch.setattr(
        database,
        "db",
        SimpleNamespace(
            scan_primary=account_scan,
            mget_primary=account_fetch,
        ),
    )
    token = "test-csrf-token-" + "a" * 16
    headers = {"X-CSRF-Token": token}
    identifier = str(uuid4())
    plan_path = "/admin/api/voice/assistant/plan"
    confirmation_path = "/admin/api/voice/assistant/confirm"
    roster = {
        "prompt": "Pokaż użytkowników" if language == "pl" else "List users",
        "conversation_id": identifier,
    }
    members = {
        **roster,
        "prompt": "Pokaż domowników" if language == "pl" else "List household members",
    }
    with TestClient(app, client=("192.0.2.9", 50000)) as client:
        assert client.post(plan_path, json=roster).status_code == 403
        account_scan.assert_not_awaited()
        client.cookies.set("__Host-csrf_token", token)
        responses = [
            client.post(
                plan_path,
                headers=headers,
                json={"prompt": prompt, "conversation_id": identifier},
            )
            for prompt in questions
        ]
        directory = client.post(plan_path, headers=headers, json=roster)
        assert directory.status_code == 200 and directory.json()["success"]
        rows = directory.json()["details"]["results"][0]["data"]
        assert [row["username"] for row in rows] == [
            "member",
            "paused",
            "admin",
            "legacy",
            "older",
        ]
        directory = client.post(plan_path, headers=headers, json=members)
        assert directory.status_code == 200 and directory.json()["success"]
        assert not directory.json().get("requires_confirmation")
        rows = directory.json()["details"]["results"][0]["data"]
        assert [(row["username"], row["disabled"]) for row in rows] == [
            ("member", False),
            ("paused", True),
        ]
        assert "private@example.test" not in directory.text

        account_records[1]["is_active"] = True
        fresh = client.post(plan_path, headers=headers, json=members).json()
        assert fresh["details"]["results"][0]["data"][1]["disabled"] is False
        account_fetch.return_value = account_records[:-1]
        unavailable = client.post(plan_path, headers=headers, json=members).json()
        assert unavailable["success"] is False
        assert "data" not in unavailable["details"]["results"][0]
        prepared = client.post(
            plan_path,
            headers=headers,
            json={"prompt": rename_question, "conversation_id": identifier},
        )
        assert prepared.status_code == 200
        assert prepared.json()["requires_confirmation"]
        rename.assert_not_awaited()

        payload = {
            "conversation_id": identifier,
            "confirmation_token": prepared.json()["confirmation_token"],
        }
        assert (
            client.post(confirmation_path, headers=headers, json=payload).status_code
            == 403
        )
        fresh_proof.return_value = True
        generation = "another-login"
        assert (
            client.post(confirmation_path, headers=headers, json=payload).status_code
            == 409
        )
        assert (
            client.post(
                "/admin/api/voice/assistant/cancel", headers=headers, json=payload
            ).status_code
            == 200
        )
        rename.assert_not_awaited()
        generation = "original-login"
        caller = user.model_copy(update={"username": "other-admin"})
        assert (
            client.post(confirmation_path, headers=headers, json=payload).status_code
            == 409
        )
        assert (
            client.post(
                "/admin/api/voice/assistant/cancel", headers=headers, json=payload
            ).status_code
            == 200
        )
        caller = user.model_copy(update={"username": "member", "roles": ["user"]})
        assert client.post(plan_path, headers=headers, json=roster).status_code == 403
        assert client.post(plan_path, headers=headers, json=members).status_code == 403
        assert account_scan.await_count == 4
        assert (
            client.post(
                plan_path,
                headers=headers,
                json={"prompt": questions[1], "conversation_id": identifier},
            ).status_code
            == 403
        )
        caller = user
        wrong_conversation = {**payload, "conversation_id": str(uuid4())}
        assert (
            client.post(
                confirmation_path, headers=headers, json=wrong_conversation
            ).status_code
            == 409
        )
        rename.assert_not_awaited()
        confirmed = client.post(confirmation_path, headers=headers, json=payload)
        assert confirmed.status_code == 200 and confirmed.json()["success"]
        replay = client.post(confirmation_path, headers=headers, json=payload)
        assert replay.status_code == 200 and replay.json()["success"]
        rename.assert_awaited_once_with(
            device_id="laptop", name="Home Laptop", current_user=user
        )
    assert [response.status_code for response in responses] == [200, 200, 200, 200]
    own, wan, portal, sign_in = [response.json() for response in responses]
    assert "192.0.2.9" in own["message"]
    assert wan["details"]["results"][0]["data"]["wan_ip"] == "198.51.100.27"
    assert "192.0.2.9" not in wan["message"]
    assert portal["details"]["results"][0]["data"]["listener_status"] == "listening"
    assert portal["details"]["results"][0]["data"]["active_member_accounts"] == 0
    assert (
        sign_in["details"]["navigation"]["path"] == "/admin/onboarding-page?view=signin"
    )
    assert all(
        not result.get("requires_confirmation")
        for result in (own, wan, portal, sign_in)
    )
