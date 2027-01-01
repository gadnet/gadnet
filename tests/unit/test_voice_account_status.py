import importlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, call
from uuid import uuid4

import pytest
from starlette.requests import Request

from api.admin.voice import account_status, assistant_session
from api.admin.voice.assistant_models import REQUEST_ACCOUNT
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.help_catalog import READ_EXAMPLES
from api.admin.voice.status_reads import read_status
from api.auth import guardian
from api.auth.credentials import credential_manager
from api.auth.models import User
from api.auth.roles import store as role_registry
from api.auth.roles.models import RoleDefaults
from api.auth.roles.store import role_store
from api.auth.services import member_enrolment
from api.auth.session import session_manager
from api.auth.user_context import user_context_authenticator
from api.browser import block_stats, devtools
from api.browser import store as browser_store
from api.core import database
from api.core.database_keys import DatabaseKeys


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_browser_devtools_permission_reads_changes_and_reports_outages(
    monkeypatch, language
):
    account = AsyncMock(return_value={"username": "ola"})
    records = AsyncMock(side_effect=[[None], [True], OSError("private storage detail")])
    monkeypatch.setattr(account_status, "_read_account", account)
    monkeypatch.setattr(devtools, "db", SimpleNamespace(mget_confirmed_records=records))

    off = await account_status.account_browser_devtools_snapshot("ola", language)
    on = await account_status.account_browser_devtools_snapshot("ola", language)
    failed = await account_status.account_browser_devtools_snapshot("ola", language)
    account.return_value = None
    absent = await account_status.account_browser_devtools_snapshot("ola", language)

    assert off.success and off.details == {"enabled": False}
    assert on.success and on.details == {"enabled": True}
    assert not failed.success and failed.details == {}
    assert not absent.success and absent.details == {}
    assert "private storage detail" not in failed.message
    assert records.await_args_list == [call([f"{devtools.PREFIX}ola"])] * 3


async def test_identity_and_history_bind_to_the_current_admin_for_both_languages(
    monkeypatch,
):
    from api.admin.routes import voice
    from api.admin.voice import history

    def account(username, roles):
        return User(
            username=username,
            full_name="Private name",
            email="private@example.test",
            hashed_password="private-hash",
            roles=roles,
        )

    alice = account("admin-one", ["admin"])
    bob = account("admin-two", ["admin", "operator"])
    stamp = datetime.now(UTC).timestamp()
    entries = {
        "voice_history:admin-one": [
            {"created_at": stamp - 10, "prompt": "private prompt"}
        ],
        "voice_history:admin-two": [
            {"created_at": stamp - 5, "speech_text": "private reply"},
            {"created_at": stamp - 20},
            {"created_at": stamp - history.HISTORY_TTL - 60},
            {"created_at": stamp + 1000},
        ],
    }
    read = AsyncMock(side_effect=lambda keys: [entries.get(key) for key in keys])
    store = history.VoiceHistoryStore(SimpleNamespace(mget_confirmed_records=read))
    monkeypatch.setattr(history, "voice_history", store)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: False)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    config_language = "pl"
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: config_language)
    load = AsyncMock(
        side_effect=AssertionError("own reads must not load other accounts")
    )
    monkeypatch.setattr(assistant_session, "load_inventory", load)
    conversation = uuid4()

    for language_index, user, count in ((0, alice, 1), (1, bob, 2)):
        config_language = ("pl", "en")[language_index]
        request = Request(
            {
                "type": "http",
                "headers": [],
                "state": {
                    "user_obj": user,
                    "user": {
                        "sub": user.username,
                        "type": "access",
                        "sid": f"verified-{user.username}",
                        "auth_proof_id": "first",
                        "auth_method": "webauthn",
                        "2fa_verified": True,
                    },
                },
            }
        )
        for operation in ("get_current_admin_identity", "get_my_voice_history_summary"):
            prompt = READ_EXAMPLES[operation][language_index]
            command = quick_plan_request(prompt, user.username)
            assert command is not None and command.operation == operation
            result = await voice.plan_assistant_action(
                voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
                request,
                user,
            )
            assert result["success"] and not result.get("requires_confirmation")
            data = result["details"]["results"][0]["data"]
            if operation == "get_current_admin_identity":
                assert data["username"] == user.username and data["roles"] == user.roles
                assert data["method"] == "passkey"
            else:
                assert data["interaction_count"] == count and data["latest_created_at"]
            assert "private" not in repr(result)

    assert read.await_args_list == [
        call(["voice_history:admin-one"]),
        call(["voice_history:admin-two"]),
    ]
    load.assert_not_awaited()

    non_admin = account("user-one", ["user"])
    assert not (
        await account_status.own_assistant_history_snapshot(non_admin, "en")
    ).success
    assert read.await_count == 2
    read.side_effect = OSError("private failure")
    assert not (
        await account_status.own_assistant_history_snapshot(alice, "pl")
    ).success


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Pokaż wynik ostatniej kontroli sesji portalu", "get_session_check_status"),
        ("Kiedy ostatnio sprawdzono sesje portalu?", "get_session_check_status"),
        ("When was the last portal session check?", "get_session_check_status"),
        ("Show scheduled portal session checker status", "get_session_check_status"),
        ("Ile jest aktywnych sesji?", "get_sessions_status"),
    ],
)
def test_scheduled_session_check_has_a_separate_read_intent(prompt, operation):
    assert quick_plan_request(prompt, "admin").operation == operation


async def test_session_check_updates_and_keeps_previous_success(monkeypatch, tmp_path):
    path = tmp_path / "session-checker.status"
    monkeypatch.setattr(account_status, "_SESSION_CHECK_STATUS_PATH", path)
    now = int(datetime.now(UTC).timestamp())
    operation = "get_session_check_status"
    path.write_text(f"1 {now} completed broker {now}\n")
    current = await read_status(operation, "pl")
    assert current.success and current.details["method"] == "broker"
    assert current.details["outcome"] == "completed"
    assert not current.details["older_than_expected"]

    path.write_text(f"1 {now - 190} failed cli {now - 250}\n")
    older = await read_status(operation, "en")
    assert older.success and older.details["method"] == "cli"
    assert older.details["outcome"] == "failed"
    assert older.details["older_than_expected"] and older.details["age_seconds"] >= 190
    expected = datetime.fromtimestamp(now - 250, UTC).isoformat()
    assert older.details["last_success_at"] == expected
    assert "last recorded success" in older.message
    assert str(path) not in older.model_dump_json()


@pytest.mark.parametrize(
    "content",
    [
        None,
        "1 1764000000 completed alice 1764000000\n",
        "1 999999999999 completed cli 0\n",
    ],
)
async def test_unavailable_session_check_does_not_infer_completion(
    monkeypatch, tmp_path, content
):
    path = tmp_path / "session-checker.status"
    if content is not None:
        path.write_text(content)
    monkeypatch.setattr(account_status, "_SESSION_CHECK_STATUS_PATH", path)
    result = await read_status("get_session_check_status", "en")
    assert not result.success and not result.details
    assert "unavailable" in result.message and "alice" not in result.model_dump_json()


@pytest.mark.asyncio
async def test_account_browser_pairing_reports_recent_contacts_and_unavailable_data(
    monkeypatch,
):
    now = datetime.now(UTC)
    recent = now - timedelta(seconds=20)
    account = AsyncMock(return_value={"username": "ola", "uuid": "uuid-ola"})
    contacts = AsyncMock(
        side_effect=[[recent, now - timedelta(hours=1), None], [], ConnectionError()]
    )
    monkeypatch.setattr(account_status, "_read_account", account)
    monkeypatch.setattr(browser_store, "indexed_browser_contacts", contacts)
    monkeypatch.setattr(browser_store, "browser_address_max_age_seconds", lambda: 180)

    result = await account_status.account_browser_pairing_snapshot("ola", "en")
    assert result.success
    assert result.details == {
        "account_active": True,
        "paired_browsers": 3,
        "seen_recently": 1,
        "recent_window_seconds": 180,
        "last_contact_at": recent.isoformat(),
    }
    zero = await account_status.account_browser_pairing_snapshot("ola", "pl")
    assert zero.success and zero.details["paired_browsers"] == 0
    unavailable = await account_status.account_browser_pairing_snapshot("ola", "pl")
    assert not unavailable.success and not unavailable.details
    account.return_value = {"username": "ola", "uuid": "uuid-ola", "is_active": False}
    disabled = await account_status.account_browser_pairing_snapshot("ola", "pl")
    assert disabled.details == {"account_active": False}
    assert contacts.await_args_list == [call("ola", "uuid-ola")] * 3


@pytest.mark.asyncio
async def test_account_guardian_domain_distinguishes_match_miss_and_failure(
    monkeypatch,
):
    expiry = datetime(2026, 12, 3, 10, 15, tzinfo=UTC)
    account = AsyncMock(return_value={"username": "ola"})
    grant = AsyncMock(side_effect=[("example.com", expiry), None, ConnectionError()])
    monkeypatch.setattr(account_status, "_read_account", account)
    monkeypatch.setattr(guardian, "active_domain_grant", grant)

    hit = await account_status.account_guardian_domain_snapshot(
        "ola", "en", target="WWW.EXAMPLE.COM."
    )
    assert hit.success
    assert hit.details == {
        "active": True,
        "domain": "www.example.com",
        "matched_domain": "example.com",
        "expires_at": expiry.isoformat(),
    }
    assert "DNS enforcement depends on the client address" in hit.message
    miss = await account_status.account_guardian_domain_snapshot(
        "ola", "pl", target="youtu.be"
    )
    assert miss.success and miss.details == {"active": False, "domain": "youtu.be"}
    unavailable = await account_status.account_guardian_domain_snapshot(
        "ola", "pl", target="youtu.be"
    )
    assert not unavailable.success and not unavailable.details
    invalid = await account_status.account_guardian_domain_snapshot(
        "ola", "pl", target="*.com"
    )
    assert not invalid.success
    assert account.await_count == 3
    assert grant.await_args_list == [
        call("ola", "www.example.com"),
        call("ola", "youtu.be"),
        call("ola", "youtu.be"),
    ]


@pytest.mark.asyncio
async def test_account_guardian_status_reports_partial_reads_and_expiry(monkeypatch):
    expiry = datetime(2026, 12, 3, 10, 15, tzinfo=UTC)
    read_account = AsyncMock(return_value={"username": "ola"})
    pending = AsyncMock(side_effect=[3, ConnectionError(), ConnectionError()])
    grants = AsyncMock(side_effect=[(2, 1, expiry), (0, 0, None), ConnectionError()])
    monkeypatch.setattr(account_status, "_read_account", read_account)
    monkeypatch.setattr(guardian, "pending_request_count", pending)
    monkeypatch.setattr(guardian, "active_grant_counts", grants)

    complete = await account_status.account_guardian_snapshot("ola", "en")
    assert complete.success
    assert complete.details == {
        "pending_requests": 3,
        "domain_grants": 2,
        "browser_entry_grants": 1,
        "next_expiry": expiry.isoformat(),
    }
    assert "Next expiry — 2026-12-03 10:15:00 UTC" in complete.message
    partial = await account_status.account_guardian_snapshot("ola", "pl")
    assert partial.success
    assert partial.details == {"domain_grants": 0, "browser_entry_grants": 0}
    assert "Oczekujące prośby o odblokowanie — brak odczytu" in partial.message
    both_unavailable = await account_status.account_guardian_snapshot("ola", "pl")
    assert not both_unavailable.success
    read_account.return_value = None
    missing = await account_status.account_guardian_snapshot("ola", "pl")
    assert not missing.success
    assert pending.await_args_list == [call("ola")] * 3
    assert grants.await_args_list == [call("ola")] * 3


@pytest.mark.asyncio
async def test_account_browser_blocks_distinguishes_empty_unavailable_and_removed(
    monkeypatch,
):
    account = AsyncMock(return_value={"username": "ola"})
    counts = AsyncMock(
        side_effect=[(2, {"keyword": 3, "allow_only": 2}), (1, {}), ConnectionError()]
    )
    monkeypatch.setattr(account_status, "_read_account", account)
    monkeypatch.setattr(block_stats, "counts_by_kind", counts)

    result = await account_status.account_browser_blocks_snapshot("ola", "en", days=7)
    assert result.success
    assert result.details == {
        "calendar_days": 2,
        "total": 5,
        "by_kind": {"keyword": 3, "allow_only": 2},
    }
    assert "last 2 calendar days" in result.message
    assert "keywords — 3" in result.message

    empty = await account_status.account_browser_blocks_snapshot("ola", "pl", days=1)
    assert empty.success and empty.details["total"] == 0
    assert "zgłoszone" in empty.message
    outage = await account_status.account_browser_blocks_snapshot("ola", "pl", days=7)
    assert not outage.success and not outage.details
    account.return_value = None
    absent = await account_status.account_browser_blocks_snapshot("ola", "pl", days=7)
    assert not absent.success and not absent.details
    assert counts.await_args_list == [call("ola", 7), call("ola", 1), call("ola", 7)]


@pytest.mark.asyncio
@pytest.mark.parametrize("language", ["en", "pl"])
async def test_account_browser_defaults_merge_current_roles(monkeypatch, language):
    read_account = AsyncMock(
        return_value={"policy_roles": ["role-a", "missing", "role-b"]}
    )
    read_roles = AsyncMock(
        side_effect=[
            [
                SimpleNamespace(
                    defaults=RoleDefaults(browser_mode="guard", guardian_ask=False)
                ),
                None,
                SimpleNamespace(
                    defaults=RoleDefaults(
                        browser_mode="browser", browser_only_default=True
                    )
                ),
            ],
            [
                SimpleNamespace(
                    defaults=RoleDefaults(browser_mode="guard", guardian_ask=False)
                )
            ],
            ConnectionError("read failed"),
        ]
    )
    monkeypatch.setattr(account_status, "_read_account", read_account)
    monkeypatch.setattr(role_store, "get_roles_confirmed", read_roles)

    merged = await account_status.account_browser_defaults_snapshot("ola", language)
    assert merged.success
    assert merged.details["browser_mode"] == "browser"
    assert merged.details["browser_only_default"] is True
    assert merged.details["guardian_ask"] is True
    assert "session_policy" not in merged.details
    assert (
        "newly authorised devices" if language == "en" else "nowo autoryzowanych"
    ) in merged.message

    read_account.return_value = {"policy_roles": ["role-a"]}
    updated = await account_status.account_browser_defaults_snapshot("ola", language)
    assert updated.details["browser_mode"] == "guard"
    assert updated.details["browser_only_default"] is False
    assert updated.details["guardian_ask"] is False

    unavailable = await account_status.account_browser_defaults_snapshot(
        "ola", language
    )
    assert not unavailable.success
    assert unavailable.details == {}
    assert read_roles.await_args_list == [
        call(["role-a", "missing", "role-b"]),
        call(["role-a"]),
        call(["role-a"]),
    ]


@pytest.mark.parametrize(
    ("case", "method", "certificate"),
    [
        ("passkey", "passkey", None),
        ("mtls", "client_certificate", True),
        ("bound_session", "certificate_session", False),
        ("jwt_passkey", "passkey", None),
        ("jwt_certificate", "certificate_session", None),
        ("header_only", None, None),
        ("other_identity", None, None),
        ("other_binding", None, None),
        ("no_session_id", None, None),
        ("household_scope", None, None),
        ("household_listener", None, None),
        ("dev_mock", None, None),
    ],
)
async def test_current_admin_auth_projects_only_verified_request_state(
    case, method, certificate
):
    request = Request(
        {
            "type": "http",
            "headers": [
                (b"x-client-cert", b"private fake certificate"),
                (b"authorization", b"Bearer private-fake-token"),
            ],
        }
    )
    request.state.user_obj = SimpleNamespace(
        username="private-admin", roles=["admin"], is_active=True
    )
    if case != "header_only":
        request.state.user = {
            "sub": "private-other" if case == "other_identity" else "private-admin",
            "auth_method": "certificate",
            "cert_serial": "private-serial",
        }
    if case in {
        "passkey",
        "mtls",
        "bound_session",
        "other_identity",
        "other_binding",
        "dev_mock",
    }:
        request.state.cert_verified = True
        if case != "dev_mock":
            request.state.cert_username = "private-admin"
        if case in {"passkey", "other_identity"}:
            request.state.webauthn_admin = True
            request.state.auth_method = "webauthn"
        elif case != "dev_mock":
            request.state.cert_binding = SimpleNamespace(
                username=(
                    "private-other" if case == "other_binding" else "private-admin"
                ),
                two_fa_verified=True,
            )
            request.state.tls_cert_verified = case != "bound_session"
    if case in {
        "jwt_passkey",
        "jwt_certificate",
        "no_session_id",
        "household_scope",
        "household_listener",
    }:
        request.state.user.update(
            auth_method="certificate_pin" if case == "jwt_certificate" else "webauthn",
            type="access",
            sid="" if case == "no_session_id" else "private-session",
            certificate_serial="private-serial",
        )
        request.state.user["2fa_verified"] = True
        if case == "household_scope":
            request.state.user["session_scope"] = "household"
        if case == "household_listener":
            request.state.household_listener = True

    answer = await read_status("get_current_admin_auth", "en", request=request)

    assert answer.success is (method is not None)
    assert answer.details == (
        {"method": method, "client_certificate_verified": certificate} if method else {}
    )
    assert "private" not in answer.model_dump_json()


@pytest.mark.parametrize(
    ("account_active", "roles", "counts", "expected"),
    [
        (True, ["user"], (1, 0), {"is_active": True, "has_enabled_passkey": False}),
        (True, ["user"], (1, 1), {"is_active": True, "has_enabled_passkey": True}),
        (True, ["user"], RuntimeError("private error"), {"is_active": True}),
        (False, ["user"], (1, 1), {"is_active": False}),
        (True, ["admin"], (1, 1), {"is_active": True}),
        ("yes", ["user"], (1, 1), {}),
    ],
)
async def test_named_account_reads_current_identity_and_limits_passkey_data(
    monkeypatch, account_active, roles, counts, expected
):
    record = {
        "uuid": "private-id",
        "username": "ola",
        "full_name": "Ola Nowak",
        "is_active": account_active,
        "roles": roles,
        "email": "private email",
    }
    reads = AsyncMock(side_effect=[["private-id"], ["private-id", record]])
    monkeypatch.setattr(
        database, "get_db", lambda: SimpleNamespace(mget_confirmed_records=reads)
    )
    count = (
        AsyncMock(side_effect=counts)
        if isinstance(counts, Exception)
        else AsyncMock(return_value=counts)
    )
    monkeypatch.setattr(credential_manager, "count_registered_passkeys", count)

    result = await account_status.named_account_snapshot("ola", "pl")

    assert result.success == bool(expected)
    assert result.details == expected
    assert "private" not in result.model_dump_json()
    assert reads.await_args_list == [
        call(["username_index:ola"]),
        call(["username_index:ola", "users:private-id"]),
    ]
    if account_active is True and roles == ["user"]:
        count.assert_awaited_once_with("ola", "private-id")
    else:
        count.assert_not_awaited()


async def test_named_account_declines_replaced_index(monkeypatch):
    record = {"uuid": "old-id", "username": "ola", "is_active": True}
    reads = AsyncMock(side_effect=[["old-id"], ["new-id", record]])
    monkeypatch.setattr(
        database, "get_db", lambda: SimpleNamespace(mget_confirmed_records=reads)
    )
    result = await account_status.named_account_snapshot("ola", "en")
    assert not result.success and result.details == {}


@pytest.mark.parametrize("role_read", ["current", "unavailable", "mismatched"])
async def test_named_account_roles_read_saved_assignments_and_confirm_definitions(
    monkeypatch, role_read
):
    row = {
        "uuid": "private-id",
        "username": "ola",
        "roles": ["viewer"],
        "policy_roles": [" family ", "retired", "family"],
        "email": "private email",
        "is_active": False,
    }
    db = SimpleNamespace(
        mget_confirmed_records=AsyncMock(
            side_effect=[["private-id"], ["private-id", row]]
        )
    )
    monkeypatch.setattr(database, "get_db", lambda: db)
    role_row = {
        "slug": "family",
        "name": "Domownicy",
        "description": "private description",
    }
    if role_read == "mismatched":
        role_row["slug"] = "elsewhere"
    definitions = AsyncMock(return_value=[role_row, None])
    if role_read == "unavailable":
        definitions.side_effect = RuntimeError("private storage failure")
    monkeypatch.setattr(
        role_registry, "db", SimpleNamespace(mget_confirmed_records=definitions)
    )

    result = await account_status.account_roles_snapshot("ola", "pl")
    assert result.success
    expected = {"access_roles": ["viewer"], "is_active": False}
    if role_read == "current":
        expected.update(policy_roles=["Domownicy"], missing_policy_roles=["retired"])
        assert "aktualnej definicji" in result.message
    else:
        assert "Role polityk domowych są niedostępne" in result.message
    assert result.details == expected and "private" not in result.model_dump_json()
    definitions.assert_awaited_once_with(
        [DatabaseKeys.role_key("family"), DatabaseKeys.role_key("retired")]
    )


@pytest.mark.parametrize("prompt", ["Jaką mam rolę?", "What’s my role?"])
def test_own_role_question_targets_the_authenticated_account(prompt):
    cmd = assistant_session.direct_request(prompt, "viewer-example", None)
    assert (cmd.operation, cmd.target) == ("get_account_roles", REQUEST_ACCOUNT)


async def test_own_role_plan_reads_current_account_without_loading_users(monkeypatch):
    row = {"uuid": "own-id", "username": "current-admin", "roles": ["admin"]}
    read = AsyncMock(side_effect=[["own-id"], ["own-id", row]])
    monkeypatch.setattr(
        database, "get_db", lambda: SimpleNamespace(mget_confirmed_records=read)
    )
    from api.admin.routes import users

    inventory = AsyncMock()
    monkeypatch.setattr(users, "_fetch_all_users_batch", inventory)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())

    result = await assistant_session.plan(
        None,
        "Jaką mam rolę?",
        "own-roles",
        None,
        SimpleNamespace(username="current-admin"),
        "pl",
    )
    assert result["success"]
    assert result["details"]["results"][0]["data"]["access_roles"] == ["admin"]
    assert read.await_count == 2
    inventory.assert_not_awaited()


@pytest.mark.parametrize(
    ("reader", "pl", "en", "kwargs"),
    [
        (
            "account_sessions_snapshot",
            "Ile mam sesji?",
            "How many sessions do I have?",
            {},
        ),
        (
            "account_browser_devtools_snapshot",
            "Czy mam włączone narzędzia deweloperskie?",
            "Are browser developer tools enabled for me?",
            {},
        ),
        (
            "named_account_snapshot",
            "Czy moje konto jest aktywne?",
            "Is my account active?",
            {},
        ),
        (
            "account_session_policy_snapshot",
            "Jaka jest moja polityka sesji?",
            "What session policy applies to me?",
            {"device_mac": None},
        ),
        (
            "account_browser_pairing_snapshot",
            "Ile mam sparowanych przeglądarek?",
            "Show my paired GADNET Browsers",
            {},
        ),
    ],
)
async def test_own_account_read_uses_each_authenticated_identity_without_directory(
    monkeypatch, reader, pl, en, kwargs
):
    from api.admin.routes import users
    from api.admin.voice.dispatcher import ExecutionResult

    read = AsyncMock(
        return_value=ExecutionResult(
            success=True, action="read", message="OK", speech_text="OK", details={}
        )
    )
    monkeypatch.setattr(account_status, reader, read)
    directory = AsyncMock(side_effect=RuntimeError("Directory unavailable"))
    monkeypatch.setattr(users, "_fetch_all_users_batch", directory)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    conversation = uuid4()
    for language, prompt, username in (
        ("pl", pl, "admin-one"),
        ("en", en, "admin-two"),
    ):
        result = await assistant_session.plan(
            None,
            prompt,
            conversation,
            None,
            SimpleNamespace(username=username),
            language,
        )
        assert result["success"] and not result.get("confirmation_token")

    assert read.await_args_list == [
        call("admin-one", "pl", **kwargs),
        call("admin-two", "en", **kwargs),
    ]
    directory.assert_not_awaited()


@pytest.mark.parametrize(
    "scenario", ["pending", "no_link", "unavailable", "disabled", "admin"]
)
async def test_account_enrolment_status_keeps_sources_separate(monkeypatch, scenario):
    record = {
        "username": "ola",
        "uuid": "private-user-id",
        "is_active": scenario != "disabled",
        "roles": ["admin"] if scenario == "admin" else ["user"],
    }
    db = SimpleNamespace(
        mget_confirmed_records=AsyncMock(
            side_effect=[["private-user-id"], ["private-user-id", record]]
        )
    )
    monkeypatch.setattr(database, "get_db", lambda: db)
    counts = AsyncMock(return_value=(1, int(scenario == "no_link")))
    monkeypatch.setattr(credential_manager, "count_registered_passkeys", counts)
    links = AsyncMock(return_value=[])
    if scenario == "pending":
        links.return_value = [
            {
                "kind": "admin_issued",
                "expires_at": "2026-12-03T02:00:00+00:00",
                "registration_in_progress": True,
            }
        ]
    elif scenario == "unavailable":
        links.side_effect = RuntimeError("private source failure")
    monkeypatch.setattr(member_enrolment, "observe_member_links", links)

    result = await account_status.account_enrolment_snapshot("ola", "pl")
    assert result.success and "private" not in result.model_dump_json()
    if scenario in {"disabled", "admin"}:
        assert not result.details["member_enrolment"]
        counts.assert_not_awaited()
        links.assert_not_awaited()
    else:
        counts.assert_awaited_once_with("ola", "private-user-id")
        links.assert_awaited_once_with(record)
        assert result.details["has_enabled_passkey"] == (scenario == "no_link")
        if scenario == "unavailable":
            assert (
                "pending_links" not in result.details
                and "niedostępny" in result.message
            )
        else:
            assert result.details["pending_links"] == links.return_value
        if scenario == "pending":
            assert "02:00:00 UTC" in result.message
            assert "trwającą próbę" in result.message


@pytest.mark.parametrize(
    ("record_type", "specific_device", "source", "timeout", "schedule"),
    [
        ("canonical", False, "account", 45, True),
        ("legacy", False, "account", 45, True),
        ("legacy_bulk", False, "account", 45, True),
        ("device", False, "role", 90, True),
        ("device", True, "device", 20, False),
        ("canonical_device", True, "device", 20, False),
        ("wide_before_legacy_device", True, "account", 45, True),
        ("wrong_device", True, "role", 90, True),
        ("disabled_device", True, "device", 20, None),
        ("empty", False, "none", None, None),
        ("unavailable", False, None, None, None),
        ("ambiguous", False, None, None, None),
    ],
)
async def test_named_session_policy_reads_effective_account_default_without_writes(
    monkeypatch, record_type, specific_device, source, timeout, schedule
):
    user = {
        "uuid": "private-user",
        "username": "ola",
        "policy_roles": ["junior", "guest"],
    }
    policy = {
        "username": "ola",
        "policy_id": "private-policy",
        "device_name": "private-label",
        "created_by": "private-admin",
        "session_mode": "per_user",
        "timeout_minutes": 45,
    }
    key = DatabaseKeys.user_session_policy_key("ola", None)
    mac = "02:00:00:00:00:09"
    device_policy = dict(
        policy,
        device_mac=mac,
        session_mode="per_user_with_schedule",
        schedule={},
        timeout_minutes=20,
    )
    records = {
        "username_index:ola": user["uuid"],
        "users:private-user": user,
        DatabaseKeys.role_key("junior"): {
            "slug": "junior",
            "name": "Junior",
            "defaults": {
                "session_policy": {"session_mode": "per_user", "timeout_minutes": 90}
            },
        },
        DatabaseKeys.role_key("guest"): {
            "slug": "guest",
            "name": "Guests",
            "defaults": {
                "session_policy": {"session_mode": "per_user", "timeout_minutes": 60}
            },
        },
    }
    legacy = {}
    if record_type in {
        "canonical",
        "canonical_device",
        "disabled_device",
        "wide_before_legacy_device",
    }:
        records[key] = policy
    if record_type in {"canonical_device", "disabled_device"}:
        records[DatabaseKeys.user_session_policy_key("ola", mac)] = dict(
            device_policy, is_active=record_type != "disabled_device"
        )
    elif record_type in {"legacy", "ambiguous"}:
        legacy = {"old-a": policy}
        if record_type == "ambiguous":
            legacy["old-b"] = policy
    elif record_type == "legacy_bulk":
        legacy = dict.fromkeys(
            (f"legacy-device-{i}" for i in range(100)), device_policy
        )
        legacy["old-account"] = policy
    elif record_type in {"device", "wide_before_legacy_device"}:
        legacy = {"old-a": policy, "device-policy": device_policy}
        if not specific_device:
            del legacy["old-a"]
    elif record_type == "wrong_device":
        legacy = {"device-policy": dict(device_policy, device_mac="02:00:00:00:00:10")}
    elif record_type == "empty":
        user["policy_roles"] = []

    async def read(keys):
        assert len(keys) <= 100
        return [records.get(k) or legacy.get(k) for k in keys]

    async def scan(pattern, count):
        assert pattern == DatabaseKeys.user_session_policy_pattern("ola")
        assert count == 500
        if record_type == "unavailable":
            raise RuntimeError("private-error")
        yield list(legacy)
        yield list(legacy)

    backend = SimpleNamespace(
        mget_confirmed_records=AsyncMock(side_effect=read),
        iter_confirmed_key_batches=scan,
        set=AsyncMock(),
        delete=AsyncMock(),
    )
    monkeypatch.setattr(database, "get_db", lambda: backend)
    monkeypatch.setattr("api.auth.user_context.auth.db", backend)
    monkeypatch.setattr("api.auth.roles.store.db", backend)

    result = await account_status.account_session_policy_snapshot(
        "ola", "en", device_mac=mac if specific_device else None
    )

    assert result.success == (source is not None)
    assert result.details.get("source") == source
    assert result.details.get("timeout_minutes") == timeout
    assert result.details.get("schedule_allows_now") is schedule
    if specific_device and result.success:
        assert "can take precedence" not in result.message
    assert "private" not in result.model_dump_json()
    assert mac not in result.model_dump_json()
    backend.set.assert_not_awaited()
    backend.delete.assert_not_awaited()


@pytest.mark.parametrize(
    ("mode", "allowed", "change", "after"),
    [
        ("per_user_with_schedule", True, "2026-10-12T12:00:00+00:00", False),
        ("per_user", True, None, None),
        ("disabled", None, None, None),
    ],
)
async def test_account_policy_reports_next_change_only_for_applicable_restrictions(
    monkeypatch, mode, allowed, change, after
):
    from api.auth.models import UserSessionPolicy, WeeklySchedule

    fixed = datetime(2026, 10, 12, 10, tzinfo=UTC)
    monkeypatch.setattr(
        account_status, "datetime", SimpleNamespace(now=lambda _: fixed)
    )
    monkeypatch.setattr(
        account_status, "_read_account", AsyncMock(return_value={"username": "ola"})
    )
    policy = UserSessionPolicy(
        username="ola",
        device_name="Laptop",
        session_mode=mode,
        created_by="admin",
        schedule=WeeklySchedule(monday=["09:00-12:00"], timezone="UTC"),
    )
    preview = AsyncMock(return_value=(policy, "device"))
    monkeypatch.setattr(
        user_context_authenticator, "preview_account_session_policy", preview
    )
    result = await account_status.account_session_policy_snapshot(
        "ola", "en", device_mac="02:00:00:00:00:09"
    )

    assert result.success
    assert result.details["schedule_allows_now"] is allowed
    assert result.details.get("next_schedule_change_at") == change
    assert result.details.get("schedule_allows_after_change") is after
    if change:
        assert change in result.message and "prevent session start" in result.message


@pytest.mark.asyncio
async def test_session_snapshot_distinguishes_unavailable_and_empty(monkeypatch):
    now = datetime.now(UTC)
    remaining = (now + timedelta(minutes=5)).isoformat()
    expired = (now - timedelta(minutes=5)).isoformat()
    valid = SimpleNamespace(
        user_id="private-user", ip_address="192.0.2.1", expires_at=remaining
    )
    stale = SimpleNamespace(
        user_id="another-user", ip_address="192.0.2.2", expires_at=expired
    )
    read_admin = AsyncMock(return_value=[valid, valid, stale])
    read_devices = AsyncMock(side_effect=RuntimeError("private-error"))
    read_policies = AsyncMock(return_value=0)
    monkeypatch.setattr(session_manager, "snapshot_sessions", read_admin)
    monkeypatch.setattr(
        user_context_authenticator, "get_active_session_records", read_devices
    )
    monkeypatch.setattr(
        user_context_authenticator, "get_total_policies_count", read_policies
    )

    snapshot = await account_status.session_snapshot("en")

    assert snapshot.details == {"admin_sessions": 1, "saved_session_policies": 0}
    assert "private" not in snapshot.model_dump_json()
    read_admin.assert_awaited_once_with(
        active_only=True, strict=True, validate_records=True, scan_count=500
    )
    read_devices.assert_awaited_once_with(require_complete=True)


@pytest.mark.parametrize("admin_available", [True, False])
async def test_named_sessions_reports_only_live_account_records(
    monkeypatch, admin_available
):
    from api.devices import identity

    now = datetime.now(UTC)
    remaining = (now + timedelta(minutes=5)).isoformat()
    expired = (now - timedelta(minutes=5)).isoformat()
    mac = "02:00:00:00:00:09"
    admin = SimpleNamespace(user_id="ola", ip_address="192.0.2.1", expires_at=remaining)
    portal = {
        "username": "ola",
        "device_mac": mac,
        "is_active": True,
        "expires_at": remaining,
        "zone": "guest",
        "ip_address": "192.0.2.9",
        "policy_id": "private-policy",
    }
    monkeypatch.setattr(
        account_status, "_read_account", AsyncMock(return_value={"username": "ola"})
    )
    read_admin = (
        AsyncMock(
            return_value=[
                admin,
                admin,
                SimpleNamespace(
                    user_id="another-user", ip_address="192.0.2.2", expires_at=remaining
                ),
            ]
        )
        if admin_available
        else AsyncMock(side_effect=RuntimeError("private-error"))
    )
    monkeypatch.setattr(session_manager, "snapshot_sessions", read_admin)
    read_portal = AsyncMock(
        return_value=[
            portal,
            dict(portal, device_mac="02:00:00:00:00:10", expires_at=expired),
            dict(portal, device_mac="02:00:00:00:00:11", is_active=False),
        ]
    )
    monkeypatch.setattr(
        user_context_authenticator, "get_active_session_records", read_portal
    )
    names = AsyncMock(
        return_value={mac: SimpleNamespace(name="Laptop", name_source="custom")}
    )
    monkeypatch.setattr(identity, "resolve_identities", names)

    result = await account_status.account_sessions_snapshot("ola", "en")

    expected = {"portal_sessions": 1, "portal_device_names": ["Laptop"]}
    if admin_available:
        expected["admin_sessions"] = 1
    else:
        assert "Admin sessions — unavailable." in result.message
    assert result.success and result.details == expected
    assert mac not in result.model_dump_json()
    assert "192.0.2" not in result.model_dump_json()
    assert "private" not in result.model_dump_json()
    read_portal.assert_awaited_once_with(username="ola")
    names.assert_awaited_once_with([mac])


@pytest.mark.parametrize("matching_key", [True, False])
async def test_named_portal_read_validates_keys_and_leaves_index_intact(
    monkeypatch, matching_key
):
    from api.core import config

    mac = "02:00:00:00:00:09"
    other_mac = "02:00:00:00:00:10"
    expected = {"username": "ola", "device_mac": mac if matching_key else other_mac}
    records = {
        DatabaseKeys.active_user_session_key(mac): expected,
        DatabaseKeys.active_user_session_key(other_mac): {
            "username": "other",
            "device_mac": other_mac,
        },
    }

    async def read(keys):
        return [records.get(key) for key in keys]

    backend = SimpleNamespace(
        smembers_confirmed=AsyncMock(
            return_value={mac, other_mac, "02:00:00:00:00:11"}
        ),
        mget_primary=AsyncMock(side_effect=read),
        srem=AsyncMock(),
    )
    monkeypatch.setattr(config, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(config, "IS_WINDOWS", False)
    monkeypatch.setattr("api.auth.user_context.auth.db", backend)

    if matching_key:
        assert await user_context_authenticator.get_active_session_records(
            username="ola"
        ) == [expected]
    else:
        with pytest.raises(ValueError, match="does not match its key"):
            await user_context_authenticator.get_active_session_records(username="ola")
    backend.smembers_confirmed.assert_awaited_once_with(
        DatabaseKeys.ACTIVE_SESSIONS_INDEX, primary_only=True
    )
    backend.srem.assert_not_awaited()


@pytest.mark.asyncio
async def test_role_snapshot_keeps_unavailable_membership_unknown(monkeypatch):
    roles = [
        SimpleNamespace(name="Family", slug="family"),
        SimpleNamespace(name="Guests", slug="guests"),
    ]
    monkeypatch.setattr(role_store, "list_roles", AsyncMock(return_value=roles))
    monkeypatch.setattr(
        role_store,
        "members",
        AsyncMock(side_effect=[{"private-user"}, RuntimeError("private-error")]),
    )

    snapshot = await account_status.role_snapshot("en")

    assert snapshot.details["roles"] == [
        {"name": "Family", "member_count": 1},
        {"name": "Guests", "member_count": None},
    ]
    assert "private" not in snapshot.model_dump_json()


@pytest.mark.asyncio
@pytest.mark.parametrize("legacy", [False, True])
async def test_counting_passkeys_never_migrates_or_falls_through_an_empty_canonical_list(
    monkeypatch, legacy
):
    module = importlib.import_module("api.auth.credentials.manager")
    legacy_row = {"credentials": [{"credential_id": "private-key", "is_active": False}]}
    read = AsyncMock(return_value=[None if legacy else [], legacy_row])
    monkeypatch.setattr(module, "db", SimpleNamespace(mget_confirmed_records=read))

    assert await credential_manager.count_registered_passkeys("admin", "uuid") == (
        (1, 0) if legacy else (0, 0)
    )
    read.assert_awaited_once_with(
        ["user_webauthn_creds:uuid", "user_webauthn_creds:admin"]
    )


@pytest.mark.asyncio
async def test_passkey_question_uses_the_authenticated_account_without_inventory(
    monkeypatch,
):
    read = AsyncMock(return_value=(4, 3))
    load = AsyncMock()
    monkeypatch.setattr(credential_manager, "count_registered_passkeys", read)
    monkeypatch.setattr(assistant_session, "load_inventory", load)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())

    result = await assistant_session.plan(
        None,
        "Ile mam kluczy dostępu?",
        "own-passkeys",
        None,
        SimpleNamespace(username="admin", uuid="account-uuid"),
        "pl",
    )

    assert result["details"]["results"][0]["data"] == {"registered": 4, "enabled": 3}
    assert "account-uuid" not in result["message"]
    read.assert_awaited_once_with("admin", "account-uuid")
    load.assert_not_awaited()


@pytest.mark.parametrize(
    "prompt",
    ["Kiedy ostatnio użyłem klucza dostępu?", "When was my passkey last used?"],
)
async def test_last_passkey_use_is_scoped_to_the_authenticated_account(
    monkeypatch, prompt
):
    module = importlib.import_module("api.auth.credentials.manager")
    keys = ["user_webauthn_creds:account-uuid", "user_webauthn_creds:admin"]
    rows = [
        {"credential_id": "private-key"},
        {"credential_id": "private-retired", "is_active": False},
    ]
    read = AsyncMock(
        side_effect=[
            [rows, None],
            [
                rows,
                None,
                {
                    "credential_id": "private-key",
                    "user_id": "admin",
                    "account_uuid": "account-uuid",
                    "created_at": "2024-12-01T10:00:00+00:00",
                    "last_used": "2024-12-03T10:00:00+01:00",
                    "device_name": "private device",
                },
                {
                    "credential_id": "private-retired",
                    "user_id": "admin",
                    "created_at": "2024-12-01T10:00:00+00:00",
                    "last_used": "2024-12-01T10:00:00+00:00",
                },
            ],
        ]
    )
    monkeypatch.setattr(module, "db", SimpleNamespace(mget_confirmed_records=read))
    load = AsyncMock()
    monkeypatch.setattr(assistant_session, "load_inventory", load)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())

    answer = await assistant_session.plan(
        None,
        prompt,
        "own-passkey-use",
        None,
        SimpleNamespace(username="admin", uuid="account-uuid"),
        "pl",
    )

    assert answer["success"]
    assert answer["details"]["results"][0]["data"] == {
        "last_used_at": "2024-12-03T09:00:00+00:00"
    }
    assert "private" not in repr(answer) and "account-uuid" not in repr(answer)
    assert read.await_args_list == [
        call(keys),
        call(
            [
                *keys,
                "webauthn_credential:private-key",
                "webauthn_credential:private-retired",
            ]
        ),
    ]
    load.assert_not_awaited()


@pytest.mark.parametrize(
    ("scenario", "expected"),
    [
        ("registered_only", {"last_used_at": None}),
        ("never_used", {"last_used_at": None}),
        ("canonical_empty", {"last_used_at": None}),
        ("different_account", {}),
        ("different_id", {}),
        ("different_owner", {}),
        ("revoked_during_read", {}),
        ("unavailable_detail", {}),
        ("future_timestamp", {}),
    ],
)
async def test_passkey_use_rejects_unconfirmed_metadata(
    monkeypatch, scenario, expected
):
    module = importlib.import_module("api.auth.credentials.manager")
    flags = [{"credential_id": "private-key"}]
    stamp = "2024-12-01T10:00:00+00:00"
    record = {
        "credential_id": (
            "private-key" if scenario != "different_id" else "private-other"
        ),
        "user_id": "admin" if scenario != "different_owner" else "private-owner",
        "account_uuid": "another-uuid" if scenario == "different_account" else "uuid",
        "created_at": stamp,
        "last_used": (
            "2100-12-01T10:00:00+00:00" if scenario == "future_timestamp" else stamp
        ),
    }
    if scenario == "never_used":
        record["last_used"] = None
    reads = (
        [[[], flags]]
        if scenario == "canonical_empty"
        else [
            [None, flags],
            [
                None,
                [] if scenario == "revoked_during_read" else flags,
                None if scenario == "unavailable_detail" else record,
            ],
        ]
    )
    monkeypatch.setattr(
        module,
        "db",
        SimpleNamespace(mget_confirmed_records=AsyncMock(side_effect=reads)),
    )

    result = await account_status.passkey_use_snapshot("admin", "uuid", "en")

    assert result.success is bool(expected)
    assert result.details == expected
    assert "private" not in result.model_dump_json()
