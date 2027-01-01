from __future__ import annotations

import contextlib
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_admin_routes_a_helpers import (
    FakeDb,
    audit_mock,
    event_types,
    fake_request,
    make_user,
)

from api.admin.models.requests import UserCreateRequest, UserUpdateRequest
from api.admin.routes import users
from api.core.exceptions import (
    HTTPConflictError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
)
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

ADMIN = make_user("boss")


class UsersDb(FakeDb):

    def __init__(self):
        super().__init__()
        self.create_result = (True, None)
        self.delete_result = True

    def add(self, username, **fields):
        row = {
            "uuid": f"uuid-{username}",
            "username": username,
            "full_name": username.title(),
            "roles": ["user"],
            "is_active": True,
        }
        row.update(fields)
        self.store[f"users:{row['uuid']}"] = row
        self.users[username] = row
        return row

    async def create_user_atomic(self, user_uuid, username, email, user_data):
        if self.create_result[0]:
            self.store[f"users:{user_uuid}"] = user_data
            self.users[username] = user_data
        return self.create_result

    async def delete_user_with_indexes(self, user_uuid):
        if self.delete_result:
            row = self.store.pop(f"users:{user_uuid}", None)
            if row:
                self.users.pop(row["username"], None)
        return self.delete_result


@contextlib.asynccontextmanager
async def _no_lock(_username):
    yield


@pytest.fixture
def env():
    db = UsersDb()
    db.add("boss", roles=["admin"])
    limiter = MagicMock()
    limiter.check_rate_limit = AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))
    audit = audit_mock()
    roles = MagicMock()
    roles.unknown_slugs = AsyncMock(return_value=[])
    roles.sync_user_roles = AsyncMock()
    roles.forget_user = AsyncMock()
    sessions = MagicMock()
    sessions.revoke_all_user_sessions = AsyncMock(return_value=2)
    creds = MagicMock()
    creds.wipe_user_credentials = AsyncMock(return_value=3)
    authn = MagicMock()
    authn.unlock_account = AsyncMock(return_value=True)
    cache = MagicMock()
    cache.invalidate_by_tags = AsyncMock()

    async def _get_or_compute(key, compute_fn, ttl, tags, **kwargs):
        return await compute_fn()

    cache.get_or_compute = _get_or_compute
    helpers = {
        name: AsyncMock(return_value=0)
        for name in (
            "_end_portal_sessions",
            "_unbind_admin_certificates",
            "_revoke_member_certificates",
            "_revoke_enrol_link",
        )
    }
    with (
        patch.object(users, "db", db),
        patch.object(users, "redis_rate_limiter", limiter),
        patch.object(users, "audit_logger", audit),
        patch.object(users, "role_store", roles),
        patch.object(users, "session_manager", sessions),
        patch.object(users, "credential_manager", creds),
        patch.object(users, "user_authenticator", authn),
        patch.object(users, "notify_admin_alert", AsyncMock()) as notify,
        patch.object(users, "schedule_dns_reapply") as reapply,
        patch.object(users, "account_lock", _no_lock),
        patch.object(users, "_issue_enrol_link", AsyncMock(return_value=None)) as enrol,
        patch("api.cache.advanced_cache.advanced_cache", cache),
        patch("api.auth.dependencies.invalidate_user_lookup_memo") as memo,
        patch(
            "api.auth.services.member_enrolment.revoke_admin_device_link",
            AsyncMock(return_value=False),
        ),
        patch.multiple(users, **helpers),
    ):
        yield SimpleNamespace(
            db=db,
            limiter=limiter,
            audit=audit,
            roles=roles,
            sessions=sessions,
            creds=creds,
            authn=authn,
            cache=cache,
            notify=notify,
            reapply=reapply,
            enrol=enrol,
            memo=memo,
            helpers=helpers,
        )


def _response():
    r = MagicMock()
    r.headers = {}
    return r


async def test_list_users_filters_search_and_credentials(env):
    env.db.add("alice", full_name="Alice Smith", policy_roles=["child"])
    env.db.add("bob", is_active=False)
    env.db.store["users:username_index:alice"] = "uuid-alice"
    env.db.store["user_webauthn_creds:uuid-alice"] = [{"id": 1}, {"id": 2}]
    payload = await users.list_users(
        fake_request(),
        _response(),
        current_user=ADMIN,
        limit=100,
        offset=0,
        search="SMITH",
        filter_role="user",
        filter_status="active",
    )
    assert [u["username"] for u in payload["users"]] == ["alice"]
    assert payload["users"][0]["credential_count"] == 2
    assert payload["users"][0]["policy_roles"] == ["child"]
    inactive = await users.list_users(
        fake_request(),
        _response(),
        current_user=ADMIN,
        limit=1,
        offset=0,
        search=None,
        filter_role=None,
        filter_status="inactive",
    )
    assert [u["username"] for u in inactive["users"]] == ["bob"]


async def test_list_users_paginates_in_username_order(env):
    env.db.add("zoe")
    env.db.add("alice")
    params = {
        "current_user": ADMIN,
        "limit": 1,
        "search": None,
        "filter_role": None,
        "filter_status": None,
    }

    pages = [
        await users.list_users(fake_request(), _response(), offset=offset, **params)
        for offset in range(3)
    ]

    assert [page["users"][0]["username"] for page in pages] == ["alice", "boss", "zoe"]
    assert [page["has_more"] for page in pages] == [True, True, False]


async def test_list_users_etag_304_and_error(env):
    response = _response()
    kwargs = {
        "current_user": ADMIN,
        "limit": 100,
        "offset": 0,
        "search": None,
        "filter_role": None,
        "filter_status": None,
    }
    await users.list_users(fake_request(), response, **kwargs)
    etag = response.headers["ETag"]
    again = await users.list_users(
        fake_request(headers={"if-none-match": etag}), _response(), **kwargs
    )
    assert again.status_code == 304
    with patch.object(
        users, "_get_all_users_cached", AsyncMock(side_effect=RuntimeError("x"))
    ):
        with pytest.raises(HTTPInternalError):
            await users.list_users(fake_request(), _response(), **kwargs)


async def test_fetch_all_users_batch_edge_cases(env):
    empty = UsersDb()
    with patch.object(users, "db", empty):
        assert await users._fetch_all_users_batch() == []
        empty.store["users:x"] = "not-a-dict"
        assert await users._fetch_all_users_batch() == []


async def test_fetch_all_users_without_credentials_uses_one_pipeline(env):
    with patch.object(env.db, "pipeline", wraps=env.db.pipeline) as pipeline:
        rows = await users._fetch_all_users_batch(include_credential_counts=False)
    assert [row["username"] for row in rows] == ["boss"]
    assert "credential_count" not in rows[0]
    pipeline.assert_called_once()


async def test_get_all_users_cached_non_list_is_empty(env):
    env.cache.get_or_compute = AsyncMock(return_value=None)
    assert await users._get_all_users_cached() == []


async def test_user_stats(env):
    env.db.add("alice")
    env.db.add("carol", is_active=False, roles=["admin"])
    response = _response()
    stats = await users.get_user_stats(fake_request(), response, current_user=ADMIN)
    assert stats == {"total_users": 3, "active_users": 2, "admin_count": 2}
    again = await users.get_user_stats(
        fake_request(headers={"if-none-match": response.headers["ETag"]}),
        _response(),
        current_user=ADMIN,
    )
    assert again.status_code == 304
    env.cache.get_or_compute = AsyncMock(side_effect=RuntimeError("cache"))
    with pytest.raises(HTTPInternalError):
        await users.get_user_stats(fake_request(), _response(), current_user=ADMIN)


async def test_get_user(env):
    env.db.add("alice", policy_roles=["Child"], auth_method="webauthn")
    env.db.store["user_webauthn_creds:uuid-alice"] = [{"id": 1}]
    detail = await users.get_user(username="alice", current_user=ADMIN)
    assert detail["credential_count"] == 1
    assert detail["policy_roles"] == ["child"]
    assert detail["auth_method"] == "webauthn"
    with pytest.raises(HTTPNotFoundError):
        await users.get_user(username="ghost", current_user=ADMIN)
    env.db.get_user_by_username = AsyncMock(side_effect=RuntimeError("down"))
    with pytest.raises(HTTPInternalError):
        await users.get_user(username="alice", current_user=ADMIN)


async def test_create_user_member_with_enrol_link_and_roles(env):
    env.enrol.return_value = {
        "enrol_url": "https://x/auth/enrol/t",
        "enrol_guided_url": "https://x/g",
        "enrol_expires_at": "2026-10-14T00:00:00+00:00",
    }
    result = await users.create_user(
        UserCreateRequest(username="kid", policy_roles=["child"]), current_user=ADMIN
    )
    assert result["setup_url"] == "https://x/auth/enrol/t"
    assert result["user"]["policy_roles"] == ["child"]
    row = env.db.users["kid"]
    assert row["auth_method"] == "webauthn"
    assert row["email"] == "kid@gadnet.local"
    env.roles.sync_user_roles.assert_awaited_once_with("kid", [], ["child"])
    env.memo.assert_called_once()
    env.cache.invalidate_by_tags.assert_awaited_once_with(["users"])
    assert event_types(env.audit) == ["user_created"]


async def test_create_user_rejections(env):
    with pytest.raises(HTTPValidationError):
        await users.create_user(
            UserCreateRequest(username="kid", roles=["root"]), current_user=ADMIN
        )
    env.roles.unknown_slugs.return_value = ["ghost"]
    with pytest.raises(HTTPValidationError):
        await users.create_user(
            UserCreateRequest(username="kid", policy_roles=["ghost"]),
            current_user=ADMIN,
        )
    env.roles.unknown_slugs.return_value = []
    with patch.object(users, "policy_roles_per_user_max", return_value=1):
        with pytest.raises(HTTPValidationError):
            await users.create_user(
                UserCreateRequest(username="kid", policy_roles=["a1", "b2"]),
                current_user=ADMIN,
            )
    env.db.create_result = (False, "Username taken")
    with pytest.raises(HTTPValidationError) as exc:
        await users.create_user(UserCreateRequest(username="kid"), current_user=ADMIN)
    assert exc.value.detail["message"] == "Username taken"


async def test_create_user_unexpected_error_and_rate_limit(env):
    env.db.create_user_atomic = AsyncMock(side_effect=RuntimeError("redis"))
    with pytest.raises(HTTPInternalError):
        await users.create_user(UserCreateRequest(username="kid"), current_user=ADMIN)
    env.limiter.check_rate_limit.return_value = (
        RateLimitStatus.LIMITED,
        {"reset_at": 0},
    )
    with pytest.raises(HTTPRateLimitError):
        await users.create_user(UserCreateRequest(username="kid"), current_user=ADMIN)


async def test_update_user_display_name_only(env):
    env.db.add("alice")
    await users.update_user(
        UserUpdateRequest(display_name=""), username="alice", current_user=ADMIN
    )
    assert env.db.users["alice"]["full_name"] == "alice"
    assert event_types(env.audit) == ["user_updated"]
    env.sessions.revoke_all_user_sessions.assert_not_awaited()


async def test_update_user_policy_roles_change(env):
    env.db.add("alice", policy_roles=["child"])
    await users.update_user(
        UserUpdateRequest(policy_roles=["assisted"]),
        username="alice",
        current_user=ADMIN,
    )
    env.roles.sync_user_roles.assert_awaited_once_with("alice", ["child"], ["assisted"])
    env.reapply.assert_called_once_with("policy-roles:alice")
    assert event_types(env.audit) == ["user_policy_roles_changed"]


async def test_update_user_roles_and_policy_roles_both_recorded(env):
    env.db.add("alice", policy_roles=["child"])
    await users.update_user(
        UserUpdateRequest(roles=["user", "viewer"], policy_roles=["assisted"]),
        username="alice",
        current_user=ADMIN,
    )
    assert event_types(env.audit) == [
        "user_role_changed",
        "user_policy_roles_changed",
    ]


async def test_update_user_demote_admin_revokes_and_unbinds(env):
    env.db.add("carol", roles=["admin"])
    env.helpers["_unbind_admin_certificates"].return_value = 1
    env.sessions.revoke_all_user_sessions.side_effect = RuntimeError("redis")
    await users.update_user(
        UserUpdateRequest(roles=["user"]), username="carol", current_user=ADMIN
    )
    assert env.db.store["users:uuid-carol"]["roles"] == ["user"]
    details = env.audit.log_security_event.call_args.kwargs["details"]
    assert env.audit.log_security_event.call_args.kwargs["event_type"] == (
        "user_role_changed"
    )
    assert details["sessions_revoked"] == 0
    assert details["certificate_bindings_removed"] == 1


@pytest.mark.parametrize(
    ("target", "actor", "others_admin"),
    [
        ("boss", "boss", True),
        ("admin", "boss", True),
        ("carol", "boss", False),
    ],
)
async def test_update_user_last_admin_guards(env, target, actor, others_admin):
    env.db.add("admin", roles=["admin"])
    env.db.add("carol", roles=["admin"])
    if not others_admin:
        env.db.users["boss"]["is_active"] = False
        env.db.store["users:uuid-admin"]["is_active"] = False
    with pytest.raises(HTTPValidationError):
        await users.update_user(
            UserUpdateRequest(roles=["user"]),
            username=target,
            current_user=make_user(actor),
        )


async def test_update_user_errors(env):
    with pytest.raises(HTTPNotFoundError):
        await users.update_user(
            UserUpdateRequest(display_name="x"), username="ghost", current_user=ADMIN
        )
    env.db.add("alice")
    with pytest.raises(HTTPValidationError):
        await users.update_user(
            UserUpdateRequest(roles=["root"]), username="alice", current_user=ADMIN
        )
    env.db.set = AsyncMock(side_effect=RuntimeError("down"))
    with pytest.raises(HTTPInternalError):
        await users.update_user(
            UserUpdateRequest(display_name="x"), username="alice", current_user=ADMIN
        )


async def test_disable_user_runs_withdrawal_set(env):
    env.db.add("alice")
    result = await users.disable_user(username="alice", current_user=ADMIN)
    assert result["success"] is True
    assert env.db.store["users:uuid-alice"]["is_active"] is False
    env.helpers["_end_portal_sessions"].assert_awaited_once_with(
        "alice", "Account disabled"
    )
    env.helpers["_unbind_admin_certificates"].assert_awaited_once_with("alice")
    env.helpers["_revoke_member_certificates"].assert_awaited_once_with("alice", "boss")
    env.helpers["_revoke_enrol_link"].assert_awaited_once()
    assert event_types(env.audit) == ["user_disabled"]
    details = env.audit.log_security_event.call_args.kwargs["details"]
    assert details["sessions_revoked"] == 2


async def test_disable_user_refusals_and_errors(env):
    for name in ("admin", "boss"):
        with pytest.raises(HTTPValidationError):
            await users.disable_user(username=name, current_user=ADMIN)
    with pytest.raises(HTTPNotFoundError):
        await users.disable_user(username="ghost", current_user=ADMIN)
    env.db.add("alice")
    env.sessions.revoke_all_user_sessions.side_effect = RuntimeError("x")
    result = await users.disable_user(username="alice", current_user=ADMIN)
    assert result["success"] is True
    env.db.set = AsyncMock(side_effect=RuntimeError("down"))
    with pytest.raises(HTTPInternalError):
        await users.disable_user(username="alice", current_user=ADMIN)


async def test_enable_user(env):
    env.db.add("alice", is_active=False)
    await users.enable_user(username="alice", current_user=ADMIN)
    assert env.db.store["users:uuid-alice"]["is_active"] is True
    assert event_types(env.audit) == ["user_enabled"]
    with pytest.raises(HTTPNotFoundError):
        await users.enable_user(username="ghost", current_user=ADMIN)
    env.db.set = AsyncMock(side_effect=RuntimeError("down"))
    with pytest.raises(HTTPInternalError):
        await users.enable_user(username="alice", current_user=ADMIN)


async def test_delete_user_full_erasure(env):
    env.db.add("alice", policy_roles=["child"])
    own = MagicMock()
    own.release_all_for_user = AsyncMock(side_effect=RuntimeError("owners"))
    with (
        patch("api.devices.device_ownership_manager", own),
        patch(
            "api.browser.store.delete_vault", AsyncMock(side_effect=RuntimeError)
        ) as vault,
        patch("api.browser.block_stats.erase", AsyncMock()) as stats,
        patch("api.browser.devtools.erase", AsyncMock()) as devtools,
    ):
        result = await users.delete_user(username="alice", current_user=ADMIN)
    assert result["success"] is True
    assert "alice" not in env.db.users
    vault.assert_awaited_once_with("alice")
    stats.assert_awaited_once_with("alice")
    devtools.assert_awaited_once_with("alice")
    env.roles.forget_user.assert_awaited_once_with("alice", ["child"])
    env.reapply.assert_called_once_with("user-deleted:alice")
    details = env.audit.log_security_event.call_args.kwargs["details"]
    assert details == {
        "target_username": "alice",
        "target_uuid": "uuid-alice",
        "credentials_wiped": 3,
        "sessions_revoked": 2,
    }


async def test_delete_user_tolerates_sweep_failures(env):
    env.db.add("alice")
    env.roles.forget_user.side_effect = RuntimeError("roles")
    with (
        patch(
            "api.devices.device_ownership_manager",
            MagicMock(release_all_for_user=AsyncMock()),
        ),
        patch("api.browser.store.delete_vault", AsyncMock()),
        patch("api.browser.block_stats.erase", AsyncMock(side_effect=RuntimeError)),
        patch("api.browser.devtools.erase", AsyncMock(side_effect=RuntimeError)),
    ):
        await users.delete_user(username="alice", current_user=ADMIN)
    details = env.audit.log_security_event.call_args.kwargs["details"]
    assert details["credentials_wiped"] == 3
    assert details["sessions_revoked"] == 2


async def test_delete_user_preserves_account_when_passkey_wipe_fails(env):
    env.db.add("alice")
    env.creds.wipe_user_credentials.side_effect = RuntimeError("creds")
    with pytest.raises(HTTPInternalError):
        await users.delete_user(username="alice", current_user=ADMIN)
    assert "alice" in env.db.users
    env.sessions.revoke_all_user_sessions.assert_not_awaited()


async def test_delete_user_preserves_account_when_session_withdrawal_fails(env):
    env.db.add("alice")
    env.sessions.revoke_all_user_sessions.side_effect = RuntimeError("session store")
    with pytest.raises(HTTPInternalError):
        await users.delete_user(username="alice", current_user=ADMIN)
    assert "alice" in env.db.users
    env.sessions.revoke_all_user_sessions.assert_awaited_once_with("alice", strict=True)


async def test_delete_user_guards(env):
    with pytest.raises(HTTPValidationError):
        await users.delete_user(username="admin", current_user=ADMIN)
    with pytest.raises(HTTPValidationError):
        await users.delete_user(username="boss", current_user=ADMIN)
    with pytest.raises(HTTPNotFoundError):
        await users.delete_user(username="ghost", current_user=ADMIN)
    env.db.add("carol", roles=["admin"])
    env.db.users["boss"]["is_active"] = False
    env.db.store["users:uuid-boss"]["is_active"] = False
    with pytest.raises(HTTPValidationError):
        await users.delete_user(username="carol", current_user=ADMIN)


async def test_delete_user_record_delete_failure(env):
    env.db.add("alice")
    env.db.delete_result = False
    with patch(
        "api.devices.device_ownership_manager",
        MagicMock(release_all_for_user=AsyncMock()),
    ):
        with pytest.raises(HTTPInternalError):
            await users.delete_user(username="alice", current_user=ADMIN)
    env.db.get_user_by_username = AsyncMock(side_effect=RuntimeError("down"))
    with pytest.raises(HTTPInternalError):
        await users.delete_user(username="alice", current_user=ADMIN)


async def test_reset_passkey(env):
    env.db.add("alice")
    env.enrol.return_value = {
        "enrol_url": "u",
        "enrol_guided_url": "g",
        "enrol_expires_at": "e",
    }
    result = await users.reset_user_passkey(username="alice", current_user=ADMIN)
    assert result["setup_url"] == "u"
    env.helpers["_end_portal_sessions"].assert_awaited_once_with(
        "alice", "Passkey reset", strict=True
    )
    details = env.audit.log_security_event.call_args.kwargs["details"]
    assert details["credentials_wiped"] == 3
    assert details["sessions_revoked"] == 2
    env.sessions.revoke_all_user_sessions.assert_awaited_once_with("alice", strict=True)


async def test_reset_passkey_withholds_link_on_session_withdrawal_failure(env):
    env.db.add("alice")
    env.sessions.revoke_all_user_sessions.side_effect = RuntimeError("session store")
    with pytest.raises(HTTPInternalError):
        await users.reset_user_passkey(username="alice", current_user=ADMIN)
    env.enrol.assert_not_awaited()


async def test_reset_passkey_errors(env):
    with pytest.raises(HTTPNotFoundError):
        await users.reset_user_passkey(username="ghost", current_user=ADMIN)
    env.db.add("alice")
    env.creds.wipe_user_credentials.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await users.reset_user_passkey(username="alice", current_user=ADMIN)
    env.enrol.assert_not_awaited()
    env.db.get_user_by_username = AsyncMock(side_effect=RuntimeError("down"))
    with pytest.raises(HTTPInternalError):
        await users.reset_user_passkey(username="alice", current_user=ADMIN)


@pytest.mark.parametrize("operation", [users.delete_user, users.reset_user_passkey])
async def test_unconfirmed_portal_withdrawal_blocks_account_mutation(env, operation):
    env.db.add("alice")
    env.helpers["_end_portal_sessions"].side_effect = RuntimeError("portal unavailable")
    with pytest.raises(HTTPInternalError):
        await operation(username="alice", current_user=ADMIN)
    assert "alice" in env.db.users
    env.enrol.assert_not_awaited()


async def test_issue_enrol_link_route(env):
    with pytest.raises(HTTPNotFoundError):
        await users.issue_enrol_link(username="ghost", current_user=ADMIN)
    env.db.add("alice")
    with pytest.raises(HTTPValidationError):
        await users.issue_enrol_link(username="alice", current_user=ADMIN)
    env.enrol.return_value = {
        "enrol_url": "u",
        "enrol_guided_url": "g",
        "enrol_expires_at": "e",
    }
    result = await users.issue_enrol_link(username="alice", current_user=ADMIN)
    assert result["setup_url"] == "u"
    assert event_types(env.audit) == ["member_enrol_link_issued"]


async def test_issue_enrol_link_helper_maps_refusal():
    from api.auth.services import member_enrolment

    expires = datetime(2026, 10, 14, tzinfo=UTC)
    with (
        patch.object(
            member_enrolment, "issue", AsyncMock(return_value=("tok", expires))
        ),
        patch.object(member_enrolment, "enrol_url", return_value="https://e/tok"),
        patch.object(member_enrolment, "guided_enrol_url", return_value="https://g"),
    ):
        link = await users._issue_enrol_link("alice", "boss")
    assert link == {
        "enrol_url": "https://e/tok",
        "enrol_guided_url": "https://g",
        "enrol_expires_at": expires.isoformat(),
    }
    with patch.object(
        member_enrolment,
        "issue",
        AsyncMock(side_effect=member_enrolment.EnrolmentRefused("admin")),
    ):
        assert await users._issue_enrol_link("boss", "boss") is None


async def test_member_certificate_issue(env):
    from api.browser import member_cert

    env.db.add("alice")
    issued = {
        "serial": "abcdef0123456789abcdef",
        "expires_at": "2027-01-01",
        "p12_b64": "UDEy",
        "passphrase": "pass",
        "filename": "alice.p12",
    }
    with patch.object(
        member_cert, "issue_member_certificate", AsyncMock(return_value=issued)
    ) as issue:
        resp = await users.issue_member_certificate(
            users.MemberCertificateRequest(pin="123456"),
            username="alice",
            current_user=ADMIN,
        )
    issue.assert_awaited_once_with("alice", "123456", actor="boss")
    assert resp.headers["cache-control"] == "no-store"
    assert b'"p12_b64":"UDEy"' in resp.body
    details = env.audit.log_security_event.call_args.kwargs["details"]
    assert details["serial"] == "abcdef0123456789"


async def test_member_certificate_refusals(env):
    from api.browser import member_cert

    req = users.MemberCertificateRequest(pin="123456")
    with pytest.raises(HTTPValidationError):
        await users.issue_member_certificate(
            users.MemberCertificateRequest(pin="ab"),
            username="alice",
            current_user=ADMIN,
        )
    with pytest.raises(HTTPNotFoundError):
        await users.issue_member_certificate(req, username="ghost", current_user=ADMIN)
    env.db.add("dora", is_active=False)
    with pytest.raises(HTTPConflictError):
        await users.issue_member_certificate(req, username="dora", current_user=ADMIN)
    env.db.add("carol", roles=["admin"])
    with pytest.raises(HTTPValidationError):
        await users.issue_member_certificate(req, username="carol", current_user=ADMIN)
    env.db.add("alice")
    for code, expected in (
        ("user_not_found", HTTPNotFoundError),
        ("user_disabled", HTTPConflictError),
        ("invalid_pin", HTTPValidationError),
        ("ca_error", HTTPInternalError),
    ):
        with patch.object(
            member_cert,
            "issue_member_certificate",
            AsyncMock(side_effect=member_cert.MemberCertificateRefused(code)),
        ):
            with pytest.raises(expected):
                await users.issue_member_certificate(
                    req, username="alice", current_user=ADMIN
                )


async def test_unlock_user_account(env):
    env.db.add("alice")
    result = await users.unlock_user_account(username="alice", current_user=ADMIN)
    assert result["success"] is True
    env.authn.unlock_account.assert_awaited_once_with("alice", "boss")
    env.authn.unlock_account.return_value = False
    with pytest.raises(HTTPInternalError):
        await users.unlock_user_account(username="alice", current_user=ADMIN)
    with pytest.raises(HTTPNotFoundError):
        await users.unlock_user_account(username="ghost", current_user=ADMIN)
    env.authn.unlock_account.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await users.unlock_user_account(username="alice", current_user=ADMIN)


async def test_force_logout_user(env):
    env.db.add("alice")
    result = await users.force_logout_user(username="alice", current_user=ADMIN)
    assert "2 session(s)" in result["message"]
    assert event_types(env.audit) == ["user_force_logout"]
    with pytest.raises(HTTPNotFoundError):
        await users.force_logout_user(username="ghost", current_user=ADMIN)
    env.sessions.revoke_all_user_sessions.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await users.force_logout_user(username="alice", current_user=ADMIN)
    env.db.get_user_by_username = AsyncMock(side_effect=RuntimeError("down"))
    with pytest.raises(HTTPInternalError):
        await users.force_logout_user(username="alice", current_user=ADMIN)
    with pytest.raises(HTTPValidationError):
        await users.force_logout_user(username="boss", current_user=ADMIN)


async def test_end_portal_sessions_sweeps_browser_and_portal():
    portal = MagicMock()
    portal.terminate_user_sessions = AsyncMock(return_value=4)
    with (
        patch("api.browser.store.revoke_all_for_user", AsyncMock()) as browser,
        patch("api.auth.user_context.auth.user_context_authenticator", portal),
    ):
        assert await users._end_portal_sessions("alice", "Account deleted") == 4
    browser.assert_awaited_once_with("alice", reason="Account deleted", strict=False)
    portal.terminate_user_sessions.side_effect = RuntimeError("x")
    with (
        patch(
            "api.browser.store.revoke_all_for_user",
            AsyncMock(side_effect=RuntimeError("y")),
        ),
        patch("api.auth.user_context.auth.user_context_authenticator", portal),
    ):
        assert await users._end_portal_sessions("alice", "r") == 0


async def test_unbind_admin_certificates_pages_through_bindings():
    mgr = MagicMock()
    mgr.get_all_bindings = AsyncMock(
        side_effect=[
            (
                [
                    SimpleNamespace(username="alice", certificate_serial="s1"),
                    SimpleNamespace(username="bob", certificate_serial="s2"),
                ],
                7,
            ),
            ([SimpleNamespace(username="alice", certificate_serial="s3")], 0),
        ]
    )
    mgr.unbind = AsyncMock(side_effect=[True, False])
    with patch("api.certificates.network.ip_binding.cert_ip_binding_manager", mgr):
        assert await users._unbind_admin_certificates("alice") == 1
    assert [c.args for c in mgr.unbind.await_args_list] == [("s1",), ("s3",)]
    assert mgr.get_all_bindings.await_args_list[1].kwargs == {"limit": 100, "cursor": 7}
    mgr.get_all_bindings = AsyncMock(side_effect=RuntimeError("redis"))
    with patch("api.certificates.network.ip_binding.cert_ip_binding_manager", mgr):
        assert await users._unbind_admin_certificates("alice") == 0


async def test_revoke_member_certificates_and_enrol_link_never_raise():
    with patch(
        "api.browser.member_cert.revoke_member_certificates",
        AsyncMock(side_effect=RuntimeError("ca")),
    ) as revoke:
        await users._revoke_member_certificates("alice", "boss")
    revoke.assert_awaited_once_with("alice", "boss")
    with patch(
        "api.auth.services.member_enrolment.revoke_for_user",
        AsyncMock(side_effect=RuntimeError("redis")),
    ) as enrol_revoke:
        await users._revoke_enrol_link({"username": "alice"})
    enrol_revoke.assert_awaited_once_with("alice", strict=False)


async def test_invalidate_cache_swallows_cache_errors():
    cache = MagicMock()
    cache.invalidate_by_tags = AsyncMock(side_effect=RuntimeError("down"))
    with (
        patch("api.cache.advanced_cache.advanced_cache", cache),
        patch("api.auth.dependencies.invalidate_user_lookup_memo") as memo,
    ):
        await users._invalidate_cache()
    memo.assert_called_once_with()
    cache.invalidate_by_tags.assert_awaited_once_with(["users"])
