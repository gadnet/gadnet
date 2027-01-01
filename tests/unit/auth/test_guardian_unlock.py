from __future__ import annotations

import asyncio
import fnmatch
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.auth import guardian as g
from api.auth.models import User


@pytest.mark.asyncio
async def test_extend_and_revoke_preserve_subject_and_change_enforcement(fake_db):
    req, _ = await g.create_request("kid", "games.example.com", "", None)
    original = await g.decide(req.request_id, True, "root", minutes=15)
    extended = await g.change_grant(req.request_id, "root", extra_minutes=30)
    assert extended.granted_until == original.granted_until + timedelta(minutes=30)
    key = g._grant_key("kid", "games.example.com")
    assert 2698 <= fake_db.ttl[key] <= 2700
    assert await g.grant_is_active(extended)
    revoked = await g.change_grant(req.request_id, "root")
    assert revoked.revoked_by == "root" and revoked.revoked_at
    assert key not in fake_db.kv
    assert await g.active_grants() == {}
    assert not await g.grant_is_active(revoked)
    with pytest.raises(g.GuardianError, match="no longer active"):
        await g.change_grant(req.request_id, "root", extra_minutes=15)


@pytest.mark.asyncio
async def test_old_approval_cannot_revoke_or_extend_a_replacement(fake_db):
    old, _ = await g.create_request("kid", "games.example.com", "", None)
    await g.decide(old.request_id, True, "root", minutes=15)
    new, _ = await g.create_request("kid", "games.example.com", "", None)
    await g.decide(new.request_id, True, "root", minutes=30)
    for minutes in (None, 15):
        with pytest.raises(g.GuardianError) as exc:
            await g.change_grant(old.request_id, "root", extra_minutes=minutes)
        assert exc.value.code == "not_active"
    assert (
        fake_db.kv[g._grant_key("kid", "games.example.com")]["request_id"]
        == new.request_id
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("minutes", [0, -1, True, 1.5, 1440])
async def test_extension_refuses_invalid_or_excessive_remaining_time(fake_db, minutes):
    req, _ = await g.create_request("kid", "games.example.com", "", None)
    await g.decide(req.request_id, True, "root", minutes=15)
    with patch.object(g, "max_grant_minutes", return_value=1440):
        with pytest.raises(g.GuardianError) as exc:
            await g.change_grant(req.request_id, "root", extra_minutes=minutes)
    assert exc.value.code == "invalid_minutes"
    assert fake_db.ttl[g._grant_key("kid", "games.example.com")] == 900


@pytest.mark.asyncio
async def test_expired_grant_is_never_resurrected(fake_db):
    req, _ = await g.create_request("kid", "games.example.com", "", None)
    await g.decide(req.request_id, True, "root", minutes=15)
    await fake_db.delete(g._grant_key("kid", "games.example.com"))
    with pytest.raises(g.GuardianError) as exc:
        await g.change_grant(req.request_id, "root", extra_minutes=15)
    assert exc.value.code == "not_active"
    assert await g.active_grants() == {}


@pytest.mark.asyncio
async def test_entry_grant_changes_never_open_the_whole_site(fake_db):
    req, _ = await g.create_request(
        "kid",
        "youtube.com",
        "",
        None,
        target_type="youtube_video",
        target="dQw4w9WgXcQ",
    )
    await g.decide(req.request_id, True, "root", minutes=15)
    await g.change_grant(req.request_id, "root", extra_minutes=15)
    assert await g.active_grants() == {}
    grants = await g.grants_for("kid")
    assert grants[0]["target"] == "dQw4w9WgXcQ"
    await g.change_grant(req.request_id, "root")
    assert await g.grants_for("kid") == []


@pytest.mark.asyncio
async def test_request_record_outlives_a_long_approval(fake_db):
    with patch.object(g, "request_ttl_seconds", return_value=600):
        req, _ = await g.create_request("kid", "games.example.com", "", None)
        await g.decide(req.request_id, True, "root", minutes=30)
    assert fake_db.ttl[g._REQUEST_PREFIX + req.request_id] >= 1800


@pytest.mark.asyncio
async def test_concurrent_extension_and_revocation_leave_access_revoked(fake_db):
    req, _ = await g.create_request("kid", "games.example.com", "", None)
    await g.decide(req.request_id, True, "root", minutes=15)
    results = await asyncio.gather(
        g.change_grant(req.request_id, "root", extra_minutes=15),
        g.change_grant(req.request_id, "root"),
        return_exceptions=True,
    )
    assert any(isinstance(r, g.UnlockRequest) and r.revoked_at for r in results)
    assert await g.active_grants() == {}


class _FakeDB:
    def __init__(self):
        self.kv: dict = {}
        self.ttl: dict = {}
        self.sets: dict[str, set] = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, expire=None):
        self.kv[key] = value
        self.ttl[key] = expire
        return True

    async def delete(self, key):
        return self.kv.pop(key, None) is not None

    async def incr(self, key, amount=1):
        self.kv[key] = int(self.kv.get(key, 0)) + amount
        return self.kv[key]

    async def expire(self, key, seconds):
        self.ttl[key] = seconds
        return True

    async def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)
        return len(members)

    async def srem(self, key, *members):
        self.sets.get(key, set()).difference_update(members)
        return len(members)

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in self.kv if fnmatch.fnmatch(k, match)]

    async def mget(self, keys):
        return [self.kv.get(k) for k in keys]

    async def mget_primary(self, keys):
        return await self.mget(keys)

    async def smembers_confirmed(self, key, *, primary_only=False):
        assert primary_only
        return await self.smembers(key)

    async def scan_primary(self, cursor=0, match="*", count=100):
        return await self.scan(cursor=cursor, match=match, count=count)


@pytest.fixture
def fake_db():
    db = _FakeDB()
    with patch.object(g, "db", db):
        yield db


@pytest.mark.asyncio
async def test_active_domain_grant_batches_exact_and_parent_records(fake_db):
    root, _ = await g.create_request("kid", "example.com", "", None)
    root = await g.decide(root.request_id, True, "root", minutes=30)
    nested, _ = await g.create_request("kid", "www.example.com", "", None)
    nested = await g.decide(nested.request_id, True, "root", minutes=15)
    video, _ = await g.create_request(
        "kid",
        "youtube.com",
        "",
        None,
        target_type="youtube_video",
        target="dQw4w9WgXcQ",
    )
    await g.decide(video.request_id, True, "root", minutes=45)

    read = AsyncMock(wraps=fake_db.mget_primary)
    fake_db.mget_primary = read
    assert await g.active_domain_grant("kid", "www.example.com") == (
        "example.com",
        root.granted_until,
    )
    read.assert_awaited_once_with(
        [g._grant_key("kid", "www.example.com"), g._grant_key("kid", "example.com")]
    )
    assert await g.active_domain_grant("kid", "notexample.com") is None
    assert await g.active_domain_grant("kid", "youtube.com") is None
    assert await g.active_domain_grant("other", "example.com") is None

    parent_key = g._grant_key("kid", "example.com")
    fake_db.kv[parent_key]["until"] = (
        datetime.now(UTC) - timedelta(seconds=1)
    ).isoformat()
    assert await g.active_domain_grant("kid", "www.example.com") == (
        "www.example.com",
        nested.granted_until,
    )
    fake_db.kv[parent_key]["username"] = "other"
    with pytest.raises(ValueError, match="does not match the domain lookup"):
        await g.active_domain_grant("kid", "www.example.com")


@pytest.mark.asyncio
async def test_guardian_status_counts_live_records_without_repairing_index(fake_db):
    domain, _ = await g.create_request("kid", "games.example.com", "", None)
    approved = await g.decide(domain.request_id, True, "root", minutes=30)
    entry, _ = await g.create_request(
        "kid",
        "youtube.com",
        "",
        None,
        target_type="youtube_video",
        target="dQw4w9WgXcQ",
    )
    await g.decide(entry.request_id, True, "root", minutes=45)
    pending, _ = await g.create_request(
        "kid", "other.example.com", "private reason", None
    )
    await g.create_request("kid:other", "other.example.com", "", None)
    await fake_db.sadd(g._PENDING_INDEX, domain.request_id, "missing")

    index = fake_db.sets[g._PENDING_INDEX].copy()
    domain_key = g._grant_key("kid", "games.example.com")
    entry_key = g._grant_key("kid", g._subject(entry))
    foreign_key = g._grant_key("kid:other", "games.example.com")
    fake_db.kv[foreign_key] = {**fake_db.kv[domain_key], "username": "kid:other"}
    fake_db.kv[g._grant_key("kid", "expired.example.com")] = {
        "username": "kid",
        "domain": "expired.example.com",
        "until": (datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
    }

    assert await g.pending_request_count("kid") == 1
    assert pending.request_id in index
    assert fake_db.sets[g._PENDING_INDEX] == index

    keys = [key for key in fake_db.kv if key.startswith("guardian:grant:kid:")]
    fake_db.scan_primary = AsyncMock(
        side_effect=[(1, keys), (0, [domain_key, entry_key])]
    )
    assert await g.active_grant_counts("kid") == (1, 1, approved.granted_until)
    assert fake_db.scan_primary.await_count == 2
    assert fake_db.scan_primary.await_args.kwargs["match"] == "guardian:grant:kid:*"


@pytest.mark.asyncio
async def test_request_normalises_the_site_and_collapses_duplicates(fake_db):
    req, created = await g.create_request(
        "kid", "https://Games.Example.com/play?x=1", "homework", "10.0.0.31"
    )
    assert created and req.domain == "games.example.com" and req.status == "pending"
    again, created2 = await g.create_request("kid", "games.example.com", "", None)
    assert not created2 and again.request_id == req.request_id
    assert [r.request_id for r in await g.list_requests(status="pending")] == [
        req.request_id
    ]


@pytest.mark.asyncio
async def test_concurrent_requests_for_the_same_site_collapse(fake_db, monkeypatch):
    smembers = fake_db.smembers

    async def read_then_yield(key):
        snapshot = set(await smembers(key))
        await asyncio.sleep(0)
        return snapshot

    monkeypatch.setattr(fake_db, "smembers", read_then_yield)
    results = await asyncio.gather(
        g.create_request("kid", "games.example.com", "", None),
        g.create_request("kid", "games.example.com", "", None),
    )
    assert sum(created for _, created in results) == 1
    assert results[0][0].request_id == results[1][0].request_id


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad",
    [
        "",
        "not a domain",
        "http://",
        "localhost",
        "com",
        "*.com",
        "*.example.com",
        "https://*.pl/",
    ],
)
async def test_invalid_sites_are_refused(fake_db, bad):
    with pytest.raises(g.GuardianError) as exc:
        await g.create_request("kid", bad, "", None)
    assert exc.value.code == "invalid_domain"


@pytest.mark.asyncio
async def test_hourly_limit_per_member(fake_db):
    with patch.object(g, "requests_per_hour", return_value=2):
        await g.create_request("kid", "a.example.com", "", None)
        await g.create_request("kid", "b.example.com", "", None)
        with pytest.raises(g.GuardianError) as exc:
            await g.create_request("kid", "c.example.com", "", None)
        assert exc.value.code == "rate_limited"
        await g.create_request("mum", "c.example.com", "", None)


@pytest.mark.asyncio
async def test_approval_writes_a_per_person_grant_with_the_minutes_as_ttl(fake_db):
    req, _ = await g.create_request("kid", "games.example.com", "", None)
    decided = await g.decide(req.request_id, True, "root", minutes=30)
    assert decided.status == "approved" and decided.decided_by == "root"
    grant_key = g._grant_key("kid", "games.example.com")
    assert fake_db.kv[grant_key]["domain"] == "games.example.com"
    assert fake_db.ttl[grant_key] == 30 * 60
    assert await g.active_grants() == {"kid": {"games.example.com"}}
    assert await g.list_requests(status="pending") == []
    with pytest.raises(g.GuardianError) as exc:
        await g.decide(req.request_id, False, "root")
    assert exc.value.code == "not_pending"


@pytest.mark.asyncio
async def test_denial_writes_no_grant(fake_db):
    req, _ = await g.create_request("kid", "games.example.com", "", None)
    decided = await g.decide(req.request_id, False, "root")
    assert decided.status == "denied"
    assert await g.active_grants() == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("minutes", [0, -5, 10**6])
async def test_grant_length_is_bounded(fake_db, minutes):
    req, _ = await g.create_request("kid", "games.example.com", "", None)
    with patch.object(g, "max_grant_minutes", return_value=1440):
        with pytest.raises(g.GuardianError) as exc:
            await g.decide(req.request_id, True, "root", minutes=minutes)
    assert exc.value.code == "invalid_minutes"
    assert [r.request_id for r in await g.list_requests(status="pending")] == [
        req.request_id
    ]


@pytest.mark.asyncio
async def test_unknown_request(fake_db):
    with pytest.raises(g.GuardianError) as exc:
        await g.decide("0" * 16, True, "root", minutes=10)
    assert exc.value.code == "not_found"


@pytest.mark.asyncio
async def test_grants_are_rendered_as_user_scope_allow_lists():
    from api.network.dns_filter.manager import dns_filter_manager

    with (
        patch.object(
            dns_filter_manager, "list_assignments", AsyncMock(return_value=[])
        ),
        patch.object(
            dns_filter_manager, "list_zone_assignments", AsyncMock(return_value=[])
        ),
        patch.object(
            dns_filter_manager, "list_device_overrides", AsyncMock(return_value=[])
        ),
        patch.object(
            dns_filter_manager, "_collect_source_lists", AsyncMock(return_value=[])
        ),
        patch(
            "api.auth.guardian.active_grants",
            AsyncMock(return_value={"kid": {"games.example.com"}, "mum": set()}),
        ),
    ):
        lists = await dns_filter_manager.collect_scoped_domain_lists()

    grants = [sl for sl in lists if sl.name.startswith("grant-")]
    assert len(grants) == 1
    sl = grants[0]
    assert sl.scope == "user" and sl.targets == ["kid"]
    assert sl.whitelist == {"games.example.com"} and not sl.blacklist


KID = User(
    username="kid",
    full_name="Kid",
    email="k@gadnet.local",
    hashed_password="",
    roles=["user"],
)
ROOT = User(
    username="root",
    full_name="Root",
    email="r@gadnet.local",
    hashed_password="",
    roles=["admin"],
)


def _member_client() -> TestClient:
    from api.auth.dependencies import (
        get_current_user_from_request,
        verify_csrf_token_state_changing,
    )
    from api.auth.member import member_router

    app = FastAPI()
    app.include_router(member_router)
    app.dependency_overrides[get_current_user_from_request] = lambda: KID
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
    return TestClient(app)


def _admin_client(user: User = ROOT) -> TestClient:
    from api.admin.routes.guardian import guardian_router
    from api.auth.dependencies import (
        get_current_user_from_request,
        verify_csrf_token_state_changing,
    )

    app = FastAPI()
    app.include_router(guardian_router, prefix="/admin/api")
    app.dependency_overrides[get_current_user_from_request] = lambda: user
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
    return TestClient(app)


@pytest.fixture
def routes(fake_db):
    with (
        patch.object(g, "notify_guardians", AsyncMock()) as push,
        patch("api.auth.member.endpoints.audit_logger.log_security_event", AsyncMock()),
        patch("api.admin.routes.guardian.audit_logger.log_security_event", AsyncMock()),
        patch("api.admin.routes.guardian.schedule_dns_reapply") as reapply,
    ):
        yield push, reapply


def test_member_files_a_request_and_sees_only_their_own(routes, fake_db):
    push, _ = routes
    client = _member_client()
    resp = client.post(
        "/member/api/unlock-requests",
        json={"domain": "games.example.com", "reason": "homework"},
    )
    assert resp.status_code == 201 and resp.json()["created"] is True
    push.assert_awaited_once()
    again = client.post(
        "/member/api/unlock-requests", json={"domain": "games.example.com"}
    )
    assert again.json()["created"] is False
    push.assert_awaited_once()
    fake_db.kv["guardian:unlock:ffffffffffffffff"] = {
        "request_id": "ffffffffffffffff",
        "username": "mum",
        "domain": "news.example.com",
        "status": "pending",
        "created_at": "2026-09-26T10:00:00+00:00",
    }
    fake_db.sets["guardian:unlock_pending"].add("ffffffffffffffff")
    mine = client.get("/member/api/unlock-requests").json()["requests"]
    assert {r["domain"] for r in mine} == {"games.example.com"}
    assert not {"source_ip", "decided_by", "username"} & set(mine[0])


def test_member_bad_site_is_422(routes):
    resp = _member_client().post(
        "/member/api/unlock-requests", json={"domain": "not a site"}
    )
    assert resp.status_code == 422


def test_admin_approves_and_the_resolver_is_reapplied(routes, fake_db):
    _push, reapply = routes
    client = _member_client()
    rid = client.post(
        "/member/api/unlock-requests", json={"domain": "games.example.com"}
    ).json()["request"]["request_id"]
    admin = _admin_client()
    pending = admin.get("/admin/api/guardian/requests").json()
    assert [r["request_id"] for r in pending["requests"]] == [rid]
    resp = admin.post(
        f"/admin/api/guardian/requests/{rid}/approve", json={"minutes": 15}
    )
    assert resp.status_code == 200 and resp.json()["request"]["status"] == "approved"
    reapply.assert_called_once()
    assert fake_db.ttl[g._grant_key("kid", "games.example.com")] == 900
    assert admin.post(f"/admin/api/guardian/requests/{rid}/deny").status_code == 422


def test_admin_denies_without_reapply(routes):
    _push, reapply = routes
    rid = (
        _member_client()
        .post("/member/api/unlock-requests", json={"domain": "games.example.com"})
        .json()["request"]["request_id"]
    )
    resp = _admin_client().post(f"/admin/api/guardian/requests/{rid}/deny")
    assert resp.status_code == 200 and resp.json()["request"]["status"] == "denied"
    reapply.assert_not_called()


def test_admin_unknown_request_is_404(routes):
    assert (
        _admin_client()
        .post("/admin/api/guardian/requests/0123456789abcdef/approve", json={})
        .status_code
        == 404
    )


def test_a_member_cannot_reach_the_guardian_routes(routes):
    client = _admin_client(user=KID)
    assert client.get("/admin/api/guardian/requests").status_code == 403
    assert (
        client.post(
            "/admin/api/guardian/requests/0123456789abcdef/approve", json={}
        ).status_code
        == 403
    )


def test_admin_explicit_zero_minutes_is_refused_not_defaulted(routes):
    rid = (
        _member_client()
        .post("/member/api/unlock-requests", json={"domain": "games.example.com"})
        .json()["request"]["request_id"]
    )
    admin = _admin_client()
    assert (
        admin.post(
            f"/admin/api/guardian/requests/{rid}/approve", json={"minutes": 0}
        ).status_code
        == 422
    )
    assert (
        admin.post(
            f"/admin/api/guardian/requests/{rid}/approve", json={"minutes": "x"}
        ).status_code
        == 422
    )
    ok = admin.post(f"/admin/api/guardian/requests/{rid}/approve", json={})
    assert ok.status_code == 200


@pytest.mark.asyncio
async def test_entry_request_names_the_entry_and_its_site(fake_db):
    req, created = await g.create_request(
        "kid",
        "www.youtube.com",
        "",
        None,
        "youtube_channel",
        "https://www.youtube.com/@Some.Creator",
    )
    assert created
    assert (req.target_type, req.target, req.domain) == (
        "youtube_channel",
        "@Some.Creator",
        "www.youtube.com",
    )
    again, created2 = await g.create_request(
        "kid", "", "", None, "youtube_channel", "@some.creator"
    )
    assert not created2 and again.request_id == req.request_id
    _site, created3 = await g.create_request("kid", "www.youtube.com", "", None)
    assert created3


@pytest.mark.asyncio
async def test_entry_request_without_a_site_uses_the_platform(fake_db):
    req, _ = await g.create_request(
        "kid", "", "", None, "social_handle", "tiktok:@kid1"
    )
    assert req.domain == "tiktok.com" and req.target == "tiktok:kid1"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("target_type", "target"),
    [
        ("youtube_channel", "not a channel"),
        ("social_handle", "myspace:x"),
        ("youtube_video", "short"),
        ("keyword", "anything"),
    ],
)
async def test_bad_entries_are_refused(fake_db, target_type, target):
    with pytest.raises(g.GuardianError) as exc:
        await g.create_request("kid", "", "", None, target_type, target)
    assert exc.value.code == "invalid_target"


@pytest.mark.asyncio
async def test_entry_grant_reaches_the_browser_never_the_resolver(fake_db):
    site, _ = await g.create_request("kid", "games.example.com", "", None)
    entry, _ = await g.create_request(
        "kid", "youtube.com", "", None, "youtube_video", "https://youtu.be/dQw4w9WgXcQ"
    )
    await g.decide(site.request_id, True, "root", minutes=10)
    await g.decide(entry.request_id, True, "root", minutes=20)
    assert await g.active_grants() == {"kid": {"games.example.com"}}
    assert await g.active_entry_grants("kid") == [
        {"type": "youtube_video", "value": "dQw4w9WgXcQ"}
    ]
    shown = {(r.get("target_type"), r["domain"]) for r in await g.grants_for("kid")}
    assert shown == {(None, "games.example.com"), ("youtube_video", "youtube.com")}
    assert fake_db.ttl[g._grant_key("kid", "youtube_video:dQw4w9WgXcQ")] == 1200


def test_admin_approves_an_entry_without_reapplying_dns(routes, fake_db):
    _push, reapply = routes
    rid = (
        _member_client()
        .post(
            "/member/api/unlock-requests",
            json={
                "domain": "youtube.com",
                "target_type": "youtube_channel",
                "target": "@creator",
            },
        )
        .json()["request"]["request_id"]
    )
    with patch("api.browser.events.notify_browser_policy_dirty") as notify:
        resp = _admin_client().post(
            f"/admin/api/guardian/requests/{rid}/approve", json={"minutes": 15}
        )
    assert resp.status_code == 200
    assert resp.json()["request"]["target"] == "@creator"
    reapply.assert_not_called()
    notify.assert_called_once()
    assert notify.call_args.args[0] == ["kid"]


@pytest.mark.asyncio
async def test_video_grants_keep_case_and_profile_grants_fold(fake_db):
    first, _ = await g.create_request(
        "kid", "", "", None, "youtube_video", "abcDEFghi12"
    )
    second, created = await g.create_request(
        "kid", "", "", None, "youtube_video", "ABCdefGHI12"
    )
    assert created and first.request_id != second.request_id
    await g.decide(first.request_id, True, "admin", 10)
    await g.decide(second.request_id, True, "admin", 10)
    assert {e["value"] for e in await g.active_entry_grants("kid")} == {
        "abcDEFghi12",
        "ABCdefGHI12",
    }
    _, again = await g.create_request(
        "kid", "", "", None, "social_handle", "TikTok:Kid1"
    )
    _, dup = await g.create_request("kid", "", "", None, "social_handle", "tiktok:kid1")
    assert again and not dup


@pytest.mark.asyncio
async def test_entry_grant_holders_name_only_entry_grants(fake_db):
    site, _ = await g.create_request("kid", "games.example.com", "", None)
    video, _ = await g.create_request(
        "kid", "", "", None, "youtube_video", "dQw4w9WgXcQ"
    )
    await g.decide(site.request_id, True, "admin", 10)
    await g.decide(video.request_id, True, "admin", 10)
    assert await g.entry_grant_holders() == {"kid": {"youtube_video:dQw4w9WgXcQ"}}


def test_admin_extends_and_revokes_a_live_approval(routes):
    _, reapply = routes
    member = _member_client()
    rid = member.post(
        "/member/api/unlock-requests", json={"domain": "games.example.com"}
    ).json()["request"]["request_id"]
    admin = _admin_client()
    first = admin.post(
        f"/admin/api/guardian/requests/{rid}/approve", json={"minutes": 15}
    ).json()["request"]
    extended = admin.post(
        f"/admin/api/guardian/requests/{rid}/extend", json={"minutes": 30}
    )
    assert extended.status_code == 200
    assert datetime.fromisoformat(
        extended.json()["request"]["granted_until"]
    ) == datetime.fromisoformat(first["granted_until"]) + timedelta(minutes=30)
    assert admin.get("/admin/api/guardian/requests?status=all").json()["requests"][0][
        "active"
    ]
    ended = admin.post(f"/admin/api/guardian/requests/{rid}/revoke")
    assert ended.status_code == 200 and ended.json()["request"]["revoked_at"]
    assert not admin.get("/admin/api/guardian/requests?status=all").json()["requests"][
        0
    ]["active"]
    assert (
        admin.post(
            f"/admin/api/guardian/requests/{rid}/extend", json={"minutes": 15}
        ).status_code
        == 422
    )
    assert reapply.call_count == 3


@pytest.mark.parametrize("action", ["extend", "revoke"])
def test_members_cannot_change_approvals(routes, action):
    response = _admin_client(KID).post(
        f"/admin/api/guardian/requests/0123456789abcdef/{action}", json={"minutes": 15}
    )
    assert response.status_code == 403


@pytest.mark.parametrize("minutes", [0, -1, True, "15", 1.5])
def test_extend_route_requires_a_positive_integer_duration(routes, minutes):
    response = _admin_client().post(
        "/admin/api/guardian/requests/0123456789abcdef/extend",
        json={"minutes": minutes},
    )
    assert response.status_code == 422
