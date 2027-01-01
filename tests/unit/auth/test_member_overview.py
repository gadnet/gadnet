from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.auth.member import overview
from api.auth.models import User

NOW = datetime.now(UTC)
FRESH = (NOW - timedelta(seconds=20)).isoformat()
STALE = (NOW - timedelta(days=2)).isoformat()


def _fresh() -> str:
    return (datetime.now(UTC) - timedelta(seconds=20)).isoformat()


PHONE = "aa:bb:cc:dd:ee:01"
TABLET = "aa:bb:cc:dd:ee:02"
FRIEND = "aa:bb:cc:dd:ee:09"


def _user(name: str, roles: list[str] | None = None) -> User:
    return User(
        username=name,
        full_name=name.title(),
        email=f"{name}@gadnet.local",
        hashed_password="",
        roles=roles or ["user"],
    )


KID = _user("kid")
OPERATOR = _user("kid", ["user", "operator"])

SESSIONS = [
    {
        "username": "kid",
        "device_mac": PHONE.upper(),
        "zone": "trusted",
        "login_time": FRESH,
        "expires_at": None,
        "is_active": True,
    },
    {
        "username": "mum",
        "device_mac": TABLET,
        "zone": "trusted",
        "login_time": FRESH,
        "expires_at": None,
        "is_active": True,
    },
    {
        "username": "kid",
        "device_mac": FRIEND,
        "zone": "guest",
        "login_time": FRESH,
        "expires_at": None,
        "is_active": True,
    },
    {
        "username": "mum",
        "device_mac": FRIEND,
        "zone": "guest",
        "login_time": FRESH,
        "expires_at": None,
        "is_active": True,
    },
]

LEASES = {PHONE: "10.0.0.31", TABLET: "10.0.0.32", FRIEND: "10.0.0.40"}


def _info(mac: str) -> dict:
    return {
        PHONE: {
            "hostname": "kids-phone",
            "device_type": "phone",
            "is_online": True,
            "last_seen": _fresh(),
        },
        TABLET: {
            "hostname": "kids-tablet",
            "device_type": "tablet",
            "is_online": True,
            "last_seen": STALE,
        },
        FRIEND: {
            "hostname": "friend-laptop",
            "device_type": "laptop",
            "is_online": True,
            "last_seen": _fresh(),
        },
    }[mac]


@pytest.fixture
def devices_env():
    async def _mget(keys):
        out = []
        for key in keys:
            mac = key.split(":", 1)[1]
            out.append(_info(mac) if key.startswith("device_info:") else None)
        return out

    db = MagicMock()
    db.mget = AsyncMock(side_effect=_mget)
    db.get_user_by_username = AsyncMock(
        side_effect=lambda u: {"username": u, "full_name": u.title() + " Smith"}
    )
    with patch.object(overview, "db", db), patch.object(
        overview, "_owned_macs", AsyncMock(return_value=[PHONE, TABLET])
    ), patch.object(overview, "_leases", AsyncMock(return_value=LEASES)), patch.object(
        overview,
        "_assignments",
        AsyncMock(
            return_value={
                PHONE: {
                    "zone_id": "trusted",
                    "zone_name": "Trusted",
                    "browser_only": True,
                },
            }
        ),
    ):
        yield db


async def _devices(viewer, current_ip="10.0.0.31", browsers=None):
    return await overview.devices_summary(viewer, current_ip, SESSIONS, browsers or [])


@pytest.mark.asyncio
async def test_devices_are_named_zoned_and_online_by_the_admin_rule(devices_env):
    data = await _devices(KID)
    by_mac = {d["mac"]: d for d in data["devices"]}
    assert set(by_mac) == {PHONE, TABLET}
    phone, tablet = by_mac[PHONE], by_mac[TABLET]
    assert phone["name"] == "kids-phone" and phone["icon"] == "smartphone"
    assert phone["zone_name"] == "Trusted" and phone["browser_only"] is True
    assert phone["online"] is True and phone["this_device"] is True
    assert tablet["online"] is False
    assert data["devices"][0]["mac"] == PHONE


@pytest.mark.asyncio
async def test_member_sees_only_that_someone_else_is_signed_in(devices_env):
    data = await _devices(KID)
    tablet = next(d for d in data["devices"] if d["mac"] == TABLET)
    (other,) = tablet["sessions"]
    assert other["mine"] is False
    assert "who" not in other and "device_mac" not in other


@pytest.mark.asyncio
async def test_operator_sees_who_is_signed_in(devices_env):
    data = await _devices(OPERATOR)
    tablet = next(d for d in data["devices"] if d["mac"] == TABLET)
    assert tablet["sessions"][0]["who"] == "Mum Smith"


@pytest.mark.asyncio
async def test_device_in_hand_that_is_not_owned_shows_only_own_sign_in(devices_env):
    data = await _devices(KID, current_ip="10.0.0.40")
    here = data["this_device"]
    assert here["owned"] is False and here["name"] == "friend-laptop"
    assert [s["mine"] for s in here["sessions"]] == [True]
    assert [s["zone"] for s in data["sessions_elsewhere"]] == ["guest"]


@pytest.mark.asyncio
async def test_browser_active_from_a_fresh_paired_session(devices_env):
    browsers = [{"last_seen_ip": "10.0.0.32", "last_seen_at": _fresh()}]
    data = await _devices(KID, browsers=browsers)
    tablet = next(d for d in data["devices"] if d["mac"] == TABLET)
    assert tablet["browser_active"] is True
    assert tablet["online"] is True

    stale = [{"last_seen_ip": "10.0.0.32", "last_seen_at": STALE}]
    data = await _devices(KID, browsers=stale)
    tablet = next(d for d in data["devices"] if d["mac"] == TABLET)
    assert tablet["browser_active"] is False


@pytest.mark.asyncio
async def test_owned_macs_survive_an_expired_index():
    rows = {
        "device_ownership:aa:bb:cc:dd:ee:02": {"owner": "kid"},
        "device_ownership:aa:bb:cc:dd:ee:03": {"owner": "mum"},
    }

    async def _scan(match):
        for key in rows:
            yield key

    db = MagicMock()
    db.scan_iter = _scan
    db.get = AsyncMock(side_effect=lambda k: rows.get(k))
    manager = SimpleNamespace(
        ownership_key_prefix="device_ownership:",
        get_user_devices=AsyncMock(return_value=["AA-BB-CC-DD-EE-01"]),
    )
    with patch.object(overview, "db", db), patch(
        "api.devices.ownership.device_ownership_manager", manager
    ):
        assert await overview._owned_macs(KID) == [PHONE, TABLET]


@pytest.mark.asyncio
async def test_owned_macs_follow_the_uuid_not_a_reused_name():
    rows = {
        "device_ownership:aa:bb:cc:dd:ee:02": {
            "owner": "old-kid",
            "owner_uuid": KID.uuid,
        },
        "device_ownership:aa:bb:cc:dd:ee:03": {
            "owner": "kid",
            "owner_uuid": "gone-uuid",
        },
    }

    async def _scan(match):
        for key in rows:
            yield key

    db = MagicMock()
    db.scan_iter = _scan
    db.get = AsyncMock(side_effect=lambda k: rows.get(k))
    manager = SimpleNamespace(
        ownership_key_prefix="device_ownership:",
        get_user_devices=AsyncMock(return_value=[]),
    )
    with patch.object(overview, "db", db), patch(
        "api.devices.ownership.device_ownership_manager", manager
    ):
        assert await overview._owned_macs(KID) == [TABLET]


def test_paired_browser_view_hides_key_and_address():
    record = {
        "session_id": "s1",
        "key_thumbprint": "thumb",
        "last_seen_ip": "10.0.0.31",
        "last_seen_at": FRESH,
        "device_label": "Pixel",
        "key_protection": "keystore",
        "created_at": STALE,
    }
    view = overview._browser_view(record, "10.0.0.31", NOW)
    assert view["online"] is True and view["on_this_device"] is True
    assert not {"session_id", "key_thumbprint", "last_seen_ip"} & set(view)


def test_policy_summary_counts_and_never_carries_lists():
    snapshot = {
        "keywords": [{"term": "a"}, {"term": "b"}],
        "youtube_channels": ["c1"],
        "youtube_videos": ["v1", "v2"],
        "domain_rules": {"block": ["x.com"], "allow": ["ok.com"]},
        "domain_lists": [{"name": "Ads", "block": ["a.com", "b.com"], "allow": []}],
        "home_only_lists": [{"name": "Big list"}],
        "safe_search": True,
        "blocked_categories": ["gambling"],
        "role_defaults": {"browser_mode": "browser", "guardian_ask": True},
        "content_blocking": {"enabled": True, "cookie_banners": "hide"},
        "gateway": {"enabled": True, "port": 8446},
    }
    summary = overview.summarise_policy(snapshot)
    assert summary["keywords"] == 2 and summary["youtube"] == 3
    assert summary["blocked_sites"] == 3 and summary["allowed_sites"] == 1
    assert summary["lists"] == ["Ads", "Big list"]
    assert summary["gateway"] is True and summary["safe_search"] is True
    assert "x.com" not in repr(summary) and "a.com" not in repr(summary)
    assert overview.summarise_policy(None) == {"available": False}


@pytest.mark.asyncio
async def test_lan_resources_are_the_persons_own_without_address():
    from api.browser.remote_config import RemoteSettings

    records = [
        {
            "id": "r1",
            "label": "NAS",
            "service": "smb",
            "port": 445,
            "users": ["kid"],
            "device_mac": PHONE,
            "enabled": True,
        },
        {
            "id": "r2",
            "label": "Camera",
            "service": "https",
            "port": 443,
            "users": ["kid"],
            "device_mac": TABLET,
            "enabled": True,
        },
        {
            "id": "r3",
            "label": "Mum's PC",
            "service": "rdp",
            "port": 3389,
            "users": ["mum"],
            "device_mac": FRIEND,
            "enabled": True,
        },
    ]
    snap = SimpleNamespace(
        candidates=[{"device_mac": PHONE, "current_ip": "10.0.0.31"}],
        leases={PHONE: "10.0.0.31"},
        router_addresses={"10.0.0.1"},
    )
    db = MagicMock()
    db.get_user_by_username = AsyncMock(return_value={"uuid": KID.uuid})
    with patch.object(overview, "db", db), patch(
        "api.browser.remote_config.get_settings",
        AsyncMock(return_value=RemoteSettings(requested_enabled=True)),
    ), patch(
        "api.browser.remote_config.list_resources", AsyncMock(return_value=records)
    ), patch(
        "api.browser.remote_admission.snapshot", AsyncMock(return_value=snap)
    ), patch(
        "api.browser.remote_policy.admit",
        return_value={"address": "10.0.0.31", "port": 445},
    ), patch(
        "api.devices.identity.resolve_identities", AsyncMock(return_value={})
    ):
        data = await overview.lan_resources(KID)
    labels = [i["label"] for i in data["items"]]
    assert labels == ["NAS", "Camera"]
    nas, camera = data["items"]
    assert nas["available"] is True and camera["reason"] == "offline"
    assert "10.0.0.31" not in repr(data)


def test_installers_are_refused_to_guest_and_isolation_addresses():
    with patch("api.onboarding.hosting.download_refused_for", return_value=True):
        data = overview.install_links("10.0.0.200", "Mozilla/5.0 (Linux; Android 14)")
    assert data == {"available": True, "refused": True, "platform": "android"}


def test_installers_link_the_household_onboarding_host():
    with patch(
        "api.onboarding.hosting.download_refused_for", return_value=False
    ), patch(
        "api.onboarding.client_apps.latest_apps",
        return_value={"windows": {"filename": "gb.exe", "version": "0.2.22"}},
    ), patch(
        "api.onboarding.routes.setup_payload", return_value={"host": "gadnet.lan"}
    ):
        data = overview.install_links("10.0.0.31", "Windows NT 10.0")
    assert data["platform"] == "windows"
    assert data["apps"]["windows"]["url"].endswith("/apps/windows/gb.exe")
    assert data["apps"]["windows"]["url"].startswith("https://onboarding.")
    assert data["setup_uri"].startswith("gadnet-browser://setup?")


@pytest.mark.asyncio
async def test_a_failing_source_does_not_blank_the_page():
    with patch.object(
        overview, "_session_records", AsyncMock(return_value=[])
    ), patch.object(
        overview, "browser_sessions", AsyncMock(return_value=[])
    ), patch.object(
        overview, "account_summary", AsyncMock(side_effect=RuntimeError("redis down"))
    ), patch.object(
        overview,
        "devices_summary",
        AsyncMock(return_value={"available": True, "devices": []}),
    ), patch(
        "api.auth.guardian.grants_for", AsyncMock(return_value=[])
    ):
        account, devices, grants = await overview.me_overview(KID, "10.0.0.31")
    assert account == {"available": False}
    assert devices["available"] is True and grants == []


def test_member_request_view_hides_address_and_guardian():
    from api.auth.guardian import UnlockRequest, member_request_view

    req = UnlockRequest(
        request_id="r1",
        username="kid",
        domain="example.com",
        source_ip="10.0.0.31",
        status="approved",
        created_at=NOW,
        decided_by="mum",
        decided_at=NOW,
        granted_until=NOW + timedelta(hours=1),
    )
    view = member_request_view(req)
    assert view["domain"] == "example.com" and view["granted_until"]
    assert not {"source_ip", "decided_by", "username"} & set(view)


@pytest.mark.asyncio
async def test_grants_for_returns_only_that_persons_grants():
    from api.auth import guardian

    rows = [
        {"username": "kid", "domain": "b.com", "until": "2026-10-05T20:00:00+00:00"},
        {"username": "kid:x", "domain": "leak.com", "until": "2026-10-05T19:00:00"},
        {"username": "kid", "domain": "a.com", "until": "2026-10-05T18:00:00+00:00"},
    ]
    db = MagicMock()
    db.scan = AsyncMock(return_value=(0, ["k1", "k2", "k3"]))
    db.mget = AsyncMock(return_value=rows)
    with patch.object(guardian, "db", db):
        grants = await guardian.grants_for("kid")
    assert [g["domain"] for g in grants] == ["a.com", "b.com"]
    assert db.scan.await_args.kwargs["match"] == "guardian:grant:kid:*"


def test_browser_route_answers_the_overview_for_the_caller():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from api.auth.dependencies import get_current_user_from_request
    from api.auth.member import member_router

    app = FastAPI()
    app.include_router(member_router)
    app.dependency_overrides[get_current_user_from_request] = lambda: KID
    payload = {"browser": {"available": True}, "lan_resources": {}, "install": {}}
    with patch.object(
        overview, "browser_overview", AsyncMock(return_value=payload)
    ) as built:
        resp = TestClient(app).get("/member/api/browser", headers={"User-Agent": "UA"})
    assert resp.status_code == 200 and resp.json()["browser"] == {"available": True}
    assert built.await_args.args[0] is KID and built.await_args.args[2] == "UA"
