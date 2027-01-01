from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.auth.models import User
from api.auth.roles.models import RoleDefaults
from api.network.dns_filter.models import (
    ContentBlockingDefaults,
    CustomDomainList,
    CustomListAction,
    CustomListAssignment,
    CustomListAssignmentScope,
    ListType,
)


def _list(list_id, name, entry_type, entries, **kw):
    return CustomDomainList(
        list_id=list_id,
        name=name,
        list_type=ListType.BLACKLIST,
        entry_type=entry_type,
        domains=entries,
        domain_count=len(entries),
        **kw,
    )


LISTS = {
    "kw-user": _list("kw-user", "Kid words", "keyword", ["Creator One"]),
    "kw-role": _list(
        "kw-role",
        "Child words",
        "keyword",
        ["Horror"],
        keyword_match=["text"],
        keyword_action="hide_element",
    ),
    "yt-role": _list(
        "yt-role",
        "Channels",
        "youtube_channel",
        ["@badchannel", "UCabcdefghijklmnopqrstuv|@renamed"],
    ),
    "dom-role": _list(
        "dom-role", "Games", "domain", ["games.example.com", "casino.example.com"]
    ),
    "dom-user": _list("dom-user", "Homework", "domain", ["school.example.com"]),
    "yt-allow": _list(
        "yt-allow",
        "Good channels",
        "youtube_channel",
        ["UCbbbbbbbbbbbbbbbbbbbbbb|@good"],
    ),
    "soc-allow": _list("soc-allow", "Friends", "social_handle", ["x:friend"]),
    "url-allow": _list("url-allow", "Pages", "url_pattern", ["example.com/ok/*"]),
}


def _assign(list_id, scope, action="block", **target):
    return CustomListAssignment(
        list_id=list_id,
        scope=scope,
        action=CustomListAction(action),
        **target,
    )


USER_ASSIGNMENTS = [
    _assign("kw-user", CustomListAssignmentScope.USER, username="kid"),
    _assign("dom-user", CustomListAssignmentScope.USER, "allow", username="kid"),
    _assign("yt-allow", CustomListAssignmentScope.USER, "allow", username="kid"),
    _assign("soc-allow", CustomListAssignmentScope.USER, "allow", username="kid"),
    _assign("url-allow", CustomListAssignmentScope.USER, "allow", username="kid"),
]
ROLE_ASSIGNMENTS = {
    "child": [
        _assign("kw-role", CustomListAssignmentScope.ROLE, role="child"),
        _assign("yt-role", CustomListAssignmentScope.ROLE, role="child"),
        _assign("dom-role", CustomListAssignmentScope.ROLE, role="child"),
    ]
}


_SETTINGS = SimpleNamespace(
    content_blocking=ContentBlockingDefaults(
        enabled=True, lists=["easylist", "pl-anti-adblock"]
    )
)


@pytest.fixture
def world():
    from api.network.dns_filter.manager import dns_filter_manager

    lists = dict(LISTS)
    grants = {"kid": {"casino.example.com"}}
    entry_grants = {
        "kid": [
            {"type": "youtube_channel", "value": "@Renamed"},
            {"type": "social_handle", "value": "tiktok:kid1"},
        ]
    }

    async def _get_list(list_id):
        return lists.get(list_id)

    async def _role_assignments(slug):
        return ROLE_ASSIGNMENTS.get(slug, [])

    with patch(
        "api.core.database.db.get_user_by_username",
        AsyncMock(
            side_effect=lambda u: (
                {"username": u, "policy_roles": ["child"]}
                if u == "kid"
                else {"username": u, "roles": ["admin"]} if u == "mom" else None
            )
        ),
    ), patch(
        "api.auth.roles.store.role_store.defaults_for",
        AsyncMock(
            return_value=RoleDefaults(
                keyword_match_default=["url", "metadata", "text"],
                browser_only_default=True,
            )
        ),
    ), patch.object(
        dns_filter_manager,
        "get_assignments_for_user",
        AsyncMock(return_value=USER_ASSIGNMENTS),
    ), patch.object(
        dns_filter_manager,
        "get_assignments_for_role",
        AsyncMock(side_effect=_role_assignments),
    ), patch.object(
        dns_filter_manager, "get_custom_list", AsyncMock(side_effect=_get_list)
    ), patch(
        "api.auth.guardian.active_grants", AsyncMock(side_effect=lambda: grants)
    ), patch(
        "api.auth.guardian.active_entry_grants",
        AsyncMock(side_effect=lambda u: entry_grants.get(u, [])),
    ), patch(
        "api.browser.policy._safe_search_for", AsyncMock(return_value=True)
    ), patch(
        "api.network.dns_filter.manager.dns_filter_manager.get_settings",
        AsyncMock(return_value=_SETTINGS),
    ), patch(
        "api.browser.content_blocking._zone_inputs", AsyncMock(return_value=({}, {}))
    ), patch(
        "api.browser.policy._blocked_categories",
        AsyncMock(return_value=["games", "gambling"]),
    ):
        yield lists


@pytest.mark.asyncio
async def test_router_address_and_admin_port_follow_configuration(world):
    from api.browser.policy import effective_policy_for_user

    with patch("api.browser.policy.router_hostname", return_value="dom.example"), patch(
        "api.browser.policy._get_system_value",
        side_effect=lambda key, default=None, *args, **kwargs: (
            9443 if key == "GADNET_PORT" else default
        ),
    ):
        first = await effective_policy_for_user("mom")
        member = await effective_policy_for_user("kid")
    assert first["router_host"] == "dom.example"
    assert first["router_admin_port"] == 9443
    assert member["router_host"] == "dom.example"
    assert "router_admin_port" not in member
    with patch("api.browser.policy.router_hostname", return_value="dom.example"), patch(
        "api.browser.policy._get_system_value",
        side_effect=lambda key, default=None, *args, **kwargs: (
            10443 if key == "GADNET_PORT" else default
        ),
    ):
        second = await effective_policy_for_user("mom")
    assert second["router_admin_port"] == 10443
    assert second["version"] != first["version"]


@pytest.mark.asyncio
async def test_snapshot_merges_user_and_role_lists_by_entry_type(world):
    from api.browser.policy import effective_policy_for_user

    snap = await effective_policy_for_user("kid")
    assert snap["roles"] == ["child"]
    assert snap["role_defaults"]["browser_only_default"] is True
    assert "session_policy" not in snap["role_defaults"]

    by_term = {k["term"]: k for k in snap["keywords"]}
    assert by_term["Creator One"]["match"] == ["url", "metadata", "text"]
    assert by_term["Creator One"]["action"] == "auto"
    assert by_term["Creator One"]["source"]["scope"] == "user"
    assert by_term["Horror"]["match"] == ["text"]
    assert by_term["Horror"]["action"] == "hide_element"
    assert by_term["Horror"]["source"] == {
        "scope": "role",
        "target": "child",
        "list": "Child words",
    }

    assert snap["youtube_channels"] == [
        "@badchannel",
        "UCabcdefghijklmnopqrstuv",
        "@renamed",
    ]
    assert snap["url_patterns"] == [] and snap["social_handles"] == []
    assert snap["domain_rules"]["block"] == ["games.example.com"]
    assert snap["domain_rules"]["allow"] == ["casino.example.com", "school.example.com"]
    assert snap["exceptions"] == ["casino.example.com"]
    assert snap["safe_search"] is True
    assert snap["blocked_categories"] == ["games", "gambling"]
    assert "ytd-rich-item-renderer" in snap["container_selectors"]
    assert snap["script_version"] >= 1
    blocking = snap["content_blocking"]
    assert blocking["enabled"] is True
    assert blocking["lists"] == ["easylist", "pl-anti-adblock", "ubo-resources"]
    assert blocking["cookie_banners"] in ("reject", "hide", "off")
    assert blocking["allow_site_pause"] is True


@pytest.mark.asyncio
async def test_version_is_a_content_hash(world):
    from api.browser.policy import effective_policy_for_user

    first = await effective_policy_for_user("kid")
    second = await effective_policy_for_user("kid")
    assert first["version"] == second["version"]
    world["kw-user"] = _list(
        "kw-user", "Kid words", "keyword", ["Creator One", "Creator Two"]
    )
    third = await effective_policy_for_user("kid")
    assert third["version"] != first["version"]


@pytest.mark.asyncio
async def test_unknown_user_has_no_snapshot(world):
    from api.browser.policy import effective_policy_for_user

    assert await effective_policy_for_user("ghost") is None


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


def _client(user: User) -> TestClient:
    from api.auth.dependencies import get_current_user_from_request
    from api.browser.routes import browser_admin_router, browser_router

    app = FastAPI()
    app.include_router(browser_router)
    app.include_router(browser_admin_router, prefix="/admin/api")
    app.dependency_overrides[get_current_user_from_request] = lambda: user
    return TestClient(app)


def test_member_gets_their_own_snapshot_with_etag_and_304(world):
    client = _client(KID)
    resp = client.get("/browser/policy")
    assert resp.status_code == 200
    body = resp.json()
    assert body["username"] == "kid"
    etag = resp.headers["etag"]
    assert etag == f'"{body["version"]}"'
    assert resp.headers["cache-control"] == "private, no-cache"
    again = client.get("/browser/policy", headers={"If-None-Match": etag})
    assert again.status_code == 304 and again.content == b""


def test_admin_preview_is_admin_only(world):
    assert (
        _client(ROOT).get("/admin/api/browser/policy/kid").json()["username"] == "kid"
    )
    assert _client(ROOT).get("/admin/api/browser/policy/ghost").status_code == 404
    assert _client(KID).get("/admin/api/browser/policy/kid").status_code == 403


def test_browser_paths_are_not_redirected_on_the_admin_host():
    from api.infrastructure.middleware.admin_cert import AdminCertificateMiddleware

    assert "/browser/" in AdminCertificateMiddleware.BYPASS_PATHS


@pytest.mark.asyncio
async def test_entry_grants_widen_a_channel_to_its_aliases_and_never_reach_dns(world):
    from api.browser.policy import effective_policy_for_user

    snap = await effective_policy_for_user("kid")
    assert snap["entry_grants"] == [
        {"type": "youtube_channel", "value": "@Renamed"},
        {"type": "youtube_channel", "value": "UCabcdefghijklmnopqrstuv"},
        {"type": "youtube_channel", "value": "@renamed"},
        {"type": "social_handle", "value": "tiktok:kid1"},
    ]
    assert snap["exceptions"] == ["casino.example.com"]


@pytest.mark.asyncio
async def test_entry_grants_fail_closed(world):
    from api.browser.policy import effective_policy_for_user

    with patch(
        "api.auth.guardian.active_entry_grants",
        AsyncMock(side_effect=RuntimeError("redis down")),
    ):
        snap = await effective_policy_for_user("kid")
    assert snap["entry_grants"] == []


@pytest.mark.asyncio
async def test_snapshot_carries_the_social_site_rules(world):
    from api.browser.policy import effective_policy_for_user

    snap = await effective_policy_for_user("kid")
    rules = snap["social_rules"]
    by_name = {p["platform"]: p for p in rules["platforms"]}
    assert {"youtube", "x", "instagram", "tiktok", "reddit"} <= set(by_name)
    youtube = by_name["youtube"]
    assert {"path": "/@{h}", "key": "@{h}"} in youtube["profile_paths"]
    assert youtube["page_owner"][0]["paths"][0] == "/watch"
    assert any(
        "ytd-comment-thread-renderer" in i["container"] for i in youtube["items"]
    )


@pytest.mark.asyncio
async def test_allow_assignments_switch_a_site_to_only_these(world):
    from api.browser.policy import effective_policy_for_user

    snap = await effective_policy_for_user("kid")
    assert snap["youtube_channels_allow"] == ["UCbbbbbbbbbbbbbbbbbbbbbb", "@good"]
    assert snap["social_handles_allow"] == ["x:friend"]
    assert snap["youtube_videos_allow"] == []
    assert "x:friend" not in snap["social_handles"]
    assert "@good" not in snap["youtube_channels"]
    assert snap["url_patterns"] == []


@pytest.mark.asyncio
async def test_developer_tools_are_off_unless_allowed_and_change_the_version(world):
    from api.browser.policy import effective_policy_for_user

    with patch("api.browser.devtools.enabled", AsyncMock(return_value=False)):
        off = await effective_policy_for_user("mom")
    with patch("api.browser.devtools.enabled", AsyncMock(return_value=True)):
        on = await effective_policy_for_user("mom")
    assert off["devtools"] is False and on["devtools"] is True
    assert off["version"] != on["version"]


@pytest.mark.asyncio
async def test_keyword_matching_mode_and_forms_reach_clients(world):
    from api.browser.policy import effective_policy_for_user

    legacy = await effective_policy_for_user("kid")
    assert legacy["script_version"] == 1
    named = world["kw-user"].model_copy(deep=True)
    world["kw-user"] = named
    named.keyword_matching = "inflections"
    named.keyword_variants = {term: [term, term + " test"] for term in named.domains}
    updated = await effective_policy_for_user("kid")
    assert updated["script_version"] == 2
    for entry in updated["keywords"]:
        if entry["source"]["scope"] == "user":
            assert entry["matching"] == "inflections"
            assert entry["variants"] == named.keyword_variants[entry["term"]]
    assert updated["version"] != legacy["version"]
