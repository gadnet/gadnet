from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.auth.roles.models import RoleDefaults
from api.network.dns_filter.models import PolicyAssignment, PolicyAssignmentScope
from api.network.dns_filter.unbound_config_generator import (
    EVERYONE_TARGET,
    ScopedDomainList,
)
from api.network.zones.models import ZoneType


def _scoped():
    lists = [
        ScopedDomainList(
            name="role-child",
            tag="gr_child",
            scope="role",
            targets=["child"],
            whitelist={"example.com", "games.example.com"},
            blacklist={"casino.example.com", "video.example.org"},
        ),
        ScopedDomainList(
            name="user-kid",
            tag="gu_kid",
            scope="user",
            targets=["kid"],
            blacklist={"ads.example.com"},
        ),
        ScopedDomainList(
            name="grant-kid",
            tag="gg_kid",
            scope="user",
            targets=["kid"],
            whitelist={"casino.example.com"},
            zone_lock_exempt=True,
        ),
        ScopedDomainList(
            name="everyone",
            tag="ga_everyone",
            scope="zone",
            targets=[EVERYONE_TARGET],
            blacklist={"games.example.com", "tracker.example.net"},
        ),
        ScopedDomainList(
            name="zone-guest",
            tag="gz_guest",
            scope="zone",
            targets=["guest"],
            blacklist={"news.example.org"},
        ),
        ScopedDomainList(
            name="user-mum",
            tag="gu_mum",
            scope="user",
            targets=["mum"],
            blacklist={"shop.example.org"},
        ),
        ScopedDomainList(
            name="policy-adults",
            tag="p_adults",
            scope="policy",
            targets=["adults"],
            blacklist={"chat.example.org"},
        ),
        ScopedDomainList(
            name="policy-all",
            tag="p_all",
            scope="policy",
            targets=["all"],
            blacklist={"video.example.org", "malware.example.net"},
        ),
        ScopedDomainList(
            name="source-bigfeed",
            tag="gs_big",
            scope="source",
            targets=[EVERYONE_TARGET],
            blacklist={f"d{i}.feed.example" for i in range(5)},
        ),
    ]
    assignments = [
        PolicyAssignment(
            policy_id="adults",
            scope=PolicyAssignmentScope.ALL,
            excluded_usernames=["kid"],
        ),
        PolicyAssignment(policy_id="all", scope=PolicyAssignmentScope.ALL),
    ]
    return lists, assignments


def _first_match(domain_lists, domain):
    labels = domain.split(".")
    suffixes = [".".join(labels[i:]) for i in range(len(labels))]
    for dl in domain_lists:
        if any(s in dl["allow"] for s in suffixes):
            return "allow", dl["name"]
        if any(s in dl["block"] for s in suffixes):
            return "block", dl["name"]
    return None, None


@pytest.fixture
def world():
    from api.browser.policy import invalidate_scoped_inputs
    from api.network.dns_filter.manager import dns_filter_manager

    invalidate_scoped_inputs()
    lists, assignments = _scoped()
    with patch(
        "api.core.database.db.get_user_by_username",
        AsyncMock(
            side_effect=lambda u: (
                {"username": u, "policy_roles": ["child"]} if u == "kid" else None
            )
        ),
    ), patch(
        "api.auth.roles.store.role_store.defaults_for",
        AsyncMock(return_value=RoleDefaults()),
    ), patch.object(
        dns_filter_manager, "get_assignments_for_user", AsyncMock(return_value=[])
    ), patch.object(
        dns_filter_manager, "get_assignments_for_role", AsyncMock(return_value=[])
    ), patch(
        "api.auth.guardian.active_grants",
        AsyncMock(return_value={"kid": {"casino.example.com"}}),
    ), patch(
        "api.browser.policy._safe_search_for", AsyncMock(return_value=False)
    ), patch(
        "api.browser.policy._blocked_categories", AsyncMock(return_value=[])
    ), patch(
        "api.network.dns_filter.domain_lookup.load_scoped_inputs",
        AsyncMock(return_value=(lists, [], assignments)),
    ), patch(
        "api.browser.policy.feed_max_entries",
        return_value=4,
    ):
        yield lists, assignments
    invalidate_scoped_inputs()


@pytest.mark.asyncio
async def test_domain_lists_follow_the_resolver_order(world):
    from api.browser.policy import effective_policy_for_user

    snap = await effective_policy_for_user("kid")
    names = [dl["name"] for dl in snap["domain_lists"]]
    assert names == ["grant-kid", "user-kid", "role-child", "everyone", "policy-all"]
    assert snap["home_only_lists"] == [
        {"scope": "source", "name": "source-bigfeed", "reason": "too_large"}
    ]
    assert snap["domain_lists"][0] == {
        "scope": "user",
        "name": "grant-kid",
        "allow": ["casino.example.com"],
        "block": [],
    }
    assert "domain_rules" in snap
    assert snap["exceptions"] == ["casino.example.com"]


@pytest.mark.asyncio
async def test_common_zone_blocks_follow_the_person_and_keep_guardian_exceptions(world):
    from api.browser.policy import effective_policy_for_user
    from api.network.zones.manager import zone_manager

    lists, _ = world
    common = {"onet.pl", "casino.example.com", "with-exception.example.org"}
    zones = [
        SimpleNamespace(zone_id="guest", zone_type=ZoneType.GUEST),
        SimpleNamespace(zone_id="trusted", zone_type=ZoneType.TRUSTED),
        SimpleNamespace(zone_id="isolation", zone_type=ZoneType.ISOLATED),
    ]
    guest = next(item for item in lists if item.name == "zone-guest")
    guest.blacklist = guest.blacklist | common
    guest.whitelist = {"news.with-exception.example.org"}
    lists.append(
        ScopedDomainList(
            name="zone-trusted",
            tag="gz_trusted",
            scope="zone",
            targets=["trusted"],
            blacklist=common,
        )
    )
    with patch.object(
        zone_manager, "list_zone_definitions", AsyncMock(return_value=zones)
    ):
        snap = await effective_policy_for_user("kid")

    assert _first_match(snap["domain_lists"], "www.onet.pl") == ("block", "all-zones")
    assert _first_match(snap["domain_lists"], "casino.example.com") == (
        "allow",
        "grant-kid",
    )
    assert _first_match(snap["domain_lists"], "news.example.org") == (None, None)
    assert _first_match(snap["domain_lists"], "with-exception.example.org") == (
        None,
        None,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "domain, expected",
    [
        ("ads.example.com", "block"),
        ("games.example.com", "allow"),
        ("casino.example.com", "allow"),
        ("video.example.org", "block"),
        ("tracker.example.net", "block"),
        ("malware.example.net", "block"),
        ("chat.example.org", None),
        ("news.example.org", None),
        ("shop.example.org", None),
    ],
)
async def test_domain_lists_decide_like_decide_for_person(world, domain, expected):
    from api.browser.policy import effective_policy_for_user
    from api.network.dns_filter.domain_lookup import LookupInputs, decide_for_person

    lists, assignments = world
    snap = await effective_policy_for_user("kid")
    action, source = _first_match(snap["domain_lists"], domain)
    assert action == expected

    inputs = LookupInputs(lists, [], assignments, {}, {"child": {"kid"}})
    verdict = await decide_for_person(domain, "kid", None, inputs)
    router = "block" if verdict.blocked else "allow" if verdict.whitelisted else None
    assert router == action
    if action is not None:
        assert verdict.source.split(":", 1)[1] == source


@pytest.mark.asyncio
async def test_language_is_the_router_ui_language(world):
    from api.browser.policy import effective_policy_for_user

    with patch("api.i18n.translator.get_configured_language", return_value="pl"):
        pl = await effective_policy_for_user("kid")
    with patch("api.i18n.translator.get_configured_language", return_value="en"):
        en = await effective_policy_for_user("kid")
    assert pl["language"] == "pl" and en["language"] == "en"
    assert pl["version"] != en["version"]


@pytest.mark.asyncio
async def test_scoped_lists_are_loaded_once_and_dropped_on_a_dirty_signal(world):
    import asyncio

    from api.browser.events import wake_streams
    from api.browser.policy import effective_policy_for_user

    lists, assignments = world
    load = AsyncMock(return_value=(lists, [], assignments))
    with patch("api.network.dns_filter.domain_lookup.load_scoped_inputs", load):
        await asyncio.gather(*(effective_policy_for_user("kid") for _ in range(5)))
        await effective_policy_for_user("kid")
        assert load.await_count == 1

        wake_streams("*")
        await effective_policy_for_user("kid")
        assert load.await_count == 2


@pytest.mark.asyncio
async def test_a_change_during_a_load_is_not_cached(world):
    from api.browser.policy import effective_policy_for_user, invalidate_scoped_inputs

    lists, assignments = world

    async def load_then_change():
        invalidate_scoped_inputs()
        return (lists, [], assignments)

    load = AsyncMock(side_effect=load_then_change)
    with patch("api.network.dns_filter.domain_lookup.load_scoped_inputs", load):
        await effective_policy_for_user("kid")
        await effective_policy_for_user("kid")
    assert load.await_count == 2


@pytest.mark.asyncio
async def test_unloadable_lists_leave_the_key_out(world):
    from api.browser.policy import effective_policy_for_user

    with patch(
        "api.network.dns_filter.domain_lookup.load_scoped_inputs",
        AsyncMock(side_effect=RuntimeError("redis down")),
    ):
        snap = await effective_policy_for_user("kid")
    assert "domain_lists" not in snap
    assert "domain_rules" in snap


@pytest.mark.asyncio
async def test_a_large_named_list_stays_home_only_too(world):
    from api.browser.policy import effective_policy_for_user

    with patch("api.browser.policy.feed_max_entries", return_value=3):
        snap = await effective_policy_for_user("kid")
    names = [dl["name"] for dl in snap["domain_lists"]]
    assert "role-child" not in names
    assert {"scope": "role", "name": "role-child", "reason": "too_large"} in snap[
        "home_only_lists"
    ]


@pytest.mark.asyncio
async def test_snapshot_offers_ai_agents_through_the_public_path(world):
    from api.browser.policy import effective_policy_for_user
    from api.network.dns_filter.category_manager import category_manager

    lists, _assignments = world
    lists.append(
        ScopedDomainList(
            name="user-kid-ai",
            tag="gu_kid_ai",
            scope="user",
            targets=["kid"],
            blacklist={"claude.ai"},
        )
    )
    with patch(
        "api.browser.content_blocking._zone_inputs",
        AsyncMock(return_value=({}, {})),
    ), patch(
        "api.network.ai_access.service.browser_page_controls",
        AsyncMock(return_value=[]),
    ), patch.object(
        category_manager,
        "_build_zone_inputs",
        AsyncMock(return_value=({}, {}, {})),
    ), patch(
        "api.auth.roles.store.role_store.members_by_role",
        AsyncMock(return_value={"child": {"kid"}}),
    ):
        snap = await effective_policy_for_user("kid", "192.168.1.40")
    ids = {a["service"] for a in snap["ai_access"]["agents"]}
    assert {"chatgpt", "gemini"} <= ids
    assert "claude" not in ids
