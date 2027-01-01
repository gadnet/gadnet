from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.network.dns_filter.models import (
    ContentBlockingDefaults,
    ContentBlockingRules,
    DomainFilterPolicy,
    DomainFilterPolicyUpdate,
    OverrideDirection,
    PolicyAssignment,
    PolicyAssignmentScope,
)

S = PolicyAssignmentScope
HOME_IP = "192.168.10.50"
ZONES = {"kids": ["192.168.10.0/24"], "guest": ["192.168.20.0/24"]}
DEVICES = {"tablet-1": HOME_IP}


def _defaults(**kw) -> ContentBlockingDefaults:
    base = {
        "enabled": True,
        "lists": ["easylist", "pl-ads"],
        "cookie_banners": "reject",
        "third_party_cookies": "block",
        "stealth": "generic",
        "allow_site_pause": True,
    }
    base.update(kw)
    return ContentBlockingDefaults(**base)


def _policy(pid: str, active: bool = True, **rules) -> DomainFilterPolicy:
    return DomainFilterPolicy(
        policy_id=pid,
        name=pid,
        enabled=active,
        content_blocking=ContentBlockingRules(**rules),
    )


def _assign(pid: str, scope: S, **kw) -> PolicyAssignment:
    return PolicyAssignment(policy_id=pid, scope=scope, **kw)


def _resolve(defaults, policies, assignments, *, user="kid", roles=(), ip=HOME_IP):
    from api.browser import content_blocking as cb

    settings = SimpleNamespace(content_blocking=defaults)
    with (
        patch(
            "api.network.dns_filter.manager.dns_filter_manager.get_settings",
            AsyncMock(return_value=settings),
        ),
        patch(
            "api.browser.policy._scoped_inputs",
            AsyncMock(return_value=([], policies, assignments)),
        ),
        patch.object(cb, "_zone_inputs", AsyncMock(return_value=(ZONES, DEVICES))),
    ):
        return asyncio.run(cb.effective_content_blocking(user, list(roles), ip))


def test_without_policies_the_router_default_applies():
    out = _resolve(_defaults(), [], [])
    assert out["enabled"] is True
    assert out["cookie_banners"] == "reject"
    assert out["lists"] == ["easylist", "pl-ads", "ubo-resources"]
    assert out["decided_by"] == []
    off = _resolve(_defaults(enabled=False), [], [])
    assert off["enabled"] is False and off["lists"] == []


def test_narrower_scope_wins_everyone_zone_user():
    policies = [
        _policy("p-all", cookie_banners="hide"),
        _policy("p-zone", enabled=True, stealth="all", allow_site_pause=False),
        _policy(
            "p-user", cookie_banners="off", third_party_cookie_sites=["shop.example"]
        ),
    ]
    assignments = [
        _assign("p-all", S.ALL),
        _assign("p-zone", S.ZONE, zone_id="kids"),
        _assign("p-user", S.USER, username="kid"),
    ]
    out = _resolve(_defaults(enabled=False), policies, assignments)
    assert out["enabled"] is True
    assert out["stealth"] == "all"
    assert out["allow_site_pause"] is False
    assert out["cookie_banners"] == "off"
    assert out["third_party_cookie_sites"] == ["shop.example"]
    assert out["decided_by"] == ["everyone", "zone", "user"]


def test_away_from_home_only_everyone_roles_and_the_person_apply():
    policies = [
        _policy("p-zone", cookie_banners="off"),
        _policy("p-role", stealth="all"),
    ]
    assignments = [
        _assign("p-zone", S.ZONE, zone_id="kids"),
        _assign("p-role", S.ROLE, role="child"),
    ]
    out = _resolve(
        _defaults(), policies, assignments, roles=["child"], ip="203.0.113.7"
    )
    assert out["cookie_banners"] == "reject"
    assert out["stealth"] == "all"
    assert out["decided_by"] == ["role"]


def test_a_locked_zone_lets_the_person_only_tighten():
    policies = [
        _policy("p-zone", enabled=True, cookie_banners="hide", allow_site_pause=False),
        _policy(
            "p-user",
            enabled=False,
            cookie_banners="reject",
            allow_site_pause=True,
            exempt_sites=["games.example"],
        ),
    ]
    assignments = [
        _assign("p-zone", S.ZONE, zone_id="kids", allow_user_override=False),
        _assign("p-user", S.USER, username="kid"),
    ]
    out = _resolve(_defaults(), policies, assignments)
    assert out["enabled"] is True
    assert out["allow_site_pause"] is False
    assert out["cookie_banners"] == "reject"
    assert out["exempt_sites"] == []


def test_restrictive_only_zone_locks_the_device_too():
    policies = [
        _policy("p-zone", third_party_cookies="block"),
        _policy("p-dev", third_party_cookies="allow"),
    ]
    assignments = [
        _assign(
            "p-zone",
            S.ZONE,
            zone_id="kids",
            override_direction=OverrideDirection.RESTRICTIVE_ONLY,
        ),
        _assign("p-dev", S.DEVICE, device_uuid="tablet-1"),
    ]
    assert (
        _resolve(_defaults(), policies, assignments)["third_party_cookies"] == "block"
    )
    open_zone = [
        _assign("p-zone", S.ZONE, zone_id="kids"),
        _assign("p-dev", S.DEVICE, device_uuid="tablet-1"),
    ]
    assert _resolve(_defaults(), policies, open_zone)["third_party_cookies"] == "allow"


def test_several_roles_take_the_strictest_and_join_their_sites():
    policies = [
        _policy("p-a", cookie_banners="off", exempt_sites=["a.example"]),
        _policy("p-b", cookie_banners="reject", exempt_sites=["b.example"]),
    ]
    assignments = [
        _assign("p-a", S.ROLE, role="teen"),
        _assign("p-b", S.ROLE, role="child"),
    ]
    out = _resolve(
        _defaults(cookie_banners="hide"), policies, assignments, roles=["teen", "child"]
    )
    assert out["cookie_banners"] == "reject"
    assert sorted(out["exempt_sites"]) == ["a.example", "b.example"]


def test_exempted_people_disabled_policies_and_assignments_do_not_count():
    policies = [
        _policy("p-zone", cookie_banners="off"),
        _policy("p-off", active=False, stealth="all"),
    ]
    assignments = [
        _assign("p-zone", S.ZONE, zone_id="kids", excluded_usernames=["kid"]),
        _assign("p-off", S.USER, username="kid"),
        _assign("p-zone", S.USER, username="kid", enabled=False),
    ]
    out = _resolve(_defaults(), policies, assignments)
    assert out["cookie_banners"] == "reject"
    assert out["stealth"] == "generic"
    assert out["decided_by"] == []


def test_models_normalise_sites_and_refuse_unknown_lists():
    rules = ContentBlockingRules(exempt_sites=["WWW.Example.COM", "  "])
    assert rules.exempt_sites == ["www.example.com"]
    assert ContentBlockingRules().is_empty()
    with pytest.raises(ValueError):
        ContentBlockingDefaults(lists=["nope"])
    with pytest.raises(ValueError):
        ContentBlockingRules(cookie_banners="sometimes")


def test_update_keeps_content_blocking_a_model():
    from api.network.dns_filter.category_manager import category_manager

    stored = DomainFilterPolicy(policy_id="p1", name="p1")
    with (
        patch.object(category_manager, "get_policy", AsyncMock(return_value=stored)),
        patch.object(category_manager, "_save_policy", AsyncMock()),
        patch("api.browser.events.notify_browser_policy_dirty") as dirty,
    ):
        updated = asyncio.run(
            category_manager.update_policy(
                "p1",
                DomainFilterPolicyUpdate(
                    content_blocking={"enabled": False, "allow_site_pause": False}
                ),
            )
        )
    assert isinstance(updated.content_blocking, ContentBlockingRules)
    assert updated.content_blocking.allow_site_pause is False
    dirty.assert_called_once()


def test_the_kids_preset_blocks_and_forbids_the_pause():
    from api.network.dns_filter.category_manager import CategoryManager

    preset = CategoryManager._build_kids_preset_template()
    assert preset.content_blocking is not None
    assert preset.content_blocking.enabled is True
    assert preset.content_blocking.allow_site_pause is False


def test_the_catalog_endpoint_answers_its_response_model(tmp_path):
    from api.admin.routes import dns_filter as routes
    from api.browser import filter_lists as fl
    from api.network.dns_filter.api_response_models import (
        ContentBlockingCatalogResponse,
    )

    class _Admin:
        username = "admin"
        roles = ["admin"]

    index = {
        "easylist": {
            "sha256": "a" * 64,
            "size": 10,
            "updated_at": "2026-10-01T00:00:00Z",
        }
    }
    with patch.object(fl, "read_index", return_value=index):
        result = asyncio.run(routes.get_content_blocking_catalog(current_user=_Admin()))
    answer = ContentBlockingCatalogResponse.model_validate(result)
    by_id = {row.id: row for row in answer.lists}
    assert "ubo-resources" not in by_id
    assert by_id["easylist"].downloaded is True and by_id["pl-ads"].downloaded is False
    assert by_id["pl-ads"].license.startswith("CC-BY-NC-SA")


def test_settings_update_keeps_the_model_notifies_browsers_and_fetches_lists():
    from api.network.dns_filter.manager import dns_filter_manager
    from api.network.dns_filter.models import DNSFilterSettings, DNSFilterSettingsUpdate

    current = DNSFilterSettings()

    async def run():
        with (
            patch.object(
                dns_filter_manager, "get_settings", AsyncMock(return_value=current)
            ),
            patch("api.network.dns_filter.manager.db.set", AsyncMock()),
            patch("api.browser.events.notify_browser_policy_dirty") as dirty,
            patch(
                "api.browser.filter_lists.refresh_filter_lists",
                AsyncMock(return_value={}),
            ) as refresh,
        ):
            out = await dns_filter_manager.update_settings(
                DNSFilterSettingsUpdate(
                    content_blocking={"enabled": False, "lists": ["easylist"]}
                )
            )
            await asyncio.sleep(0)
            return out, dirty, refresh

    out, dirty, refresh = asyncio.run(run())
    assert isinstance(out.content_blocking, ContentBlockingDefaults)
    assert out.content_blocking.lists == ["easylist"]
    dirty.assert_called_once()
    refresh.assert_awaited()


def test_policy_json_from_the_panel_round_trips():
    from api.network.dns_filter.models import DomainFilterPolicyCreate

    body = {
        "name": "Kids",
        "content_blocking": {
            "enabled": True,
            "cookie_banners": None,
            "third_party_cookies": "block",
            "stealth": None,
            "allow_site_pause": False,
            "exempt_sites": [],
            "third_party_cookie_sites": ["Login.Example.com"],
        },
    }
    created = DomainFilterPolicyCreate.model_validate(body)
    assert created.content_blocking.third_party_cookie_sites == ["login.example.com"]
    assert created.content_blocking.cookie_banners is None
