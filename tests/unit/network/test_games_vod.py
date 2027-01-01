from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from pydantic import ValidationError

from api.admin.routes import browser, devices
from api.core.exceptions import HTTPValidationError
from api.network.internet_access import firewall, service
from api.network.internet_access.enforce import ProfileIndex
from api.network.internet_access.models import (
    InternetPolicy,
    InternetProfile,
    InternetRule,
)
from api.network.internet_access.planner import Plan, build_plan

MAC = "aa:bb:cc:dd:ee:01"
OTHER = "aa:bb:cc:dd:ee:02"
PROFILE = InternetProfile(name="VOD", domains=["video.example.com"], ports=[443])


def rule(**overrides):
    return InternetRule(
        **{
            "scope": "device",
            "target": MAC,
            "mode": "games_vod",
            "profiles": [PROFILE.profile_id],
            **overrides,
        }
    )


@pytest.mark.parametrize(
    "overrides",
    [
        {"scope": "role", "target": "child"},
        {"profiles": []},
        {"enabled": False},
    ],
)
def test_games_vod_requires_an_enabled_device_allowlist(overrides):
    with pytest.raises(ValidationError):
        rule(**overrides)


def test_games_vod_allows_selected_destinations_and_rejects_everything_else():
    policy = InternetPolicy(profiles=[PROFILE], rules=[rule()])
    plan = build_plan(policy, datetime.now(UTC))
    assert plan.games_vod == {MAC}
    active = plan.devices[MAC]
    assert active.mode == "allowlist"
    index = ProfileIndex(plan.profiles)
    assert index.allows(active, host="cdn.video.example.com", port=443)
    assert not index.allows(active, host="unrelated.example.com", port=443)
    assert not index.allows(active, host="video.example.com", port=80)
    assert OTHER not in plan.devices
    nft = "\n".join(firewall.nft_device_rules(plan))
    assert f"ether saddr {MAC} ip daddr @" in nft
    assert "reject with tcp reset" in nft
    assert "reject with icmpx type admin-prohibited" in nft
    plain = policy.model_copy(update={"rules": [rule(mode="allowlist")]})
    assert plan.digest() != build_plan(plain, datetime.now(UTC)).digest()


def scheduled_policy():
    return InternetPolicy(
        rules=[
            InternetRule(scope="zone", target="trusted", mode="allow_all"),
            InternetRule(scope="user", target="kid", mode="allow_all"),
            rule(
                profiles=[],
                services=["xbox", "steam", "netflix"],
                schedule={
                    "timezone": "Europe/Warsaw",
                    "monday": [{"start": "16:00", "end": "18:00"}],
                    "saturday": [
                        {"start": "10:00", "end": "12:00"},
                        {"start": "16:00", "end": "18:00"},
                    ],
                },
            ),
        ]
    )


@pytest.mark.parametrize(
    "at,allowed",
    [
        ("2026-10-19T13:59:59+00:00", False),
        ("2026-10-19T14:00:00+00:00", True),
        ("2026-10-19T15:59:59+00:00", True),
        ("2026-10-19T16:00:00+00:00", False),
        ("2026-10-20T14:30:00+00:00", False),
        ("2026-10-24T08:00:00+00:00", True),
        ("2026-10-24T10:00:00+00:00", False),
        ("2026-10-24T14:00:00+00:00", True),
        ("2026-10-24T16:00:00+00:00", False),
        ("2026-10-26T14:30:00+00:00", False),
        ("2026-10-26T15:00:00+00:00", True),
        ("2026-10-26T17:00:00+00:00", False),
    ],
)
def test_games_schedule_blocks_outside_window_even_under_full_parent_access(
    at, allowed
):
    policy = scheduled_policy()
    restored = InternetPolicy.model_validate_json(policy.model_dump_json())
    plan = build_plan(restored, datetime.fromisoformat(at), user_macs={"kid": [MAC]})
    assert plan.games_vod == {MAC}
    assert plan.devices[MAC].mode == ("allowlist" if allowed else "block_all")
    assert plan.profiles
    index = ProfileIndex(plan.profiles)
    for host in [
        "user.auth.xboxlive.com",
        "login.live.com",
        "store.steampowered.com",
        "www.netflix.com",
    ]:
        assert index.allows(plan.devices[MAC], host=host, port=443) is allowed
    assert not index.allows(plan.devices[MAC], host="example.org", port=443)


def test_closed_window_keeps_sets_warm_and_cuts_existing_connections():
    policy = scheduled_policy()
    opened = build_plan(policy, datetime.fromisoformat("2026-10-19T15:59:00+00:00"))
    closed = build_plan(policy, datetime.fromisoformat("2026-10-19T16:00:00+00:00"))
    assert {
        pid: (p.domains, p.cidrs, p.ports) for pid, p in opened.profiles.items()
    } == {pid: (p.domains, p.cidrs, p.ports) for pid, p in closed.profiles.items()}
    assert opened.digest() != closed.digest()
    assert service.tightened(opened, closed) == [("device", MAC)]
    assert service.tightened(closed, opened) == []
    assert not any(" accept " in line for line in firewall.nft_device_rules(closed))


def test_schedule_failure_blocks_games_instead_of_opening_parent_internet():
    from api.auth.models import WeeklySchedule

    with patch.object(
        WeeklySchedule, "is_active", side_effect=RuntimeError("clock failed")
    ):
        plan = build_plan(scheduled_policy(), datetime.now(UTC))
    assert plan.devices[MAC].mode == "block_all"
    assert plan.games_vod == {MAC}


@pytest.mark.parametrize(
    "host,port",
    [
        ("user.auth.xboxlive.com", 443),
        ("xsts.auth.xboxlive.com", 443),
        ("login.live.com", 443),
        ("dl.delivery.mp.microsoft.com", 80),
        ("store.steampowered.com", 443),
        ("client-update.steamstatic.com", 443),
        ("cdn.cloudflare.steamstatic.com", 443),
        ("cache1-lhr1.steamcontent.com", 27017),
        ("www.netflix.com", 443),
        ("ipv4-c001.ix.nflxvideo.net", 443),
        ("assets.nflxext.com", 443),
    ],
)
def test_xbox_steam_netflix_auth_updates_and_download_domains(host, port):
    plan = build_plan(
        InternetPolicy(
            rules=[rule(profiles=[], services=["xbox", "steam", "netflix"])]
        ),
        datetime.now(UTC),
    )
    assert ProfileIndex(plan.profiles).allows(plan.devices[MAC], host=host, port=port)


async def test_child_owner_default_does_not_enable_browser_only_in_games_mode():
    policy = InternetPolicy(profiles=[PROFILE], rules=[rule()])
    with (
        patch.object(service, "load_policy", AsyncMock(return_value=policy)),
        patch(
            "api.network.browser.mode_manager.default_for_owner", AsyncMock()
        ) as default,
    ):
        await devices._apply_browser_only_owner_default(MAC, "kid")
        default.assert_not_awaited()


async def test_child_owner_default_still_applies_to_other_devices():
    with (
        patch.object(service, "load_policy", AsyncMock(return_value=InternetPolicy())),
        patch(
            "api.network.browser.mode_manager.default_for_owner",
            AsyncMock(return_value=False),
        ) as default,
    ):
        await devices._apply_browser_only_owner_default(OTHER, "kid")
        default.assert_awaited_once_with("kid")


async def test_cannot_enable_browser_only_while_games_vod_is_selected():
    with patch.object(service, "is_games_vod_device", AsyncMock(return_value=True)):
        with pytest.raises(HTTPValidationError):
            await browser.set_browser_only(
                browser.BrowserOnlyUpdateRequest(browser_only=True),
                device_mac=MAC,
                current_user=SimpleNamespace(username="parent"),
            )


@pytest.mark.parametrize("entering", [True, False])
async def test_mode_transition_updates_assignment_and_reapplies_firewall(entering):
    device = SimpleNamespace(device_mac=MAC, browser_only=entering)
    unrelated = SimpleNamespace(device_mac=OTHER, browser_only=True)
    svc = SimpleNamespace(
        get_zone_devices=AsyncMock(return_value=[device, unrelated]),
        save_zone_device=AsyncMock(),
    )
    mgr = SimpleNamespace(reapply=AsyncMock(return_value=(True, "ok")))
    with (
        patch(
            "api.network.zones.manager.zone_manager",
            SimpleNamespace(device_service=svc),
        ),
        patch(
            "api.network.browser.mode_manager.get_browser_only_manager",
            return_value=mgr,
        ),
        patch(
            "api.network.browser.mode_manager.default_for_owner",
            AsyncMock(return_value=True),
        ),
        patch(
            "api.devices.device_ownership_manager.get_device_owner",
            AsyncMock(return_value=("kid", "uuid")),
        ),
    ):
        assert await service._sync_games_vod_browser_mode(
            {MAC} if entering else set(),
            set() if entering else {MAC},
            {"trusted": None},
        )
    assert device.browser_only is (not entering)
    assert unrelated.browser_only is True
    svc.save_zone_device.assert_awaited_once_with("trusted", device)
    mgr.reapply.assert_awaited_once()


async def test_failed_browser_apply_is_not_reported_as_success():
    svc = SimpleNamespace(get_zone_devices=AsyncMock(return_value=[]))
    mgr = SimpleNamespace(reapply=AsyncMock(return_value=(False, "failed")))
    with (
        patch(
            "api.network.zones.manager.zone_manager",
            SimpleNamespace(device_service=svc),
        ),
        patch(
            "api.network.browser.mode_manager.get_browser_only_manager",
            return_value=mgr,
        ),
    ):
        assert not await service._sync_games_vod_browser_mode(
            {MAC}, set(), {"trusted": None}
        )


async def test_exiting_a_partly_applied_mode_still_restores_browser_default():
    state = {}
    fake_db = SimpleNamespace(set=AsyncMock())
    sync = AsyncMock(side_effect=[False, True])
    with (
        patch.object(service, "db", fake_db),
        patch.object(service, "_sync_games_vod_browser_mode", sync),
    ):
        assert not await service._apply_games_vod_transition(
            Plan(games_vod={MAC}), state, {}
        )
        assert state["games_vod_pending"] == [MAC]
        assert await service._apply_games_vod_transition(Plan(), state, {})
        sync.assert_awaited_with(set(), {MAC}, {})
