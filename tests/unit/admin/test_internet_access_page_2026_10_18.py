from __future__ import annotations

import re
from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.core.exceptions import HTTPValidationError
from api.network.internet_access import service
from api.network.internet_access.models import (
    InternetPolicy,
    InternetProfile,
    InternetRule,
)
from api.network.internet_access.planner import build_plan

ROOT = Path(__file__).resolve().parents[3]
P1 = "0123456789abcdef"
PHONE = "aa:bb:cc:dd:ee:01"
NOW = datetime(2026, 10, 18, 12, tzinfo=UTC)


def _plan(*rules: InternetRule, user_macs=None, role_members=None):
    policy = InternetPolicy(
        profiles=[InternetProfile(profile_id=P1, name="School", domains=["a.example"])],
        rules=list(rules),
    )
    return build_plan(policy, NOW, user_macs=user_macs, role_members=role_members)


def _rule(scope: str, target: str, mode: str, profiles=()) -> InternetRule:
    return InternetRule(scope=scope, target=target, mode=mode, profiles=list(profiles))


async def _preview(plan, **params):
    from api.admin.routes import internet_access as routes

    params = {"zone_id": None, "mac": None, "username": None, **params}
    with patch.object(routes.service, "current_plan", AsyncMock(return_value=plan)):
        return await routes.preview_internet_access(current_user=None, **params)


@pytest.mark.asyncio
async def test_preview_reports_the_zone_rule_for_a_device_without_its_own():
    zone_rule = _rule("zone", "iot", "allowlist", [P1])
    out = await _preview(_plan(zone_rule), zone_id="iot", mac=PHONE)
    assert out["mode"] == "allowlist"
    assert out["rule_id"] == zone_rule.rule_id
    assert out["profiles"] == [P1]


@pytest.mark.asyncio
async def test_preview_device_rule_beats_the_zone_rule():
    device_rule = _rule("device", PHONE, "allow_all")
    plan = _plan(_rule("zone", "iot", "block_all"), device_rule)
    out = await _preview(plan, zone_id="iot", mac=PHONE.upper())
    assert (out["mode"], out["rule_id"]) == ("allow_all", device_rule.rule_id)


@pytest.mark.asyncio
async def test_preview_with_no_rule_leaves_the_zone_setting():
    out = await _preview(_plan(), zone_id="trusted")
    assert out == {
        "success": True,
        "mode": "allow_all",
        "rule_id": None,
        "profiles": [],
    }


@pytest.mark.asyncio
async def test_preview_signed_in_person_adds_their_rule():
    person_rule = _rule("user", "kid", "block_all")
    plan = _plan(_rule("zone", "trusted", "allow_all"), person_rule)
    without = await _preview(plan, zone_id="trusted", mac=PHONE)
    assert without["mode"] == "allow_all"
    signed_in = await _preview(plan, zone_id="trusted", mac=PHONE, username="kid")
    assert (signed_in["mode"], signed_in["rule_id"]) == (
        "block_all",
        person_rule.rule_id,
    )


@pytest.mark.asyncio
async def test_preview_refuses_a_malformed_mac():
    with pytest.raises(HTTPValidationError):
        await _preview(_plan(), mac="not-a-mac")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("zone_enabled", "port", "member", "verdict", "reason"),
    [
        (False, 443, True, "blocked", "zone_off"),
        (True, 80, True, "blocked", "outside_profiles"),
        (True, 443, True, "allowed", "profile_matches"),
        (True, 443, False, "blocked", "outside_profiles"),
        (True, 443, None, "unknown", "unavailable"),
    ],
)
async def test_destination_checks_the_applied_policy(
    monkeypatch, zone_enabled, port, member, verdict, reason
):
    rule = _rule("zone", "iot", "allowlist", [P1])
    applied_plan = _plan(rule)
    applied_plan.profiles[P1].ports = [443]
    lookup = AsyncMock(return_value=member)
    monkeypatch.setattr(service, "last_plan", lambda: applied_plan)
    monkeypatch.setattr(
        service,
        "_zones",
        AsyncMock(return_value={"iot": SimpleNamespace(internet_access=zone_enabled)}),
    )
    monkeypatch.setattr(service.sets, "ipv4_set_contains", lookup)
    address = IPv4Address("8.8.8.8")
    out = await _preview(
        _plan(), zone_id="iot", mac=PHONE, destination_ip=address, destination_port=port
    )

    assert out["mode"] == "allow_all"
    assert out["destination"] == {
        "verdict": verdict,
        "reason": reason,
        "rule_id": rule.rule_id if zone_enabled else None,
        "profile_id": P1 if verdict == "allowed" else None,
    }
    if zone_enabled and port == 443:
        lookup.assert_awaited_once_with(P1, address)
    else:
        lookup.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "params",
    [
        {"zone_id": "iot", "destination_ip": IPv4Address("8.8.8.8")},
        {
            "zone_id": "iot",
            "destination_ip": IPv4Address("192.168.1.2"),
            "destination_port": 443,
        },
        {"destination_ip": IPv4Address("8.8.8.8"), "destination_port": 443},
    ],
)
async def test_destination_requires_a_zone_and_public_endpoint(params):
    with pytest.raises(HTTPValidationError):
        await _preview(_plan(), **params)


def _render() -> str:
    from api.admin.pwa import templates

    return templates.env.get_template("internet_access.html").render(
        learn_days=14,
        csrf_token="x",
        asset_version="1",
        current_page="internet-access",
        breadcrumb="Internet Access",
    )


def test_every_element_the_script_looks_up_is_rendered():
    js = (ROOT / "router/api/static/js/internet-access.js").read_text(encoding="utf-8")
    ids = set(re.findall(r"\$\('([a-z0-9-]+)'\)", js))
    ids |= {f"inet-suggest-{k}" for k in ("domains", "refused")}
    ids |= {f"inet-suggest-{k}-empty" for k in ("domains", "refused")}
    ids.discard("inet-suggest-${kind}")
    html = _render()
    missing = sorted(i for i in ids if f'id="{i}"' not in html)
    assert not missing, missing
    assert 'id="inet-tabs"' in html and "#inet-stats ~" not in js
    for tab in ("rules", "zones", "profiles"):
        assert f'id="inet-tab-{tab}"' in html


def test_breadcrumb_is_translated():
    from api.i18n import set_language

    set_language("pl")
    try:
        html = _render()
    finally:
        set_language("en")
    crumb = re.search(r'class="breadcrumb-current">([^<]*)<', html)
    assert crumb and crumb.group(1).strip() == "Dostęp do internetu"


def test_games_vod_mode_is_translated_and_hidden_until_a_device_is_selected():
    from api.i18n import set_language

    set_language("pl")
    try:
        html = _render()
    finally:
        set_language("en")
    assert "Gry i VOD (konsola lub TV dziecka)" in html
    assert 'id="inet-games-vod-option" hidden' in html
    assert 'name="inet-rule-mode" value="games_vod"' in html


def test_badges_use_shared_tones_only():
    js = (ROOT / "router/api/static/js/internet-access.js").read_text(encoding="utf-8")
    css = (ROOT / "router/api/static/css/internet-access.css").read_text(
        encoding="utf-8"
    )
    shared = (ROOT / "router/api/static/css/admin-pages.css").read_text(
        encoding="utf-8"
    )
    tones = set(re.findall(r"badge\((?:[^()]|\([^()]*\))*,\s*'(\w+)'\)", js))
    tones |= set(re.findall(r"MODE_TONE = \{([^}]*)\}", js)[0].split("'")[1::2])
    assert tones, "no badge tones found"
    for tone in tones:
        assert f".badge.badge-{tone}" in shared, tone
    assert not re.search(r"\.badge-\w+\s*[{,]", css)
    assert "--radius-md" not in css.replace("--border-radius-md", "")
    assert "--font-mono" not in css
