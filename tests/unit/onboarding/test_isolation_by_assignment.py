from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.onboarding import hosting

ZONE_BRIDGE_IP = "192.168.40.7"
MAC = "aa:bb:cc:dd:ee:07"


@pytest.fixture(autouse=True)
def _fresh_cache():
    hosting.forget_isolation_verdicts()
    yield
    hosting.forget_isolation_verdicts()


def _fake_db(store: dict):
    async def get(key):
        return store.get(key)

    return get


@pytest.mark.asyncio
async def test_lease_and_isolation_assignment_make_an_address_isolated():
    from api.core.database import db

    store = {
        f"dhcp_lease_by_ip:{ZONE_BRIDGE_IP}": {"mac_address": MAC},
        "zone_assignment:aabbccddee07_isolation": {"zone_id": "isolation"},
    }
    with patch.object(db, "get", side_effect=_fake_db(store)):
        assert await hosting.isolated_by_assignment(ZONE_BRIDGE_IP) is True
        assert await hosting.isolated_device_source(ZONE_BRIDGE_IP) is True
        assert await hosting.isolated_by_assignment("192.168.40.8") is False


@pytest.mark.asyncio
async def test_an_approved_device_is_not_isolated():
    from api.core.database import db

    store = {
        f"dhcp_lease_by_ip:{ZONE_BRIDGE_IP}": {"mac_address": MAC},
        "zone_assignment:aabbccddee07_lab": {"zone_id": "lab"},
        "zone_assignment:aabbccddee07_isolation": {
            "zone_id": "isolation",
            "is_active": False,
        },
    }
    with patch.object(db, "get", side_effect=_fake_db(store)):
        assert await hosting.isolated_by_assignment(ZONE_BRIDGE_IP) is False


@pytest.mark.asyncio
async def test_unknown_is_not_isolation_and_bad_input_is_refused_cheaply():
    from api.core.database import db

    with patch.object(db, "get", AsyncMock(side_effect=ConnectionError("down"))):
        assert await hosting.isolated_by_assignment(ZONE_BRIDGE_IP) is False
    for value in (None, "", "testclient"):
        assert await hosting.isolated_by_assignment(value) is False


@pytest.mark.asyncio
async def test_verdicts_are_cached_for_the_window():
    lookup = AsyncMock(return_value=True)
    with patch.object(hosting, "_lookup_isolation_assignment", lookup):
        assert await hosting.isolated_by_assignment(ZONE_BRIDGE_IP) is True
        assert await hosting.isolated_by_assignment(ZONE_BRIDGE_IP) is True
        assert await hosting.isolated_by_assignment(f"::ffff:{ZONE_BRIDGE_IP}")
    lookup.assert_awaited_once_with(ZONE_BRIDGE_IP)


@pytest.fixture
def stage2(tmp_path):
    with (
        patch("api.core.admin_state.household_surface_active", return_value=True),
        patch(
            "api.network.captive_portal.pending_approval.held_by_protection",
            AsyncMock(return_value=False),
        ),
        patch(
            "api.onboarding.routes.is_admin_configured", AsyncMock(return_value=True)
        ),
        patch("api.onboarding.routes._limited", AsyncMock(return_value=False)),
        patch("api.onboarding.routes._root_ca_sha256", return_value="cd" * 32),
        patch("api.onboarding.client_apps.client_apps_dir", return_value=tmp_path),
    ):
        yield


def _isolated(value: bool):
    return patch.object(
        hosting, "_lookup_isolation_assignment", AsyncMock(return_value=value)
    )


def _port80(host: str = "gadnet"):
    from fastapi.testclient import TestClient

    from api.network.captive_portal.http_app import http_captive_app

    return TestClient(
        http_captive_app,
        base_url=f"http://{host}",
        client=(ZONE_BRIDGE_IP, 50000),
        raise_server_exceptions=False,
    )


def test_port80_refuses_the_household_surface_to_an_isolated_device(stage2):
    with _isolated(True):
        onboarding = _port80("onboarding.gadnet.lan").get("/", follow_redirects=False)
        assert onboarding.status_code == 404
        assert "no-store" in onboarding.headers["cache-control"]
        ca = _port80().get("/ca.crt", follow_redirects=False)
        assert ca.status_code == 404
        page = _port80().get("/captive-portal/portal")
    assert page.status_code == 200
    assert 'id="pending-approval"' in page.text


def test_port80_still_serves_an_approved_device_on_the_same_bridge(stage2):
    with _isolated(False):
        onboarding = _port80("onboarding.gadnet.lan").get("/", follow_redirects=False)
        portal = _port80().get("/captive-portal/portal", follow_redirects=False)
    assert onboarding.status_code != 404
    assert portal.status_code == 404


def test_household_listener_refuses_an_isolated_device(stage2):
    from fastapi.testclient import TestClient

    from api.browser.listener import create_browser_api_app

    client = TestClient(
        create_browser_api_app(),
        base_url="https://onboarding.gadnet.lan:8445",
        client=(ZONE_BRIDGE_IP, 50000),
        raise_server_exceptions=False,
    )
    with _isolated(True):
        refused = client.get("/", follow_redirects=False)
        member = client.get(
            "https://gadnet.lan:8445/auth/member-login", follow_redirects=False
        )
    assert refused.status_code == 404
    assert refused.json() == {"error": "not_found"}
    assert member.status_code == 404
    with _isolated(False):
        hosting.forget_isolation_verdicts()
        allowed = client.get("/", follow_redirects=False)
    assert allowed.status_code == 200


def test_nft_captive_chain_sends_isolated_macs_http_to_the_portal():
    from api.network.zones.services import firewall_nft as nftz

    rules = nftz.captive_dnat_rules(
        [],
        flat_mode=False,
        router_ip="192.168.1.1",
        http_port=80,
        https_port=8443,
        gateways_v6={},
    )
    assert rules[0] == (
        "ether saddr @GADNET_ISOLATION_MACS tcp dport 80 counter redirect to :80 "
        'comment "gadnet:isolated_mac_captive_redirect"'
    )
    assert rules[1:] == [
        "ether saddr @G_BONLY_MACS ip daddr @G_WINPROBE_V4 tcp dport 80 "
        'counter redirect to :80 comment "gadnet:browser_onboarding"',
        "ether saddr @G_BONLY_MACS ip6 daddr @G_WINPROBE_V6 tcp dport 80 "
        'counter redirect to :80 comment "gadnet:browser_onboarding"',
    ]


@pytest.mark.asyncio
async def test_nft_shared_script_declares_the_isolation_set():
    from api.network.netfilter import nft
    from api.network.zones.services.firewall_service import FirewallService

    svc = FirewallService(zones_dict={})
    script = nft.NftScript()
    with patch.object(
        svc, "_nft_shared_chains", AsyncMock(return_value={"GADNET_CAPTIVE_DNAT": []})
    ):
        await svc._nft_shared_script([], False, script)
    text = script.render()
    assert "add set inet gadnet GADNET_ISOLATION_MACS { type ether_addr; }" in text
    assert "flush set inet gadnet GADNET_ISOLATION_MACS" not in text
    assert "add set inet gadnet G_BONLY_MACS { type ether_addr; }" in text
    assert "add set inet gadnet G_WINPROBE_V4 { type ipv4_addr;" in text
    assert "add set inet gadnet G_WINPROBE_V6 { type ipv6_addr;" in text


@pytest.mark.asyncio
async def test_iptables_redirect_failure_never_fails_isolation():
    from api.network.zones.services.firewall_service import FirewallService

    svc = FirewallService(zones_dict={})
    restore = AsyncMock()

    async def restore_side(family, table, chain, rules):
        if table == "nat":
            raise RuntimeError("no nat table")

    restore.side_effect = restore_side
    with (
        patch("api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)),
    ):
        ok, _ = await svc.apply_isolation_firewall_rules(["aa:bb:cc:dd:ee:07"])
    assert ok is True
