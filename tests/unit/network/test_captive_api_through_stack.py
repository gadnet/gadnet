from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

HOSTS = ("https://admin.gadnet.lan:8443", "https://gadnet.lan:8443")
ADMITTED_CLIENT = ("192.168.1.50", 40000)
ISOLATED_CLIENT = ("192.168.1.240", 40001)


@pytest.fixture(scope="module")
def app():
    from api.core.startup_state import StartupPhase, get_startup_state_manager

    manager = get_startup_state_manager()
    for phase in (
        StartupPhase.ENV_LOADING,
        StartupPhase.ENV_LOADED,
        StartupPhase.CONFIG_INITIALIZING,
        StartupPhase.CONFIG_READY,
    ):
        try:
            manager.set_phase(phase)
        except Exception:
            pass

    from api.app_factory import create_app

    return create_app()


async def _isolated_only(ip: str | None) -> bool:
    return ip == ISOLATED_CLIENT[0]


def _get(app, host: str, client: tuple[str, int], accept: str):
    from fastapi.testclient import TestClient

    test_client = TestClient(
        app,
        base_url=host,
        raise_server_exceptions=False,
        follow_redirects=False,
        client=client,
    )
    return test_client.get("/.well-known/captive-portal", headers={"Accept": accept})


@pytest.fixture
def stage2():
    from api.core import database as _database

    asyncio.run(_database._db_instance.set("system:admin_configured", True))
    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
        patch(
            "api.onboarding.hosting.isolated_device_source",
            side_effect=_isolated_only,
        ),
    ):
        yield


@pytest.mark.parametrize("host", HOSTS)
@pytest.mark.parametrize("accept", ["application/captive+json", "text/html"])
def test_anonymous_admitted_client_gets_captive_json(app, stage2, host, accept):
    response = _get(app, host, ADMITTED_CLIENT, accept)
    assert response.status_code == 200, (response.status_code, response.text[:200])
    assert response.headers["content-type"].startswith("application/captive+json")
    body = response.json()
    assert body["captive"] is False
    assert "user-portal-url" not in body
    assert "seconds-remaining" not in body


@pytest.mark.parametrize("host", HOSTS)
def test_anonymous_isolated_client_is_told_it_is_captive(app, stage2, host):
    response = _get(app, host, ISOLATED_CLIENT, "application/captive+json")
    assert response.status_code == 200, (response.status_code, response.text[:200])
    body = response.json()
    assert body["captive"] is True
    assert body["user-portal-url"].startswith("https://")
    assert body["user-portal-url"].endswith("/captive-portal/portal")
    assert "://admin." not in body["user-portal-url"]


@pytest.mark.parametrize(
    ("shared", "source", "captive"),
    [
        (False, "2001:db8:20::7", True),
        (False, "2001:db8:10::7", True),
        (False, "2001:db8:50::7", False),
        (True, "2001:db8:20::7", True),
        (True, "2001:db8:20::8", False),
    ],
)
def test_capport_uses_delegated_ipv6_zone_identity(app, shared, source, captive):
    from api.network.zones import zone_manager
    from api.onboarding import hosting

    network = SimpleNamespace(IPV6_ENABLED=True, IPV6_MODE="routed-pd")
    zone = SimpleNamespace(
        subnet_v6="2001:db8:20::/64",
        ipv6_prefixes=["2001:db8:10::/64", "2001:db8:20::/64"],
        ipv6_shared=shared,
        ipv6_hosts=["2001:db8:20::7"],
    )
    with (
        patch("api.core.config.IS_WINDOWS", False),
        patch("api.core.admin_state.household_surface_active", return_value=True),
        patch.object(
            hosting, "get_config", return_value=SimpleNamespace(network=network)
        ),
        patch.object(hosting, "isolated_by_assignment", AsyncMock(return_value=False)),
        patch.dict(zone_manager.zones, {"isolation": zone}),
    ):
        response = _get(app, HOSTS[0], (source, 40001), "application/captive+json")
        assert hosting.download_refused_for(source) is captive
    assert response.status_code == 200
    assert response.json()["captive"] is captive


def test_exemption_is_exact():
    from api.auth.middleware import AuthenticationMiddleware

    middleware = AuthenticationMiddleware()
    assert middleware._is_exempt_path("/.well-known/captive-portal")
    assert not middleware._is_exempt_path("/.well-known/captive-portal-x")


def test_waiting_page_is_the_isolated_clients_user_portal(app, stage2):
    from fastapi.testclient import TestClient

    test_client = TestClient(
        app,
        base_url=HOSTS[1],
        raise_server_exceptions=False,
        follow_redirects=False,
        client=ISOLATED_CLIENT,
    )
    response = test_client.get("/captive-portal/portal")
    assert response.status_code == 200, (response.status_code, response.text[:200])
    assert 'id="pending-approval"' in response.text
    assert "no-store" in response.headers.get("cache-control", "")
