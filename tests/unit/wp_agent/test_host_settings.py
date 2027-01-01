from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from tests.unit.wp_agent.test_owasp import FakeDB
from tests.unit.wp_agent.test_plugins_and_wp_config import _build_client

from api.admin.routes import wp_agents as routes
from api.wp_agent import (
    host_settings,
    listener,
    platform_versions,
    service,
    store,
    stream,
    tunnel,
    vulnerabilities,
)
from api.wp_agent.errors import WPAgentForbiddenError
from api.wp_agent.models import HostSettings, WPAgentRecord

A, B = "agent-aaaa-0001", "agent-bbbb-0002"
OWN = {
    "cert_validity_days": 7,
    "allowed_zones": ["dmz"],
    "tunnel_enabled": True,
    "tunnel_require_mtls": True,
    "vuln_check_enabled": False,
    "site_check_enabled": False,
}


def _body(**settings) -> dict:
    return {
        "label": "shop",
        "site_url": "https://shop.example",
        "heartbeat_timeout_s": 600,
        "settings": OWN | settings,
    }


async def _host(agent_id: str, **fields) -> None:
    await store.save_agent(
        WPAgentRecord(
            **{
                "agent_id": agent_id,
                "label": agent_id,
                "status": "online",
                "created_by": "admin",
                "created_at": "2026-12-28T00:00:00+00:00",
            }
            | fields
        )
    )


@pytest.fixture
def router(monkeypatch):
    client, conf, *_ = _build_client(monkeypatch, {"WP_AGENT_ENABLED": True})
    db = FakeDB()
    for module in (store, vulnerabilities, platform_versions):
        monkeypatch.setattr(module, "db", db)
    audit = AsyncMock()
    monkeypatch.setattr(service.audit_logger, "log_security_event", audit)
    check = []
    monkeypatch.setattr(routes, "request_vulnerability_check", lambda: check.append(1))
    refresh = AsyncMock()
    monkeypatch.setattr(listener, "refresh_wp_agent_zones", refresh)
    closed = AsyncMock()
    monkeypatch.setattr(stream, "close_agent_stream", closed)
    return SimpleNamespace(
        client=client,
        conf=conf,
        audit=audit,
        check=check,
        refresh=refresh,
        closed=closed,
    )


@pytest.mark.asyncio
async def test_one_host_changes_and_the_other_follows_the_defaults(router) -> None:
    await _host(A)
    await _host(B)
    answer = router.client.put(f"/wp-agents/{A}/settings", json=_body())
    assert answer.status_code == 200
    assert answer.json()["settings"] == OWN

    shown = {a["agent_id"]: a for a in router.client.get("/wp-agents").json()["agents"]}
    assert (shown[A]["label"], shown[A]["heartbeat_timeout_s"]) == ("shop", 600)
    assert shown[A]["settings"] == OWN
    assert shown[B]["settings"] == host_settings.default_settings().model_dump()
    assert router.check == [1]
    keys = router.audit.await_args.kwargs["details"]["keys"]
    assert "tunnel_enabled" in keys

    router.conf["WP_AGENT_CERT_VALIDITY_DAYS"] = 90
    days = [
        host_settings.settings_of(await store.get_agent(i)).cert_validity_days
        for i in (A, B)
    ]
    assert days == [7, 90]


@pytest.mark.asyncio
async def test_saving_the_same_settings_again_reports_nothing(router) -> None:
    await _host(A)
    for _ in range(2):
        assert router.client.put(f"/wp-agents/{A}/settings", json=_body()).is_success
    assert router.audit.await_count == 1


@pytest.mark.asyncio
async def test_wrong_settings_are_refused(router) -> None:
    await _host(A, transport_mode="direct")
    await _host(B, status="revoked")
    url = f"/wp-agents/{A}/settings"
    for zone in ("wan", "isolation", "admin", "a b"):
        body = _body(allowed_zones=["trusted", zone])
        assert router.client.put(url, json=body).status_code == 422, zone
    assert router.client.put(url, json=_body(cert_validity_days=0)).status_code == 422
    assert router.client.put(url, json=_body(surprise=1)).status_code == 422
    assert router.client.put(url, json=_body(allowed_zones=[])).status_code == 400
    assert (await store.get_agent(A)).settings is None
    for agent_id, code in ((B, 400), ("agent-none-0003", 404)):
        path = f"/wp-agents/{agent_id}/settings"
        assert router.client.put(path, json=_body()).status_code == code


@pytest.mark.asyncio
async def test_zones_open_for_every_host_but_each_uses_its_own(
    router, monkeypatch
) -> None:
    await _host(A, transport_mode="direct", settings=HostSettings(**OWN))
    await _host(B, transport_mode="direct")
    await _host(
        "agent-cccc-0003", settings=HostSettings(**OWN | {"allowed_zones": ["iot"]})
    )
    gone = HostSettings(**OWN | {"allowed_zones": ["guest"]})
    await _host(
        "agent-dddd-0004", transport_mode="direct", status="revoked", settings=gone
    )
    assert await host_settings.direct_zones() == ["dmz", "trusted"]

    from api.network.zones import zone_manager

    zones = {"10.0.3.5": "dmz", "10.0.1.5": "trusted"}
    monkeypatch.setattr(
        zone_manager, "get_zone_for_ip", AsyncMock(side_effect=zones.get)
    )
    own = await store.get_agent(A)
    await host_settings.require_allowed_zone(own, "10.0.3.5")
    for address in ("10.0.1.5", "203.0.113.9", ""):
        with pytest.raises(WPAgentForbiddenError, match="zone_not_allowed"):
            await host_settings.require_allowed_zone(own, address)


@pytest.mark.asyncio
async def test_a_zone_change_reaches_the_firewall_and_the_open_stream(router) -> None:
    await _host(A, transport_mode="direct")
    url = f"/wp-agents/{A}/settings"
    assert router.client.put(url, json=_body()).is_success
    router.refresh.assert_awaited_once()
    router.closed.assert_awaited_once()
    assert router.client.put(url, json=_body(vuln_check_enabled=True)).is_success
    router.closed.assert_awaited_once()


@pytest.mark.asyncio
async def test_only_the_direct_listener_checks_the_zone() -> None:
    def connection(direct: bool):
        state = SimpleNamespace(wp_agent_direct=direct)
        return SimpleNamespace(
            app=SimpleNamespace(state=state), client=SimpleNamespace(host="10.0.3.5")
        )

    assert stream._direct_source(connection(True)) == "10.0.3.5"
    assert stream._direct_source(connection(False)) is None


@pytest.mark.asyncio
async def test_wp_admin_opens_only_for_the_host_that_allows_it(
    router, monkeypatch
) -> None:
    await _host(A, settings=HostSettings(**OWN))
    await _host(B)
    monkeypatch.setattr(tunnel, "is_agent_connected", lambda _id: False)
    errors = {}
    for agent_id in (A, B):
        answer = await tunnel.forward_wp_admin_request(
            SimpleNamespace(), agent_id, "wp-admin/", actor="admin", origin="https://x"
        )
        errors[agent_id] = bytes(answer.body)
    assert b"agent_offline" in errors[A]
    assert b"wp_admin_tunnel_disabled" in errors[B]


@pytest.mark.asyncio
async def test_no_host_is_checked_against_its_will(router) -> None:
    await _host(A, settings=HostSettings(**OWN))
    assert not (await vulnerabilities.software_report(A)).enabled
    await _host(B)
    assert (await vulnerabilities.software_report(B)).enabled


@pytest.mark.asyncio
async def test_the_certificate_lives_as_long_as_the_host_says(
    router, monkeypatch
) -> None:
    await _host(A, cert_serial="1", settings=HostSettings(**OWN))
    monkeypatch.setattr(service, "_validate_csr", lambda *_a: "csr")
    sign = AsyncMock(return_value=SimpleNamespace(cert_serial="2", cert_not_after="x"))
    monkeypatch.setattr(service, "_sign_agent_csr", sign)
    await service.reenroll_agent_csr(A, "1", "pem")
    assert sign.await_args.args[2] == 7
