from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer
from tests.unit.wp_agent.test_owasp import FakeDB

from api.wp_agent import ingest, site_watch, store, vulnerabilities
from api.wp_agent.models import SiteCertificate, SiteInfoResponse, WPAgentRecord

AGENT = "550e8400-e29b-41d4-a716-446655440711"
DOWN = site_watch._Problem("down", "no connection")
ROOT = Path(__file__).resolve().parents[3]


def _info(days: float | None = 60, state: str = "trusted") -> SiteInfoResponse:
    end = datetime.now(UTC) + timedelta(days=days or 0)
    cert = SiteCertificate(
        state=state, not_after=end.isoformat(), problem="self-signed"
    )
    return SiteInfoResponse(state="ok", certificate=None if days is None else cert)


@pytest.fixture
async def site(monkeypatch):
    fake = FakeDB()
    monkeypatch.setattr(store, "db", fake)
    conf = {"WP_AGENT_ENABLED": True, "WP_AGENT_SITE_CHECK_FAILURES": 3}
    monkeypatch.setattr(
        "api.core.config._get_system_value", lambda k, d=None, t=None: conf.get(k, d)
    )
    fake.conf = conf
    fake.push = AsyncMock()
    monkeypatch.setattr(ingest, "_push_admin_alert", fake.push)
    monkeypatch.setattr(ingest.audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(ingest, "db", fake)
    monkeypatch.setattr(site_watch, "_failures", {})
    monkeypatch.setattr(site_watch, "_last_check", {})
    fake.internet = AsyncMock(return_value=True)
    monkeypatch.setattr(site_watch, "_internet_works", fake.internet)
    fake.inspect = AsyncMock(return_value=_info())
    monkeypatch.setattr(site_watch, "inspect_site", fake.inspect)
    fake.answers = AsyncMock(return_value=None)
    monkeypatch.setattr(site_watch, "_answers", fake.answers)
    await store.save_agent(
        WPAgentRecord(
            agent_id=AGENT,
            label="Shop",
            site_url="https://shop.example",
            status="online",
            created_by="admin",
            created_at="2026-12-28T00:00:00+00:00",
        )
    )
    return fake


async def _alerts():
    return (await store.list_alerts(AGENT))[1]


async def test_one_alert_after_three_failures_that_ends_by_itself(site) -> None:
    site.answers.return_value = DOWN
    assert [await ingest.check_sites() for _ in range(5)] == [0, 0, 1, 0, 0]
    [alert] = await _alerts()
    assert (alert.reason, alert.category) == ("site_down", "site")
    assert site.push.await_args.kwargs["alert_id"] == "wp_agent_site"
    site.answers.return_value = None
    await ingest.check_sites()
    [alert] = await _alerts()
    assert alert.acknowledged
    assert (await store.get_agent(AGENT)).status == "online"
    site.answers.return_value = DOWN
    assert sum([await ingest.check_sites() for _ in range(3)]) == 1


async def test_single_failures_and_our_own_outage_are_quiet(site) -> None:
    for problem in (DOWN, DOWN, None, DOWN, DOWN, None):
        site.answers.return_value = problem
        assert await ingest.check_sites() == 0
    site.answers.return_value = DOWN
    site.internet.return_value = False
    assert [await ingest.check_sites() for _ in range(6)] == [0] * 6
    site.internet.return_value = True
    assert [await ingest.check_sites() for _ in range(2)] == [0, 0]
    assert await ingest.check_sites() == 1
    site.answers.return_value = None
    await ingest.check_sites()
    site.answers.return_value = DOWN
    site.internet.return_value = False
    assert [await ingest.check_sites() for _ in range(2)] == [0, 0]
    site.internet.return_value = True
    assert [await ingest.check_sites() for _ in range(2)] == [0, 0]
    assert await ingest.check_sites() == 1


async def test_last_site_check_tracks_states_in_memory(site) -> None:
    assert site_watch.last_site_check(AGENT) == (None, "")
    await ingest.check_sites()
    checked_at, state = site_watch.last_site_check(AGENT)
    assert checked_at is not None and state == "ok"

    async with store.edit_agent(AGENT) as edit:
        edit.record.site_url = "http://shop.example"
    await ingest.check_sites()
    assert site_watch.last_site_check(AGENT)[1] == "http_only"

    site.inspect.return_value = SiteInfoResponse(state="local")
    await ingest.check_sites()
    assert site_watch.last_site_check(AGENT)[1] == "local"

    site.inspect.return_value = _info()
    site.answers.return_value = DOWN
    site.internet.return_value = False
    await ingest.check_sites()
    assert site_watch.last_site_check(AGENT)[1] == "local"
    site.internet.return_value = True
    await ingest.check_sites()
    assert site_watch.last_site_check(AGENT)[1] == "problem"

    site.conf["WP_AGENT_SITE_CHECK_ENABLED"] = False
    await ingest.check_sites()
    assert site_watch.last_site_check(AGENT) == (None, "")


@pytest.mark.parametrize(
    ("info", "text"),
    [
        (_info(5), "ends on"),
        (_info(-1), "expired on"),
        (_info(60, "untrusted"), "do not trust"),
        (_info(60), None),
        (_info(None), None),
        (_info(60, "unreachable"), None),
    ],
)
async def test_certificates(site, info, text) -> None:
    site.inspect.return_value = info
    for _ in range(4):
        await ingest.check_sites()
    found = await _alerts()
    assert len(found) == (1 if text else 0)
    if text:
        assert found[0].reason == "site_certificate"
        assert text in found[0].summary


async def test_an_unreadable_certificate_does_not_end_its_alert(site) -> None:
    site.inspect.return_value = _info(5)
    for _ in range(3):
        await ingest.check_sites()
    site.inspect.return_value = _info(5, "unreachable")
    await ingest.check_sites()
    [alert] = await _alerts()
    assert not alert.acknowledged


@pytest.mark.parametrize("state", ["local", "no_address"])
async def test_an_address_the_router_cannot_judge_is_left_alone(site, state) -> None:
    site.inspect.return_value = SiteInfoResponse(state=state)
    for _ in range(4):
        assert await ingest.check_sites() == 0
    site.answers.assert_not_awaited()


async def test_a_missing_name_counts_and_the_switch_ends_the_alert(site) -> None:
    site.inspect.return_value = SiteInfoResponse(state="unresolved")
    assert sum([await ingest.check_sites() for _ in range(3)]) == 1
    site.conf["WP_AGENT_SITE_CHECK_ENABLED"] = False
    await ingest.check_sites()
    [alert] = await _alerts()
    assert alert.acknowledged


async def test_one_broken_check_does_not_stop_the_others(site) -> None:
    site.inspect.side_effect = RuntimeError("boom")
    assert await ingest.check_sites() == 0


@pytest.mark.parametrize(
    ("status", "works"), [(200, True), (301, True), (403, True), (500, False)]
)
async def test_answers_of_a_real_server(monkeypatch, status, works) -> None:
    async def page(_request):
        return web.Response(status=status, headers={"Location": "/loop"})

    app = web.Application()
    app.router.add_get("/", page)
    async with TestServer(app) as server:
        url = str(server.make_url("/"))
        assert (await site_watch._answers(url) is None) is works
        assert (await site_watch._answers(url, ["127.0.0.1"]) is None) is works
    gone = await site_watch._answers(url)
    assert gone is not None and gone.text == "no connection"


@pytest.mark.skipif(
    not (ROOT / "services").is_dir(),
    reason="needs services/, absent from the published tree",
)
def test_the_router_knows_the_version_of_its_agent() -> None:
    client = ROOT / "services/wp-agent/internal/transport/client.go"
    [version] = re.findall(
        r'const AgentVersion = "([^"]+)"', client.read_text(encoding="utf-8")
    )
    assert version == vulnerabilities.AGENT_VERSION
    assert vulnerabilities.newer_agent(version) == ""
    assert vulnerabilities.newer_agent("99.0.0") == ""
    assert vulnerabilities.newer_agent(None) == ""
    assert vulnerabilities.newer_agent("0.6.0") == version


@pytest.mark.parametrize(
    "address",
    ["10.0.0.5", "192.168.1.50", "100.64.0.1", "fd00::1", "192.168.1.1"],
)
async def test_relay_site_inspect_rejects_private_and_router_ips(
    monkeypatch, address
) -> None:
    from api.wp_agent import site_info

    monkeypatch.setattr(
        site_info,
        "_get_system_value",
        lambda key, default="": "192.168.1.1" if key == "ROUTER_IP" else default,
    )
    monkeypatch.setattr(site_info, "_resolve", AsyncMock(return_value=[address]))
    assert (
        await site_info.inspect_site("http://shop.example", allow_private=False)
    ).state == "local"


async def test_site_inspect_allows_global_and_direct_private_not_router_ip(
    monkeypatch,
) -> None:
    from api.wp_agent import site_info

    monkeypatch.setattr(
        site_info,
        "_get_system_value",
        lambda key, default="": "192.168.1.1" if key == "ROUTER_IP" else default,
    )
    monkeypatch.setattr(
        site_info, "_resolve", AsyncMock(return_value=["93.184.216.34"])
    )
    assert (
        await site_info.inspect_site("http://shop.example", allow_private=False)
    ).state == "ok"

    monkeypatch.setattr(site_info, "_resolve", AsyncMock(return_value=["192.168.1.50"]))
    assert (
        await site_info.inspect_site("http://shop.local", allow_private=True)
    ).state == "ok"

    monkeypatch.setattr(site_info, "_resolve", AsyncMock(return_value=["192.168.1.1"]))
    assert (
        await site_info.inspect_site("http://router.local", allow_private=True)
    ).state == "local"


async def test_check_sites_sets_allow_private_by_transport_mode(site) -> None:
    await ingest.check_sites()
    assert site.inspect.await_args.kwargs == {"allow_private": False}

    async with store.edit_agent(AGENT) as edit:
        edit.record.transport_mode = "direct"
    await ingest.check_sites()
    assert site.inspect.await_args.kwargs == {"allow_private": True}


async def test_site_inspect_blocks_all_zone_gateway_ips(monkeypatch) -> None:
    from types import SimpleNamespace

    from api.network import zones
    from api.wp_agent import site_info

    monkeypatch.setattr(
        site_info,
        "_get_system_value",
        lambda key, default="": "192.168.1.1" if key == "ROUTER_IP" else default,
    )
    monkeypatch.setattr(
        zones,
        "zone_manager",
        SimpleNamespace(
            zones={
                "dmz": SimpleNamespace(
                    default_gateway="192.168.20.1",
                    gateway_v6="fd12:3456:789a:20::1",
                )
            }
        ),
    )

    for gw in ("192.168.20.1", "fd12:3456:789a:20::1"):
        monkeypatch.setattr(site_info, "_resolve", AsyncMock(return_value=[gw]))
        assert (
            await site_info.inspect_site("http://gw.local", allow_private=True)
        ).state == "local"

    monkeypatch.setattr(
        site_info, "_resolve", AsyncMock(return_value=["192.168.20.50"])
    )
    assert (
        await site_info.inspect_site("http://shop.local", allow_private=True)
    ).state == "ok"
