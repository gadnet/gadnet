import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice.intent import quick_read_request
from api.admin.voice.status_reads import read_status
from api.core import config
from api.network import geoblock_manager as geo


@pytest.fixture
def configured(monkeypatch):
    settings = SimpleNamespace(
        GEOBLOCK_ENABLED=True,
        GEOBLOCK_COUNTRIES="de, FR, de",
        GEOBLOCK_DIRECTION="both",
    )
    monkeypatch.setattr(config, "get_config", lambda: SimpleNamespace(network=settings))
    monkeypatch.setattr(geo, "country_directions", lambda: {"FR": "dst"})
    return settings


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy działa geoblokada?",
        "Które kraje blokuje router?",
        "Ile pakietów odrzuciła geoblokada?",
        "Is country blocking active?",
        "Which countries are blocked?",
        "How many packets did geoblocking drop?",
    ],
)
def test_short_geoblock_questions(prompt):
    command = quick_read_request(prompt, "admin")
    assert command is not None and command.operation == "get_geoblock_status"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("backend", "language"), [("nftables", "pl"), ("iptables", "en")]
)
async def test_geoblock_reports_saved_and_installed_policy(
    monkeypatch, configured, backend, language
):
    observed = {
        "available": True,
        "backend": backend,
        "active": True,
        "matches_config": False,
        "hooked": {"ipv4": True, "ipv6": False},
        "rules": [
            {"country": "DE", "family": "ipv4", "prefixes": 2, "internal": "private"},
            {"country": "FR", "family": "ipv6", "prefixes": 2},
            {"country": "GB", "family": "ipv4", "prefixes": 0},
        ],
        "packets": 15,
        "bytes": 2000,
        "unmapped_countries": ["FR"],
        "checked_at": 1760000000.0,
        "error": "private diagnostic",
    }

    async def firewall():
        assert geo.geoblock_manager.configuration_lock.locked()
        return observed

    monkeypatch.setattr(geo.geoblock_manager, "firewall_status", firewall)

    reply = await read_status("get_geoblock_status", language)

    assert reply.success
    assert reply.details == {
        "configured": {"enabled": True, "countries": {"DE": "both", "FR": "dst"}},
        "firewall": {
            "available": True,
            "backend": backend,
            "active": True,
            "matches_config": False,
            "active_countries": ["DE"],
            "packets": 15,
            "bytes": 2000,
            "unmapped_countries": ["FR"],
            "checked_at": 1760000000.0,
        },
    }
    assert "DE, FR" in reply.message and "15" in reply.message
    assert "private" not in reply.model_dump_json()


@pytest.mark.asyncio
@pytest.mark.parametrize("unavailable", [False, True])
async def test_geoblock_distinguishes_inactive_from_unavailable(
    monkeypatch, configured, unavailable
):
    configured.GEOBLOCK_ENABLED = False
    state = {
        "available": not unavailable,
        "backend": "nftables",
        "active": False,
        "matches_config": True,
        "rules": [],
        "hooked": {"ipv4": False, "ipv6": False},
        "packets": 0,
        "bytes": 0,
        "unmapped_countries": [],
        "checked_at": 1760000000.0,
    }
    monkeypatch.setattr(
        geo.geoblock_manager, "firewall_status", AsyncMock(return_value=state)
    )

    reply = await read_status("get_geoblock_status", "pl")

    assert reply.success and not reply.details["configured"]["enabled"]
    if unavailable:
        assert reply.details["firewall"] == {"available": False}
        assert "niedostępny" in reply.message
    else:
        assert reply.details["firewall"]["active"] is False
        assert "nie ma aktywnych blokad" in reply.message


@pytest.mark.asyncio
async def test_geoblock_firewall_timeout_retains_configuration(monkeypatch, configured):
    pending = asyncio.get_running_loop().create_future()

    async def firewall():
        return await pending

    monkeypatch.setattr(geo.geoblock_manager, "firewall_status", firewall)

    reply = await read_status("get_geoblock_status", "en")

    assert pending.cancelled() and not geo.geoblock_manager.configuration_lock.locked()
    assert reply.success
    assert reply.details["configured"]["enabled"] is True
    assert reply.details["firewall"] == {"available": False}
