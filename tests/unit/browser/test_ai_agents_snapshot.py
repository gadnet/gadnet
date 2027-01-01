from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from api.network.ai_access.catalog import CatalogError, load_catalog, parse_catalog
from api.network.dns_filter.domain_lookup import LookupInputs
from api.network.dns_filter.unbound_config_generator import ScopedDomainList


def _covers(parent: str, child: str) -> bool:
    return child == parent or child.endswith("." + parent)


def test_every_launch_url_is_https_on_its_own_domain():
    catalog = load_catalog()
    launchable = [s for s in catalog.services if s.launch_url]
    assert {"chatgpt", "claude", "gemini"} <= {s.service_id for s in launchable}
    for svc in launchable:
        assert svc.launch_url.startswith("https://")
        assert any(_covers(d, svc.launch_host) for d in svc.domains), svc.service_id


@pytest.mark.parametrize(
    "url",
    [
        "http://chat.example.ai/",
        "https://evil.example.com/",
        "https://chat.example.ai:8443/",
        "https://user@chat.example.ai/",
        "javascript:alert(1)",
    ],
)
def test_launch_url_outside_the_rules_is_refused(url):
    raw = {
        "services": [
            {"id": "x", "name": "X", "domains": ["example.ai"], "launch_url": url}
        ]
    }
    with pytest.raises(CatalogError):
        parse_catalog(raw)


def _inputs(blocked: set[str]) -> LookupInputs:
    lists = [
        ScopedDomainList(
            name="ai-access-kid",
            tag="gu_kid_ai",
            scope="user",
            targets=["kid"],
            blacklist=blocked,
        )
    ]
    return LookupInputs(lists, [], [], {}, {})


@pytest.mark.asyncio
async def test_agents_leave_out_what_the_person_may_not_reach():
    from api.browser import policy

    agents = await policy._ai_agents(
        "kid", "192.168.1.40", _inputs({"claude.ai", "chatgpt.com"}), load_catalog()
    )
    ids = {a["service"] for a in agents}
    assert "claude" not in ids
    assert "chatgpt" not in ids
    assert "gemini" in ids
    gemini = next(a for a in agents if a["service"] == "gemini")
    assert gemini["url"].startswith("https://gemini.google.com/")
    assert set(gemini) == {"service", "name", "vendor", "group", "url"}


@pytest.mark.asyncio
async def test_someone_elses_block_does_not_hide_an_agent():
    from api.browser import policy

    agents = await policy._ai_agents(
        "mum", None, _inputs({"claude.ai"}), load_catalog()
    )
    assert "claude" in {a["service"] for a in agents}


@pytest.mark.asyncio
async def test_agents_fail_closed_without_inputs():
    from api.browser import policy

    assert await policy._ai_agents("kid", None, None, load_catalog()) == []


@pytest.mark.asyncio
async def test_agents_switch_off():
    from api.browser import policy

    with patch("api.browser.policy._get_system_value", return_value="false"):
        agents = await policy._ai_agents("kid", None, _inputs(set()), load_catalog())
    assert agents == []


@pytest.mark.asyncio
async def test_ai_access_block_carries_agents():
    from api.browser import policy

    with (
        patch(
            "api.browser.content_blocking._zone_inputs",
            AsyncMock(return_value=({}, {})),
        ),
        patch(
            "api.network.ai_access.service.browser_page_controls",
            AsyncMock(return_value=[]),
        ),
    ):
        block = await policy._ai_access("kid", [], None, _inputs({"grok.com"}))
    ids = {a["service"] for a in block["agents"]}
    assert "grok" not in ids and "claude" in ids
