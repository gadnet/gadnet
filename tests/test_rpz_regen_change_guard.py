from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network.dns_filter.manager import DNSFilterManager


def _make_manager(effective_domains):
    mgr = DNSFilterManager()
    mgr.RPZ_ENABLED = True
    assignments = [SimpleNamespace(zone_id=z) for z in effective_domains]
    mgr.list_zone_assignments = AsyncMock(return_value=assignments)
    mgr.get_effective_domains_for_zone = AsyncMock(
        side_effect=lambda z, include_sources=True, create=True: effective_domains[z]
    )
    mgr.list_sources = AsyncMock(return_value=[])
    mgr.list_device_overrides = AsyncMock(return_value=[])
    mgr.list_assignments = AsyncMock(return_value=[])
    mgr._apply_all_zones_unlocked = AsyncMock(return_value=True)
    return mgr


@pytest.mark.asyncio
async def test_first_run_applies_then_unchanged_run_skips_reload():
    domains = {"zoneA": (["ads.example"], ["safe.example"])}
    mgr = _make_manager(domains)

    assert await mgr.regenerate_all_zones_if_changed() is True
    assert mgr._apply_all_zones_unlocked.await_count == 1

    assert await mgr.regenerate_all_zones_if_changed() is True
    assert mgr._apply_all_zones_unlocked.await_count == 1


@pytest.mark.asyncio
async def test_changed_content_triggers_reload_again():
    domains = {"zoneA": (["ads.example"], [])}
    mgr = _make_manager(domains)

    assert await mgr.regenerate_all_zones_if_changed() is True
    assert mgr._apply_all_zones_unlocked.await_count == 1

    domains["zoneA"] = (["ads.example", "tracker.example"], [])
    assert await mgr.regenerate_all_zones_if_changed() is True
    assert mgr._apply_all_zones_unlocked.await_count == 2


@pytest.mark.asyncio
async def test_hash_not_stored_when_apply_fails():
    domains = {"zoneA": (["ads.example"], [])}
    mgr = _make_manager(domains)
    mgr._apply_all_zones_unlocked = AsyncMock(return_value=False)

    assert await mgr.regenerate_all_zones_if_changed() is False
    assert await mgr.regenerate_all_zones_if_changed() is False
    assert mgr._apply_all_zones_unlocked.await_count == 2


@pytest.mark.asyncio
async def test_domain_order_does_not_trigger_spurious_reload():
    domains = {"zoneA": (["b.example", "a.example"], [])}
    mgr = _make_manager(domains)
    assert await mgr.regenerate_all_zones_if_changed() is True
    assert mgr._apply_all_zones_unlocked.await_count == 1

    domains["zoneA"] = (["a.example", "b.example"], [])
    assert await mgr.regenerate_all_zones_if_changed() is True
    assert mgr._apply_all_zones_unlocked.await_count == 1
