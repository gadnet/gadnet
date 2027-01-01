#!/usr/bin/env python3

from __future__ import annotations

import pytest

from api.network.traffic_accounting.collector import _TrafficAccountingCollector

LEASED_IP = "192.168.1.50"
STATIC_IP = "192.168.1.51"
GHOST_IP = "192.168.1.52"
LEASE_MAC = "AA:BB:CC:DD:EE:01"
ARP_MAC = "aa:bb:cc:dd:ee:02"


class _FakeDb:

    def __init__(self, leases: dict[str, dict]):
        self._leases = leases
        self.gets: list[str] = []

    async def get(self, key, *args, **kwargs):
        self.gets.append(key)
        return self._leases.get(key)


@pytest.fixture
def collector():
    return _TrafficAccountingCollector()


@pytest.fixture
def fake_db(monkeypatch):
    db = _FakeDb({f"dhcp_lease_by_ip:{LEASED_IP}": {"mac_address": LEASE_MAC}})
    from api.core import database as db_module

    monkeypatch.setattr(db_module, "db", db, raising=False)
    return db


@pytest.fixture
def arp_calls(monkeypatch):
    calls: list[dict] = []

    async def _fake_get_mac_from_ip(ip, *, allow_subprocess=True):
        calls.append({"ip": ip, "allow_subprocess": allow_subprocess})
        return ARP_MAC if ip == STATIC_IP else None

    from api.network import utilities

    monkeypatch.setattr(utilities, "get_mac_from_ip", _fake_get_mac_from_ip)
    return calls


@pytest.mark.asyncio
async def test_lease_index_still_wins(collector, fake_db, arp_calls):
    assert await collector._resolve_device_id(LEASED_IP) == LEASE_MAC.lower()
    assert arp_calls == [], "a leased IP must not fall through to the ARP tier"


@pytest.mark.asyncio
async def test_lease_less_source_resolves_via_arp(collector, fake_db, arp_calls):
    assert await collector._resolve_device_id(STATIC_IP) == ARP_MAC
    assert len(arp_calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("invalid_mac", ["unknown", 42])
async def test_invalid_lease_mac_uses_arp_snapshot(
    collector, fake_db, arp_calls, invalid_mac
):
    fake_db._leases[f"dhcp_lease_by_ip:{STATIC_IP}"] = {"mac_address": invalid_mac}

    assert await collector._resolve_device_id(STATIC_IP) == ARP_MAC
    assert len(arp_calls) == 1


@pytest.mark.asyncio
async def test_arp_tier_never_spawns_a_subprocess(collector, fake_db, arp_calls):
    await collector._resolve_device_id(STATIC_IP)
    assert arp_calls[0]["allow_subprocess"] is False


@pytest.mark.asyncio
async def test_unresolvable_source_still_returns_none(collector, fake_db, arp_calls):
    assert await collector._resolve_device_id(GHOST_IP) is None


@pytest.mark.asyncio
async def test_unresolved_source_is_negatively_cached(collector, fake_db, arp_calls):
    assert await collector._resolve_device_id(GHOST_IP) is None
    first_lease_reads = len(fake_db.gets)
    first_arp_reads = len(arp_calls)

    for _ in range(5):
        assert await collector._resolve_device_id(GHOST_IP) is None

    assert len(fake_db.gets) == first_lease_reads, "lease index re-read while cached"
    assert len(arp_calls) == first_arp_reads, "ARP snapshot re-read while cached"


@pytest.mark.asyncio
async def test_negative_cache_expires(collector, fake_db, arp_calls, monkeypatch):
    assert await collector._resolve_device_id(GHOST_IP) is None
    assert len(arp_calls) == 1

    for ip in list(collector._unresolved_until):
        collector._unresolved_until[ip] = 0.0

    fake_db._leases[f"dhcp_lease_by_ip:{GHOST_IP}"] = {"mac_address": LEASE_MAC}
    assert await collector._resolve_device_id(GHOST_IP) == LEASE_MAC.lower()


@pytest.mark.asyncio
async def test_negative_cache_is_bounded(collector, fake_db, arp_calls):
    from api.network.traffic_accounting import collector as mod

    for i in range(mod._UNRESOLVED_CACHE_MAX + 200):
        await collector._resolve_device_id(f"10.9.{i // 256}.{i % 256}")

    assert len(collector._unresolved_until) <= mod._UNRESOLVED_CACHE_MAX


@pytest.mark.asyncio
async def test_arp_failure_is_not_fatal(collector, fake_db, monkeypatch):

    async def _boom(ip, *, allow_subprocess=True):
        raise RuntimeError("redis down")

    from api.network import utilities

    monkeypatch.setattr(utilities, "get_mac_from_ip", _boom)
    assert await collector._resolve_device_id(STATIC_IP) is None


@pytest.mark.asyncio
async def test_mac_is_normalised_for_the_key(collector, fake_db, arp_calls):
    resolved = await collector._resolve_device_id(LEASED_IP)
    assert resolved == resolved.lower()
    assert resolved.count(":") == 5
