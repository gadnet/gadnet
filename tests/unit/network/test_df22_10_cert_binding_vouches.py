from __future__ import annotations

import pytest
from tests.nft_rules import chain
from tests.test_arp_pinning_reconcile import (
    _FakeDb,
    _pinned_macs,
    _run,
    _service,
)

ADMIN_MAC_OLD = "42:69:07:00:53:02"
ADMIN_MAC_NEW = "ee:d4:4b:00:53:e7"
SERIAL = "1937523887397730"
BOUND_IP = "192.168.1.10"
RESERVED_IP = "192.168.1.8"


class _BindingDb(_FakeDb):

    def __init__(self, leases, *, bindings, reverse):
        super().__init__(leases)
        self._bindings = bindings
        self._reverse = reverse

    async def get(self, key):
        if key.startswith("mac_cert_binding:"):
            return self._bindings.get(key.split(":", 1)[1])
        if key.startswith("ip_cert_binding:"):
            return self._reverse.get(key.split(":", 1)[1])
        return await super().get(key)

    async def keys(
        self, pattern="*", user_context=None, *, primary_only=False, scan_count=500
    ):
        if pattern == "mac_cert_binding:*":
            return [f"mac_cert_binding:{m}" for m in self._bindings]
        return []

    async def scan(self, cursor, match="", count=100):
        if match == "ip_cert_binding:*":
            return (0, [f"ip_cert_binding:{ip}" for ip in self._reverse])
        return await super().scan(cursor, match=match, count=count)


def _bindings():
    return {
        ADMIN_MAC_OLD: {
            "certificate_serial": SERIAL,
            "created_at": "2026-09-22T08:50:12",
        },
        ADMIN_MAC_NEW: {
            "certificate_serial": SERIAL,
            "created_at": "2026-09-22T08:56:21",
        },
    }


@pytest.mark.asyncio
async def test_cert_binding_vouches_for_a_leaseless_admin_ip():
    db = _BindingDb(
        {ADMIN_MAC_OLD: RESERVED_IP},
        bindings=_bindings(),
        reverse={BOUND_IP: {"certificate_serial": SERIAL, "ip_address": BOUND_IP}},
    )
    svc = _service()
    go, rec = _run(svc, db=db)
    ok, _ = await go()
    assert ok
    pairs = _pinned_macs(chain(rec, "MAC_IP_PINNING"))
    assert (BOUND_IP, ADMIN_MAC_NEW) in pairs
    assert (RESERVED_IP, ADMIN_MAC_OLD) in pairs


@pytest.mark.asyncio
async def test_lease_source_outranks_the_binding_for_the_same_ip():
    db = _BindingDb(
        {ADMIN_MAC_OLD: RESERVED_IP},
        bindings=_bindings(),
        reverse={
            RESERVED_IP: {"certificate_serial": SERIAL, "ip_address": RESERVED_IP}
        },
    )
    svc = _service()
    go, rec = _run(svc, db=db)
    await go()
    pairs = _pinned_macs(chain(rec, "MAC_IP_PINNING"))
    assert (RESERVED_IP, ADMIN_MAC_OLD) in pairs
    assert (RESERVED_IP, ADMIN_MAC_NEW) not in pairs


@pytest.mark.asyncio
async def test_binding_without_a_mac_binding_does_not_vouch():
    db = _BindingDb(
        {},
        bindings={},
        reverse={BOUND_IP: {"certificate_serial": SERIAL, "ip_address": BOUND_IP}},
    )
    svc = _service()
    go, rec = _run(svc, db=db)
    await go()
    assert _pinned_macs(chain(rec, "MAC_IP_PINNING")) == set()
