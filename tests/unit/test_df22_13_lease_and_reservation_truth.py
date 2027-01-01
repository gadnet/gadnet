from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest

from api.network.zones.services.dhcp_service import DHCPService

OLD_MAC = "da:78:2d:00:53:30"
NEW_MAC = "ce:6b:18:00:53:87"
SERIAL = "687296583821114282559840463136285082565123502761"
RESERVED_IP = "192.168.1.8"


def test_lease_rewrite_does_not_go_through_a_rename():
    import api.network.zones.services.dhcp_service as mod

    assert not hasattr(mod, "priv_move_async"), (
        "dhcp_service must not hold a rename primitive: renaming over "
        "/var/lib/dhcp/dhcpd.leases detaches the running dnsmasq from the path"
    )
    assert hasattr(mod, "priv_write_async")

    source = Path(mod.__file__).read_text(encoding="utf-8")
    assert "priv_write_async(self.DHCP_LEASE_FILE" in source


class _Db:
    def __init__(self, rows: dict):
        self.rows = dict(rows)
        self.writes: list[tuple[str, dict]] = []

    async def get(self, key, *a, **kw):
        return self.rows.get(key)

    async def set(self, key, value, *a, **kw):
        self.rows[key] = value
        self.writes.append((key, value))
        return True


@pytest.mark.asyncio
async def test_reservation_mac_is_repointed_to_the_newest_mac():
    key = f"admin_static_ip:{SERIAL}"
    db = _Db({key: {"ip_address": RESERVED_IP, "mac_address": OLD_MAC}})

    with patch("api.core.database.db", db):
        await DHCPService()._reconcile_reservation_macs(
            {SERIAL: (NEW_MAC, "2026-09-22T11:21:01")}
        )

    assert db.rows[key]["mac_address"] == NEW_MAC
    assert db.rows[key]["ip_address"] == RESERVED_IP, "the IP must not move"
    assert "mac_reconciled_at" in db.rows[key]


@pytest.mark.asyncio
async def test_a_reservation_already_pointing_at_the_newest_mac_is_not_rewritten():
    key = f"admin_static_ip:{SERIAL}"
    db = _Db({key: {"ip_address": RESERVED_IP, "mac_address": NEW_MAC}})

    with patch("api.core.database.db", db):
        await DHCPService()._reconcile_reservation_macs(
            {SERIAL: (NEW_MAC.upper(), "2026-09-22T11:21:01")}
        )

    assert db.writes == [], "case-only difference must not cause a write"


@pytest.mark.asyncio
async def test_a_missing_reservation_is_skipped_quietly():
    db = _Db({})
    with patch("api.core.database.db", db):
        await DHCPService()._reconcile_reservation_macs(
            {SERIAL: (NEW_MAC, "2026-09-22T11:21:01")}
        )
    assert db.writes == []


@pytest.mark.asyncio
async def test_responder_on_the_same_certificate_is_not_a_conflict():
    from api.scheduling.scheduler import _responder_shares_certificate

    db = _Db({f"mac_cert_binding:{NEW_MAC}": {"certificate_serial": SERIAL}})
    with patch("api.core.database.db", db):
        assert await _responder_shares_certificate(f"admin_static_ip:{SERIAL}", NEW_MAC)
        assert await _responder_shares_certificate(
            f"admin_static_ip:{SERIAL}", NEW_MAC.upper()
        )


@pytest.mark.asyncio
async def test_a_foreign_responder_is_still_a_conflict():
    from api.scheduling.scheduler import _responder_shares_certificate

    db = _Db(
        {
            "mac_cert_binding:aa:bb:cc:dd:ee:ff": {
                "certificate_serial": "9999999999999999"
            }
        }
    )
    with patch("api.core.database.db", db):
        assert not await _responder_shares_certificate(
            f"admin_static_ip:{SERIAL}", "aa:bb:cc:dd:ee:ff"
        )
        assert not await _responder_shares_certificate(
            f"admin_static_ip:{SERIAL}", "11:22:33:44:55:66"
        )


@pytest.mark.asyncio
async def test_an_unreadable_binding_keeps_the_conservative_default():
    from api.scheduling.scheduler import _responder_shares_certificate

    broken = AsyncMock()
    broken.get = AsyncMock(side_effect=RuntimeError("redis down"))
    with patch("api.core.database.db", broken):
        assert not await _responder_shares_certificate(
            f"admin_static_ip:{SERIAL}", NEW_MAC
        )


def test_the_certificate_forward_grant_is_superseded():
    source = Path(
        __import__("api.network.firewall", fromlist=["x"]).__file__
    ).read_text(encoding="utf-8")
    assert 'f"cert_forward_{certificate_serial[:16]}"' in source
    assert 'f"cert_admin_input_{certificate_serial[:16]}"' in source


def test_shared_auth_prefers_the_live_csrf_cookie():
    js = Path("router/api/static/js/shared-auth.js").read_text(encoding="utf-8")
    assert "_readCsrfCookie()" in js, "helper missing"
    assert "__Host-csrf_token" in js
    cookie_at = js.index("const liveCookie = this._readCsrfCookie()")
    cache_at = js.index("now < this.csrfTokenExpiry")
    assert cookie_at < cache_at


def test_the_wifi_check_is_stage_gated():
    src = Path("router/scripts/validation/post-reboot-health-check.sh").read_text(
        encoding="utf-8"
    )
    block = src.split('if [ -n "$wifi_iface" ]; then', 1)[1].split("\n    fi", 1)[0]
    assert "STAGE_CONTEXT" in block, "WiFi check must consult the stage"
    assert 'check_network_interface "$wifi_iface"' in block
    assert "not up yet" in block, "the early-stage path must warn, not error"
