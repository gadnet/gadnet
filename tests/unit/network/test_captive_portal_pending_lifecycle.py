from __future__ import annotations

import fnmatch
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

_MAC = "aa:bb:cc:dd:ee:ff"
_IP = "192.168.1.50"
_COUNTER = "captive_portal:pending_count"


class _FakeDB:
    def __init__(self, store: dict[str, Any] | None = None):
        self.store: dict[str, Any] = dict(store or {})
        self.expires: dict[str, int | None] = {}
        self.deleted: list[str] = []

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None, **_kw):
        self.store[key] = value
        self.expires[key] = expire
        return True

    async def delete(self, key):
        self.deleted.append(key)
        self.store.pop(key, None)
        return True

    async def incr(self, key, amount=1):
        self.store[key] = int(self.store.get(key, 0)) + amount
        return self.store[key]

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in list(self.store) if fnmatch.fnmatch(k, match)]


def _manager():
    from api.network.captive_portal.portal import CaptivePortalManager

    return CaptivePortalManager()


def _pending_row(mac: str, *, age_seconds: float) -> dict[str, Any]:
    seen = datetime.now(UTC) - timedelta(seconds=age_seconds)
    return {
        "mac_address": mac,
        "ip_address": _IP,
        "hostname": "guest-laptop",
        "first_seen": seen.isoformat(),
        "last_seen": seen.isoformat(),
        "status": "pending",
        "attempts": 0,
        "max_attempts": 5,
    }


def _firewall():
    fw = MagicMock()
    fw.add_device_to_zone = AsyncMock(return_value=True)
    fw.remove_device_from_all_zones = AsyncMock(return_value=True)
    return fw


@pytest.mark.asyncio
async def test_registration_is_not_blocked_by_a_drifted_counter():
    db = _FakeDB({_COUNTER: 150})
    mgr = _manager()

    with (
        patch("api.network.captive_portal.portal.db", db),
        patch("api.network.firewall.firewall_manager", _firewall()),
    ):
        result = await mgr.register_new_device(_MAC, _IP, hostname="guest-laptop")

    assert (
        result["success"] is True
    ), f"onboarding refused a device over a stale counter: {result.get('error')}"
    assert f"captive_portal:pending:{_MAC}" in db.store


@pytest.mark.asyncio
async def test_admission_is_still_capped_by_real_pending_devices():
    mgr = _manager()
    store: dict[str, Any] = {
        f"captive_portal:pending:aa:bb:cc:00:00:{i:02x}": _pending_row(
            f"aa:bb:cc:00:00:{i:02x}", age_seconds=1
        )
        for i in range(mgr.max_pending_devices)
    }
    db = _FakeDB(store)

    with (
        patch("api.network.captive_portal.portal.db", db),
        patch("api.network.firewall.firewall_manager", _firewall()),
    ):
        result = await mgr.register_new_device(_MAC, _IP)

    assert result["success"] is False
    assert "Too many pending devices" in result["error"]


@pytest.mark.asyncio
async def test_a_scan_failure_admits_rather_than_refusing_everyone():
    db = _FakeDB()
    db.scan = AsyncMock(side_effect=RuntimeError("redis down"))
    mgr = _manager()

    with (
        patch("api.network.captive_portal.portal.db", db),
        patch("api.network.firewall.firewall_manager", _firewall()),
    ):
        result = await mgr.register_new_device(_MAC, _IP)

    assert result["success"] is True


@pytest.mark.asyncio
async def test_failed_isolation_is_retried_before_pending_registration():
    db = _FakeDB()
    manager = _manager()
    firewall = _firewall()
    firewall.add_device_to_zone.side_effect = [False, True]
    pending_key = f"captive_portal:pending:{_MAC}"
    ip_key = f"captive_portal:ip_index:{_IP}"

    with (
        patch("api.network.captive_portal.portal.db", db),
        patch("api.network.firewall.firewall_manager", firewall),
    ):
        result = await manager.register_new_device(_MAC, _IP)
        assert not result["success"]
        assert pending_key not in db.store and ip_key not in db.store

        result = await manager.register_new_device(_MAC, _IP)
        assert result["status"] == "registered"
        assert firewall.add_device_to_zone.await_count == 2

    assert pending_key in db.store and db.store[ip_key] == _MAC


def test_the_pending_row_ttl_outlives_the_expiry_threshold():
    mgr = _manager()
    assert mgr._pending_row_ttl > mgr.authorization_timeout, (
        "Redis would evict the row at exactly the moment "
        "`time_since_last_seen > authorization_timeout` first became true, so "
        "nothing could ever observe a device as expired"
    )


@pytest.mark.asyncio
async def test_a_registered_row_is_written_with_the_longer_ttl():
    db = _FakeDB()
    mgr = _manager()

    with (
        patch("api.network.captive_portal.portal.db", db),
        patch("api.network.firewall.firewall_manager", _firewall()),
    ):
        await mgr.register_new_device(_MAC, _IP)

    written_ttl = db.expires.get(f"captive_portal:pending:{_MAC}")
    assert written_ttl == mgr._pending_row_ttl
    assert written_ttl > mgr.authorization_timeout


@pytest.mark.asyncio
async def test_an_expired_row_is_swept_and_the_counter_reconciled():
    mgr = _manager()
    db = _FakeDB(
        {
            f"captive_portal:pending:{_MAC}": _pending_row(
                _MAC, age_seconds=mgr.authorization_timeout + 30
            ),
            _COUNTER: 42,
        }
    )
    fw = _firewall()

    with (
        patch("api.network.captive_portal.portal.db", db),
        patch("api.network.firewall.firewall_manager", fw),
    ):
        cleaned = await mgr.cleanup_expired_devices()

    assert cleaned == 1
    assert f"captive_portal:pending:{_MAC}" in db.deleted
    fw.remove_device_from_all_zones.assert_awaited_once()
    assert db.store[_COUNTER] == 0


@pytest.mark.asyncio
async def test_a_fresh_row_is_not_swept():
    mgr = _manager()
    db = _FakeDB({f"captive_portal:pending:{_MAC}": _pending_row(_MAC, age_seconds=5)})
    fw = _firewall()

    with (
        patch("api.network.captive_portal.portal.db", db),
        patch("api.network.firewall.firewall_manager", fw),
    ):
        cleaned = await mgr.cleanup_expired_devices()

    assert cleaned == 0
    fw.remove_device_from_all_zones.assert_not_awaited()
    assert db.store[_COUNTER] == 1, "the counter must still reflect the live row"


def test_the_sweeper_is_registered_on_the_scheduler():
    import inspect

    from api.scheduling import scheduler as sched_mod

    src = inspect.getsource(sched_mod._register_firewall_maintenance_jobs)
    assert (
        "cleanup_captive_portal_pending" in src
    ), "the sweep still has no periodic caller, so the counter drifts again"
    block = src[src.index("cleanup_captive_portal_pending") :]
    assert "next_run_time" in block[:900], (
        "a counter already drifted by the previous process refuses onboarding "
        "right now, so the first pass must not wait a full interval"
    )


def test_the_scheduler_wrapper_calls_the_real_sweeper():
    import inspect

    from api.scheduling import scheduler as sched_mod

    src = inspect.getsource(sched_mod.cleanup_captive_portal_pending)
    assert "cleanup_expired_devices()" in src
