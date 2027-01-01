from __future__ import annotations

from pathlib import Path

import pytest

JS = Path("router/api/static/js")


def _read(rel: Path) -> str:
    if not rel.exists():
        pytest.skip(f"{rel} missing")
    return rel.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def auth_src() -> str:
    return _read(JS / "shared-auth.js")


def test_refresh_is_gated_on_near_expiry(auth_src: str) -> None:
    assert (
        "_shouldRefreshNow(now)" in auth_src
    ), "keepalive must gate on _shouldRefreshNow"
    assert "_shouldRefreshNow(now) {" in auth_src, "_shouldRefreshNow helper must exist"
    assert "REFRESH_MARGIN_MS" in auth_src
    assert "FALLBACK_ACCESS_TOKEN_TTL_MS" in auth_src


def test_access_token_expiry_captured_from_response(auth_src: str) -> None:
    assert "data.expires_in" in auth_src
    assert "_accessTokenExpiresAt" in auth_src


def test_429_backs_off_not_hard_stops(auth_src: str) -> None:
    assert "_refreshBackoffUntil" in auth_src, "backoff state must exist"
    assert (
        "stopping keepalive" not in auth_src
    ), "the 3x-429 -> stopActivityBasedRefresh hard-stop must be replaced by backoff"


@pytest.fixture(scope="module")
def init_src() -> str:
    return _read(JS / "admin-dashboard-init.js")


def test_watchdog_no_longer_trusts_the_live_chip(init_src: str) -> None:
    assert (
        "getAttribute('data-live-state') === 'live'" not in init_src
    ), "watchdog must not early-return on the chip reading 'live'"
    assert (
        "_busConnected()" in init_src
    ), "watchdog must consult the real SSE socket state"


def test_reconnect_triggers_catchup_fetch(init_src: str) -> None:
    for handler in ("connection_open", "connection_restored", "connection_lost"):
        assert handler in init_src
    assert "connection_degraded" in init_src, "silent-drop signal must be handled"
    assert init_src.count("debouncedReload()") >= 4


def test_tab_visible_refetches(init_src: str) -> None:
    assert "_dashVisibilityHandler" in init_src
    assert "addEventListener('visibilitychange', _dashVisibilityHandler)" in init_src
    assert (
        "removeEventListener('visibilitychange', _dashVisibilityHandler)" in init_src
    ), "visibility handler must be torn down on nav-away"


def test_event_bus_surfaces_silent_drops_and_can_force_reconnect() -> None:
    src = _read(JS / "admin-event-bus.js")
    assert "connection_degraded" in src
    assert "forceReconnect()" in src, "forceReconnect must exist for the watchdog"
    force = src[src.find("forceReconnect()") :]
    force = force[: force.find("disconnect()")]
    assert "_errorTimestamps = []" in force
    assert "_openConnection()" in force
