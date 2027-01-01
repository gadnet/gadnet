from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

from api.core.config import get_config


def test_allowed_zones_includes_static_seed() -> None:
    network = get_config().network
    allowed = network.allowed_zones()
    assert {"admin", "trusted", "isolation"} <= allowed


def test_allowed_zones_folds_in_live_custom_zones() -> None:
    network = get_config().network
    fake_manager = SimpleNamespace(
        _initialized=True,
        zones={"lab": object(), "cameras": object()},
    )
    with patch("api.network.zones.zone_manager", fake_manager):
        allowed = network.allowed_zones()
    assert "lab" in allowed
    assert "cameras" in allowed
    assert "admin" in allowed


def test_allowed_zones_ignores_uninitialized_manager() -> None:
    network = get_config().network
    fake_manager = SimpleNamespace(_initialized=False, zones={"lab": object()})
    with patch("api.network.zones.zone_manager", fake_manager):
        allowed = network.allowed_zones()
    assert "lab" not in allowed
    assert "trusted" in allowed


def test_allowed_zones_falls_back_on_resolution_error() -> None:
    network = get_config().network

    class _Boom:
        _initialized = True

        @property
        def zones(self):
            raise RuntimeError("boom")

    with patch("api.network.zones.zone_manager", _Boom()):
        allowed = network.allowed_zones()
    assert {"admin", "trusted"} <= allowed
