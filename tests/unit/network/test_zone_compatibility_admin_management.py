from __future__ import annotations

import pytest

from api.network.ui.network_map import NetworkSecurityValidator

MATRIX = NetworkSecurityValidator.ZONE_COMPATIBILITY

ALL_ZONES = (
    "trusted",
    "guest",
    "iot",
    "dmz",
    "quarantine",
    "infrastructure",
    "isolation",
    "admin",
    "management",
)


@pytest.mark.parametrize(
    "zone",
    ["admin", "management"],
)
def test_self_pair_allowed(zone: str) -> None:
    assert MATRIX[(zone, zone)] is True, (
        f"({zone}, {zone}) must default-allow — same zone has no " "isolation boundary."
    )


@pytest.mark.parametrize("zone", ["admin", "management"])
def test_isolation_blocked_both_directions(zone: str) -> None:
    assert MATRIX[(zone, "isolation")] is False
    assert MATRIX[("isolation", zone)] is False


def test_admin_to_management_allowed() -> None:
    assert MATRIX[("admin", "management")] is True
    assert MATRIX[("management", "admin")] is True


def test_admin_to_general_zones_default_denied() -> None:
    for general in ("trusted", "guest", "iot", "dmz", "quarantine"):
        assert (
            MATRIX[("admin", general)] is False
        ), f"admin → {general} must default-deny; got True"
        assert (
            MATRIX[(general, "admin")] is False
        ), f"{general} → admin must default-deny; got True"


def test_management_to_general_zones_default_denied() -> None:
    for general in ("trusted", "guest", "iot", "dmz", "quarantine"):
        assert MATRIX[("management", general)] is False
        assert MATRIX[(general, "management")] is False


def test_infrastructure_admin_path_allowed() -> None:
    assert MATRIX[("infrastructure", "admin")] is True
    assert MATRIX[("infrastructure", "management")] is True
    assert MATRIX[("admin", "infrastructure")] is True
    assert MATRIX[("management", "infrastructure")] is True


def test_matrix_has_no_implicit_misses_for_new_zones() -> None:
    for new in ("admin", "management"):
        for other in ALL_ZONES:
            assert (new, other) in MATRIX, f"missing pair ({new}, {other})"
            assert (other, new) in MATRIX, f"missing pair ({other}, {new})"
