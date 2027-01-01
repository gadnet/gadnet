from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BRIDGES = (
    REPO
    / "router"
    / "system"
    / "first-boot"
    / "lib"
    / "services"
    / "startup"
    / "bridges.sh"
)
STAGE2 = REPO / "router" / "system" / "first-boot" / "first-boot-stage2.sh"


def test_bridges_sh_detects_vlan_mode_from_system_conf() -> None:
    text = BRIDGES.read_text(encoding="utf-8", errors="replace")
    assert (
        "system.conf" in text
    ), "bridges.sh must read NETWORK_MODE from /etc/gadnet/system.conf"
    assert "NETWORK_MODE:-" in text or "NETWORK_MODE}" in text
    assert 'phase8_mode="vlan"' in text


def test_bridges_sh_precreates_all_zone_bridges_in_vlan_mode() -> None:
    text = BRIDGES.read_text(encoding="utf-8", errors="replace")
    for zbridge in ("br-admin", "br-trusted", "br-iot", "br-guest", "br-isolation"):
        assert (
            zbridge in text
        ), f"bridges.sh must create zone bridge {zbridge!r} in VLAN mode"
    assert (
        "ip link add name" in text
    ), "bridges.sh must use `ip link add name <br> type bridge` for idempotent creation"


def test_bridges_sh_expected_bridges_expands_in_vlan_mode() -> None:
    text = BRIDGES.read_text(encoding="utf-8", errors="replace")
    assert (
        'expected_bridges="br-lan br-admin br-trusted br-iot br-guest br-isolation"'
        in text
    ), "VLAN-mode verification must expect all 5 zone bridges plus br-lan"


def test_stage2_still_differentiates_vlan_vs_flat() -> None:
    text = STAGE2.read_text(encoding="utf-8", errors="replace")
    assert (
        "br-admin br-trusted br-guest br-isolation br-iot" in text
    ), "stage2 VLAN-mode verification branch must list all 5 zone bridges"
    assert (
        "br-lan bridge: UP (flat mode - all zones use br-lan)" in text
    ), "stage2 flat-mode branch must verify only br-lan"
