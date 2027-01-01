from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FIRST_BOOT = REPO / "router" / "system" / "first-boot"
INITD = REPO / "router" / "system" / "init.d"
SYSTEM_CONF = REPO / "config" / "system.conf"
NET_CONFIG = FIRST_BOOT / "lib" / "network" / "config.sh"


def _uncommented(path: Path) -> list[tuple[int, str]]:
    rows = []
    for number, raw in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        stripped = raw.strip()
        if stripped and not stripped.startswith("#"):
            rows.append((number, raw))
    return rows


def test_stage1_never_aborts_unconditionally_on_a_missing_uplink() -> None:
    rows = _uncommented(NET_CONFIG)
    text = NET_CONFIG.read_text(encoding="utf-8")
    exits = [(n, r) for n, r in rows if re.search(r"\bexit 1\b", r)]
    assert exits, (
        "the gated abort path should still exist for operators who set "
        "NETWORK_REQUIRE_WAN_AT_FIRST_BOOT=true"
    )
    for number, raw in exits:
        window = "\n".join(text.splitlines()[max(0, number - 8) : number])
        assert "NETWORK_REQUIRE_WAN_AT_FIRST_BOOT" in window, (
            f"{NET_CONFIG.name}:{number} aborts first boot without checking "
            f"NETWORK_REQUIRE_WAN_AT_FIRST_BOOT: {raw.strip()}"
        )


def test_no_uplink_is_opt_in_to_be_fatal() -> None:
    conf = SYSTEM_CONF.read_text(encoding="utf-8")
    match = re.search(
        r'^export NETWORK_REQUIRE_WAN_AT_FIRST_BOOT="([^"]*)"', conf, re.MULTILINE
    )
    assert match, "the gate must be declared in system.conf"
    assert (
        match.group(1) == "false"
    ), "a bare Pi with no cable must be able to finish setup over its Setup AP"


def test_stage1_records_that_it_came_up_without_an_uplink() -> None:
    text = NET_CONFIG.read_text(encoding="utf-8")
    assert "/etc/gadnet/.no-wan-at-firstboot" in text


def test_empty_wan_is_never_treated_as_an_existing_interface() -> None:
    verification = FIRST_BOOT / "lib" / "network" / "verification.sh"
    text = verification.read_text(encoding="utf-8")
    assert '[ -z "$wan_iface" ]' in text, (
        "verification.sh must special-case an empty WAN before testing "
        "/sys/class/net/$wan_iface"
    )


def test_driver_loading_is_bounded_across_all_members() -> None:
    text = (INITD / "bridge-interfaces").read_text(encoding="utf-8")
    assert "_bi_driver_budget" in text, (
        "bridge-interfaces must carry a budget shared across every missing "
        "member; when it fails, gadnet (which needs it) never starts and the "
        "Setup AP never comes up"
    )
    assert (
        "USB_ETHERNET_MODULES" in text
    ), "the driver list belongs to system.conf, not to a literal in the script"


def test_udev_calls_are_gated_on_a_running_udevd() -> None:
    text = (INITD / "bridge-interfaces").read_text(encoding="utf-8")
    assert "[ -S /run/udev/control ]" in text


def test_bridge_succeeds_with_no_wired_members() -> None:
    text = (INITD / "bridge-interfaces").read_text(encoding="utf-8")
    assert (
        'log_warn "  No LAN interfaces to add to br-lan"' not in text
    ), "warning on a normal path trains operators to ignore bridge warnings"
    assert "No wired LAN members for br-lan" in text


def test_overlay_rollback_can_be_suppressed_and_disabled() -> None:
    text = (INITD / "overlay-check").read_text(encoding="utf-8")
    assert "BOOT_ATTEMPT_ROLLBACK_ENABLED" in text
    assert "_oc_overlay_is_suspect" in text, (
        "the apkovl swap must ask whether the overlay is even implicated "
        "before destroying the operator's configuration"
    )
    conf = SYSTEM_CONF.read_text(encoding="utf-8")
    assert re.search(r"^export BOOT_ATTEMPT_ROLLBACK_ENABLED=", conf, re.MULTILINE)


def test_boot_console_verbosity_is_configurable() -> None:
    rpi = REPO / "image" / "build-lib" / "rpi-configuration.sh"
    text = rpi.read_text(encoding="utf-8")
    assert "BOOT_CONSOLE_VERBOSE" in text
    assert "quiet loglevel=3" not in text.replace(
        '_console_opts="quiet loglevel=3"', ""
    ), "the quiet flags must come from the knob, not be hardcoded in cmdline.txt"
    conf = SYSTEM_CONF.read_text(encoding="utf-8")
    for key in (
        "BOOT_CONSOLE_VERBOSE",
        "BOOT_CONSOLE_LOGLEVEL",
        "KERNEL_PRINTK_CONSOLE_LEVEL",
    ):
        assert re.search(rf"^export {key}=", conf, re.MULTILINE), f"{key} missing"


def test_runtime_printk_write_respects_the_verbose_knob() -> None:
    text = (INITD / "bridge-interfaces").read_text(encoding="utf-8")
    assert 'echo "4 4 1 4" > /proc/sys/kernel/printk' not in text
    assert "BOOT_CONSOLE_VERBOSE" in text


def test_boot_snapshot_ships_and_is_invoked() -> None:
    snapshot = REPO / "scripts" / "deployment" / "gadnet-boot-snapshot.sh"
    assert snapshot.is_file()
    progress = (INITD / "gadnet-boot-progress").read_text(encoding="utf-8")
    assert "gadnet-boot-snapshot.sh" in progress
    body = progress[progress.index("start() {") :]
    snap_at = body.index("gadnet-boot-snapshot.sh")
    first_return = body.index("return 0")
    assert (
        snap_at < first_return
    ), "the snapshot must run before gadnet-boot-progress returns early"
