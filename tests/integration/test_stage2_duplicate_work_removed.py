from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEPLOY = REPO_ROOT / "scripts" / "deployment"
FIRST_BOOT = DEPLOY.parents[1] / "router" / "system" / "first-boot"
BRIDGES_SH = FIRST_BOOT / "lib" / "services" / "startup" / "bridges.sh"
ADDITIONAL_SH = FIRST_BOOT / "lib" / "services" / "startup" / "additional.sh"
OPERATIONS_SH = FIRST_BOOT / "lib" / "lbu" / "operations.sh"
VALIDATION_STAGE1_SH = FIRST_BOOT / "lib" / "validation" / "stage1.sh"
BOOT_DISPLAY_START = FIRST_BOOT / "boot-display-start.sh"
OVERLAY_CHECK = DEPLOY.parents[1] / "router/system/init.d/overlay-check"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_bridge_reset_is_conditional_on_openrc_state() -> None:
    text = _read(BRIDGES_SH)
    guard = text.index("/run/openrc/started/bridge-interfaces ] &&")
    zap = text.index("rc-service bridge-interfaces zap")
    assert guard < zap, "the started-marker guard must precede the zap"
    assert "no dependency reset needed" in text
    assert "ALWAYS zap + restart" not in text


def test_bridge_wait_polls_instead_of_fixed_sleep() -> None:
    text = _read(BRIDGES_SH)
    start = text.index('start_service_with_logging "bridge-interfaces" 120')
    end = text.index("phase8_mode", start)
    window = text[start:end]
    assert re.search(r"^\s*sleep 2\s*$", window, re.MULTILINE) is None
    assert "ip link show br-lan" in window


def test_overlay_check_records_a_receipt_for_verified_archives() -> None:
    text = _read(OVERLAY_CHECK)
    assert "_oc_record_verified" in text
    assert "/run/gadnet/overlay-verified" in text
    start = text.index("start() {")
    assert "rm -f /run/gadnet/overlay-verified" in text[start : start + 800]


def test_stage2_consumes_the_receipt_instead_of_relisting_the_apkovl() -> None:
    ops = _read(OPERATIONS_SH)
    assert re.search(r"^overlay_verified_this_boot\(\) \{", ops, re.MULTILINE)
    assert 'overlay_verified_this_boot "$alpine_file"' in ops
    val = _read(VALIDATION_STAGE1_SH)
    assert 'overlay_verified_this_boot "$overlay_path"' in val
    assert '_stage1_overlay_has_config "$overlay_path"' in val
    assert 'timeout 30 tar -tzf "$1"' in val


def test_dnsmasq_dhcp_socket_probe_matches_inaddr_any() -> None:
    text = _read(ADDITIONAL_SH)
    m = re.search(r'ss -lun 2>/dev/null \| grep -qE "([^"]+)"', text)
    assert m, "ss probe not found"
    pattern = (
        m.group(1).replace("${ROUTER_IP}", "192.168.1.1").replace("[[:space:]]", r"\s")
    )
    for sample in (
        "UNCONN 0 0 0.0.0.0:67 0.0.0.0:*",
        "UNCONN 0 0 *:67 *:*",
        "UNCONN 0 0 192.168.1.1:67 0.0.0.0:*",
    ):
        assert re.search(pattern, sample), sample
    assert not re.search(pattern, "UNCONN 0 0 0.0.0.0:6767 0.0.0.0:*")


def test_boot_display_checks_pidfile_before_the_rich_probe() -> None:
    text = _read(BOOT_DISPLAY_START)
    assert text.index('kill -0 "$(cat "$PID_FILE"') < text.index('-c "import rich"')
