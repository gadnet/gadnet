from __future__ import annotations

from pathlib import Path

import pytest

from api.network.wireless.setup_ap import SetupAPManager

REPO_ROOT = Path(__file__).resolve().parents[3]
SETUP_AP_PY = REPO_ROOT / "router/api" / "network" / "wireless" / "setup_ap.py"


def _iface(tmp_path: Path, iface: str, flags: str | None) -> Path:
    d = tmp_path / iface
    d.mkdir()
    if flags is not None:
        (d / "flags").write_text(flags)
    return d


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        ("0x1003\n", True),
        ("0x1043\n", True),
        ("0x1002\n", False),
        ("garbage\n", False),
        (None, False),
    ],
)
def test_interface_admin_up_reads_iff_up(
    tmp_path: Path, flags: str | None, expected: bool
) -> None:
    _iface(tmp_path, "wlan0", flags)
    assert SetupAPManager._interface_admin_up("wlan0", tmp_path) is expected


def test_missing_interface_is_not_up(tmp_path: Path) -> None:
    assert SetupAPManager._interface_admin_up("wlan9", tmp_path) is False


def test_admin_up_does_not_depend_on_operstate(tmp_path: Path) -> None:
    d = _iface(tmp_path, "wlan0", "0x1003\n")
    (d / "operstate").write_text("down\n")
    assert SetupAPManager._interface_admin_up("wlan0", tmp_path) is True


def test_probe_no_longer_shells_out_for_link_state() -> None:
    text = SETUP_AP_PY.read_text(encoding="utf-8")
    start = text.index("def _check_wifi_control_ready")
    end = text.index("def is_admin_configured", start)
    body = "\n".join(
        line
        for line in text[start:end].splitlines()
        if not line.lstrip().startswith("#")
    )
    assert '"state UP"' not in body
    assert '["ip", "link", "show"' not in body
    assert "_interface_admin_up(" in body
