from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from api.network.wireless.hostapd_log_monitor import HostapdLogMonitor


def test_wifi_log_goes_to_the_ram_log_dir(tmp_path: Path) -> None:
    with patch(
        "api.core.config._get_system_value",
        lambda key, default=None, *a, **k: (
            str(tmp_path) if key == "GADNET_RAM_LOG_DIR" else default
        ),
    ):
        mon = HostapdLogMonitor()

    assert mon.wifi_log_file == tmp_path / "wifi-connections.log"
    assert ".gadnet-logs" not in str(mon.wifi_log_file)


def test_logrotate_never_rotates_on_the_card() -> None:
    conf = (
        Path(__file__).resolve().parents[2] / "config" / "logrotate.d" / "gadnet"
    ).read_text(encoding="utf-8")
    stanzas = [
        line
        for line in conf.splitlines()
        if line.startswith("/") and not line.lstrip().startswith("#")
    ]
    assert not [s for s in stanzas if s.startswith("/media/")], stanzas
    assert "/var/log/gadnet/wifi-connections.log {" in stanzas
