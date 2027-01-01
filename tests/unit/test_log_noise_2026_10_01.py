from __future__ import annotations

import logging
import re
import shutil
import ssl
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest

_ROOT = Path(__file__).resolve().parents[2]


def _posix(p: Path) -> str:
    s = p.as_posix()
    if re.match(r"^[A-Za-z]:/", s):
        s = "/" + s[0].lower() + s[2:]
    return s


def _sh(
    script: str, tmp_path: Path, argv0: str = "t.sh"
) -> subprocess.CompletedProcess:
    f = tmp_path / argv0
    f.write_bytes(script.encode("utf-8"))
    return subprocess.run(
        ["sh", _posix(f)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        cwd=tmp_path,
    )


_needs_sh = pytest.mark.skipif(not shutil.which("sh"), reason="needs a POSIX sh")


@pytest.mark.asyncio
async def test_root_follower_is_released_without_a_warning(caplog) -> None:
    from api.network.wireless.hostapd_log_monitor import HostapdLogMonitor

    mon = HostapdLogMonitor()
    proc = MagicMock()
    proc.terminate.side_effect = PermissionError(1, "Operation not permitted")
    proc._transport = MagicMock()
    mon._process = proc
    with caplog.at_level(logging.DEBUG):
        await mon.stop_monitoring()
    proc._transport.close.assert_called_once()
    assert mon._process is None
    assert not [
        r
        for r in caplog.records
        if r.levelno >= logging.WARNING and "terminating" in r.getMessage()
    ]


@pytest.mark.asyncio
async def test_absent_ingress_qdisc_is_not_a_warning(monkeypatch, caplog) -> None:
    from api.network.zones.services import qos_service as qs

    async def fake_exec(cmd, ignore_errors=False):
        if cmd[:3] == ["tc", "qdisc", "del"]:
            return 2, "", "Error: Cannot find specified qdisc on specified device."
        return 0, "", ""

    monkeypatch.setattr(qs, "_execute_validated_command", fake_exec)
    with caplog.at_level(logging.WARNING):
        await qs.QoSService().remove_tc_rules("br-lan")
    assert not [r for r in caplog.records if "Cannot find" in r.getMessage()]


@pytest.mark.asyncio
async def test_real_tc_failure_still_warns(monkeypatch, caplog) -> None:
    from api.network.zones.services import qos_service as qs

    async def fake_exec(cmd, ignore_errors=False):
        if cmd[:3] == ["tc", "qdisc", "del"]:
            return 2, "", "RTNETLINK answers: Operation not permitted"
        return 0, "", ""

    monkeypatch.setattr(qs, "_execute_validated_command", fake_exec)
    with caplog.at_level(logging.WARNING):
        await qs.QoSService().remove_tc_rules("br-lan")
    assert any("Operation not permitted" in r.getMessage() for r in caplog.records)


def _config_block(service: str) -> str:
    src = (_ROOT / "router" / "system" / "init.d" / service).read_text(encoding="utf-8")
    m = re.search(
        r"^_GADNET_CONFIG_OK=1\n(if \[ -f /opt/gadnet/scripts/lib/load-system-conf.sh \].*?^fi)\n",
        src,
        re.MULTILINE | re.DOTALL,
    )
    assert m, f"config block not found in {service}"
    return m.group(0)


@_needs_sh
@pytest.mark.parametrize(
    "service", ["gadnet", "gadnet-worker", "gadnet-enforcer", "gadnet-browser-gateway"]
)
def test_dependency_scan_does_not_judge_the_config(
    service: str, tmp_path: Path
) -> None:
    lib = _ROOT / "scripts" / "lib" / "load-system-conf.sh"
    block = _config_block(service).replace(
        "/opt/gadnet/scripts/lib/load-system-conf.sh", _posix(lib)
    )
    script = 'ewarn() { echo "EWARN $*"; }\n' + block + 'echo "OK=$_GADNET_CONFIG_OK"\n'
    res = _sh(script, tmp_path, argv0="gendepends.sh")
    assert res.returncode == 0, res.stderr
    assert "EWARN" not in res.stdout, res.stdout
    assert "OK=1" in res.stdout


@_needs_sh
def test_real_start_with_missing_vars_still_warns(tmp_path: Path) -> None:
    lib = _ROOT / "scripts" / "lib" / "load-system-conf.sh"
    conf = tmp_path / "system.conf"
    conf.write_text('export GADNET_HOME="/opt/gadnet"\n', encoding="utf-8")
    block = _config_block("gadnet-worker").replace(
        "/opt/gadnet/scripts/lib/load-system-conf.sh", _posix(lib)
    )
    script = (
        'ewarn() { echo "EWARN $*"; }\n'
        f'SYSTEM_CONF_SEARCH_PATHS="{_posix(conf)}"\n'
        f'GADNET_SYSTEM_CONF="{_posix(conf)}"\n'
        + block
        + 'echo "OK=$_GADNET_CONFIG_OK"\n'
    )
    res = _sh(script, tmp_path, argv0="openrc-run.sh")
    assert "OK=0" in res.stdout, res.stdout + res.stderr
    assert "EWARN" in res.stdout


@_needs_sh
def test_log_sync_skips_quietly_while_lbu_commits(tmp_path: Path) -> None:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    calls = tmp_path / "calls"
    for name, body in {
        "pgrep": 'echo "pgrep $*" >> "{c}"; [ "$1 $2" = "-x lbu" ] && exit 0; exit 1',
        "logger": 'echo "logger $*" >> "{c}"',
        "rsync": 'echo "rsync $*" >> "{c}"',
        "cp": 'echo "cp $*" >> "{c}"',
    }.items():
        stub = bindir / name
        stub.write_bytes(f"#!/bin/sh\n{body.format(c=_posix(calls))}\n".encode())
        stub.chmod(0o755)
    src = tmp_path / "src"
    src.mkdir()
    (src / "api.log").write_text("x\n", encoding="utf-8")
    script = _ROOT / "router" / "scripts" / "maintenance" / "gadnet-log-sync.sh"
    res = subprocess.run(
        ["bash", _posix(script)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env={
            "PATH": f"{_posix(bindir)}:/usr/bin:/bin",
            "GADNET_PERSISTENT_LOGS": _posix(tmp_path / "dest"),
            "GADNET_RAM_LOG_DIR": _posix(src),
            "LOG_SYNC_LBU_WAIT_SEC": "0",
            "GADNET_LOG_SYNC_STATUS_DIR": _posix(tmp_path / "sync-status"),
        },
    )
    log = calls.read_text(encoding="utf-8") if calls.exists() else ""
    assert res.returncode == 0, res.stderr
    assert "rsync" not in log and "\ncp " not in log
    assert "lbu commit still running" in log
    assert "ERROR" not in res.stderr
    status = (tmp_path / "sync-status" / "status").read_text()
    assert status.split()[2:] == ["skipped", "unknown", "0"]


@pytest.mark.asyncio
async def test_missing_geoip_db_is_info(monkeypatch, tmp_path, caplog) -> None:
    from api.network import geoip_service as gs

    monkeypatch.setattr(gs, "GEOIP_DB_PATH", tmp_path / "absent.mmdb")
    with caplog.at_level(logging.INFO):
        await gs.GeoIPService().initialize()
    recs = [r for r in caplog.records if "GeoIP database not found" in r.getMessage()]
    assert recs and all(r.levelno == logging.INFO for r in recs)


def test_ocsp_stapling_unavailable_is_info_once(monkeypatch, caplog) -> None:
    from api.certificates import ssl_manager as sm

    monkeypatch.setattr(sm, "_OCSP_STAPLE_UNAVAILABLE_LOGGED", False)
    ctx = MagicMock(spec=ssl.SSLContext)
    del ctx.set_ocsp_response_callback
    with caplog.at_level(logging.INFO):
        assert sm.apply_ocsp_stapling(ctx, "/nonexistent.pem") is False
        assert sm.apply_ocsp_stapling(ctx, "/nonexistent.pem") is False
    recs = [
        r for r in caplog.records if "OCSP stapling not available" in r.getMessage()
    ]
    assert len(recs) == 1 and recs[0].levelno == logging.INFO


@_needs_sh
def test_stage1_tightens_existing_hostapd_configs(tmp_path: Path) -> None:
    src = (
        _ROOT / "router" / "system" / "first-boot" / "lib" / "apps" / "users.sh"
    ).read_text(encoding="utf-8")
    m = re.search(
        r"^    for _hc in /etc/hostapd/\*\.conf; do\n.*?^    done\n",
        src,
        re.MULTILINE | re.DOTALL,
    )
    assert m, "hostapd.conf permission loop not found in users.sh"
    d = tmp_path / "hostapd"
    d.mkdir()
    conf = d / "hostapd.conf"
    conf.write_text("interface=wlan0\n", encoding="utf-8")
    loop = (
        m.group(0).replace("/etc/hostapd", _posix(d)).replace("chown root:root", "true")
    )
    res = _sh(loop + "stat -c %a " + _posix(conf) + "\n", tmp_path)
    assert res.returncode == 0, res.stderr
    if shutil.which("stat") and res.stdout.strip() not in ("600", "644"):
        pytest.skip("filesystem does not keep POSIX modes")
    assert "chmod 600" in m.group(0)
