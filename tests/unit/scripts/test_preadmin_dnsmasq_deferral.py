from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_HEALTH = _ROOT / "router" / "scripts" / "validation" / "post-reboot-health-check.sh"
_ADDITIONAL = (
    _ROOT / "router" / "system" / "first-boot" / "lib" / "services" / "startup"
)
_ADDITIONAL = _ADDITIONAL / "additional.sh"

pytestmark = pytest.mark.skipif(not shutil.which("sh"), reason="needs a POSIX sh")


def _posix(p: Path) -> str:
    s = p.as_posix()
    if re.match(r"^[A-Za-z]:/", s):
        s = "/" + s[0].lower() + s[2:]
    return s


def _run(script: str, tmp_path: Path) -> str:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    stub = bindir / "rc-service"
    stub.write_bytes(f'#!/bin/sh\necho "$*" >> "{_posix(tmp_path)}/calls"\n'.encode())
    stub.chmod(0o755)
    f = tmp_path / "t.sh"
    f.write_bytes((f'PATH="{_posix(bindir)}:$PATH"\n' + script).encode("utf-8"))
    res = subprocess.run(
        ["sh", _posix(f)], capture_output=True, text=True, timeout=60, check=False
    )
    assert res.returncode == 0, res.stderr
    return res.stdout


def _health_block() -> str:
    src = _HEALTH.read_text(encoding="utf-8")
    start = src.index('    info "Checking DHCP/DNS service..."')
    end = src.index("    # Check Gadnet Application Service")
    return src[start:end]


def _health(tmp_path: Path, *, admin: bool, running: set[str]) -> str:
    marker = tmp_path / ".setup-complete"
    if admin:
        marker.write_text("", encoding="utf-8")
    probe = " ".join(sorted(running))
    stubs = (
        'info() { echo "INFO $*"; }\nwarn() { echo "WARN $*"; }\n'
        'success() { echo "OK $*"; }\n'
        f'probe_service_running() {{ case " {probe} " in *" $1 "*) return 0;; esac; '
        "return 3; }\n"
        "netstat() { :; }\nss() { :; }\n"
        "STAGE_CONTEXT=post-boot\n"
    )
    body = _health_block().replace("/etc/gadnet/.setup-complete", _posix(marker))
    return _run(stubs + "f() {\n" + body + "\n}\nf\n", tmp_path)


def test_pre_admin_deferred_dnsmasq_is_not_reported_down(tmp_path: Path) -> None:
    out = _health(tmp_path, admin=False, running={"dnsmasq-gadnet-setup"})
    assert "dnsmasq service is not running" not in out
    assert "deferred until an admin exists" in out
    assert "OK dnsmasq-gadnet-setup" in out


def test_pre_admin_setup_dnsmasq_down_is_reported(tmp_path: Path) -> None:
    out = _health(tmp_path, admin=False, running=set())
    assert "WARN dnsmasq-gadnet-setup is not running" in out


def test_post_admin_main_dnsmasq_is_judged(tmp_path: Path) -> None:
    assert "WARN dnsmasq service is not running" in _health(
        tmp_path, admin=True, running=set()
    )
    assert "OK dnsmasq service is running" in _health(
        tmp_path, admin=True, running={"dnsmasq"}
    )


def _zap_block() -> str:
    src = _ADDITIONAL.read_text(encoding="utf-8")
    m = re.search(
        r"^        if \[ -e /run/openrc/started/dnsmasq \]; then\n.*?^        fi\n",
        src,
        re.MULTILINE | re.DOTALL,
    )
    assert m, "stale-dnsmasq block not found in additional.sh"
    return m.group(0)


def _zap(tmp_path: Path, *, pid_alive: bool) -> tuple[str, str]:
    started = tmp_path / "started-dnsmasq"
    started.write_text("", encoding="utf-8")
    pidfile = tmp_path / "dnsmasq.pid"
    calls = tmp_path / "calls"
    if pid_alive:
        pidfile.write_text("$$", encoding="utf-8")
    body = (
        _zap_block()
        .replace("/run/openrc/started/dnsmasq", _posix(started))
        .replace(
            "/run/dnsmasq.pid /var/run/dnsmasq/dnsmasq.pid",
            f"{_posix(pidfile)} {_posix(tmp_path)}/none.pid",
        )
    )
    script = (
        'log() { echo "LOG $*"; }\n'
        f'[ -f "{_posix(pidfile)}" ] && echo $$ > "{_posix(pidfile)}"\n'
        "f() {\n" + body + "}\nf\n"
    )
    out = _run(script, tmp_path)
    return out, calls.read_text(encoding="utf-8") if calls.exists() else ""


def test_stale_crashed_state_is_zapped(tmp_path: Path) -> None:
    out, calls = _zap(tmp_path, pid_alive=False)
    assert calls.strip() == "dnsmasq zap"
    assert "Cleared the stale" in out


def test_live_main_dnsmasq_is_left_alone(tmp_path: Path) -> None:
    _, calls = _zap(tmp_path, pid_alive=True)
    assert calls == ""
