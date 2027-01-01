from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_LIB = _ROOT / "scripts" / "lib" / "hostname-migrate.sh"
_STATE = _ROOT / "scripts" / "lib" / "update-state.sh"

pytestmark = pytest.mark.skipif(not shutil.which("sh"), reason="needs a POSIX sh")

_CONF = """\
export GADNET_HOSTNAME="gadnet"
export DEFAULT_HOSTNAME="gadnet"
export ROUTER_IP="192.168.1.1"
export DNSSEC_INSECURE_DOMAINS="gadnet"
export PKI_FQDN=""
export LEGACY_HOSTNAME="gadnet"
"""


def _posix(p: Path) -> str:
    s = str(p).replace("\\", "/")
    if len(s) > 1 and s[1] == ":":
        s = f"/{s[0].lower()}{s[2:]}"
    return s


def _run(tmp: Path, func: str, kind: str | None) -> subprocess.CompletedProcess:
    conf = tmp / "system.conf"
    if kind is not None:
        (tmp / "kind").write_text(kind + "\n", encoding="utf-8")
    script = (
        f'. "{_posix(_STATE)}"; . "{_posix(_LIB)}"; '
        f'HOSTNAME_MIGRATE_MARKER="{_posix(tmp / "marker")}"; '
        f'{func} "{_posix(conf)}" "{_posix(tmp / "dnsmasq.conf")}" '
        f'"{_posix(tmp / "bak")}"'
    )
    return subprocess.run(
        ["sh", "-c", script], capture_output=True, text=True, timeout=30, check=False
    )


@pytest.fixture
def device(tmp_path: Path) -> Path:
    conf = _CONF + f'export ADMIN_KIND_STATE_PATH="{_posix(tmp_path / "kind")}"\n'
    (tmp_path / "system.conf").write_bytes(conf.encode())
    (tmp_path / "dnsmasq.conf").write_bytes(
        b"address=/gadnet/192.168.1.1\nlocal=/gadnet/\n"
    )
    return tmp_path


def _conf(tmp: Path) -> str:
    return (tmp / "system.conf").read_text(encoding="utf-8")


def test_certificate_admin_is_renamed_and_old_names_stay(device: Path) -> None:
    res = _run(device, "hostname_migrate", "certificate")
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == "renamed"
    conf = _conf(device)
    assert 'export GADNET_HOSTNAME="gadnet.lan"' in conf
    assert 'export DEFAULT_HOSTNAME="gadnet.lan"' in conf
    assert 'export LEGACY_HOSTNAME="gadnet"' in conf
    assert 'export DNSSEC_INSECURE_DOMAINS="gadnet.lan,gadnet"' in conf
    assert 'export PKI_FQDN="pki.gadnet"' in conf
    dns = (device / "dnsmasq.conf").read_text(encoding="utf-8")
    assert "address=/gadnet/192.168.1.1" in dns
    assert "host-record=gadnet.lan,192.168.1.1" in dns
    for label in ("admin", "setup", "pki", "www", "user", "onboarding"):
        assert f"host-record={label}.gadnet.lan,192.168.1.1" in dns
    assert "address=/gadnet.lan/" not in dns
    assert "address=/wpad.gadnet.lan/" in dns
    assert "local=/gadnet.lan/" in dns


def test_second_run_changes_nothing(device: Path) -> None:
    _run(device, "hostname_migrate", "certificate")
    before = (_conf(device), (device / "dnsmasq.conf").read_text(encoding="utf-8"))
    res = _run(device, "hostname_migrate", "certificate")
    assert res.returncode == 0 and res.stdout.strip() == ""
    after = (_conf(device), (device / "dnsmasq.conf").read_text(encoding="utf-8"))
    assert before == after


@pytest.mark.parametrize("kind", ["passkey", "unusable", "error", None])
def test_passkey_or_unknown_admin_keeps_the_old_name(device: Path, kind) -> None:
    res = _run(device, "hostname_migrate", kind)
    assert res.returncode == 0
    assert 'export GADNET_HOSTNAME="gadnet"' in _conf(device)
    assert not (device / "marker").exists()


def test_no_admin_yet_is_renamed(device: Path) -> None:
    assert _run(device, "hostname_migrate", "none").stdout.strip() == "renamed"


def test_operator_pki_fqdn_is_kept(device: Path) -> None:
    conf = _conf(device).replace('PKI_FQDN=""', 'PKI_FQDN="ca.example.lan"')
    (device / "system.conf").write_bytes(conf.encode())
    _run(device, "hostname_migrate", "certificate")
    assert 'export PKI_FQDN="ca.example.lan"' in _conf(device)


def test_dotted_hostname_is_left_alone(device: Path) -> None:
    conf = _conf(device).replace(
        'GADNET_HOSTNAME="gadnet"', 'GADNET_HOSTNAME="router.home.arpa"'
    )
    (device / "system.conf").write_bytes(conf.encode())
    res = _run(device, "hostname_migrate", "certificate")
    assert res.stdout.strip() == ""
    assert 'GADNET_HOSTNAME="router.home.arpa"' in _conf(device)


def test_undo_restores_both_files(device: Path) -> None:
    original = (_conf(device), (device / "dnsmasq.conf").read_text(encoding="utf-8"))
    _run(device, "hostname_migrate", "certificate")
    res = _run(device, "hostname_migrate_undo", None)
    assert res.returncode == 0, res.stderr
    assert (
        _conf(device),
        (device / "dnsmasq.conf").read_text(encoding="utf-8"),
    ) == original
    assert not (device / "marker").exists()
