from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[3]
_LIB = _ROOT / "scripts" / "lib" / "release-requirements.sh"
_SHIPPED = _ROOT / "scripts" / "lib" / "release-default-migrations.conf"

pytestmark = pytest.mark.skipif(
    shutil.which("sh") is None or os.name == "nt", reason="needs a POSIX sh"
)

CONF = """# header
export ROUTER_IP="192.168.1.1"
# Runtime hotplug handling for network interfaces.
export IFACE_HOTPLUG_MODE="off"
export OTHER_MODE="off"
"""


def _migrate(tmp: Path, conf: str, table: str) -> tuple[str, str]:
    sysconf = tmp / "system.conf"
    sysconf.write_text(conf, encoding="utf-8", newline="\n")
    sysconf.chmod(0o640)
    defaults = tmp / "defaults.conf"
    defaults.write_text(table, encoding="utf-8", newline="\n")
    proc = subprocess.run(
        ["sh", "-c", f'. "{_LIB}"; release_defaults_migrate'],
        env={
            **os.environ,
            "RR_SYSTEM_CONF": str(sysconf),
            "RR_DEFAULTS_FILE": str(defaults),
        },
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return sysconf.read_text(encoding="utf-8"), proc.stderr


def test_old_default_moves_to_the_new_one(tmp_path: Path) -> None:
    out, log = _migrate(tmp_path, CONF, "IFACE_HOTPLUG_MODE off rescan\n")
    assert 'export IFACE_HOTPLUG_MODE="rescan"' in out
    assert out == CONF.replace(
        'MODE="off"\nexport OTHER', 'MODE="rescan"\nexport OTHER'
    )
    assert "IFACE_HOTPLUG_MODE off -> rescan" in log
    assert (tmp_path / "system.conf").stat().st_mode & 0o777 == 0o640


def test_operator_value_is_kept(tmp_path: Path) -> None:
    conf = CONF.replace('IFACE_HOTPLUG_MODE="off"', "IFACE_HOTPLUG_MODE='udev'")
    out, log = _migrate(tmp_path, conf, "IFACE_HOTPLUG_MODE off rescan\n")
    assert out == conf
    assert log == ""


@pytest.mark.parametrize("old", [400, 1024])
def test_overlay_old_defaults_migrate_without_changing_capacity_reserve(tmp_path, old):
    conf = (
        f'export LBU_MAX_OVERLAY_SIZE_MB="{old}"\n'
        'export LBU_MEDIA_MIN_FREE_MB="512"\n'
    )
    out, _ = _migrate(tmp_path, conf, _SHIPPED.read_text(encoding="utf-8"))
    assert 'export LBU_MAX_OVERLAY_SIZE_MB="0"' in out
    assert 'export LBU_MEDIA_MIN_FREE_MB="512"' in out


def test_last_assignment_decides(tmp_path: Path) -> None:
    conf = CONF + 'export IFACE_HOTPLUG_MODE="rescan"\n'
    out, _ = _migrate(tmp_path, conf, "IFACE_HOTPLUG_MODE off rescan\n")
    assert out == conf


def test_unsafe_or_malformed_rows_are_ignored(tmp_path: Path) -> None:
    table = (
        "# comment\n"
        "IFACE_HOTPLUG_MODE off re$(id)scan\n"
        "lower_key off on\n"
        "OTHER_MODE off on extra\n"
    )
    out, _ = _migrate(tmp_path, CONF, table)
    assert out == CONF


def test_shipped_table_names_the_hotplug_default() -> None:
    rows = [
        line.split()
        for line in _SHIPPED.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    assert ["IFACE_HOTPLUG_MODE", "off", "rescan"] in rows
    shipped_default = next(
        line
        for line in (_ROOT / "config" / "system.conf").read_text("utf-8").splitlines()
        if line.startswith("export IFACE_HOTPLUG_MODE=")
    )
    assert shipped_default == 'export IFACE_HOTPLUG_MODE="rescan"'


_TEMPLATES = _ROOT / "router" / "system" / "config-templates"

OLD_FRONT = """server:
    edns-buffer-size: 1232

    # Limit message buffer size (prevents oversized DNS responses)
    msg-buffer-size: 8192

    local-zone: "local." static

    module-config: "respip iterator"
include: "/etc/unbound/conf.d/*.conf"
"""

OLD_RESOLVER = """server:
    cache-min-ttl: 60
    cache-max-ttl: 86400

    # Limit message buffer size (prevents oversized DNS responses)
    msg-buffer-size: 8192
"""


def _unbound_migrate(
    tmp: Path, front: str, resolver: str, checkconf: str = ""
) -> tuple[str, str, str]:
    etc = tmp / "unbound"
    etc.mkdir()
    (etc / "unbound.conf").write_text(front, encoding="utf-8", newline="\n")
    (etc / "unbound-resolver.conf").write_text(resolver, encoding="utf-8", newline="\n")
    sysconf = tmp / "system.conf"
    sysconf.write_text('export DNS_CACHE_MIN_TTL="0"\n', encoding="utf-8", newline="\n")
    proc = subprocess.run(
        [
            "sh",
            "-c",
            f'. "{_LIB}"; release_unbound_migrate; printf "%s" "$RR_UNBOUND_CHANGED"',
        ],
        env={
            **os.environ,
            "RR_SYSTEM_CONF": str(sysconf),
            "RR_UNBOUND_DIR": str(etc),
            "RR_UNBOUND_CHECKCONF": checkconf,
            "RR_UNBOUND_RESOLVER_TEMPLATE": str(_TEMPLATES / "unbound-resolver.conf"),
        },
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return (
        (etc / "unbound.conf").read_text(encoding="utf-8"),
        (etc / "unbound-resolver.conf").read_text(encoding="utf-8"),
        proc.stdout,
    )


def test_old_unbound_configs_get_the_template_fixes(tmp_path: Path) -> None:
    front, resolver, changed = _unbound_migrate(tmp_path, OLD_FRONT, OLD_RESOLVER)
    assert "msg-buffer-size" not in front + resolver
    assert "Limit message buffer size" not in front + resolver
    assert (
        '    local-zone: "local." static\n'
        '    local-data: "local. 300 IN SOA localhost. nobody.invalid. 1 3600 600 86400 300"\n'
        "    ede: yes\n"
    ) in front
    assert "    cache-min-ttl: 0\n" in resolver
    assert 'dnstap-socket-path: "/run/gadnet/dns-upstream.sock"' in resolver
    assert "dnstap:" not in front
    assert changed == "unbound-resolver unbound"
    assert not list((tmp_path / "unbound").glob("*.migrate.*"))


def test_current_templates_are_left_alone(tmp_path: Path) -> None:
    front_t = (_TEMPLATES / "unbound.conf").read_text(encoding="utf-8")
    resolver_t = (_TEMPLATES / "unbound-resolver.conf").read_text(encoding="utf-8")
    front, resolver, changed = _unbound_migrate(tmp_path, front_t, resolver_t)
    assert (front, resolver, changed) == (front_t, resolver_t, "")


def test_a_second_run_changes_nothing(tmp_path: Path) -> None:
    front, resolver, _ = _unbound_migrate(tmp_path, OLD_FRONT, OLD_RESOLVER)
    again = tmp_path / "again"
    again.mkdir()
    assert _unbound_migrate(again, front, resolver) == (front, resolver, "")


def test_existing_resolver_dnstap_configuration_is_kept(tmp_path: Path) -> None:
    custom = "\ndnstap:\n    dnstap-enable: no\n"
    _, resolver, _ = _unbound_migrate(tmp_path, OLD_FRONT, OLD_RESOLVER + custom)
    assert resolver.endswith(custom)
    assert "dns-upstream.sock" not in resolver


def test_failed_checkconf_keeps_the_old_file(tmp_path: Path) -> None:
    front, resolver, changed = _unbound_migrate(
        tmp_path, OLD_FRONT, OLD_RESOLVER, checkconf="false"
    )
    assert (front, resolver, changed) == (OLD_FRONT, OLD_RESOLVER, "")
    assert not list((tmp_path / "unbound").glob("*.migrate.*"))


@pytest.mark.parametrize("failure", [None, "validate", "restart", "operator"])
def test_dnsmasq_fallback_migration_preserves_config_on_failure(
    tmp_path: Path, failure
) -> None:
    config = tmp_path / "dnsmasq.conf"
    original = "no-resolv\nserver=127.0.0.1#5354\n"
    if failure == "operator":
        original += "servers-file=/data/custom-resolvers\n"
    config.write_text(original, encoding="utf-8")
    legacy = tmp_path / "fallback-dns.conf"
    legacy.write_text("server=192.0.2.7\n", encoding="utf-8")
    runner = tmp_path / "rc-service"
    runner.write_text(
        """#!/bin/sh
if [ "$*" = '--nodeps dnsmasq restart' ] && [ "$TEST_FAILURE" = restart ]; then
    exit 1
fi
""",
        encoding="utf-8",
    )
    runner.chmod(0o755)
    command = f'. "{_LIB}"; stat() {{ printf "0:700\\n"; }}; release_dnsmasq_fallback_migrate live'
    environment = {
        **os.environ,
        "RR_DNSMASQ_CONF": str(config),
        "RR_DNSMASQ_LEGACY": str(legacy),
        "RR_DNSMASQ_TOOL": str(_LIB.parent.parent / "security" / "dnsmasq-config.sh"),
        "RR_DNSMASQ_BIN": "false" if failure == "validate" else "true",
        "RR_DNSMASQ_WATCHDOG_LOCK_DIR": str(tmp_path / "watchdog"),
        "TEST_FAILURE": failure or "",
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
    }
    proc = subprocess.run(
        ["sh", "-c", command],
        env=environment,
        timeout=10,
        capture_output=True,
        check=False,
    )
    if failure is None:
        assert proc.returncode == 0
        assert (
            config.read_text()
            == original + "\nservers-file=/run/gadnet-dnsmasq-fallback.servers\n"
        )
        assert not legacy.exists()
        (backup,) = tmp_path.glob("fallback-dns.conf.disabled.*")
        assert backup.read_text() == "server=192.0.2.7\n"
        subprocess.run(["sh", "-c", command], env=environment, timeout=10, check=True)
        assert config.read_text().count("servers-file=") == 1
    else:
        assert (proc.returncode == 0) is (failure == "operator")
        assert config.read_text() == original
        assert legacy.read_text() == "server=192.0.2.7\n"


def test_shipped_table_moves_the_rfc_timer_defaults() -> None:
    rows = {
        line.split()[0]: line.split()[1:]
        for line in _SHIPPED.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    system_conf = (_ROOT / "config" / "system.conf").read_text("utf-8")
    for key in (
        "DNS_CACHE_MIN_TTL",
        "CONNTRACK_TCP_TIMEOUT",
        "CONNTRACK_TCP_CLOSEWAIT_TIMEOUT",
        "CONNTRACK_UDP_TIMEOUT",
        "CONNTRACK_UDP_STREAM_TIMEOUT",
        "CONNTRACK_ICMP_TIMEOUT",
        "TCP_SYN_RETRIES",
    ):
        old, new = rows[key]
        assert old != new
        assert f'export {key}="{new}"' in system_conf
