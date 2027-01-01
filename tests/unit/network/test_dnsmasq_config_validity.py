#!/usr/bin/env python3

from __future__ import annotations

import re
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from api.network.zones.models import NetworkZone, ZoneStatus, ZoneType
from api.network.zones.services.dhcp_service import DHCPService

REPO_ROOT = Path(__file__).resolve().parents[3]
DHCP_DNS_SH = (
    REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "network" / "dhcp-dns.sh"
)
UNIFIED_PRE_ADMIN_TEMPLATE = (
    REPO_ROOT
    / "router"
    / "system"
    / "first-boot"
    / "config"
    / "dnsmasq-gadnet-setup.conf.template"
)

ILLEGAL_DIRECTIVE = re.compile(
    r"^\s*dhcp-option(?:-force)?=(?:tag:[^,]+,)?"
    r"(?:option:server-identifier|54|option:lease-time|51)\b",
    re.MULTILINE,
)


def _has_dnsmasq() -> bool:
    return shutil.which("dnsmasq") is not None


def _dnsmasq_test(tmp_path: Path, config_text: str, label: str) -> tuple[int, str]:
    conf = tmp_path / f"{label}.conf"
    conf.write_text(config_text)
    result = subprocess.run(  # noqa: S603
        ["dnsmasq", "--test", "-C", str(conf)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    return result.returncode, result.stdout + result.stderr


def _zone(zone_id: str, *, flat: tuple[str, str] | None = None) -> NetworkZone:
    now = datetime.now(UTC)
    subnets = {
        "admin": ("192.168.10.0/24", 10, "192.168.10.10", "192.168.10.100"),
        "trusted": ("192.168.20.0/24", 20, "192.168.20.10", "192.168.20.100"),
        "guest": ("192.168.30.0/24", 30, "192.168.30.10", "192.168.30.100"),
        "iot": ("192.168.40.0/24", 40, "192.168.40.10", "192.168.40.100"),
        "isolation": ("192.168.99.0/24", 99, "192.168.99.10", "192.168.99.100"),
    }
    subnet, vlan, start, end = subnets[zone_id]
    zt = {
        "admin": ZoneType.ADMIN,
        "trusted": ZoneType.TRUSTED,
        "guest": ZoneType.GUEST,
        "iot": ZoneType.IOT,
        "isolation": ZoneType.ISOLATED,
    }[zone_id]
    zone = NetworkZone(
        zone_id=zone_id,
        zone_name=zone_id.title(),
        zone_type=zt,
        vlan_id=vlan,
        subnet=subnet,
        interface_name=f"eth0.{vlan}",
        bridge_name=f"br-{zone_id}",
        dhcp_range_start=start,
        dhcp_range_end=end,
        dns_servers=["1.1.1.1"],
        status=ZoneStatus.ACTIVE,
        created_at=now,
        last_modified=now,
    )
    if flat is not None:
        zone.flat_mode_ip_start, zone.flat_mode_ip_end = flat
    return zone


def test_dhcp_dns_sh_template_has_no_illegal_server_identifier():
    text = DHCP_DNS_SH.read_text(encoding="utf-8")
    assert not ILLEGAL_DIRECTIVE.search(text), (
        "dhcp-dns.sh reintroduced dhcp-option=option:server-identifier — "
        "dnsmasq rejects this and Stage 2 Phase 13 will fail."
    )


def test_unified_pre_admin_template_has_no_illegal_dhcp_option():
    text = UNIFIED_PRE_ADMIN_TEMPLATE.read_text(encoding="utf-8")
    assert not ILLEGAL_DIRECTIVE.search(text), (
        "dnsmasq-gadnet-setup.conf.template contains a dhcp-option that "
        "dnsmasq rejects — pre-admin setup path will be unreachable."
    )


ADDITIONAL_SH = (
    REPO_ROOT
    / "router"
    / "system"
    / "first-boot"
    / "lib"
    / "services"
    / "startup"
    / "additional.sh"
)


def test_unified_pre_admin_template_lease_comes_from_system_conf():
    text = UNIFIED_PRE_ADMIN_TEMPLATE.read_text(encoding="utf-8")
    ranges = re.findall(r"^dhcp-range=(.*)$", text, re.MULTILINE)
    assert len(ranges) == 1, ranges
    assert ranges[0].endswith(",${DHCP_LEASE_TIME_PREADMIN}"), ranges[0]
    assert not re.search(r"^dhcp-range=.*,\d+[smhd]\s*$", text, re.MULTILINE)

    renderer = ADDITIONAL_SH.read_text(encoding="utf-8")
    assert (
        r"s|\${DHCP_LEASE_TIME_PREADMIN}|${DHCP_LEASE_TIME_PREADMIN:-2m}|g" in renderer
    ), "additional.sh must substitute the lease placeholder with a 2m default"


@pytest.mark.parametrize("zone_id", ["admin", "trusted", "guest", "iot", "isolation"])
def test_flat_mode_zone_config_has_no_illegal_server_identifier(zone_id):
    svc = DHCPService()
    flat_ranges = {
        "admin": ("192.168.1.2", "192.168.1.10"),
        "trusted": ("192.168.1.11", "192.168.1.50"),
        "guest": ("192.168.1.51", "192.168.1.100"),
        "iot": ("192.168.1.101", "192.168.1.150"),
        "isolation": ("192.168.1.151", "192.168.1.250"),
    }
    cfg = svc.generate_dhcp_config(
        _zone(zone_id, flat=flat_ranges[zone_id]),
        flat_mode=True,
        admin_configured=True,
    )
    assert not ILLEGAL_DIRECTIVE.search(cfg), (
        f"flat-mode {zone_id} config contains illegal server-identifier "
        "directive — dnsmasq will reject it"
    )


@pytest.mark.parametrize("zone_id", ["admin", "trusted", "guest", "iot", "isolation"])
def test_vlan_mode_zone_config_has_no_illegal_server_identifier(zone_id):
    svc = DHCPService()
    cfg = svc.generate_dhcp_config(_zone(zone_id), flat_mode=False)
    assert not ILLEGAL_DIRECTIVE.search(cfg), (
        f"VLAN-mode {zone_id} config contains illegal server-identifier "
        "directive — dnsmasq will reject it"
    )


@pytest.mark.skipif(not _has_dnsmasq(), reason="dnsmasq binary not available on PATH")
@pytest.mark.parametrize("zone_id", ["admin", "trusted", "guest", "iot"])
def test_flat_mode_zone_config_passes_dnsmasq_test(tmp_path, zone_id):
    svc = DHCPService()
    flat_ranges = {
        "admin": ("192.168.1.2", "192.168.1.10"),
        "trusted": ("192.168.1.11", "192.168.1.50"),
        "guest": ("192.168.1.51", "192.168.1.100"),
        "iot": ("192.168.1.101", "192.168.1.150"),
    }
    cfg = svc.generate_dhcp_config(
        _zone(zone_id, flat=flat_ranges[zone_id]),
        flat_mode=True,
        admin_configured=True,
    )
    rc, out = _dnsmasq_test(tmp_path, cfg, f"flat_{zone_id}")
    assert rc == 0, f"dnsmasq rejected flat-mode {zone_id} config:\n{out}"


@pytest.mark.skipif(not _has_dnsmasq(), reason="dnsmasq binary not available on PATH")
@pytest.mark.parametrize("zone_id", ["admin", "trusted", "guest", "iot"])
def test_vlan_mode_zone_config_passes_dnsmasq_test(tmp_path, zone_id):
    svc = DHCPService()
    cfg = svc.generate_dhcp_config(_zone(zone_id), flat_mode=False)
    rc, out = _dnsmasq_test(tmp_path, cfg, f"vlan_{zone_id}")
    assert rc == 0, f"dnsmasq rejected VLAN-mode {zone_id} config:\n{out}"


_HEREDOC_MAIN = re.compile(
    r"cat > /etc/dnsmasq\.conf << EOF\n(.*?)\nEOF\n",
    re.DOTALL,
)
_HEREDOC_CAPTIVE = re.compile(
    r"cat >> /etc/dnsmasq\.conf << EOF_CAPTIVE\n(.*?)\nEOF_CAPTIVE\n",
    re.DOTALL,
)

_SH_DEFAULTS: dict[str, str] = {
    "GADNET_HOSTNAME": "gadnet.local",
    "ROUTER_IP": "192.168.1.1",
    "UNBOUND_HOST": "127.0.0.1",
    "UNBOUND_PORT": "5353",
    "WAN_IFACE": "eth0",
    "FLAT_TRUSTED_IP_START": "192.168.1.11",
    "FLAT_TRUSTED_IP_END": "192.168.1.50",
    "_dnsmasq_log_dhcp": "log-dhcp",
}


def _render_main_dnsmasq(with_captive: bool) -> str:
    source = DHCP_DNS_SH.read_text(encoding="utf-8")

    main_match = _HEREDOC_MAIN.search(source)
    captive_match = _HEREDOC_CAPTIVE.search(source)
    if not main_match:
        raise RuntimeError(
            "Failed to extract main dnsmasq.conf heredoc from dhcp-dns.sh — "
            "heredoc format may have changed"
        )

    body = main_match.group(1)
    if with_captive and captive_match:
        body = body + "\n" + captive_match.group(1)

    hostname = _SH_DEFAULTS["GADNET_HOSTNAME"]
    base_name = hostname.split(".", 1)[0]

    def _sub(match: re.Match[str]) -> str:
        var = match.group(1)
        default = match.group(2)
        if var == "BASE_NAME":
            return base_name
        value = _SH_DEFAULTS.get(var)
        if value is not None:
            return value
        if default is not None:
            return default
        return ""

    rendered = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}", _sub, body)
    rendered = re.sub(
        r"\$([A-Za-z_][A-Za-z0-9_]*)",
        lambda m: _SH_DEFAULTS.get(m.group(1), ""),
        rendered,
    )
    return rendered


def _write_combined(
    tmp_path: Path,
    *,
    flat_mode: bool,
    admin_configured: bool,
    with_captive: bool,
) -> Path:
    main = _render_main_dnsmasq(with_captive=with_captive)

    zones_dir = tmp_path / "zones"
    extra_dir = tmp_path / "dnsmasq.d"
    hosts_dir = tmp_path / "dhcp-hosts"
    zones_dir.mkdir()
    extra_dir.mkdir()
    hosts_dir.mkdir()

    (tmp_path / "dhcp-hosts-file").touch()
    (tmp_path / "dhcp.leases").touch()
    (tmp_path / "noop-dhcp-hook.sh").write_text("#!/bin/sh\nexit 0\n")
    (tmp_path / "noop-dhcp-hook.sh").chmod(0o755)

    main = main.replace("/etc/dhcp/zones", str(zones_dir))
    main = main.replace("/etc/dnsmasq.d", str(extra_dir))
    main = main.replace("/etc/dhcp/hosts", str(hosts_dir))
    main = main.replace("/etc/dhcp-hosts", str(tmp_path / "dhcp-hosts-file"))
    main = main.replace("/var/lib/dhcp/dhcpd.leases", str(tmp_path / "dhcp.leases"))
    main = main.replace(
        "/opt/gadnet/scripts/network/dhcp-hook.sh",
        str(tmp_path / "noop-dhcp-hook.sh"),
    )
    main = main.replace("/var/log/dnsmasq.log", str(tmp_path / "dnsmasq.log"))

    svc = DHCPService()
    flat_ranges = {
        "admin": ("192.168.1.2", "192.168.1.10"),
        "trusted": ("192.168.1.11", "192.168.1.50"),
        "guest": ("192.168.1.51", "192.168.1.100"),
        "iot": ("192.168.1.101", "192.168.1.150"),
        "isolation": ("192.168.1.151", "192.168.1.250"),
    }
    for zid in ("admin", "trusted", "guest", "iot", "isolation"):
        if flat_mode:
            fragment = svc.generate_dhcp_config(
                _zone(zid, flat=flat_ranges[zid]),
                flat_mode=True,
                admin_configured=admin_configured,
            )
        else:
            fragment = svc.generate_dhcp_config(_zone(zid), flat_mode=False)
        (zones_dir / f"{zid}.conf").write_text(fragment)

    main_path = tmp_path / "dnsmasq.conf"
    main_path.write_text(main)
    return main_path


@pytest.mark.skipif(not _has_dnsmasq(), reason="dnsmasq binary not available on PATH")
@pytest.mark.parametrize(
    ("flat_mode", "admin_configured", "with_captive", "label"),
    [
        (True, False, True, "flat_pre_admin_with_captive"),
        (True, True, False, "flat_post_admin_no_captive"),
        (False, True, False, "vlan_post_admin_no_captive"),
    ],
)
def test_combined_dnsmasq_config_passes_dnsmasq_test(
    tmp_path, flat_mode, admin_configured, with_captive, label
):
    main_path = _write_combined(
        tmp_path,
        flat_mode=flat_mode,
        admin_configured=admin_configured,
        with_captive=with_captive,
    )
    result = subprocess.run(  # noqa: S603
        ["dnsmasq", "--test", "-C", str(main_path)],
        capture_output=True,
        text=True,
        timeout=10,
    )
    combined = result.stdout + result.stderr
    assert result.returncode == 0, (
        f"dnsmasq rejected combined config ({label}):\n{combined}\n"
        f"--- main config ---\n{main_path.read_text()}"
    )
    assert (
        "syntax check OK" in combined
    ), f"dnsmasq did not emit 'syntax check OK' for {label}:\n{combined}"


_OPTION_LINE = re.compile(r"^dhcp-option(?:-force)?=(.*)$", re.MULTILINE)


def _option_key(value: str) -> tuple[tuple[str, ...], str]:
    parts = value.split(",")
    tags = []
    while parts and parts[0].startswith(("tag:", "encap:", "vendor:")):
        tags.append(parts.pop(0))
    return tuple(tags), parts[0] if parts else ""


def test_vlan_mode_zone_options_are_tagged_and_never_collide():
    from unittest.mock import patch

    svc = DHCPService()
    zone_ids = ("admin", "trusted", "guest", "iot", "isolation")
    v6 = {z: f"fd00:{i}::/64" for i, z in enumerate(zone_ids, 1)}
    with patch.object(
        DHCPService, "_get_zone_ipv6_subnet", side_effect=lambda z: v6[z]
    ), patch.object(DHCPService, "_captive_api_trusted", return_value=True):
        for zid in v6:
            cfg = svc.generate_dhcp_config(_zone(zid), flat_mode=False)
            assert "dhcp-lease-max" not in cfg
            for value in _OPTION_LINE.findall(cfg):
                tags, option = _option_key(value)
                bridge_tag = f"tag:br-{zid}"
                if option.startswith("option6:"):
                    assert tags == (bridge_tag,), value
                else:
                    assert tags == (f"tag:zone_{zid}", bridge_tag), value
                    assert "tag:br-lan" not in tags
            if zid == "isolation":
                assert ",ra-stateless,64," in cfg
                assert (
                    "dhcp-option-force=tag:zone_isolation,tag:br-isolation,114," in cfg
                )
                assert "dhcp-option=tag:br-isolation,option6:103," in cfg
            else:
                assert ",ra-only,64," in cfg
                assert "option6:103" not in cfg and ",114," not in cfg


ADDITIONAL_SH_PATH = (
    REPO_ROOT
    / "router"
    / "system"
    / "first-boot"
    / "lib"
    / "services"
    / "startup"
    / "additional.sh"
)
PRE_ADMIN_INITD = REPO_ROOT / "router" / "system" / "init.d" / "dnsmasq-gadnet-setup"


def test_unified_pre_admin_template_reads_the_admin_hosts_dir():
    text = UNIFIED_PRE_ADMIN_TEMPLATE.read_text(encoding="utf-8")
    assert re.search(r"^dhcp-hostsdir=/etc/dhcp/hosts$", text, re.MULTILINE)
    assert "dhcp-hostsdir=/etc/dhcp/hosts" in DHCP_DNS_SH.read_text(encoding="utf-8")


def test_pre_admin_launcher_creates_the_hosts_dir_before_the_config_test():
    text = ADDITIONAL_SH_PATH.read_text(encoding="utf-8")
    body = text[text.index("_start_dnsmasq_gadnet_setup() {") :]
    mkdir_at = body.index("mkdir -p /etc/dhcp/hosts")
    test_at = body.index('dnsmasq --test -C "$rendered"')
    assert mkdir_at < test_at
    assert "mkdir -p /etc/dhcp/hosts" in PRE_ADMIN_INITD.read_text(encoding="utf-8")
