from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.core import config as config_mod
from api.core.config import _get_system_value as _real_get_system_value
from api.core.config import resolve_wan_interface
from api.infrastructure.system.command_executor import CommandExecutor
from api.network import firewall as fw_mod
from api.network import firewall_nft as fwn
from api.network.firewall import (
    FirewallManager,
    compute_unzoned_ranges,
    read_persisted_topology_verdict,
    resolve_network_mode,
)
from api.network.firewall_models import ZoneConfig
from api.network.netfilter import names, nft
from api.network.zones.services import firewall_nft as nftz
from api.network.zones.services import firewall_service as fw_svc_mod
from api.network.zones.services.firewall_service import FirewallService

_REPO = Path(__file__).resolve().parents[1]
_IPTABLES_BASE = _REPO / "router" / "system" / "init.d" / "iptables-base"
_IPTABLES_ZONES = _REPO / "router" / "system" / "init.d" / "iptables-zones"


def _system_value(overrides: dict[str, str]):
    def _get(key, default=None, value_type=str):
        if key in overrides:
            return overrides[key]
        return _real_get_system_value(key, default, value_type)

    return _get


def _mknic(sysfs: Path, name: str, *, wired: bool = True) -> Path:
    d = sysfs / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "type").write_text("1\n" if wired else "772\n", encoding="utf-8")
    if not wired:
        (d / "wireless").mkdir(exist_ok=True)
    return d


@pytest.fixture
def wan_env(tmp_path):
    config_mod._wan_interface_cache["name"] = None
    sysfs = tmp_path / "net"
    sysfs.mkdir()
    conf = tmp_path / "network-interfaces.conf"
    yield SimpleNamespace(sysfs=sysfs, conf=conf)
    config_mod._wan_interface_cache["name"] = None


def _resolve(env, pinned: str = "", **kw) -> str:
    with patch(
        "api.core.config._get_system_value",
        side_effect=_system_value({"WAN_INTERFACE": pinned}),
    ):
        return resolve_wan_interface(
            interfaces_conf=str(env.conf), sysfs_root=str(env.sysfs), **kw
        )


def test_nm11_system_conf_pin_wins(wan_env):
    wan_env.conf.write_text('WAN_IFACE="eth1"\n', encoding="utf-8")
    _mknic(wan_env.sysfs, "end0")
    assert _resolve(wan_env, pinned="usb0", use_cache=False) == "usb0"


def test_nm11_network_interfaces_conf_is_second(wan_env):
    wan_env.conf.write_text("# USB HAT\nexport WAN_IFACE='eth1'\n", encoding="utf-8")
    _mknic(wan_env.sysfs, "end0")
    assert _resolve(wan_env, pinned="", use_cache=False) == "eth1"


def test_nm11_sysfs_probe_is_third(wan_env):
    _mknic(wan_env.sysfs, "br-lan")
    _mknic(wan_env.sysfs, "wlan0", wired=False)
    _mknic(wan_env.sysfs, "usb0")
    _mknic(wan_env.sysfs, "eth0")
    assert _resolve(wan_env, use_cache=False) == "eth0"
    shutil.rmtree(wan_env.sysfs / "eth0")
    assert _resolve(wan_env, use_cache=False) == "usb0"


def test_nm11_probe_sees_ports_outside_the_preferred_names(wan_env):
    _mknic(wan_env.sysfs, "enx001122334455")
    assert _resolve(wan_env, use_cache=False) == "enx001122334455"


def test_nm11_probe_orders_numeric_suffixes_numerically(wan_env):
    _mknic(wan_env.sysfs, "eth10")
    _mknic(wan_env.sysfs, "eth2")
    assert _resolve(wan_env, use_cache=False) == "eth2"


def test_nm11_fallback_is_eth0(wan_env):
    (wan_env.sysfs / "br-lan").mkdir()
    assert _resolve(wan_env, use_cache=False) == "eth0"


def test_nm11_cache_reprobes_when_cached_nic_disappears(wan_env):
    _mknic(wan_env.sysfs, "usb0")
    assert _resolve(wan_env) == "usb0"
    assert config_mod._wan_interface_cache["name"] == "usb0"
    wan_env.conf.write_text('WAN_IFACE="eth1"\n', encoding="utf-8")
    assert _resolve(wan_env) == "usb0"
    shutil.rmtree(wan_env.sysfs / "usb0")
    assert _resolve(wan_env) == "eth1"
    assert config_mod._wan_interface_cache["name"] == "eth1"


def test_nm11_network_config_field_uses_the_resolver():
    field = config_mod.NetworkConfig.model_fields["WAN_INTERFACE"]
    assert field.default_factory is resolve_wan_interface


@pytest.mark.asyncio
async def test_nm11_detect_wan_interface_does_not_latch_on_failure():
    svc = FirewallService({})
    before = svc.wan_interface
    rcs = iter([1, 0])

    async def fake_exec(cmd, *a, **k):
        assert cmd[:3] == ["ip", "link", "show"]
        return (next(rcs), "", "")

    with (
        patch.object(fw_svc_mod, "resolve_wan_interface", return_value="eth1"),
        patch.object(fw_svc_mod, "_execute_validated_command", side_effect=fake_exec),
    ):
        await svc._detect_wan_interface()
        assert svc._wan_detected is False, "a failed probe must not latch"
        assert svc.wan_interface == before
        await svc._detect_wan_interface()
        assert svc._wan_detected is True
        assert svc.wan_interface == "eth1"
        await svc._detect_wan_interface()


@pytest.fixture
def topology_cache(tmp_path, monkeypatch):
    monkeypatch.setitem(fw_mod._topology_verdict_cache, "mode", None)
    monkeypatch.setattr(fw_mod, "TOPOLOGY_RUNTIME_FILE", str(tmp_path / "network_mode"))
    return fw_mod._topology_verdict_cache


@pytest.mark.asyncio
async def test_nm25_resolve_network_mode_prefers_persisted_verdict(topology_cache):
    with (
        patch(
            "api.network.firewall._get_system_value",
            side_effect=_system_value({"NETWORK_MODE": "auto"}),
        ),
        patch(
            "api.network.firewall.db",
            SimpleNamespace(get=AsyncMock(return_value={"mode": "vlan"})),
        ),
        patch("api.network.firewall.os.path.exists", return_value=True),
    ):
        assert await resolve_network_mode() == "vlan"
        assert topology_cache["mode"] == "vlan"
        assert FirewallManager()._is_flat_mode() is False


@pytest.mark.parametrize("live_mode", list(fw_mod.NetworkTopology))
async def test_firewall_uses_applied_topology_in_auto_mode(
    monkeypatch, topology_cache, live_mode
):
    previous = "flat" if live_mode.value == "vlan" else "vlan"
    topology_cache["mode"] = previous
    store = SimpleNamespace(get=AsyncMock(return_value={"mode": previous}))
    monkeypatch.setattr(fw_mod, "db", store)
    monkeypatch.setattr(fw_mod, "_explicit_network_mode", lambda: None)
    monkeypatch.setattr(
        "api.network.zones.zone_manager", SimpleNamespace(live_topology=live_mode)
    )

    assert await resolve_network_mode() == live_mode.value
    assert read_persisted_topology_verdict() == live_mode.value
    assert FirewallManager()._is_flat_mode() is (live_mode.value == "flat")
    store.get.assert_not_awaited()


async def test_late_redis_verdict_cannot_override_new_local_mode(
    monkeypatch, topology_cache
):
    manager = SimpleNamespace(live_topology=None)

    async def read_redis(_key):
        manager.live_topology = fw_mod.NetworkTopology.FLAT_NETWORK
        return {"mode": "vlan"}

    monkeypatch.setattr(fw_mod, "db", SimpleNamespace(get=read_redis))
    monkeypatch.setattr(fw_mod, "_explicit_network_mode", lambda: None)
    monkeypatch.setattr("api.network.zones.zone_manager", manager)
    assert await resolve_network_mode() == "flat"
    assert topology_cache["mode"] is None


async def test_runtime_update_wins_over_old_topology_cache(
    tmp_path, monkeypatch, topology_cache
):
    from api.infrastructure.persistence.atomic_config import write_override_atomic
    from api.network.dns_filter.encrypted_dns_zones import is_flat_mode

    runtime = tmp_path / "network_mode"
    topology_cache["mode"] = "vlan"
    store = SimpleNamespace(get=AsyncMock(return_value={"mode": "vlan"}))
    monkeypatch.setattr(fw_mod, "db", store)
    monkeypatch.setattr(fw_mod, "_get_system_value", lambda *_: "auto")
    monkeypatch.setattr(
        "api.network.dns_filter.encrypted_dns_zones._get_system_value",
        lambda *_: "auto",
    )
    write_override_atomic(runtime, "vlan")
    assert read_persisted_topology_verdict() == "vlan"

    write_override_atomic(runtime, "flat")
    assert read_persisted_topology_verdict() == "flat"
    assert FirewallManager()._is_flat_mode()
    assert is_flat_mode()
    assert await resolve_network_mode() == "flat"
    store.get.assert_not_awaited()

    runtime.write_bytes(b"\xff")
    assert read_persisted_topology_verdict() == "vlan"
    assert await resolve_network_mode() == "vlan"
    store.get.assert_awaited_once()


def test_nm25_is_flat_mode_reads_runtime_file(tmp_path, topology_cache):
    runtime = tmp_path / "network_mode"
    runtime.write_text("vlan\n", encoding="utf-8")
    assert read_persisted_topology_verdict(runtime_file=str(runtime)) == "vlan"
    runtime.write_text("bogus", encoding="utf-8")
    assert read_persisted_topology_verdict(runtime_file=str(runtime)) is None
    assert read_persisted_topology_verdict(runtime_file=str(tmp_path / "x")) is None


def test_nm25_explicit_mode_beats_persisted_verdict(topology_cache):
    topology_cache["mode"] = "vlan"
    with patch(
        "api.network.firewall._get_system_value",
        side_effect=_system_value({"NETWORK_MODE": "flat"}),
    ):
        assert FirewallManager()._is_flat_mode() is True


def test_nm25_probe_only_without_any_verdict(topology_cache):
    with (
        patch(
            "api.network.firewall._get_system_value",
            side_effect=_system_value({"NETWORK_MODE": "auto"}),
        ),
        patch(
            "api.network.firewall.read_persisted_topology_verdict", return_value=None
        ),
        patch("api.network.firewall.os.path.exists", return_value=False),
    ):
        assert FirewallManager()._is_flat_mode() is False


class _PermissiveValidator:
    def validate_command(self, cmd):
        return SimpleNamespace(is_valid=True, errors=[])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "cmd,expected",
    [
        (["conntrack", "-L"], ["doas", "/usr/sbin/conntrack", "-L"]),
        (["/usr/sbin/conntrack", "-L"], ["doas", "/usr/sbin/conntrack", "-L"]),
        (["myip", "link"], ["myip", "link"]),
        (
            ["/sbin/ip", "link"],
            ["doas", "/opt/gadnet/scripts/security/gadnet-priv.sh", "ip", "link"],
        ),
        (
            ["hostapd_cli", "-i", "wlan0", "all_sta"],
            [
                "doas",
                "/opt/gadnet/scripts/security/gadnet-priv.sh",
                "hostapd_cli",
                "-i",
                "wlan0",
                "all_sta",
            ],
        ),
    ],
)
async def test_nm34_needs_root_is_exact_basename(cmd, expected):
    seen: list[list[str]] = []

    async def fake_run(exec_cmd, timeout=30, quiet_timeout=False):
        seen.append(list(exec_cmd))
        return (0, b"", b"")

    with (
        patch(
            "api.infrastructure.system.command_executor.StaticCommandValidator",
            _PermissiveValidator,
        ),
        patch(
            "api.infrastructure.system.subprocess_manager.run_command_with_timeout",
            side_effect=fake_run,
        ),
    ):
        await CommandExecutor.execute_validated_command(cmd, command_type="network")
    assert seen == [expected]


def test_nm34_conntrack_has_a_vetted_path():
    assert CommandExecutor.COMMAND_PATHS["conntrack"] == "/usr/sbin/conntrack"


_ZONE_RANGES = {
    "admin": ("192.168.1.2", "192.168.1.10"),
    "trusted": ("192.168.1.11", "192.168.1.50"),
    "guest": ("192.168.1.51", "192.168.1.100"),
    "iot": ("192.168.1.101", "192.168.1.150"),
    "isolation": ("192.168.1.200", "192.168.1.250"),
}


def _zones(flat: bool) -> dict[str, ZoneConfig]:
    zones = {}
    for name, (start, end) in _ZONE_RANGES.items():
        zones[name] = ZoneConfig(
            zone_name=name,
            interface="br-lan" if flat else f"br-{name}",
            subnet="192.168.1.0/24",
            inter_zone_access={},
            flat_mode_ip_start=start if flat else None,
            flat_mode_ip_end=end if flat else None,
        )
    return zones


async def _run_base_rules(
    *, flat: bool, admin: bool, vouched: dict[str, dict] | None = None
) -> str:
    records = dict(vouched or {})
    fake_db = SimpleNamespace(
        keys=AsyncMock(return_value=list(records)),
        get=AsyncMock(side_effect=lambda key: records.get(key)),
    )
    fm = FirewallManager()
    fm._zones = _zones(flat)
    with (
        patch("api.network.firewall.db", fake_db),
        patch("api.network.firewall.resolve_network_mode", new=AsyncMock()),
        patch.object(fm, "_is_flat_mode", return_value=flat),
        patch(
            "api.core.admin_state.pre_admin_access_confirmed",
            new=AsyncMock(return_value=not admin),
        ),
        patch.object(
            fm, "_apply_dns_policy_front_rules", new=AsyncMock(return_value=53)
        ),
        patch.object(fm, "_apply_dns_force_routing_rules", new=AsyncMock()),
        nft.capture() as rec,
    ):
        await fm._apply_base_rules()
    return rec.text


def _chain(text: str, chain: str) -> list[str]:
    prefix = f"add rule inet gadnet {chain} "
    return [ln[len(prefix) :] for ln in text.splitlines() if ln.startswith(prefix)]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("flat", "admin", "open_bridges"),
    [(False, True, True), (False, False, False), (True, True, False)],
)
async def test_household_ports_follow_the_zone_bridges(flat, admin, open_bridges):
    rules = _chain(
        await _run_base_rules(flat=flat, admin=admin), fwn.FW_INPUT_HOUSEHOLD
    )
    assert bool(rules) is open_bridges
    if open_bridges:
        assert any("br-trusted" in r and "8445" in r for r in rules)
    assert not any("8443" in r for r in rules)


@pytest.mark.asyncio
async def test_ns13_unzoned_guard_emitted_with_default_layout():
    text = await _run_base_rules(flat=True, admin=True)
    dispatch = _chain(text, fwn.FW_INPUT_UNZONED)
    ranges = set(re.findall(r"192\.168\.1\.\d+-192\.168\.1\.\d+", " ".join(dispatch)))
    assert ranges == {"192.168.1.151-192.168.1.199", "192.168.1.251-192.168.1.254"}
    assert all('iifname "br-lan"' in r for r in dispatch)
    assert all(f"jump {names.UNZONED_SRC}" in r for r in dispatch)
    body = _chain(text, names.UNZONED_SRC)
    assert any("udp dport" in r and "67" in r and "return" in r for r in body)
    assert any("echo-request" in r and "return" in r for r in body)
    assert any('"UNZONED_SRC: "' in r for r in body)
    assert body[-1].endswith("drop")


@pytest.mark.asyncio
async def test_ns13_unzoned_guard_returns_vouched_transitional_admin():
    vouched = {
        "cross_bridge_admin:192.168.1.166": {
            "ip_address": "192.168.1.166",
            "mac_address": "2e:90:8b:00:53:cc",
        },
        "cross_bridge_admin:192.168.1.170": {"ip_address": "192.168.1.170"},
    }
    text = await _run_base_rules(flat=True, admin=True, vouched=vouched)
    body = _chain(text, names.UNZONED_SRC)
    exempt = [i for i, r in enumerate(body) if "192.168.1.166" in r]
    assert len(exempt) == 1, body
    rule = body[exempt[0]]
    assert "ether saddr 2e:90:8b:00:53:cc" in rule and "return" in rule
    assert not any("192.168.1.170" in r for r in body)
    assert exempt[0] < next(i for i, r in enumerate(body) if "UNZONED_SRC: " in r)
    assert body[-1].endswith("drop")
    dispatch = " ".join(_chain(text, fwn.FW_INPUT_UNZONED))
    assert "192.168.1.151-192.168.1.199" in dispatch


@pytest.mark.asyncio
@pytest.mark.parametrize(("flat", "admin"), [(True, False), (False, True)])
async def test_ns13_unzoned_guard_absent_pre_admin_and_in_vlan_mode(flat, admin):
    text = await _run_base_rules(flat=flat, admin=admin)
    assert _chain(text, fwn.FW_INPUT_UNZONED) == []
    assert _chain(text, names.UNZONED_SRC) == []


def test_ns13_compute_unzoned_ranges():
    zones = list(_ZONE_RANGES.values())
    assert compute_unzoned_ranges("192.168.1.0/24", "192.168.1.1", zones, None) == [
        ("192.168.1.151", "192.168.1.199"),
        ("192.168.1.251", "192.168.1.254"),
    ]
    assert compute_unzoned_ranges(
        "192.168.1.0/24", "192.168.1.1", zones, ("192.168.1.11", "192.168.1.199")
    ) == [("192.168.1.251", "192.168.1.254")]
    assert compute_unzoned_ranges(
        "10.0.0.0/29",
        "10.0.0.6",
        [("10.0.0.3", "10.0.0.2"), ("bad", "x"), ("10.0.0.2", "10.0.0.4")],
        None,
    ) == [("10.0.0.1", "10.0.0.1"), ("10.0.0.5", "10.0.0.5")]
    assert compute_unzoned_ranges("not-a-subnet", "1.1.1.1", zones, None) == []


def _zone(flat: bool) -> SimpleNamespace:
    return SimpleNamespace(
        zone_id="isolation",
        zone_name="Isolation",
        subnet="192.168.50.0/24" if not flat else "192.168.1.0/24",
        bridge_name="br-iso" if not flat else "br-lan",
        internet_access=False,
        default_gateway="192.168.50.1" if not flat else None,
        flat_mode_ip_start="192.168.1.200" if flat else None,
        flat_mode_ip_end="192.168.1.250" if flat else None,
        subnet_v6=None,
    )


@pytest.mark.parametrize("flat", [True, False])
def test_ns15_http_dnat_targets_configured_port(flat):
    with patch.object(
        fw_svc_mod,
        "_get_system_value",
        side_effect=_system_value({"CAPTIVE_PORTAL_HTTP_PORT": "8081"}),
    ):
        port = fw_svc_mod._captive_http_port()
    rules = nftz.captive_dnat_rules(
        [_zone(flat)],
        flat_mode=flat,
        router_ip="192.168.1.1",
        http_port=port,
        https_port=8443,
        gateways_v6={},
    )
    http = [r for r in rules if "tcp dport 80 " in r and "local_redirect" not in r]
    assert any("dnat ip to" in r for r in http)
    assert all(re.search(r":8081\b", r) for r in http), http


def test_ns15_system_conf_declares_the_port():
    text = (_REPO / "config" / "system.conf").read_text(encoding="utf-8")
    assert re.search(r'^export CAPTIVE_PORTAL_HTTP_PORT="80"$', text, re.MULTILINE)
    assert re.search(r'^export WAN_INTERFACE=""$', text, re.MULTILINE)


@pytest.fixture(scope="module")
def base_script() -> str:
    return _IPTABLES_BASE.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def zones_script() -> str:
    return _IPTABLES_ZONES.read_text(encoding="utf-8")


def test_ns15_zones_dnat_reads_the_port_from_system_conf(zones_script):
    redirects = [
        ln
        for ln in zones_script.splitlines()
        if "GADNET_ZONES_PREROUTING" in ln and "tcp dport 80 " in ln and "dnat" in ln
    ]
    assert redirects
    for ln in redirects:
        assert "$_zn_br:$CAPTIVE_PORTAL_HTTP_PORT" in ln, ln
    assert re.search(
        r'^CAPTIVE_PORTAL_HTTP_PORT="\$\{CAPTIVE_PORTAL_HTTP_PORT:-80\}"',
        zones_script,
        re.MULTILINE,
    )


def test_nm14_base_has_no_ipv6_ssh_accept(base_script):
    v6_ssh = [
        ln
        for ln in base_script.splitlines()
        if ln.lstrip().startswith("_ibn6 ") and re.search(r"dport 22\b", ln)
    ]
    assert v6_ssh, "expected explicit IPv6 :22 rules"
    assert all(ln.endswith(" drop") for ln in v6_ssh), v6_ssh
    assert any("iifname $L " in ln for ln in v6_ssh)


def test_nm14_base_gates_ipv6_8443_on_br_lan_pre_admin(base_script):
    window = base_script[: base_script.index("_ibn6 $I v6in_046 ")][-200:]
    assert 'if [ "$zb" = "$BR_LAN_NAME" ] && [ "$stage" = post_admin ]; then' in window
    assert "continue" in window


@pytest.mark.skipif(shutil.which("sh") is None, reason="no POSIX sh available")
@pytest.mark.parametrize("script", [_IPTABLES_BASE, _IPTABLES_ZONES])
def test_init_scripts_parse_and_have_no_crlf(script):
    raw = script.read_bytes()
    assert b"\r" not in raw, f"{script.name} carries CR bytes"
    proc = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
