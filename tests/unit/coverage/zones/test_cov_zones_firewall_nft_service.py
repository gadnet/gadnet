from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_zones_helpers import ScanDb, make_zone

from api.core.exceptions import NetworkError, ValidationError
from api.network.netfilter import names, nft
from api.network.zones.services import firewall_service as fs_mod

MAC_A = "aa:bb:cc:dd:ee:01"


class Runner:

    def __init__(self) -> None:
        self.scripts: list[str] = []
        self.listings: dict[str, object] = {}
        self.fail_apply = 0
        self.fail_list = False

    async def __call__(self, op, args, stdin):
        if op == "nft_apply":
            if self.fail_apply:
                self.fail_apply -= 1
                raise nft.NftError("Error: Could not process rule")
            self.scripts.append((stdin or b"").decode())
            return b""
        if self.fail_list:
            raise nft.NftError("permission denied")
        key = " ".join(a for a in args if a not in ("--terse",))
        answer = self.listings.get(key, {"nftables": []})
        return json.dumps(answer).encode()

    @property
    def text(self) -> str:
        return "\n".join(self.scripts)


def _rule(chain, handle, comment="", jumps=None):
    rule = {
        "family": "inet",
        "table": "gadnet",
        "chain": chain,
        "handle": handle,
        "comment": comment,
        "expr": [{"accept": None}] if jumps is None else [{"jump": {"target": jumps}}],
    }
    return {"rule": rule}


def _config(**net):
    values = {
        "ROUTER_IP": "192.168.1.1",
        "ROUTER_SUBNET": "192.168.1.0/24",
        "ROUTER_INTERFACE": "br-lan",
        "WAN_INTERFACE": "eth0",
        "GADNET_PORT": 8443,
        "IPV6_MODE": "ula-nat",
        "FLAT_ADMIN_IP_START": "192.168.1.2",
        "FLAT_ADMIN_IP_END": "192.168.1.10",
        "LEASE_ALLOWLIST_ENFORCED": True,
        "LEASE_ALLOWLIST_DNS_ENFORCED": False,
        "IPV6_ENABLED": False,
        "ADMIN_BRIDGE_MAC_ALLOWLIST": True,
        "ADMIN_BRIDGE": "br-admin",
        "ARP_PINNING_ENABLED": True,
        "ISOLATION_DROP_LOG_LIMIT": "5/min",
        "VLAN_PINNING_ENABLED": True,
    }
    for zone, octet in (("ADMIN", 5), ("TRUSTED", 20)):
        values[f"{zone}_BRIDGE"] = f"br-{zone.lower()}"
        values[f"{zone}_SUBNET"] = f"192.168.{octet}.0/24"
        values[f"{zone}_GATEWAY"] = f"192.168.{octet}.1"
    values.update(net)
    return SimpleNamespace(
        network=SimpleNamespace(**values),
        dns=SimpleNamespace(
            UNBOUND_FRONT_PORT=5335,
            DOQ_SERVER_PORT=853,
            DOH_ENABLED=False,
            DNS_POLICY_FRONT_ENABLED=True,
        ),
    )


@pytest.fixture
def env(monkeypatch):
    runner = Runner()
    monkeypatch.setattr(nft, "_runner", runner)

    cfg = _config()
    monkeypatch.setattr(fs_mod, "get_config", lambda: cfg)
    monkeypatch.setattr("api.core.config.get_config", lambda: cfg)
    db = ScanDb()
    monkeypatch.setattr("api.core.database.db", db)
    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
    )
    from api.core import admin_state

    confirm_first_boot = admin_state.pre_admin_access_confirmed
    monkeypatch.setattr(
        admin_state, "pre_admin_access_confirmed", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(
        "api.core.db_utils.cert_macs.newest_mac_per_cert",
        AsyncMock(return_value={"C1": (MAC_A, "1")}),
    )
    monkeypatch.setattr(
        "api.infrastructure.system.privileged.priv_arp_pin_sync_async",
        AsyncMock(return_value="ok"),
    )
    zones = {
        "trusted": make_zone("trusted"),
        "isolation": make_zone("isolation", internet_access=False),
    }
    svc = fs_mod.FirewallService(zones)
    svc._wan_detected = True
    svc.wan_interface = "eth0"
    svc._get_router_link_local = AsyncMock(return_value=None)
    svc._bridge_mac = AsyncMock(return_value=None)
    monkeypatch.setattr(
        fs_mod, "_execute_validated_command", AsyncMock(return_value=(0, "", ""))
    )
    return SimpleNamespace(
        svc=svc, runner=runner, cfg=cfg, db=db, confirm_first_boot=confirm_first_boot
    )


async def test_refresh_shared_chains_and_failure(env):
    await env.svc.nft_refresh_shared_chains(False)
    assert names.ZONE_DISPATCH in env.runner.text
    env.runner.fail_apply = 1
    with pytest.raises(NetworkError, match="dispatch rewrite failed"):
        await env.svc.nft_refresh_shared_chains()


@pytest.mark.parametrize(
    ("marker", "durable", "allow_setup"),
    [(True, True, False), (False, False, False), (False, True, True)],
)
async def test_refresh_requires_confirmed_first_boot_for_setup_permits(
    env, monkeypatch, marker, durable, allow_setup
):
    from api.core import admin_state

    db = SimpleNamespace(
        get=AsyncMock(return_value=None),
        confirm_durable_value=AsyncMock(return_value=durable),
    )
    monkeypatch.setattr(
        admin_state, "pre_admin_access_confirmed", env.confirm_first_boot
    )
    monkeypatch.setattr(admin_state, "db", db)
    monkeypatch.setattr(admin_state, "_setup_complete_marker_present", lambda: marker)

    await env.svc.nft_refresh_shared_chains(True)

    assert ("gadnet:first_boot:lan_permissive" in env.runner.text) is allow_setup
    if marker:
        db.get.assert_not_awaited()
    else:
        db.confirm_durable_value.assert_awaited_once_with(
            admin_state.ADMIN_CONFIGURED_KEY, None
        )


async def test_resolve_flat_reads_redis(env):
    env.db.store["system:network_topology"] = {"mode": "flat"}
    assert await env.svc._nft_resolve_flat(None) is True
    env.svc._nft_flat_mode = None
    env.db.get = AsyncMock(side_effect=RuntimeError("redis"))
    assert await env.svc._nft_resolve_flat(None) is False


async def test_link_local_and_gateway_v6(env):
    assert await env.svc._nft_link_local("") is None
    env.svc._get_router_link_local = AsyncMock(
        side_effect=[RuntimeError("x"), "fe80::9"]
    )
    assert await env.svc._nft_link_local("br-x") is None
    assert await env.svc._nft_link_local("br-x") == "fe80::9"
    assert await env.svc._nft_link_local("br-x") == "fe80::9"
    zone = make_zone("iot", subnet_v6="bogus", bridge_name="br-x")
    assert await env.svc._nft_gateway_v6(zone, False) == "fe80::9"
    assert await env.svc._nft_gateway_v6(zone, True) is None


async def test_zone_list_skips_invalid_ids(env):
    bad = make_zone("trusted")
    bad.zone_id = "bad id!"
    env.svc._zones["bad"] = bad
    ids = [
        z.zone_id
        for z in env.svc._nft_zone_list(include=make_zone("iot"), exclude="isolation")
    ]
    assert ids == ["trusted", "iot"]


async def test_boot_window_permit_nft(env):
    chain = names.BASE_RULES_FORWARD
    env.runner.listings[f"chain inet gadnet {chain}"] = {
        "nftables": [
            _rule(chain, 7, "gadnet:post_admin:boot_window_permit"),
            _rule(chain, 8, "other"),
        ]
    }
    env.runner.fail_apply = 1
    assert await env.svc.remove_boot_window_permit() == 1
    assert (
        "delete rule inet gadnet" in env.runner.text and "handle 7" in env.runner.text
    )

    env.runner.fail_apply = 2
    assert await env.svc.remove_boot_window_permit() == 0
    env.runner.listings.clear()
    assert await env.svc.remove_boot_window_permit() == 0
    env.runner.fail_list = True
    assert await env.svc.remove_boot_window_permit() == 0


async def test_install_zone_errors(env):
    bad = make_zone("trusted")
    bad.zone_id = "bad id!"
    with pytest.raises(ValidationError):
        await env.svc._nft_install_zone(bad, flat_mode=False)
    with pytest.raises(NetworkError, match="missing flat_mode"):
        await env.svc._nft_install_zone(make_zone("guest"), flat_mode=True)
    env.runner.fail_apply = 1
    with pytest.raises(NetworkError, match="not created"):
        await env.svc._nft_install_zone(make_zone("guest"), flat_mode=False)
    await env.svc.create_firewall_rules_for_zone(make_zone("guest"), flat_mode=False)
    assert "ZONE_GUEST" in env.runner.text


async def test_remove_zone_and_snapshot(env):
    env.runner.listings["table inet gadnet"] = {
        "nftables": [_rule("ZONE_TRUSTED", 1), _rule("FOREIGN", 2)]
    }
    snapshot = json.loads(
        await env.svc.remove_zone_firewall_rules(make_zone("trusted"))
    )
    assert snapshot["backend"] == "nftables"
    assert len(snapshot["nft"]["nftables"]) == 1
    assert "delete chain inet gadnet ZONE_TRUSTED" in env.runner.text
    env.runner.fail_apply = 1
    with pytest.raises(NetworkError, match="remove firewall"):
        await env.svc.remove_zone_firewall_rules(make_zone("trusted"))
    env.runner.fail_list = True
    assert json.loads(await fs_mod.FirewallService.nft_snapshot_text())["nft"] == {
        "nftables": []
    }


async def test_reconcile_zones(env):
    env.runner.fail_list = True
    assert (
        await env.svc.reconcile_forward_jumps([make_zone("trusted")], flat_mode=False)
        == 0
    )
    env.runner.fail_list = False

    zones = list(env.svc._zones.values())
    bad = make_zone("guest")
    bad.zone_id = "bad id!"
    env.svc._nft_install_zone = AsyncMock(side_effect=[None, RuntimeError("x")])
    assert await env.svc.reconcile_forward_jumps([*zones, bad], flat_mode=False) == 1

    env.runner.listings["table inet gadnet"] = {
        "nftables": [_rule("ZONE_TRUSTED", 1), _rule("ZONE_ISOLATION", 2)]
    }
    env.runner.fail_apply = 1
    assert await env.svc.reconcile_forward_jumps(zones, flat_mode=False) == 0
    assert await env.svc.reconcile_forward_jumps(zones, flat_mode=False) == 0
    assert names.ZONE_DISPATCH in env.runner.text


async def test_allowlist_tails_and_admin_bridge(env):
    net = env.cfg.network
    env.svc._zones["admin"] = make_zone(
        "admin", subnet="192.168.5.0/24", default_gateway="192.168.5.1"
    )
    forward, inbound = env.svc._nft_allowlist_tails(net, vlan=True)
    assert any('iifname "br-admin" ip saddr 192.168.5.0/24' in r for r in inbound)
    assert any("br-trusted" in r for r in forward)
    net.FLAT_ADMIN_IP_START = "bad"
    _forward, inbound = env.svc._nft_allowlist_tails(net, vlan=False)
    assert inbound == []

    script = nft.NftScript()
    await env.svc._nft_admin_bridge_script(net, env.db, {}, script)
    rendered = script.render()
    assert "aa:bb:cc:dd:ee:01" in rendered and "5335" in rendered

    env.cfg.network.ADMIN_BRIDGE = "bad name!"
    script = nft.NftScript()
    await env.svc._nft_admin_bridge_script(env.cfg.network, env.db, {}, script)
    assert "ether saddr" not in script.render()


async def test_reconcile_pinning_nft(env, monkeypatch):
    env.db.store["system:network_topology"] = {"mode": "vlan"}
    env.cfg.network.VLAN_PINNING_ENABLED = True
    env.svc._collect_lease_pins = AsyncMock(
        return_value={"192.168.20.5": (MAC_A, "trusted")}
    )
    ok, msg = await env.svc.reconcile_mac_ip_pinning()
    assert (ok, msg) == (True, "1 lease pin(s)")
    assert "GADNET_ARP_PIN" in env.runner.text

    env.svc._nft_admin_bridge_script = AsyncMock(side_effect=RuntimeError("macs"))
    ok, msg = await env.svc.reconcile_mac_ip_pinning()
    assert ok is False and "ADMIN_BRIDGE_MACS rebuild failed" in msg

    env.db.store["system:network_topology"] = {"mode": "flat"}
    env.runner.fail_apply = 1
    ok, msg = await env.svc.reconcile_mac_ip_pinning()
    assert ok is False and "MAC_IP_PINNING rebuild failed" in msg

    with monkeypatch.context() as patch:
        patch.setattr(
            env.svc,
            "_ipv6_prefix_owners",
            AsyncMock(side_effect=RuntimeError("prefix owners unavailable")),
        )
        ok, msg = await env.svc.reconcile_mac_ip_pinning()
    assert not ok
    assert "MAC_IP_PINNING rebuild failed" in msg and "prefix owners unavailable" in msg

    env.svc._rebuild_arp_pin_chain = AsyncMock(side_effect=RuntimeError("arp"))
    ok, msg = await env.svc.reconcile_mac_ip_pinning()
    assert ok is False and "GADNET_ARP_PIN" in msg


async def test_portscan_nft(env, monkeypatch):
    mon = SimpleNamespace(
        PORTSCAN_DETECTION_ENABLED=True,
        PORTSCAN_WINDOW_SECONDS=5,
        PORTSCAN_LOG_RATE_PER_MIN=0,
    )
    monkeypatch.setattr(
        "api.core.config.get_config", lambda: SimpleNamespace(monitoring=mon)
    )
    ok, msg = await env.svc.reconcile_portscan_chain()
    assert ok is True and msg.endswith("6 log rule(s)")
    assert "timeout 10s" in env.runner.text
    mon.PORTSCAN_DETECTION_ENABLED = False
    assert await env.svc.reconcile_portscan_chain() == (True, "portscan chain off")
    env.runner.fail_apply = 1
    ok, msg = await env.svc.reconcile_portscan_chain()
    assert ok is False and "rebuild failed" in msg


async def test_isolation_nft(env):
    ok, msg = await env.svc.apply_isolation_firewall_rules([MAC_A, MAC_A, "junk", ""])
    assert (ok, msg) == (True, "1 isolated MAC(s)")
    assert "GADNET_ISOLATION_MACS" in env.runner.text
    env.runner.fail_apply = 1
    ok, msg = await env.svc.apply_isolation_firewall_rules([MAC_A])
    assert ok is False and "apply failed" in msg
