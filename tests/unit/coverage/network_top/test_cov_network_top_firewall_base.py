from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from _cov_network_top_helpers import fake_db  # noqa: F401

from api.network import firewall as fwmod
from api.network.firewall import FirewallManager, ZoneConfig


def _cfg(force=False, ipv6=False, front=True, block_doh=True, block_doq=True):
    from api.core.config import get_config

    real = get_config()
    return SimpleNamespace(
        network=SimpleNamespace(
            **{
                k: getattr(real.network, k)
                for k in (
                    "WAN_INTERFACE",
                    "FLAT_ADMIN_IP_START",
                    "FLAT_ADMIN_IP_END",
                    "FLAT_ISOLATION_IP_START",
                    "FLAT_ISOLATION_IP_END",
                    "ROUTER_IP",
                    "ENABLE_DYNAMIC_FIREWALL",
                )
            },
            ROUTER_SUBNET="192.168.1.0/24",
            IPV6_ENABLED=ipv6,
        ),
        dns=SimpleNamespace(
            ZT_FORCE_ROUTER_DNS=force,
            DNS_POLICY_FRONT_ENABLED=front,
            UNBOUND_FRONT_PORT=5335,
            ZT_BLOCK_PUBLIC_DOH=block_doh,
            ZT_BLOCK_PUBLIC_DOQ=block_doq,
        ),
    )


@pytest.fixture
def fm(monkeypatch):
    monkeypatch.setattr(FirewallManager, "enabled", property(lambda self: True))

    monkeypatch.setattr(fwmod.audit_logger, "log_security_event", AsyncMock())
    mgr = FirewallManager()

    mgr.zones = {
        "admin": ZoneConfig(
            zone_name="admin",
            interface="br-admin",
            subnet="192.168.5.0/24",
            flat_mode_ip_start="192.168.1.2",
            flat_mode_ip_end="192.168.1.21",
        ),
        "trusted": ZoneConfig(
            zone_name="trusted",
            interface="br-trusted",
            subnet="192.168.20.0/24",
            flat_mode_ip_start="192.168.1.100",
            flat_mode_ip_end="192.168.1.150",
        ),
        "guest": ZoneConfig(zone_name="guest", interface="br-guest", subnet="x"),
    }
    return mgr


class Exec:

    def __init__(self, check_rc=1, delete_ok=0, listing=""):
        self.calls: list[list[str]] = []
        self.check_rc = check_rc
        self.delete_ok = delete_ok
        self.listing = listing

    async def __call__(self, cmd, check=True):
        self.calls.append(list(cmd))
        if "-C" in cmd:
            return SimpleNamespace(returncode=self.check_rc, stdout="", stderr="")
        if "-D" in cmd:
            rc = 0 if self.delete_ok > 0 else 1
            self.delete_ok -= 1
            return SimpleNamespace(returncode=rc, stdout="", stderr="")
        return SimpleNamespace(returncode=0, stdout=self.listing, stderr="")


@pytest.fixture
def ipt(monkeypatch):
    calls: list[list[str]] = []

    async def run(cmd, ignore_errors=False, **_kw):
        calls.append(list(cmd))
        return 0, run.listing, ""

    run.listing = ""
    run.calls = calls
    return run


@pytest.fixture
def base_env(fm, monkeypatch):
    monkeypatch.setattr(fwmod, "resolve_network_mode", AsyncMock(return_value="vlan"))
    inserted: list[tuple[str, list[str], str]] = []

    async def insert(chain, args, family="ipv4"):
        inserted.append((chain, args, family))

    monkeypatch.setattr(
        fm, "_apply_dns_policy_front_rules", AsyncMock(return_value=5335)
    )
    force = AsyncMock()
    monkeypatch.setattr(fm, "_apply_dns_force_routing_rules", force)
    guard = AsyncMock()
    monkeypatch.setattr(fm, "_apply_unzoned_source_guard", guard)
    first_boot = AsyncMock(return_value=False)
    monkeypatch.setattr("api.core.admin_state.pre_admin_access_confirmed", first_boot)
    return SimpleNamespace(
        inserted=inserted, force=force, guard=guard, first_boot=first_boot
    )


class TestBaseRules:

    async def test_dns_failures_raise(self, fm, base_env, monkeypatch):
        monkeypatch.setattr(fm, "_is_flat_mode", lambda: False)
        base_env.force.side_effect = RuntimeError("dnat")
        with pytest.raises(RuntimeError):
            await fm._apply_base_rules()
        monkeypatch.setattr(
            fm, "_apply_dns_policy_front_rules", AsyncMock(side_effect=RuntimeError())
        )
        with pytest.raises(RuntimeError):
            await fm._apply_base_rules()

    async def test_nft_branch(self, fm, monkeypatch):

        nft = AsyncMock()
        monkeypatch.setattr(fm, "_nft_apply_base_rules", nft)
        await fm._apply_base_rules()
        nft.assert_awaited_once()


class TestUnzonedGuard:

    async def test_no_ranges_or_no_gaps(self, fm, ipt, fake_db, monkeypatch):
        fm.zones = {"x": ZoneConfig(zone_name="x", interface="br-lan", subnet="s")}
        await fm._apply_unzoned_source_guard(SimpleNamespace())
        assert ipt.calls == []
        fm.zones = {
            "all": ZoneConfig(
                zone_name="all",
                interface="br-lan",
                subnet="s",
                flat_mode_ip_start="192.168.1.2",
                flat_mode_ip_end="192.168.1.254",
            )
        }
        monkeypatch.setattr(fm, "_execute_command", Exec())
        await fm._apply_unzoned_source_guard(
            SimpleNamespace(ROUTER_SUBNET="192.168.1.0/24", ROUTER_IP="192.168.1.1")
        )
        assert not any(c[1] == "-I" for c in ipt.calls)

    async def test_nft_branch(self, fm, monkeypatch):

        guard = AsyncMock()
        monkeypatch.setattr(fm, "_nft_apply_unzoned_guard", guard)
        await fm._apply_unzoned_source_guard(
            SimpleNamespace(ROUTER_SUBNET="192.168.1.0/24", ROUTER_IP="192.168.1.1")
        )
        assert guard.await_args.args[0][0] == ("192.168.1.22", "192.168.1.99")


class TestDnsFront:

    async def test_stage1_and_not_listening(self, fm, ipt, monkeypatch):
        monkeypatch.setattr(fwmod, "get_config", MagicMock(side_effect=RuntimeError()))
        monkeypatch.setattr("api.core.admin_state.admin_at_process_start", lambda: None)
        monkeypatch.setattr(
            "api.core.admin_state.household_surface_active", lambda: False
        )
        admin = AsyncMock(return_value=False)
        monkeypatch.setattr("api.core.admin_state.probe_admin_flag", admin)
        monkeypatch.setattr(fm, "_execute_command", Exec(check_rc=1))
        assert await fm._apply_dns_policy_front_rules("192.168.1.1", "eth0") == 53
        admin.side_effect = RuntimeError("redis")
        assert await fm._apply_dns_policy_front_rules("192.168.1.1", "eth0") == 53
        admin.side_effect = None
        admin.return_value = True
        monkeypatch.setattr(fm, "_dns_front_listening", AsyncMock(return_value=False))
        assert await fm._apply_dns_policy_front_rules("192.168.1.1", "eth0") == 53
        assert ipt.calls == []

    async def test_nft_delegation(self, fm, monkeypatch):
        monkeypatch.setattr(fwmod, "get_config", lambda: _cfg(front=False))

        body = AsyncMock(return_value=53)
        monkeypatch.setattr(fm, "_nft_apply_dns_policy_front_rules", body)
        assert await fm._apply_dns_policy_front_rules("192.168.1.1", "eth0") == 53
        assert body.await_args.args[2] is False

    async def test_listening_probe(self):
        assert await FirewallManager._dns_front_listening("127.0.0.1", 1) is False

    def test_front_port(self, monkeypatch):
        monkeypatch.setattr(fwmod, "get_config", lambda: _cfg())
        assert FirewallManager._dns_front_port() == 5335
        monkeypatch.setattr(fwmod, "get_config", MagicMock(side_effect=RuntimeError()))
        assert FirewallManager._dns_front_port() == 5335


class TestForceRouting:
    async def test_force_off_still_blocks_doh(self, fm, monkeypatch):
        monkeypatch.setattr(fwmod, "get_config", lambda: _cfg(force=False))
        monkeypatch.setattr(fm, "_execute_command", Exec())
        doh = AsyncMock(side_effect=RuntimeError("x"))
        monkeypatch.setattr(fm, "_apply_doh_block_rules", doh)
        await fm._apply_dns_force_routing_rules("br-admin", "192.168.1.1", "eth0")
        doh.assert_awaited_once_with("eth0")
        kw = fwmod.audit_logger.log_security_event.await_args.kwargs
        assert kw["event_type"] == "dns_passthrough_enabled"

    async def test_force_on_already_present(self, fm, ipt, monkeypatch):
        monkeypatch.setattr(fwmod, "get_config", lambda: _cfg(force=True, ipv6=True))
        monkeypatch.setattr(fm, "_execute_command", Exec(check_rc=0))
        doh = AsyncMock(side_effect=RuntimeError("doh"))
        monkeypatch.setattr(fm, "_apply_doh_block_rules", doh)
        await fm._apply_dns_force_routing_rules("br-admin", "192.168.1.1", None)
        assert ipt.calls == []
        doh.assert_awaited_once()

    async def test_nft_delegation(self, fm, monkeypatch):
        monkeypatch.setattr(fwmod, "get_config", lambda: _cfg(force=False))

        body = AsyncMock()
        monkeypatch.setattr(fm, "_nft_apply_dns_force_routing_rules", body)
        await fm._apply_dns_force_routing_rules("br-admin", "192.168.1.1", "eth0", 53)
        body.assert_awaited_once_with("192.168.1.1", "eth0", 53, False)

    async def test_unreadable_settings_preserve_existing_rules(self, fm, monkeypatch):
        monkeypatch.setattr(fwmod, "get_config", MagicMock(side_effect=RuntimeError()))
        remove = AsyncMock()

        await fm._apply_dns_force_routing_rules("br-admin", "192.168.1.1", "eth0", 53)
        remove.assert_not_awaited()


class TestDohBlock:

    async def test_apply_nft(self, fm, monkeypatch):

        nft = AsyncMock()
        monkeypatch.setattr(fm, "_nft_apply_doh_block_rules", nft)
        await fm._apply_doh_block_rules("eth0")
        nft.assert_awaited_once()
