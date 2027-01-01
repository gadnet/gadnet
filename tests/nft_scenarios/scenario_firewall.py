from __future__ import annotations

import contextlib
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any
from unittest import mock

from api.core import config as cfg
from api.network.firewall import FirewallManager
from api.network.firewall_models import FirewallAction, FirewallChain, FirewallRule


@contextlib.contextmanager
def _env(
    *,
    mode: str = "flat",
    admin: bool = True,
    front: bool = True,
    force: bool = False,
    ipv6: bool = True,
    extra: dict[str, Any] | None = None,
) -> Iterator[None]:
    saved = dict(cfg.SYSTEM_CONFIG)
    cfg.SYSTEM_CONFIG["NETWORK_MODE"] = mode
    cfg.SYSTEM_CONFIG.update(extra or {})
    conf = cfg.get_config()
    with contextlib.ExitStack() as stack:
        stack.enter_context(
            mock.patch(
                "api.core.admin_state.is_admin_configured",
                mock.AsyncMock(return_value=admin),
            )
        )
        stack.enter_context(
            mock.patch.object(
                FirewallManager,
                "_dns_front_listening",
                mock.AsyncMock(return_value=front),
            )
        )
        stack.enter_context(
            mock.patch.object(
                FirewallManager,
                "_vouched_transitional_admins",
                mock.AsyncMock(return_value=[("192.168.1.166", "AA:BB:CC:00:11:22")]),
            )
        )
        stack.enter_context(
            mock.patch.object(
                FirewallManager,
                "_resolve_doh_block_zones",
                mock.AsyncMock(return_value=([], [])),
            )
        )
        from api.infrastructure.logging.audit_logger import audit_logger

        for name in ("log_security_event", "log_event"):
            stack.enter_context(
                mock.patch.object(audit_logger, name, mock.AsyncMock(return_value=None))
            )
        stack.enter_context(mock.patch.object(conf.dns, "ZT_FORCE_ROUTER_DNS", force))
        stack.enter_context(mock.patch.object(conf.network, "IPV6_ENABLED", ipv6))
        try:
            yield
        finally:
            cfg.SYSTEM_CONFIG.clear()
            cfg.SYSTEM_CONFIG.update(saved)


def _fm() -> FirewallManager:
    fm = FirewallManager()
    fm.refresh_zones()
    return fm


async def base_flat_admin_front_on() -> None:
    with _env():
        await _fm()._apply_base_rules()


async def base_vlan_stage1_front_off() -> None:
    with _env(mode="vlan", admin=False, front=False):
        await _fm()._apply_base_rules()


async def force_dns_doh_dot_doq_blocks() -> None:
    with _env(force=True):
        await _fm()._apply_base_rules()


async def force_dns_front_failopen() -> None:
    with _env(force=True, front=False):
        await _fm()._apply_base_rules()


async def doh_block_per_zone() -> None:
    with _env(force=True):
        fm = _fm()
        with mock.patch.object(
            FirewallManager,
            "_resolve_doh_block_zones",
            mock.AsyncMock(return_value=(["guest"], [("guest", "br-lan")])),
        ):
            await fm._apply_doh_block_rules("eth0")


async def flat_implicit_drops() -> None:
    with _env():
        await _fm()._apply_inter_zone_rules()


async def vlan_inter_zone_and_zone_wan() -> None:
    with _env(mode="vlan"):
        fm = _fm()
        await fm._apply_zone_rules()
        await fm._apply_inter_zone_rules()


async def ddos_protection() -> None:
    with _env():
        await _fm().add_ddos_protection()


def _rule(rule_id: str, **kw: Any) -> FirewallRule:
    base: dict[str, Any] = {
        "rule_id": rule_id,
        "chain": FirewallChain.FORWARD,
        "action": FirewallAction.DROP,
        "created_at": datetime.now(UTC),
        "created_by": "scenario",
    }
    base.update(kw)
    return FirewallRule(**base)


async def device_rule_add() -> None:
    with _env():
        fm = _fm()
        await fm._apply_rule(
            _rule(
                "device_aabbcc001122_guest_1",
                source_mac="AA:BB:CC:00:11:22",
                interface_out="br-lan",
                comment="Device access to guest zone",
            )
        )
        await fm._apply_rule(
            _rule(
                "cert_admin_0123456789abcdef_2",
                chain=FirewallChain.INPUT,
                action=FirewallAction.ACCEPT,
                source_ip="192.168.1.8",
                protocol="tcp",
                dest_port="8443",
                comment="Admin access 0123456789abcdef",
            )
        )


async def netmap_rules() -> None:
    with _env():
        fm = _fm()
        await fm._apply_rule(
            _rule(
                "netmap_conn1_v4_tcp_443",
                action=FirewallAction.ACCEPT,
                source_mac="AA:BB:CC:00:11:22",
                dest_ip="192.168.1.30",
                protocol="tcp",
                dest_port="443",
                family="ipv4",
                comment="Network map allow",
            )
        )
        await fm._apply_rule(
            _rule(
                "netmap_conn1_v6_drop",
                source_mac="AA:BB:CC:00:11:22",
                dest_ip="fd00::30",
                family="ipv6",
                comment="Network map block",
            )
        )
        await fm._apply_rule(
            _rule(
                "netmap_conn1_log",
                action=FirewallAction.LOG,
                source_mac="AA:BB:CC:00:11:22",
                protocol="udp",
                dest_port="5000:5010",
                comment="Network map log",
            )
        )


async def initialize_one_transaction() -> None:
    with _env(force=True):
        fm = _fm()
        with (
            mock.patch.object(
                FirewallManager, "enabled", new_callable=mock.PropertyMock
            ) as enabled,
            mock.patch.object(
                FirewallManager, "_replay_netmap_rules", mock.AsyncMock(return_value=0)
            ),
            mock.patch.object(
                FirewallManager,
                "_replay_persisted_rules",
                mock.AsyncMock(return_value=0),
            ),
        ):
            enabled.return_value = True
            await fm.initialize_firewall()


async def enc_dns_per_zone_gate() -> None:
    from api.network.dns_filter import encrypted_dns_zones as edz

    with (
        _env(mode="flat", extra={"GADNET_HOSTNAME": "gadnet"}),
        mock.patch.object(edz, "stage2_confirmed", mock.AsyncMock(return_value=True)),
    ):
        await edz.apply_encrypted_dns_firewall(
            doh_zones=["trusted"], doh_port=443, doq_zones=["admin"], doq_port=853
        )


async def enc_dns_vlan_admin_redirect() -> None:
    from api.network.dns_filter import encrypted_dns_zones as edz

    with (
        _env(mode="vlan", extra={"GADNET_HOSTNAME": "gadnet"}),
        mock.patch.object(edz, "stage2_confirmed", mock.AsyncMock(return_value=True)),
    ):
        await edz.apply_encrypted_dns_firewall(
            doh_zones=["trusted", "iot"], doh_port=443, doq_zones=[], doq_port=853
        )


SCENARIOS = [
    ("base_flat_admin_front_on", base_flat_admin_front_on),
    ("base_vlan_stage1_front_off", base_vlan_stage1_front_off),
    ("force_dns_doh_dot_doq_blocks", force_dns_doh_dot_doq_blocks),
    ("force_dns_front_failopen", force_dns_front_failopen),
    ("doh_block_per_zone", doh_block_per_zone),
    ("flat_implicit_drops", flat_implicit_drops),
    ("vlan_inter_zone_and_zone_wan", vlan_inter_zone_and_zone_wan),
    ("ddos_protection", ddos_protection),
    ("device_rule_add", device_rule_add),
    ("netmap_rules", netmap_rules),
    ("initialize_one_transaction", initialize_one_transaction),
    ("enc_dns_per_zone_gate", enc_dns_per_zone_gate),
    ("enc_dns_vlan_admin_redirect", enc_dns_vlan_admin_redirect),
]
