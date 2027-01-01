import json
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network

from ...core.database import get_db
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.subprocess_manager import run_command_with_timeout
from ..packet_router import (
    PacketRouter,
    PolicyRule,
    Route,
    RouteType,
    get_packet_router,
)
from .vpn_policy import (
    has_prohibit_default,
    has_vpn_default,
    saved_switches,
    selector_matches,
    wireguard_state,
)

_logger = get_module_logger(__name__)


async def _read_ip(*args: str) -> list[dict]:
    code, stdout, _ = await run_command_with_timeout(["ip", *args], timeout=0.8)
    if code:
        raise OSError("Kernel routing read failed")
    rows = json.loads(stdout)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Invalid kernel routing response")
    return rows


async def _has_saved_fallback(table_id: str, metric: int) -> bool:
    routes = await _read_ip(
        "-N", "-j", "-4", "route", "show", "table", "all", "type", "prohibit"
    )
    return has_prohibit_default(
        [row for row in routes if str(row.get("table")) == table_id], metric
    )


async def _restore_blocking_policy(
    router: PacketRouter, table: str, fallback: dict, selector: dict
) -> None:
    table_id = str(router.routing_tables[table])
    metric = fallback.get("metric")
    if (
        fallback.get("enabled") is not True
        or fallback.get("destination") != "0.0.0.0/0"
        or fallback.get("table") != table
        or fallback.get("route_type") != "prohibit"
        or type(metric) is not int
        or not 1 <= metric <= 0xFFFFFFFF
    ):
        raise ValueError("Missing or invalid saved prohibit route")
    if not await _has_saved_fallback(table_id, metric):
        await router._apply_route(
            Route(
                "0.0.0.0/0", metric=metric, table=table, route_type=RouteType.PROHIBIT
            )
        )
        if not await _has_saved_fallback(table_id, metric):
            raise ValueError("Prohibit default missing from the kernel")

    if selector.get("enabled") is not True:
        return
    policy = PolicyRule.from_dict(selector)
    policy.validate(valid_tables={table})
    if (
        policy.destination
        or policy.iif
        or policy.oif
        or not (policy.source or policy.fwmark)
    ):
        raise ValueError("Invalid saved VPN selector")
    if policy.source and policy.source != "all":
        IPv4Network(policy.source, strict=False)
    rules = await _read_ip("-N", "-j", "-4", "rule", "show")
    if not any(selector_matches(row, selector, int(table_id)) for row in rules):
        await router._apply_policy_rule(policy)
        rules = await _read_ip("-N", "-j", "-4", "rule", "show")
        if not any(selector_matches(row, selector, int(table_id)) for row in rules):
            raise ValueError("VPN selector missing from the kernel")
    router.policy_rules[policy.rule_id] = policy


def _saved_egress(table: str, egress: dict, fallback: dict, selector: dict) -> Route:
    metric = egress.get("metric")
    interface = egress.get("interface")
    gateway = egress.get("gateway")
    if (
        egress.get("table") != table
        or egress.get("destination") != "default"
        or egress.get("route_type") != "static"
        or type(metric) is not int
        or not 1 <= metric < fallback["metric"]
        or not isinstance(interface, str)
        or not interface
        or (
            selector
            and selector["description"]
            != f"VPN kill-switch policy rule for {interface}"
        )
    ):
        raise ValueError("Invalid saved VPN egress route")
    if gateway is not None:
        IPv4Address(gateway)
    return Route(
        "default", gateway=gateway, interface=interface, metric=metric, table=table
    )


@dataclass
class BlockingReplay:

    verified: int = 0
    failed: int = 0
    egress_routes: list[Route] = field(default_factory=list)


async def restore_vpn_blocking_policy() -> BlockingReplay:
    router = get_packet_router()
    outcome = BlockingReplay()
    saved = await saved_switches(router.routing_tables, get_db())
    _logger.info("Saved Routing Stack VPN policy entries: %d", len(saved))
    for table, egress, fallback, selector in saved:
        if fallback.get("enabled") is False and selector.get("enabled") is not True:
            continue
        try:
            if router.routing_tables[table] >= 253:
                raise ValueError("VPN protection requires a dedicated routing table")
            await _restore_blocking_policy(router, table, fallback, selector)
            if egress.get("enabled") is True:
                outcome.egress_routes.append(
                    _saved_egress(table, egress, fallback, selector)
                )
        except Exception as exc:
            outcome.failed += 1
            _logger.warning("VPN routing restore degraded for table %s: %s", table, exc)
        else:
            outcome.verified += 1
    return outcome


async def restore_vpn_egress_routes(pending: list[Route]) -> int:
    if not pending:
        return 0
    router = get_packet_router()
    links = await _read_ip("-j", "-d", "link", "show")
    failures = 0
    for route in pending:
        if wireguard_state(route.interface, links) != "wireguard_up":
            failures += 1
            _logger.warning("VPN egress unavailable for table %s", route.table)
            continue
        try:
            await router._apply_route(route)
            observed = await _read_ip(
                "-N",
                "-j",
                "-4",
                "route",
                "show",
                "table",
                str(router.routing_tables[route.table]),
            )
            if not has_vpn_default(
                observed, route.interface, route.metric, route.gateway
            ):
                raise ValueError("VPN default route missing from the kernel")
        except Exception as exc:
            failures += 1
            _logger.warning(
                "VPN egress restore degraded for table %s: %s", route.table, exc
            )
    return failures
