#!/usr/bin/env python3

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, status
from pydantic import BaseModel, ConfigDict, Field

from ...auth import User, require_admin
from ...auth.dependencies import verify_csrf_token_state_changing
from ...core.exceptions import NetworkError, ValidationError
from ...infrastructure.logging.audit_logger import audit_logger
from ...network.packet_router import Nexthop, PolicyRule, get_packet_router
from ...network.ports import failover as wan_failover
from ...network.routing.frr_manager import FrrConfig, frr_routing_manager
from ...network.wan_sqm import WanSqmConfig, wan_sqm_manager

routing_router = APIRouter(
    prefix="/routing",
    tags=["Routing Stack"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)


class NexthopModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    gateway: str = Field(min_length=7, max_length=45)
    interface: str = Field(
        min_length=1, max_length=15, pattern=r"^[A-Za-z0-9._-]{1,15}$"
    )
    weight: int = Field(default=1, ge=1, le=256)


class MultipathRouteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    destination: str = Field(default="default", min_length=7, max_length=43)
    nexthops: list[NexthopModel] = Field(min_length=2, max_length=8)
    table: str = Field(default="main", pattern=r"^[A-Za-z0-9_-]{1,32}$")
    metric: int = Field(default=100, ge=1, le=65535)
    description: str = Field(default="", max_length=128)


class PolicyRuleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=2, max_length=32, pattern=r"^[A-Za-z0-9_-]{2,32}$")
    priority: int = Field(default=1000, ge=100, le=32765)
    table: str = Field(min_length=2, max_length=32, pattern=r"^[A-Za-z0-9_-]{2,32}$")
    source: str | None = Field(default=None, max_length=43)
    destination: str | None = Field(default=None, max_length=43)
    fwmark: str | None = Field(default=None, max_length=24)
    iif: str | None = Field(default=None, max_length=15)
    oif: str | None = Field(default=None, max_length=15)
    enabled: bool = True
    description: str = Field(default="", max_length=128)


class VpnKillSwitchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    wg_interface: str = Field(default="wg0", pattern=r"^[A-Za-z0-9._-]{1,15}$")
    table: str = Field(default="vpn", pattern=r"^[A-Za-z0-9_-]{2,32}$")
    gateway: str | None = Field(default=None, max_length=45)
    source_subnet: str | None = Field(default=None, max_length=43)
    fwmark: str | None = Field(default=None, max_length=24)
    priority: int = Field(default=1100, ge=100, le=32765)


class WanSqmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    interface: str = Field(default="eth0", pattern=r"^[A-Za-z0-9._-]{1,15}$")
    upload_kbps: int = Field(default=50000, ge=0, le=10_000_000)
    download_kbps: int = Field(default=0, ge=0, le=10_000_000)
    diffserv: Literal["diffserv4", "diffserv3", "diffserv8", "besteffort", "voice"] = (
        "diffserv4"
    )
    overhead_preset: Literal[
        "none", "ethernet", "pppoe-ptm", "pppoe-llc", "bridged-ptm", "docsis"
    ] = "ethernet"
    nat: bool = True
    wash: bool = True
    ack_filter: bool = False
    autorate_ingress: bool = False


class BgpNeighborModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    peer_ip: str = Field(min_length=7, max_length=15)
    remote_as: int = Field(ge=1, le=4_294_967_294)
    description: str = Field(default="", max_length=64)
    bfd_enabled: bool = True
    ebgp_multihop: int | None = Field(default=None, ge=1, le=255)
    ttl_security_hops: int | None = Field(default=None, ge=1, le=254)
    next_hop_self: bool = True
    soft_reconfiguration_inbound: bool = True
    maximum_prefixes: int | None = Field(default=None, ge=1, le=4_294_967_295)


class OspfNetworkModel(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prefix: str = Field(min_length=9, max_length=18)
    area: str = Field(default="0.0.0.0", min_length=1, max_length=15)


class FrrConfigRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    router_id: str = Field(default="192.168.1.1", min_length=7, max_length=15)
    bgp_enabled: bool = False
    bgp_asn: int = Field(default=65001, ge=1, le=4_294_967_294)
    bgp_neighbors: list[BgpNeighborModel] = Field(default_factory=list, max_length=32)
    bgp_announced_prefixes: list[str] = Field(default_factory=list, max_length=64)
    bgp_blackhole_prefixes: list[str] = Field(default_factory=list, max_length=256)
    ospf_enabled: bool = False
    ospf_networks: list[OspfNetworkModel] = Field(default_factory=list, max_length=32)
    ospf_active_interfaces: list[str] = Field(default_factory=list, max_length=16)
    bfd_min_rx_ms: int = Field(default=300, ge=50, le=10_000)
    bfd_min_tx_ms: int = Field(default=300, ge=50, le=10_000)
    bfd_multiplier: int = Field(default=3, ge=2, le=50)


class BlackholePrefixRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prefix: str = Field(min_length=9, max_length=18)


@routing_router.get("/status")
async def get_routing_stack_status(
    current_user: User = Depends(require_admin),
) -> dict[str, Any]:
    _ = current_user
    router = get_packet_router()
    stats = await router.get_statistics()
    sqm_status = await wan_sqm_manager.get_status()
    frr_status = await frr_routing_manager.get_status()
    return {
        "routing": stats,
        "routes": [r.to_dict() for r in router.routes.values()],
        "policy_rules": [p.to_dict() for p in router.policy_rules.values()],
        "wan_failover": {
            "settings": wan_failover.read_settings().to_dict(),
            "backup_link": wan_failover.read_backup().to_dict(),
            "live_status": wan_failover.read_status(),
        },
        "wan_sqm": sqm_status,
        "frr": frr_status,
    }


@routing_router.post("/policy-rules")
async def create_policy_rule(
    payload: PolicyRuleRequest,
    current_user: User = Depends(require_admin),
) -> dict[str, Any]:
    router = get_packet_router()
    try:
        rule = await router.add_policy_rule(PolicyRule(**payload.model_dump()))
    except (ValidationError, NetworkError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    await audit_logger.log_event(
        "routing_policy_rule_added",
        username=current_user.username,
        details=rule.to_dict(),
        severity="INFO",
    )
    return {"applied": True, "policy_rule": rule.to_dict()}


@routing_router.delete("/policy-rules/{rule_id}")
async def delete_policy_rule(
    rule_id: str = Path(min_length=2, max_length=32, pattern=r"^[A-Za-z0-9_-]{2,32}$"),
    current_user: User = Depends(require_admin),
) -> dict[str, Any]:
    router = get_packet_router()
    removed = await router.remove_policy_rule(rule_id)
    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Policy rule not found: {rule_id}",
        )
    await audit_logger.log_event(
        "routing_policy_rule_removed",
        username=current_user.username,
        details={"rule_id": rule_id},
        severity="INFO",
    )
    return {"removed": True, "rule_id": rule_id}


@routing_router.post("/multipath")
async def configure_multipath_route(
    payload: MultipathRouteRequest,
    current_user: User = Depends(require_admin),
) -> dict[str, Any]:
    router = get_packet_router()
    try:
        hops = [Nexthop(**nh.model_dump()) for nh in payload.nexthops]
        route = await router.add_multipath_route(
            destination=payload.destination,
            nexthops=hops,
            table=payload.table,
            metric=payload.metric,
            description=payload.description,
        )
    except (ValidationError, NetworkError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    await audit_logger.log_event(
        "routing_multipath_configured",
        username=current_user.username,
        details=route.to_dict(),
        severity="INFO",
    )
    return {"applied": True, "route": route.to_dict()}


@routing_router.post("/vpn-kill-switch")
async def configure_vpn_kill_switch_route(
    payload: VpnKillSwitchRequest,
    current_user: User = Depends(require_admin),
) -> dict[str, Any]:
    router = get_packet_router()
    try:
        result = await router.configure_vpn_kill_switch(
            wg_interface=payload.wg_interface,
            table=payload.table,
            gateway=payload.gateway,
            source_subnet=payload.source_subnet,
            fwmark=payload.fwmark,
            priority=payload.priority,
        )
    except (ValidationError, NetworkError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    await audit_logger.log_event(
        "routing_vpn_kill_switch_configured",
        username=current_user.username,
        details=result,
        severity="WARNING",
    )
    return {"applied": True, **result}


@routing_router.put("/wan-sqm")
async def update_wan_sqm(
    payload: WanSqmRequest,
    current_user: User = Depends(require_admin),
) -> dict[str, Any]:
    try:
        result = await wan_sqm_manager.apply(WanSqmConfig(**payload.model_dump()))
    except (ValidationError, NetworkError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    await audit_logger.log_event(
        "routing_wan_sqm_updated",
        username=current_user.username,
        details=result,
        severity="INFO",
    )
    return result


@routing_router.delete("/wan-sqm")
async def disable_wan_sqm(
    current_user: User = Depends(require_admin),
) -> dict[str, Any]:
    await wan_sqm_manager.teardown()
    await audit_logger.log_event(
        "routing_wan_sqm_disabled",
        username=current_user.username,
        details={},
        severity="INFO",
    )
    return {"disabled": True}


@routing_router.put("/frr")
async def update_frr_config(
    payload: FrrConfigRequest,
    current_user: User = Depends(require_admin),
) -> dict[str, Any]:
    try:
        cfg = FrrConfig.from_dict(payload.model_dump())
        result = await frr_routing_manager.apply_config(cfg)
    except (ValidationError, NetworkError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    await audit_logger.log_event(
        "routing_frr_updated",
        username=current_user.username,
        details={"bgp_enabled": cfg.bgp_enabled, "ospf_enabled": cfg.ospf_enabled},
        severity="WARNING",
    )
    return result


@routing_router.post("/frr/blackhole")
async def inject_frr_blackhole(
    payload: BlackholePrefixRequest,
    current_user: User = Depends(require_admin),
) -> dict[str, Any]:
    try:
        result = await frr_routing_manager.add_blackhole_prefix(payload.prefix)
    except (ValidationError, NetworkError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    await audit_logger.log_event(
        "routing_frr_blackhole_added",
        username=current_user.username,
        details={"prefix": payload.prefix},
        severity="WARNING",
    )
    return result
