from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .planner import ActiveRule, Plan, most_restrictive

ZONE_CLOSED = "zone-closed"


def effective_rule(
    plan: Plan | None,
    *,
    zone_ids: Iterable[str] = (),
    macs: Iterable[str] = (),
    username: str | None = None,
    closed_zones: Iterable[str] = (),
) -> ActiveRule | None:
    zone_ids = [z for z in zone_ids if z]
    closed = set(closed_zones)
    if any(z in closed for z in zone_ids):
        return ActiveRule(ZONE_CLOSED, "block_all", ())
    if plan is None:
        return None
    zone_rules = [plan.zones.get(z) for z in zone_ids]
    zone_rule = most_restrictive(zone_rules)
    device_rules: list[ActiveRule | None] = []
    for mac in macs:
        key = str(mac or "").strip().lower().replace("-", ":")
        if key:
            device_rules.append(plan.devices.get(key) or zone_rule)
    base = most_restrictive(device_rules) if device_rules else zone_rule
    return most_restrictive([base, plan.person_rule(username)])


@dataclass(frozen=True)
class _Compiled:
    domains: frozenset[str]
    networks: tuple[ipaddress.IPv4Network, ...]
    ports: frozenset[int]


class ProfileIndex:

    def __init__(self, profiles: Mapping[str, Any]) -> None:
        self._profiles: dict[str, _Compiled] = {}
        for pid, profile in profiles.items():
            networks: list[ipaddress.IPv4Network] = []
            for cidr in getattr(profile, "cidrs", None) or []:
                try:
                    net = ipaddress.ip_network(str(cidr), strict=False)
                except ValueError:
                    continue
                if isinstance(net, ipaddress.IPv4Network):
                    networks.append(net)
            self._profiles[pid] = _Compiled(
                frozenset(
                    str(d).strip().lower().rstrip(".")
                    for d in getattr(profile, "domains", None) or []
                    if str(d).strip()
                ),
                tuple(networks),
                frozenset(int(p) for p in getattr(profile, "ports", None) or []),
            )

    def _host_in(self, compiled: _Compiled, host: str) -> bool:
        labels = host.split(".")
        return any(".".join(labels[i:]) in compiled.domains for i in range(len(labels)))

    def allows(
        self,
        rule: ActiveRule | None,
        *,
        host: str | None = None,
        ip: str | None = None,
        port: int,
    ) -> bool:
        if rule is None or rule.mode == "allow_all":
            return True
        if rule.mode != "allowlist":
            return False
        name = str(host or "").strip().lower().rstrip(".")
        address: ipaddress.IPv4Address | None = None
        if ip:
            try:
                parsed = ipaddress.ip_address(str(ip).split("%", 1)[0])
            except ValueError:
                parsed = None
            if isinstance(parsed, ipaddress.IPv4Address):
                address = parsed
        for pid in rule.profiles:
            compiled = self._profiles.get(pid)
            if compiled is None:
                continue
            if compiled.ports and port not in compiled.ports:
                continue
            if name and self._host_in(compiled, name):
                return True
            if address is not None and any(address in n for n in compiled.networks):
                return True
        return False


def destination_allowed(
    rule: ActiveRule | None,
    profiles: Mapping[str, Any],
    *,
    host: str | None = None,
    ip: str | None = None,
    port: int,
) -> bool:
    return ProfileIndex(profiles).allows(rule, host=host, ip=ip, port=port)


__all__ = [
    "ZONE_CLOSED",
    "ProfileIndex",
    "destination_allowed",
    "effective_rule",
]
