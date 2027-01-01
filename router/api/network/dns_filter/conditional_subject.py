#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass, field

from ...infrastructure.logging.logger_factory import get_module_logger
from .device_keys import is_mac_key, normalize_device_key
from .models import ConditionalActivation, ConditionalRule

_logger = get_module_logger(__name__)

_MAP_TTL_SECONDS = 30.0


@dataclass(frozen=True)
class AddressMap:

    by_person: dict[str, frozenset[str]] = field(default_factory=dict)
    by_mac: dict[str, frozenset[str]] = field(default_factory=dict)

    def mac_of(self, address: str) -> str | None:
        return next((m for m, ips in self.by_mac.items() if address in ips), None)

    def with_siblings(self, addresses: Iterable[str]) -> frozenset[str]:
        out = set(addresses)
        for ips in self.by_mac.values():
            if ips & out:
                out |= ips
        return frozenset(out)

    def people_at(self, addresses: frozenset[str]) -> frozenset[str]:
        return frozenset(p for p, ips in self.by_person.items() if ips & addresses)


@dataclass(frozen=True)
class Subject:

    key: str
    addresses: tuple[str, ...]
    username: str | None = None
    device_mac: str | None = None


def host_address(value: object) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def _ordered(addresses: Iterable[str]) -> tuple[str, ...]:
    return tuple(
        str(a)
        for a in sorted(
            (ipaddress.ip_address(a) for a in set(addresses)),
            key=lambda a: (a.version, int(a)),
        )
    )


class SubjectResolver:

    def __init__(self) -> None:
        self._cached: tuple[float, AddressMap] | None = None

    async def address_map(self) -> AddressMap:
        now = asyncio.get_running_loop().time()
        if self._cached and now - self._cached[0] < _MAP_TTL_SECONDS:
            return self._cached[1]
        try:
            built = await self._build()
        except Exception as exc:  # noqa: BLE001
            _logger.warning("Conditional block: person map unavailable: %s", exc)
            return AddressMap()
        self._cached = (now, built)
        return built

    @staticmethod
    async def _build() -> AddressMap:
        from ..connection_rule_scope import ipv6_scoping_enabled, read_ipv6_neighbors
        from .category_manager import category_manager

        _zones, device_ips, user_ips = await category_manager._build_zone_inputs()
        by_mac: dict[str, set[str]] = {}
        for key, value in device_ips.items():
            if is_mac_key(key) and (ip := host_address(value)):
                by_mac.setdefault(key, set()).add(ip)
        if ipv6_scoping_enabled():
            for raw, values in (await read_ipv6_neighbors()).items():
                mac = normalize_device_key(raw)
                if mac in by_mac:
                    by_mac[mac].update(ip for v in values if (ip := host_address(v)))
        return AddressMap(
            by_person={
                person: frozenset(ip for v in values if (ip := host_address(v)))
                for person, values in user_ips.items()
            },
            by_mac={mac: frozenset(ips) for mac, ips in by_mac.items()},
        )

    async def for_rule(
        self, rule: ConditionalRule, source_ip: str, device_id: str | None = None
    ) -> Subject | None:
        address = host_address(source_ip)
        if address is None:
            return None
        known = await self.address_map()
        device = known.with_siblings({address})
        mac = known.mac_of(address)
        people = known.people_at(device)

        if rule.usernames or rule.device_ids:
            if not people & set(rule.usernames):
                keys = {normalize_device_key(d) or d for d in rule.device_ids}
                if not keys & {k for k in (device_id, mac) if k}:
                    return None
                people = frozenset()

        if len(people) == 1:
            person = next(iter(people))
            own = {
                ip
                for ip in known.by_person[person]
                if known.people_at(known.with_siblings({ip})) == {person}
            }
            return Subject(
                key=f"u-{_digest(person)}",
                addresses=_ordered(known.with_siblings(own) | device),
                username=person,
                device_mac=mac,
            )
        return Subject(
            key=f"d-{mac.replace(':', '')}" if mac else f"a-{_digest(address)}",
            addresses=_ordered(device),
            device_mac=mac,
        )

    async def scope_addresses(
        self, rule: ConditionalRule, assignments: dict[str, set[str]] | None = None
    ) -> set[str]:
        if not (rule.usernames or rule.device_ids):
            return set()
        out: set[str] = set()
        known = await self.address_map()
        for person in rule.usernames:
            out |= known.by_person.get(person, frozenset())
        for device in rule.device_ids:
            out |= (assignments or {}).get(device, set())
            out |= known.by_mac.get(normalize_device_key(device) or "", frozenset())
        return set(known.with_siblings(out))


def activation_addresses(activation: ConditionalActivation) -> list[str]:
    if activation.source_addresses:
        return list(activation.source_addresses)
    address = host_address(activation.source_ip)
    return [address] if address else []


def still_in_scope(rule: ConditionalRule, activation: ConditionalActivation) -> bool:
    if not rule.enabled:
        return False
    if activation.source_ip == "manual":
        return True
    if rule.zone_ids and activation.zone_id not in rule.zone_ids:
        return False
    if not (rule.usernames or rule.device_ids):
        return True
    devices = {normalize_device_key(d) or d for d in rule.device_ids}
    return activation.username in rule.usernames or bool(
        devices & {k for k in (activation.device_id, activation.device_mac) if k}
    )


__all__ = [
    "AddressMap",
    "Subject",
    "SubjectResolver",
    "activation_addresses",
    "host_address",
    "still_in_scope",
]
