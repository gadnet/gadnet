import asyncio
import json
from collections import defaultdict
from ipaddress import IPv4Address
from typing import Any

from .firewall_nft import DNS_FRONT_COMMENT, FORCE_DNS_COMMENT, FORCE_DNS_V6_COMMENT
from .netfilter import backend, names, nft

_IPV4_TAGS = {DNS_FRONT_COMMENT, FORCE_DNS_COMMENT}
_IPV6_TAGS = {FORCE_DNS_V6_COMMENT}
_TRANSPORTS = {"tcp", "udp"}
_LOCAL = "ipv4_router"
_OTHER = "ipv4_other"
_V6 = "ipv6"
_SCOPES = {
    DNS_FRONT_COMMENT: _LOCAL,
    FORCE_DNS_COMMENT: _OTHER,
    FORCE_DNS_V6_COMMENT: _V6,
}


def _state(rules: dict[str, list[tuple[str, int | None]]], front_port: int) -> str:
    if not rules:
        return "no_redirect"
    ports = {port for entries in rules.values() for _, port in entries}
    if not ports <= {53, front_port}:
        return "incomplete"
    if len(ports) > 1:
        return "mixed"
    if any(
        {proto for proto, _ in entries} != _TRANSPORTS for entries in rules.values()
    ):
        return "incomplete"
    return "dnsmasq" if ports == {53} else "policy_front"


def _nft_scope(expressions: list[Any], *, require_ipv6: bool) -> tuple[str, str]:
    matches = [
        expr["match"]
        for expr in expressions
        if isinstance(expr, dict) and isinstance(expr.get("match"), dict)
    ]
    scope = []
    transport = ""
    ingress = False
    ipv6 = False
    for match in matches:
        left = match.get("left")
        if not isinstance(left, dict):
            scope.append(match)
            continue
        payload = left.get("payload")
        payload = payload if isinstance(payload, dict) else {}
        meta = left.get("meta")
        meta = meta if isinstance(meta, dict) else {}
        proto = payload.get("protocol")
        if (
            match.get("op") == "=="
            and match.get("right") == 53
            and payload.get("field") == "dport"
            and isinstance(proto, str)
            and proto in _TRANSPORTS
        ):
            transport = proto
        else:
            scope.append(match)
            if match.get("op") == "==":
                ingress |= meta.get("key") == "iifname"
                ipv6 |= meta.get("key") == "nfproto" and match.get("right") == "ipv6"
    scope = [
        match
        for match in scope
        if match.get("left") != {"meta": {"key": "l4proto"}}
        or match.get("op") != "=="
        or match.get("right") != transport
    ]
    return json.dumps(scope, sort_keys=True), (
        transport if ingress and (ipv6 or not require_ipv6) else ""
    )


def _nft_port(expressions: list[Any], router_ip: str | None) -> int | None:
    action = "dnat" if router_ip is not None else "redirect"
    for expr in expressions:
        target = expr.get(action) if isinstance(expr, dict) else None
        if not isinstance(target, dict):
            continue
        if router_ip is not None and target.get("addr") != router_ip:
            return None
        port = target.get("port")
        return port if type(port) is int else None
    return None


async def _nft_redirect_rules() -> list[nft.NftRule] | None:
    table = await nft.list_table(terse=True)
    chains = [item["chain"] for item in table.get("nftables", []) if "chain" in item]
    rules = nft.rules_from(table)
    attached = any(
        chain.get("name") == "prerouting"
        and chain.get("type") == "nat"
        and chain.get("hook") == "prerouting"
        for chain in chains
    ) and any(
        rule.chain == "prerouting"
        and [expr for expr in rule.expr if "counter" not in expr]
        == [{"jump": {"target": names.DNS_FRONT_DNAT}}]
        for rule in rules
    )
    if not attached or not any(c.get("name") == names.DNS_FRONT_DNAT for c in chains):
        return None
    return [rule for rule in rules if rule.chain == names.DNS_FRONT_DNAT]


async def _nft_states(front_port: int, router_ip: str) -> tuple[str, str]:
    rules = await _nft_redirect_rules()
    if rules is None:
        return "incomplete", "incomplete"
    v4: dict[str, list[tuple[str, int | None]]] = defaultdict(list)
    v6: dict[str, list[tuple[str, int | None]]] = defaultdict(list)
    for rule in rules:
        if rule.comment not in _IPV4_TAGS | _IPV6_TAGS:
            continue
        scope, protocol = _nft_scope(rule.expr, require_ipv6=rule.comment in _IPV6_TAGS)
        key = f"{rule.comment}/{scope}"
        if rule.comment in _IPV4_TAGS:
            v4[key].append((protocol, _nft_port(rule.expr, router_ip)))
        else:
            v6[key].append((protocol, _nft_port(rule.expr, None)))
    return _state(v4, front_port), _state(v6, front_port)


def _flag(words: list[str], key: str) -> str:
    try:
        return words[words.index(key) + 1]
    except (ValueError, IndexError):
        return ""


async def observe_dns_redirects(
    front_port: int, router_ip: str
) -> dict[str, str] | None:
    if front_port == 53:
        return None
    address = str(IPv4Address(router_ip))
    engine = await asyncio.to_thread(backend.recorded_backend)
    if engine != "nftables":
        return None
    ipv4, ipv6 = await _nft_states(front_port, address)
    return {"backend": engine, "ipv4": ipv4, "ipv6": ipv6}


def _nft_match(left: dict, right: object, op: str = "==") -> dict:
    return {"left": left, "op": op, "right": right}


def _nft_matches_ingress(match: dict, ingress: str) -> bool | None:
    target = match.get("right")
    if (
        isinstance(target, str)
        and match.get("op") == "=="
        and not target.startswith("@")
        and "*" not in target
    ):
        return target == ingress
    if isinstance(target, dict) and match.get("op") in {"==", "in"}:
        items = target.get("set")
        if isinstance(items, list) and all(
            isinstance(item, str) and "*" not in item for item in items
        ):
            return ingress in items
    return None


def _nft_device_rule(
    rule: nft.NftRule, scope: str, ingress: str, address: str
) -> tuple[str, int | None] | None:
    if any(not isinstance(expr, dict) for expr in rule.expr):
        return "", None
    matches = [
        expr["match"] for expr in rule.expr if isinstance(expr.get("match"), dict)
    ]
    interface = [m for m in matches if m.get("left") == {"meta": {"key": "iifname"}}]
    applies = (
        _nft_matches_ingress(interface[0], ingress) if len(interface) == 1 else None
    )
    if applies is False:
        return None
    if applies is None:
        return "", None
    matches.remove(interface[0])

    action = "redirect" if scope == _V6 else "dnat"
    if any(set(expr) not in ({"match"}, {"counter"}, {action}) for expr in rule.expr):
        return "", None
    if sum(action in expr for expr in rule.expr) != 1:
        return "", None
    destination = (
        _nft_match({"meta": {"key": "nfproto"}}, "ipv6")
        if scope == _V6
        else _nft_match(
            {"payload": {"protocol": "ip", "field": "daddr"}},
            address,
            "==" if scope == _LOCAL else "!=",
        )
    )
    for proto in _TRANSPORTS:
        transport = _nft_match({"meta": {"key": "l4proto"}}, proto)
        expected = [
            destination,
            _nft_match({"payload": {"protocol": proto, "field": "dport"}}, 53),
        ]
        scoped = [match for match in matches if match != transport]
        if (
            len(matches) <= 3
            and len(scoped) == 2
            and all(match in scoped for match in expected)
        ):
            return proto, _nft_port(rule.expr, None if scope == _V6 else address)
    return "", None


async def _nft_device_states(
    front_port: int, address: str, scopes: dict[str, str]
) -> dict[str, str]:
    rules = await _nft_redirect_rules()
    if rules is None:
        return dict.fromkeys(scopes, "incomplete")
    entries: dict[str, list[tuple[str, int | None]]] = defaultdict(list)
    for rule in rules:
        scope = _SCOPES.get(rule.comment)
        if (
            scope is not None
            and scope in scopes
            and (entry := _nft_device_rule(rule, scope, scopes[scope], address))
            is not None
        ):
            entries[scope].append(entry)
    return {
        scope: _state({"device": entries[scope]} if entries[scope] else {}, front_port)
        for scope in scopes
    }


async def observe_device_dns_redirects(
    front_port: int,
    router_ip: str,
    *,
    ipv4_ingress: str | None,
    ipv6_ingress: str | None,
) -> dict[str, str]:
    address = str(IPv4Address(router_ip))
    v4 = {_LOCAL: ipv4_ingress, _OTHER: ipv4_ingress} if ipv4_ingress else {}
    v6 = {_V6: ipv6_ingress} if ipv6_ingress else {}
    scopes = {**v4, **v6}
    if not scopes or front_port == 53:
        return {}
    engine = await asyncio.to_thread(backend.recorded_backend)
    if engine == "nftables":
        return await _nft_device_states(front_port, address, scopes)
    return dict.fromkeys(scopes, "unavailable")
