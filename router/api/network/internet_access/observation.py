import asyncio
from ipaddress import IPv4Address, IPv4Network
from typing import Any

from ...infrastructure.validation.validators.unified import validate_mac_address
from ..netfilter import backend, names, nft
from .firewall import DEVICE_CHAIN, zone_chain_name

_DEVICE_TAG = "gadnet:inet:dev:"
_ZONE_TAG = "gadnet:inet:zone:"
_IP_SOURCE = {"payload": {"protocol": "ip", "field": "saddr"}}
_MAC_SOURCE = {"payload": {"protocol": "ether", "field": "saddr"}}
_INGRESS = {"meta": {"key": "iifname"}}
_IP_FAMILY = {"meta": {"key": "nfproto"}}


def _address_matches(source: IPv4Address, value: Any) -> bool:
    try:
        if isinstance(value, dict):
            if "range" in value:
                start, end = value["range"]
                return IPv4Address(start) <= source <= IPv4Address(end)
            if "prefix" in value:
                prefix = value["prefix"]
                return source in IPv4Network((prefix["addr"], prefix["len"]))
        return isinstance(value, str) and source in IPv4Network(value, strict=False)
    except (ValueError, KeyError, TypeError):
        return False


def _nft_conditions(rule: nft.NftRule) -> list[dict[str, Any]]:
    return [expression for expression in rule.expr if "counter" not in expression]


def _nft_jump(
    rules: list[nft.NftRule],
    target: str,
    source: IPv4Address,
    bridge: str,
    *,
    scoped: bool,
) -> bool:
    terminal = {"jump": {"target": target}}
    for rule in rules:
        expressions = _nft_conditions(rule)
        if not expressions or expressions[-1] != terminal:
            continue
        if not scoped:
            if expressions == [terminal]:
                return True
            continue
        matched_source = False
        for expression in expressions[:-1]:
            match = expression.get("match", {})
            if match.get("op") not in {"==", "in"}:
                break
            left, right = match.get("left"), match.get("right")
            if left == _IP_FAMILY and right == "ipv4":
                continue
            if (left == _INGRESS and right == bridge) or (
                left == _IP_SOURCE and _address_matches(source, right)
            ):
                matched_source = True
            else:
                break
        else:
            if matched_source:
                return True
    return False


def _nft_verdicts(rules: list[nft.NftRule], tag: str, mac: str | None) -> list[str]:
    verdicts = []
    for rule in rules:
        if not rule.comment.startswith(tag):
            continue
        if mac is not None and not any(
            match.get("left") == _MAC_SOURCE
            and match.get("op") == "=="
            and str(match.get("right", "")).lower() == mac
            for expression in rule.expr
            if isinstance(match := expression.get("match"), dict)
        ):
            continue
        verdicts.extend(
            action
            for expression in rule.expr
            for action in ("accept", "reject")
            if action in expression
        )
    return verdicts


def _nft_observation(
    table: dict, mac: str, source: IPv4Address, bridge: str, zone: str, policy_zone: str
) -> dict:
    chains = {
        row["chain"]["name"]: row["chain"]
        for row in table.get("nftables", [])
        if "chain" in row
    }
    forward = chains.get(names.BASE_FORWARD, {})
    if not chains:
        return _result("nftables", "unavailable")
    rules: dict[str, list[nft.NftRule]] = {
        chain: []
        for chain in (
            names.BASE_FORWARD,
            names.ZONE_DISPATCH,
            zone,
            policy_zone,
            DEVICE_CHAIN,
        )
    }
    for rule in nft.rules_from(table):
        if rule.chain in rules:
            rules[rule.chain].append(rule)
    path = (
        (names.BASE_FORWARD, names.ZONE_DISPATCH, False),
        (names.ZONE_DISPATCH, zone, True),
        (zone, policy_zone, True),
        (policy_zone, DEVICE_CHAIN, False),
    )
    if (
        forward.get("hook") != "forward"
        or forward.get("type") != "filter"
        or not all(chain in chains for chain in rules)
        or not all(
            _nft_jump(
                rules[start][:1] if start == policy_zone else rules[start],
                end,
                source,
                bridge,
                scoped=scoped,
            )
            for start, end, scoped in path
        )
    ):
        return _result("nftables", "incomplete")
    return _result(
        "nftables",
        "attached",
        _nft_verdicts(rules[DEVICE_CHAIN], _DEVICE_TAG, mac),
        _nft_verdicts(rules[policy_zone], _ZONE_TAG, None),
    )


def _ipt_verdicts(rules: list[list[str]], tag: str, mac: str | None) -> list[str]:
    verdicts = []
    for parts in rules:
        if "--comment" not in parts or "-j" not in parts:
            continue
        comment = parts.index("--comment") + 1
        jump = parts.index("-j") + 1
        if (
            comment >= len(parts)
            or jump >= len(parts)
            or not parts[comment].startswith(tag)
        ):
            continue
        if mac is not None and (
            len(parts) < 4
            or parts[:3] != ["-m", "mac", "--mac-source"]
            or parts[3].lower() != mac
        ):
            continue
        if parts[jump] in {"ACCEPT", "REJECT"}:
            verdicts.append(parts[jump].lower())
    return verdicts


def _result(
    engine: str,
    path: str,
    device_verdicts: list[str] | None = None,
    zone_verdicts: list[str] | None = None,
) -> dict:
    selected = device_verdicts or zone_verdicts or []
    return {
        "backend": engine,
        "path": path,
        "scope": "device" if device_verdicts else "zone" if zone_verdicts else None,
        "accept_rules": selected.count("accept"),
        "reject_rules": selected.count("reject"),
    }


async def observe_ipv4_policy(
    mac: str, source: IPv4Address, bridge: str, zone_id: str
) -> dict | None:
    from ..zones.services.firewall_nft import zone_chain_name as forward_zone_chain

    identifier = validate_mac_address(mac)
    if identifier is None:
        return None
    zone, policy_zone = forward_zone_chain(zone_id), zone_chain_name(zone_id)
    engine = await asyncio.to_thread(backend.recorded_backend)
    if engine == "nftables":
        return _nft_observation(
            await nft.list_table(terse=True),
            identifier.lower(),
            source,
            bridge,
            zone,
            policy_zone,
        )
    return None
