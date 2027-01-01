from __future__ import annotations

import ipaddress
import json
import shlex
from collections import Counter
from typing import Any, Literal

from .firewall_models import NETMAP_BROWSER_MARK, FirewallRule
from .netfilter.nft import NftRule

ConditionStatus = Literal["matches", "mismatch", "unknown"]


def _expected_matches(rule: FirewallRule) -> list[dict[str, Any]]:
    from .firewall_nft import render_rule

    tokens = shlex.split(render_rule(rule, ""))
    matches: list[dict[str, Any]] = []
    index = 0
    while tokens[index] not in {"counter", "ct"}:
        token = tokens[index]
        if token in ("iifname", "oifname"):
            selector = {"meta": {"key": token}}
            value: Any = tokens[index + 1]
            index += 2
        else:
            field, value = tokens[index + 1 : index + 3]
            if token == "meta":
                selector = {"meta": {"key": field}}
            elif token in ("ip", "ip6", "ether", "tcp", "udp"):
                selector = {"payload": {"protocol": token, "field": field}}
                if token in ("tcp", "udp"):
                    value = (
                        {"range": [int(port) for port in value.split("-")]}
                        if "-" in value
                        else int(value)
                    )
            else:
                raise ValueError("Unsupported rendered condition")
            index += 3
        matches.append({"op": "==", "left": selector, "right": value})
    if rule.browser_exception:
        matches.append(
            {
                "op": "==",
                "left": {"ct": {"key": "direction"}},
                "right": rule.browser_exception,
            }
        )
        states = (
            ["established", "new"]
            if rule.browser_exception == "original"
            else ["established"]
        )
        matches.append(
            {"op": "==", "left": {"ct": {"key": "state"}}, "right": {"set": states}}
        )
    return matches


def _canonical_match(match: dict[str, Any]) -> str:
    if set(match) != {"op", "left", "right"}:
        raise ValueError("Unsupported match operator")
    left = match["left"]
    right = match["right"]
    if not isinstance(left, dict) or len(left) != 1:
        raise ValueError("Unsupported match selector")
    if left == {"ct": {"key": "state"}} and match["op"] in {"==", "in"}:
        states = right["set"] if isinstance(right, dict) else [right]
        return json.dumps({"left": left, "right": sorted(states)}, sort_keys=True)
    if match["op"] != "==":
        raise ValueError("Unsupported match operator")
    if "payload" in left:
        payload = left["payload"]
        if not isinstance(payload, dict) or set(payload) != {"protocol", "field"}:
            raise ValueError("Unsupported payload selector")
        protocol, field = payload["protocol"], payload["field"]
        if protocol in ("ip", "ip6") and field in ("saddr", "daddr"):
            right = str(ipaddress.ip_address(right))
        elif protocol == "ether" and field == "saddr":
            right = str(right).lower().replace("-", ":")
        elif protocol in ("tcp", "udp") and field in ("sport", "dport"):
            if isinstance(right, dict) and set(right) == {"range"}:
                if len(right["range"]) != 2:
                    raise ValueError("Invalid port range")
                right = {"range": [int(port) for port in right["range"]]}
                if right["range"][0] == right["range"][1]:
                    right = right["range"][0]
            elif isinstance(right, int) and not isinstance(right, bool):
                right = int(right)
            else:
                raise ValueError("Unsupported port expression")
        else:
            raise ValueError("Unsupported payload condition")
    elif "meta" in left:
        meta = left["meta"]
        if not isinstance(meta, dict) or set(meta) != {"key"}:
            raise ValueError("Unsupported meta selector")
        if meta["key"] not in ("nfproto", "l4proto", "iifname", "oifname"):
            raise ValueError("Unsupported meta condition")
        if not isinstance(right, str):
            raise ValueError("Unsupported meta value")
        if meta["key"] == "l4proto" and right == "icmpv6":
            right = "ipv6-icmp"
    elif left == {"ct": {"key": "direction"}} and right in ("original", "reply"):
        pass
    else:
        raise ValueError("Unsupported selector")
    return json.dumps({"left": left, "right": right}, sort_keys=True)


def _canonical_conditions(matches: list[dict[str, Any]]) -> Counter[str]:
    normalized = [json.loads(_canonical_match(match)) for match in matches]
    implied_families = {
        {"ip": "ipv4", "ip6": "ipv6"}[payload["protocol"]]
        for match in normalized
        if (payload := match["left"].get("payload"))
        and payload["protocol"] in ("ip", "ip6")
    }
    if any(
        match["left"] == {"meta": {"key": "l4proto"}} and match["right"] == "icmp"
        for match in normalized
    ):
        implied_families.add("ipv4")
    if any(
        match["left"] == {"meta": {"key": "l4proto"}}
        and match["right"] in ("ipv6-icmp", "icmpv6")
        for match in normalized
    ):
        implied_families.add("ipv6")
    return Counter(
        json.dumps(match, sort_keys=True)
        for match in normalized
        if not (
            match["left"] == {"meta": {"key": "nfproto"}}
            and match["right"] in implied_families
        )
    )


def compare_rule_conditions(rule: FirewallRule, live: NftRule) -> ConditionStatus:
    try:
        expected = _canonical_conditions(_expected_matches(rule))
        actual: list[dict[str, Any]] = []
        verdict_seen = False
        for expression in live.expr:
            if not isinstance(expression, dict) or len(expression) != 1:
                return "unknown"
            if "counter" in expression:
                continue
            if "match" in expression:
                if verdict_seen:
                    return "unknown"
                match = expression["match"]
                if (
                    not rule.browser_exception
                    and isinstance(match, dict)
                    and "ct" in (match.get("left") or {})
                ):
                    return "unknown"
                actual.append(match)
            elif rule.browser_exception and "mangle" in expression:
                if verdict_seen:
                    return "unknown"
                mark = {"meta": {"key": "mark"}}
                if expression["mangle"] != {
                    "key": mark,
                    "value": {"|": [mark, int(NETMAP_BROWSER_MARK, 16)]},
                }:
                    return "mismatch"
                verdict_seen = True
            elif not rule.browser_exception and next(iter(expression)) in (
                "accept",
                "drop",
                "reject",
                "log",
            ):
                if verdict_seen:
                    return "unknown"
                verdict_seen = True
            else:
                return "unknown"
        if not verdict_seen:
            return "unknown"
        return "matches" if expected == _canonical_conditions(actual) else "mismatch"
    except (ValueError, TypeError, KeyError, IndexError):
        return "unknown"
