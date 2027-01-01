from __future__ import annotations

import ipaddress
import json
import shlex

from .firewall import BYPASS, INTERFACE, native_hook_rules, nft_rules


def _value(value):
    if isinstance(value, dict) and "set" in value:
        return tuple(sorted((_value(v) for v in value["set"]), key=str))
    if isinstance(value, dict) and "prefix" in value:
        p = value["prefix"]
        return str(ipaddress.ip_network(f"{p['addr']}/{p['len']}", strict=False))
    if isinstance(value, dict):
        raise ValueError("Unknown nft operand")
    return str(value)


def _field(value):
    if "meta" in value:
        return "meta " + value["meta"]["key"]
    p = value["payload"]
    return p["protocol"] + " " + p["field"]


def _expressions(expressions):
    result = []
    for expr in expressions:
        if set(expr) == {"counter"}:
            continue
        if set(expr) == {"match"}:
            m = expr["match"]
            result.append((_field(m["left"]), m["op"], _value(m["right"])))
        elif set(expr) == {"mangle"}:
            m = expr["mangle"]
            result.append((_field(m["key"]), "set", str(m["value"])))
        elif len(expr) == 1 and next(iter(expr)) in {"return", "drop", "masquerade"}:
            result.append(next(iter(expr)))
        else:
            raise ValueError("Unknown nft expression")
    return result


def _expected(text):
    lexer = shlex.shlex(text, posix=True, punctuation_chars="{},")
    lexer.whitespace_split = True
    tokens = list(lexer)
    result = []
    while tokens:
        token = tokens.pop(0)
        if token == "counter":
            continue
        if token in {"return", "drop", "masquerade"}:
            result.append(token)
            continue
        field = (
            token + " " + tokens.pop(0)
            if token in {"meta", "ether", "ip", "ip6", "udp", "icmpv6"}
            else "meta " + token
        )
        op = tokens.pop(0) if tokens[0] in {"!=", "set"} else "=="
        value = tokens.pop(0)
        if value == "{":
            values = []
            while tokens[0] != "}":
                item = tokens.pop(0)
                if item != ",":
                    values.append(item)
            tokens.pop(0)
            value = tuple(sorted(values, key=str))
        elif field == "meta mark":
            value = str(int(value, 0))
        result.append((field, op, value))
    return result


def _nft_firewall(plan, interfaces, run):
    rules = native_hook_rules(
        json.loads(run("nft", "-j", "-t", "list", "table", "inet", "gadnet"))
    )
    if rules is None:
        return False
    for chain, expected in nft_rules(plan, interfaces).items():
        if [_expressions(r) for r in rules.get(chain, [])] != [
            _expected(r) for r in expected
        ]:
            return False
    return True


def inspect_health(plan, run, bridges, specs):
    from .kernel import TABLE, rule_matches

    result = {
        "firewall_verified": False,
        "routing_verified": False,
        "tunnel_verified": False,
        "boot_guard_clear": False,
    }
    try:
        tables = json.loads(run("nft", "-j", "list", "tables"))["nftables"]
        active_table = any(
            i.get("table", {}).get("family") == "inet"
            and i.get("table", {}).get("name") == "gadnet_wg_boot"
            for i in tables
        )
        if not active_table:
            result["boot_guard_clear"] = True
        else:
            data = json.loads(
                run("nft", "-j", "list", "table", "inet", "gadnet_wg_boot")
            )["nftables"]
            chains = [i["chain"] for i in data if "chain" in i]
            result["boot_guard_clear"] = (
                len(chains) == 1
                and chains[0].get("name") == "G_WG_BOOT_OUTPUT"
                and chains[0].get("hook") == "output"
                and chains[0].get("policy") == "accept"
                and chains[0].get("type") == "filter"
                and chains[0].get("prio") == -151
                and not any("rule" in i for i in data)
            )
    except Exception:
        pass
    try:
        interfaces = bridges()
        result["firewall_verified"] = _nft_firewall(plan, interfaces, run)
    except Exception:
        pass
    try:
        rules = json.loads(run("ip", "-j", "-4", "rule", "show"))
        valid = True
        for priority, selector, arguments in specs:
            found = [r for r in rules if str(r.get("priority")) == priority]
            valid = (
                valid
                and len(found) == 1
                and rule_matches(found[0], selector, arguments)
            )
        routes = json.loads(run("ip", "-j", "-4", "route", "show", "table", TABLE))
        blackhole = any(
            r.get("dst") == "default"
            and r.get("type") == "blackhole"
            and r.get("metric") == 32767
            for r in routes
        )
        defaults = [
            r
            for r in routes
            if r.get("dst") == "default" and r.get("type", "unicast") == "unicast"
        ]
        tunnel_route = (
            len(defaults) == 1
            and defaults[0].get("dev") == INTERFACE
            and defaults[0].get("metric") == 10
        )
        earlier = [r for r in rules if int(r.get("priority", 0)) < int(specs[0][0])]
        local_only = all(
            r.get("priority") == 0
            and r.get("table") == "local"
            and r.get("src", "all") == "all"
            and set(r) <= {"priority", "src", "table", "protocol"}
            for r in earlier
        )
        result["routing_verified"] = (
            valid and blackhole and tunnel_route and len(routes) == 2 and local_only
        )
    except Exception:
        pass
    try:
        c = plan.config
        link = json.loads(run("ip", "-j", "-d", "link", "show", "dev", INTERFACE))[0]
        addresses = json.loads(
            run("ip", "-j", "-4", "address", "show", "dev", INTERFACE)
        )[0]["addr_info"]
        address = ipaddress.IPv4Interface(c.address)
        result["tunnel_verified"] = (
            link.get("linkinfo", {}).get("info_kind") == "wireguard"
            and "UP" in link.get("flags", [])
            and link.get("mtu") == c.mtu
            and any(
                a.get("local") == str(address.ip)
                and a.get("prefixlen") == address.network.prefixlen
                for a in addresses
            )
            and int(run("wg", "show", INTERFACE, "fwmark").strip(), 0) == int(BYPASS, 0)
            and run("wg", "show", INTERFACE, "allowed-ips").split()
            == [c.peer_public_key, "0.0.0.0/0"]
            and run("wg", "show", INTERFACE, "endpoints").split()
            == [c.peer_public_key, f"{c.endpoint_ip}:{c.endpoint_port}"]
        )
    except Exception:
        pass
    return result
