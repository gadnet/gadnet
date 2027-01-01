from __future__ import annotations

import ipaddress
import re
import shlex
from typing import Any

from api.network.netfilter import nft

_VERDICTS = {"accept", "drop", "return"}


def chain(rec: nft.Captured | str, name: str, table: str = "inet gadnet") -> list[str]:
    text = rec if isinstance(rec, str) else rec.text
    prefix = f"add rule {table} {name} "
    return [ln[len(prefix) :] for ln in text.splitlines() if ln.startswith(prefix)]


def _values(tokens: list[str]) -> list[str]:
    first = tokens.pop(0)
    out: list[str] = []
    if first != "{":
        out.append(first)
        while tokens and tokens[0] == ",":
            out.append(tokens[1])
            del tokens[:2]
        return out
    while (tok := tokens.pop(0)) != "}":
        if tok != ",":
            out.append(tok)
    return out


def _is_in(value: str | None, options: list[str]) -> bool:
    if value is None:
        return False
    for opt in options:
        if opt == value:
            return True
        if re.fullmatch(r"\d+-\d+", opt) and value.isdigit():
            lo, hi = opt.split("-")
            if int(lo) <= int(value) <= int(hi):
                return True
        try:
            addr = ipaddress.ip_address(value)
            if "-" in opt:
                lo_ip, hi_ip = (ipaddress.ip_address(p) for p in opt.split("-"))
                if lo_ip <= addr <= hi_ip:  # type: ignore[operator]
                    return True
            elif addr in ipaddress.ip_network(opt, strict=False):
                return True
        except (ValueError, TypeError):
            continue
    return False


def _rule_verdict(
    rule: str, pkt: dict[str, Any], chains: dict[str, list[str]] | None
) -> str | None:
    lex = shlex.shlex(rule, posix=True)
    lex.whitespace_split = True
    tokens = [t for raw in lex for t in re.findall(r"[{},]|[^{},]+", raw)]
    family = "ip6" if ":" in str(pkt.get("saddr", "")) else "ip"
    while tokens:
        tok = tokens.pop(0)
        if tok in _VERDICTS:
            return tok
        if tok == "reject":
            return "reject"
        if tok == "counter":
            continue
        if tok in ("log", "limit"):
            return None
        if tok == "jump":
            target = tokens.pop(0)
            called = None if chains is None else chains.get(target)
            if called is None:
                raise AssertionError(f"jump to {target!r}, which was not passed in")
            result = verdict(called, chains=chains, **pkt)
            return None if result == "return" else result
        if tok in ("icmp", "icmpv6"):
            return None
        if tok == "meta" and tokens[0] in ("nfproto", "l4proto"):
            field = tokens.pop(0)
            value = (
                {"ip": "ipv4", "ip6": "ipv6"}[family]
                if field == "nfproto"
                else pkt.get("proto")
            )
        elif tok == "ct" and tokens[0] == "state":
            tokens.pop(0)
            value = pkt.get("ct", "new")
        elif tok == "iifname":
            value = pkt.get("iif")
        elif tok in ("ip", "ip6") and tokens[0] in ("saddr", "daddr"):
            field = tokens.pop(0)
            value = pkt.get(field) if tok == family else None
        elif tok == "ip" and tokens[:3] == ["frag-off", "&", "0x1fff"]:
            del tokens[:3]
            value = "0" if family == "ip" else None
        elif tok == "ether" and tokens[0] == "saddr":
            tokens.pop(0)
            value = pkt.get("mac")
        elif tok in ("tcp", "udp") and tokens[0] == "dport":
            tokens.pop(0)
            value = str(pkt.get("dport")) if pkt.get("proto") == tok else None
        else:
            raise AssertionError(f"unknown nft match {tok!r} in {rule!r}")
        negate = bool(tokens) and tokens[0] == "!="
        if negate:
            tokens.pop(0)
        options = _values(tokens)
        if value is None or _is_in(value, options) is negate:
            return None
    return None


def verdict(
    rules: list[str], *, chains: dict[str, list[str]] | None = None, **pkt: Any
) -> str | None:
    for rule in rules:
        if result := _rule_verdict(rule, pkt, chains):
            return result
    return None
