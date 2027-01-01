import asyncio
import re
from ipaddress import ip_network
from typing import Any

from .dispatcher import ExecutionResult
from .status_sources import optional_read, read_command_json_rows

_SELECTOR = re.compile(r"(?:(4|6):)?([0-9]{1,10})")
_TOKEN = re.compile(r"[A-Za-z0-9._:/-]{1,64}")
_FIELDS = frozenset(
    {
        "src",
        "srclen",
        "dst",
        "dstlen",
        "fwmark",
        "fwmask",
        "iif",
        "oif",
        "ipproto",
        "sport",
        "sport_start",
        "sport_end",
        "sport_mask",
        "dport",
        "dport_start",
        "dport_end",
        "dport_mask",
        "table",
        "action",
        "goto",
        "uid_start",
        "uid_end",
        "suppress_prefixlen",
        "suppress_ifgroup",
        "protocol",
        "tos",
        "dscp",
        "dscp_mask",
        "flowlabel",
        "flowlabel_mask",
        "flow_from",
        "flow_to",
        "tun_id",
        "nat_gateway",
    }
)
_FLAGS = frozenset(
    {"not", "l3mdev", "iif_detached", "oif_detached", "unresolved", "nop", "masquerade"}
)


def _format_prefix(fields: dict[str, Any], key: str, version: int) -> str:
    value = fields.get(key, "all")
    length = fields.pop(f"{key}len", None)
    if value == "all" and length is None:
        return "all"
    if not isinstance(value, str) or "%" in value:
        raise ValueError("Invalid rule prefix")
    cidr = f"{value}/{length}" if length is not None else value
    prefix = ip_network(cidr, strict=False)
    if prefix.version != version:
        raise ValueError("Invalid rule prefix family")
    return str(prefix)


def _project_rule(row: dict[str, Any], priority: int, version: int) -> dict[str, Any]:
    if type(row.get("priority")) is not int or row["priority"] != priority:
        raise ValueError("Unexpected routing rule priority")
    fields = {
        key: value
        for key, value in row.items()
        if key in _FIELDS
        and (type(value) is int or (isinstance(value, str) and _TOKEN.fullmatch(value)))
    }
    if any(
        key in row and key not in fields for key in ("src", "srclen", "dst", "dstlen")
    ):
        raise ValueError("Invalid rule prefix fields")
    fields.update(
        priority=priority,
        src=_format_prefix(fields, "src", version),
        dst=_format_prefix(fields, "dst", version),
    )
    fields.update((key, True) for key in _FLAGS if key in row and row[key] is None)
    fields["additional_fields"] = sorted(
        key
        for key in row.keys() - fields.keys() - {"srclen", "dstlen"}
        if _TOKEN.fullmatch(key)
    )
    return fields


async def _policy_rules(version: int, priority: int) -> list[dict[str, Any]]:
    rows = await read_command_json_rows(
        ["ip", "-j", "-details", f"-{version}", "rule", "show", "pref", str(priority)]
    )
    return [_project_rule(row, priority, version) for row in rows]


def _range_label(rule: dict[str, Any], key: str) -> str | None:
    if key in rule:
        label = str(rule[key])
        mask = rule.get(f"{key}_mask")
        return f"{label}/{mask}" if mask is not None else label
    start, end = rule.get(f"{key}_start"), rule.get(f"{key}_end")
    return f"{start}–{end}" if start is not None and end is not None else None


def _rule_message(rule: dict[str, Any], en: bool) -> str:
    source, destination = rule["src"], rule["dst"]
    prefix = ("From", "to") if en else ("Z", "do")
    parts = [f"{prefix[0]} {source} {prefix[1]} {destination}"]
    if "not" in rule:
        parts.append("inverted match" if en else "odwrócone dopasowanie")
    for key, label in (
        ("iif", ("wejście", "input")),
        ("oif", ("wyjście", "output")),
        ("ipproto", ("protokół", "protocol")),
        ("table", ("tablica", "table")),
        ("goto", ("skok do", "goto")),
        ("action", ("akcja", "action")),
        (
            "suppress_prefixlen",
            ("odrzuć trasę do długości", "suppress prefix length up to"),
        ),
        (
            "suppress_ifgroup",
            ("pomijana grupa interfejsów", "suppressed interface group"),
        ),
        ("tos", ("TOS", "TOS")),
        ("tun_id", ("identyfikator tunelu", "tunnel ID")),
        ("nat_gateway", ("adres NAT", "NAT address")),
        ("flow_from", ("realm źródłowy", "source realm")),
        ("flow_to", ("realm docelowy", "destination realm")),
    ):
        if key in rule:
            parts.append(f"{label[en]} {rule[key]}")
    for key, mask_key, label in (
        ("fwmark", "fwmask", ("oznaczenie", "mark")),
        ("dscp", "dscp_mask", ("DSCP", "DSCP")),
        ("flowlabel", "flowlabel_mask", ("etykieta przepływu", "flow label")),
    ):
        if key in rule:
            value = rule[key]
            if mask_key in rule:
                value = f"{value}/{rule[mask_key]}"
            parts.append(f"{label[en]} {value}")
    for key, label in (
        ("sport", ("port źródłowy", "source port")),
        ("dport", ("port docelowy", "destination port")),
        ("uid", ("UID", "UID")),
    ):
        if span := _range_label(rule, key):
            parts.append(f"{label[en]} {span}")
    for flag, label in (
        ("unresolved", ("cel skoku niedostępny", "unresolved jump")),
        ("iif_detached", ("wejście odłączone", "input detached")),
        ("oif_detached", ("wyjście odłączone", "output detached")),
        ("l3mdev", ("tablica VRF", "VRF table")),
        ("nop", ("brak akcji", "no operation")),
        ("masquerade", ("maskarada", "masquerade")),
    ):
        if flag in rule:
            parts.append(label[en])
    if rule["additional_fields"]:
        parts.append(
            "additional fields in kernel output"
            if en
            else "dodatkowe pola w odczycie jądra"
        )
    return ", ".join(parts) + "."


async def policy_rule_snapshot(language: str, target: str | None) -> ExecutionResult:
    en = language == "en"
    operation = "get_policy_rule"
    match = _SELECTOR.fullmatch(target or "")
    if match is None or int(match[2]) > 0xFFFFFFFF:
        message = (
            "Specify one routing rule priority."
            if en
            else "Podaj jeden priorytet reguły routingu."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    priority = int(match[2])
    versions = (int(match[1]),) if match[1] else (4, 6)
    results = await asyncio.gather(
        *(
            optional_read(_policy_rules(version, priority), timeout=0.9)
            for version in versions
        )
    )
    lines = []
    for version, rules in zip(versions, results, strict=True):
        header = f"IPv{version}, {'priority' if en else 'priorytet'} {priority}"
        if rules is None:
            state = "reading unavailable" if en else "odczyt niedostępny"
        elif not rules:
            state = "no matching rules" if en else "brak reguł o tym priorytecie"
        else:
            state = (
                f"{'matching rules' if en else 'liczba pasujących reguł'} {len(rules)}"
            )
        lines.append(f"{header} — {state}.")
        if rules:
            lines.extend(_rule_message(rule, en) for rule in rules)
    message = "\n".join(lines)
    return ExecutionResult(
        action=operation,
        success=any(rules is not None for rules in results),
        message=message,
        speech_text=message,
        details={
            "priority": priority,
            "families": {
                f"ipv{v}": rules for v, rules in zip(versions, results, strict=True)
            },
        },
    )
