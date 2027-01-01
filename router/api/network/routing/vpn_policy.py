import json
from ipaddress import IPv4Network
from typing import Any

from ...core.database import UnifiedDatabase

_DEFAULT_V4 = {"default", "0.0.0.0/0"}
_NUMERIC_ROUTE_TYPES = {
    "1": "unicast",
    "6": "blackhole",
    "7": "unreachable",
    "8": "prohibit",
}
_SIMPLE_RULE_FIELDS = {
    "priority",
    "table",
    "src",
    "srclen",
    "dst",
    "dstlen",
    "fwmark",
    "fwmask",
    "protocol",
    "action",
    "flags",
}


def _saved_dict(value: Any) -> dict:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return {}
    return value if isinstance(value, dict) else {}


async def saved_switches(
    tables: dict[str, int], database: UnifiedDatabase
) -> list[tuple[str, dict, dict, dict]]:
    keys_by_table = {
        table: (
            f"routes:{table}:default",
            f"routes:{table}:0.0.0.0/0",
            f"policy_rules:vpn_ks_{table}",
        )
        for table in tables
    }
    keys = [key for group in keys_by_table.values() for key in group]
    saved = dict(zip(keys, await database.mget_primary(keys), strict=True))
    switches = []
    for table, group in keys_by_table.items():
        egress, fallback, selector = (_saved_dict(saved[key]) for key in group)
        if fallback.get("description") != f"VPN kill-switch fallback for {table}":
            fallback = {}
        if selector.get("rule_id") != f"vpn_ks_{table}" or not str(
            selector.get("description", "")
        ).startswith("VPN kill-switch policy rule for "):
            selector = {}
        if egress.get("description") != f"VPN egress via {egress.get('interface')}":
            egress = {}
        if egress or fallback or selector:
            switches.append((table, egress, fallback, selector))
    return switches


def _ipv4_network(value: Any) -> IPv4Network | None:
    try:
        return IPv4Network(
            "0.0.0.0/0" if value in ("all", None, "") else value, strict=False
        )
    except (TypeError, ValueError):
        return None


def _rule_network(row: dict, key: str) -> IPv4Network | None:
    value = row.get(key)
    bits = row.get(f"{key}len")
    if bits is not None:
        if (
            not isinstance(value, str)
            or not isinstance(bits, int)
            or not 0 <= bits <= 32
        ):
            return None
        value = f"{value}/{bits}"
    return _ipv4_network(value)


def _mark(value: Any, mask: Any = None) -> tuple[int, int] | None:
    if value is None:
        return (0, 0) if mask is None else None
    number, _, inline_mask = str(value).partition("/")
    try:
        mark = int(number, 16 if number.startswith("0x") else 10)
        raw_mask = str(mask) if mask is not None else inline_mask or "0xffffffff"
        bits = int(raw_mask, 16 if raw_mask.startswith("0x") else 10)
    except ValueError:
        return None
    if not (0 <= mark <= 0xFFFFFFFF and 0 <= bits <= 0xFFFFFFFF):
        return None
    return mark & bits, bits


def selector_matches(row: dict, selector: dict, table_id: int) -> bool:
    source = _ipv4_network(selector.get("source"))
    mark = _mark(selector.get("fwmark"))
    return (
        source is not None
        and mark is not None
        and not any(selector.get(key) for key in ("destination", "iif", "oif"))
        and row.keys() <= _SIMPLE_RULE_FIELDS
        and not row.get("flags")
        and str(row.get("action", "lookup")) in {"lookup", "to_tbl", "1"}
        and row.get("priority") == selector.get("priority")
        and str(row.get("table")) == str(table_id)
        and _rule_network(row, "src") == source
        and _rule_network(row, "dst") == _ipv4_network(None)
        and _mark(row.get("fwmark"), row.get("fwmask")) == mark
    )


def wireguard_state(interface: str | None, links: list[dict] | None) -> str | None:
    if not interface or links is None:
        return None
    for row in links:
        if row.get("ifname") == interface:
            if (row.get("linkinfo") or {}).get("info_kind") != "wireguard":
                return "other_kind"
            return (
                "wireguard_up" if "UP" in (row.get("flags") or ()) else "wireguard_down"
            )
    return "absent"


def route_type(row: dict) -> str:
    kind = str(row.get("type", "unicast"))
    return _NUMERIC_ROUTE_TYPES.get(kind, kind)


def is_ipv4_default(row: dict) -> bool:
    return row.get("dst") in _DEFAULT_V4


def has_prohibit_default(rows: list[dict], metric: int | None) -> bool:
    return any(
        is_ipv4_default(row)
        and route_type(row) == "prohibit"
        and row.get("metric") == metric
        for row in rows
    )


def plain_vpn_route(row: dict, interface: str | None) -> bool:
    return (
        bool(interface)
        and route_type(row) == "unicast"
        and row.get("dev") == interface
        and not any(key in row for key in ("nexthops", "nhid", "encap", "via"))
    )


def has_vpn_default(
    rows: list[dict], interface: str | None, metric: int | None, gateway: str | None
) -> bool:
    return any(
        is_ipv4_default(row)
        and plain_vpn_route(row, interface)
        and row.get("metric") == metric
        and row.get("gateway") == gateway
        and "linkdown" not in (row.get("flags") or ())
        for row in rows
    )
