import asyncio
import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, ip_address
from typing import Any, Literal

from ...network.routing.frr_manager import FrrProtocol, frr_routing_manager
from ...network.wan_sqm import WAN_SQM_IFB
from .assistant_models import RouteLookupSelectors
from .dispatcher import ExecutionResult
from .security_status import _read_openrc_service_state
from .status_sources import optional_read, read_command_json_rows


def _nexthop_paths(
    route: dict[str, Any], objects: dict[int, dict[str, Any]]
) -> tuple[list[dict[str, Any]], bool]:
    inline = route.get("nexthops")
    if isinstance(inline, list) and inline:
        paths = [hop for hop in inline if isinstance(hop, dict)]
        return paths, len(paths) != len(inline)
    if "nhid" not in route:
        return [route], False
    object_id = route["nhid"]
    hop = objects.get(object_id) if type(object_id) is int else None
    if hop is None:
        if route.get("dev") and ("gateway" in route or "via" in route):
            return [route], True
        return [], True
    if "group" not in hop:
        return [hop], False
    group = hop["group"]
    if not isinstance(group, list) or not group:
        return [], True
    members = []
    for member in group:
        member_id = member.get("id") if isinstance(member, dict) else None
        path = objects.get(member_id) if type(member_id) is int else None
        if path is not None and "group" not in path:
            members.append(path)
    return members, len(members) != len(group)


def _wan_paths_at_best_metric(
    routes: list[dict[str, Any]], interface: str, objects: dict[int, dict[str, Any]]
) -> tuple[int | None, list[dict[str, Any]], bool]:
    paths_by_metric: dict[int, list[dict[str, Any]]] = {}
    incomplete_metrics = []
    for route in routes:
        metric = route.get("metric", 0)
        if type(metric) is not int or metric < 0:
            incomplete_metrics.append(0)
            continue
        paths, incomplete = _nexthop_paths(route, objects)
        for path in paths:
            if "blackhole" in path or "fdb" in path:
                continue
            device = path.get("dev")
            if device == interface:
                paths_by_metric.setdefault(metric, []).append(path)
            elif not isinstance(device, str) or not device:
                incomplete = True
        if incomplete:
            incomplete_metrics.append(metric)
    best_metric = min(paths_by_metric, default=None)
    unresolved = any(
        best_metric is None or metric <= best_metric for metric in incomplete_metrics
    )
    best_paths = paths_by_metric[best_metric] if best_metric is not None else []
    return best_metric, best_paths, unresolved


async def read_wan_gateway_for_interface(
    interface: str, version: Literal[4, 6]
) -> dict[str, Any]:
    rows = await read_command_json_rows(
        ["ip", "-j", f"-{version}", "route", "show", "table", "main", "default"]
    )
    default_prefix = "0.0.0.0/0" if version == 4 else "::/0"
    candidates = [
        row
        for row in rows
        if row.get("type", "unicast") == "unicast"
        and row.get("dst") in ("default", default_prefix)
        and row.get("dev") in (interface, None)
        and (version == 4 or row.get("from") in (None, "::/0"))
    ]
    object_rows = None
    if any("nhid" in row and not row.get("nexthops") for row in candidates):
        object_rows = await optional_read(
            read_command_json_rows(["ip", "-j", "nexthop", "show"]), timeout=0.8
        )
    objects = {
        row["id"]: row for row in object_rows or [] if type(row.get("id")) is int
    }
    return {
        "wan_interface": interface,
        **_summarize_wan_paths(candidates, interface, objects),
    }


async def _read_wan_gateway(version: Literal[4, 6]) -> dict[str, Any]:
    from ...core.config import resolve_wan_interface_optional

    interface = await asyncio.to_thread(resolve_wan_interface_optional)
    if not interface:
        return {"wan_interface": None}
    observed = await read_wan_gateway_for_interface(interface, version)
    if await asyncio.to_thread(resolve_wan_interface_optional) != interface:
        raise ValueError("WAN interface changed during gateway observation")
    return observed


def _summarize_wan_paths(
    candidates: list[dict[str, Any]], interface: str, objects: dict[int, dict[str, Any]]
) -> dict[str, Any]:
    metric, paths, unresolved = _wan_paths_at_best_metric(
        candidates, interface, objects
    )
    gateways_v4: set[IPv4Address] = set()
    gateways_v6: set[IPv6Address] = set()
    direct = False
    for path in paths:
        gateway = _route_gateway_address(path)
        if isinstance(gateway, IPv4Address):
            gateways_v4.add(gateway)
        elif isinstance(gateway, IPv6Address):
            gateways_v6.add(gateway)
        elif any(key in path for key in ("gateway", "via", "encap", "nhid")):
            unresolved = True
        else:
            direct = True
    return {
        "route_present": True if paths else None if unresolved else False,
        "route_metric": metric,
        "ipv4_gateways": [str(gateway) for gateway in sorted(gateways_v4)],
        "ipv6_gateways": [str(gateway) for gateway in sorted(gateways_v6)],
        "direct_route": direct,
        "unresolved_next_hop": unresolved,
    }


async def wan_gateway_snapshot(
    language: str, *, version: Literal[4, 6] = 4
) -> ExecutionResult:
    observed = await optional_read(_read_wan_gateway(version), timeout=1.8)
    en = language == "en"
    family = f"IPv{version}"
    if observed is None:
        message = (
            f"The {family} WAN gateway reading is unavailable."
            if en
            else f"Odczyt bramy {family} na WAN jest niedostępny."
        )
    elif not observed["wan_interface"]:
        message = (
            "The router has no WAN interface."
            if en
            else "Router nie ma interfejsu WAN."
        )
    elif observed["route_present"] is None:
        interface = observed["wan_interface"]
        message = (
            f"The main table contains {family} defaults with unresolved next hops. The WAN route via {interface} could not be confirmed."
            if en
            else f"W głównej tablicy są trasy domyślne {family} z nieustalonymi następnymi skokami. Nie udało się potwierdzić trasy WAN przez {interface}."
        )
    elif not observed["route_present"]:
        interface = observed["wan_interface"]
        message = (
            f"The main table has no general {family} default route via {interface}."
            if en
            else f"W głównej tablicy brak ogólnej trasy domyślnej {family} przez {interface}."
        )
    else:
        interface = observed["wan_interface"]
        lines = [
            (
                f"{family} default route through WAN ({interface}) in the main table."
                if en
                else f"Trasa domyślna {family} przez WAN ({interface}) w głównej tablicy."
            )
        ]
        if observed["ipv4_gateways"]:
            gateways = ", ".join(observed["ipv4_gateways"][:4])
            lines.append(
                f"Gateway IPv4 — {gateways}." if en else f"Brama IPv4 — {gateways}."
            )
        if observed["ipv6_gateways"]:
            gateways = ", ".join(observed["ipv6_gateways"][:4])
            if version == 6:
                lines.append(
                    f"IPv6 gateway — {gateways}." if en else f"Brama IPv6 — {gateways}."
                )
            else:
                lines.append(
                    f"IPv6 next hop — {gateways}."
                    if en
                    else f"Następny skok IPv6 — {gateways}."
                )
        if observed["direct_route"]:
            lines.append(
                "A route uses the link directly."
                if en
                else "Widoczna jest trasa bez osobnej bramy."
            )
        if observed["unresolved_next_hop"]:
            lines.append(
                "Some next-hop details are unavailable. The result shows the best confirmed routes."
                if en
                else "Brakuje części danych o następnych skokach. Wynik pokazuje najlepsze potwierdzone trasy."
            )
        message = " ".join(lines)
    return ExecutionResult(
        action=f"get_wan_ipv{version}_gateway",
        success=observed is not None,
        message=message,
        speech_text=message,
        details=observed or {},
    )


async def policy_routing_snapshot(language: str) -> ExecutionResult:
    v4_rules, v6_rules, routes = await asyncio.gather(
        optional_read(
            read_command_json_rows(["ip", "-j", "-4", "rule", "show"]), timeout=0.9
        ),
        optional_read(
            read_command_json_rows(["ip", "-j", "-6", "rule", "show"]), timeout=0.9
        ),
        optional_read(
            read_command_json_rows(["ip", "-j", "-4", "route", "show", "table", "all"]),
            timeout=0.9,
        ),
    )
    en = language == "en"
    missing = "unavailable" if en else "brak odczytu"
    counts = {
        "ipv4_policy_rules": len(v4_rules) if v4_rules is not None else None,
        "ipv6_policy_rules": len(v6_rules) if v6_rules is not None else None,
        "ipv4_inline_multipath_routes": None,
        "ipv4_prohibit_defaults": None,
    }
    if routes is not None:
        counts["ipv4_inline_multipath_routes"] = sum(
            isinstance(route.get("nexthops"), list) and len(route["nexthops"]) > 1
            for route in routes
        )
        counts["ipv4_prohibit_defaults"] = sum(
            route.get("type") == "prohibit"
            and route.get("dst") in ("default", "0.0.0.0/0")
            for route in routes
        )
    names = (
        ("Reguły routingu IPv4", "IPv4 routing rules"),
        ("Reguły routingu IPv6", "IPv6 routing rules"),
        ("Trasy IPv4 z listą następnych skoków", "IPv4 routes with inline multipath"),
        ("Domyślne trasy IPv4 typu prohibit", "IPv4 prohibit default routes"),
    )
    message = " ".join(
        f"{name[en]} — {value if value is not None else missing}."
        for name, value in zip(names, counts.values(), strict=True)
    )
    return ExecutionResult(
        action="get_policy_routing_status",
        success=any(value is not None for value in counts.values()),
        message=message,
        speech_text=message,
        details=counts,
    )


_ROUTE_INTERFACE = re.compile(r"[A-Za-z0-9._-]{1,15}")
_ROUTE_TABLE = re.compile(r"[A-Za-z0-9._-]{1,64}")
_DESTINATION_ROUTE_TYPES = frozenset(
    {
        "unicast",
        "local",
        "broadcast",
        "multicast",
        "anycast",
        "blackhole",
        "prohibit",
        "unreachable",
        "throw",
    }
)
_NO_FORWARD_ROUTE_TYPES = frozenset({"blackhole", "prohibit", "unreachable", "throw"})


def _route_address(raw: Any) -> IPv4Address | IPv6Address | None:
    if not isinstance(raw, str) or "%" in raw:
        return None
    try:
        return ip_address(raw)
    except ValueError:
        return None


def _route_gateway_address(row: dict[str, Any]) -> IPv4Address | IPv6Address | None:
    via = row.get("via")
    return _route_address(row.get("gateway")) or (
        _route_address(via.get("host")) if isinstance(via, dict) else None
    )


def _destination_route_details(
    rows: list[dict[str, Any]] | None, destination: IPv4Address | IPv6Address
) -> dict[str, str] | None:
    if rows is None or len(rows) != 1:
        return None
    row = rows[0]
    if _route_address(row.get("dst")) != destination:
        return None
    route_type = row.get("type")
    if not isinstance(route_type, str) or route_type not in _DESTINATION_ROUTE_TYPES:
        return None

    details = {"destination": str(destination), "route_type": route_type}
    interface = row.get("dev")
    if isinstance(interface, str) and _ROUTE_INTERFACE.fullmatch(interface):
        details["egress_interface"] = interface
    elif route_type not in _NO_FORWARD_ROUTE_TYPES and route_type != "local":
        return None
    table = row.get("table")
    if isinstance(table, str) and _ROUTE_TABLE.fullmatch(table):
        details["routing_table"] = table
    gateway = _route_gateway_address(row)
    if gateway is not None:
        details["gateway"] = str(gateway)
    source = _route_address(row.get("prefsrc"))
    if source is not None and source.version == destination.version:
        details["source_address"] = str(source)
    return details


async def read_kernel_route(
    destination: IPv4Address | IPv6Address,
    *,
    ingress: tuple[IPv4Address | IPv6Address, str] | None = None,
    selectors: RouteLookupSelectors | None = None,
) -> dict[str, str] | None:
    command = [
        "ip",
        "-j",
        "-details",
        f"-{destination.version}",
        "route",
        "get",
        str(destination),
    ]
    if ingress is not None:
        source, interface = ingress
        if destination.version != source.version or not _ROUTE_INTERFACE.fullmatch(
            interface
        ):
            return None
        command.extend(["from", str(source), "iif", interface])
    if selectors is not None:
        for flag, value in (
            ("mark", selectors.mark),
            ("ipproto", selectors.protocol),
            ("sport", selectors.source_port),
            ("dport", selectors.destination_port),
        ):
            if value is not None:
                command.extend([flag, str(value)])
    rows = await optional_read(read_command_json_rows(command), timeout=0.9)
    if ingress is not None and (
        not rows
        or _route_address(rows[0].get("from")) != ingress[0]
        or rows[0].get("iif") != ingress[1]
    ):
        return None
    details = _destination_route_details(rows, destination)
    if details is None or rows is None:
        return None
    if selectors is not None and selectors.mark is not None and "mark" in rows[0]:
        mark = rows[0]["mark"]
        if type(mark) is not int or mark != selectors.mark:
            return None
    if ingress is not None:
        details.update(source_address=str(ingress[0]), ingress_interface=ingress[1])
    return details


def describe_kernel_route_fields(details: dict[str, str], language: str) -> str:
    return " ".join(
        f"{english if language == 'en' else polish} {details[key]}."
        for key, english, polish in (
            ("ingress_interface", "Input interface", "Interfejs wejściowy"),
            ("egress_interface", "Interface", "Interfejs wyjściowy"),
            ("gateway", "Gateway", "Brama"),
            ("routing_table", "Table", "Tablica"),
            ("source_address", "Source IP", "Adres źródłowy"),
        )
        if key in details
    )


async def destination_route_snapshot(
    language: str, target: str | None
) -> ExecutionResult:
    en = language == "en"
    destination = _route_address(target)
    details: dict[str, str] = {}
    if destination is None:
        message = (
            "Specify a single destination IPv4 or IPv6 address."
            if en
            else "Podaj jeden docelowy adres IPv4 lub IPv6."
        )
    else:
        details = await read_kernel_route(destination) or {}
        if details:
            route_type = details["route_type"]
            route = (
                f"Kernel route for traffic from the router to {destination}, type {route_type}."
                if en
                else f"Trasa jądra dla ruchu z routera do {destination}, typ {route_type}."
            )
            message = (
                f"{route} {describe_kernel_route_fields(details, language)}".rstrip()
            )
        else:
            message = (
                f"The kernel did not provide a usable route to {destination}."
                if en
                else f"Jądro nie zwróciło czytelnej trasy do {destination}."
            )
    return ExecutionResult(
        action="get_destination_route",
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


def _wan_queue(queues: list[dict[str, Any]]) -> str:
    roots = [row for row in queues if row.get("root") is True]
    if any(row.get("kind") in ("cake", "cake_mq") for row in roots):
        return "cake"
    htb_handles = {
        row["handle"].partition(":")[0]
        for row in roots
        if row.get("kind") == "htb" and isinstance(row.get("handle"), str)
    }
    if any(
        row.get("kind") == "fq_codel"
        and isinstance(row.get("parent"), str)
        and row["parent"].partition(":")[0] in htb_handles
        for row in queues
    ):
        return "htb_fq_codel"
    return "other"


@dataclass(frozen=True)
class _DownloadQueue:
    state: Literal["no_redirect", "ifb_unavailable", "no_cake", "cake"]
    rate_bps: int | None = None
    rate_mode: Literal["fixed", "autorate", "unlimited"] | None = None


def _matches_wan_sqm_redirect(row: dict[str, Any]) -> bool:
    if (
        row.get("kind") != "matchall"
        or row.get("protocol") != "all"
        or row.get("chain") != 0
    ):
        return False
    options = row.get("options")
    actions = options.get("actions") if isinstance(options, dict) else None
    return (
        isinstance(actions, list)
        and len(actions) == 1
        and isinstance(actions[0], dict)
        and actions[0].get("kind") == "mirred"
        and actions[0].get("mirred_action") == "redirect"
        and actions[0].get("direction") == "egress"
        and actions[0].get("to_dev") == WAN_SQM_IFB
    )


async def _download_queue(
    interface: str, queues: list[dict[str, Any]]
) -> _DownloadQueue:
    if not any(row.get("kind") in ("ingress", "clsact") for row in queues):
        return _DownloadQueue("no_redirect")
    filters = await read_command_json_rows(
        ["tc", "-j", "filter", "show", "dev", interface, "ingress"]
    )
    if not any(_matches_wan_sqm_redirect(row) for row in filters):
        return _DownloadQueue("no_redirect")
    links = await read_command_json_rows(["ip", "-j", "link", "show", "type", "ifb"])
    if not any(
        row.get("ifname") == WAN_SQM_IFB
        and isinstance(row.get("flags"), list)
        and "UP" in row["flags"]
        for row in links
    ):
        return _DownloadQueue("ifb_unavailable")
    ifb_queues = await read_command_json_rows(
        ["tc", "-j", "qdisc", "show", "dev", WAN_SQM_IFB]
    )
    for row in ifb_queues:
        if row.get("root") is not True or row.get("kind") not in ("cake", "cake_mq"):
            continue
        options = row.get("options")
        if not isinstance(options, dict) or type(options.get("ingress")) is not bool:
            raise ValueError("Missing CAKE ingress mode")
        if not options["ingress"]:
            continue
        bandwidth = options.get("bandwidth")
        rate = bandwidth * 8 if type(bandwidth) is int and bandwidth > 0 else None
        if options.get("autorate") == "autorate-ingress":
            return _DownloadQueue("cake", rate, "autorate")
        if bandwidth == "unlimited":
            return _DownloadQueue("cake", rate_mode="unlimited")
        return _DownloadQueue("cake", rate, "fixed" if rate is not None else None)
    return _DownloadQueue("no_cake")


async def _read_wan_queues() -> tuple[str | None, str | None, _DownloadQueue | None]:
    from ...core.config import resolve_wan_interface_optional

    interface = await optional_read(
        asyncio.to_thread(resolve_wan_interface_optional), timeout=0.3
    )
    if not interface:
        return None, None, None
    queues = await optional_read(
        read_command_json_rows(["tc", "-j", "qdisc", "show", "dev", interface]),
        timeout=0.9,
    )
    if queues is None:
        return interface, None, None
    download = await optional_read(_download_queue(interface, queues), timeout=1.2)
    return interface, _wan_queue(queues), download


def _download_queue_message(queue: _DownloadQueue | None, en: bool) -> str:
    message = {
        "no_redirect": (
            "Brak rozpoznanego przekierowania pobierania WAN do kolejki IFB.",
            "No recognized WAN download redirect to the IFB queue.",
        ),
        "ifb_unavailable": (
            "Przekierowanie pobierania istnieje, a interfejs IFB jest niedostępny.",
            "The download redirect exists and the IFB interface is unavailable.",
        ),
        "no_cake": (
            "Przekierowanie pobierania wskazuje IFB bez kolejki przychodzącej CAKE.",
            "The download redirect points to an IFB without an ingress CAKE queue.",
        ),
        "cake": (
            "Przekierowanie pobierania WAN prowadzi do kolejki przychodzącej CAKE.",
            "The WAN download redirect points to an ingress CAKE queue.",
        ),
        None: (
            "Odczyt kolejki pobierania WAN jest niedostępny.",
            "The WAN download queue reading is unavailable.",
        ),
    }[queue.state if queue else None][en]
    if queue is None:
        return message
    if queue.rate_mode == "autorate":
        return message + (
            " CAKE automatycznie dobiera limit."
            if not en
            else " CAKE adjusts the limit automatically."
        )
    if queue.rate_mode == "unlimited":
        return message + (
            " CAKE nie ma stałego limitu." if not en else " CAKE has no fixed limit."
        )
    if queue.rate_bps is not None:
        rate = f"{queue.rate_bps / 1000:g} kbit/s"
        return message + (
            f" Limit w jądrze wynosi {rate}." if not en else f" Kernel limit is {rate}."
        )
    return message


async def wan_sqm_snapshot(language: str) -> ExecutionResult:
    from ...network.wan_sqm import read_saved_config

    config, (interface, queue, download_queue) = await asyncio.gather(
        optional_read(read_saved_config(), timeout=0.8),
        _read_wan_queues(),
    )
    en = language == "en"
    enabled = config.enabled if config is not None else None
    setting = {
        True: (
            "SQM jest włączone w ustawieniach.",
            "SQM is enabled in the saved settings.",
        ),
        False: (
            "SQM jest wyłączone w ustawieniach.",
            "SQM is disabled in the saved settings.",
        ),
        None: (
            "Ustawienia SQM są niedostępne.",
            "The saved SQM settings are unavailable.",
        ),
    }[enabled][en]
    observed = {
        "cake": (
            "Na wyjściu WAN działa kolejka CAKE.",
            "A CAKE root queue is present on WAN.",
        ),
        "htb_fq_codel": (
            "Na WAN widać HTB i FQ-CoDel.",
            "HTB and FQ-CoDel queues are present on WAN.",
        ),
        "other": (
            "Na WAN brak kolejki CAKE lub zestawu HTB i FQ-CoDel.",
            "WAN has no CAKE root queue or HTB with FQ-CoDel.",
        ),
        None: (
            "Odczyt kolejki WAN jest niedostępny.",
            "The WAN queue reading is unavailable.",
        ),
    }[queue][en]
    if config is not None and enabled:
        download = (
            f"{config.download_kbps} kbit/s"
            if config.download_kbps
            else ("disabled" if en else "wyłączone")
        )
        setting += (
            f" Saved limits on {config.interface} — upload {config.upload_kbps} kbit/s, download {download}."
            if en
            else f" Zapisane limity na {config.interface} — wysyłanie {config.upload_kbps} kbit/s, pobieranie {download}."
        )
    message = f"{setting} {observed} {_download_queue_message(download_queue, en)}"
    return ExecutionResult(
        action="get_wan_sqm_status",
        success=config is not None or queue is not None,
        message=message,
        speech_text=message,
        details={
            "configured_enabled": enabled,
            "configured_interface": config.interface if enabled and config else None,
            "configured_upload_kbps": (
                config.upload_kbps if enabled and config else None
            ),
            "configured_download_kbps": (
                config.download_kbps if enabled and config else None
            ),
            "wan_interface": interface,
            "observed_wan_queue": queue,
            "observed_download_queue": download_queue.state if download_queue else None,
            "observed_download_base_rate_bps": (
                download_queue.rate_bps if download_queue else None
            ),
            "observed_download_rate_mode": (
                download_queue.rate_mode if download_queue else None
            ),
        },
    )


async def frr_snapshot(language: str) -> ExecutionResult:
    from ...network.routing.frr_manager import read_saved_config

    config, installed = await asyncio.gather(
        optional_read(read_saved_config(), timeout=0.8),
        optional_read(asyncio.to_thread(frr_routing_manager.is_installed), timeout=0.3),
    )
    state = await _read_openrc_service_state("frr") if installed else None
    en = language == "en"
    enabled = config.enabled if config is not None else None
    protocols: list[str] | None = None
    if config is not None:
        protocols = []
        if config.enabled and config.bgp_enabled:
            protocols.append("BGP")
        if config.enabled and config.ospf_enabled:
            protocols.append("OSPF")
    lines = [
        {
            True: (
                "FRR jest włączone w ustawieniach.",
                "FRR is enabled in the saved settings.",
            ),
            False: (
                "FRR jest wyłączone w ustawieniach.",
                "FRR is disabled in the saved settings.",
            ),
            None: (
                "Ustawienia FRR są niedostępne.",
                "The saved FRR settings are unavailable.",
            ),
        }[enabled][en]
    ]
    if protocols:
        listed = ", ".join(protocols)
        lines.append(
            f"Configured protocols — {listed}."
            if en
            else f"Skonfigurowane protokoły — {listed}."
        )
    if installed is False:
        lines.append(
            "The FRR management CLI is unavailable."
            if en
            else "Brak narzędzia vtysh do obsługi FRR."
        )
    else:
        labels = {
            "running": (
                "Usługa FRR działa według OpenRC.",
                "OpenRC reports FRR running.",
            ),
            "stopped": (
                "Usługa FRR jest zatrzymana według OpenRC.",
                "OpenRC reports FRR stopped.",
            ),
        }
        lines.append(
            labels.get(
                state or "",
                (
                    "Stan usługi FRR jest niedostępny.",
                    "The FRR service state is unavailable.",
                ),
            )[en]
        )
    message = " ".join(lines)
    return ExecutionResult(
        action="get_frr_status",
        success=config is not None or installed is not None,
        message=message,
        speech_text=message,
        details={
            "configured_enabled": enabled,
            "configured_protocols": protocols,
            "installed": installed,
            "openrc_state": state,
        },
    )


_FRR_PROTOCOLS: tuple[FrrProtocol, ...] = ("bgp", "ospf", "bfd")

_FRR_STATIC_ROUTE_PROTOCOL = "196"
_KERNEL_BLACKHOLE_ROUTE_TYPE = "6"
_MAIN_ROUTE_TABLE = 254


async def _kernel_blackhole_tables(
    prefix: IPv4Network,
) -> tuple[list[int], list[int]]:
    rows = await read_command_json_rows(
        [
            "ip",
            "-j",
            "-details",
            "-N",
            "-4",
            "route",
            "show",
            "table",
            "all",
            "exact",
            str(prefix),
            "type",
            "blackhole",
        ]
    )
    tables: set[int] = set()
    frr_tables: set[int] = set()
    for row in rows:
        destination = row.get("dst")
        route_type = row.get("type")
        table = row.get("table")
        protocol = row.get("protocol")
        if (
            not isinstance(destination, str)
            or IPv4Network(destination) != prefix
            or route_type != _KERNEL_BLACKHOLE_ROUTE_TYPE
            or not isinstance(table, str)
            or not table.isascii()
            or not table.isdecimal()
            or not isinstance(protocol, str)
        ):
            raise ValueError("Unexpected kernel blackhole route")
        number = int(table)
        tables.add(number)
        if protocol == _FRR_STATIC_ROUTE_PROTOCOL:
            frr_tables.add(number)
    return sorted(tables), sorted(frr_tables)


async def frr_blackhole_snapshot(language: str, target: str | None) -> ExecutionResult:
    from ...network.routing.frr_manager import read_saved_config

    en = language == "en"
    operation = "get_frr_blackhole"
    try:
        if target is None or not re.fullmatch(r"[0-9.]+/[0-9]{1,2}", target):
            raise ValueError("Expected CIDR")
        prefix = IPv4Network(target, strict=False)
        if prefix.prefixlen < 24:
            raise ValueError("Invalid FRR blackhole prefix length")
    except ValueError:
        message = (
            "Specify an IPv4 prefix from /24 to /32."
            if en
            else "Podaj prefiks IPv4 od /24 do /32."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    saved, kernel = await asyncio.gather(
        optional_read(read_saved_config(), timeout=0.8),
        optional_read(_kernel_blackhole_tables(prefix), timeout=0.9),
    )
    configured = (
        any(
            IPv4Network(value, strict=False) == prefix
            for value in saved.bgp_blackhole_prefixes
        )
        if saved is not None
        else None
    )
    tables, frr_tables = kernel if kernel is not None else (None, None)
    main_installed = _MAIN_ROUTE_TABLE in frr_tables if frr_tables is not None else None
    saved_message = {
        True: (
            "Prefiks jest zapisany jako blackhole FRR.",
            "The prefix is saved as an FRR blackhole.",
        ),
        False: (
            "Prefiksu brak na zapisanej liście blackhole FRR.",
            "The prefix is absent from the saved FRR blackhole list.",
        ),
        None: (
            "Zapisane ustawienia FRR są niedostępne.",
            "Saved FRR settings are unavailable.",
        ),
    }[configured][en]
    if main_installed:
        kernel_message = (
            "The main kernel routing table contains a matching blackhole tagged with the FRR static route protocol."
            if en
            else "Główna tablica tras jądra zawiera zgodną trasę blackhole z oznaczeniem protokołu statycznych tras FRR."
        )
    elif tables:
        kernel_message = (
            "An exact blackhole exists, with no matching FRR static blackhole in the main routing table."
            if en
            else "Znaleziono zgodną trasę blackhole. W głównej tablicy brak takiego wpisu z oznaczeniem protokołu statycznych tras FRR."
        )
    elif kernel is not None:
        kernel_message = (
            "The kernel routing tables contain no exact blackhole for the prefix."
            if en
            else "W tablicach tras jądra brak trasy blackhole dla dokładnie tego prefiksu."
        )
    else:
        kernel_message = (
            "The kernel route reading is unavailable."
            if en
            else "Odczyt tras jądra jest niedostępny."
        )
    message = f"{prefix}. {saved_message} {kernel_message}"
    return ExecutionResult(
        action=operation,
        success=saved is not None or kernel is not None,
        target=str(prefix),
        message=message,
        speech_text=message,
        details={
            "prefix": str(prefix),
            "configured": configured,
            "frr_enabled": saved.enabled if saved is not None else None,
            "kernel_tables": tables,
            "frr_static_tables": frr_tables,
            "frr_static_in_main": main_installed,
        },
    )


_FRR_READY_STATE = {"bgp": "established", "ospf": "full", "bfd": "up"}
_FRR_STATE_FIELD = {"bgp": "state", "ospf": "nbrState", "bfd": "status"}
_FRR_LABEL = {"bgp": "BGP IPv4 unicast", "ospf": "OSPFv2", "bfd": "BFD"}
_BGP_STATES = frozenset(
    {
        "Idle",
        "Idle (Admin)",
        "Idle (PfxCt)",
        "Connect",
        "Active",
        "OpenSent",
        "OpenConfirm",
        "Established",
        "Clearing",
        "Deleted",
    }
)


def _bgp_ipv4_peers(payload: Any) -> dict[str, Any] | None:
    if not isinstance(payload, dict):
        return None
    family = payload.get("ipv4Unicast", payload)
    peers = family.get("peers") if isinstance(family, dict) else None
    return peers if isinstance(peers, dict) else None


def _ospf_neighbors(payload: Any) -> dict[str, list[Any]] | None:
    neighbors = payload.get("neighbors") if isinstance(payload, dict) else None
    if not isinstance(neighbors, dict) or any(
        not isinstance(rows, list) for rows in neighbors.values()
    ):
        return None
    return neighbors


def _frr_peer_counts(protocol: FrrProtocol, payload: Any) -> dict[str, int] | None:
    if protocol == "bgp":
        peers = _bgp_ipv4_peers(payload)
        rows = list(peers.values()) if peers is not None else None
    elif protocol == "ospf":
        neighbors = _ospf_neighbors(payload)
        rows = (
            [row for entries in neighbors.values() for row in entries]
            if neighbors is not None
            else None
        )
    else:
        rows = payload if protocol == "bfd" and isinstance(payload, list) else None
    if rows is None:
        return None
    ready = 0
    for row in rows:
        state = row.get(_FRR_STATE_FIELD[protocol]) if isinstance(row, dict) else None
        if not isinstance(state, str) or not state.strip():
            return None
        ready += state.partition("/")[0].strip().lower() == _FRR_READY_STATE[protocol]
    return {"observed": len(rows), _FRR_READY_STATE[protocol]: ready}


async def _observe_bgp_peer(address: str) -> dict[str, Any]:
    installed = await optional_read(
        asyncio.to_thread(frr_routing_manager.is_installed), timeout=0.3
    )
    if installed is not True:
        return {
            "observation": "cli_unavailable" if installed is False else "unavailable"
        }
    peers = _bgp_ipv4_peers(await frr_routing_manager.read_protocol_status("bgp"))
    if peers is None:
        return {"observation": "unavailable"}
    if address not in peers:
        return {"observation": "not_observed"}
    row = peers[address]
    if not isinstance(row, dict):
        return {"observation": "unavailable"}
    state = row.get("state")
    observation: dict[str, Any] = {
        "observation": "observed",
        "session_state": (
            state if isinstance(state, str) and state in _BGP_STATES else None
        ),
    }
    if row.get("peerState") == "Policy" or any(
        row.get(key) == "(Policy)" for key in ("pfxRcd", "pfxSnt")
    ):
        observation["missing_required_policy"] = True
    for raw, field in (("pfxRcd", "received_prefixes"), ("pfxSnt", "sent_prefixes")):
        value = row.get(raw)
        if type(value) is int and value >= 0:
            observation[field] = value
    return observation


def _bgp_peer_message(
    address: str,
    configured: bool | None,
    configured_enabled: bool | None,
    observed: dict[str, Any],
    language: str,
) -> str:
    en = language == "en"
    lines = [f"BGP IPv4 unicast, {address}."]
    if configured is not None:
        if configured:
            lines.append(
                "The peer is in the saved BGP configuration."
                if en
                else "Sąsiad jest w zapisanej konfiguracji BGP."
            )
        else:
            lines.append(
                "The saved BGP configuration has no entry for this address."
                if en
                else "W zapisanej konfiguracji BGP nie ma wpisu dla tego adresu."
            )
        if configured_enabled is False:
            lines.append(
                "BGP is disabled in the settings."
                if en
                else "BGP jest wyłączony w ustawieniach."
            )
    else:
        lines.append(
            "The saved BGP configuration is unavailable."
            if en
            else "Zapisana konfiguracja BGP jest niedostępna."
        )

    status = observed["observation"]
    state = observed.get("session_state")
    if state:
        lines.append(
            f"FRR reports the {state} state." if en else f"FRR podaje stan {state}."
        )
    elif status == "not_observed":
        lines.append(
            "The BGP IPv4 unicast summary has no row for this address."
            if en
            else "Podsumowanie BGP IPv4 unicast nie zawiera wpisu dla tego adresu."
        )
    elif status == "cli_unavailable":
        lines.append(
            "The FRR management CLI is unavailable."
            if en
            else "Brak narzędzia vtysh do obsługi FRR."
        )
    else:
        lines.append(
            "The peer's live state is unavailable."
            if en
            else "Bieżący stan sąsiada jest niedostępny."
        )
    if observed.get("missing_required_policy"):
        lines.append(
            "FRR indicates a missing required route policy."
            if en
            else "FRR sygnalizuje brak wymaganej polityki tras."
        )
    for field, english, polish in (
        (
            "received_prefixes",
            "FRR reports received prefixes",
            "FRR podaje liczbę odebranych prefiksów",
        ),
        (
            "sent_prefixes",
            "FRR reports advertised prefixes",
            "FRR podaje liczbę rozgłoszonych prefiksów",
        ),
    ):
        if field in observed:
            lines.append(f"{english if en else polish} {observed[field]}.")
    return " ".join(lines)


async def bgp_peer_snapshot(language: str, target: str | None) -> ExecutionResult:
    from ...network.routing.frr_manager import read_saved_config

    en = language == "en"
    operation = "get_bgp_peer_status"
    try:
        address = str(IPv4Address(target or ""))
    except ValueError:
        message = (
            "Specify the BGP peer's IPv4 address."
            if en
            else "Podaj adres IPv4 sąsiada BGP."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    saved, observed = await asyncio.gather(
        optional_read(read_saved_config(), timeout=0.8), _observe_bgp_peer(address)
    )
    configured = (
        any(peer.peer_ip == address for peer in saved.bgp_neighbors)
        if saved is not None
        else None
    )
    configured_enabled = (
        bool(saved.enabled and saved.bgp_enabled) if saved is not None else None
    )
    message = _bgp_peer_message(
        address, configured, configured_enabled, observed, language
    )
    return ExecutionResult(
        action=operation,
        success=saved is not None
        or observed["observation"] in {"observed", "not_observed"},
        message=message,
        speech_text=message,
        details={
            "peer": address,
            "configured_peer": configured,
            "configured_enabled": configured_enabled,
            **observed,
        },
    )


_OSPF_STATES = (
    "Down",
    "Attempt",
    "Init",
    "2-Way",
    "ExStart",
    "Exchange",
    "Loading",
    "Full",
)
_BFD_STATES = ("Shutdown", "Down", "Init", "Up")
_OSPF_STATE_NAMES = {state.lower(): state for state in _OSPF_STATES}
_BFD_STATE_NAMES = {state.lower(): state for state in _BFD_STATES}


def _named_ospf_states(payload: Any, router_id: str) -> list[str | None] | None:
    neighbors = _ospf_neighbors(payload)
    if neighbors is None:
        return None
    states = []
    for row in neighbors.get(router_id, []):
        state = row.get("nbrState") if isinstance(row, dict) else None
        key = state.partition("/")[0].strip().lower() if isinstance(state, str) else ""
        states.append(_OSPF_STATE_NAMES.get(key))
    return states


def _named_bfd_states(
    payload: Any, address: IPv4Address | IPv6Address
) -> list[str | None] | None:
    if not isinstance(payload, list):
        return None
    states = []
    for row in payload:
        peer = row.get("peer") if isinstance(row, dict) else None
        if not isinstance(peer, str):
            return None
        try:
            peer_address = ip_address(peer)
        except ValueError:
            return None
        if peer_address == address:
            state = row.get("status")
            states.append(
                _BFD_STATE_NAMES.get(state) if isinstance(state, str) else None
            )
    return states


async def ospf_or_bfd_peer_snapshot(
    language: str, target: str | None, *, ospf: bool
) -> ExecutionResult:
    protocol: FrrProtocol = "ospf" if ospf else "bfd"
    operation = f"get_{protocol}_peer_status"
    label = _FRR_LABEL[protocol]
    en = language == "en"
    try:
        raw = target or ""
        if "%" in raw:
            raise ValueError
        address = IPv4Address(raw) if ospf else ip_address(raw)
    except ValueError:
        if ospf:
            message = (
                "Specify the OSPFv2 neighbor's router ID."
                if en
                else "Podaj identyfikator routera sąsiada OSPFv2."
            )
        else:
            message = (
                "Specify the BFD peer's IP address."
                if en
                else "Podaj adres IP sąsiada BFD."
            )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    installed = await optional_read(
        asyncio.to_thread(frr_routing_manager.is_installed), timeout=0.3
    )
    states = None
    if installed is True:
        payload = await frr_routing_manager.read_protocol_status(protocol)
        states = (
            _named_ospf_states(payload, str(address))
            if ospf
            else _named_bfd_states(payload, address)
        )
    if states:
        observation = "observed"
        unknown = "unknown" if en else "nieznany"
        rendered = ", ".join(state or unknown for state in states)
        message = (
            f"States reported by FRR: {rendered}."
            if en
            else f"Stany zgłoszone przez FRR: {rendered}."
        )
    elif states is not None:
        observation = "not_observed"
        message = (
            "The FRR summary has no matching entry."
            if en
            else "W podsumowaniu FRR nie ma pasującego wpisu."
        )
    elif installed is False:
        observation = "cli_unavailable"
        message = (
            "The FRR management CLI is unavailable."
            if en
            else "Brak narzędzia vtysh do obsługi FRR."
        )
    else:
        observation = "unavailable"
        message = (
            "The live FRR status is unavailable."
            if en
            else "Bieżący stan FRR jest niedostępny."
        )
    if ospf:
        label += " router ID" if en else ", identyfikator routera"
    message = f"{label} {address}. {message}"
    return ExecutionResult(
        action=operation,
        success=states is not None,
        message=message,
        speech_text=message,
        details={"peer": str(address), "observation": observation, "states": states},
    )


async def frr_peers_snapshot(
    language: str, target: str | None = None
) -> ExecutionResult:
    protocols = tuple(p for p in _FRR_PROTOCOLS if target is None or p == target)
    en = language == "en"
    installed = await optional_read(
        asyncio.to_thread(frr_routing_manager.is_installed), timeout=0.3
    )
    readings = {}
    if installed and protocols:
        payloads = await asyncio.gather(
            *(frr_routing_manager.read_protocol_status(p) for p in protocols)
        )
        readings = {
            p: _frr_peer_counts(p, payload)
            for p, payload in zip(protocols, payloads, strict=True)
        }

    labels = {
        "bgp": ("sesje w stanie Established", "sessions in Established state"),
        "ospf": ("sąsiedztwa w stanie Full", "adjacencies in Full state"),
        "bfd": ("sesje w stanie Up", "sessions in Up state"),
    }
    if installed is False:
        message = (
            "The FRR management CLI is unavailable."
            if en
            else "Brak narzędzia vtysh do obsługi FRR."
        )
    else:
        lines = []
        for protocol in protocols:
            name = _FRR_LABEL[protocol]
            counts = readings.get(protocol)
            if counts is None:
                lines.append(
                    f"{name} status is unavailable."
                    if en
                    else f"Stan {name} jest niedostępny."
                )
                continue
            ready = counts[_FRR_READY_STATE[protocol]]
            total = counts["observed"]
            lines.append(f"{name}: {labels[protocol][en]} {ready}/{total}.")
        message = " ".join(lines) or (
            "Choose BGP, OSPF or BFD." if en else "Wybierz BGP, OSPF lub BFD."
        )
    return ExecutionResult(
        action="get_frr_peers",
        success=any(counts is not None for counts in readings.values()),
        message=message,
        speech_text=message,
        details={"installed": installed, "protocols": readings},
    )
