import asyncio

from .connectivity_status import topology_snapshot
from .dispatcher import ExecutionResult, wan_connection_snapshot
from .security_status import firewall_backend_snapshot
from .status_sources import optional_read

_SUMMARY_READ_TIMEOUT = 1.6
_OPERATION = "get_router_configuration"

_MODES = {
    "dhcp": ("DHCP", "DHCP"),
    "pppoe": ("PPPoE", "PPPoE"),
    "static": ("statyczny IPv4", "static IPv4"),
}
_DNS = {
    "plain": ("nieszyfrowany", "unencrypted"),
    "dot": ("DoT", "DoT"),
    "doq": ("DoQ", "DoQ"),
}
_DNSSEC = {
    "strict": ("ścisły", "strict"),
    "permissive": ("permisywny", "permissive"),
    "off": ("wyłączony", "off"),
}
_TOPOLOGY = {"flat": ("sieć płaska", "flat"), "vlan": ("sieć z VLAN", "VLAN")}
_WIFI = {
    "started": ("uruchomione", "running"),
    "stopped": ("zatrzymane", "stopped"),
    "starting": ("uruchamia się", "starting"),
    "stopping": ("zatrzymuje się", "stopping"),
    "crashed": ("awaria usługi", "service crashed"),
}
_FIREWALL_ENGINES = {"nftables", "iptables"}


async def _saved_dns() -> tuple[str | None, str | None]:
    from ...core.database import db
    from ...network.dns_filter.dns_protocol_manager import DNSProtocolManager
    from ...network.dns_filter.dns_protocol_models import DNSProtocolSettings

    data = await db.redis_backend.get(DNSProtocolManager.REDIS_KEY)
    if not isinstance(data, dict) or not data:
        return None, None
    settings = DNSProtocolSettings.model_validate(data)
    upstream = settings.upstream_protocol.value if "upstream_protocol" in data else None
    dnssec = None
    if "dnssec_enabled" in data:
        if not settings.dnssec_enabled:
            dnssec = "off"
        elif "dnssec_mode" in data:
            dnssec = settings.dnssec_mode.value
    return upstream, dnssec


def _label(value, labels: dict, english: bool, missing: str) -> str:
    pair = labels.get(value)
    return pair[english] if pair is not None else missing


def _details(result: ExecutionResult | None) -> dict:
    return result.details if result is not None else {}


def _firewall_engine(value) -> str | None:
    return value if isinstance(value, str) and value in _FIREWALL_ENGINES else None


async def _wifi_service() -> str | None:
    from ...network.wireless.wifi_config import wifi_config_manager

    state = await wifi_config_manager.hostapd_rc_status(timeout=1.2)
    return state if state in _WIFI else None


async def router_configuration_snapshot(language: str) -> ExecutionResult:
    wan_read, topology_read, wifi_state, firewall_read, dns_read = await asyncio.gather(
        optional_read(wan_connection_snapshot(language), timeout=_SUMMARY_READ_TIMEOUT),
        optional_read(topology_snapshot(language), timeout=_SUMMARY_READ_TIMEOUT),
        optional_read(_wifi_service(), timeout=_SUMMARY_READ_TIMEOUT),
        optional_read(
            firewall_backend_snapshot(language), timeout=_SUMMARY_READ_TIMEOUT
        ),
        optional_read(_saved_dns(), timeout=_SUMMARY_READ_TIMEOUT),
    )
    wan, topology, firewall = map(_details, (wan_read, topology_read, firewall_read))
    upstream, dnssec = dns_read or (None, None)
    mode = wan.get("configured_mode")
    vlan = wan.get("configured_vlan_id")
    zones = topology.get("zone_configuration")
    configured_zones = len(zones) if isinstance(zones, list) else None
    configured_engine = _firewall_engine(firewall.get("configured_backend"))
    selected_engine = _firewall_engine(firewall.get("recorded_backend"))
    network_mode = topology.get("reported_mode")
    carrier = wan.get("carrier")
    ipv4 = wan.get("ipv4_assigned")

    en = language == "en"
    missing = "unavailable" if en else "brak danych"
    wan_text = _label(mode, _MODES, en, missing)
    if type(vlan) is int:
        wan_text += f", VLAN {vlan}"
    zone_text = str(configured_zones) if configured_zones is not None else missing
    dns_text = _label(upstream, _DNS, en, missing)
    dnssec_text = _label(dnssec, _DNSSEC, en, missing)
    saved_engine_text = configured_engine or missing
    topology_text = _label(network_mode, _TOPOLOGY, en, missing)
    wifi_text = _label(wifi_state, _WIFI, en, missing)
    selected_engine_text = selected_engine or missing
    link_text = _label(
        carrier,
        {True: ("jest sygnał", "link detected"), False: ("brak sygnału", "no link")},
        en,
        missing,
    )
    ipv4_text = _label(
        ipv4,
        {True: ("przypisany", "assigned"), False: ("nieprzypisany", "unassigned")},
        en,
        missing,
    )
    if en:
        lines = [
            f"Settings — WAN {wan_text}, configured zones {zone_text}, upstream DNS {dns_text}, "
            f"DNSSEC {dnssec_text}, firewall {saved_engine_text}.",
            f"Router observations — WAN {link_text}, WAN IPv4 {ipv4_text}, network mode {topology_text}, "
            f"Wi-Fi service (hostapd) {wifi_text}, firewall service selected {selected_engine_text}.",
        ]
    else:
        lines = [
            f"Ustawienia — WAN {wan_text}, liczba skonfigurowanych stref {zone_text}, nadrzędny DNS {dns_text}, "
            f"DNSSEC {dnssec_text}, zapora {saved_engine_text}.",
            f"Odczyty z routera — WAN {link_text}, IPv4 WAN {ipv4_text}, tryb sieci {topology_text}, "
            f"usługa Wi-Fi (hostapd) {wifi_text}, silnik wybrany przez usługę zapory {selected_engine_text}.",
        ]
    settings = {
        "wan_mode": mode,
        "wan_vlan": vlan,
        "configured_zone_count": configured_zones,
        "dns_upstream": upstream,
        "dnssec": dnssec,
        "firewall_engine": configured_engine,
    }
    observed = {
        "wan_carrier": carrier,
        "wan_ipv4_assigned": ipv4,
        "reported_network_mode": network_mode,
        "wifi_service": wifi_state,
        "firewall_selected_engine": selected_engine,
    }
    message = "\n".join(lines)
    return ExecutionResult(
        action=_OPERATION,
        success=any(
            value is not None for value in (*settings.values(), *observed.values())
        ),
        message=message,
        speech_text=message,
        details={"settings": settings, "observed": observed},
    )
