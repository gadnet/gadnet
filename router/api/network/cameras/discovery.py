from __future__ import annotations

import asyncio
import socket
import time
import uuid
from dataclasses import dataclass, field

try:
    import defusedxml.ElementTree as ET  # noqa: N817
except ImportError:
    import xml.etree.ElementTree as ET  # noqa: N817  # nosec B405

from ...infrastructure.logging.logger_factory import get_module_logger
from ..netifaces_compat import AF_INET, ifaddresses
from .addressing import url_is_on_host
from .firewall_extension import WS_DISCOVERY_GROUP_V4, WS_DISCOVERY_PORT
from .models import DiscoveredCamera

_logger = get_module_logger(__name__)

_NS = {
    "s": "http://www.w3.org/2003/05/soap-envelope",
    "a": "http://schemas.xmlsoap.org/ws/2004/08/addressing",
    "d": "http://schemas.xmlsoap.org/ws/2005/04/discovery",
}

_CONFIDENCE = {
    "ws_discovery": 0.95,
    "dhcp_fingerprint": 0.85,
    "device_identity": 0.60,
    "nmap_port": 0.70,
    "mdns": 0.60,
    "oui": 0.50,
}

CAMERA_EVIDENCE_PORTS = (554, 8554, 3702)


def _probe_envelope() -> bytes:
    message_id = uuid.uuid4()
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"'
        ' xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"'
        ' xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"'
        ' xmlns:dn="http://www.onvif.org/ver10/network/wsdl"'
        ' xmlns:tds="http://www.onvif.org/ver10/device/wsdl">'
        "<e:Header>"
        f"<w:MessageID>uuid:{message_id}</w:MessageID>"
        '<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
        '<w:Action e:mustUnderstand="true">'
        "http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe"
        "</w:Action>"
        "</e:Header>"
        "<e:Body><d:Probe>"
        "<d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>"
        "</d:Probe></e:Body>"
        "</e:Envelope>"
    ).encode()


@dataclass(slots=True)
class WsDiscoveryMatch:

    source_ip: str
    xaddrs: list[str] = field(default_factory=list)
    scopes: list[str] = field(default_factory=list)
    types: str = ""

    @property
    def name(self) -> str:
        return self._scope_value("name")

    @property
    def hardware(self) -> str:
        return self._scope_value("hardware")

    def _scope_value(self, key: str) -> str:
        prefix = f"onvif://www.onvif.org/{key}/"
        for scope in self.scopes:
            if scope.startswith(prefix):
                return scope[len(prefix) :].replace("%20", " ").strip()
        return ""

    @property
    def is_video_transmitter(self) -> bool:
        return "NetworkVideoTransmitter" in self.types


def _parse_probe_match(payload: bytes, source_ip: str) -> WsDiscoveryMatch | None:
    try:
        root = ET.fromstring(payload.decode("utf-8", errors="replace"))  # nosec B314
    except ET.ParseError:
        return None

    match_el = root.find(".//d:ProbeMatch", _NS)
    if match_el is None:
        return None

    xaddrs_el = match_el.find("d:XAddrs", _NS)
    scopes_el = match_el.find("d:Scopes", _NS)
    types_el = match_el.find("d:Types", _NS)

    return WsDiscoveryMatch(
        source_ip=source_ip,
        xaddrs=(xaddrs_el.text or "").split() if xaddrs_el is not None else [],
        scopes=(scopes_el.text or "").split() if scopes_el is not None else [],
        types=(types_el.text or "") if types_el is not None else "",
    )


def _probe_blocking(source_ip: str | None, timeout: float) -> list[WsDiscoveryMatch]:
    matches: list[WsDiscoveryMatch] = []
    seen: set[str] = set()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        if source_ip:
            sock.setsockopt(
                socket.IPPROTO_IP,
                socket.IP_MULTICAST_IF,
                socket.inet_aton(source_ip),
            )
            sock.bind((source_ip, 0))
        else:
            sock.bind(("", 0))

        sock.sendto(_probe_envelope(), (WS_DISCOVERY_GROUP_V4, int(WS_DISCOVERY_PORT)))

        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                payload, addr = sock.recvfrom(65535)
            except TimeoutError:
                break
            except OSError as exc:
                _logger.debug(f"WS-Discovery recv stopped: {exc!r}")
                break

            peer_ip = addr[0]
            if peer_ip in seen:
                continue
            parsed = _parse_probe_match(payload, peer_ip)
            if parsed is not None:
                seen.add(peer_ip)
                matches.append(parsed)
    except OSError as exc:
        _logger.debug(f"WS-Discovery probe on {source_ip or 'default'}: {exc!r}")
    finally:
        sock.close()

    return matches


def bridge_source_ips(bridge_names: list[str]) -> list[str]:
    out: list[str] = []
    for name in bridge_names:
        try:
            addrs = ifaddresses(name).get(AF_INET, [])
        except (ValueError, KeyError, OSError):
            continue
        for entry in addrs:
            addr = entry.get("addr")
            if addr and addr not in out:
                out.append(addr)
    return out


async def probe_ws_discovery(
    *,
    bridge_names: list[str],
    timeout: float,
) -> list[WsDiscoveryMatch]:
    source_ips = bridge_source_ips(bridge_names)
    targets: list[str | None] = list(source_ips) if source_ips else [None]

    results = await asyncio.gather(
        *(asyncio.to_thread(_probe_blocking, ip, timeout) for ip in targets),
        return_exceptions=True,
    )

    merged: dict[str, WsDiscoveryMatch] = {}
    for result in results:
        if isinstance(result, BaseException):
            _logger.debug(f"WS-Discovery branch failed: {result!r}")
            continue
        for match in result:
            merged.setdefault(match.source_ip, match)
    return list(merged.values())


def merge_camera_evidence(
    *,
    assignments: list,
    ws_matches: list[WsDiscoveryMatch],
    device_types: dict[str, str] | None = None,
    device_vendors: dict[str, str] | None = None,
    device_type_sources: dict[str, str] | None = None,
    nmap_ports: dict[str, list[int]] | None = None,
    mdns_ips: set[str] | None = None,
) -> list[DiscoveredCamera]:
    device_types = device_types or {}
    device_vendors = device_vendors or {}
    device_type_sources = device_type_sources or {}
    nmap_ports = nmap_ports or {}
    mdns_ips = mdns_ips or set()

    by_ip = {m.source_ip: m for m in ws_matches}
    out: dict[str, DiscoveredCamera] = {}

    for a in assignments:
        mac = getattr(a, "device_mac", None)
        if not mac:
            continue
        mac = mac.lower()
        ip = getattr(a, "current_ip", None) or getattr(a, "ip_address", None)

        cam = DiscoveredCamera(
            mac=mac,
            ip=ip,
            name=getattr(a, "device_name", "") or "",
            vendor=device_vendors.get(mac, ""),
        )

        match = by_ip.get(ip) if ip else None
        if match is not None and match.is_video_transmitter:
            cam.add_evidence("ws_discovery")
            if match.xaddrs:
                cam.onvif_service_url = next(
                    (url for url in match.xaddrs if url_is_on_host(url, ip)), None
                )
            if match.name and not cam.name:
                cam.name = match.name
            cam.model = match.hardware

        if device_types.get(mac) == "camera":
            source = device_type_sources.get(mac, "dhcp_fingerprint")
            cam.add_evidence(
                "dhcp_fingerprint" if source.startswith("dhcp") else "device_identity"
            )

        ports = [p for p in nmap_ports.get(ip or "", []) if p in CAMERA_EVIDENCE_PORTS]
        if ports:
            cam.add_evidence("nmap_port")
            cam.open_ports = sorted(ports)

        if ip and ip in mdns_ips:
            cam.add_evidence("mdns")

        if not cam.evidence:
            continue

        cam.confidence = max(_CONFIDENCE.get(e, 0.0) for e in cam.evidence)
        out[mac] = cam

    return sorted(out.values(), key=lambda c: (-c.confidence, c.mac))


__all__ = [
    "CAMERA_EVIDENCE_PORTS",
    "WsDiscoveryMatch",
    "bridge_source_ips",
    "merge_camera_evidence",
    "probe_ws_discovery",
]
