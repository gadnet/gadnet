#!/usr/bin/env python3

import asyncio
import random
import re
from urllib.parse import urljoin, urlparse

from fastapi import APIRouter, Depends, status

from ...auth import User, require_admin, require_roles
from ...auth.dependencies import verify_csrf_token_state_changing
from ...infrastructure.errors import ADMIN_RESPONSES, WRITE_RESPONSES
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.security.url_validator import (
    PinnedURL,
    make_pinned_aiohttp_connector,
    validate_and_pin,
)
from ...infrastructure.validation.validators.unified import (
    MAC_PATTERN,
)
from ...network.ui.network_map import NetworkSecurityValidator
from ...network.zones.compatibility import simulator_zone_matrix
from ..models.requests import VMBrowseRequest, VMCommandRequest
from ..models.responses import (
    VMBrowseResourcesResponse,
    VMBrowseResponse,
    VMCommandResponse,
    VMDeviceInfo,
    VMResourceEntry,
    VMZoneCompatibilityResponse,
)
from .firewall_terminal import DANGEROUS_PATTERNS

vm_simulator_router = APIRouter(
    tags=["VM Simulator"],
    dependencies=[Depends(verify_csrf_token_state_changing), Depends(require_admin)],
)
logger = get_module_logger(__name__)
_RESOURCE_PAGE_MAX_BYTES = 2 * 1024 * 1024
_RESOURCE_REDIRECT_LIMIT = 5
_RESOURCE_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def _get_no_internet_default_zones() -> set[str]:
    try:
        from ...network.zones import zone_manager

        no_internet: set[str] = set()
        for zone_id, zone in (zone_manager.zones or {}).items():
            internet_ok = getattr(zone, "internet_access", True)
            if internet_ok is False:
                no_internet.add(zone_id)
        if no_internet:
            return no_internet
    except Exception as e:
        logger.debug(
            f"VM: zone_manager not ready, using static fallback: {e}", exc_info=True
        )
    return {"isolation", "isolated", "quarantine"}


SUPPORTED_COMMANDS = {
    "ping",
    "traceroute",
    "nslookup",
    "dig",
    "curl",
    "whoami",
    "ifconfig",
    "help",
    "clear",
}


class VMSimulator:

    def __init__(self):
        self.zone_compat = NetworkSecurityValidator.ZONE_COMPATIBILITY

    async def get_device_info(self, mac: str) -> dict | None:
        try:
            from ...core.database import db
            from ...core.database_keys import DatabaseKeys

            device_data = await db.get(DatabaseKeys.device_info_key(mac))
            return device_data
        except Exception as e:
            logger.warning(
                f"VM: Failed to get device info for {mac}: {e}", exc_info=True
            )
            return None

    async def _zone_has_internet(self, zone_id: str) -> bool:
        try:
            from ...core.database import db

            zone_data = await db.get(f"network_zone:{zone_id}")
            if zone_data and isinstance(zone_data, dict):
                return zone_data.get("internet_access", True)
        except Exception as e:
            logger.warning(
                f"VM: Failed to read zone config for {zone_id}: {e}", exc_info=True
            )

        return zone_id not in _get_no_internet_default_zones()

    async def find_device_by_ip(self, ip: str) -> dict | None:
        try:
            from ...core.database import db

            device_keys = await db.keys("device_info:*", user_context=None)
            if not device_keys:
                return None
            devices = await db.mget(device_keys)
            for device in devices:
                if device and device.get("ip_address") == ip:
                    return device
            return None
        except Exception as e:
            logger.warning(f"VM: Failed to find device by IP {ip}: {e}", exc_info=True)
            return None

    def check_zone_compatibility(self, src_zone: str, dst_zone: str) -> bool:
        return self.zone_compat.get((src_zone, dst_zone), False)

    async def check_zone_compatibility_with_rules(
        self,
        src_zone: str,
        dst_zone: str,
        src_mac: str | None = None,
        dst_ip: str | None = None,
    ) -> bool:
        if self.zone_compat.get((src_zone, dst_zone), False):
            return True

        if src_mac and dst_ip:
            try:
                from ...core.database import db

                dst_device = await self.find_device_by_ip(dst_ip)
                if dst_device:
                    dst_mac = dst_device.get("mac_address", "")
                    rule_keys = await db.keys("connection_rule:*", user_context=None)
                    rules = await db.mget(rule_keys) if rule_keys else []
                    for rule in rules:
                        if not rule or not rule.get("active", True):
                            continue
                        if rule.get("rule_type") != "allow_communication":
                            continue
                        r_from = rule.get("from_device", "").upper()
                        r_to = rule.get("to_device", "").upper()
                        s = src_mac.upper()
                        d = dst_mac.upper()
                        if (r_from == s and r_to == d) or (
                            rule.get("direction") == "bidirectional"
                            and r_from == d
                            and r_to == s
                        ):
                            return True
            except Exception as e:
                logger.warning(
                    f"VM: Failed to check explicit rules: {e}", exc_info=True
                )

        return False

    async def simulate_ping(self, source_device: dict, target: str) -> str:
        target_device = await self.find_device_by_ip(target)

        if not target_device:
            return (
                f"PING {target} ({target}) 56(84) bytes of data.\n"
                f"From {source_device.get('ip_address', '0.0.0.0')} icmp_seq=1 Destination Host Unreachable\n"
                f"From {source_device.get('ip_address', '0.0.0.0')} icmp_seq=2 Destination Host Unreachable\n"
                f"From {source_device.get('ip_address', '0.0.0.0')} icmp_seq=3 Destination Host Unreachable\n\n"
                f"--- {target} ping statistics ---\n"
                f"3 packets transmitted, 0 received, +3 errors, 100% packet loss, time 2003ms"
            )

        src_zone = source_device.get("zone", "isolated")
        dst_zone = target_device.get("zone", "isolated")
        allowed = await self.check_zone_compatibility_with_rules(
            src_zone, dst_zone, src_mac=source_device.get("mac_address"), dst_ip=target
        )

        if not allowed:
            return (
                f"PING {target} ({target}) 56(84) bytes of data.\n\n"
                f"--- {target} ping statistics ---\n"
                f"4 packets transmitted, 0 received, 100% packet loss, time 3005ms\n"
                f"\n[Zone policy: {src_zone} -> {dst_zone} blocked]"
            )

        same_zone = src_zone == dst_zone
        lines = [f"PING {target} ({target}) 56(84) bytes of data."]
        for seq in range(1, 5):
            if same_zone:
                rtt = round(random.uniform(0.5, 5.0), 3)
            else:
                rtt = round(random.uniform(2.0, 15.0), 3)
            lines.append(f"64 bytes from {target}: icmp_seq={seq} ttl=64 time={rtt} ms")

        avg_rtt = round(random.uniform(1.0, 8.0), 3)
        lines.append("")
        lines.append(f"--- {target} ping statistics ---")
        lines.append("4 packets transmitted, 4 received, 0% packet loss, time 3003ms")
        lines.append(f"rtt min/avg/max/mdev = 0.5/{avg_rtt}/{avg_rtt + 2.0}/1.2 ms")
        return "\n".join(lines)

    async def simulate_traceroute(self, source_device: dict, target: str) -> str:
        target_device = await self.find_device_by_ip(target)
        src_zone = source_device.get("zone", "isolated")
        src_ip = source_device.get("ip_address", "0.0.0.0")

        if not target_device:
            return (
                f"traceroute to {target} ({target}), 30 hops max, 60 byte packets\n"
                f" 1  gateway ({src_ip.rsplit('.', 1)[0]}.1)  1.234 ms  1.456 ms  1.678 ms\n"
                f" 2  * * *\n"
                f" 3  * * *\n"
                f" 4  * * *\n"
                f"     ..."
            )

        dst_zone = target_device.get("zone", "isolated")
        allowed = await self.check_zone_compatibility_with_rules(
            src_zone, dst_zone, src_mac=source_device.get("mac_address"), dst_ip=target
        )

        if not allowed:
            return (
                f"traceroute to {target} ({target}), 30 hops max, 60 byte packets\n"
                f" 1  gateway ({src_ip.rsplit('.', 1)[0]}.1)  1.234 ms  1.456 ms  1.678 ms\n"
                f" 2  * * *\n"
                f" 3  * * *\n"
                f"     [Zone policy: {src_zone} -> {dst_zone} blocked]"
            )

        gateway = src_ip.rsplit(".", 1)[0] + ".1"
        lines = [f"traceroute to {target} ({target}), 30 hops max, 60 byte packets"]
        if src_zone == dst_zone:
            lines.append(
                f" 1  {target} ({target})  {round(random.uniform(0.5, 3.0), 3)} ms  {round(random.uniform(0.5, 3.0), 3)} ms  {round(random.uniform(0.5, 3.0), 3)} ms"
            )
        else:
            lines.append(
                f" 1  gateway ({gateway})  {round(random.uniform(0.5, 2.0), 3)} ms  {round(random.uniform(0.5, 2.0), 3)} ms  {round(random.uniform(0.5, 2.0), 3)} ms"
            )
            lines.append(
                f" 2  {target} ({target})  {round(random.uniform(2.0, 10.0), 3)} ms  {round(random.uniform(2.0, 10.0), 3)} ms  {round(random.uniform(2.0, 10.0), 3)} ms"
            )
        return "\n".join(lines)

    async def simulate_nslookup(self, source_device: dict, domain: str) -> str:
        zone_id = source_device.get("zone")
        device_uuid = source_device.get("device_uuid")
        blocked = False
        source = None

        try:
            from ...network.dns_filter import dns_filter_manager

            result = await dns_filter_manager.lookup_domain(
                domain, zone_id, device_uuid
            )
            blocked = result.blocked
            source = result.source
        except Exception as e:
            logger.warning(f"VM: DNS lookup failed for {domain}: {e}", exc_info=True)

        if blocked:
            return (
                f"Server:     127.0.0.1\n"
                f"Address:    127.0.0.1#53\n\n"
                f"** server can't find {domain}: REFUSED\n"
                f"\n[DNS filter: blocked by {source or 'policy'}]"
            )

        fake_ip = f"{random.randint(50, 200)}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"
        return (
            f"Server:     127.0.0.1\n"
            f"Address:    127.0.0.1#53\n\n"
            f"Non-authoritative answer:\n"
            f"Name:   {domain}\n"
            f"Address: {fake_ip}"
        )

    async def simulate_dig(self, source_device: dict, domain: str) -> str:
        zone_id = source_device.get("zone")
        device_uuid = source_device.get("device_uuid")
        blocked = False
        source = None

        try:
            from ...network.dns_filter import dns_filter_manager

            result = await dns_filter_manager.lookup_domain(
                domain, zone_id, device_uuid
            )
            blocked = result.blocked
            source = result.source
        except Exception as e:
            logger.warning(f"VM: dig lookup failed for {domain}: {e}", exc_info=True)

        if blocked:
            return (
                f"; <<>> DiG 9.18.18 <<>> {domain}\n"
                f";; global options: +cmd\n"
                f";; Got answer:\n"
                f";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: {random.randint(10000, 60000)}\n"
                f";; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 0\n\n"
                f";; QUESTION SECTION:\n"
                f";{domain}.                  IN      A\n\n"
                f";; Query time: 1 msec\n"
                f";; SERVER: 127.0.0.1#53(127.0.0.1)\n\n"
                f"[DNS filter: blocked by {source or 'policy'}]"
            )

        fake_ip = f"{random.randint(50, 200)}.{random.randint(1, 254)}.{random.randint(1, 254)}.{random.randint(1, 254)}"
        return (
            f"; <<>> DiG 9.18.18 <<>> {domain}\n"
            f";; global options: +cmd\n"
            f";; Got answer:\n"
            f";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: {random.randint(10000, 60000)}\n"
            f";; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0\n\n"
            f";; QUESTION SECTION:\n"
            f";{domain}.                  IN      A\n\n"
            f";; ANSWER SECTION:\n"
            f"{domain}.           300     IN      A       {fake_ip}\n\n"
            f";; Query time: {random.randint(1, 50)} msec\n"
            f";; SERVER: 127.0.0.1#53(127.0.0.1)"
        )

    async def simulate_curl(self, source_device: dict, url: str) -> str:
        try:
            parsed = urlparse(url if "://" in url else f"https://{url}")
            domain = parsed.hostname or url
        except (ValueError, AttributeError):
            return f"curl: (6) Could not resolve host: {url}"

        zone_id = source_device.get("zone")
        device_uuid = source_device.get("device_uuid")

        dns_blocked = False
        dns_source = None
        try:
            from ...network.dns_filter import dns_filter_manager

            result = await dns_filter_manager.lookup_domain(
                domain, zone_id, device_uuid
            )
            dns_blocked = result.blocked
            dns_source = result.source
        except Exception as e:
            logger.warning(
                f"VM: DNS filter check failed in curl for {domain}: {e}", exc_info=True
            )

        if dns_blocked:
            return (
                f"curl: (6) Could not resolve host: {domain}\n"
                f"\n[DNS filter: blocked by {dns_source or 'policy'}]"
            )

        has_internet = await self._zone_has_internet(zone_id)
        if not has_internet:
            return (
                f"curl: (7) Failed to connect to {domain} port 443: Network is unreachable\n"
                f"\n[Zone policy: {zone_id} has no internet access]"
            )

        return (
            f"  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
            f"                                 Dload  Upload   Total   Spent    Left  Speed\n"
            f"100  1256  100  1256    0     0   4567      0 --:--:-- --:--:-- --:--:--  4567\n"
            f"<!DOCTYPE html>\n"
            f"<html><head><title>{domain}</title></head>\n"
            f"<body>...</body></html>"
        )

    def simulate_whoami(self, device: dict) -> str:
        name = device.get("name") or device.get("hostname") or "unknown"
        mac = device.get("mac_address", "??:??:??:??:??:??")
        ip = device.get("ip_address", "0.0.0.0")
        zone = device.get("zone", "unknown")
        dev_type = device.get("device_type", "unknown")
        return (
            f"Device:     {name}\n"
            f"MAC:        {mac}\n"
            f"IP:         {ip}\n"
            f"Zone:       {zone}\n"
            f"Type:       {dev_type}"
        )

    def simulate_ifconfig(self, device: dict) -> str:
        ip = device.get("ip_address", "0.0.0.0")
        mac = device.get("mac_address", "00:00:00:00:00:00")
        conn_type = device.get("connection_type", "ethernet")
        iface = "wlan0" if conn_type in ("wifi", "wireless") else "eth0"
        netmask = "255.255.255.0"
        broadcast = ip.rsplit(".", 1)[0] + ".255"
        rx_packets = random.randint(1000, 50000)
        tx_packets = random.randint(500, 30000)
        rx_bytes = rx_packets * random.randint(64, 1500)
        tx_bytes = tx_packets * random.randint(64, 1500)

        return (
            f"{iface}: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            f"        inet {ip}  netmask {netmask}  broadcast {broadcast}\n"
            f"        ether {mac}  txqueuelen 1000  (Ethernet)\n"
            f"        RX packets {rx_packets}  bytes {rx_bytes} ({rx_bytes / 1048576:.1f} MiB)\n"
            f"        TX packets {tx_packets}  bytes {tx_bytes} ({tx_bytes / 1024:.1f} KiB)"
        )

    async def execute_command(self, device: dict, command: str) -> VMCommandResponse:
        device_name = device.get("name") or device.get("hostname") or "unknown"
        device_mac = device.get("mac_address", "")

        def failure(message: str) -> VMCommandResponse:
            return VMCommandResponse(
                success=False,
                error=message,
                device_mac=device_mac,
                device_name=device_name,
            )

        for pattern in DANGEROUS_PATTERNS:
            if pattern in command:
                return failure(f"Blocked character: '{pattern}'")

        parts = command.split()
        if not parts:
            return failure("Empty command")

        base_cmd = parts[0].lower()

        if base_cmd not in SUPPORTED_COMMANDS:
            return failure(
                f"Unknown command: {base_cmd}. Type 'help' for available commands."
            )

        try:
            if base_cmd == "help":
                output = (
                    "Available commands:\n"
                    "  ping <ip>          - Test connectivity to target\n"
                    "  ping -c N <ip>     - Ping with count\n"
                    "  traceroute <ip>    - Trace route to target\n"
                    "  nslookup <domain>  - DNS lookup\n"
                    "  dig <domain>       - DNS lookup (dig format)\n"
                    "  curl <url>         - Check URL accessibility\n"
                    "  whoami             - Show device identity\n"
                    "  ifconfig           - Show network interfaces\n"
                    "  help               - Show this help\n"
                    "  clear              - Clear terminal"
                )
            elif base_cmd == "clear":
                output = ""
            elif base_cmd == "whoami":
                output = self.simulate_whoami(device)
            elif base_cmd == "ifconfig":
                output = self.simulate_ifconfig(device)
            elif base_cmd == "ping":
                target = None
                i = 1
                while i < len(parts):
                    if parts[i] == "-c" and i + 1 < len(parts):
                        i += 2
                        continue
                    target = parts[i]
                    i += 1
                if not target:
                    return failure("Usage: ping <ip_address>")
                output = await self.simulate_ping(device, target)
            elif base_cmd == "traceroute":
                if len(parts) < 2:
                    return failure("Usage: traceroute <ip_address>")
                output = await self.simulate_traceroute(device, parts[1])
            elif base_cmd == "nslookup":
                if len(parts) < 2:
                    return failure("Usage: nslookup <domain>")
                output = await self.simulate_nslookup(device, parts[1])
            elif base_cmd == "dig":
                if len(parts) < 2:
                    return failure("Usage: dig <domain>")
                output = await self.simulate_dig(device, parts[1])
            elif base_cmd == "curl":
                if len(parts) < 2:
                    return failure("Usage: curl <url>")
                output = await self.simulate_curl(device, parts[1])
            else:
                output = ""

            return VMCommandResponse(
                success=True,
                output=output,
                device_mac=device_mac,
                device_name=device_name,
            )

        except Exception as e:
            logger.exception(f"VM command error: {e}")
            return failure(f"Simulation error: {e!s}")

    async def check_url(
        self, device: dict, url: str, *, require_evidence: bool = False
    ) -> VMBrowseResponse:
        device_mac = device.get("mac_address", "")
        device_zone = device.get("zone") or "isolated"

        try:
            parsed = urlparse(url if "://" in url else f"https://{url}")
            domain = parsed.hostname
            if not domain or parsed.scheme not in {"http", "https"}:
                raise ValueError("Invalid browser URL")
        except (ValueError, AttributeError):
            return VMBrowseResponse(
                url=url,
                domain=url,
                accessible=False,
                blocked_by="invalid_url",
                reason="Invalid URL format",
                device_mac=device_mac,
                device_zone=device_zone,
            )

        if require_evidence:
            from ...core.database import db
            from ...core.database_keys import DatabaseKeys

            try:
                [zone] = await db.mget_primary(
                    [DatabaseKeys.network_zone_key(device_zone)]
                )
                internet = (
                    zone.get("internet_access")
                    if isinstance(zone, dict) and zone.get("zone_id") == device_zone
                    else None
                )
            except Exception:
                internet = None
            if type(internet) is not bool:
                return VMBrowseResponse(
                    url=url,
                    domain=domain,
                    accessible=False,
                    blocked_by="zone_unavailable",
                    reason="Simulation could not verify the zone policy",
                    device_mac=device_mac,
                    device_zone=device_zone,
                )
        else:
            internet = device_zone != "isolated" and await self._zone_has_internet(
                device_zone
            )

        if not internet:
            return VMBrowseResponse(
                url=url,
                domain=domain,
                accessible=False,
                blocked_by="zone_policy",
                reason=f"Zone '{device_zone}' has no internet access",
                device_mac=device_mac,
                device_zone=device_zone,
            )

        zone_id = device.get("zone")
        device_uuid = device.get("device_uuid")

        try:
            if require_evidence:
                from ...network.dns_filter.domain_lookup import (
                    preview_domain_for_client,
                )

                result = await preview_domain_for_client(domain, device_key=device_mac)
            else:
                from ...network.dns_filter import dns_filter_manager

                result = await dns_filter_manager.lookup_domain(
                    domain, zone_id, device_uuid
                )
        except Exception as e:
            logger.warning(f"VM: DNS check failed for {domain}: {e}", exc_info=True)
            result = None
        if result is None:
            return VMBrowseResponse(
                url=url,
                domain=domain,
                accessible=False,
                blocked_by="dns_unavailable",
                reason="Simulation could not verify the DNS policy",
                device_mac=device_mac,
                device_zone=device_zone,
            )
        if result.blocked:
            return VMBrowseResponse(
                url=url,
                domain=domain,
                accessible=False,
                blocked_by="dns_filter",
                reason=f"Blocked by DNS filter: {result.source or 'policy'}",
                device_mac=device_mac,
                device_zone=device_zone,
            )

        return VMBrowseResponse(
            url=url,
            domain=domain,
            accessible=True,
            reason="Simulation allows access under DNS and zone policy",
            device_mac=device_mac,
            device_zone=device_zone,
        )

    _RESOURCE_RE = re.compile(r'(?:src|href)\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)

    _RESOURCE_TYPE_MAP = {
        ".js": "script",
        ".css": "stylesheet",
        ".png": "image",
        ".jpg": "image",
        ".jpeg": "image",
        ".gif": "image",
        ".svg": "image",
        ".webp": "image",
        ".ico": "image",
        ".woff": "font",
        ".woff2": "font",
        ".ttf": "font",
        ".eot": "font",
        ".mp4": "media",
        ".webm": "media",
        ".ogg": "media",
        ".mp3": "media",
    }

    def _extract_resource_domains(
        self, html: str, base_url: str, main_domain: str
    ) -> dict[str, str]:
        domains: dict[str, str] = {}

        for match in self._RESOURCE_RE.finditer(html):
            url = match.group(1).strip()

            if url.startswith(("data:", "javascript:", "mailto:", "#")):
                continue

            if url.startswith("//"):
                url = "https:" + url

            if not url.startswith(("http://", "https://")):
                continue

            try:
                parsed = urlparse(url)
                domain = parsed.hostname
            except (ValueError, AttributeError):
                continue

            if not domain or domain == main_domain:
                continue

            if domain in domains:
                continue

            path = parsed.path.lower()
            res_type = "other"
            for ext, rtype in self._RESOURCE_TYPE_MAP.items():
                if path.endswith(ext):
                    res_type = rtype
                    break

            domains[domain] = res_type

            if len(domains) >= 50:
                break

        return domains

    async def check_page_resources(
        self, device: dict, url: str
    ) -> VMBrowseResourcesResponse:
        device_mac = device.get("mac_address", "")
        full_url = url if "://" in url else f"https://{url}"

        empty_response = VMBrowseResourcesResponse(url=url, device_mac=device_mac)

        try:
            parsed_main = urlparse(full_url)
            main_domain = parsed_main.hostname
        except (ValueError, AttributeError):
            empty_response.status = "invalid_url"
            return empty_response

        if not main_domain:
            empty_response.status = "invalid_url"
            return empty_response

        pinned = await asyncio.to_thread(validate_and_pin, full_url)
        if pinned is None:
            logger.warning(
                f"VM: SSRF guard blocked fetch of {full_url} "
                f"(not a public HTTP(S) destination)"
            )
            empty_response.status = "blocked_ssrf"
            return empty_response

        html = await self._fetch_resource_page(full_url, pinned)
        if html is None:
            empty_response.status = "fetch_failed"
            return empty_response

        logger.info(f"VM: Fetched {len(html)} bytes from {full_url}")

        domain_map = self._extract_resource_domains(html, full_url, main_domain)
        logger.info(
            f"VM: Found {len(domain_map)} external domains in {full_url}: "
            f"{list(domain_map.keys())[:10]}"
        )
        if not domain_map:
            empty_response.status = "no_external_domains"
            return empty_response

        zone_id = device.get("zone")
        device_uuid = device.get("device_uuid")
        results: list[VMResourceEntry] = []

        try:
            from ...network.dns_filter import dns_filter_manager
        except ImportError as e:
            logger.warning(f"VM: DNS filter unavailable for resource scan: {e}")
            dns_filter_manager = None

        for domain, res_type in domain_map.items():
            blocked = False
            blocked_by = None
            if dns_filter_manager:
                try:
                    lookup = await dns_filter_manager.lookup_domain(
                        domain, zone_id, device_uuid
                    )
                    blocked = lookup.blocked
                    if blocked:
                        blocked_by = f"dns_filter: {lookup.source or 'policy'}"
                except Exception as e:
                    logger.warning(
                        f"VM: DNS lookup failed for resource domain {domain}: {e}",
                        exc_info=True,
                    )
            results.append(
                VMResourceEntry(
                    domain=domain,
                    resource_type=res_type,
                    accessible=not blocked,
                    blocked_by=blocked_by,
                )
            )

        results.sort(key=lambda r: (r.accessible, r.domain))
        blocked_count = sum(1 for r in results if not r.accessible)

        return VMBrowseResourcesResponse(
            url=url,
            resources=results,
            total=len(results),
            blocked=blocked_count,
            device_mac=device_mac,
        )

    @staticmethod
    async def _fetch_resource_page(full_url: str, pinned: PinnedURL) -> str | None:
        import aiohttp

        try:
            async with asyncio.timeout(15):
                return await VMSimulator._fetch_pinned_resource_page(full_url, pinned)
        except aiohttp.ClientSSLError as e:
            logger.warning(
                f"VM: TLS verification failed for {full_url}; not scanned: {e}"
            )
            return None
        except Exception as e:
            logger.warning(
                f"VM: Failed to fetch {full_url} for resource scan: {e}", exc_info=True
            )
            return None

    @staticmethod
    async def _fetch_pinned_resource_page(url: str, pinned: PinnedURL) -> str | None:
        import aiohttp

        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }
        for hop in range(_RESOURCE_REDIRECT_LIMIT + 1):
            connector = make_pinned_aiohttp_connector(pinned)
            async with aiohttp.ClientSession(connector=connector) as session:
                async with session.get(
                    url, headers=headers, allow_redirects=False
                ) as resp:
                    if resp.status == 200:
                        body = bytearray()
                        async for chunk in resp.content.iter_chunked(64 * 1024):
                            if len(body) + len(chunk) > _RESOURCE_PAGE_MAX_BYTES:
                                return None
                            body.extend(chunk)
                        return body.decode(resp.charset or "utf-8", errors="replace")
                    location = resp.headers.get("Location")
                    if resp.status not in _RESOURCE_REDIRECT_STATUSES or not location:
                        return None
            if hop == _RESOURCE_REDIRECT_LIMIT:
                break
            url = urljoin(url, location)
            next_target = await asyncio.to_thread(validate_and_pin, url)
            if next_target is None or (
                urlparse(next_target.url).scheme,
                next_target.hostname,
                next_target.port,
            ) != (urlparse(pinned.url).scheme, pinned.hostname, pinned.port):
                return None
            pinned = next_target
        return None


_simulator = VMSimulator()


@vm_simulator_router.post(
    "/vm/terminal/execute",
    response_model=VMCommandResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Execute a simulated command from a device's perspective",
)
async def vm_terminal_execute(
    request: VMCommandRequest, current_user: User = Depends(require_roles(["admin"]))
) -> VMCommandResponse:
    logger.info(
        f"VM terminal command by {current_user.username}: {request.command} (device: {request.device_mac})"
    )

    device = await _simulator.get_device_info(request.device_mac)
    if not device:
        return VMCommandResponse(
            success=False,
            error=f"Device {request.device_mac} not found",
            device_mac=request.device_mac,
        )

    return await _simulator.execute_command(device, request.command)


@vm_simulator_router.post(
    "/vm/browser/check",
    response_model=VMBrowseResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Check URL accessibility from a device's perspective",
)
async def vm_browser_check(
    request: VMBrowseRequest, current_user: User = Depends(require_roles(["admin"]))
) -> VMBrowseResponse:
    logger.info(
        f"VM browser check by {current_user.username}: {request.url} (device: {request.device_mac})"
    )

    device = await _simulator.get_device_info(request.device_mac)
    if not device:
        return VMBrowseResponse(
            url=request.url,
            domain="",
            accessible=False,
            blocked_by="device_not_found",
            reason=f"Device {request.device_mac} not found",
            device_mac=request.device_mac,
            device_zone="",
        )

    return await _simulator.check_url(device, request.url)


@vm_simulator_router.post(
    "/vm/browser/check-resources",
    response_model=VMBrowseResourcesResponse,
    responses=WRITE_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Check sub-resource domains for a page from device perspective",
)
async def vm_browser_check_resources(
    request: VMBrowseRequest, current_user: User = Depends(require_roles(["admin"]))
) -> VMBrowseResourcesResponse:
    logger.info(
        f"VM browser resource scan by {current_user.username}: {request.url} (device: {request.device_mac})"
    )

    device = await _simulator.get_device_info(request.device_mac)
    if not device:
        return VMBrowseResourcesResponse(
            url=request.url,
            device_mac=request.device_mac,
        )

    return await _simulator.check_page_resources(device, request.url)


@vm_simulator_router.get(
    "/vm/device/{mac}/info",
    response_model=VMDeviceInfo,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Get device information for VM context",
)
async def vm_device_info(
    mac: str, current_user: User = Depends(require_roles(["admin"]))
) -> VMDeviceInfo:
    if not MAC_PATTERN.match(mac):
        return VMDeviceInfo(mac_address=mac)

    device = await _simulator.get_device_info(mac)
    if not device:
        return VMDeviceInfo(mac_address=mac)

    return VMDeviceInfo(
        mac_address=device.get("mac_address", mac),
        name=device.get("name") or device.get("hostname") or "Unknown",
        ip_address=device.get("ip_address", ""),
        zone=device.get("zone", "isolated"),
        device_type=device.get("device_type", "unknown"),
        online=device.get("online", False),
    )


@vm_simulator_router.get(
    "/vm/zone-compatibility",
    response_model=VMZoneCompatibilityResponse,
    responses=ADMIN_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="Return current zone compatibility matrix from backend",
)
async def vm_zone_compatibility(
    current_user: User = Depends(require_roles(["admin"])),
) -> VMZoneCompatibilityResponse:
    from ...cache.advanced_cache import advanced_cache

    cached = await advanced_cache.get_or_compute(
        key="cache:admin:vm:zone_compatibility",
        compute_fn=_compute_zone_compatibility,
        ttl=60,
        tags=["zones", "devices", "network", "dns"],
    )
    return VMZoneCompatibilityResponse(**cached)


async def _compute_zone_compatibility() -> dict:
    from ...core.database import db

    zones_no_internet = []
    zone_payloads = []
    no_internet_defaults = _get_no_internet_default_zones()

    try:
        zone_keys = await db.smembers("index:network_zone")
        if not zone_keys:
            zone_keys = await db.keys("network_zone:*")
        else:
            zone_keys = list(
                {k.decode("utf-8") if isinstance(k, bytes) else k for k in zone_keys}
            )

        zone_payloads = await db.mget(zone_keys) if zone_keys else []
        for zone_data in zone_payloads:
            if zone_data and isinstance(zone_data, dict):
                zid = zone_data.get("zone_id", "")
                if zid and not zone_data.get("internet_access", True):
                    zones_no_internet.append(zid)
                    no_internet_defaults.discard(zid)

        zones_no_internet.extend(no_internet_defaults)
    except Exception as e:
        logger.warning(
            f"VM: Failed to load zone configs from Redis: {e}", exc_info=True
        )
        zones_no_internet = sorted(_get_no_internet_default_zones())

    compat = simulator_zone_matrix(zone_payloads)

    blocked_domains_by_zone: dict[str, list[str]] = {}
    whitelisted_domains_by_zone: dict[str, list[str]] = {}

    try:
        from ...network.dns_filter import dns_filter_manager

        all_domains = await dns_filter_manager.list_custom_domains()

        all_zones = set()
        for key_pair in compat:
            src, dst = key_pair.split(",", 1)
            all_zones.add(src)
            all_zones.add(dst)

        for cd in all_domains:
            domain_name = cd.domain
            list_type = (
                cd.list_type.value
                if hasattr(cd.list_type, "value")
                else str(cd.list_type)
            )
            raw_zone = cd.zone_id

            if raw_zone is None:
                target_zones = all_zones
            else:
                target_zones = {raw_zone}

            for z in target_zones:
                if list_type == "blacklist":
                    blocked_domains_by_zone.setdefault(z, []).append(domain_name)
                elif list_type == "whitelist":
                    whitelisted_domains_by_zone.setdefault(z, []).append(domain_name)
    except Exception as e:
        logger.warning(f"VM: Failed to load custom domain lists: {e}", exc_info=True)

    return {
        "zone_compatibility": compat,
        "zones_no_internet": zones_no_internet,
        "blocked_domains_by_zone": blocked_domains_by_zone,
        "whitelisted_domains_by_zone": whitelisted_domains_by_zone,
    }
