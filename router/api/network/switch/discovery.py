#!/usr/bin/env python3

import asyncio
import ipaddress
import json
import re
from datetime import UTC, datetime
from pathlib import Path

import aiohttp

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from .models import SwitchCapability, SwitchInfo

_audit_silent_logger = get_module_logger(__name__)
_logger = get_module_logger(__name__)

SWITCHES_REDIS_KEY = "system:managed_switches"
SWITCHES_REDIS_TTL = 3600

HTTP_PROBE_TIMEOUT = 5
HTTP_PROBE_CONCURRENCY = 16

_fingerprint_db: dict | None = None


def _load_fingerprint_db() -> dict:
    global _fingerprint_db
    if _fingerprint_db is not None:
        return _fingerprint_db

    db_path = Path(__file__).parent.parent.parent / "data" / "switch_fingerprints.json"
    try:
        with open(db_path) as f:
            _fingerprint_db = json.load(f)
            _logger.debug(
                f"Loaded switch fingerprint DB: "
                f"{len(_fingerprint_db.get('drivers', {}))} drivers, "
                f"{len(_fingerprint_db.get('switch_oui_prefixes', {}))} OUI prefixes"
            )
            return _fingerprint_db
    except (OSError, json.JSONDecodeError) as e:
        _logger.warning(f"Failed to load switch fingerprint DB: {e}")
        _fingerprint_db = {"drivers": {}, "switch_oui_prefixes": {}}
        return _fingerprint_db


def read_neighbours(proc_arp: str = "/proc/net/arp") -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    try:
        with open(proc_arp, encoding="utf-8") as fh:
            next(fh, None)
            for line in fh:
                cols = line.split()
                if len(cols) < 6 or cols[3] == "00:00:00:00:00:00":
                    continue
                if not re.fullmatch(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", cols[3]):
                    continue
                out.append((cols[0], cols[3].upper(), cols[5]))
    except OSError as e:
        _logger.debug(f"ARP table unreadable: {e}")
    return out


async def neighbour_of(ip: str) -> tuple[str, str] | None:
    for n_ip, mac, dev in await asyncio.to_thread(read_neighbours):
        if n_ip == ip:
            return mac, dev
    return None


def _management_net() -> tuple[str, ipaddress.IPv4Network | None]:
    from ...core.config import _get_system_value, get_config

    bridge = str(_get_system_value("BRIDGE_LAN", "br-lan"))
    try:
        subnet = ipaddress.IPv4Network(
            str(get_config().network.ROUTER_SUBNET), strict=False
        )
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"ROUTER_SUBNET unreadable: {e}")
        subnet = None
    return bridge, subnet


def on_management_network(ip: str, device: str | None) -> bool:
    bridge, subnet = _management_net()
    if subnet is None or device != bridge:
        return False
    try:
        return ipaddress.IPv4Address(ip) in subnet
    except ValueError:
        return False


def _mac_matches_switch_oui(mac: str) -> str | None:
    fp_db = _load_fingerprint_db()
    oui = mac.upper()[:8]

    return fp_db.get("switch_oui_prefixes", {}).get(oui)


async def _probe_http_fingerprint(ip: str) -> dict | None:
    fp_db = _load_fingerprint_db()

    try:
        timeout = aiohttp.ClientTimeout(total=HTTP_PROBE_TIMEOUT)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(f"http://{ip}/", allow_redirects=False) as resp:
                if resp.status != 200:
                    return None

                try:
                    body = await resp.content.readexactly(128 * 1024)
                except asyncio.IncompleteReadError as error:
                    body = error.partial
                html = body.decode("utf-8", errors="replace")

                return _match_http_fingerprint(html, fp_db)

    except (aiohttp.ClientError, TimeoutError, OSError) as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )

    return None


def _match_http_fingerprint(html: str, fp_db: dict) -> dict[str, str] | None:
    lower = html.lower()
    for driver_id, driver in fp_db.get("drivers", {}).items():
        pattern = driver.get("http_title_pattern")
        markers = driver.get("http_markers", [])
        if (pattern and re.search(pattern, html, re.IGNORECASE)) or (
            markers and all(marker in lower for marker in markers)
        ):
            model = _extract_model_from_html(html, driver.get("http_fingerprints", []))
            return {
                "driver_id": driver_id,
                "model": model or "unknown",
                "manufacturer": driver.get("manufacturer", ""),
            }
    return None


def _extract_model_from_html(html: str, known_models: list[str]) -> str | None:
    for model in known_models:
        if model in html:
            return model

    match = re.search(r"(TL-\w+|GS\d+\w*|DGS-\d+)", html, re.IGNORECASE)
    if match:
        return match.group(1)

    return None


async def verified_http_switch_address(switch: SwitchInfo) -> str | None:
    from ..infrastructure.lease_lookup import lease_file_candidates, read_lease_file
    from ..utilities import refresh_arp_entry

    bridge, subnet = _management_net()
    if subnet is None:
        return None
    mac = switch.mac.upper()
    leases = await read_lease_file(lease_file_candidates()[0])
    neighbours = await asyncio.to_thread(read_neighbours)
    candidates = dict.fromkeys(
        [lease.ip for lease in leases or [] if lease.mac.upper() == mac]
        + [
            ip
            for ip, owner, device in neighbours
            if owner.upper() == mac and device == bridge
        ]
        + [switch.ip]
    )
    for ip in candidates:
        if not on_management_network(ip, bridge):
            continue
        neighbour = await neighbour_of(ip)
        if neighbour is None:
            await refresh_arp_entry(ip)
            neighbour = await neighbour_of(ip)
        if not neighbour or (neighbour[0].upper(), neighbour[1]) != (mac, bridge):
            continue
        fingerprint = await _probe_http_fingerprint(ip)
        if fingerprint and fingerprint["driver_id"] == switch.driver_id:
            if await neighbour_of(ip) == neighbour:
                return ip
    return None


class SwitchDiscovery:

    @staticmethod
    async def scan() -> list[SwitchInfo]:
        _logger.info("Starting managed switch discovery scan")
        neighbours = {
            ip: mac
            for ip, mac, dev in await asyncio.to_thread(read_neighbours)
            if on_management_network(ip, dev)
        }
        if not neighbours:
            return []

        candidates = sorted(
            neighbours,
            key=lambda ip: _mac_matches_switch_oui(neighbours[ip]) is None,
        )
        limit = asyncio.Semaphore(HTTP_PROBE_CONCURRENCY)

        async def probe(ip: str) -> dict | None:
            async with limit:
                return await _probe_http_fingerprint(ip)

        fingerprints = await asyncio.gather(*(probe(ip) for ip in candidates))
        discovered: list[SwitchInfo] = []
        fp_db = _load_fingerprint_db()

        for ip, fingerprint in zip(candidates, fingerprints, strict=True):
            if fingerprint is None:
                continue
            mac = neighbours[ip]
            driver_id = fingerprint["driver_id"]
            model = fingerprint["model"]
            driver_info = fp_db.get("drivers", {}).get(driver_id, {})
            model_info = driver_info.get("models", {}).get(model, {})

            now = datetime.now(UTC).isoformat()

            capabilities = [
                SwitchCapability(c)
                for c in driver_info.get("capabilities", [])
                if c in SwitchCapability.__members__.values()
            ]

            switch = SwitchInfo(
                ip=ip,
                mac=mac.upper(),
                manufacturer=fingerprint.get("manufacturer", ""),
                model=model,
                ports=model_info.get("ports", 5),
                capabilities=capabilities,
                driver_id=driver_id,
                managed=True,
                discovered_at=now,
                last_seen=now,
            )

            discovered.append(switch)
            _logger.info(
                f"Discovered managed switch: {switch.manufacturer} "
                f"{switch.model} at {switch.ip} (MAC: {switch.mac}, "
                f"driver: {switch.driver_id})"
            )

        if discovered:
            await SwitchDiscovery._cache_results(discovered)

        _logger.info(
            f"Switch discovery complete: {len(discovered)} managed "
            f"switch(es) found out of {len(candidates)} candidates"
        )

        return discovered

    @staticmethod
    async def get_cached_switches() -> list[SwitchInfo]:
        try:
            data = await db.get(SWITCHES_REDIS_KEY)
            if data and isinstance(data, list):
                return [SwitchInfo(**s) for s in data]
        except Exception as e:
            _logger.debug(f"No cached switch data: {e}")
        return []

    @staticmethod
    async def _cache_results(switches: list[SwitchInfo]) -> None:
        try:
            await db.set(
                SWITCHES_REDIS_KEY,
                [s.model_dump() for s in switches],
                expire=SWITCHES_REDIS_TTL,
            )
        except Exception as e:
            _logger.warning(f"Failed to cache switch discovery results: {e}")


__all__ = [
    "SwitchDiscovery",
    "neighbour_of",
    "on_management_network",
    "read_neighbours",
]
