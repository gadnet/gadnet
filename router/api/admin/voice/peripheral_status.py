import asyncio
from dataclasses import asdict
from ipaddress import IPv4Address, IPv6Address
from typing import Literal

from ...network.smart_home.firewall_observation import (
    ChainObservation,
    observe_mdns_firewall,
)
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_CAMERA_MODES = {
    "disabled": ("wyłączony", "disabled"),
    "discover": ("wykrywanie", "discovery"),
    "preview": ("wykrywanie i podgląd", "discovery and preview"),
}
_PRINT_MODES = {
    "disabled": ("wyłączony", "disabled"),
    "privacy": ("druk bezpośredni", "direct printing"),
    "audit": ("pośrednik z audytem", "audited proxy"),
}
_AUDIT_PRINT_INTAKE = (
    "Tryb audytu wymaga prywatnego kanału odbioru zadań i potwierdzonej tożsamości urządzenia.",
    "Audit printing requires a private job receiver with verified device identity.",
)


async def _assignment_macs_by_zone(
    *capabilities: str,
) -> dict[str, dict[str, set[str]]] | None:
    from ...network.zones.manager import zone_manager

    device_service = zone_manager.device_service
    zones = tuple(zone_manager.zones)
    if device_service is None or not zones:
        return None
    by_zone: dict[str, dict[str, set[str]]] = {}
    for zone_id in zones:
        matches: dict[str, set[str]] = {
            capability: set() for capability in capabilities
        }
        assignments = await device_service.get_zone_devices(
            zone_id, raise_on_error=True
        )
        for assignment in assignments:
            if assignment.device_mac and assignment.is_active:
                for capability, macs in matches.items():
                    if getattr(assignment, capability, False):
                        macs.add(assignment.device_mac.lower())
        by_zone[zone_id] = matches
    return by_zone


async def _count_assignments(*capabilities: str) -> dict[str, int] | None:
    zones = await _assignment_macs_by_zone(*capabilities)
    if zones is None:
        return None
    return {
        capability: len(set().union(*(roles[capability] for roles in zones.values())))
        for capability in capabilities
    }


def _reply(operation: str, lines: list[str], details: dict) -> ExecutionResult:
    message = "\n".join(lines)
    return ExecutionResult(
        action=operation,
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


def _append_assignments(
    lines: list[str],
    details: dict,
    counts: dict[str, int] | None,
    labels: dict[str, str],
    en: bool,
) -> None:
    if counts is None:
        lines.append(
            "Device assignments are unavailable."
            if en
            else "Dane o przypisaniu urządzeń są niedostępne."
        )
        return
    details["assigned_devices"] = counts
    lines.extend(f"{label} — {counts[key]}." for key, label in labels.items())


async def smart_home_snapshot(language: str) -> ExecutionResult:
    from ...core.config import _resolve_mdns_reflector_enabled
    from ...network.zones.manager import zone_manager
    from ..routes.smart_home import avahi_service_running

    en = language == "en"
    enabled, running, counts = await asyncio.gather(
        asyncio.to_thread(_resolve_mdns_reflector_enabled),
        avahi_service_running(),
        optional_read(_count_assignments("cast_receiver", "cast_discoverer")),
    )
    setting = (
        ("enabled" if enabled else "disabled")
        if en
        else ("włączone" if enabled else "wyłączone")
    )
    lines = [
        (
            f"mDNS discovery setting — {setting}."
            if en
            else f"Wykrywanie mDNS w ustawieniach — {setting}."
        )
    ]
    details: dict = {"enabled": enabled, "avahi_running": running}
    if running is None:
        lines.append(
            "Avahi service state is unavailable."
            if en
            else "Stan usługi Avahi jest niedostępny."
        )
    elif running:
        lines.append("The Avahi service is running." if en else "Usługa Avahi działa.")
    else:
        lines.append(
            "The Avahi service is stopped." if en else "Usługa Avahi jest zatrzymana."
        )
    bridges = {
        zone.bridge_name for zone in zone_manager.zones.values() if zone.bridge_name
    }
    if len(bridges) == 1:
        lines.append(
            "Zones share one bridge."
            if en
            else "Strefy współdzielą jeden most sieciowy."
        )
    _append_assignments(
        lines,
        details,
        counts,
        {
            "cast_receiver": "Assigned receivers" if en else "Przypisane odbiorniki",
            "cast_discoverer": (
                "Assigned discovering devices"
                if en
                else "Przypisane urządzenia wykrywające"
            ),
        },
        en,
    )
    return _reply("get_smart_home_status", lines, details)


async def smart_home_zone_snapshot(language: str) -> ExecutionResult:
    operation = "get_smart_home_zone_assignments"
    en = language == "en"
    zones = await optional_read(
        _assignment_macs_by_zone("cast_receiver", "cast_discoverer"), timeout=1.5
    )
    if zones is None:
        message = (
            "Smart Home assignments by zone are unavailable."
            if en
            else "Przypisania Smart Home według stref są niedostępne."
        )
        return _reply(operation, [message], {})
    lines = [
        (
            "Active Smart Home assignments by zone."
            if en
            else "Aktywne przypisania Smart Home według stref."
        )
    ]
    counts_by_zone = []
    for zone_id, roles in sorted(zones.items()):
        receivers = len(roles["cast_receiver"])
        discoverers = len(roles["cast_discoverer"])
        counts_by_zone.append(
            {
                "zone_id": zone_id,
                "receiver_count": receivers,
                "discoverer_count": discoverers,
            }
        )
        lines.append(
            f"{zone_id} — receivers {receivers}, discovering devices {discoverers}."
            if en
            else f"{zone_id} — odbiorniki {receivers}, urządzenia wykrywające {discoverers}."
        )
    return _reply(operation, lines, {"counts_by_zone": counts_by_zone})


async def smart_home_devices_snapshot(language: str) -> ExecutionResult:
    from ..routes.smart_home import _collect_capability_devices

    en = language == "en"
    operation = "get_smart_home_devices"
    entries = await optional_read(_collect_capability_devices(strict=True), timeout=1.5)
    if entries is None:
        message = (
            "Smart Home device assignments are unavailable."
            if en
            else "Lista przypisań urządzeń Smart Home jest niedostępna."
        )
        return _reply(operation, [message], {})

    active = [entry for entry in entries if entry.is_active]
    receivers = sum(entry.cast_receiver for entry in active)
    discoverers = sum(entry.cast_discoverer for entry in active)
    ordered = sorted(active, key=lambda row: (row.zone_id, row.device_name.casefold()))
    preview = []
    lines = [
        (
            f"Active Smart Home assignments: {len(active)}. Receivers: {receivers}. Discovering devices: {discoverers}."
            if en
            else f"Aktywne przypisania Smart Home: {len(active)}. Odbiorniki: {receivers}. Urządzenia wykrywające: {discoverers}."
        )
    ]
    for row in ordered[:6]:
        name = " ".join(row.device_name.split())[:64]
        if not name or name.casefold() == row.device_mac.casefold():
            name = "Unnamed device" if en else "Urządzenie bez nazwy"
        roles = []
        if row.cast_receiver:
            roles.append("receiver" if en else "odbiornik")
        if row.cast_discoverer:
            roles.append("discovering device" if en else "urządzenie wykrywające")
        lines.append(f"{name} ({row.zone_id}) — {', '.join(roles)}.")
        preview.append(
            {
                "name": name,
                "zone_id": row.zone_id,
                "cast_receiver": row.cast_receiver,
                "cast_discoverer": row.cast_discoverer,
            }
        )
    if len(ordered) > len(preview):
        lines.append(
            "Open the Smart Home panel for the full list."
            if en
            else "Pełną listę znajdziesz w panelu Smart Home."
        )
    return _reply(
        operation,
        lines,
        {
            "assignment_count": len(active),
            "receiver_count": receivers,
            "discoverer_count": discoverers,
            "devices_preview": preview,
            "truncated": len(ordered) > len(preview),
        },
    )


async def mdns_operator_settings_snapshot(language: str) -> ExecutionResult:
    from ...network.smart_home.knobs import (
        ALLOWED_AVAHI_LOG_LEVELS,
        DROP_LOG_LIMIT_PATTERN,
        resolve_mdns_knobs,
    )

    operation = "get_mdns_operator_settings"
    en = language == "en"
    resolved = await optional_read(asyncio.to_thread(resolve_mdns_knobs), timeout=0.8)
    values = resolved["values"] if resolved else {}
    level = values.get("avahi_log_level", "").strip().lower()
    limit = values.get("mdns_filter_drop_log_limit", "").strip()
    details = {}
    if level in ALLOWED_AVAHI_LOG_LEVELS:
        details["avahi_log_level"] = level
    if DROP_LOG_LIMIT_PATTERN.fullmatch(limit):
        details["mdns_filter_drop_log_limit"] = limit
    missing = "unavailable" if en else "brak odczytu"
    level = details.get("avahi_log_level", missing)
    limit = details.get("mdns_filter_drop_log_limit", missing)
    lines = [
        (
            f"Configured Avahi log level — {level}."
            if en
            else f"Ustawiony poziom logowania Avahi — {level}."
        ),
        (
            f"Configured rate limit for logging mDNS drops — {limit}."
            if en
            else f"Ustawiony limit zapisywania odrzuceń mDNS w logu — {limit}."
        ),
    ]
    return _reply(operation, lines, details)


def _mdns_chain_text(chain: ChainObservation, en: bool) -> str:
    if chain.state == "attached":
        return (
            f"attached, {chain.rules} rules"
            if en
            else f"podłączony, liczba reguł {chain.rules}"
        )
    if chain.state == "unverified":
        return "attachment unverified" if en else "podłączenie niepotwierdzone"
    if chain.state == "absent":
        return "chain absent" if en else "brak łańcucha"
    return "read unavailable" if en else "odczyt niedostępny"


async def mdns_firewall_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    result = await optional_read(observe_mdns_firewall())
    engine, readings = result or (None, [])
    details: dict = {}
    if any(
        chain.state != "unavailable"
        for reading in readings
        for chain in (reading.input, reading.forward)
    ):
        details = {
            "backend": engine,
            "firewall": [
                {
                    "scope": reading.scope,
                    "input": asdict(reading.input),
                    "forward": asdict(reading.forward),
                }
                for reading in readings
            ],
        }
        lines = [
            (
                f"{reading.scope} ({engine}). To the router: {_mdns_chain_text(reading.input, en)}."
                f" Forwarding: {_mdns_chain_text(reading.forward, en)}."
                if en
                else f"{reading.scope} ({engine}). Do routera: {_mdns_chain_text(reading.input, en)}."
                f" Przekazywanie: {_mdns_chain_text(reading.forward, en)}."
            )
            for reading in readings
        ]
        lines.append(
            "Device discovery requires a separate check."
            if en
            else "Wykrywanie urządzeń wymaga osobnego sprawdzenia."
        )
    else:
        lines = [
            (
                "The installed mDNS firewall rules could not be read."
                if en
                else "Nie udało się odczytać wgranych reguł zapory mDNS."
            )
        ]
    return _reply("get_mdns_firewall_status", lines, details)


async def cameras_snapshot(language: str) -> ExecutionResult:
    from ...core.config import _resolve_camera_mode
    from ...network.zones.manager import zone_manager

    en = language == "en"
    mode, counts = await asyncio.gather(
        asyncio.to_thread(_resolve_camera_mode),
        optional_read(_count_assignments("camera_target", "camera_recorder")),
    )
    label = _CAMERA_MODES[mode][en]
    ready = getattr(zone_manager, "_camera_mode_manager", None) is not None
    lines = [
        (
            f"Configured camera mode — {label}."
            if en
            else f"Skonfigurowany tryb kamer — {label}."
        )
    ]
    if not ready:
        lines.append(
            "Camera management has not initialized."
            if en
            else "Obsługa kamer nie jest gotowa."
        )
    details = {"mode": mode, "manager_ready": ready}
    _append_assignments(
        lines,
        details,
        counts,
        {
            "camera_target": "Assigned cameras" if en else "Przypisane kamery",
            "camera_recorder": (
                "Assigned recorders" if en else "Przypisane rejestratory"
            ),
        },
        en,
    )
    return _reply("get_cameras_status", lines, details)


async def _peripheral_assignment(mac: str):
    from ...network.zones.manager import zone_manager

    service = zone_manager.device_service
    if service is None:
        return None
    _, assignment = await service.find_active_device_by_mac(mac)
    return assignment


async def _peripheral_current_lease(mac: str):
    from ...network.dhcp_verification import read_current_lease
    from ...network.zones.services.dhcp_service import DHCPService

    return await read_current_lease(DHCPService().DHCP_LEASE_FILE, mac)


async def _peripheral_addresses(
    mac: str, ipv6: bool
) -> dict[IPv4Address | IPv6Address, str]:
    if ipv6:
        from .device_routing import _device_ipv6_ingresses

        return dict((await _device_ipv6_ingresses(mac)).items())
    lease = await _peripheral_current_lease(mac)
    return {IPv4Address(lease.ip): ""} if lease is not None else {}


async def camera_recorder_path_snapshot(
    source: dict, target: dict, language: str, *, ipv6: bool = False
) -> dict:
    return await _peripheral_forwarding_snapshot(
        source, target, language, "camera", ipv6=ipv6
    )


async def direct_print_path_snapshot(
    source: dict, target: dict, language: str, *, ipv6: bool = False
) -> dict:
    from ...core.config import _resolve_print_mode

    answer, mode = await asyncio.gather(
        _peripheral_forwarding_snapshot(source, target, language, "printer", ipv6=ipv6),
        optional_read(asyncio.to_thread(_resolve_print_mode), timeout=0.5),
    )
    if mode is not None:
        en = language == "en"
        label = _PRINT_MODES[mode][en]
        answer.setdefault("data", {})["configured_mode"] = mode
        answer["message"] += (
            f" Saved print mode — {label}."
            if en
            else f" Zapisany tryb druku — {label}."
        )
        if mode == "audit":
            answer["message"] += (
                " In this mode, print jobs go through the router's IPP proxy."
                if en
                else " W tym trybie zadania druku przechodzą przez proxy IPP routera."
            )
    return answer


async def _peripheral_forwarding_snapshot(
    source: dict,
    target: dict,
    language: str,
    feature: Literal["camera", "printer"],
    *,
    ipv6: bool,
) -> dict:
    from ...infrastructure.validation.validators.unified import validate_mac_address
    from ...network.pinhole_observation import (
        CAMERA_RULES,
        PRINTER_RULES,
        observe_pinhole,
    )

    en = language == "en"
    source_mac = validate_mac_address(source["mac"])
    target_mac = validate_mac_address(target["mac"])
    ruleset = CAMERA_RULES if feature == "camera" else PRINTER_RULES
    chain_label = {
        "camera": ("łańcucha kamer", "camera chain"),
        "printer": ("łańcucha drukarek", "printer chain"),
    }[feature][en]
    family = "IPv6" if ipv6 else "IPv4"
    headline = f"{source['name']} → {target['name']} ({family})."
    addresses = (
        await optional_read(_peripheral_addresses(target_mac, ipv6), timeout=1.1)
        if source_mac and target_mac
        else None
    )
    if not addresses or source_mac is None or target_mac is None:
        message = {
            True: (
                "Odczyt wymaga potwierdzonego adresu IPv6 urządzenia docelowego na moście jego strefy i identyfikatorów obu urządzeń.",
                "The read requires a verified IPv6 address on the destination's zone bridge and both device identifiers.",
            ),
            False: (
                "Odczyt wymaga aktualnej dzierżawy IPv4 urządzenia docelowego i identyfikatorów obu urządzeń.",
                "The read requires the destination's current IPv4 lease and both device identifiers.",
            ),
        }[ipv6][en]
        return {"success": False, "message": f"{headline} {message}"}

    first, *others = addresses
    observation = await optional_read(
        observe_pinhole(ruleset, source_mac, first, *others), timeout=1.5
    )
    checked = await optional_read(_peripheral_addresses(target_mac, ipv6), timeout=1.1)
    if observation is None or addresses != checked:
        message = (
            "The router could not confirm the installed rule for the current destination address."
            if en
            else "Router nie potwierdził reguły zapory dla aktualnego adresu docelowego."
        )
        return {"success": False, "message": f"{headline} {message}"}
    status = observation.status
    port_list = ", ".join(
        [str(port) for port in observation.tcp_ports]
        + [f"{lo}–{hi}" for lo, hi in observation.tcp_port_ranges]
    )
    message = {
        "installed": (
            f"Zapora ma podłączoną regułę TCP dla tej pary. Porty docelowe {port_list}.",
            f"The firewall has a linked TCP rule for this pair. Destination ports {port_list}.",
        ),
        "no_standard_rule": (
            f"Brak rozpoznanej reguły TCP dla tej pary wśród reguł {chain_label}.",
            f"The {chain_label} contains no recognized standard TCP rule for this pair.",
        ),
        "detached": (
            f"Podłączenie {chain_label} do przekazywania ruchu jest niepotwierdzone.",
            f"The {chain_label}'s forwarding link could not be confirmed.",
        ),
    }[status][en]
    return {
        "success": True,
        "message": f"{headline} {message}",
        "data": {
            "basis": f"installed_{feature}_{family.lower()}_rules",
            "address_family": family,
            "status": status,
            "backend": observation.engine,
            "tcp_ports": list(observation.tcp_ports),
            "tcp_port_ranges": [list(span) for span in observation.tcp_port_ranges],
        },
    }


async def describe_camera_credentials(name: str, mac: str, language: str) -> dict:
    from ...infrastructure.validation.validators.unified import validate_mac_address
    from ...network.cameras.credential_vault import configured_on_primary

    en = language == "en"
    identifier = validate_mac_address(mac)
    configured = (
        await optional_read(configured_on_primary(identifier), timeout=1.5)
        if identifier
        else None
    )
    if configured is None:
        message = (
            "ONVIF credential status is unavailable."
            if en
            else "Stan danych logowania ONVIF jest niedostępny."
        )
    elif configured:
        message = (
            "ONVIF credentials are stored."
            if en
            else "Dane logowania ONVIF są zapisane."
        )
    else:
        message = (
            "No ONVIF credentials are stored."
            if en
            else "Brak zapisanych danych logowania ONVIF."
        )
    return {
        "success": configured is not None,
        "message": f"{name}. {message}",
        "data": {"onvif_credentials_configured": configured},
    }


async def camera_grid_snapshot(language: str) -> ExecutionResult:
    from ...core.config import _resolve_camera_mode
    from ...network.cameras.preview import camera_preview_service
    from ..routes.cameras import camera_grid_targets

    en = language == "en"
    operation = "get_camera_grid_status"
    mode, projected = await asyncio.gather(
        optional_read(asyncio.to_thread(_resolve_camera_mode), timeout=1.5),
        optional_read(camera_grid_targets(strict=True), timeout=1.5),
    )
    if mode is None or projected is None:
        message = (
            "Camera preview grid status is unavailable."
            if en
            else "Stan siatki podglądu kamer jest niedostępny."
        )
        return _reply(operation, [message], {})
    targets, truncated = projected
    ages = camera_preview_service.frame_ages() if mode == "preview" else {}
    cached = sum(row.device_mac.lower() in ages for row in targets)
    live = camera_preview_service.live_session() is not None
    label = _CAMERA_MODES[mode][en]
    lines = [
        (
            f"Camera mode — {label}. Grid tiles — {len(targets)}, with a cached frame — {cached}."
            if en
            else f"Tryb kamer — {label}. Kafelki podglądu — {len(targets)}, z zapisaną klatką — {cached}."
        )
    ]
    if truncated:
        lines.append(
            "The grid has reached its tile limit."
            if en
            else "Siatka osiągnęła limit kafelków."
        )
    if live:
        lines.append(
            "The preview manager has an open live session."
            if en
            else "Menedżer podglądu ma otwartą sesję na żywo."
        )
    return _reply(
        operation,
        lines,
        {
            "mode": mode,
            "tile_count": len(targets),
            "cached_frame_count": cached,
            "truncated": truncated,
            "live_session_open": live,
        },
    )


async def describe_camera(name: str, mac: str, language: str) -> dict:
    from ...core.config import _resolve_camera_mode
    from ...infrastructure.validation.validators.unified import validate_mac_address
    from ...network.cameras.preview import camera_preview_service
    from ...network.cameras.store import read_saved_probe

    en = language == "en"
    identifier = validate_mac_address(mac)
    assignment = (
        await optional_read(_peripheral_assignment(identifier), timeout=1.5)
        if identifier
        else None
    )
    if assignment is None:
        message = (
            "The router could not confirm the device's camera assignment."
            if en
            else "Router nie potwierdził przypisania tego urządzenia do obsługi kamer."
        )
        return {"success": False, "message": f"{name}. {message}"}

    data: dict = {
        "camera_target": assignment.camera_target,
        "camera_recorder": assignment.camera_recorder,
    }
    if not assignment.camera_target:
        role = (
            ("przypisano jako rejestrator", "assigned as a recorder")
            if assignment.camera_recorder
            else ("brak przypisania jako kamera", "no camera assignment")
        )
        return {"success": True, "message": f"{name} — {role[en]}.", "data": data}

    mode, probe, lease = await asyncio.gather(
        optional_read(asyncio.to_thread(_resolve_camera_mode), timeout=1.5),
        optional_read(read_saved_probe(identifier), timeout=1.5),
        optional_read(_peripheral_current_lease(identifier), timeout=1.5),
    )
    lines = [f"{name}."]
    if mode is not None:
        data["mode"] = mode
        label = _CAMERA_MODES[mode][en]
        lines.append(
            f"Configured camera mode — {label}."
            if en
            else f"Skonfigurowany tryb kamer — {label}."
        )
    if probe is not None and lease is not None and probe.ip == lease.ip:
        stamp = probe.probed_at.isoformat()
        data.update(
            probe_status="matched_current_lease",
            probed_at=stamp,
            grid_source=probe.grid_source,
            live_transport=probe.live_transport,
        )
        transport = {
            "none": ("brak potwierdzonego podglądu", "no verified preview"),
            "mjpeg": ("MJPEG", "MJPEG"),
            "snapshot_burst": ("seria zdjęć JPEG", "JPEG snapshot burst"),
        }[probe.live_transport][en]
        lines.append(
            f"Saved test at {stamp} for the current lease — {transport}."
            if en
            else f"Zapisany test dla bieżącej dzierżawy z {stamp} — {transport}."
        )
    else:
        data["probe_status"] = "unverified"
        lines.append(
            "No verified saved test for the current lease."
            if en
            else "Brak wiarygodnego zapisu testu dla bieżącej dzierżawy."
        )
    if mode == "preview":
        frame = camera_preview_service.frame(identifier)
        data["cached_frame_age_seconds"] = (
            int(frame.age_sec()) if frame is not None else None
        )
        if frame is not None:
            age = data["cached_frame_age_seconds"]
            lines.append(
                f"Last cached preview frame for this device — {age} s ago."
                if en
                else f"Ostatnia klatka w pamięci podglądu dla tego urządzenia — {age} s temu."
            )
        else:
            lines.append(
                "The preview cache has no frame."
                if en
                else "Pamięć podglądu nie zawiera klatki."
            )
    lines.append(
        "Live camera reachability remains unverified."
        if en
        else "Bieżąca osiągalność kamery pozostaje niezweryfikowana."
    )
    return {"success": True, "message": " ".join(lines), "data": data}


_PRINT_JOB_LABELS = {
    "received": ("odebrane przez pośrednika", "received by the proxy"),
    "persisted": ("zapisane przez pośrednika", "stored by the proxy"),
    "forwarding": ("przekazywane do drukarki", "being forwarded"),
    "completed": ("pośrednik otrzymał odpowiedź HTTP 2xx", "proxy received HTTP 2xx"),
    "failed": ("błąd pośrednika", "proxy failure"),
    "cancelled": ("anulowane", "cancelled"),
    "expired": ("wygasło", "expired"),
}


async def _printer_mode_and_jobs(mac: str):
    from ...core.config import _resolve_print_mode
    from ...network.printing.job_status import read_latest_printer_job

    mode = await asyncio.to_thread(_resolve_print_mode)
    jobs = (
        await optional_read(read_latest_printer_job(mac), timeout=1.5)
        if mode == "audit"
        else None
    )
    return mode, jobs


async def describe_printer(name: str, mac: str, language: str) -> dict:
    from ...infrastructure.validation.validators.unified import validate_mac_address

    en = language == "en"
    identifier = validate_mac_address(mac)
    assignment = (
        await optional_read(_peripheral_assignment(identifier), timeout=1.5)
        if identifier
        else None
    )
    if assignment is None:
        message = (
            "The router could not confirm the device's printing assignment."
            if en
            else "Router nie potwierdził przypisania tego urządzenia do drukowania."
        )
        return {"success": False, "message": f"{name}. {message}"}

    data: dict = {
        "printer_target": assignment.printer_target,
        "printer_consumer": assignment.printer_consumer,
    }
    if not assignment.printer_target:
        label = "no printer assignment" if en else "brak przypisania jako drukarka"
        if assignment.printer_consumer:
            label = (
                "assigned as a printing client"
                if en
                else "przypisano jako klienta drukowania"
            )
        return {"success": True, "message": f"{name} — {label}.", "data": data}

    mode_and_jobs, lease = await asyncio.gather(
        optional_read(_printer_mode_and_jobs(identifier), timeout=2.0),
        optional_read(_peripheral_current_lease(identifier), timeout=1.5),
    )
    mode, jobs = mode_and_jobs or (None, None)
    data.update(mode=mode, current_ipv4_lease_confirmed=lease is not None)
    label = _PRINT_MODES[mode][en] if mode else ("unknown" if en else "nieustalony")
    lines = [
        f"{name}.",
        (
            f"Configured print mode — {label}."
            if en
            else f"Skonfigurowany tryb druku — {label}."
        ),
        (
            (
                "Current IPv4 lease confirmed."
                if en
                else "Potwierdzono bieżącą dzierżawę IPv4."
            )
            if lease is not None
            else (
                "No confirmed current IPv4 lease."
                if en
                else "Brak potwierdzonej bieżącej dzierżawy IPv4."
            )
        ),
    ]
    if mode == "audit":
        _append_printer_jobs(lines, data, jobs, en)
    lines.append(
        "Current reachability and physical printing remain unverified."
        if en
        else "Bieżąca osiągalność drukarki i fizyczne wykonanie wydruku pozostają niezweryfikowane."
    )
    return {"success": True, "message": " ".join(lines), "data": data}


async def _print_proxy_socket(en: bool) -> tuple[str, dict]:
    from ...core.config import get_config
    from ...network.printing.listener_observation import observe_proxy_socket

    port = int(get_config().network.IPP_LISTEN_PORT)
    observed = await optional_read(observe_proxy_socket(port), timeout=None)
    families = list(observed) if isinstance(observed, tuple) else []
    prefix = (
        f"IPP proxy on TCP port {port}" if en else f"Pośrednik IPP na porcie TCP {port}"
    )
    if observed is None:
        state = "unavailable"
        message = (
            "socket inspection unavailable" if en else "odczyt nasłuchu niedostępny"
        )
    elif observed == "missing":
        state = "daemon_missing"
        message = "ippeveprinter is missing" if en else "brak programu ippeveprinter"
    elif families:
        state = "listening"
        versions = ", ".join(f"IPv{family}" for family in families)
        message = f"listening ({versions})" if en else f"nasłuchuje ({versions})"
    else:
        state = "no_socket"
        message = (
            "no matching listening socket"
            if en
            else "brak pasującego gniazda w nasłuchu"
        )
    return f"{prefix} — {message}.", {
        "tcp_listener": {"port": port, "state": state, "families": families}
    }


async def _print_proxy_input(bridge: str | None, en: bool) -> tuple[str, dict]:
    from ...core.config import get_config
    from ...network.printing.listener_observation import observe_listener

    if bridge:
        port = int(get_config().network.IPP_LISTEN_PORT)
        observation = await optional_read(observe_listener(bridge, port), timeout=1.5)
        if observation is not None:
            labels = {
                "linked_rule": ("reguła podłączona", "linked rule"),
                "missing_rule": ("brak rozpoznanej reguły", "no recognized rule"),
                "detached": ("łańcuch niepodłączony", "chain detached"),
                "unavailable": ("brak danych", "unavailable"),
            }
            ipv4 = labels[observation.ipv4][en]
            ipv6 = labels[observation.ipv6][en]
            message = (
                f"Input firewall for assigned bridge {bridge} on TCP port {port}. "
                f"IPv4 — {ipv4}. IPv6 — {ipv6}."
                if en
                else f"Zapora wejściowa dla przypisanego mostu {bridge} na porcie TCP {port}. "
                f"IPv4 — {ipv4}. IPv6 — {ipv6}."
            )
            return message, {
                "input_firewall": {
                    **asdict(observation),
                    "bridge": bridge,
                    "port": port,
                }
            }
    return (
        (
            "The router could not verify the input firewall for the assigned bridge."
            if en
            else "Router nie potwierdził reguł zapory wejściowej dla przypisanego mostu."
        ),
        {"input_firewall": None},
    )


async def describe_print_proxy(name: str, mac: str, language: str) -> dict:
    from ...core.admin_state import household_surface_active
    from ...core.config import _resolve_print_mode
    from ...infrastructure.validation.validators.unified import validate_mac_address
    from ...network.utilities import get_mac_from_ip
    from ...network.zones.manager import zone_manager

    en = language == "en"
    mode = await asyncio.to_thread(_resolve_print_mode)
    data: dict = {"mode": mode}
    if mode != "audit":
        message = (
            f"The IPP proxy is unavailable in the configured mode ({_PRINT_MODES[mode][en]})."
            if en
            else f"Skonfigurowany tryb ({_PRINT_MODES[mode][en]}) nie udostępnia pośrednika IPP."
        )
        return {"success": True, "message": f"{name}. {message}", "data": data}

    data["audit_intake_ready"] = False
    setup_complete = await asyncio.to_thread(household_surface_active)
    data["setup_complete"] = setup_complete
    if not setup_complete:
        message = (
            "The IPP proxy is unavailable until router setup is complete."
            if en
            else "Pośrednik IPP wymaga zakończenia konfiguracji routera."
        )
        return {"success": True, "message": f"{name}. {message}", "data": data}

    manager = getattr(zone_manager, "_print_mode_manager", None)
    data["accepting_jobs"] = manager.accepting_jobs if manager is not None else None
    if data["accepting_jobs"] is not True:
        message = (
            "The proxy manager is unavailable or has paused new print jobs."
            if en
            else "Pośrednik jest niedostępny lub wstrzymał przyjmowanie nowych zadań."
        )
        return {
            "success": manager is not None,
            "message": f"{name}. {message} {_AUDIT_PRINT_INTAKE[en]}",
            "data": data,
        }

    identifier = validate_mac_address(mac)
    assignment = (
        await optional_read(_peripheral_assignment(identifier), timeout=0.8)
        if identifier
        else None
    )
    if identifier is None or assignment is None:
        message = (
            "The router could not confirm the device's active printing assignment."
            if en
            else "Router nie potwierdził aktywnego przypisania urządzenia do drukowania."
        )
        return {"success": False, "message": f"{name}. {message}", "data": data}

    data["printer_consumer"] = assignment.printer_consumer
    if not assignment.printer_consumer:
        message = (
            "The active device assignment has no proxy printing permission."
            if en
            else "Aktywne przypisanie urządzenia nie daje uprawnienia do druku przez pośrednika."
        )
        return {"success": True, "message": f"{name}. {message}", "data": data}

    zone = zone_manager.zones.get(assignment.zone_id)
    bridge = zone.bridge_name if zone is not None else None
    lease, (firewall_message, firewall_data), (socket_message, socket_data) = (
        await asyncio.gather(
            optional_read(_peripheral_current_lease(identifier), timeout=0.8),
            _print_proxy_input(bridge, en),
            _print_proxy_socket(en),
        )
    )
    data.update(firewall_data)
    data.update(socket_data)
    observed_mac = (
        await optional_read(
            get_mac_from_ip(lease.ip, allow_subprocess=False), timeout=0.4
        )
        if lease is not None
        else None
    )
    data["client_identity_verified"] = observed_mac == identifier
    if not data["client_identity_verified"]:
        message = (
            "The device is assigned to the proxy. Its source identity could not be confirmed "
            "from the current DHCP lease and ARP snapshot."
            if en
            else "Urządzenie ma dostęp przypisany w konfiguracji. Brakuje potwierdzenia tożsamości źródła na podstawie bieżącej dzierżawy DHCP i migawki ARP."
        )
    else:
        message = (
            "The device is assigned to the proxy. Its current DHCP lease matches the router's "
            "ARP snapshot."
            if en
            else "Urządzenie ma dostęp przypisany w konfiguracji, a jego bieżąca dzierżawa DHCP zgadza się z migawką ARP routera."
        )
    remaining = (
        "Client reachability, job quota and printer delivery require separate checks."
        if en
        else "Do sprawdzenia pozostają osiągalność z urządzenia, limit zadania i dostarczenie do drukarki."
    )
    return {
        "success": True,
        "message": f"{name}. {message} {firewall_message} {socket_message} {remaining}",
        "data": data,
    }


async def describe_print_quota(name: str, mac: str, language: str) -> dict:
    from ...core.config import _resolve_print_mode
    from ...core.database import get_db
    from ...infrastructure.validation.validators.unified import validate_mac_address
    from ...network.printing.quota import current_usage, daily_limits

    en = language == "en"
    mode = await asyncio.to_thread(_resolve_print_mode)
    data: dict = {"mode": mode}
    if mode != "audit":
        message = (
            "Daily print quotas apply in audited proxy mode."
            if en
            else "Dzienne limity drukowania obowiązują w trybie pośrednika z audytem."
        )
        return {"success": True, "message": f"{name}. {message}", "data": data}

    identifier = validate_mac_address(mac)
    assignment = (
        await optional_read(_peripheral_assignment(identifier), timeout=0.8)
        if identifier
        else None
    )
    if assignment is None:
        message = (
            "The router could not confirm the device's printing assignment."
            if en
            else "Router nie potwierdził przypisania urządzenia do drukowania."
        )
        return {"success": False, "message": f"{name}. {message}", "data": data}
    data["printer_consumer"] = assignment.printer_consumer
    if not assignment.printer_consumer:
        message = (
            "This device has no printing client assignment."
            if en
            else "Urządzenie nie ma przypisania jako klient drukowania."
        )
        return {"success": True, "message": f"{name}. {message}", "data": data}

    page_cap, byte_cap = await daily_limits()
    data.update(page_cap=page_cap, byte_cap=byte_cap)
    db = get_db()
    client = db.redis_backend.client if db.use_redis and db.redis_backend else None
    usage = (
        await optional_read(
            current_usage(redis_client=client, mac=identifier), timeout=0.8
        )
        if client and identifier
        else None
    )
    if usage is None:
        message = (
            "Today's print quota counters are unavailable."
            if en
            else "Dzisiejsze liczniki limitu drukowania są niedostępne."
        )
        return {"success": False, "message": f"{name}. {message}", "data": data}

    pages, bytes_used = usage
    pages_left = max(0, page_cap - pages) if page_cap else None
    bytes_left = max(0, byte_cap - bytes_used) if byte_cap else None
    data.update(
        pages_used=pages,
        bytes_used=bytes_used,
        pages_left=pages_left,
        bytes_left=bytes_left,
    )
    unlimited = "unlimited" if en else "bez limitu"
    page_label = unlimited if pages_left is None else str(pages_left)
    byte_label = unlimited if bytes_left is None else str(bytes_left)
    message = (
        f"Today's proxy quota. Pages used {pages}, remaining {page_label}. "
        f"Bytes used {bytes_used}, remaining {byte_label}."
        if en
        else f"Dzisiejszy limit pośrednika. Użyte strony {pages}, pozostało {page_label}. "
        f"Użyte bajty {bytes_used}, pozostało {byte_label}."
    )
    return {"success": True, "message": f"{name}. {message}", "data": data}


def _append_printer_jobs(lines: list[str], data: dict, summary, en: bool) -> None:
    if summary is None:
        data["job_observation_complete"] = None
        lines.append(
            "The print job records are unavailable."
            if en
            else "Zapisy zadań drukowania są niedostępne."
        )
        return
    data["job_observation_complete"] = summary.complete
    if job := summary.latest:
        stamp = job.created_at.isoformat()
        data["latest_observed_job"] = {"created_at": stamp, "state": job.state}
        label = _PRINT_JOB_LABELS[job.state][en]
        lines.append(
            f"Newest job found, created at {stamp} — {label}."
            if en
            else f"Najnowsze znalezione zadanie utworzono {stamp} — {label}."
        )
    else:
        lines.append(
            "No matching retained job found."
            if en
            else "Brak pasującego zadania w odczytanych zapisach."
        )
    if not summary.complete:
        lines.append(
            "The job reading was partial." if en else "Odczyt zadań był częściowy."
        )


async def printing_devices_snapshot(language: str) -> ExecutionResult:
    from ..routes.printing import _collect_printer_devices

    en = language == "en"
    operation = "get_printing_devices"
    entries = await optional_read(_collect_printer_devices(strict=True), timeout=1.5)
    if entries is None:
        message = (
            "Printing assignments are unavailable."
            if en
            else "Przypisania urządzeń do drukowania są niedostępne."
        )
        return _reply(operation, [message], {})
    targets = [row for row in entries if row.printer_target]
    clients = [row for row in entries if row.printer_consumer]
    active_targets = sum(row.is_active for row in targets)
    active_clients = sum(row.is_active for row in clients)
    names = sorted(
        {
            row.device_name
            for row in targets
            if row.is_active
            and row.device_name
            and row.device_name.casefold() != row.device_mac.casefold()
        },
        key=str.casefold,
    )
    names = [name[:100] for name in names[:5]]
    lines = [
        (
            f"Assigned printers: {len(targets)}, active assignments: {active_targets}. Printing clients: {len(clients)}, active assignments: {active_clients}."
            if en
            else f"Przypisane drukarki: {len(targets)}, aktywne przypisania: {active_targets}. Klienci druku: {len(clients)}, aktywne przypisania: {active_clients}."
        )
    ]
    if names:
        lines.append(", ".join(names) + ".")
    return _reply(
        operation,
        lines,
        {
            "target_count": len(targets),
            "consumer_count": len(clients),
            "active_target_count": active_targets,
            "active_consumer_count": active_clients,
            "active_printer_names_preview": names,
        },
    )


async def printing_config_snapshot(language: str) -> ExecutionResult:
    from ..routes.printing import read_printing_config

    en = language == "en"
    operation = "get_printing_config"
    config = await optional_read(read_printing_config(), timeout=1.5)
    if config is None:
        message = (
            "Printing settings are unavailable."
            if en
            else "Ustawienia drukowania są niedostępne."
        )
        return _reply(operation, [message], {})
    unlimited = "unlimited" if en else "bez limitu"
    pages = str(config.daily_page_quota) if config.daily_page_quota else unlimited
    size = str(config.daily_bytes_quota) if config.daily_bytes_quota else unlimited
    lines = [
        (
            f"Job retention: {config.retention_hours} h. Daily proxy quota per device: {pages} pages, {size} bytes. Drain timeout: {config.drain_timeout_sec} s."
            if en
            else f"Przechowywanie zadań: {config.retention_hours} godz. Dobowy limit pośrednika na urządzenie: strony {pages}, bajty {size}. Czas na dokończenie zadań: {config.drain_timeout_sec} s."
        )
    ]
    return _reply(operation, lines, config.model_dump(exclude={"success"}))


async def printing_jobs_snapshot(language: str) -> ExecutionResult:
    from ...core.config import _resolve_print_mode
    from ...network.printing.job_status import read_print_job_inventory

    en = language == "en"
    operation = "get_printing_jobs"
    mode = await optional_read(asyncio.to_thread(_resolve_print_mode), timeout=1.5)
    if mode is None:
        message = (
            "The print mode is unavailable."
            if en
            else "Tryb drukowania jest niedostępny."
        )
        return _reply(operation, [message], {})
    if mode != "audit":
        message = (
            f"Current mode: {_PRINT_MODES[mode][en]}. Retained job history is available in audit mode."
            if en
            else f"Bieżący tryb: {_PRINT_MODES[mode][en]}. Historia zapisanych zadań jest dostępna w trybie audytu."
        )
        return _reply(operation, [message], {"mode": mode, "history_available": False})
    summary = await optional_read(read_print_job_inventory(), timeout=1.5)
    if summary is None:
        message = (
            "Retained print jobs are unavailable."
            if en
            else "Zapisy zadań drukowania są niedostępne."
        )
        return _reply(operation, [message], {})
    total = sum(summary.counts.values())
    lines = [
        (
            f"Retained jobs found: {total}."
            if en
            else f"Znalezione zapisane zadania: {total}."
        )
    ]
    details = {
        "mode": mode,
        "history_available": True,
        "observed_jobs": total,
        "states": summary.counts,
    }
    _append_printer_jobs(lines, details, summary, en)
    return _reply(operation, lines, details)


async def printing_snapshot(language: str) -> ExecutionResult:
    from ...core.config import _resolve_print_mode
    from ...network.printing.ipp_proxy import in_flight_count

    en = language == "en"
    mode, counts = await asyncio.gather(
        asyncio.to_thread(_resolve_print_mode),
        optional_read(_count_assignments("printer_target", "printer_consumer")),
    )
    label = _PRINT_MODES[mode][en]
    lines = [
        (
            f"Configured print mode — {label}."
            if en
            else f"Skonfigurowany tryb druku — {label}."
        )
    ]
    details: dict = {"mode": mode, "audit_intake_ready": False}
    _append_assignments(
        lines,
        details,
        counts,
        {
            "printer_target": "Assigned printers" if en else "Przypisane drukarki",
            "printer_consumer": (
                "Assigned printing clients" if en else "Przypisane urządzenia drukujące"
            ),
        },
        en,
    )
    if mode == "audit":
        lines.append(_AUDIT_PRINT_INTAKE[en])
        jobs, (socket_message, socket_data) = await asyncio.gather(
            optional_read(in_flight_count()), _print_proxy_socket(en)
        )
        lines.append(socket_message)
        details.update(socket_data)
        if jobs is None:
            lines.append(
                "Proxy job count is unavailable."
                if en
                else "Liczba zadań pośrednika jest niedostępna."
            )
        else:
            details["in_flight_proxy_jobs"] = jobs
            lines.append(
                f"Jobs currently handled by the proxy — {jobs}."
                if en
                else f"Zadania obsługiwane teraz przez pośrednik — {jobs}."
            )
    return _reply("get_printing_status", lines, details)
