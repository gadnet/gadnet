import asyncio

from ...network.smart_home.firewall_observation import Peer, observe_mdns_firewall
from .status_sources import optional_read


async def _device_participation(mac: str) -> dict | None:
    from ...network.smart_home.participants import has_mac, is_mdns_participant
    from ...network.zones.manager import zone_manager

    service = zone_manager.device_service
    if not mac or service is None:
        return None
    zone_id, assignment = await service.find_active_device_by_mac(mac)
    if assignment is None or zone_id is None:
        return None
    zone = zone_manager.zones.get(zone_id)
    return {
        "zone": zone_id,
        "bridge": zone.bridge_name if zone else None,
        "participant": has_mac(assignment) and is_mdns_participant(assignment),
    }


async def _append_firewall_evidence(
    lines: list[str],
    details: dict,
    peers: tuple[Peer, Peer],
    names: tuple[str, str],
    en: bool,
) -> None:
    observation = await optional_read(observe_mdns_firewall(peers), timeout=1.5)
    if observation is None or observation[0] is None:
        lines.append(
            "The installed mDNS input rules are unavailable."
            if en
            else "Odczyt wgranych reguł wejściowych mDNS jest niedostępny."
        )
        return
    _, readings = observation
    matches = {
        family: values
        for reading in readings
        for family, values in (reading.input_membership or {}).items()
    }
    labels = {
        True: ("reguła znaleziona", "rule found"),
        False: ("brak reguły", "rule absent"),
        None: ("reguła niepotwierdzona", "rule unverified"),
    }
    heading = (
        "mDNS allow rules to the router"
        if en
        else "Reguły zezwalające na mDNS do routera"
    )
    evidence = {}
    for family in ("IPv4", "IPv6"):
        source, destination = matches.get(family, (None, None))
        evidence[family] = {"source": source, "destination": destination}
        lines.append(
            f"{heading}, {family}. {names[0]} — {labels[source][en]}. "
            f"{names[1]} — {labels[destination][en]}."
        )
    details["firewall_input"] = evidence


async def mdns_device_path_snapshot(
    source: dict, destination: dict, language: str
) -> dict:
    from ...core.config import _resolve_mdns_reflector_enabled
    from ...network.smart_home.mdns_reflector import read_saved_reflector_config
    from ..routes.smart_home import avahi_service_running

    left, right, master, running, saved = await asyncio.gather(
        optional_read(_device_participation(source["mac"]), timeout=1.5),
        optional_read(_device_participation(destination["mac"]), timeout=1.5),
        optional_read(asyncio.to_thread(_resolve_mdns_reflector_enabled), timeout=1.5),
        avahi_service_running(),
        optional_read(asyncio.to_thread(read_saved_reflector_config), timeout=1.5),
    )
    en = language == "en"
    lines = [f"{source['name']} → {destination['name']}."]
    details: dict = {
        "source": left,
        "destination": right,
        "master_enabled": master,
        "avahi_running": running,
    }
    if not left or not right or not left["bridge"] or not right["bridge"]:
        lines.append(
            "The active bridge assignment for one or both devices is unavailable."
            if en
            else "Brakuje bieżącego przypisania mostu dla co najmniej jednego urządzenia."
        )
    elif left["bridge"] == right["bridge"]:
        details["same_bridge"] = True
        lines.append(
            "Both devices are assigned to the same bridge."
            if en
            else "Oba urządzenia są przypisane do tego samego mostu."
        )
    else:
        details["same_bridge"] = False
        bridges = {left["bridge"], right["bridge"]}
        if saved and (
            saved.denied_interfaces & bridges or saved.allowed_interfaces is not None
        ):
            details["both_bridges_listed"] = (
                not bool(bridges & saved.denied_interfaces)
                and saved.allowed_interfaces is not None
                and bridges <= saved.allowed_interfaces
            )
            lines.append(
                (
                    "Both bridges are listed in the saved Avahi file."
                    if details["both_bridges_listed"]
                    else "The saved Avahi file excludes at least one bridge."
                )
                if en
                else (
                    "Oba mosty figurują w zapisanym pliku Avahi."
                    if details["both_bridges_listed"]
                    else "Zapisany plik Avahi pomija co najmniej jeden z mostów."
                )
            )
        elif saved:
            lines.append(
                "The saved Avahi file has no explicit interface list."
                if en
                else "Zapisany plik Avahi nie zawiera jawnej listy interfejsów."
            )
        for endpoint, evidence in ((source, left), (destination, right)):
            if not evidence["participant"]:
                lines.append(
                    f"{endpoint['name']} is outside the configured mDNS participant list."
                    if en
                    else f"{endpoint['name']} nie należy do skonfigurowanej listy uczestników mDNS."
                )
        await _append_firewall_evidence(
            lines,
            details,
            ((left["bridge"], source["mac"]), (right["bridge"], destination["mac"])),
            (source["name"], destination["name"]),
            en,
        )
    if saved is not None:
        details["saved_reflector_enabled"] = saved.enabled
        details["saved_service_filters"] = list(saved.service_filters)
        details["additional_filters_configured"] = saved.has_other_filters
        if not saved.enabled:
            lines.append(
                "The saved Avahi file has reflection disabled."
                if en
                else "Zapisany plik Avahi ma wyłączone przekazywanie mDNS."
            )
        if saved.service_filters:
            types = ", ".join(saved.service_filters)
            lines.append(
                f"Service filters in the saved file — {types}."
                if en
                else f"Filtry usług w zapisanym pliku — {types}."
            )
        if saved.has_other_filters:
            lines.append(
                "The saved file also contains filters outside the service type list."
                if en
                else "Zapisany plik zawiera też filtry spoza listy typów usług."
            )
    else:
        lines.append(
            "The saved Avahi file is unavailable."
            if en
            else "Zapisany plik Avahi jest niedostępny."
        )
    if master is False:
        lines.append(
            "The router's mDNS switch is off."
            if en
            else "Przełącznik mDNS w ustawieniach routera jest wyłączony."
        )
    service = {
        True: ("Usługa Avahi działa.", "The Avahi service is running."),
        False: ("Usługa Avahi jest zatrzymana.", "The Avahi service is stopped."),
        None: (
            "Stan usługi Avahi jest niedostępny.",
            "Avahi service state is unavailable.",
        ),
    }
    lines.append(service[running][en])
    lines.append(
        "Discovery from the device remains unverified."
        if en
        else "Wykrywanie z urządzenia pozostaje niepotwierdzone."
    )
    return {
        "success": any(
            value is not None for value in (left, right, master, running, saved)
        ),
        "message": "\n".join(lines),
        "data": details,
    }
