import asyncio
from datetime import UTC, datetime
from ipaddress import IPv4Address
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ...network.reachability import (
    ReachabilityPath,
    _mac,
    build_reachability_context,
    evaluate_internet,
    evaluate_path,
)
from .status_sources import optional_read

_ACCESS = {
    "full": ("dopuszczone", "allowed"),
    "limited": ("ograniczone", "limited"),
    "none": ("zablokowane", "blocked"),
}
_REASONS = {
    "same_zone": ("wspólna strefa", "same zone"),
    "zone_matrix_allows": (
        "reguła strefy dopuszcza dostęp",
        "zone policy allows access",
    ),
    "zone_matrix_denies": ("reguła strefy blokuje dostęp", "zone policy blocks access"),
    "zone_matrix_undeclared": (
        "brak reguły między strefami",
        "no rule between the zones",
    ),
    "isolation_zone_peers": (
        "izolacja klientów w strefie",
        "intra-zone client isolation",
    ),
    "isolated_source": ("izolacja urządzenia źródłowego", "source device isolation"),
    "isolated_target": (
        "izolacja urządzenia docelowego",
        "destination device isolation",
    ),
    "browser_only_source": (
        "źródło w trybie GADNET Browser",
        "source in GADNET Browser mode",
    ),
    "browser_only_target": (
        "cel w trybie GADNET Browser",
        "destination in GADNET Browser mode",
    ),
    "connection_rule_allows": (
        "reguła urządzenia dopuszcza dostęp",
        "device rule allows access",
    ),
    "connection_rule_allows_unscoped": (
        "ogólna reguła urządzenia dopuszcza dostęp",
        "a broad device rule allows access",
    ),
    "connection_rule_blocks": (
        "reguła urządzenia blokuje dostęp",
        "device rule blocks access",
    ),
    "printer_pinhole": ("wyjątek drukowania", "printing exception"),
    "camera_pinhole": ("wyjątek dla kamery", "camera exception"),
}
_INCOMPLETE = {
    "isolation_unknown",
    "browser_only_unknown",
    "connection_rules_unknown",
    "printer_pinholes_unknown",
    "camera_pinholes_unknown",
    "zones_unavailable",
}
_WAN_INCOMPLETE = {
    "isolation_unknown",
    "browser_only_unknown",
    "connection_rules_unknown",
    "zones_unavailable",
}
_WAN_RESULTS = {
    "blocked": (
        "polityka blokuje bezpośredni dostęp do internetu",
        "policy blocks direct internet access",
    ),
    "limited": (
        "polityka ogranicza bezpośredni dostęp do internetu",
        "policy limits direct internet access",
    ),
    "allowed": (
        "polityka dopuszcza bezpośredni dostęp do internetu",
        "policy allows direct internet access",
    ),
}
_WAN_REASONS = {
    "isolated_source": ("izolacja urządzenia", "device isolation"),
    "browser_only_source": ("tryb GADNET Browser", "GADNET Browser mode"),
    "zone_internet_denied": ("blokada w strefie", "blocked by the zone"),
    "internet_policy_blocked": ("aktywna reguła blokująca", "active blocking rule"),
    "internet_policy_allowlist": ("lista dozwolonych celów", "destination allowlist"),
    "connection_rule_blocks": ("blokada usług", "service restrictions"),
}
_DESTINATION_REASONS = {
    "zone_off": (
        "Strefa blokuje bezpośredni dostęp do internetu.",
        "The zone blocks direct internet access.",
    ),
    "rule_blocks": (
        "Zastosowana reguła blokuje bezpośredni dostęp do internetu.",
        "The applied rule blocks direct internet access.",
    ),
    "profile_matches": (
        "Adres i port pasują do zastosowanego profilu.",
        "The address and port match an applied profile.",
    ),
    "outside_profiles": (
        "Adres i port są poza zastosowanymi profilami.",
        "The address and port fall outside the applied profiles.",
    ),
    "no_restriction": (
        "Polityka dostępu do internetu nie ogranicza tego celu.",
        "The applied Internet Access policy permits this destination.",
    ),
}
_FORWARD_STRUCTURE = {
    "matches": (
        "Główne łańcuchy przekazywania są połączone w oczekiwanej kolejności.",
        "The main forwarding chains are linked in the expected order.",
    ),
    "mismatch": (
        "Połączenia głównych łańcuchów przekazywania odbiegają od oczekiwanego układu.",
        "The main forwarding chain links differ from the expected layout.",
    ),
    "unsupported": (
        "To sprawdzenie struktury zapory wymaga aktywnego nftables.",
        "This firewall structure check requires an active nftables backend.",
    ),
    "not_applicable": (
        "Sprawdzenie dotyczy reguł używanych po pierwszej konfiguracji routera.",
        "This check covers the firewall rules used after first-time setup.",
    ),
    "unknown": (
        "Nie udało się potwierdzić struktury zapory.",
        "The firewall structure could not be verified.",
    ),
}


async def device_firewall_snapshot(name: str, mac: str, language: str) -> dict:
    from ...core.admin_state import is_admin_configured
    from ...network.firewall_verification import check_forward_structure
    from ...network.ui.network_map import _normalize_mac

    en = language == "en"
    subject = _normalize_mac(mac)
    if subject is None:
        message = (
            "The device's network identifier could not be verified."
            if en
            else "Nie udało się potwierdzić identyfikatora sieciowego urządzenia."
        )
        return {"success": False, "message": f"{name}. {message}"}
    enforced = await optional_read(is_admin_configured(), timeout=0.5)
    result = (
        await optional_read(
            check_forward_structure(enforced=enforced, device_mac=subject), timeout=6.2
        )
        if enforced is not None
        else None
    )
    status = result.status if result is not None else "unknown"
    heading = f"{name}. {_FORWARD_STRUCTURE[status][en]}"
    if result is None or status not in {"matches", "mismatch"}:
        return {
            "success": status == "not_applicable",
            "message": heading,
            "data": {"basis": "installed_forwarding_structure", "dispatch": status},
        }
    data = {
        "basis": "installed_forwarding_structure",
        "dispatch": status,
        "owner_order": result.owner_dispatch_status,
    }
    lines = [heading]
    if result.owner_dispatch_status == "mismatch":
        lines.append(
            "The order inside the forwarding chains differs from the expected layout."
            if en
            else "Kolejność wewnątrz łańcuchów przekazywania odbiega od oczekiwanego układu."
        )
    if rules := result.connection_rules:
        data["rule_records"] = rules.status
        data["rule_conditions"] = rules.condition_status
        data["checked_rules"] = rules.checked_rules
        data["missing_rules"] = len(rules.missing_rule_ids)
        data["mismatched_rules"] = len(rules.mismatched_rule_ids)
        data["mismatched_conditions"] = len(rules.mismatched_condition_ids)
        data["unknown_conditions"] = len(rules.unknown_condition_ids)
        lines.append(
            _FIREWALL_RECORDS[rules.status][en].format(count=rules.checked_rules)
        )
        if rules.status in {"present", "mismatch"}:
            lines.append(_FIREWALL_CONDITIONS[rules.condition_status][en])
    return {"success": True, "message": "\n".join(lines), "data": data}


_FIREWALL_RECORDS = {
    "present": (
        "Wszystkie sprawdzone reguły połączeń tego urządzenia są załadowane. Liczba reguł: {count}.",
        "All checked connection rules for this device are installed. Rules checked: {count}.",
    ),
    "mismatch": (
        "Wśród sprawdzonych reguł połączeń są braki lub różnice w zaporze. Liczba reguł: {count}.",
        "Some checked connection rules are missing or differ in the firewall. Rules checked: {count}.",
    ),
    "unknown": (
        "Nie udało się porównać zapisanych reguł połączeń tego urządzenia.",
        "The saved connection rules for this device could not be compared.",
    ),
    "not_applicable": (
        "Brak zapisanych identyfikatorów aktywnych reguł połączeń dla tego urządzenia.",
        "There are no recorded identifiers for active connection rules for this device.",
    ),
}
_FIREWALL_CONDITIONS = {
    "matches": (
        "Sprawdzone warunki reguł są zgodne.",
        "The checked rule conditions match.",
    ),
    "mismatch": ("Warunki części reguł są różne.", "Some rule conditions differ."),
    "unknown": (
        "Zgodność części warunków pozostaje niepotwierdzona.",
        "Some rule conditions could not be verified.",
    ),
    "not_applicable": (
        "Porównanie warunków jest niedostępne.",
        "Condition comparison is unavailable.",
    ),
}


def _format_path(
    source: str, target: str, path: ReachabilityPath, en: bool
) -> tuple[str, dict]:
    codes = list(dict.fromkeys(reason.code for reason in path.reasons))
    reasons = [_REASONS[code][en] for code in codes if code in _REASONS]
    message = f"{source} → {target} — {_ACCESS[path.access][en]}"
    if reasons:
        message += f" ({', '.join(reasons[:2])})"
    if path.allowed_ports:
        label = "allowed services" if en else "dozwolone usługi"
        message += f", {label} {', '.join(path.allowed_ports[:4])}"
    if path.blocked_ports:
        label = "blocked services" if en else "blokowane usługi"
        message += f", {label} {', '.join(path.blocked_ports[:4])}"
    details = {
        "source": source,
        "destination": target,
        "access": path.access,
        "reason_codes": codes,
        "allowed_ports": path.allowed_ports,
        "blocked_ports": path.blocked_ports,
    }
    return message + ".", details


async def device_access_snapshot(source: dict, target: dict, language: str) -> dict:
    en = language == "en"
    source_mac, target_mac = _mac(source["mac"]), _mac(target["mac"])
    ctx = await optional_read(
        build_reachability_context(peer_macs=frozenset({source_mac, target_mac}))
    )
    src = ctx.peers.get(source_mac) if ctx else None
    dst = ctx.peers.get(target_mac) if ctx else None
    if (
        ctx is None
        or not ctx.enforced
        or ctx.notes & _INCOMPLETE
        or {source_mac, target_mac} & ctx.unresolved_rule_devices
        or (
            src is None
            or dst is None
            or src.infrastructure
            or dst.infrastructure
            or not src.ip
            or not dst.ip
            or src.enforced_zone not in ctx.zones
            or dst.enforced_zone not in ctx.zones
        )
    ):
        return {
            "success": False,
            "message": (
                "The router lacks enough policy evidence for these two devices."
                if en
                else "Router nie ma wystarczających danych o regułach dla tych dwóch urządzeń."
            ),
        }
    outbound = _format_path(
        source["name"], target["name"], evaluate_path(src, dst, ctx), en
    )
    inbound = _format_path(
        target["name"], source["name"], evaluate_path(dst, src, ctx), en
    )
    intro = (
        "Router policy for new connections."
        if en
        else "Polityka routera dla nowych połączeń."
    )
    return {
        "success": True,
        "message": f"{intro} {outbound[0]} {inbound[0]}",
        "data": {"basis": "router_policy", "directions": [outbound[1], inbound[1]]},
    }


def _pause_stamp(deadline: datetime) -> str:
    from ...auth.models import WeeklySchedule

    try:
        local = deadline.astimezone(ZoneInfo(WeeklySchedule().timezone))
    except (ValueError, ZoneInfoNotFoundError):
        local = deadline
    return local.strftime("%Y-%m-%d %H:%M:%S %Z")


async def _pause_device_zone(mac: str) -> str | None:
    from ...network.zones.manager import zone_manager
    from .device_network_state import dns_lease_evidence

    lease = await optional_read(dns_lease_evidence(mac), timeout=0.2)
    if lease is None:
        return None
    return await optional_read(zone_manager.get_zone_for_ip(lease.ip), timeout=0.2)


async def internet_pause_snapshot(
    name: str, target: str, language: str, *, scope: str = "device"
) -> dict:
    from ...network.internet_access.temporary import (
        DevicePauses,
        device_pauses,
        pause_deadline,
    )

    en = language == "en"
    scope_labels = {
        "zone": ("Strefa", "Zone"),
        "user": ("Konto", "Account"),
        "role": ("Rola", "Role"),
    }
    if scope in scope_labels:
        name = f"{scope_labels[scope][en]} {name}"
    basis = (
        "saved_device_internet_pause"
        if scope == "device"
        else "saved_scoped_internet_pause"
    )
    data: dict = {"basis": basis, "scope": scope, "pause_status": "unavailable"}

    async def read() -> DevicePauses:
        if not target:
            raise ValueError("Pause target unavailable")
        if scope == "device":
            return await device_pauses(target, lambda: _pause_device_zone(target))
        return DevicePauses(own=await pause_deadline(scope, target))

    result = await optional_read(read(), timeout=1.0)
    if result is None:
        message = (
            "The saved internet pause could not be verified."
            if en
            else "Nie udało się potwierdzić zapisanej pauzy internetu."
        )
    elif result.inherited:
        now = datetime.now(UTC)
        rows = []
        summaries = []
        for item in result.inherited:
            label = scope_labels[item.scope][en]
            stamp = _pause_stamp(item.expires_at)
            due = item.expires_at <= now
            rows.append(
                {
                    "scope": item.scope,
                    "target": item.target,
                    "expires_at": item.expires_at.isoformat(),
                    "pause_status": "due" if due else "scheduled",
                }
            )
            when = (
                ("deadline passed at" if en else "termin minął")
                if due
                else ("pause ends at" if en else "pauza do")
            )
            summaries.append(f"{label} {item.target} — {when} {stamp}.")
        data.update(
            basis="applied_internet_access_plan",
            pause_status="inherited",
            inherited_pauses=rows,
            other_blocker=result.other_blocker,
        )
        message = " ".join(summaries)
        if result.other_blocker:
            message += (
                " Another blocking rule also applies."
                if en
                else " Obowiązuje też inna reguła blokująca."
            )
        else:
            message += (
                " Other access controls still apply."
                if en
                else " Nadal obowiązują pozostałe zasady dostępu."
            )
    elif (deadline := result.own) is None:
        data["pause_status"] = "absent"
        message = (
            "There is no saved temporary internet pause for this target."
            if en
            else "Dla tego celu nie zapisano czasowej pauzy internetu."
        )
        if result.other_blocker:
            data.update(basis="applied_internet_access_plan", other_blocker=True)
            message += (
                " The applied policy has a block without a saved pause deadline."
                if en
                else " Zastosowana polityka obejmuje blokadę bez zapisanego terminu pauzy."
            )
    else:
        pending = deadline > datetime.now(UTC)
        data.update(
            pause_status="scheduled" if pending else "due",
            expires_at=deadline.isoformat(),
        )
        stamp = _pause_stamp(deadline)
        if pending:
            message = (
                f"The saved internet pause is due to end at {stamp}. Other access rules still apply."
                if en
                else f"Zapisana pauza internetu ma się zakończyć {stamp}. Nadal obowiązują pozostałe reguły dostępu."
            )
        else:
            message = (
                f"The saved deadline passed at {stamp}. The pause is still recorded."
                if en
                else f"Zapisany termin minął {stamp}. Pauza wciąż jest zapisana w regułach."
            )
    return {
        "success": result is not None,
        "message": f"{name}. {message}",
        "data": data,
    }


async def device_internet_snapshot(name: str, mac: str, language: str) -> dict:
    from ...network.internet_access.service import stable_applied_plan

    mac = _mac(mac)
    en = language == "en"
    unknown = (
        "The router lacks enough policy evidence for direct internet access."
        if en
        else "Router nie ma wystarczających danych o polityce bezpośredniego dostępu do internetu."
    )
    ctx = (
        await optional_read(
            build_reachability_context(peer_macs=frozenset({mac}), wan_only=True)
        )
        if mac
        else None
    )
    src = ctx.peers.get(mac) if ctx else None
    if (
        ctx is None
        or not ctx.enforced
        or ctx.notes & _WAN_INCOMPLETE
        or src is None
        or src.infrastructure
        or not src.ip
        or src.enforced_zone not in ctx.zones
    ):
        return {"success": False, "message": f"{name}. {unknown}"}
    ctx.internet_plan = stable_applied_plan()
    result = evaluate_internet(src, ctx)
    if result.allowed and ctx.internet_plan is None:
        return {"success": False, "message": f"{name}. {unknown}"}
    codes = list(dict.fromkeys(reason.code for reason in result.reasons))
    ports = sorted(
        {
            port
            for reason in result.reasons
            if reason.code == "connection_rule_blocks"
            for port in reason.ports
        }
    )
    verdict = (
        "blocked"
        if not result.allowed
        else "limited" if ports or "internet_policy_allowlist" in codes else "allowed"
    )
    reasons = ", ".join(
        _WAN_REASONS[code][en] for code in codes if code in _WAN_REASONS
    )
    message = f"{name} — {_WAN_RESULTS[verdict][en]}"
    if reasons:
        message += f" ({reasons})"
    return {
        "success": True,
        "message": message + ".",
        "data": {
            "basis": "router_policy",
            "access": verdict,
            "reason_codes": codes,
            "blocked_ports": ports,
        },
    }


async def device_internet_runtime_snapshot(name: str, mac: str, language: str) -> dict:
    from ...network.internet_access.observation import observe_ipv4_policy
    from ...network.zones.manager import zone_manager
    from .device_routing import _device_ingress

    en = language == "en"
    ingress = await optional_read(_device_ingress(mac), timeout=1.5)
    if ingress is None:
        message = (
            "The current IPv4 lease and input bridge could not be confirmed."
            if en
            else "Nie udało się potwierdzić bieżącej dzierżawy IPv4 i mostu wejściowego."
        )
        return {"success": False, "message": f"{name}. {message}"}
    source, bridge = ingress
    zone = await optional_read(zone_manager.get_zone_for_ip(str(source)), timeout=0.3)
    state = (
        await optional_read(observe_ipv4_policy(mac, source, bridge, zone), timeout=1.5)
        if zone
        else None
    )
    if not state or state["path"] == "unavailable":
        message = (
            "The router could not read the installed IPv4 Internet Access rules."
            if en
            else "Nie udało się odczytać załadowanych reguł dostępu do internetu IPv4."
        )
        return {"success": False, "message": f"{name}. {message}"}
    if state["path"] == "incomplete":
        message = (
            "The expected chain links for the IPv4 Internet Access policy are incomplete."
            if en
            else "W regułach IPv4 brakuje połączenia między łańcuchami polityki dostępu do internetu."
        )
    elif state["scope"] is None:
        message = (
            "The IPv4 Internet Access chains are linked. The read found no tagged accept or reject rule for this device or its zone in those chains."
            if en
            else "Łańcuchy dostępu do internetu IPv4 są połączone. Brak w nich oznaczonej reguły zezwalającej lub odrzucającej dla urządzenia i jego strefy."
        )
    else:
        scope = {"device": ("urządzenia", "device"), "zone": ("strefy", "zone")}[
            state["scope"]
        ][en]
        accepts, rejects = state["accept_rules"], state["reject_rules"]
        message = (
            f"The linked IPv4 Internet Access chains contain a {scope} policy with {accepts} accept rules and {rejects} reject rules."
            if en
            else f"W połączonych łańcuchach dostępu do internetu IPv4 jest polityka dla {scope}. Liczba reguł zezwalających to {accepts}, a odrzucających {rejects}."
        )
    return {
        "success": True,
        "message": f"{name}. {message}",
        "data": {"basis": "installed_ipv4_internet_access", **state},
    }


async def device_internet_destination_snapshot(
    name: str,
    mac: str,
    destination: str | None,
    port: int | None,
    language: str,
    *,
    protocol: Literal["tcp", "udp"] | None = None,
) -> dict:
    from ...network.dns_filter.conditional_destination import observe_destination_drops
    from ...network.internet_access.service import preview_destination
    from ...network.zones.manager import zone_manager
    from .device_routing import _device_ingress

    en = language == "en"
    try:
        address = IPv4Address(destination or "")
        if not address.is_global or address.is_multicast:
            raise ValueError("A public IPv4 address is required")
    except ValueError:
        message = (
            "Enter a public IPv4 destination."
            if en
            else "Podaj publiczny adres IPv4 celu."
        )
        return {"success": False, "message": f"{name}. {message}"}
    if port is None or not 1 <= port <= 65535:
        message = (
            "Enter one port from 1 to 65535 and, optionally, one protocol, TCP or UDP."
            if en
            else "Podaj jeden port od 1 do 65535 i opcjonalnie jeden protokół, TCP lub UDP."
        )
        return {"success": False, "message": f"{name}. {message}"}
    ingress = await optional_read(_device_ingress(mac), timeout=1.5)
    zone = (
        await optional_read(zone_manager.get_zone_for_ip(str(ingress[0])), timeout=0.3)
        if ingress is not None
        else None
    )
    if ingress is None or not zone:
        message = (
            "The current IPv4 lease and zone could not be confirmed."
            if en
            else "Nie udało się potwierdzić bieżącej dzierżawy IPv4 i strefy."
        )
        return {"success": False, "message": f"{name}. {message}"}
    result, conditional = await asyncio.gather(
        optional_read(
            preview_destination(zone_id=zone, mac=mac, address=address, port=port),
            timeout=2.5,
        ),
        optional_read(
            observe_destination_drops(ingress[0], address, port), timeout=1.5
        ),
    )
    service = f"{port}/{protocol.upper()}" if protocol else str(port)
    target = f"{name} → {address}:{service}."
    if await optional_read(_device_ingress(mac), timeout=1.5) != ingress:
        message = (
            "The device's lease or bridge could not be confirmed after the check."
            if en
            else "Po sprawdzeniu nie udało się potwierdzić tej samej dzierżawy lub mostu urządzenia."
        )
        return {"success": False, "message": f"{target} {message}"}
    details = {
        "basis": "applied_ipv4_internet_access",
        "destination": str(address),
        "port": port,
    }
    if protocol:
        details["protocol"] = protocol
    lines = [target]
    policy_known = result is not None and result.verdict != "unknown"
    if result is not None and policy_known:
        details.update(verdict=result.verdict, reason=result.reason)
        lines.append(_DESTINATION_REASONS[result.reason][en])
    else:
        lines.append(
            "The applied Internet Access policy could not be confirmed for this destination."
            if en
            else "Nie udało się potwierdzić zastosowanej polityki dostępu do internetu dla tego celu."
        )
    if conditional is None:
        lines.append(
            "The live conditional forwarding rules could not be checked."
            if en
            else "Odczyt warunkowych reguł przekazywania pakietów jest niedostępny."
        )
    else:
        matching_protocols = [
            candidate
            for candidate in conditional.port_protocols
            if protocol is None or candidate == protocol
        ]
        details["conditional_forwarding"] = {
            "address_match": conditional.address,
            "port_protocols": matching_protocols,
        }
        if conditional.address:
            lines.append(
                "An attached conditional drop rule matches the source and destination addresses."
                if en
                else "Podpięta warunkowa reguła blokady obejmuje adres źródłowy i docelowy."
            )
        if matching_protocols:
            protocols = ", ".join(candidate.upper() for candidate in matching_protocols)
            lines.append(
                f"An attached conditional drop rule matches this device and destination port for {protocols}."
                if en
                else f"Podpięta warunkowa reguła blokady obejmuje to urządzenie i port docelowy dla {protocols}."
            )
        if not (conditional.address or matching_protocols):
            lines.append(
                "The attached conditional forwarding rules have no matching drop."
                if en
                else "Podpięte warunkowe reguły przekazywania nie zawierają pasującej blokady."
            )
    lines.append(
        "Connectivity remains unverified."
        if en
        else "Osiągalność celu pozostaje niezweryfikowana."
    )
    return {
        "success": policy_known or conditional is not None,
        "message": " ".join(lines),
        "data": details,
    }


async def device_internet_refusals_snapshot(name: str, mac: str, language: str) -> dict:
    from ...network.internet_access.learning import device_refusal_summary

    en = language == "en"
    data = await optional_read(device_refusal_summary(mac), timeout=1.5)
    if data is None:
        message = (
            "The device's saved Internet Access refusals are unavailable."
            if en
            else "Zapis odmów dostępu do internetu dla urządzenia jest niedostępny."
        )
        return {"success": False, "message": f"{name}. {message}"}
    if data["state"] == "no_device_rule":
        message = (
            "The device has no individual Internet Access rule for this history."
            if en
            else "Urządzenie nie ma własnej reguły dostępu do internetu dla tego odczytu."
        )
    elif data["state"] == "learning_off":
        message = (
            "Refusal recording is inactive for the device's individual Internet Access rule."
            if en
            else "Zbieranie odmów jest nieaktywne dla własnej reguły dostępu urządzenia do internetu."
        )
    elif stamp := data["last_observed_at"]:
        count = data["distinct_destinations"]
        message = (
            f"The device's current Internet Access rule has refusals for {count} distinct destinations. Last observation {stamp}."
            if en
            else f"W zapisach obecnej reguły urządzenia są odmowy dostępu. Liczba różnych celów to {count}. Ostatnia obserwacja {stamp}."
        )
    else:
        message = (
            "The current device rule has no retained refusal observations since its last edit."
            if en
            else "Brak zachowanych obserwacji odmowy od ostatniej zmiany własnej reguły urządzenia."
        )
    return {
        "success": True,
        "message": f"{name}. {message}",
        "data": {"basis": "recorded_internet_access_refusals", **data},
    }
