import asyncio
import re
import time
from datetime import UTC, datetime

from .dispatcher import ExecutionResult
from .inventory_index import normalized
from .status_sources import optional_read, read_command_json_rows

_WIFI_STATES = {
    "started": ("Punkt dostępowy Wi-Fi działa.", "The Wi-Fi access point is running."),
    "stopped": (
        "Punkt dostępowy Wi-Fi jest zatrzymany.",
        "The Wi-Fi access point is stopped.",
    ),
    "starting": (
        "Punkt dostępowy Wi-Fi uruchamia się.",
        "The Wi-Fi access point is starting.",
    ),
    "stopping": (
        "Punkt dostępowy Wi-Fi zatrzymuje się.",
        "The Wi-Fi access point is stopping.",
    ),
    "crashed": ("Usługa Wi-Fi uległa awarii.", "The Wi-Fi service crashed."),
    "unknown": (
        "Stan punktu dostępowego Wi-Fi jest niedostępny.",
        "The Wi-Fi access point status is unavailable.",
    ),
}
_WIFI_SERVICE_LABELS = {
    "started": ("uruchomiona", "started"),
    "stopped": ("zatrzymana", "stopped"),
    "starting": ("uruchamia się", "starting"),
    "stopping": ("zatrzymuje się", "stopping"),
    "crashed": ("uległa awarii", "crashed"),
}
_AP_HEALTH_LABELS = {
    "ENABLED": ("włączony według hostapd", "enabled according to hostapd"),
    "DISABLED": ("wyłączony według hostapd", "disabled according to hostapd"),
    "UNINITIALIZED": ("jeszcze niezainicjalizowany", "not yet initialized"),
    "COUNTRY_UPDATE": ("aktualizacja ustawień kraju", "updating country settings"),
    "ACS": ("automatyczny wybór kanału", "selecting a channel automatically"),
    "HT_SCAN": (
        "skanowanie kanałów przed uruchomieniem",
        "scanning channels before start",
    ),
    "DFS": ("oczekiwanie związane z DFS", "waiting on DFS"),
    "NO_IR": (
        "kanał nie pozwala rozpocząć transmisji",
        "channel prohibits initiating transmissions",
    ),
    None: ("brak odczytu stanu z hostapd", "no state reading from hostapd"),
}
_LINK_STATES = {
    True: ("sygnał na łączu", "link detected"),
    False: ("brak sygnału na łączu", "no link detected"),
    None: ("stan łącza nieznany", "link state unknown"),
}
_BRIDGE_ADMIN_STATES = {
    True: ("włączony administracyjnie", "administratively up"),
    False: ("wyłączony administracyjnie", "administratively down"),
    None: ("stan administracyjny nieznany", "administrative state unknown"),
}
_INTERFACE_NAME = re.compile(r"[a-zA-Z0-9_.-]{1,15}")
_PROBE_STATES = {
    "true": ("odpowiada", "responding"),
    "false": ("nie odpowiedziało na próbę", "did not respond to the probe"),
    "unknown": ("brak wyniku próby", "no probe result"),
}
_TOPOLOGY_LABELS = {
    "flat": ("sieć płaska", "flat network"),
    "vlan": ("sieć z VLAN", "VLAN network"),
}


def _reply(
    operation: str, message: str, details: dict, *, success: bool = True
) -> ExecutionResult:
    return ExecutionResult(
        action=operation,
        success=success,
        message=message,
        speech_text=message,
        details=details,
    )


async def wifi_snapshot(language: str) -> ExecutionResult:
    from ...network.wireless.wifi_config import wifi_config_manager

    en = language == "en"
    status = (
        await wifi_config_manager.get_wifi_status()
        if wifi_config_manager.is_ready
        else {}
    )
    state = status.get("service_state")
    if state not in _WIFI_STATES or status.get("mode") == "error":
        state = "unknown"
    lines = [_WIFI_STATES[state][en]]
    details = {"service_state": state}
    if state == "started":
        setup = status.get("mode") == "setup_ap"
        details["mode"] = "setup_ap" if setup else "production"
        if setup:
            lines.append(
                "Setup access point." if en else "Punkt dostępowy konfiguracji."
            )
        if isinstance(ssid := status.get("ssid"), str) and ssid:
            details["ssid"] = ssid
            lines.append(
                f"Configured SSID — {ssid}."
                if en
                else f"Skonfigurowana nazwa sieci — {ssid}."
            )
        if type(clients := status.get("connected_clients")) is int and clients >= 0:
            details["connected_clients"] = clients
            lines.append(
                f"Connected clients — {clients}."
                if en
                else f"Połączone urządzenia — {clients}."
            )
    return _reply(
        "get_wifi_status", "\n".join(lines), details, success=state != "unknown"
    )


async def wifi_setup_prompt_snapshot(language: str) -> ExecutionResult:
    from ...network.wireless.wifi_config import wifi_config_manager

    en = language == "en"

    async def configured() -> bool:
        current = await wifi_config_manager.get_current_config(strict_read=True)
        return current is not None and current.modified_by is not None

    ready = wifi_config_manager.is_ready
    result = await optional_read(configured(), timeout=1.5)
    if result is None:
        message = (
            "The Wi-Fi setup state is unavailable."
            if en
            else "Stan konfiguracji Wi-Fi jest niedostępny."
        )
    elif result:
        message = (
            "The router records an administrator-saved Wi-Fi configuration. The dashboard skips the setup prompt."
            if en
            else "Router ma konfigurację Wi-Fi zapisaną przez administratora. Panel pomija komunikat o konfiguracji."
        )
    else:
        message = (
            "The router has no administrator-saved Wi-Fi configuration. The dashboard can offer setup after sign-in."
            if en
            else "Router nie ma konfiguracji Wi-Fi zapisanej przez administratora. Po zalogowaniu panel może zaproponować konfigurację."
        )
    return _reply(
        "get_wifi_setup_prompt_status",
        message,
        {
            "manager_ready": ready,
            "administrator_configured": result,
            "setup_prompt_eligible": None if result is None else not result,
        },
        success=result is not None,
    )


async def wifi_clients_snapshot(language: str) -> ExecutionResult:
    from ...devices.identity import resolve_identities
    from ...network.wireless.security_status import read_ap_client_ids

    en = language == "en"
    operation = "get_wifi_clients"
    live = await optional_read(read_ap_client_ids(), timeout=3.5)
    if live is None:
        message = (
            "The Wi-Fi access point client tables are unavailable."
            if en
            else "Listy klientów punktów dostępowych Wi-Fi są niedostępne."
        )
        return _reply(operation, message, {}, success=False)

    clients, read, unavailable = live
    identities = await optional_read(resolve_identities(clients), timeout=0.6)
    names = sorted(
        (
            " ".join(identity.name.split())[:100]
            for identity in (identities or {}).values()
            if identity.name_source
            in {"custom", "device_info_name", "hostname", "mdns"}
        ),
        key=str.casefold,
    )
    sample = names[:12]
    truncated = len(names) > len(sample)
    unnamed = len(clients) - len(names)
    lines = [
        (
            f"Wi-Fi clients confirmed by the access points read — {len(clients)}."
            if en
            else f"Klienci Wi-Fi potwierdzeni przez odczytane punkty dostępowe — {len(clients)}."
        )
    ]
    if sample:
        lines.append(
            ("Device names: " if en else "Nazwy urządzeń: ") + ", ".join(sample) + "."
        )
    if truncated:
        lines.append(
            "See the full device list in the Wi-Fi panel."
            if en
            else "Pełną listę urządzeń znajdziesz w panelu Wi-Fi."
        )
    if unnamed:
        lines.append(
            f"Connected clients without a resolved name — {unnamed}."
            if en
            else f"Połączeni klienci bez ustalonej nazwy — {unnamed}."
        )
    if unavailable:
        lines.append(
            f"Access point tables unavailable — {unavailable}."
            if en
            else f"Niedostępne listy punktów dostępowych — {unavailable}."
        )
    return _reply(
        operation,
        "\n".join(lines),
        {
            "confirmed_clients": len(clients),
            "device_names": sample,
            "unnamed_clients": unnamed,
            "names_truncated": truncated,
            "interfaces_read": read,
            "interfaces_unavailable": unavailable,
        },
    )


async def wifi_security_snapshot(language: str) -> ExecutionResult:
    from ...network.wireless.security_status import read_ap_security

    en = language == "en"
    operation = "get_wifi_security"
    results = await optional_read(read_ap_security(), timeout=3.5)
    if not results or not any(any(row[1:]) for row in results):
        message = (
            "Wi-Fi authentication and ciphers are unavailable from hostapd."
            if en
            else "Brak odczytu uwierzytelniania i szyfrów Wi-Fi z hostapd."
        )
        return _reply(operation, message, {}, success=False)

    labels = {
        "wpa2": ("WPA2-Personal", "WPA2-Personal"),
        "wpa3": ("WPA3-Personal", "WPA3-Personal"),
        "wpa2_wpa3": ("tryb przejściowy WPA2/WPA3", "WPA2/WPA3 transition mode"),
        None: ("tryb niedostępny", "mode unavailable"),
    }
    lines = [
        (
            "Access point security reported by hostapd."
            if en
            else "Zabezpieczenia punktu dostępowego zgłoszone przez hostapd."
        )
    ]
    evidence_labels = {
        "key_management": ("metody uwierzytelniania", "authentication methods"),
        "group_cipher": ("szyfr grupowy", "group cipher"),
        "rsn_pairwise_ciphers": ("szyfry parowe RSN", "RSN pairwise ciphers"),
        "wpa_pairwise_ciphers": ("szyfry parowe WPA", "WPA pairwise ciphers"),
    }
    interfaces = []
    for row in results:
        details = {
            key: value for key, value in row._asdict().items() if value is not None
        }
        details["mode"] = row.mode
        interfaces.append(details)
        parts = [labels[row.mode][en]] if row.mode is not None else []
        for key, label in evidence_labels.items():
            if (value := details.get(key)) is not None:
                rendered = value if isinstance(value, str) else ", ".join(value)
                parts.append(f"{label[en]} {rendered}")
        if not parts:
            parts.append(labels[None][en])
        elif not any(
            (row.group_cipher, row.rsn_pairwise_ciphers, row.wpa_pairwise_ciphers)
        ):
            parts.append("ciphers unavailable" if en else "brak odczytu szyfrów")
        lines.append(f"{row.interface} — {'. '.join(parts)}.")
    return _reply(
        operation,
        "\n".join(lines),
        {
            "interfaces": interfaces,
            "basis": "hostapd_get_config",
        },
    )


async def wifi_pmf_snapshot(language: str) -> ExecutionResult:
    from ...network.wireless.security_status import read_ap_pmf_counts
    from ...network.wireless.wifi_config import wifi_config_manager

    en = language == "en"
    operation = "get_wifi_pmf"
    saved, observations = await asyncio.gather(
        optional_read(wifi_config_manager.get_saved_pmf_policy(), timeout=2.0),
        optional_read(read_ap_pmf_counts(), timeout=3.5),
    )
    policy, preference = saved or (None, None)
    labels = {
        "auto": ("automatyczna", "automatic"),
        "disabled": ("wyłączona", "disabled"),
        "optional": ("opcjonalna", "optional"),
        "required": ("wymagana", "required"),
        None: ("nieustalona", "unavailable"),
    }
    has_saved = policy is not None or preference is not None
    if not has_saved:
        saved_status = (
            "The saved PMF policy for the main access point is unavailable."
            if en
            else "Brak odczytu zapisanej polityki PMF głównego punktu dostępowego."
        )
    else:
        saved_status = (
            f"Main access point's saved PMF policy — {labels[policy][en]}."
            if en
            else f"Zapisana polityka PMF głównego punktu dostępowego — {labels[policy][en]}."
        )
    lines = [saved_status]
    details: dict[str, object] = (
        {"basis": "saved_hostapd_config", "policy": policy, "preference": preference}
        if has_saved
        else {}
    )
    if preference is not None:
        lines.append(
            f"Saved preference — {labels[preference][en]}."
            if en
            else f"Zapisana preferencja — {labels[preference][en]}."
        )
    if observations is not None:
        protected, unprotected, read, unavailable = observations
        lines.append(
            f"Current authorized Wi-Fi connections across {read} observed interfaces: "
            f"{protected} with PMF and {unprotected} without PMF."
            if en
            else f"Bieżące autoryzowane połączenia Wi-Fi na odczytanych interfejsach ({read}): "
            f"z PMF {protected}, bez PMF {unprotected}."
        )
        if unavailable:
            lines.append(
                f"Interfaces without an available station table: {unavailable}."
                if en
                else f"Interfejsy bez dostępnego odczytu połączeń: {unavailable}."
            )
        details["current_connections"] = observations._asdict()
    else:
        lines.append(
            "The current station PMF read is unavailable."
            if en
            else "Brak bieżącego odczytu PMF dla połączeń Wi-Fi."
        )
    lines.append(
        "The policy currently loaded by the access point is unverified."
        if en
        else "Polityka obowiązująca teraz w punkcie dostępowym pozostaje niezweryfikowana."
    )
    return _reply(
        operation,
        "\n".join(lines),
        details,
        success=policy is not None or observations is not None,
    )


async def wifi_health_snapshot(language: str) -> ExecutionResult:
    from ...network.wireless.radio_status import read_ap_health
    from ...network.wireless.wifi_config import wifi_config_manager

    en = language == "en"
    service, access_points = await asyncio.gather(
        optional_read(wifi_config_manager.hostapd_rc_status(timeout=1.5), timeout=2.0),
        optional_read(read_ap_health(), timeout=3.5),
    )
    service_state = service if service in _WIFI_SERVICE_LABELS else None
    service_label = _WIFI_SERVICE_LABELS.get(
        service_state, ("stan nieznany", "state unknown")
    )
    lines = [
        (
            f"OpenRC hostapd service — {service_label[en]}."
            if en
            else f"Usługa hostapd w OpenRC — {service_label[en]}."
        )
    ]
    if access_points is None:
        lines.append(
            "Kernel interface data is unavailable."
            if en
            else "Brak odczytu interfejsów z jądra."
        )
    elif not access_points:
        lines.append(
            "The kernel reported no interfaces in access point mode."
            if en
            else "Jądro nie zgłosiło żadnego interfejsu w trybie punktu dostępowego."
        )
    for ap in access_points or []:
        line = f"{ap.interface} — {_AP_HEALTH_LABELS[ap.state][en]}."
        if ap.cac_left_seconds is not None:
            line += (
                f" Channel availability check (CAC) remaining: {ap.cac_left_seconds} s."
                if en
                else f" Do końca sprawdzania dostępności kanału (CAC): {ap.cac_left_seconds} s."
            )
        lines.append(line)
    return _reply(
        "get_wifi_health",
        "\n".join(lines),
        {
            "openrc_hostapd_state": service_state,
            "kernel_interfaces_available": access_points is not None,
            "access_points": [ap._asdict() for ap in access_points or []],
        },
        success=service_state is not None
        or access_points == []
        or any(ap.state is not None for ap in access_points or []),
    )


async def _main_ap_isolation() -> tuple[bool | None, bool | None]:
    from ...network.wireless.radio_status import read_bridge_hairpin
    from ...network.wireless.wifi_config import wifi_config_manager

    interface, saved = await wifi_config_manager.get_saved_ap_isolation() or (
        None,
        None,
    )
    hairpin = await optional_read(read_bridge_hairpin(interface)) if interface else None
    return saved, hairpin


async def _guest_zone_policy() -> str:
    from ...network.zones.manager import zone_manager
    from ...network.zones.models import ZoneType, zone_allows_intra_zone_traffic

    if not zone_manager.is_initialized:
        return "unavailable"
    guest = ZoneType.GUEST.value
    if not any(zone.zone_id == guest for zone in await zone_manager.list_zones()):
        return "absent"
    return "allowed" if zone_allows_intra_zone_traffic(guest) else "restricted"


def _ap_isolation_evidence(
    observation: tuple[bool | None, bool | None] | None, language: str
) -> tuple[list[str], dict[str, bool | None]]:
    en = language == "en"
    saved, hairpin = observation or (None, None)
    labels = {
        True: ("włączony", "enabled"),
        False: ("wyłączony", "disabled"),
        None: ("stan nieustalony", "state unavailable"),
    }
    lines = [
        (
            f"Main access point's saved client isolation — {labels[saved][en]}."
            if en
            else f"Zapisany tryb izolacji klientów głównego punktu dostępowego — {labels[saved][en]}."
        ),
        (
            f"Live bridge hairpin on the configured AP interface — {labels[hairpin][en]}."
            if en
            else f"Bieżący tryb hairpin mostu na skonfigurowanym interfejsie AP — {labels[hairpin][en]}."
        ),
    ]
    isolation_without_hairpin = (
        saved and not hairpin if saved is not None and hairpin is not None else None
    )
    if isolation_without_hairpin:
        lines.append(
            "If the access point loaded the saved isolation setting, the bridge cannot send traffic between clients back through that same access-point port."
            if en
            else "Jeśli punkt dostępowy wczytał zapisaną izolację, most nie odeśle ruchu między klientami przez ten sam port punktu dostępowego."
        )
    lines.append(
        "Connectivity between two clients remains unverified."
        if en
        else "Łączność między dwoma klientami pozostaje niezweryfikowana."
    )
    return lines, {
        "saved_ap_client_isolation": saved,
        "kernel_bridge_hairpin": hairpin,
        "saved_isolation_without_bridge_hairpin": isolation_without_hairpin,
    }


async def wifi_client_isolation_snapshot(language: str) -> ExecutionResult:
    ap = await optional_read(_main_ap_isolation(), timeout=2.0)
    lines, evidence = _ap_isolation_evidence(ap, language)
    return _reply(
        "get_wifi_client_isolation",
        "\n".join(lines),
        evidence,
        success=any(value is not None for value in evidence.values()),
    )


async def guest_wifi_policy_snapshot(language: str) -> ExecutionResult:
    en = language == "en"
    ap, guest = await asyncio.gather(
        optional_read(_main_ap_isolation(), timeout=2.0),
        optional_read(_guest_zone_policy(), timeout=2.0),
    )
    zone_policy = guest or "unavailable"
    zone_lines = {
        "allowed": (
            "Polityka strefy Goście dopuszcza ruch między klientami tej strefy, który trafia do zapory.",
            "The Guest zone policy allows traffic between peers in that zone when it reaches the firewall.",
        ),
        "restricted": (
            "Polityka strefy Goście ogranicza ruch między klientami tej strefy. Mogą obowiązywać wyjątki dla usług.",
            "The Guest zone policy restricts traffic between peers in that zone. Service exceptions may apply.",
        ),
        "absent": ("Brak strefy Goście.", "The Guest zone is absent."),
        "unavailable": (
            "Polityka strefy Goście jest niedostępna.",
            "The Guest zone policy is unavailable.",
        ),
    }
    lines, evidence = _ap_isolation_evidence(ap, language)
    return _reply(
        "get_guest_wifi_policy",
        "\n".join([zone_lines[zone_policy][en], *lines]),
        {"guest_zone_peer_policy": zone_policy, **evidence},
        success=zone_policy != "unavailable"
        or any(value is not None for value in evidence.values()),
    )


async def wifi_client_limits_snapshot(language: str) -> ExecutionResult:
    from ...network.wireless.wifi_config import wifi_config_manager

    en = language == "en"
    limits = await optional_read(
        wifi_config_manager.get_saved_client_limits(), timeout=2.0
    )
    maximum, inactivity = limits or (None, None)
    missing = "unavailable" if en else "brak danych"
    capacity = "Client limit" if en else "Limit klientów"
    threshold = "Inactivity threshold" if en else "Próg bezczynności"
    lines = [
        (
            "Saved settings for the main access point."
            if en
            else "Zapisane ustawienia głównego punktu Wi-Fi."
        ),
        f"{capacity} — {maximum if maximum is not None else missing}.",
        f"{threshold} — {f'{inactivity} s' if inactivity is not None else missing}.",
    ]
    return _reply(
        "get_wifi_client_limits",
        "\n".join(lines),
        {
            "max_clients": maximum,
            "inactivity_seconds": inactivity,
            "basis": "saved_hostapd_config",
        },
        success=maximum is not None or inactivity is not None,
    )


async def wifi_ssid_visibility_snapshot(language: str) -> ExecutionResult:
    from ...network.wireless.wifi_config import wifi_config_manager

    en = language == "en"
    hidden = await optional_read(
        wifi_config_manager.get_saved_ssid_hidden(), timeout=2.0
    )
    messages = {
        False: (
            "Zapisana konfiguracja głównego punktu Wi-Fi przewiduje rozgłaszanie nazwy sieci.",
            "The saved main access-point configuration broadcasts its network name.",
        ),
        True: (
            "W zapisanej konfiguracji głównego punktu Wi-Fi nazwa sieci jest ukryta.",
            "The saved main access-point configuration hides its network name.",
        ),
        None: (
            "Brak odczytu zapisanego ustawienia widoczności nazwy sieci Wi-Fi.",
            "The saved Wi-Fi network-name visibility setting is unavailable.",
        ),
    }
    return _reply(
        "get_wifi_ssid_visibility",
        messages[hidden][en],
        {"ssid_hidden": hidden, "basis": "saved_hostapd_config"},
        success=hidden is not None,
    )


async def wifi_transmit_power_snapshot(language: str) -> ExecutionResult:
    from ...network.wireless.radio_status import read_ap_transmit_power
    from ...network.wireless.wifi_config import wifi_config_manager

    en = language == "en"
    saved, observations = await asyncio.gather(
        optional_read(wifi_config_manager.get_saved_tx_power(), timeout=2.0),
        optional_read(read_ap_transmit_power(), timeout=2.0),
    )
    if saved is None:
        setting = "unavailable" if en else "brak danych"
    elif saved == 0:
        setting = "automatic" if en else "automatyczna"
    else:
        setting = f"{saved} dBm"
    heading = (
        "Saved Wi-Fi transmit power setting"
        if en
        else "Zapisana nastawa mocy nadawania Wi-Fi"
    )
    lines = [f"{heading} — {setting}."]
    if observations:
        lines.append(
            "Transmit power reported by the driver:"
            if en
            else "Moc nadawania zgłaszana przez sterownik:"
        )
        for row in observations:
            value = (
                f"{row.driver_power_dbm:g} dBm"
                if row.driver_power_dbm is not None
                else ("unavailable" if en else "brak odczytu")
            )
            lines.append(f"{row.interface} — {value}.")
    elif observations is None:
        lines.append(
            "The driver reading is unavailable."
            if en
            else "Brak odczytu ze sterownika."
        )
    else:
        lines.append(
            "The kernel reported no access-point interfaces."
            if en
            else "Jądro nie zgłosiło interfejsów punktu dostępowego."
        )
    return _reply(
        "get_wifi_transmit_power",
        "\n".join(lines),
        {
            "saved_tx_power_dbm": saved,
            "access_points": (
                [row._asdict() for row in observations]
                if observations is not None
                else None
            ),
        },
        success=saved is not None
        or any(row.driver_power_dbm is not None for row in observations or []),
    )


async def wifi_channel_countries_snapshot(language: str) -> ExecutionResult:
    from ...infrastructure.configuration.config_store import get_config_store

    countries = get_config_store().get_supported_countries()
    listing = ", ".join(sorted(countries))
    message = (
        f"Countries in the router's Wi-Fi channel catalog: {listing}."
        if language == "en"
        else f"Kraje w katalogu kanałów Wi-Fi routera: {listing}."
    )
    return _reply("get_wifi_channel_countries", message, {"countries": countries})


async def wifi_country_channels_snapshot(
    language: str, target: str | None
) -> ExecutionResult:
    from ...infrastructure.configuration.config_store import get_config_store

    en = language == "en"
    store = get_config_store()
    country = target.strip().upper() if target else ""
    operation = "get_wifi_country_channels"
    if country not in store.get_supported_countries():
        message = (
            "The router's Wi-Fi channel catalog has no entry for that country. Ask for the list of supported countries."
            if en
            else "W katalogu kanałów Wi-Fi routera nie ma wpisu dla tego kraju. Zapytaj o listę obsługiwanych krajów."
        )
        return _reply(operation, message, {}, success=False)

    channels = store.get_wifi_channels(country)
    bands = " · ".join(
        f"{band} GHz — {', '.join(map(str, channels[key])) or '—'}"
        for band, key in (("2.4" if en else "2,4", "2ghz"), ("5", "5ghz"))
    )
    message = (
        f"Wi-Fi channel options in the router's catalog for {country}. {bands}."
        if en
        else f"Opcje kanałów Wi-Fi w katalogu routera dla {country}. {bands}."
    )
    return _reply(
        operation,
        message,
        {
            "country_code": country,
            "channels_2ghz": channels["2ghz"],
            "channels_5ghz": channels["5ghz"],
        },
    )


async def wifi_security_modes_snapshot(language: str) -> ExecutionResult:
    from ...infrastructure.configuration.config_store import get_config_store

    rows = await optional_read(
        get_config_store().get_wifi_security_modes(primary_only=True), timeout=0.8
    )
    en = language == "en"
    operation = "get_wifi_security_modes"
    if rows is None or any(
        not isinstance(row, dict)
        or not isinstance(row.get("value"), str)
        or not isinstance(row.get("label"), str)
        for row in rows
    ):
        message = (
            "The Wi-Fi security option catalog is unavailable."
            if en
            else "Katalog opcji zabezpieczeń Wi-Fi jest niedostępny."
        )
        return _reply(operation, message, {}, success=False)

    preview = [{key: row[key] for key in ("value", "label")} for row in rows[:8]]
    message = (
        f"Wi-Fi security options in the router's catalog: {len(rows)}."
        if en
        else f"Opcje zabezpieczeń Wi-Fi w katalogu routera: {len(rows)}."
    )
    if preview:
        message += " " + ", ".join(row["label"] for row in preview) + "."
    return _reply(
        operation, message, {"mode_count": len(rows), "modes_preview": preview}
    )


async def wifi_regulatory_snapshot(language: str) -> ExecutionResult:
    from ...network.wireless.radio_status import read_regulatory_domains
    from ...network.wireless.wifi_config import wifi_config_manager

    en = language == "en"
    saved, domains = await asyncio.gather(
        optional_read(wifi_config_manager.get_saved_country(), timeout=2.0),
        optional_read(read_regulatory_domains(), timeout=2.0),
    )
    heading = (
        "Saved main access-point country"
        if en
        else "Zapisany kraj głównego punktu Wi-Fi"
    )
    lines = [f"{heading} — {saved or ('unavailable' if en else 'brak danych')}."]
    special_codes = {
        "00": ("domena światowa", "world domain"),
        "98": ("część wspólna domen", "intersection of domains"),
        "99": (
            "domena sterownika bez ustalonego kraju",
            "driver domain without an identified country",
        ),
    }
    for domain in domains or []:
        scope = domain.scope
        if scope == "global":
            scope = "Global kernel domain" if en else "Globalna domena jądra"
        elif domain.self_managed:
            scope += " (self-managed)" if en else " (zarządzana przez radio)"
        note = special_codes.get(domain.code)
        suffix = f" ({note[en]})" if note else ""
        lines.append(f"{scope} — {domain.code}{suffix}.")
    if not domains:
        lines.append(
            "The live kernel domain reading is unavailable."
            if en
            else "Brak bieżącego odczytu domen z jądra."
        )
    return _reply(
        "get_wifi_regulatory",
        "\n".join(lines),
        {
            "saved_country": saved,
            "kernel_domains": [domain._asdict() for domain in domains or []],
        },
        success=bool(saved or domains),
    )


async def wifi_radio_snapshot(language: str) -> ExecutionResult:
    from ...network.wireless.radio_status import read_ap_radios

    en = language == "en"
    operation = "get_wifi_radio"
    radios = await optional_read(read_ap_radios(), timeout=2.0)
    if not radios:
        if radios is None:
            message = (
                "The kernel Wi-Fi radio reading is unavailable."
                if en
                else "Odczyt parametrów radia Wi-Fi jest niedostępny."
            )
        else:
            message = (
                "The kernel reported no channel for an access point."
                if en
                else "Jądro nie zgłosiło kanału dla żadnego punktu dostępowego."
            )
        return _reply(operation, message, {}, success=False)

    lines = [
        "Wi-Fi radio data from the kernel." if en else "Parametry radia Wi-Fi z jądra."
    ]
    details = []
    for radio in radios:
        row = dict(radio._asdict())
        line = (
            f"{radio.interface}. Channel {radio.channel}, {radio.frequency_mhz:g} MHz"
            if en
            else f"{radio.interface}. Kanał {radio.channel}, {radio.frequency_mhz:g} MHz"
        )
        if radio.band is not None:
            line += f" ({radio.band})"
            row["band"] = radio.band
        if radio.width_mhz is not None:
            line += (
                f", width {radio.width_mhz} MHz"
                if en
                else f", szerokość {radio.width_mhz} MHz"
            )
        lines.append(line + ".")
        details.append(row)
    return _reply(operation, "\n".join(lines), {"radios": details})


async def wired_ports_snapshot(language: str) -> ExecutionResult:
    from ...network.ports.service import effective_role, snapshot

    ports, roles, pins = await snapshot()
    wan = roles.get("WAN_IFACE") or None
    trunk = roles.get("TRUNK_INTERFACE") or None
    en = language == "en"
    if not ports:
        message = (
            "No wired ports were reported."
            if en
            else "Odczyt nie zwrócił portów przewodowych."
        )
        return _reply("get_ports_status", message, {"ports": []}, success=False)
    lines = [
        f"Wired ports — {len(ports)}." if en else f"Porty przewodowe — {len(ports)}."
    ]
    rows = []
    for port in ports[:8]:
        role = effective_role(port, wan=wan, pins=pins, trunk=trunk)
        row: dict = {"interface": port.name, "role": role, "carrier": port.carrier}
        link = _LINK_STATES[port.carrier][en]
        if port.carrier and port.speed_mbps:
            row["speed_mbps"] = port.speed_mbps
            link += f", {port.speed_mbps} Mb/s"
        rows.append(row)
        lines.append(f"{port.name} ({role.upper()}) — {link}.")
    if len(ports) > len(rows):
        lines.append(
            "Open Network ports for the full list."
            if en
            else "Pełna lista jest w sekcji Porty sieciowe."
        )
    return _reply(
        "get_ports_status", "\n".join(lines), {"ports": rows, "total_ports": len(ports)}
    )


async def _registered_switch_count() -> int:
    from ...core.database import get_db
    from ...network.switch.orchestrator import SWITCH_REGISTERED_KEY

    (registry,) = await get_db().mget_confirmed_records([SWITCH_REGISTERED_KEY])
    if registry is None:
        return 0
    if not isinstance(registry, dict):
        raise ValueError("Invalid switch registry")
    return len(registry)


async def managed_switch_snapshot(language: str) -> ExecutionResult:
    from ...network.switch.inventory import switch_inventory
    from ...network.switch.orchestrator import auto_sync_allowed, switch_orchestrator

    known = await switch_orchestrator.get_all_switches()
    known_macs = {switch.mac.upper() for switch in known}
    sessions = len(known_macs & switch_orchestrator.connected_macs())
    registered, inventory = await asyncio.gather(
        optional_read(_registered_switch_count(), timeout=0.8),
        optional_read(switch_inventory(known), timeout=0.8),
    )
    observed = (
        len({switch.mac.upper() for switch in inventory} - known_macs)
        if inventory is not None
        else None
    )
    auto_sync = auto_sync_allowed()
    en = language == "en"
    missing = "unavailable" if en else "brak danych"
    registered_label = missing if registered is None else str(registered)
    observed_label = missing if observed is None else str(observed)
    if en:
        sync_label = "allowed" if auto_sync else "disabled"
        message = (
            f"Switches known to the management service: {len(known_macs)}, with {sessions} management sessions. "
            f"Registered by address: {registered_label}. Other switches in local observations: {observed_label}. "
            f"Automatic configuration sync is {sync_label}. For port and VLAN details, open Managed switches in Network ports."
        )
    else:
        sync_label = "dozwolona" if auto_sync else "wyłączona"
        message = (
            f"Przełączniki znane usłudze zarządzania — {len(known_macs)}. Sesje zarządzania — {sessions}. "
            f"Dodane po adresie: {registered_label}. Inne w lokalnych obserwacjach: {observed_label}. "
            f"Automatyczna synchronizacja konfiguracji jest {sync_label}. Szczegóły portów i VLAN są w sekcji Switche zarządzalne na stronie Porty sieciowe."
        )
    return _reply(
        "get_managed_switch_status",
        message,
        {
            "known_switches": len(known_macs),
            "management_sessions": sessions,
            "registered_by_address": registered,
            "other_observed_switches": observed,
            "auto_sync_allowed": auto_sync,
        },
    )


async def _read_bridge_links() -> list[dict] | None:
    return await optional_read(
        read_command_json_rows(["ip", "-j", "-d", "link", "show"]), timeout=1.0
    )


def _kernel_bridges(links: list[dict]) -> dict[str, dict]:
    bridges = {}
    for row in links:
        info, name = row.get("linkinfo"), row.get("ifname")
        if (
            isinstance(info, dict)
            and info.get("info_kind") == "bridge"
            and isinstance(name, str)
            and _INTERFACE_NAME.fullmatch(name)
        ):
            bridges[name] = row
    return bridges


def _bridge_link_state(bridge: dict) -> tuple[bool | None, bool | None]:
    flags = bridge.get("flags")
    admin_up = "UP" in flags if isinstance(flags, list) else None
    carrier = "LOWER_UP" in flags if admin_up else None
    return admin_up, carrier


async def bridge_health_snapshot(language: str) -> ExecutionResult:
    from ...monitoring.dashboard_health import dashboard_health_checker

    en = language == "en"
    operation = "get_bridge_health"
    links, selection = await asyncio.gather(
        _read_bridge_links(),
        optional_read(
            dashboard_health_checker.read_bridge_selection(strict=True), timeout=0.8
        ),
    )
    if not links:
        message = (
            "The live bridge inventory is unavailable."
            if en
            else "Brak bieżącego odczytu mostów sieciowych."
        )
        return _reply(operation, message, {}, success=False)

    bridges = _kernel_bridges(links)
    lines = [
        (
            f"Network bridges in the kernel — {len(bridges)}."
            if en
            else f"Mosty sieciowe w jądrze — {len(bridges)}."
        )
    ]
    rows = []
    for name in sorted(bridges)[:8]:
        admin_up, carrier = _bridge_link_state(bridges[name])
        enabled = _BRIDGE_ADMIN_STATES[admin_up][en]
        rows.append({"bridge": name, "admin_up": admin_up, "carrier": carrier})
        lines.append(f"{name} — {enabled}, {_LINK_STATES[carrier][en]}.")
    if len(bridges) > len(rows):
        remaining = len(bridges) - len(rows)
        lines.append(
            f"Other bridges in the kernel — {remaining}."
            if en
            else f"Pozostałe mosty w jądrze — {remaining}."
        )
    details: dict = {
        "basis": "kernel_link_inventory",
        "bridges": rows,
        "total_bridges": len(bridges),
    }
    if selection is not None:
        monitored, source = selection
        absent = sorted(set(monitored) - bridges.keys())
        details.update(
            monitored_bridges=monitored,
            bridge_selection_source=source,
            absent_monitored_bridges=absent,
        )
        if absent:
            names = ", ".join(absent)
            lines.append(
                f"Monitored bridges absent from the kernel — {names}."
                if en
                else f"Mosty z listy kontroli, których nie ma w jądrze — {names}."
            )
    else:
        lines.append(
            "The monitored bridge selection is unavailable."
            if en
            else "Brak odczytu listy monitorowanych mostów."
        )
    return _reply(operation, "\n".join(lines), details)


async def named_bridge_snapshot(language: str, target: str) -> ExecutionResult:
    en = language == "en"
    operation = "get_bridge_health"
    if not _INTERFACE_NAME.fullmatch(target):
        message = "Specify a bridge interface name." if en else "Podaj nazwę mostu."
        return _reply(operation, message, {}, success=False)

    links = await _read_bridge_links()
    if not links:
        message = (
            "The live bridge status is unavailable."
            if en
            else "Odczyt bieżącego stanu mostu jest niedostępny."
        )
        return _reply(operation, message, {}, success=False)
    bridge = _kernel_bridges(links).get(target)
    if bridge is None:
        message = (
            f"No Linux bridge named {target} was found."
            if en
            else f"Nie znaleziono mostu sieciowego o nazwie {target}."
        )
        return _reply(operation, message, {}, success=False)

    admin_up, carrier = _bridge_link_state(bridge)
    admin_label = _BRIDGE_ADMIN_STATES[admin_up][en]
    members = sorted(
        name
        for row in links
        if row.get("master") == target
        and isinstance(name := row.get("ifname"), str)
        and _INTERFACE_NAME.fullmatch(name)
    )
    shown = members[:8]
    state_line = (
        f"Bridge {target} is {admin_label}, {_LINK_STATES[carrier][en]}."
        if en
        else f"Most {target} jest {admin_label}, {_LINK_STATES[carrier][en]}."
    )
    members_line = (
        f"Attached interfaces ({len(members)})"
        if en
        else f"Podłączone interfejsy ({len(members)})"
    )
    if shown:
        members_line += " — " + ", ".join(shown)
    members_line += "…" if len(shown) < len(members) else "."
    return _reply(
        operation,
        f"{state_line} {members_line}",
        {
            "basis": "kernel_link_inventory",
            "bridge": target,
            "admin_up": admin_up,
            "carrier": carrier,
            "member_count": len(members),
            "members": shown,
        },
    )


async def loop_guard_snapshot(
    language: str, target: str | None = None
) -> ExecutionResult:
    from ...network.ports.loop_guard import loop_guard

    en = language == "en"
    operation = "get_loop_guard_status"
    data = await optional_read(loop_guard.observe(target), timeout=1.0)
    if data is None:
        message = (
            "Bridge observation is unavailable."
            if en
            else "Odczyt mostów jest niedostępny."
        )
        return _reply(operation, message, {}, success=False)
    bridges = data["bridges"]
    if target is not None and not bridges:
        message = (
            "The named bridge was not found. Check the bridge name in Network ports."
            if en
            else "Brak mostu o tej nazwie. Sprawdź nazwę mostu w sekcji Porty sieciowe."
        )
        return _reply(operation, message, {}, success=False)
    mode = {
        "off": ("wyłączona", "off"),
        "alert": ("tylko ostrzeżenia", "alerts only"),
        "block": ("blokowanie", "blocking"),
    }
    worker = (
        ("działa", "running")
        if data["initial_recovery_complete"]
        else (
            ("sprawdza stan początkowy", "checking initial state")
            if data["running"]
            else ("nie działa", "not running")
        )
    )
    lines = [
        (
            f"Loop guard: {mode[data['mode']][en]}. Local task: {worker[en]}."
            if en
            else f"Ochrona przed pętlami: {mode[data['mode']][en]}. Zadanie lokalne {worker[en]}."
        )
    ]
    blocked = [
        (bridge["bridge"], port)
        for bridge in bridges
        for port in bridge["blocking_ports"]
    ]
    count = len(blocked)
    lines.append(
        f"Bridges observed: {len(bridges)}. Wired ports in kernel blocking state: {count}."
        if en
        else f"Liczba sprawdzonych mostów to {len(bridges)}. Porty przewodowe w stanie blokowania w jądrze: {count}."
    )
    for bridge, port in blocked[:5]:
        tracked = (
            ("blokadę śledzi ochrona przed pętlami", "tracked by the loop guard")
            if port["tracked_by_guard"]
            else ("źródło blokady niepotwierdzone", "source of the block unconfirmed")
        )
        message = f"{bridge} / {port['port']} — {tracked[en]}."
        if port["release_pending"]:
            message += " Release pending." if en else " Zwolnienie blokady w toku."
        lines.append(message)
    unconfirmed = [
        f"{bridge['bridge']} / {port}"
        for bridge in bridges
        for port in bridge["unconfirmed_guard_blocks"]
    ]
    if unconfirmed:
        examples = ", ".join(unconfirmed[:5])
        lines.append(
            f"Blocks tracked by the guard without confirmed kernel blocking: {len(unconfirmed)} ({examples})."
            if en
            else f"Liczba blokad śledzonych przez ochronę bez potwierdzonego stanu w jądrze: {len(unconfirmed)} ({examples})."
        )
    if any(bridge["unavailable_port_states"] != 0 for bridge in bridges):
        lines.append(
            "Some port states are unavailable."
            if en
            else "Stan części portów jest niedostępny."
        )
    return _reply(operation, " ".join(lines), data)


def _read_port_vlan_settings(roles: dict[str, str]) -> tuple[str | None, str, dict]:
    from ...core.config import resolve_vlan_base_interface
    from ...network.firewall import read_persisted_topology_verdict
    from ...network.ports import store, zones

    return (
        read_persisted_topology_verdict(),
        resolve_vlan_base_interface(roles=roles),
        zones.parse_all(store.read_conf(zones.TRUNK_KEY)),
    )


def _port_vlan_line(row: dict, en: bool) -> str:
    name = row["interface"]
    if zone := row.get("access_zone"):
        detail = (
            f"untagged access to {zone}" if en else f"dostęp bez tagu do strefy {zone}"
        )
        if vid := row.get("zone_vlan_id"):
            detail += f" (VLAN {vid})"
    elif trunk := row.get("trunk"):
        native = trunk["native"]
        if native == "none":
            native = "blocked" if en else "zablokowany"
        detail = (
            f"trunk, untagged traffic: {native}"
            if en
            else f"trunk, ruch bez tagu: {native}"
        )
        tagged = ", ".join(str(entry["vid"]) for entry in trunk["tagged"][:6])
        if tagged:
            detail += f", VLAN {tagged}"
        if len(trunk["tagged"]) > 6:
            detail += ", …"
    elif row.get("vlan_base"):
        detail = "base port for zone VLANs" if en else "port bazowy VLAN-ów stref"
    else:
        detail = (
            "no saved per-port VLAN layout"
            if en
            else "brak zapisanego układu VLAN dla portu"
        )
    return f"{name} — {detail}."


def _observed_vlan_reply(
    interface: str, vlan_id: int, observations: list[dict] | None, saved: dict, en: bool
) -> ExecutionResult:
    title = f"{interface}, VLAN {vlan_id}."
    data = {"interface": interface, "vlan_id": vlan_id, **saved}
    if observations is None:
        message = (
            "Kernel VLAN data is unavailable." if en else "Brak odczytu VLAN z jądra."
        )
        return _reply("get_port_vlan", f"{title} {message}", data, success=False)
    data["observed_subinterfaces"] = observations
    if not observations:
        message = (
            "The kernel table shows no matching VLAN subinterface."
            if en
            else "Tabela jądra nie zawiera podinterfejsu dla tego VLAN-u."
        )
        return _reply("get_port_vlan", f"{title} {message}", data)
    lines = [title]
    for row in observations[:3]:
        if bridge := row["bridge"]:
            detail = f"bridge {bridge}" if en else f"most {bridge}"
        else:
            detail = "bridge unconfirmed" if en else "brak potwierdzenia mostu"
        if row.get("admin_up") is False:
            detail += (
                ", administratively down" if en else ", administracyjnie wyłączony"
            )
        elif row.get("admin_up") is True:
            detail += ", administratively up" if en else ", administracyjnie włączony"
        lines.append(f"{row['interface']} — {detail}.")
    return _reply("get_port_vlan", " ".join(lines), data)


async def port_vlan_snapshot(
    language: str, target: str | None = None, *, vlan_id: int | None = None
) -> ExecutionResult:
    from ...network.ports import service, store, zones
    from ...network.ports.inventory import read_vlan_attachments

    operation = "get_port_vlan"
    en = language == "en"
    if vlan_id is not None and not target:
        message = (
            "Specify a wired interface name."
            if en
            else "Podaj nazwę interfejsu przewodowego."
        )
        return _reply(operation, message, {}, success=False)
    inventory = await optional_read(service.snapshot())
    if inventory is None or not inventory[0]:
        message = (
            "Wired ports are unavailable."
            if en
            else "Brak odczytu portów przewodowych."
        )
        return _reply(operation, message, {}, success=False)
    ports, roles, pins = inventory
    if target:
        matches = [port for port in ports if port.name.casefold() == target.casefold()]
        if not matches and (needle := normalized(target)):
            labels = await optional_read(store.load_labels()) or {}
            matches = [
                port
                for port in ports
                if isinstance(label := labels.get(port.mac), dict)
                and normalized(label.get("name", "")) == needle
            ]
        if len(matches) != 1:
            message = (
                "Specify a unique wired interface name."
                if en
                else "Podaj jednoznaczną nazwę interfejsu przewodowego."
            )
            return _reply(operation, message, {}, success=False)
        ports = matches
    settings_read = optional_read(asyncio.to_thread(_read_port_vlan_settings, roles))
    observations = None
    if vlan_id is None:
        settings = await settings_read
    else:
        settings, observations = await asyncio.gather(
            settings_read,
            optional_read(read_vlan_attachments(ports[0], vlan_id)),
        )
    if settings is None:
        if vlan_id is not None:
            return _observed_vlan_reply(ports[0].name, vlan_id, observations, {}, en)
        message = (
            "Port VLAN settings are unavailable."
            if en
            else "Ustawienia VLAN portów są niedostępne."
        )
        return _reply(operation, message, {}, success=False)
    mode, base, trunks = settings
    zone_catalog = zones.zones()
    rows = []
    for port in ports:
        role = pins.get(port.mac)
        row: dict = {"interface": port.name}
        if zone := store.zone_of(role):
            row["access_zone"] = zone
            vlan = zone_catalog.get(zone, {}).get("vlan_id")
            if type(vlan) is int and 1 <= vlan <= 4094:
                row["zone_vlan_id"] = vlan
        elif role == "trunk" and port.mac in trunks:
            row["trunk"] = trunks[port.mac].to_dict()
        elif mode == "vlan" and port.name == base and role in (None, "lan", "trunk"):
            row["vlan_base"] = True
        rows.append(row)
    if vlan_id is not None:
        return _observed_vlan_reply(
            ports[0].name,
            vlan_id,
            observations,
            {"saved_layout": rows[0], "reported_mode": mode},
            en,
        )
    title = "Saved port VLAN layout." if en else "Zapisany układ VLAN portów."
    if mode == "flat":
        title += (
            " The router reports flat mode." if en else " Router raportuje tryb płaski."
        )
    elif mode is None:
        title += " Network mode unavailable." if en else " Brak odczytu trybu sieci."
    lines = [title, *(_port_vlan_line(row, en) for row in rows[:3])]
    return _reply(operation, "\n".join(lines), {"reported_mode": mode, "ports": rows})


async def topology_snapshot(language: str) -> ExecutionResult:
    from ...network.firewall import read_persisted_topology_verdict
    from ...network.zones import zone_manager

    en = language == "en"
    mode = await optional_read(asyncio.to_thread(read_persisted_topology_verdict))
    details: dict = {}
    if mode is not None and mode in _TOPOLOGY_LABELS:
        details["reported_mode"] = mode
        label = _TOPOLOGY_LABELS[mode][en]
        lines = [
            f"Router topology: {label}." if en else f"Tryb sieci routera: {label}."
        ]
    else:
        lines = [
            (
                "The router's topology is unavailable."
                if en
                else "Brak odczytu trybu sieci routera."
            )
        ]
    zones = (
        await optional_read(zone_manager.list_zones())
        if zone_manager.is_initialized
        else None
    )
    if zones:
        rows = []
        for zone in zones:
            row: dict[str, str | int] = {
                "zone": zone.zone_id,
                "bridge": zone.bridge_name,
            }
            if mode == "vlan" and 1 <= zone.vlan_id <= 4094:
                row["vlan_id"] = zone.vlan_id
            rows.append(row)
        details["zone_configuration"] = rows
        lines.append("Zone configuration:" if en else "Konfiguracja stref:")
        for row in rows[:4]:
            label = f"{row['zone']} ({row['bridge']})"
            if "vlan_id" in row:
                label += f" VLAN {row['vlan_id']}"
            lines.append(label + ".")
        if len(rows) > 4:
            lines.append(
                "See Network map for all zones."
                if en
                else "Pełna lista jest w Mapie sieci."
            )
    return _reply(
        "get_topology_status", " ".join(lines), details, success=bool(details)
    )


def _failover_sample(raw: dict[str, str], max_age: int) -> tuple[str, int | None]:
    try:
        checked_at = int(raw["CHECKED_AT"])
    except (KeyError, ValueError):
        return "not_reported", None
    age = int(time.time()) - checked_at
    if checked_at <= 0 or age < 0:
        return "not_reported", None
    return ("recent" if age <= max_age else "stale"), age


async def failover_snapshot(language: str) -> ExecutionResult:
    from ...core.config import _get_system_value
    from ...network.ports import failover

    en = language == "en"
    settings, raw = await asyncio.gather(
        asyncio.to_thread(failover.read_settings),
        asyncio.to_thread(failover.read_status),
    )
    details: dict = {"enabled": settings.enabled}
    if not settings.enabled:
        message = (
            "Automatic WAN failover is disabled in settings."
            if en
            else "Automatyczne przełączanie WAN jest wyłączone w ustawieniach."
        )
        return _reply("get_failover_status", message, details)
    interval = _get_system_value("WAN_FAILOVER_INTERVAL_SECONDS", 10, int)
    freshness, age = _failover_sample(raw, max(60, 2 * interval + 20))
    details.update(measurement_status=freshness, measurement_age_seconds=age)
    lines = [
        (
            "Automatic WAN failover is enabled in settings."
            if en
            else "Automatyczne przełączanie WAN jest włączone w ustawieniach."
        )
    ]
    if freshness == "recent":
        lines.append(
            f"Last probe — {age} s ago." if en else f"Ostatnia próba — {age} s temu."
        )
        if raw.get("ON_BACKUP") == "true":
            details["on_backup"] = True
            lines.append(
                "The monitor reported traffic on the backup uplink."
                if en
                else "Monitor odnotował ruch przez łącze zapasowe."
            )
        elif raw.get("ON_BACKUP") == "false":
            details["on_backup"] = False
        for key, label in (
            ("ACTIVE", "Active link" if en else "Łącze aktywne"),
            ("STANDBY", "Standby link" if en else "Łącze zapasowe"),
        ):
            interface = raw.get(f"{key}_IFACE", "")
            if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", interface):
                continue
            verdict = raw.get(f"{key}_OK", "unknown")
            verdict = verdict if verdict in _PROBE_STATES else "unknown"
            details[key.lower()] = {"interface": interface, "probe": verdict}
            lines.append(f"{label} ({interface}) — {_PROBE_STATES[verdict][en]}.")
    else:
        lines.append(
            "A recent probe result is unavailable."
            if en
            else "Brak aktualnego wyniku próby łączy."
        )
    return _reply("get_failover_status", "\n".join(lines), details)


_FAILOVER_TRANSITIONS = {
    "active link down": (
        "unknown",
        "Aktywne łącze przestało odpowiadać na próby. Kierunek przełączenia jest nieznany.",
        "The active link stopped responding to probes. The direction of the switch is unknown.",
    ),
    "provider link back": (
        "to_primary",
        "Monitor przywrócił główne łącze WAN, gdy ponownie zaczęło odpowiadać na próby.",
        "The monitor switched WAN back to the primary link after it started responding to probes again.",
    ),
}


async def wan_failover_event_snapshot(language: str) -> ExecutionResult:
    from ...network.ports import failover

    en = language == "en"
    operation = "get_wan_failover_event"
    raw = await asyncio.to_thread(failover.read_status)
    timestamp = raw.get("LAST_SWAP_AT", "")
    details: dict = {"source": "wan_failover_monitor"}
    if timestamp == "0":
        return _reply(
            operation,
            (
                "The monitor's retained record contains no completed automatic WAN switch."
                if en
                else "W zachowanym zapisie monitora nie ma zakończonego automatycznego przełączenia WAN."
            ),
            {**details, "event_status": "no_recorded_switch"},
        )
    at = int(timestamp) if re.fullmatch(r"[0-9]{1,12}", timestamp) else -1
    if not 0 < at <= int(time.time()):
        return _reply(
            operation,
            (
                "The monitor's last automatic WAN switch record is unavailable."
                if en
                else "Brak dostępnego zapisu ostatniego automatycznego przełączenia WAN."
            ),
            {**details, "event_status": "unavailable"},
            success=False,
        )
    occurred_at = datetime.fromtimestamp(at, UTC)
    display_time = occurred_at.strftime("%Y-%m-%d %H:%M:%S UTC")
    transition, pl_reason, en_reason = _FAILOVER_TRANSITIONS.get(
        raw.get("LAST_SWAP_REASON", ""),
        (
            "unknown",
            "Zapis nie podaje kierunku ani przyczyny przełączenia.",
            "The record does not identify the direction or reason for the switch.",
        ),
    )
    message = (
        f"Last recorded automatic WAN switch — {display_time}. {en_reason}"
        if en
        else f"Ostatnie zapisane automatyczne przełączenie WAN — {display_time}. {pl_reason}"
    )
    return _reply(
        operation,
        message,
        {
            **details,
            "event_status": "recorded",
            "occurred_at": occurred_at.isoformat(),
            "transition": transition,
        },
    )
