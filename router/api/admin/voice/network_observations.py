from datetime import datetime
from ipaddress import ip_address, ip_network

from ...core.config import get_config
from ...core.database_keys import DatabaseKeys
from .assistant_models import TrafficClass
from .dispatcher import ExecutionResult
from .status_sources import optional_read


async def api_network_snapshot(language: str) -> ExecutionResult:
    from ...network.ui.access import read_stored_network_access_settings

    en = language == "en"
    settings = await optional_read(read_stored_network_access_settings())
    details: dict = {}
    if settings is None:
        message = (
            "The saved API network access policy is unavailable. See Network Access in the admin panel."
            if en
            else "Brak zapisanej polityki dostępu do API. Sprawdź Dostęp sieciowy do API w panelu."
        )
    else:
        dynamic = {
            ip_network(rule.cidr) for rule in settings.allowed_networks if rule.enabled
        }
        static = set()
        if settings.use_static_config:
            for value in get_config().security.ALLOWED_NETWORKS:
                try:
                    static.add(ip_network(value, strict=False))
                except ValueError:
                    continue
        allowed = dynamic | static
        networks = sorted(map(str, allowed))
        details = {
            "enabled_networks": networks,
            "use_static_config": settings.use_static_config,
            "has_unrestricted_rule": any(net.prefixlen == 0 for net in allowed),
        }
        count = len(allowed)
        preview = ", ".join(networks[:5])
        summary = f"{count} ({preview})" if preview else str(count)
        if en:
            message = (
                f"Networks on the API allowlist: {summary}. "
                "The policy alone does not establish reachability or grant authentication."
            )
        else:
            message = (
                f"Sieci na liście dostępu do API: {summary}. "
                "Lista nie potwierdza osiągalności usługi ani nie zastępuje uwierzytelnienia."
            )
        if details["has_unrestricted_rule"]:
            message += (
                " The list permits all addresses in at least one IP family."
                if en
                else " Lista obejmuje wszystkie adresy co najmniej jednej rodziny IP."
            )
        if count > 5:
            message += (
                " See Network Access for the full list."
                if en
                else " Pełna lista jest w panelu Dostęp sieciowy do API."
            )
    return ExecutionResult(
        action="get_api_network_status",
        success=settings is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def api_address_snapshot(
    request, target: str | None, language: str
) -> ExecutionResult:
    from ...network.ui.access import (
        evaluate_ip_access,
        read_stored_network_access_settings,
    )
    from ...network.utilities import get_client_ip

    en = language == "en"
    operation = "get_api_address_policy"
    if target is None and request is not None:
        target = get_client_ip(request)
    try:
        address = ip_address(target) if target and "%" not in target else None
    except ValueError:
        address = None

    details: dict = {}
    if address is None:
        message = (
            "Supply a single IPv4 or IPv6 address to check the API network policy."
            if en
            else "Podaj pojedynczy adres IPv4 lub IPv6, aby sprawdzić politykę dostępu do API."
        )
    elif (
        settings := await optional_read(
            read_stored_network_access_settings(primary_only=True)
        )
    ) is None:
        message = (
            "The saved API network policy is unavailable."
            if en
            else "Zapisana polityka dostępu do API jest niedostępna."
        )
    else:
        allowed, network, source = evaluate_ip_access(address, settings)
        details = {
            "basis": "saved_api_network_policy",
            "ip_address": str(address),
            "allowed": allowed,
            "matched_network": network,
            "source": source,
        }
        if allowed:
            message = (
                f"The saved API network policy allows {address} via {network}."
                if en
                else f"Zapisana polityka dostępu do API dopuszcza {address} na podstawie reguły {network}."
            )
        else:
            message = (
                f"The saved API network policy has no enabled match for {address}."
                if en
                else f"Brak aktywnej reguły dopuszczającej {address} w zapisanej polityce dostępu do API."
            )
        message += (
            " Reachability and authentication remain unverified."
            if en
            else " Osiągalność API i uwierzytelnienie pozostają niezweryfikowane."
        )
    return ExecutionResult(
        action=operation,
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


async def traffic_snapshot(
    language: str,
    *,
    router: bool = False,
    hours: int = 1,
    traffic_class: TrafficClass | None = None,
) -> ExecutionResult:
    from ...network.traffic_accounting.collector import no_byte_accounting_reported

    en = language == "en"
    mon = get_config().monitoring
    mode, revision = mon.TRAFFIC_ACCT_MODE, mon.traffic_acct_mode_revision
    operation = "get_router_traffic" if router else "get_traffic_summary"
    details: dict = {"mode": mode}
    if router:
        details["source"] = "router"
    if mode == "off":
        message = (
            "Traffic accounting is disabled."
            if en
            else "Rozliczanie ruchu jest wyłączone."
        )
    else:
        target = None
        if router:
            target = [DatabaseKeys.TRAFFIC_ROUTER_DEVICE_ID]
        elif mode == "aggregate":
            target = [DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID]
        if await optional_read(no_byte_accounting_reported(), timeout=0.3):
            message = (
                "The collector reported unavailable byte counters."
                if en
                else "Kolektor zgłosił brak dostępnych liczników bajtów."
            )
        else:
            report = await optional_read(
                _read_traffic_volume(target, hours=hours, traffic_class=traffic_class),
                timeout=2.5,
            )
            if get_config().monitoring.traffic_acct_mode_revision != revision:
                report = None
                details = {}
            name = None
            if router:
                name = "Router"
            elif hours != 1 or traffic_class not in (None, "internet"):
                name = "Household devices" if en else "Urządzenia domowe"
            message = _describe_traffic(
                report,
                details,
                en,
                name=name,
                traffic_class=traffic_class or "internet",
            )
    return ExecutionResult(
        action=operation,
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


async def _read_traffic_volume(
    device_ids: list[str] | None,
    *,
    hours: int,
    traffic_class: TrafficClass | None = None,
) -> dict:
    from ...network.traffic_accounting.aggregator import traffic_destinations_aggregator
    from ...network.traffic_accounting.classify import TRAFFIC_CLASSES

    return await traffic_destinations_aggregator.summarize(
        device_ids,
        hours=hours,
        classes=(
            TRAFFIC_CLASSES
            if traffic_class == "all"
            else (traffic_class or "internet",)
        ),
        limit=0,
        direction="both",
        include_destinations=False,
    )


async def device_traffic_snapshot(
    name: str,
    mac: str,
    requester: str,
    language: str,
    *,
    hours: int,
    traffic_class: TrafficClass | None = None,
) -> dict:
    from ...core.exceptions import HTTPRateLimitError
    from ...infrastructure.logging.audit_logger import audit_logger
    from ...network.traffic_accounting.collector import no_byte_accounting_reported
    from ..routes.traffic_destinations import _limit_traffic_destination_view

    en = language == "en"
    mon = get_config().monitoring
    revision = mon.traffic_acct_mode_revision
    unavailable = (
        "Device traffic data is unavailable."
        if en
        else "Brak odczytu ruchu urządzenia."
    )
    if mon.TRAFFIC_ACCT_MODE != "per-device":
        message = (
            "Per-device traffic accounting is disabled."
            if en
            else "Rozliczanie ruchu osobno dla urządzeń jest wyłączone."
        )
        return {"success": False, "message": f"{name}. {message}"}

    async def read():
        identifier = DatabaseKeys.normalize_mac_for_key(mac)
        try:
            await _limit_traffic_destination_view(
                requester, int(mon.TRAFFIC_ACCT_VIEW_RATE_PER_MIN)
            )
        except HTTPRateLimitError:
            return None, True
        if await optional_read(no_byte_accounting_reported(), timeout=0.3):
            return None, False
        if get_config().monitoring.traffic_acct_mode_revision != revision:
            return None, False
        return (
            await _read_traffic_volume(
                [identifier], hours=hours, traffic_class=traffic_class
            ),
            False,
        )

    result = await optional_read(read(), timeout=2.5)
    if result is None:
        return {"success": False, "message": f"{name}. {unavailable}"}
    report, rate_limited = result
    if rate_limited:
        message = (
            "The traffic read limit was reached. Try again shortly."
            if en
            else "Osiągnięto limit odczytów ruchu. Spróbuj ponownie za chwilę."
        )
        return {"success": False, "message": f"{name}. {message}"}
    if get_config().monitoring.traffic_acct_mode_revision != revision:
        return {"success": False, "message": f"{name}. {unavailable}"}

    details: dict = {}
    selected = traffic_class or "internet"
    message = _describe_traffic(report, details, en, name=name, traffic_class=selected)
    if details:
        await optional_read(
            audit_logger.log_security_event(
                event_type="security.traffic_device_totals_viewed",
                username=requester,
                details={"device_mac": mac, "hours": hours, "traffic_class": selected},
                severity="medium",
            ),
            timeout=0.5,
        )
    if get_config().monitoring.traffic_acct_mode_revision != revision:
        return {"success": False, "message": f"{name}. {unavailable}"}
    return {"success": bool(details), "message": message, "data": details}


def _describe_traffic(
    report: dict | None,
    details: dict,
    en: bool,
    *,
    name: str | None = None,
    traffic_class: TrafficClass = "internet",
) -> str:
    labels = {
        "internet": ("ruch internetowy", "internet traffic"),
        "local": ("ruch do celów niepublicznych", "traffic to non-public destinations"),
        "router": ("ruch do adresów routera", "traffic to router addresses"),
        "all": ("ruch we wszystkich klasach", "traffic across all classes"),
    }
    label = labels[traffic_class][en]
    latest = (
        next(
            (
                point
                for point in reversed(report["series"])
                if point["bytes_in"] or point["bytes_out"]
            ),
            None,
        )
        if report
        else None
    )
    if report is None or latest is None:
        if name is not None:
            return (
                f"{name}. No measurements for {label} in the requested period."
                if en
                else f"{name}. Wybrana klasa to {label}. Brak pomiaru w wybranym okresie."
            )
        return (
            "No recorded internet traffic volume is available for the latest hourly window."
            if en
            else "Brak dostępnych pomiarów ruchu internetowego w ostatnim oknie godzinnym."
        )
    start = datetime.fromisoformat(latest["start"])
    sent = report["summary"]["total_bytes_out"]
    received = report["summary"]["total_bytes_in"]
    window = report["window"]
    details.update(
        bytes_sent=sent,
        bytes_received=received,
        window_start=window["since"],
        window_end=window["until"],
        latest_bucket_start=latest["start"],
        bucket_seconds=window["bucket_seconds"],
    )
    coverage = ""
    if history_since := window.get("history_since"):
        details["history_since"] = history_since
        if datetime.fromisoformat(history_since) > datetime.fromisoformat(
            window["since"]
        ):
            coverage = (
                " Recording began within this window."
                if en
                else " Zapis rozpoczął się w tym oknie."
            )
    if name is not None:
        details["traffic_class"] = traffic_class
        since = datetime.fromisoformat(window["since"])
        until = datetime.fromisoformat(window["until"])
        interval = f"{since:%Y-%m-%d %H:%M} – {until:%Y-%m-%d %H:%M} UTC"
        return (
            f"{name}. Recorded {label}, {interval}. Sent {sent:,} bytes and received {received:,} bytes.{coverage}"
            if en
            else f"{name}. Zarejestrowany {label}, {interval}. Wysłano {sent} bajtów, odebrano {received} bajtów.{coverage}"
        )
    if en:
        return (
            f"Recorded device internet traffic in the latest hourly window: sent {sent:,} bytes "
            f"and received {received:,} bytes. Latest bucket with volume began at {start:%H:%M} UTC."
            f"{coverage}"
        )
    return (
        f"Zarejestrowany ruch internetowy urządzeń w ostatnim oknie godzinnym. "
        f"Wysłano {sent} bajtów, odebrano {received} bajtów. "
        f"Ostatni przedział z pomiarem zaczął się o {start:%H:%M} UTC."
        f"{coverage}"
    )
