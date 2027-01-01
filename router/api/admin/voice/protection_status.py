import asyncio
import shutil
import ssl
from datetime import UTC, datetime

from ...certificates.tls_peer import (
    request_client_certificate_mode,
    request_tls_connection,
)
from ...core.config import _resolve_pq_listener_enabled, get_config
from ...core.db_utils.constants import TTL_SECURITY_EVENT
from .dispatcher import ExecutionResult
from .status_sources import optional_read


def _reply(operation: str, message: str, **details: object) -> ExecutionResult:
    return ExecutionResult(
        action=operation,
        success=bool(details),
        message=message,
        speech_text=message,
        details=details,
    )


async def retention_snapshot(language: str) -> ExecutionResult:
    mon = get_config().monitoring
    audit_days = TTL_SECURITY_EVENT // 86400
    en = language == "en"
    message = (
        f"Configured retention. Security audit: {audit_days} days."
        if en
        else f"Ustawione okresy przechowywania. Audyt bezpieczeństwa: {audit_days} dni."
    )
    mode = mon.TRAFFIC_ACCT_MODE
    hours = None
    flow_ttl = None
    if mode == "off":
        message += (
            " Traffic collection is disabled."
            if en
            else " Zbieranie danych o ruchu jest wyłączone."
        )
    else:
        hours = mon.effective_retention_hours()
        message += (
            f" Traffic summary: {hours} h."
            if en
            else f" Podsumowania ruchu: {hours} godz."
        )
    if mon.flow_enabled:
        flow_ttl = mon.effective_flow_ttl_seconds()
        flow_days, remainder = divmod(flow_ttl, 86400)
        flow_hours = remainder // 3600
        message += (
            f" Forensic flow records: {flow_days} days and {flow_hours} h."
            if en
            else f" Zapisy pojedynczych przepływów: {flow_days} dni i {flow_hours} godz."
        )
    return _reply(
        "get_retention_status",
        message,
        audit_days=audit_days,
        traffic_mode=mode,
        traffic_retention_hours=hours,
        forensic_flow_ttl_seconds=flow_ttl,
    )


def _pq_state() -> tuple[bool, bool, bool]:
    from ...certificates.ssl_manager import get_pq_ssl_build_error, get_pq_ssl_context

    return (
        _resolve_pq_listener_enabled(),
        get_pq_ssl_context() is not None,
        get_pq_ssl_build_error() is not None,
    )


async def pqc_snapshot(language: str) -> ExecutionResult:
    from ..routes.pqc_status import _aggregate_handshakes_24h

    state, observed = await asyncio.gather(
        optional_read(asyncio.to_thread(_pq_state)),
        optional_read(_aggregate_handshakes_24h(), timeout=1.5),
    )
    en = language == "en"
    details: dict = {}
    lines = []
    if state is not None:
        enabled, loaded, failed = state
        details.update(
            pq_listener_configured=enabled,
            pq_context_loaded=loaded,
            pq_context_build_failed=failed,
        )
        setting = (
            ("enabled" if enabled else "disabled")
            if en
            else ("włączony" if enabled else "wyłączony")
        )
        lines.append(
            f"Separate PQ certificate listener setting: {setting}."
            if en
            else f"Osobny nasłuch z certyfikatem PQ: {setting} w ustawieniach."
        )
        if failed:
            lines.append(
                "The local PQ TLS context failed to load."
                if en
                else "Nie udało się wczytać lokalnego kontekstu TLS PQ."
            )
        elif loaded:
            lines.append(
                "The local PQ TLS context is loaded."
                if en
                else "Lokalny kontekst TLS PQ jest wczytany."
            )
    if observed is None or not observed.total:
        lines.append(
            "No handshake measurements available for the last 24 hours."
            if en
            else "Brak dostępnych pomiarów uzgodnień TLS z ostatnich 24 godzin."
        )
    else:
        details.update(
            window_hours=observed.window_hours,
            handshakes=observed.total,
            hybrid_handshakes=observed.hybrid_pqc_count,
            truncated=observed.truncated,
        )
        lines.append(
            f"Recorded TLS handshakes in 24 h: {observed.hybrid_pqc_count} hybrid out of {observed.total}."
            if en
            else f"Zarejestrowane uzgodnienia TLS w ciągu 24 godz.: {observed.hybrid_pqc_count} hybrydowych na {observed.total}."
        )
        if observed.truncated:
            lines.append("Counts cover a sample." if en else "Liczby dotyczą próbki.")
    return _reply("get_pqc_status", " ".join(lines), **details)


async def pq_tls_snapshot(language: str) -> ExecutionResult:
    from ...certificates.live_probe import probe_pq_tls

    observation, configured = await asyncio.gather(
        optional_read(asyncio.to_thread(probe_pq_tls), timeout=5.0),
        optional_read(asyncio.to_thread(_resolve_pq_listener_enabled), timeout=0.5),
    )
    state = observation.status if observation is not None else "unavailable"
    en = language == "en"
    messages = {
        "verification_failed": (
            "Certyfikat nasłuchu PQ nie przeszedł lokalnej weryfikacji TLS.",
            "The PQ listener certificate failed local TLS verification.",
        ),
        "unexpected_certificate": (
            "W lokalnym teście TLS host PQ przedstawił certyfikat inny niż ML‑DSA‑65.",
            "In the local TLS probe, the PQ hostname presented a certificate other than ML-DSA-65.",
        ),
        "unavailable": (
            "Nie udało się przeprowadzić lokalnego testu TLS dla hosta PQ.",
            "The local TLS probe for the PQ hostname was unavailable.",
        ),
    }
    details: dict[str, str | bool | None] = {
        "status": state,
        "basis": "router_loopback",
        "pq_listener_configured": configured,
    }
    if observation is not None and state == "verified":
        message = (
            f"The PQ hostname presented a verified ML-DSA-65 certificate. It expires {observation.expires_at}."
            if en
            else f"Host PQ przedstawił zweryfikowany certyfikat ML‑DSA‑65. Wygasa {observation.expires_at}."
        )
        details.update(
            signature="ML-DSA-65",
            tls_version=observation.version,
            expires_at=observation.expires_at,
            fingerprint_sha256=observation.fingerprint_sha256,
        )
    else:
        message = messages[state][en]
    if configured is not None:
        setting = (
            ("enabled" if configured else "disabled")
            if en
            else ("włączone" if configured else "wyłączone")
        )
        message = (
            f"Serving a separate PQ certificate is {setting} in settings. {message}"
            if en
            else f"Podawanie osobnego certyfikatu PQ jest {setting} w ustawieniach. {message}"
        )
    return ExecutionResult(
        action="get_pq_tls_status",
        success=state != "unavailable",
        message=message,
        speech_text=message,
        details=details,
    )


_TLS_VERSION_LABELS = {
    "TLSv1": "TLS 1.0",
    "TLSv1.1": "TLS 1.1",
    "TLSv1.2": "TLS 1.2",
    "TLSv1.3": "TLS 1.3",
}


def client_tls_version_snapshot(request, language: str) -> ExecutionResult:
    connection = request_tls_connection(request)
    describe_version = getattr(connection, "version", None)
    version = describe_version() if callable(describe_version) else None
    label = _TLS_VERSION_LABELS.get(version) if isinstance(version, str) else None
    en = language == "en"
    cipher = None
    if label is None:
        message = (
            "The negotiated TLS version for this connection is unavailable."
            if en
            else "Brak danych o wersji TLS uzgodnionej dla tego połączenia."
        )
    else:
        message = (
            f"This connection negotiated {label}."
            if en
            else f"To połączenie uzgodniło {label}."
        )
        describe_cipher = getattr(connection, "cipher", None)
        suite = describe_cipher() if callable(describe_cipher) else None
        if isinstance(suite, tuple) and suite and isinstance(suite[0], str):
            cipher = suite[0]
            message += (
                f" The cipher suite is {cipher}."
                if en
                else f" Uzgodniony zestaw szyfrów to {cipher}."
            )
    return ExecutionResult(
        action="get_client_tls_version",
        success=label is not None,
        message=message,
        speech_text=message,
        details={
            "tls_version": version if label is not None else None,
            "cipher": cipher,
            "basis": "request_tls_transport" if label is not None else None,
        },
    )


def client_tls_snapshot(request, language: str) -> ExecutionResult:
    from ...certificates.ssl_manager import HYBRID_PQC_GROUPS
    from ...infrastructure.middleware.tls_handshake_telemetry import _extract_ssl_facts

    facts = _extract_ssl_facts(request) if request is not None else None
    en = language == "en"
    details = {}
    if not facts:
        message = (
            "The TLS connection carrying this request is unavailable to the router."
            if en
            else "Router nie ma danych TLS dla połączenia, którym dotarło to pytanie."
        )
    else:
        group = facts["group"]
        details = {
            "tls_version": facts["tls_version"],
            "cipher": facts["cipher"],
            "group": group,
        }
        if isinstance(group, str) and group in HYBRID_PQC_GROUPS:
            details["hybrid_pqc"] = True
        if group is None:
            message = (
                "The key exchange group for this connection is unavailable."
                if en
                else "Brak danych o grupie wymiany kluczy w tym połączeniu."
            )
        elif details.get("hybrid_pqc"):
            message = (
                f"This connection negotiated hybrid group {group}."
                if en
                else f"To połączenie wynegocjowało grupę hybrydową {group}."
            )
        else:
            message = (
                f"This connection negotiated group {group}."
                if en
                else f"To połączenie wynegocjowało grupę {group}."
            )
    return ExecutionResult(
        action="get_client_tls_status",
        success=bool(details.get("group")),
        message=message,
        speech_text=message,
        details=details,
    )


_MTLS_MESSAGES = {
    ssl.CERT_NONE: (
        "Nasłuch HTTPS panelu nie żąda certyfikatu klienta podczas zestawiania tego połączenia.",
        "The admin HTTPS listener does not request a client certificate for this connection.",
    ),
    ssl.CERT_OPTIONAL: (
        "mTLS jest włączone. Nasłuch HTTPS panelu prosi o certyfikat klienta i pozwala zestawić TLS również bez niego.",
        "mTLS is enabled. The admin HTTPS listener requests a client certificate and also allows the TLS handshake without one.",
    ),
    ssl.CERT_REQUIRED: (
        "Nasłuch HTTPS panelu wymaga certyfikatu klienta do zestawienia TLS.",
        "The admin HTTPS listener requires a client certificate for the TLS handshake.",
    ),
    None: (
        "Brak danych z nasłuchu HTTPS do potwierdzenia trybu mTLS.",
        "The admin HTTPS listener's mTLS mode could not be verified.",
    ),
}


def admin_mtls_snapshot(request, language: str) -> ExecutionResult:
    mode = request_client_certificate_mode(request)
    message = _MTLS_MESSAGES[mode][language == "en"]
    return ExecutionResult(
        action="get_admin_mtls_status",
        success=mode is not None,
        message=message,
        speech_text=message,
        details={
            "mode": mode.name if mode is not None else None,
            "client_certificate_requested": (
                mode != ssl.CERT_NONE if mode is not None else None
            ),
            "client_certificate_required": (
                mode == ssl.CERT_REQUIRED if mode is not None else None
            ),
            "basis": "request_tls_context" if mode is not None else None,
        },
    )


def _read_escrow_confirmation() -> dict:
    from ..routes.escrow import _read_escrow_flag

    value = _read_escrow_flag(strict=True)
    if value is None:
        return {"confirmed": False}
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None or stamp > datetime.now(UTC):
        raise ValueError("Invalid escrow confirmation timestamp")
    return {"confirmed": True, "confirmed_at": stamp.astimezone(UTC).isoformat()}


async def recovery_snapshot(language: str) -> ExecutionResult:
    details = await optional_read(asyncio.to_thread(_read_escrow_confirmation))
    en = language == "en"
    if details is None:
        message = (
            "Recovery bundle confirmation is unavailable."
            if en
            else "Status potwierdzenia pakietu odzyskiwania jest niedostępny."
        )
    elif details["confirmed"]:
        message = (
            f"Off-device storage of the recovery bundle was confirmed at {details['confirmed_at']}. The confirmation records the operator's declaration."
            if en
            else f"Zapisano potwierdzenie przechowania pakietu odzyskiwania poza routerem ({details['confirmed_at']}). To deklaracja administratora."
        )
    else:
        message = (
            "No off-device recovery bundle confirmation is recorded."
            if en
            else "Brak zapisanego potwierdzenia przechowania pakietu odzyskiwania poza routerem."
        )
    return _reply("get_recovery_status", message, **(details or {}))


def _missing_recovery_tools() -> list[str]:
    from ..routes.escrow import _ESCROW_SCRIPT

    tools = ("doas", "tar", "gpg", "sha256sum")
    missing = [name for name in tools if not shutil.which(name)]
    if not shutil.which(_ESCROW_SCRIPT):
        missing.append("escrow helper")
    return missing


async def recovery_generation_snapshot(language: str) -> ExecutionResult:
    from ...core.config import IS_DEVELOPMENT, IS_WINDOWS

    action = "get_recovery_generation_status"
    en = language == "en"
    if IS_DEVELOPMENT or IS_WINDOWS:
        return _reply(
            action,
            (
                "Recovery bundle generation is available only on a deployed router."
                if en
                else "Pakiet odzyskiwania można utworzyć na wdrożonym routerze."
            ),
            supported_environment=False,
        )
    missing = await optional_read(
        asyncio.to_thread(_missing_recovery_tools), timeout=0.5
    )
    if missing is None:
        return _reply(
            action,
            (
                "The router's recovery bundle tools could not be checked."
                if en
                else "Stan narzędzi do tworzenia pakietu odzyskiwania jest niedostępny."
            ),
        )
    if missing:
        labels = {"escrow helper": "skrypt depozytu kluczy"} if not en else {}
        names = ", ".join(labels.get(name, name) for name in missing)
        message = (
            f"Tools missing for recovery bundle generation: {names}."
            if en
            else f"Do utworzenia pakietu odzyskiwania brakuje narzędzi: {names}."
        )
    else:
        message = (
            "The recovery bundle tools are present. Export requires fresh key-export proof. "
            "Only a recovery test can verify the bundle."
            if en
            else "Narzędzia do utworzenia pakietu odzyskiwania są dostępne. Eksport wymaga świeżego "
            "potwierdzenia tożsamości. Poprawność pakietu sprawdza próba odzyskania."
        )
    return _reply(
        action, message, required_tools_present=not missing, missing_tools=missing
    )
