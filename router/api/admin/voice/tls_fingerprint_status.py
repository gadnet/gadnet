import re
from datetime import UTC, datetime

from ...network.tls_fingerprint.models import (
    FeedStatus,
    FingerprintAction,
    FingerprintType,
    TLSFingerprintEntry,
)
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_ZONE_MODES = {
    "inherit": ("dziedziczy politykę ogólną IPS", "inherits the global IPS policy"),
    "block": ("skonfigurowano blokowanie dopasowań", "configured to block matches"),
    "log_only": ("tylko rejestruje dopasowania", "logs matches only"),
    "disabled": ("wyłączono działanie po dopasowaniu", "action on matches is disabled"),
}
_FIREWALL_PATHS = {
    "attached": (
        "Łańcuch odcisków TLS jest połączony z przekazywaniem ruchu.",
        "The TLS fingerprint chain is attached to forwarding.",
    ),
    "absent": (
        "Brak łańcucha odcisków TLS w odczytanej zaporze.",
        "The TLS fingerprint chain is absent from the observed firewall.",
    ),
    "detached": (
        "Łańcuch odcisków TLS istnieje bez potwierdzonego połączenia z przekazywaniem ruchu.",
        "The TLS fingerprint chain exists without a confirmed link to forwarding.",
    ),
}


async def tls_fingerprint_entry_snapshot(
    language: str, target: str | None
) -> ExecutionResult:
    from ...network.tls_fingerprint.manager import tls_fingerprint_manager

    en = language == "en"
    operation = "get_tls_fingerprint_entry"

    def reply(message: str, **details: object) -> ExecutionResult:
        return ExecutionResult(
            action=operation,
            success=bool(details),
            message=message,
            speech_text=message,
            details=details,
        )

    if not target or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,127}", target):
        return reply(
            "Specify the TLS fingerprint entry ID."
            if en
            else "Podaj identyfikator wpisu odcisku TLS."
        )

    async def lookup() -> tuple[TLSFingerprintEntry | None]:
        return (await tls_fingerprint_manager.get_entry(target, primary_only=True),)

    result = await optional_read(lookup(), timeout=0.8)
    if result is None:
        return reply(
            "The TLS fingerprint entry could not be read."
            if en
            else "Nie udało się odczytać wpisu odcisku TLS."
        )
    (entry,) = result
    if entry is None:
        return reply(
            "No saved TLS fingerprint entry matches that ID."
            if en
            else "Nie znaleziono zapisanego wpisu odcisku TLS o tym identyfikatorze."
        )
    expiry = entry.expires_at
    if expiry is not None and expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=UTC)
    expired = expiry is not None and expiry <= datetime.now(UTC)
    action = {
        FingerprintAction.BLOCK: ("blokowanie", "block"),
        FingerprintAction.ALLOW: ("zezwalanie", "allow"),
        FingerprintAction.LOG: ("rejestrowanie", "log"),
    }[entry.action][en]
    fingerprint_type = entry.fingerprint_type.value.upper()
    scope = (
        ("one zone" if entry.zone_id else "all zones")
        if en
        else ("jedna strefa" if entry.zone_id else "wszystkie strefy")
    )
    message = (
        f"Saved {fingerprint_type} entry. Configured action — {action}. Scope — {scope}."
        if en
        else f"Zapisany wpis {fingerprint_type}. Skonfigurowane działanie — {action}. Zakres — {scope}."
    )
    if expired:
        message += " The record has expired." if en else " Wpis wygasł."
    return reply(
        message,
        entry_id=entry.entry_id,
        fingerprint_type=entry.fingerprint_type.value,
        configured_action=entry.action.value,
        zone_id=entry.zone_id,
        source=entry.source.value,
        expires_at=expiry.astimezone(UTC).isoformat() if expiry is not None else None,
        expired=expired,
    )


async def tls_fingerprint_entries_snapshot(language: str) -> ExecutionResult:
    from ...network.tls_fingerprint.manager import tls_fingerprint_manager

    en = language == "en"
    actions = await optional_read(
        tls_fingerprint_manager.summarize_saved_entries(), timeout=0.8
    )
    if actions is None:
        message = (
            "Saved TLS fingerprint entries are unavailable."
            if en
            else "Zapisane wpisy odcisków TLS są niedostępne."
        )
        details = {}
    else:
        block = actions[FingerprintAction.BLOCK]
        allow = actions[FingerprintAction.ALLOW]
        log = actions[FingerprintAction.LOG]
        details = {
            "saved_entries": block + allow + log,
            "block": block,
            "allow": allow,
            "log": log,
        }
        message = (
            f"Saved TLS fingerprint entries — block: {block}, allow: {allow}, log: {log}."
            if en
            else f"Zapisane wpisy odcisków TLS — blokowanie: {block}, zezwalanie: {allow}, rejestrowanie: {log}."
        )
    return ExecutionResult(
        action="get_tls_fingerprint_entries",
        success=actions is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def tls_fingerprint_feeds_snapshot(language: str) -> ExecutionResult:
    from ...network.tls_fingerprint.manager import tls_fingerprint_manager

    en = language == "en"
    feeds = await optional_read(
        tls_fingerprint_manager.list_feeds(primary_only=True), timeout=0.8
    )
    if feeds is None:
        message = (
            "Saved TLS fingerprint feeds are unavailable."
            if en
            else "Zapisane źródła odcisków TLS są niedostępne."
        )
        details: dict = {}
    else:
        enabled = sum(feed.enabled for feed in feeds)
        errors = sum(feed.enabled and feed.status == FeedStatus.ERROR for feed in feeds)
        details = {
            "saved_feeds": len(feeds),
            "enabled_feeds": enabled,
            "enabled_feeds_with_error": errors,
        }
        message = (
            f"TLS fingerprint feeds: {len(feeds)} saved, {enabled} enabled, {errors} enabled with a recorded error."
            if en
            else f"Źródła odcisków TLS: zapisane {len(feeds)}, włączone {enabled}, włączone z zapisanym błędem {errors}."
        )
    return ExecutionResult(
        action="get_tls_fingerprint_feeds",
        success=feeds is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def tls_fingerprint_observed_snapshot(language: str) -> ExecutionResult:
    from ...network.tls_fingerprint.manager import tls_fingerprint_manager

    en = language == "en"
    counts = await optional_read(
        tls_fingerprint_manager.summarize_observed(), timeout=0.8
    )
    if counts is None:
        message = (
            "Retained TLS fingerprint observations are unavailable."
            if en
            else "Zachowane obserwacje odcisków TLS są niedostępne."
        )
        details = {}
    else:
        ja3, ja4 = counts[FingerprintType.JA3], counts[FingerprintType.JA4]
        details = {"retained_observations": ja3 + ja4, "ja3": ja3, "ja4": ja4}
        message = (
            f"Distinct TLS fingerprints in the retained observations — JA3: {ja3}, JA4: {ja4}."
            if en
            else f"Unikalne odciski TLS w zachowanych obserwacjach — JA3: {ja3}, JA4: {ja4}."
        )
    return ExecutionResult(
        action="get_tls_fingerprint_observed",
        success=counts is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def tls_fingerprint_snapshot(language: str) -> ExecutionResult:
    from ...network.tls_fingerprint.capture import tls_capture_backend
    from ...network.tls_fingerprint.enforcer import tls_enforcer
    from ...network.tls_fingerprint.manager import tls_fingerprint_manager

    en = language == "en"
    active = tls_capture_backend.supervisor_running
    workers = len(tls_capture_backend.interfaces) if active else 0
    tracked = tls_enforcer.tracked_unexpired_count()
    details: dict = {
        "capture_supervisor_running": active,
        "capture_workers": workers,
        "unexpired_blocks_tracked_in_process": tracked,
    }
    if active:
        capture = (
            f"TLS capture supervisor running in this process. Live interface tasks: {workers}."
            if en
            else f"Nadzór przechwytywania TLS działa w tym procesie. Aktywne zadania przechwytywania: {workers}."
        )
    else:
        capture = (
            "The TLS capture supervisor is inactive in this process."
            if en
            else "Nadzór przechwytywania TLS jest nieaktywny w tym procesie."
        )
    lines = [capture]
    matches = await optional_read(
        tls_fingerprint_manager.summarize_block_log(primary_only=True), timeout=0.8
    )
    if matches is None:
        lines.append(
            "The TLS block-match log is unavailable."
            if en
            else "Dziennik dopasowań do listy blokad TLS jest niedostępny."
        )
    else:
        count, latest, full = matches
        details.update(block_matches_24h=count, retained_log_at_capacity=full)
        lines.append(
            f"Matches logged before enforcement in the last 24 hours: {count}."
            if en
            else f"Dopasowania zapisane przed egzekwowaniem w ostatnich 24 godzinach: {count}."
        )
        if latest is not None:
            stamp = latest.isoformat(timespec="seconds")
            details["last_recorded_block_match_at"] = stamp
            lines.append(
                f"Last recorded match — {stamp}."
                if en
                else f"Ostatnie zapisane dopasowanie — {stamp}."
            )
        if full:
            lines.append(
                "The retained log is at its size limit."
                if en
                else "Zachowany dziennik osiągnął limit rozmiaru."
            )
    lines.append(
        f"Unexpired blocks tracked by this process: {tracked}."
        if en
        else f"Niewygasłe blokady śledzone przez ten proces: {tracked}."
    )
    message = " ".join(lines)
    return ExecutionResult(
        action="get_tls_fingerprint_status",
        success=True,
        message=message,
        speech_text=message,
        details=details,
    )


async def tls_fingerprint_statistics_snapshot(language: str) -> ExecutionResult:
    from ...network.tls_fingerprint.manager import tls_fingerprint_manager

    en = language == "en"
    stats = await optional_read(
        tls_fingerprint_manager.get_statistics(primary_only=True), timeout=1.5
    )
    if stats is None:
        message = (
            "TLS fingerprint statistics are unavailable."
            if en
            else "Statystyki odcisków TLS są niedostępne."
        )
        details = {}
    else:
        details = stats.model_dump(mode="json", exclude={"blocked_connections_24h"})
        details["recorded_block_matches_24h"] = stats.blocked_connections_24h
        message = (
            f"Saved TLS fingerprint entries — {stats.total_entries}. Active feeds — {stats.active_feeds} of {stats.total_feeds}. Enabled zones — {stats.zones_enabled}. Retained fingerprints — {stats.observed_fingerprints_24h}. Block matches recorded in 24 hours — {stats.blocked_connections_24h}."
            if en
            else f"Zapisane wpisy odcisków TLS — {stats.total_entries}. Aktywne źródła — {stats.active_feeds} z {stats.total_feeds}. Włączone strefy — {stats.zones_enabled}. Zachowane odciski — {stats.observed_fingerprints_24h}. Dopasowania do blokad zapisane w ciągu 24 godzin — {stats.blocked_connections_24h}."
        )
    return ExecutionResult(
        action="get_tls_fingerprint_statistics",
        success=stats is not None,
        message=message,
        speech_text=message,
        details=details,
    )


async def tls_fingerprint_firewall_snapshot(language: str) -> ExecutionResult:
    from ...network.tls_fingerprint.observation import observe_tls_firewall

    en = language == "en"
    operation = "get_tls_fingerprint_firewall"
    observation = await optional_read(observe_tls_firewall(), timeout=1.5)
    if observation is None or observation["path"] not in _FIREWALL_PATHS:
        message = (
            "The installed TLS fingerprint firewall policy is unavailable."
            if en
            else "Odczyt załadowanej polityki odcisków TLS w zaporze jest niedostępny."
        )
        return ExecutionResult(
            action=operation, success=False, message=message, speech_text=message
        )
    engine, path = observation["backend"], observation["path"]
    lines = [f"{engine}. {_FIREWALL_PATHS[path][en]}"]
    if path == "attached":
        families = ("IPv4", "IPv6") if engine == "nftables" else ("IPv4",)
        for family in families:
            count = observation[f"{family.lower()}_sources"]
            if count is None:
                lines.append(
                    f"{family} source count unavailable."
                    if en
                    else f"Liczba źródeł {family} jest niedostępna."
                )
            else:
                lines.append(
                    f"{family} sources with a loaded drop rule: {count}."
                    if en
                    else f"Źródła {family} objęte załadowaną regułą DROP: {count}."
                )
    message = " ".join(lines)
    return ExecutionResult(
        action=operation,
        success=True,
        message=message,
        speech_text=message,
        details=observation,
    )


async def zone_tls_fingerprint_snapshot(zone: str, name: str, language: str) -> dict:
    from ...core.config import get_config
    from ...network.tls_fingerprint.manager import tls_fingerprint_manager

    en = language == "en"
    policy = await optional_read(
        tls_fingerprint_manager.get_zone_policy(zone, primary_only=True), timeout=0.8
    )
    if policy is None:
        message = (
            "The zone TLS fingerprint policy is unavailable."
            if en
            else "Polityka odcisków TLS dla tej strefy jest niedostępna."
        )
        return {"success": False, "message": f"{name}. {message}", "data": {}}
    mode = policy.enforcement_mode.value if policy.enabled else "inherit"
    configured_ips_mode = get_config().security.IPS_ENFORCEMENT_MODE
    message = f"{name} · {_ZONE_MODES[mode][en]}."
    if configured_ips_mode == "off" and mode in {"block", "inherit"}:
        message += (
            "Global IPS is disabled in configuration."
            if en
            else "Globalny IPS jest wyłączony w konfiguracji."
        )
    details = {
        "zone": zone,
        "policy_mode": mode,
        "log_blocked_only": policy.enabled and policy.log_blocked_only,
        "configured_ips_mode": configured_ips_mode,
    }
    return {"success": True, "message": message, "data": details}
