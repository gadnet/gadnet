import asyncio
import re
from typing import TYPE_CHECKING

from ...updates.models import validate_version
from ...updates.offline import TOOL_PLATFORMS
from .dispatcher import ExecutionResult
from .operations_status import _reply, _timestamp
from .status_sources import optional_read

if TYPE_CHECKING:
    from ..routes.updates import CompareResponse

_COMPONENT_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+~:@-]{0,79}")
_KEY_FINGERPRINT = re.compile(r"[0-9a-f]{4}(?: [0-9a-f]{4}){15}")
_MIB = 1024**2
_OFFLINE_STATES = {
    "unavailable": (
        "Brak zapisanej oferty obrazu do aktualizacji offline.",
        "There is no recorded offline image offer.",
    ),
    "none": (
        "Pakiet offline nie jest przygotowany.",
        "The offline package has not been prepared.",
    ),
    "preparing": (
        "Router przygotowuje pakiet offline.",
        "The offline package is preparing.",
    ),
    "ready": ("Pakiet offline jest gotowy.", "The offline package is ready."),
    "failed": (
        "Przygotowanie pakietu offline zakończyło się niepowodzeniem.",
        "Offline package preparation failed.",
    ),
}


def _version(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return validate_version(value)
    except ValueError:
        return None


def _offline_details(snapshot: dict) -> dict | None:
    phase = snapshot.get("state")
    if not isinstance(phase, str) or phase not in _OFFLINE_STATES:
        return None
    details: dict = {"state": phase}
    if phase == "unavailable":
        return details
    version = _version(snapshot.get("version"))
    if version is None:
        return None
    details["version"] = version
    for key in ("done", "total", "package_size"):
        value = snapshot.get(key)
        if type(value) is int and value >= 0:
            details[key] = value
    if details.get("done", 0) > details.get("total", 0):
        details.pop("done", None)
    field = "platforms" if phase == "ready" else "programs"
    values = snapshot.get(field)
    if isinstance(values, list):
        details[field] = [platform for platform in TOOL_PLATFORMS if platform in values]
    return details


def _offline_message(details: dict, en: bool) -> str:
    parts = [_OFFLINE_STATES[details["state"]][en]]
    if version := details.get("version"):
        parts.append(f"{'Release' if en else 'Wersja'} {version}.")
    if "done" in details and details.get("total", 0):
        done, total = details["done"], details["total"]
        label = "Downloaded" if en else "Pobrano"
        parts.append(
            f"{label} {done * 100 // total}% ({done / _MIB:.1f} / {total / _MIB:.1f} MiB)."
        )
    elif size := details.get("package_size", details.get("total")):
        parts.append(f"{'Size' if en else 'Rozmiar'} {size / _MIB:.1f} MiB.")
    if platforms := details.get("platforms") or details.get("programs"):
        if details["state"] == "ready":
            label = "Ready platforms" if en else "Gotowe warianty"
        else:
            label = "Installer only" if en else "Dostępny sam instalator"
        parts.append(f"{label} — {', '.join(platforms)}.")
    return " ".join(parts)


async def offline_update_package_snapshot(language: str) -> ExecutionResult:
    from ..routes.updates import read_offline_package_status

    en = language == "en"
    operation = "get_offline_update_package"
    snapshot = await optional_read(
        asyncio.to_thread(read_offline_package_status, require_valid=True), timeout=1.5
    )
    details = _offline_details(snapshot) if isinstance(snapshot, dict) else None
    if details is None:
        message = (
            "The offline package status could not be read."
            if en
            else "Nie udało się odczytać stanu pakietu offline."
        )
        return _reply(operation, message, success=False)
    return _reply(operation, _offline_message(details, en), **details)


def _component_summary(result: "CompareResponse", en: bool) -> tuple[dict | None, str]:
    parts = result.components
    if not parts.comparable:
        return None, (
            "The component comparison is unavailable."
            if en
            else "Porównanie składników jest niedostępne."
        )
    counts = {
        "added": len(parts.added),
        "removed": len(parts.removed),
        "changed": len(parts.changed),
    }
    examples = []
    for row in parts.changed[:3]:
        fields = (row.name, row.old_version, row.new_version)
        if all(
            isinstance(value, str) and _COMPONENT_TOKEN.fullmatch(value)
            for value in fields
        ):
            examples.append(
                {"name": row.name, "from": row.old_version, "to": row.new_version}
            )
    message = (
        "Inventory changes — {added} added, {removed} removed, {changed} version changes."
        if en
        else "Zmiany w wykazie — dodano {added}, usunięto {removed}, zmieniono wersję {changed} składników."
    ).format(**counts)
    if examples:
        message += (
            " "
            + ", ".join(
                f"{item['name']} {item['from']} → {item['to']}" for item in examples
            )
            + "."
        )
    return {**counts, "examples": examples}, message


def _vulnerability_summary(
    result: "CompareResponse", en: bool
) -> tuple[dict | None, str]:
    findings = result.vulnerabilities
    if not findings.comparable:
        return None, (
            "The vulnerability report comparison is unavailable."
            if en
            else "Porównanie raportów podatności jest niedostępne."
        )
    counts = {
        key: len(getattr(findings, key))
        for key in (
            "fixed",
            "introduced",
            "remaining",
            "reclassified",
            "system_fixed",
            "system_introduced",
        )
    }
    app_only = findings.scope == "update"
    if en:
        heading = "Application bundle" if app_only else "Full image"
        message = f"{heading} — {{fixed}} findings fixed, {{introduced}} introduced, {{remaining}} retained, {{reclassified}} reclassified."
        extra = " The full image also has {system_fixed} fixes and {system_introduced} new findings outside the application bundle."
    else:
        heading = "Paczka aplikacji" if app_only else "Pełny obraz systemu"
        message = f"{heading} — naprawiono {{fixed}}, pojawiło się {{introduced}}, pozostało {{remaining}}, zmieniono klasyfikację {{reclassified}} ustaleń."
        extra = " Pełny obraz zawiera też {system_fixed} poprawek i {system_introduced} nowych ustaleń poza paczką aplikacji."
    if app_only and (counts["system_fixed"] or counts["system_introduced"]):
        message += extra
    return {"scope": findings.scope, **counts}, message.format(**counts)


async def update_comparison_snapshot(language: str) -> ExecutionResult:
    from ..routes.updates import read_update_comparison

    en = language == "en"
    operation = "get_update_comparison"
    result = await optional_read(
        read_update_comparison(require_valid=True, retain_history=False), timeout=3.0
    )
    if result is None:
        message = (
            "The saved release comparison could not be read."
            if en
            else "Nie udało się odczytać zapisanego porównania wersji."
        )
        return _reply(operation, message, success=False)
    installed = _version(result.installed_version)
    offered = _version(result.candidate_version)
    details = {"installed_version": installed, "offered_version": offered}
    if not offered:
        message = (
            "There is no recorded release offer."
            if en
            else "Brak zapisanej oferty aktualizacji."
        )
        return _reply(operation, message, **details)
    if not result.available:
        message = (
            f"Release {offered} is recorded, but the comparison evidence for it is unavailable."
            if en
            else f"Zapisano ofertę wersji {offered}. Brakuje danych do jej porównania."
        )
        return _reply(operation, message, **details)
    components, component_message = _component_summary(result, en)
    findings, finding_message = _vulnerability_summary(result, en)
    heading = (
        f"Saved release comparison — {installed or '?'} → {offered}."
        if en
        else f"Zapisane porównanie wersji — {installed or '?'} → {offered}."
    )
    stamp = _timestamp(result.fetched_at)
    if stamp:
        heading += f" {'Evidence fetched' if en else 'Dane pobrano'} {stamp}."
    return _reply(
        operation,
        f"{heading} {component_message} {finding_message}",
        **details,
        fetched_at=stamp,
        components=components,
        vulnerabilities=findings,
    )


async def update_key_snapshot(language: str) -> ExecutionResult:
    from ..routes.updates import read_update_keys

    en = language == "en"
    operation = "get_update_keys"
    snapshot = await optional_read(
        asyncio.to_thread(read_update_keys, require_valid=True), timeout=1.5
    )
    if snapshot is None:
        message = (
            "The release signing key status could not be read."
            if en
            else "Nie udało się odczytać stanu kluczy podpisu aktualizacji."
        )
        return _reply(operation, message, success=False)

    fingerprints = [
        key.fingerprint
        for key in snapshot.trusted
        if _KEY_FINGERPRINT.fullmatch(key.fingerprint)
    ]
    count = len(fingerprints)
    lines = [
        (
            f"Release keys loaded by the router — {count}."
            if en
            else f"Klucze podpisu aktualizacji wczytane przez router — {count}."
        )
    ]
    if snapshot.sequence > 0:
        lines.append(
            f"Trusted key set sequence {snapshot.sequence}."
            if en
            else f"Numer zaufanego zestawu kluczy {snapshot.sequence}."
        )
    pending = snapshot.pending
    offer_details = None
    if pending is None:
        lines.append(
            "There is no offer awaiting review."
            if en
            else "Brak oferty oczekującej na weryfikację."
        )
    else:
        offered_count = sum(
            bool(_KEY_FINGERPRINT.fullmatch(value)) for value in pending.fingerprints
        )
        offer_details = {
            "sequence": pending.sequence,
            "key_count": offered_count,
            "fetched_at": _timestamp(pending.fetched_at),
        }
        lines.append(
            f"Key set {pending.sequence} awaits review in System updates. Compare its fingerprint with the publisher’s."
            if en
            else f"Zestaw kluczy {pending.sequence} czeka na weryfikację w Aktualizacjach systemu. Porównaj odcisk z podanym przez wydawcę."
        )
    return _reply(
        operation,
        " ".join(lines),
        trusted_count=count,
        trusted_fingerprints=fingerprints,
        keyset_sequence=snapshot.sequence,
        pending_offer=offer_details,
    )
