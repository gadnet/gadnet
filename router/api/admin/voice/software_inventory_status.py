import asyncio
import re

from ...core.config import get_config
from ...updates import runtime_sbom, sbom_local
from ...version import BACKEND_VERSION
from .assistant_models import SOFTWARE_PACKAGE_NAME
from .dispatcher import ExecutionResult
from .status_sources import optional_read

_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+!~:@=\-]{0,119}")
_ECOSYSTEM = re.compile(r"[a-z0-9]{1,16}")
_OPERATION = "get_installed_software"
_EVIDENCE = {
    "observed": ("odczyt systemu", "system observation"),
    "recorded": ("zapis wydania", "release inventory"),
    "unverified": ("wymaga potwierdzenia", "needs verification"),
}
_EVIDENCE_RANK = {status: rank for rank, status in enumerate(_EVIDENCE)}


def _reply(message: str, *, success: bool = True, **details: object) -> ExecutionResult:
    return ExecutionResult(
        action=_OPERATION,
        success=success,
        message=message,
        speech_text=message,
        details=details,
    )


def _inventory_summary(
    inventory: sbom_local.LocalInventory, en: bool
) -> ExecutionResult:
    distinct = {component.purl for component in inventory.components}
    observed = {
        component.purl
        for component in inventory.components
        if component.inventory_status == "observed"
    }
    message = (
        f"The installed software inventory lists {len(distinct)} distinct components. "
        f"System metadata confirms {len(observed)} of them."
        if en
        else f"Inwentarz zainstalowanego oprogramowania zawiera {len(distinct)} różnych komponentów. "
        f"Metadane systemu potwierdzają {len(observed)} z nich."
    )
    if inventory.observation_error:
        message += (
            " Some inventory sources could not be read."
            if en
            else " Część źródeł inwentarza jest niedostępna."
        )
    return _reply(
        message,
        basis="installed_software_inventory",
        components=len(distinct),
        observed_components=len(observed),
        observation_incomplete=bool(inventory.observation_error),
    )


def _package_status(
    inventory: sbom_local.LocalInventory, target: str, en: bool
) -> ExecutionResult:
    matches: dict[tuple[str, str], str] = {}
    name = target.casefold()
    for component in inventory.components:
        if component.name.casefold() != name:
            continue
        ecosystem = component.purl.removeprefix("pkg:").partition("/")[0]
        if not _ECOSYSTEM.fullmatch(ecosystem):
            continue
        version = component.version or ""
        key = (ecosystem, version if _VERSION.fullmatch(version) else "")
        evidence = component.inventory_status
        if evidence not in _EVIDENCE:
            evidence = "unverified"
        previous = matches.get(key, "unverified")
        matches[key] = min((previous, evidence), key=_EVIDENCE_RANK.__getitem__)
    has_observation = "observed" in matches.values()
    shown = sorted(
        matches.items(), key=lambda match: (_EVIDENCE_RANK[match[1]], match[0])
    )[:8]
    if not shown:
        message = (
            f"The inventory has no entry with the exact name {target}."
            if en
            else f"W inwentarzu brak wpisu o dokładnej nazwie {target}."
        )
    else:
        unknown = "version unavailable" if en else "brak wersji"
        descriptions = [
            f"{version or unknown} ({ecosystem}, {_EVIDENCE[evidence][en]})"
            for (ecosystem, version), evidence in shown
        ]
        message = f"{target} — " + ", ".join(descriptions)
        message += "…" if len(shown) < len(matches) else "."
    if inventory.observation_error:
        message += (
            " Some inventory sources could not be read."
            if en
            else " Część źródeł inwentarza jest niedostępna."
        )
    return _reply(
        message,
        success=bool(shown),
        basis="installed_software_inventory",
        package=target,
        observed=True if has_observation else None,
        match_count=len(matches),
        versions=[
            {"ecosystem": ecosystem, "version": version or None, "evidence": evidence}
            for (ecosystem, version), evidence in shown
        ],
        observation_incomplete=bool(inventory.observation_error),
    )


async def software_inventory_snapshot(
    language: str, target: str | None = None
) -> ExecutionResult:
    en = language == "en"
    if target is not None and not re.fullmatch(SOFTWARE_PACKAGE_NAME, target):
        message = "Specify one package name." if en else "Podaj nazwę jednego pakietu."
        return _reply(message, success=False)
    config = get_config().updates
    observation = await optional_read(
        asyncio.to_thread(
            runtime_sbom.observe_running_release,
            config.SBOM_PATH,
            config.STAGING_DIR,
            BACKEND_VERSION,
            retain_history=False,
        )
    )
    inventory = sbom_local.runtime_inventory(observation) if observation else None
    if inventory is None or not inventory.components:
        message = (
            "The installed software inventory is unavailable."
            if en
            else "Inwentarz zainstalowanego oprogramowania jest niedostępny."
        )
        return _reply(message, success=False)
    if target is None:
        return _inventory_summary(inventory, en)
    return _package_status(inventory, target, en)
