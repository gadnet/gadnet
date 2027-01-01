from __future__ import annotations

import json
import logging
from dataclasses import dataclass, replace
from pathlib import Path

from .models import ReleaseInventory, SbomComponent

logger = logging.getLogger(__name__)

KNOWN_SURFACES: tuple[str, ...] = ("python", "pwa", "alpine")

APP_SURFACE = "app"
OTA_DELIVERED_SURFACES: frozenset[str] = frozenset({APP_SURFACE})


@dataclass(frozen=True)
class LocalInventory:

    components: tuple[SbomComponent, ...]
    generated: str | None
    version: str | None
    source_path: str
    scanned_purls: frozenset[str] | None = None
    excluded_build_components: int = 0
    observation_error: str | None = None

    @property
    def total(self) -> int:
        return len(self.components)

    @property
    def by_surface(self) -> dict[str, int]:
        counts = dict.fromkeys(KNOWN_SURFACES, 0)
        for c in self.components:
            counts[c.surface] = counts.get(c.surface, 0) + 1
        return counts

    @property
    def unversioned(self) -> tuple[SbomComponent, ...]:
        return tuple(c for c in self.components if not c.has_resolvable_version)

    def purls(self) -> set[str]:
        return {c.purl for c in self.components if c.has_resolvable_version}


EMPTY = LocalInventory(components=(), generated=None, version=None, source_path="")


def runtime_inventory(inventory: LocalInventory) -> LocalInventory:
    runtime = tuple(c for c in inventory.components if c.surface != "pwa")
    return replace(
        inventory,
        components=runtime,
        excluded_build_components=inventory.excluded_build_components
        + inventory.total
        - len(runtime),
    )


INSTALLED_SBOM_FILENAME = "installed-sbom.json"


def store_installed_inventory(
    staging_dir: str | Path, inventory: ReleaseInventory
) -> None:
    path = Path(staging_dir) / INSTALLED_SBOM_FILENAME
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(inventory.model_dump_json(), encoding="utf-8")
    tmp.replace(path)


def installed_inventory_version(staging_dir: str | Path) -> str | None:
    inventory = _read_installed(Path(staging_dir) / INSTALLED_SBOM_FILENAME)
    return inventory.version if inventory is not None else None


def _read_installed(path: Path) -> ReleaseInventory | None:
    try:
        return ReleaseInventory.model_validate_json(path.read_bytes())
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        logger.warning("Installed inventory at %s is unreadable", path, exc_info=True)
        return None


def load_running_inventory(
    image_path: str | Path, staging_dir: str | Path, running_version: str
) -> LocalInventory:
    image = load_inventory(image_path)
    path = Path(staging_dir) / INSTALLED_SBOM_FILENAME
    stored = _read_installed(path)
    if stored is None or stored.version != running_version:
        return image
    if image.total and image.version == running_version:
        return image

    delivered = [c for c in stored.components if c.surface in OTA_DELIVERED_SURFACES]
    kept = [c for c in image.components if c.surface not in OTA_DELIVERED_SURFACES]
    sources = [p for p in (image.source_path, str(path)) if p]
    return LocalInventory(
        components=tuple(kept + delivered),
        generated=stored.generated,
        version=stored.version,
        source_path=" + ".join(sources),
        scanned_purls=frozenset(c.purl for c in stored.components),
    )


def load_inventory(path: str | Path) -> LocalInventory:
    source = Path(path)
    if not source.exists():
        logger.info("Condensed SBOM not present at %s", source)
        return EMPTY

    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        logger.exception("Condensed SBOM at %s is unreadable", source)
        return EMPTY

    if not isinstance(raw, dict):
        logger.error("Condensed SBOM at %s is not a JSON object", source)
        return EMPTY

    entries = raw.get("components")
    if not isinstance(entries, list):
        logger.error("Condensed SBOM at %s has no components array", source)
        return EMPTY

    components: list[SbomComponent] = []
    seen: set[tuple[str, str]] = set()
    skipped = 0
    for entry in entries:
        if not isinstance(entry, dict):
            skipped += 1
            continue
        try:
            component = SbomComponent.model_validate(entry)
        except Exception:
            skipped += 1
            continue
        key = (component.surface, component.purl)
        if key in seen:
            continue
        seen.add(key)
        components.append(component)

    if skipped:
        logger.warning("Skipped %s malformed component entries in %s", skipped, source)

    return LocalInventory(
        components=tuple(components),
        generated=raw.get("generated"),
        version=raw.get("version"),
        source_path=str(source),
    )


def condense(cyclonedx_docs: dict[str, dict]) -> dict:
    out: list[dict] = []
    for surface, doc in cyclonedx_docs.items():
        for comp in doc.get("components", []) or []:
            purl = comp.get("purl")
            if not purl:
                continue
            out.append(
                {
                    "purl": purl,
                    "name": comp.get("name", ""),
                    "version": comp.get("version"),
                    "type": comp.get("type", "library"),
                    "surface": surface,
                    "locations": [
                        p["value"]
                        for p in comp.get("properties", [])
                        if p.get("name", "").startswith("syft:location:")
                        and p.get("name", "").endswith(":path")
                    ],
                }
            )
    out.sort(key=lambda c: (c["surface"], c["purl"]))
    return {"components": out}


REQUIREMENTS_LOCK_CANDIDATES: tuple[str, ...] = (
    "/opt/gadnet/requirements.lock",
    "requirements.lock",
)


VENV_LOCK_MARKER = "/opt/gadnet/venv/.gadnet-lock-sha256"


def local_requirements_digest(
    candidates: tuple[str, ...] = REQUIREMENTS_LOCK_CANDIDATES,
) -> str | None:
    import hashlib

    if candidates is REQUIREMENTS_LOCK_CANDIDATES:
        try:
            marker = Path(VENV_LOCK_MARKER).read_text("ascii").strip().lower()
        except (OSError, UnicodeDecodeError):
            marker = ""
        if len(marker) == 64 and all(c in "0123456789abcdef" for c in marker):
            return marker
    for candidate in candidates:
        path = Path(candidate)
        if path.exists():
            try:
                return hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                logger.warning("Could not read %s for the requirements digest", path)
                return None
    return None
