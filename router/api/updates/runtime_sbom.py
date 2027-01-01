from __future__ import annotations

import hashlib
import json
import logging
import mmap
import os
import platform
import re
import tempfile
import time
from dataclasses import replace
from datetime import UTC, datetime
from email.parser import Parser
from functools import lru_cache
from pathlib import Path
from urllib.parse import quote, urlencode

from .models import SbomComponent
from .sbom_local import LocalInventory, load_running_inventory

logger = logging.getLogger(__name__)
APK_DB = Path("/lib/apk/db/installed")
ALPINE_RELEASE = Path("/etc/alpine-release")
OBSERVED_FILENAME = "runtime-sbom.json"


def apk_records(text: str) -> list[dict[str, str]]:
    records = []
    for block in text.strip().split("\n\n"):
        record = {}
        for line in block.splitlines():
            if line[:2] in {"P:", "V:", "A:", "o:"}:
                record[line[0]] = line[2:]
        if record.get("P") and record.get("V") and record.get("A"):
            records.append(record)
        elif block.strip():
            raise ValueError("incomplete APK database record")
    if not records:
        raise ValueError("empty APK database")
    return records


def apk_component(record: dict[str, str], distro: str) -> SbomComponent:
    qualifiers = {"arch": record["A"], "distro": f"alpine-{distro}"}
    if record.get("o") and record["o"] != record["P"]:
        qualifiers["upstream"] = record["o"]
    name, version = record["P"], record["V"]
    return SbomComponent(
        name=name,
        version=version,
        surface="alpine",
        inventory_status="observed",
        purl=f"pkg:apk/alpine/{quote(name, safe='')}@{quote(version, safe='')}?{urlencode(sorted(qualifiers.items()))}",
        locations=["/lib/apk/db/installed"],
    )


def _python_component(path: Path, location: str) -> SbomComponent:
    metadata = Parser().parsestr(path.read_text(encoding="utf-8"))
    name, version = metadata.get("Name"), metadata.get("Version")
    if not name or not version:
        raise ValueError(f"incomplete Python metadata: {path}")
    name = re.sub(r"[-_.]+", "-", name).lower()
    return SbomComponent(
        name=name,
        version=version,
        purl=f"pkg:pypi/{quote(name, safe='')}@{quote(version, safe='')}",
        surface="python" if location.startswith("/opt/gadnet/venv/") else "alpine",
        locations=[location],
        inventory_status="observed",
    )


def _inline_string(data: mmap.mmap | bytes, offset: int) -> tuple[bytes, int]:
    size = 0
    for shift in range(0, 64, 7):
        value = data[offset]
        offset += 1
        size |= (value & 127) << shift
        if not value & 128:
            end = offset + size
            if end > len(data):
                raise ValueError("truncated Go build info")
            return data[offset:end], end
    raise ValueError("invalid Go build info length")


def go_modules(data: mmap.mmap | bytes) -> list[tuple[str, str]]:
    start = data.find(b"\xff Go buildinf:")
    if start < 0:
        return []
    if start + 32 > len(data) or not data[start + 15] & 2:
        raise ValueError("Go binary needs a full catalog scan (non-inline build info)")
    go_version, offset = _inline_string(data, start + 32)
    module_info, _ = _inline_string(data, offset)
    text = module_info[16:-16].decode("utf-8")
    modules: list[tuple[str, str]] = [
        ("stdlib", go_version.decode().removeprefix("go"))
    ]
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) >= 3 and fields[0] in {"mod", "dep"}:
            modules.append((fields[1], fields[2]))
        elif len(fields) >= 3 and fields[0] == "=>" and modules:
            modules[-1] = (fields[1], fields[2])
    return [
        (name, version) for name, version in modules if version not in {"", "(devel)"}
    ]


def collect(root: Path, kernel: str, baseline: LocalInventory) -> LocalInventory:
    apk_db = root / "lib/apk/db/installed"
    text = apk_db.read_text(encoding="utf-8")
    distro = (root / "etc/alpine-release").read_text(encoding="utf-8").strip()
    records = apk_records(text)
    components = [apk_component(record, distro) for record in records]
    venv_path = root / "opt/gadnet/venv"
    venv = venv_path if venv_path.is_dir() else None
    paths = _inventory_paths(root, text, baseline, venv)
    catalogued_locations, errors = _observe_inventory_paths(root, paths, components)
    running_kernel = _running_kernel_component(records, kernel)
    if running_kernel:
        components.append(running_kernel)
    components.extend(
        _retain_baseline_components(
            root,
            baseline,
            components,
            catalogued_locations,
            errors,
            has_venv=venv is not None,
        )
    )
    unique = {(c.surface, c.purl): c for c in components}
    return replace(
        baseline,
        components=tuple(unique[key] for key in sorted(unique)),
        generated=datetime.now(UTC).isoformat(),
        source_path=str(apk_db) + " + installed package metadata",
        observation_error="; ".join(errors[:5]) or None,
        scanned_purls=(
            baseline.scanned_purls
            if baseline.scanned_purls is not None
            else frozenset(c.purl for c in baseline.components)
        ),
    )


def _inventory_paths(
    root: Path, text: str, baseline: LocalInventory, venv: Path | None
) -> set[Path]:
    paths: set[Path] = set()
    directory = ""
    for line in text.splitlines():
        if line.startswith("F:"):
            directory = line[2:]
        elif line.startswith("R:"):
            path = root / directory.lstrip("/") / line[2:]
            if path.name in {"METADATA", "PKG-INFO", "package.json"} or directory in {
                "bin",
                "sbin",
                "usr/bin",
                "usr/sbin",
            }:
                paths.add(path)
    if venv is not None:
        for pattern in (
            "**/*.dist-info/METADATA",
            "**/*.egg-info/PKG-INFO",
            "**/package.json",
        ):
            paths.update(venv.glob(pattern))
    for site in (root / "usr/lib").glob("python*/site-packages"):
        for pattern in (
            "**/*.dist-info/METADATA",
            "**/*.egg-info/PKG-INFO",
            "**/package.json",
        ):
            paths.update(site.glob(pattern))
    node = root / "usr/lib/node_modules"
    if node.is_dir():
        paths.update(node.glob("**/package.json"))
    for component in baseline.components:
        for location in component.locations:
            if location != "/lib/apk/db/installed":
                paths.add(root / location.lstrip("/"))
    return paths


def _observe_inventory_paths(
    root: Path, paths: set[Path], components: list[SbomComponent]
) -> tuple[set[str], list[str]]:
    catalogued_locations: set[str] = set()
    errors: list[str] = []
    resolved_root = root.resolve()
    root_parts = resolved_root.parts
    for path in sorted(paths):
        try:
            resolved_path = path.resolve()
            if resolved_path.parts[: len(root_parts)] != root_parts:
                resolved_path.relative_to(resolved_root)
            if not path.is_file():
                continue
            location = "/" + path.relative_to(root).as_posix()
            observed = _read_installed_components(path, location)
            if observed is not None:
                components.extend(observed)
                catalogued_locations.add(location)
        except (OSError, ValueError, IndexError, UnicodeError) as exc:
            errors.append(f"{path}: {exc}")
    return catalogued_locations, errors


def _read_installed_components(path: Path, location: str) -> list[SbomComponent] | None:
    if path.name in {"METADATA", "PKG-INFO"}:
        return [_python_component(path, location)]
    if path.name == "package.json":
        package = _npm_component(path, location)
        return [package] if package else None
    if not path.stat().st_size:
        return None
    with (
        path.open("rb") as stream,
        mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data,
    ):
        return [
            SbomComponent(
                name=name,
                version=version,
                surface="alpine",
                inventory_status="observed",
                purl=f"pkg:golang/{quote(name, safe='/')}@{quote(version, safe='')}",
                locations=[location],
            )
            for name, version in go_modules(data)
        ]


def _npm_component(path: Path, location: str) -> SbomComponent | None:
    package = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(package, dict):
        raise ValueError("npm metadata is not an object")
    name, version = package.get("name"), package.get("version")
    if (name is not None and not isinstance(name, str)) or (
        version is not None and not isinstance(version, str)
    ):
        raise ValueError("npm name/version must be strings")
    if name and version:
        return SbomComponent(
            name=name,
            version=version,
            surface="alpine",
            inventory_status="observed",
            purl=f"pkg:npm/{quote(name, safe='/')}@{quote(version, safe='')}",
            locations=[location],
        )
    return None


def _running_kernel_component(
    records: list[dict[str, str]], kernel: str
) -> SbomComponent | None:
    installed_kernel = next((r["V"] for r in records if r["P"] == "linux-rpi"), None)
    expected = re.sub(r"-r(\d+)$", r"-\1-rpi", installed_kernel or "")
    if kernel and kernel != expected:
        return SbomComponent(
            name="linux-running",
            version=kernel,
            surface="alpine",
            type="operating-system",
            purl=f"pkg:generic/linux-running@{quote(kernel, safe='')}",
            inventory_status="observed",
        )
    return None


def _retain_baseline_components(
    root: Path,
    baseline: LocalInventory,
    components: list[SbomComponent],
    catalogued_locations: set[str],
    errors: list[str],
    *,
    has_venv: bool,
) -> list[SbomComponent]:
    found = {c.purl for c in components}
    old_apks = {c.purl for c in baseline.components if c.purl.startswith("pkg:apk/")}
    new_apks = {c.purl for c in components if c.purl.startswith("pkg:apk/")}
    older: list[SbomComponent] = []
    observation_changed = old_apks != new_apks or bool(errors)
    for old in baseline.components:
        if old.surface == "pwa" or old.purl.startswith("pkg:apk/") or old.purl in found:
            continue
        if old.surface == "python" and has_venv:
            continue
        if old.locations and all(
            location in catalogued_locations for location in old.locations
        ):
            continue
        if old.locations and all(
            not (root / p.lstrip("/")).exists() for p in old.locations
        ):
            continue
        status = "unverified" if observation_changed else old.inventory_status
        older.append(old.model_copy(update={"inventory_status": status}))
    return older


def _atomic_json(path: Path, document: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(prefix=".sbom-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(document, stream, ensure_ascii=True, sort_keys=True)
            stream.write("\n")
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def persist(inventory: LocalInventory, staging: Path) -> None:
    document = {
        "version": inventory.version,
        "generated": inventory.generated,
        "source": inventory.source_path,
        "observation_error": inventory.observation_error,
        "components": [
            c.model_dump() for c in inventory.components if c.surface != "pwa"
        ],
    }
    identity = [
        {k: v for k, v in c.items() if k != "locations"} for c in document["components"]
    ]
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    previous_path = staging / OBSERVED_FILENAME
    if previous_path.is_file():
        try:
            previous = json.loads(previous_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            previous = {}
        if not isinstance(previous, dict):
            previous = {}
        entries = previous.get("components", [])
        before = (
            {
                c["purl"]
                for c in entries
                if isinstance(c, dict) and isinstance(c.get("purl"), str)
            }
            if isinstance(entries, list)
            else set()
        )
    else:
        before = set()
    now = {c["purl"] for c in document["components"]}
    document["added_purls"] = sorted(now - before)
    document["removed_purls"] = sorted(before - now)
    document["inventory_digest"] = digest
    history = staging / "sbom-history" / f"{digest}.json"
    if not history.exists():
        _atomic_json(history, document)
    if not previous_path.is_file() or previous.get("inventory_digest") != digest:
        _atomic_json(previous_path, document)


@lru_cache(maxsize=4)
def _collect_cached(key: tuple, baseline: tuple[str, ...]) -> LocalInventory:
    root, kernel, version, scanned, *unused = key
    inventory = LocalInventory(
        components=tuple(SbomComponent.model_validate_json(c) for c in baseline),
        generated=None,
        version=version,
        source_path="",
        scanned_purls=scanned,
    )
    return collect(Path(root), kernel, inventory)


def observe_running_release(
    image_path: str, staging: str, running_version: str, *, retain_history: bool = True
) -> LocalInventory:
    inventory = load_running_inventory(image_path, staging, running_version)
    return observe(inventory, staging, retain_history=retain_history)


def observe(
    inventory: LocalInventory, staging: str | Path, *, retain_history: bool = True
) -> LocalInventory:
    if platform.system() != "Linux" or not APK_DB.exists():
        return inventory
    try:
        metadata = [APK_DB, ALPINE_RELEASE]
        venv = Path("/opt/gadnet/venv")
        metadata.extend(venv.glob("**/*.dist-info/METADATA"))
        stamps = tuple(
            (str(p), p.stat().st_mtime_ns, p.stat().st_size) for p in sorted(metadata)
        )
        key = (
            "/",
            platform.release(),
            inventory.version,
            inventory.scanned_purls,
            stamps,
            int(time.monotonic() // 300),
        )
        observed = _collect_cached(
            key, tuple(c.model_dump_json() for c in inventory.components)
        )
        if any(
            p.stat().st_mtime_ns != stamp[1]
            for p, stamp in zip(sorted(metadata), stamps, strict=True)
        ):
            raise ValueError(
                "package metadata changed during inventory collection; retry required"
            )
        observed = replace(
            observed,
            excluded_build_components=sum(
                c.surface == "pwa" for c in inventory.components
            ),
        )
        if not retain_history:
            return observed
        try:
            persist(observed, Path(staging))
        except (OSError, ValueError) as exc:
            logger.warning("Runtime SBOM history write failed: %s", exc)
            return replace(
                observed, observation_error=f"Could not retain SBOM history: {exc}"
            )
        return observed
    except (OSError, ValueError) as exc:
        logger.warning("Runtime SBOM refresh failed: %s", exc)
        return replace(
            inventory,
            observation_error=str(exc),
            components=tuple(
                c.model_copy(update={"inventory_status": "unverified"})
                for c in inventory.components
            ),
        )
