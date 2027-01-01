"""Retain scannable package history independently of release artifact pruning.

Snapshots keep CycloneDX metadata, CPEs and package evidence, but omit file
records without a purl. Reports must RE-SCAN these snapshots with today's
database; an old report is never evidence of a current negative result.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

SURFACE_FILE = re.compile(r"^sbom-(alpine|python|pwa)-([0-9][0-9A-Za-z.+-]*)\.json$")
ALPINE_KERNEL_PREFIX = "pkg:apk/alpine/linux-rpi@"
GENERIC_KERNEL_PREFIX = "pkg:generic/linux-kernel@"


def _filter_components(components: list[dict]) -> list[dict]:
    with_purl = [c for c in components if c.get("purl")]
    has_apk_kernel = any(
        str(c.get("purl", "")).startswith(ALPINE_KERNEL_PREFIX) for c in with_purl
    )
    if not has_apk_kernel:
        return with_purl
    return [
        c
        for c in with_purl
        if not str(c.get("purl", "")).startswith(GENERIC_KERNEL_PREFIX)
    ]


def archive(artifacts: Path) -> list[Path]:
    history = artifacts / "sbom-history"
    history.mkdir(parents=True, exist_ok=True)
    for source in sorted(artifacts.glob("sbom-*.json")):
        match = SURFACE_FILE.fullmatch(source.name)
        if not match:
            continue
        if source.stat().st_size == 0:
            print(
                f"WARNING: empty historical SBOM has no inventory: {source}",
                file=sys.stderr,
            )
            continue
        document = json.loads(source.read_text(encoding="utf-8"))
        if document.get("bomFormat") != "CycloneDX":
            raise ValueError(f"{source}: expected CycloneDX")
        document.pop("dependencies", None)
        document["components"] = _filter_components(document.get("components", []))
        data = (json.dumps(document, sort_keys=True, ensure_ascii=True) + "\n").encode()
        digest = hashlib.sha256(data).hexdigest()
        target = history / f"{source.stem}-{digest}.json"
        if target.exists():
            if target.read_bytes() != data:
                raise ValueError(f"history snapshot changed: {target}")
        else:
            with target.open("xb") as stream:
                stream.write(data)
    return snapshots(artifacts)


def snapshots(artifacts: Path) -> list[Path]:
    result = sorted((artifacts / "sbom-history").glob("sbom-*.json"))
    for path in result:
        digest = path.stem.rsplit("-", 1)[-1]
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"history snapshot checksum mismatch: {path}")
    return result


def import_runtime(artifacts: Path, source: Path) -> Path:
    observed = json.loads(source.read_text(encoding="utf-8"))
    components = []
    for c in observed["components"]:
        if c.get("inventory_status") == "unverified" or c.get("surface") == "pwa":
            continue
        if not c.get("purl") or not c.get("version"):
            continue
        if c["purl"].startswith("pkg:generic/linux-running@"):
            continue
        components.append(
            {
                "bom-ref": c["purl"],
                "purl": c["purl"],
                "name": c["name"],
                "version": c["version"],
                "type": c.get("type", "library"),
            }
        )
    components = list({c["purl"]: c for c in components}.values())
    if not components:
        raise ValueError(f"{source}: no observed components to scan")
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": components,
    }
    data = (json.dumps(document, sort_keys=True, ensure_ascii=True) + "\n").encode()
    digest = hashlib.sha256(data).hexdigest()
    target = artifacts / "sbom-history" / f"sbom-runtime-{digest}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        with target.open("xb") as stream:
            stream.write(data)
    return target


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-dir", type=Path, required=True)
    args = parser.parse_args()
    archive(args.artifacts_dir)
