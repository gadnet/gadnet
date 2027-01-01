#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = REPO_ROOT / "config" / "pyproject.toml"
ARTIFACTS = REPO_ROOT / "artifacts"

PROPERTY_KEY = "gadnet:source-sha256"


def _surfaces(root: Path) -> list[tuple[str, list[Path]]]:
    return [
        ("sbom-python", [root / "requirements.lock"]),
        ("sbom-pwa", [root / "scripts" / "package-lock.json"]),
        (
            "sbom-alpine",
            [
                root / "config" / "package-requirements.conf",
                root / "image" / "build-lib" / "alpine-packages.sh",
                root / "config" / "llama-runtime.conf",
                root / "config" / "piper-runtime.conf",
                root / "config" / "whisper-runtime.conf",
            ],
        ),
    ]


SURFACES = _surfaces(REPO_ROOT)

SBOM_PREFIXES = tuple(prefix for prefix, _ in SURFACES)


def _project_version() -> str:
    match = re.search(
        r'^version\s*=\s*"([^"]+)"', PYPROJECT.read_text(encoding="utf-8"), re.MULTILINE
    )
    if not match:
        print(
            "sbom-freshness: could not parse project.version from pyproject.toml",
            file=sys.stderr,
        )
        sys.exit(2)
    return match.group(1)


def _combined_hash(paths: list[Path], root: Path = REPO_ROOT) -> str:
    hasher = hashlib.sha256()
    for path in paths:
        if not path.exists():
            hasher.update(b"MISSING:" + str(path.relative_to(root)).encode())
            continue
        hasher.update(path.name.encode() + b"\0")
        hasher.update(path.read_bytes())
        hasher.update(b"\n")
    return hasher.hexdigest()


def _sbom_recorded_hash(sbom_path: Path) -> str | None:
    try:
        data = json.loads(sbom_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    metadata = data.get("metadata") or {}
    for prop in metadata.get("properties") or []:
        if prop.get("name") == PROPERTY_KEY:
            return prop.get("value")
    return None


def stale_surfaces(root: Path, version: str) -> dict[str, str]:
    drifted: dict[str, str] = {}
    for prefix, sources in _surfaces(root):
        sbom_path = root / "artifacts" / f"{prefix}-{version}.json"
        if not sbom_path.is_file():
            continue
        recorded = _sbom_recorded_hash(sbom_path)
        if recorded is None:
            continue
        if recorded == _combined_hash(sources, root):
            continue
        names = ", ".join(_relative(path, root) for path in sources)
        drifted[prefix] = f"{sbom_path.name} (generated before {names} last changed)"
    return drifted


def _relative(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.name


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verify SBOM freshness against dependency manifests."
    )
    parser.add_argument(
        "--release-mode",
        action="store_true",
        help=(
            "Treat a missing alpine SBOM as a hard failure (release tag gate). "
            "Without this flag a missing alpine SBOM only emits a warning, "
            "since developer commits on Windows cannot run the chroot build."
        ),
    )
    parser.add_argument("paths", nargs="*", help=argparse.SUPPRESS)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    version = _project_version()
    failures: list[str] = []
    warnings: list[str] = []

    for prefix, sources in SURFACES:
        sbom_path = ARTIFACTS / f"{prefix}-{version}.json"
        if not sbom_path.exists():
            msg = (
                f"{sbom_path.name} is missing for version {version}; "
                f"run scripts/sbom_regen_local.sh or a full build"
            )
            if prefix == "sbom-alpine" and not args.release_mode:
                warnings.append(msg)
            else:
                failures.append(msg)
            continue

        expected = _combined_hash(sources)
        recorded = _sbom_recorded_hash(sbom_path)

        if recorded is None:
            failures.append(
                f"{sbom_path.name} does not record a {PROPERTY_KEY} property; "
                f"regenerate the SBOM (schema mismatch or stale file)"
            )
        elif recorded != expected:
            source_list = ", ".join(str(p.relative_to(REPO_ROOT)) for p in sources)
            failures.append(
                f"{sbom_path.name} is stale: {source_list} has changed since "
                f"the SBOM was generated (expected {expected[:12]}, got {recorded[:12]})"
            )

    if warnings:
        print(
            "sbom-freshness: warnings (non-blocking in commit mode):", file=sys.stderr
        )
        for line in warnings:
            print(f"  - {line}", file=sys.stderr)
        print(
            "  These will become BLOCKING when running with --release-mode "
            "(pre-push tag stage).",
            file=sys.stderr,
        )

    if failures:
        if args.release_mode:
            print(
                "sbom-freshness: RELEASE BLOCKED — alpine SBOM completeness required:",
                file=sys.stderr,
            )
        else:
            print(
                "sbom-freshness: drift detected between dependency manifests and SBOMs:",
                file=sys.stderr,
            )
        for line in failures:
            print(f"  - {line}", file=sys.stderr)
        print(
            "\nFix: bash scripts/sbom_regen_local.sh  "
            "(Alpine surface requires bash scripts/deployment/build-alpine-image.sh "
            "on a Linux+qemu host)",
            file=sys.stderr,
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
