#!/usr/bin/env python3
"""Bake GADNET Browser installers into the image's CLIENT_APPS_DIR.

Reads the update server's release manifest (the local checkout the release
is published from), picks per platform the installer a router of this
image's version would fetch, checks its sha256 and size, and writes the
tree ``api/onboarding/client_apps.py`` serves:

    <dest>/index.json
    <dest>/<platform>/<sha256[:16]>/<file>
    <dest>/<platform>/<sha256[:16]>/<file>.sig.json   (when published)

The pick must be the manifest's own: ``sync_client_apps`` compares only the
sha256 at the head of the index, so anything else would be replaced on the
router's first update check - by an older file, if the baked one was newer.

Standalone (json + hashlib) because the build host has no project venv; the
selection and validation mirror ``pick_client_apps`` and ``ClientApp``, and
tests/unit/deployment/test_bake_client_apps.py holds the output to the real
module. The manifest's SLH-DSA signature is not checked here (the build host
has no OpenSSL 3.5); the router verifies it on its first sync.

Exit codes: 0 baked (or nothing to bake), 1 a picked installer is missing or
does not match the manifest, 2 the manifest is unusable.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PLATFORMS = ("android", "windows")
PATH_RE = re.compile(
    r"^apps/(android|windows)/([A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(apk|msi|msix|exe))$"
)
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
SIGNATURE_SUFFIX = ".sig.json"
INDEX_FILENAME = "index.json"
_VERSION_FIELDS = 4


def parse_version(value: str) -> tuple[int, ...]:
    text = str(value).strip()
    head, _, pre = text.partition("-")
    parts = [_leading_int(chunk) for chunk in head.split(".")]
    parts = (parts + [0] * _VERSION_FIELDS)[:_VERSION_FIELDS]
    if not pre:
        return (*parts, 1)
    labels = ["".join(ch for ch in c if ch.isdigit()) for c in pre.split(".")]
    return (*parts, 0, *(int(d) if d else 0 for d in labels))


def _leading_int(chunk: str) -> int:
    match = re.match(r"\d+", chunk)
    return int(match.group(0)) if match else 0


def valid_entry(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    platform = raw.get("platform")
    path = str(raw.get("path", ""))
    match = PATH_RE.fullmatch(path)
    if platform not in PLATFORMS or match is None or match.group(1) != platform:
        return None
    sha = str(raw.get("sha256", "")).strip().lower().replace(":", "")
    signer = str(raw.get("signer_fingerprint", "")).strip().lower().replace(":", "")
    size = raw.get("size")
    version = str(raw.get("version", "")).strip()
    if not (HEX64_RE.fullmatch(sha) and HEX64_RE.fullmatch(signer) and version):
        return None
    if not isinstance(size, int) or isinstance(size, bool) or size < 1:
        return None
    notes = raw.get("notes_i18n") or {}
    return {
        "platform": platform,
        "version": version,
        "path": path,
        "filename": match.group(2),
        "sha256": sha,
        "size": size,
        "signer_fingerprint": signer,
        "min_router_version": raw.get("min_router_version"),
        "released": raw.get("released"),
        "notes_i18n": {str(k): str(v) for k, v in dict(notes).items()},
    }


def pick(entries: list[dict[str, Any]], router_version: str) -> dict[str, dict]:
    mine = parse_version(router_version)
    chosen: dict[str, dict[str, Any]] = {}
    for entry in entries:
        floor = entry.get("min_router_version")
        if floor and parse_version(floor) > mine:
            continue
        best = chosen.get(entry["platform"])
        if best is None or parse_version(entry["version"]) > parse_version(
            best["version"]
        ):
            chosen[entry["platform"]] = entry
    return chosen


def _sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def index_entry(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "platform": entry["platform"],
        "version": entry["version"],
        "filename": entry["filename"],
        "sha256": entry["sha256"],
        "size": entry["size"],
        "signer_fingerprint": entry["signer_fingerprint"],
        "released": entry["released"],
        "notes_i18n": entry["notes_i18n"],
        "fetched_at": datetime.now(UTC).isoformat(),
    }


def bake(
    manifest_path: Path,
    releases_dir: Path,
    dest: Path,
    router_version: str,
    platforms: list[str],
) -> list[str]:
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"manifest {manifest_path} unreadable: {exc}") from exc
    raw = manifest.get("client_apps") if isinstance(manifest, dict) else None
    if not isinstance(raw, list):
        raise ValueError(f"manifest {manifest_path} has no client_apps list")
    entries = [e for e in (valid_entry(r) for r in raw) if e is not None]
    chosen = pick(entries, router_version)

    index: dict[str, list[dict[str, Any]]] = {}
    lines: list[str] = []
    for platform in platforms:
        entry = chosen.get(platform)
        if entry is None:
            lines.append(f"{platform}: nothing for router {router_version}")
            continue
        source = releases_dir / entry["path"]
        if not source.is_file():
            raise FileNotFoundError(f"{platform}: {source} not found")
        size = source.stat().st_size
        if size != entry["size"]:
            raise RuntimeError(
                f"{platform}: {source} is {size} bytes, manifest says {entry['size']}"
            )
        actual = _sha256_of(source)
        if actual != entry["sha256"]:
            raise RuntimeError(
                f"{platform}: {source} sha256 {actual}, manifest says {entry['sha256']}"
            )
        target_dir = dest / platform / entry["sha256"][:16]
        target_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target_dir / entry["filename"])
        signature = source.with_name(source.name + SIGNATURE_SUFFIX)
        if signature.is_file():
            shutil.copyfile(
                signature, target_dir / (entry["filename"] + SIGNATURE_SUFFIX)
            )
        index[platform] = [index_entry(entry)]
        lines.append(
            f"baked {platform} {entry['version']} "
            f"({size / 1e6:.1f} MB, sha {entry['sha256'][:16]})"
        )

    if index:
        dest.mkdir(parents=True, exist_ok=True)
        with open(dest / INDEX_FILENAME, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(index, fh, indent=2, sort_keys=True)
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument(
        "--releases", type=Path, required=True, help="releases/<channel>"
    )
    parser.add_argument("--dest", type=Path, required=True)
    parser.add_argument("--router-version", required=True)
    parser.add_argument("--platforms", default="android")
    args = parser.parse_args(argv)

    platforms = [p.strip() for p in args.platforms.split(",") if p.strip()]
    unknown = [p for p in platforms if p not in PLATFORMS]
    if unknown:
        print(f"error: unknown platform(s) {', '.join(unknown)}", file=sys.stderr)
        return 2
    try:
        lines = bake(
            args.manifest, args.releases, args.dest, args.router_version, platforms
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (OSError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
