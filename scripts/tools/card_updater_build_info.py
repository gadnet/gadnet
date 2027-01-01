#!/usr/bin/env python3
"""Bind distributable Card Updater binaries to the source tree being released."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ARTIFACTS = tuple(
    f"gadnet-card-updater-{platform}-{arch}{'.exe' if platform == 'windows' else ''}"
    for platform in ("windows", "macos", "linux")
    for arch in ("amd64", "arm64")
)
RECEIPT = "build-info.json"


def digest(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def source_digest(root: Path) -> str:
    paths = [
        path
        for path in (root / "tools/card-updater").rglob("*")
        if path.is_file()
        and path.suffix not in (".syso", ".exe", ".img", ".gz")
        and ".git" not in path.relative_to(root).parts
    ]
    paths.extend(
        root / rel
        for rel in (
            "scripts/tools/build_card_updater.sh",
            "scripts/tools/card_updater_build_info.py",
            "config/release-public-key-slhdsa.pem",
            "router/api/static/images/gadnet-logo-192x192.png",
        )
    )
    paths.extend((root / "router/system/first-boot").rglob("*.sh"))
    for suffix in ("*.sh", "*.py", "*.conf"):
        paths.extend((root / "scripts/lib").glob(suffix))
    result = hashlib.sha256()
    for path in sorted(paths, key=lambda item: item.relative_to(root).as_posix()):
        result.update(path.relative_to(root).as_posix().encode() + b"\0")
        result.update(bytes.fromhex(digest(path)))
    return result.hexdigest()


def record(root: Path, output: Path, version: str) -> None:
    info = {
        "schema": 1,
        "version": version,
        "source_sha256": source_digest(root),
        "artifacts": {name: digest(output / name) for name in ARTIFACTS},
    }
    (output / RECEIPT).write_text(json.dumps(info, indent=2) + "\n", encoding="utf-8")


def verify(root: Path, output: Path, version: str) -> None:
    info = json.loads((output / RECEIPT).read_text(encoding="utf-8"))
    if info.get("schema") != 1 or info.get("version") != version:
        raise ValueError("Card Updater build receipt has the wrong schema or version")
    if info.get("source_sha256") != source_digest(root):
        raise ValueError(
            "Card Updater binaries do not match current sources; rebuild them"
        )
    hashes = info.get("artifacts", {})
    for name in ARTIFACTS:
        if hashes.get(name) != digest(output / name):
            raise ValueError(f"Card Updater binary is missing or damaged: {name}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("record", "verify"))
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    try:
        (record if args.action == "record" else verify)(
            args.root, args.output, args.version
        )
    except (OSError, ValueError, TypeError) as error:
        parser.exit(1, f"card-updater build verification failed: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
