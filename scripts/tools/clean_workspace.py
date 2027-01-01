#!/usr/bin/env python3
"""Prune ignored GADNET release artifacts and aged development caches."""

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import subprocess
import time
from pathlib import Path

RELEASE_DIRS = (
    "out/images",
    "out/packages",
    "out/browser",
    "output",
    "scripts/deployment/build",
)
CACHE_DIRS = (
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "out/cache",
    "out/graphify/cache",
)
SCRATCH_FILES = (":(top,glob).tmp/*.tmp", ":(top,glob).tmp/*.log")
VERSION = r"(\d+\.\d+\.\d+)"
RELEASE_NAMES = {
    "image": re.compile(rf"gadnet(?:-alpine-rpi5)?-{VERSION}(\.img\.gz|\.bmap)"),
    "ota": re.compile(rf"gadnet-{VERSION}(\.tar\.gz)"),
    "offline": re.compile(rf"gadnet-{VERSION}(\.gadnet-package)"),
    "android": re.compile(rf"gadnet-browser-{VERSION}(\.apk)"),
    "windows": re.compile(rf"gadnet-browser-{VERSION}(-setup\.exe)"),
}
SIDECARS = (".sha256", ".slhdsa.sig", ".asc", ".sig.json", ".blockmap")


def release_name(name: str) -> tuple[str, tuple[int, ...], bool] | None:
    suffix = next((suffix for suffix in SIDECARS if name.endswith(suffix)), "")
    stem = name.removesuffix(suffix)
    for family, pattern in RELEASE_NAMES.items():
        match = pattern.fullmatch(stem)
        if match:
            version, extension = match.groups()
            return (
                family,
                tuple(map(int, version.split("."))),
                not suffix and extension != ".bmap",
            )
    return None


def ignored_files(root: Path) -> set[Path]:
    result = subprocess.run(
        [
            "git",
            "-c",
            f"safe.directory={root}",
            "-C",
            str(root),
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--",
            *(f":(top,glob){directory}/*" for directory in RELEASE_DIRS),
            *CACHE_DIRS,
            *SCRATCH_FILES,
        ],
        check=True,
        stdout=subprocess.PIPE,
    )
    return {Path(os.fsdecode(path)) for path in result.stdout.split(b"\0") if path}


def payload_checksum(path: Path, size: int) -> str:
    checksum = path.with_name(path.name + ".sha256")
    signature = path.with_name(path.name + ".sig.json")
    if checksum.is_file() and not checksum.is_symlink():
        with checksum.open(encoding="ascii") as source:
            parts = source.read(1024).split()
        if len(parts) == 1 or (
            len(parts) == 2 and parts[1].removeprefix("*") == path.name
        ):
            return parts[0]
    if signature.is_file() and not signature.is_symlink():
        with signature.open(encoding="ascii") as source:
            envelope = json.loads(source.read(32_768))
        if (
            envelope["format"] == "gadnet-release-signature"
            and envelope["version"] == 1
        ):
            statement = json.loads(
                base64.b64decode(envelope["statement"], validate=True)
            )
            if statement["filename"] == path.name and statement["size"] == size:
                return str(statement["sha256"])
    return ""


def file_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def image_rejected(path: Path) -> bool:
    return (
        path.name.endswith(".img.gz")
        and path.with_name(
            path.name.removesuffix(".img.gz") + ".NOT-FIT-TO-PUBLISH.txt"
        ).exists()
    )


def verified_payload(path: Path) -> os.stat_result | None:
    try:
        before = path.lstat()
        if (
            not stat.S_ISREG(before.st_mode)
            or not before.st_size
            or image_rejected(path)
        ):
            return None
        expected = payload_checksum(path, before.st_size)
        if not re.fullmatch(r"[a-fA-F0-9]{64}", expected):
            return None
        with path.open("rb") as source:
            if file_identity(os.fstat(source.fileno())) != file_identity(before):
                return None
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        after = path.lstat()
        if digest == expected.lower() and file_identity(before) == file_identity(after):
            return before
    except (OSError, ValueError, TypeError, KeyError):
        return None
    return None


def release_candidates(
    root: Path, ignored: set[Path], cutoff: float
) -> dict[Path, tuple[Path, os.stat_result]]:
    payloads: dict[str, list[tuple[tuple[int, ...], Path]]] = {}
    releases: dict[Path, tuple[str, tuple[int, ...]]] = {}
    oldest: dict[str, tuple[int, ...]] = {}
    for directory in RELEASE_DIRS:
        folder = root / directory
        if folder.resolve() != folder or not folder.is_dir():
            continue
        for path in folder.iterdir():
            release = release_name(path.name)
            if not release:
                continue
            try:
                metadata = path.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(metadata.st_mode):
                continue
            family, version, payload = release
            relative = path.relative_to(root)
            if relative in ignored and metadata.st_mtime < cutoff:
                releases[relative] = (family, version)
                oldest[family] = min(version, oldest.get(family, version))
            if payload and metadata.st_size:
                payloads.setdefault(family, []).append((version, path))
    newest: dict[str, tuple[tuple[int, ...], Path, os.stat_result]] = {}
    for family, floor in oldest.items():
        for version, path in sorted(payloads.get(family, []), reverse=True):
            if version <= floor:
                break
            if metadata := verified_payload(path):
                newest[family] = (version, path, metadata)
                break
    return {
        path: (newest[family][1], newest[family][2])
        for path, (family, version) in releases.items()
        if family in newest and version < newest[family][0]
    }


def clean(root: Path, *, apply: bool, min_age_days: int) -> int:
    ignored = ignored_files(root)
    cache_dirs = set(map(Path, CACHE_DIRS))
    caches = {path for path in ignored if cache_dirs.intersection(path.parents)}
    scratch = {path for path in ignored if path.parent == Path(".tmp")}
    cutoff = time.time() - min_age_days * 86400
    files = 0
    size = 0
    failed = False
    releases = release_candidates(root, ignored, cutoff)
    for relative in sorted(releases.keys() | caches | scratch):
        path = root / relative
        try:
            if path.resolve() != path:
                continue
            metadata = path.lstat()
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_mtime >= cutoff:
                continue
            if relative in releases:
                replacement, verified = releases[relative]
                if (
                    replacement.resolve() != replacement
                    or file_identity(replacement.lstat()) != file_identity(verified)
                    or image_rejected(replacement)
                ):
                    continue
            if apply:
                path.unlink()
            print(f"{'Removed' if apply else 'Would remove'} {relative}")
            files += 1
            size += metadata.st_size
        except FileNotFoundError:
            continue
        except OSError as error:
            print(f"Could not remove {relative}: {error.strerror}")
            failed = True
    print(f"{files} files, {size / 1e6:.1f} MB{' (dry run)' if not apply else ''}")
    return int(failed)


def workspace_root(checkout: Path) -> Path:
    if ".tmp" not in checkout.parts:
        return checkout
    result = subprocess.run(
        [
            "git",
            "-c",
            f"safe.directory={checkout}",
            "-C",
            str(checkout),
            "rev-parse",
            "--path-format=absolute",
            "--git-common-dir",
        ],
        check=True,
        stdout=subprocess.PIPE,
    )
    git_dir = Path(os.fsdecode(result.stdout.rstrip(b"\r\n"))).resolve()
    root = git_dir.parent
    if git_dir.name == ".git" and checkout.is_relative_to(root / ".tmp"):
        return root
    return checkout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--apply", action="store_true", help="delete files instead of listing them"
    )
    parser.add_argument(
        "--min-age-days", type=int, default=7, help="minimum file age (default: 7 days)"
    )
    args = parser.parse_args()
    if args.min_age_days < 1:
        parser.error("--min-age-days must be at least 1")
    root = workspace_root(Path(__file__).resolve().parents[2])
    return clean(root, apply=args.apply, min_age_days=args.min_age_days)


if __name__ == "__main__":
    raise SystemExit(main())
