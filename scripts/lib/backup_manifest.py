#!/usr/bin/env python3
"""Build, sign and verify the signed manifest that every GADNET backup tier carries.

One format for every tier that leaves an artefact (local snapshot on the boot
card, SSH/rsync target, S3 bucket): ``MANIFEST.json`` lists the SHA-256 and size
of every file in the snapshot directory, and ``MANIFEST.json.slhdsa.sig`` is a
detached SLH-DSA-SHA2-128s signature over the manifest bytes, made with the
device key at ``BACKUP_SLHDSA_PRIV_KEY_PATH``. Signing the manifest signs the
whole snapshot transitively. The signature is produced and checked with the
``openssl pkeyutl -rawin`` invocation the apkovl signer
(``scripts/lib/lbu-commit-wrapper.sh``) already uses - no new crypto here.

Stdlib only, on purpose: the same file runs on the router (system python3, no
venv, no jq on the image) and on an operator workstation that downloaded a
snapshot and has OpenSSL >= 3.5.

    backup_manifest.py build  DIR --tier TIER [--meta KEY=VALUE ...]
    backup_manifest.py sign   DIR --key PRIVATE_KEY_PEM
    backup_manifest.py verify DIR --pubkey PUBLIC_KEY_PEM [--allow-unsigned]
    backup_manifest.py get    DIR KEY

``verify`` checks the signature BEFORE it parses the manifest, then every
listed file, and refuses files that the manifest does not list: a restore must
consume exactly what the device signed.

Exit codes: 0 ok, 1 integrity failure (hash/size/missing/unlisted file),
2 authenticity failure (signature missing, invalid, or no key to check it),
3 usage or environment error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

MANIFEST_NAME = "MANIFEST.json"
SIGNATURE_SUFFIX = ".slhdsa.sig"
SCHEMA_VERSION = 2

EXIT_OK = 0
EXIT_INTEGRITY = 1
EXIT_AUTHENTICITY = 2
EXIT_USAGE = 3

_CHUNK = 1024 * 1024


class ManifestError(Exception):

    def __init__(self, message: str, code: int) -> None:
        super().__init__(message)
        self.code = code


def _signature_path(directory: Path) -> Path:
    return directory / (MANIFEST_NAME + SIGNATURE_SUFFIX)


def _is_manifest_artefact(rel: str) -> bool:
    return rel in (MANIFEST_NAME, MANIFEST_NAME + SIGNATURE_SUFFIX)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _walk_files(directory: Path) -> list[str]:
    found: list[str] = []
    for root, dirs, files in os.walk(directory, followlinks=False):
        root_path = Path(root)
        for name in list(dirs):
            if (root_path / name).is_symlink():
                raise ManifestError(
                    f"symlink in snapshot: {root_path / name}", EXIT_INTEGRITY
                )
        for name in files:
            full = root_path / name
            if full.is_symlink():
                raise ManifestError(f"symlink in snapshot: {full}", EXIT_INTEGRITY)
            if not full.is_file():
                continue
            rel = full.relative_to(directory).as_posix()
            if not _is_manifest_artefact(rel):
                found.append(rel)
    return sorted(found)


def build_manifest(
    directory: Path, tier: str, meta: dict[str, str] | None = None
) -> dict:
    if not directory.is_dir():
        raise ManifestError(f"not a directory: {directory}", EXIT_USAGE)
    stale_sig = _signature_path(directory)
    if stale_sig.exists():
        stale_sig.unlink()

    now = datetime.now(UTC)
    manifest: dict = {
        "schema": SCHEMA_VERSION,
        "tier": tier,
        "hostname": socket.gethostname(),
        "snapshot_date": now.strftime("%Y%m%d"),
        "snapshot_iso": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    for key, value in (meta or {}).items():
        if key in manifest or key == "files":
            raise ManifestError(f"reserved manifest key: {key}", EXIT_USAGE)
        manifest[key] = value
    manifest["files"] = [
        {
            "path": rel,
            "sha256": _sha256(directory / rel),
            "bytes": (directory / rel).stat().st_size,
        }
        for rel in _walk_files(directory)
    ]

    payload = json.dumps(manifest, indent=2, sort_keys=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".manifest.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, directory / MANIFEST_NAME)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    return manifest


def _openssl() -> str:
    return os.environ.get("BACKUP_MANIFEST_OPENSSL", "openssl")


def sign_manifest(directory: Path, private_key: Path) -> Path:
    manifest = directory / MANIFEST_NAME
    if not manifest.is_file():
        raise ManifestError(f"no {MANIFEST_NAME} in {directory}", EXIT_USAGE)
    if not os.access(private_key, os.R_OK):
        raise ManifestError(f"signing key not readable: {private_key}", EXIT_USAGE)
    signature = _signature_path(directory)
    tmp = signature.with_name(signature.name + ".tmp")
    result = subprocess.run(
        [
            _openssl(),
            "pkeyutl",
            "-sign",
            "-inkey",
            str(private_key),
            "-rawin",
            "-in",
            str(manifest),
            "-out",
            str(tmp),
        ],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0 or not tmp.is_file() or tmp.stat().st_size == 0:
        tmp.unlink(missing_ok=True)
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise ManifestError(f"openssl pkeyutl -sign failed: {detail}", EXIT_USAGE)
    os.replace(tmp, signature)
    return signature


def _verify_signature(
    directory: Path, public_key: Path | None, allow_unsigned: bool
) -> str:
    manifest = directory / MANIFEST_NAME
    signature = _signature_path(directory)
    if public_key is None or not public_key.is_file():
        if allow_unsigned:
            return "not-checked(no-public-key)"
        raise ManifestError(
            f"no public key to check the signature ({public_key}); pass the key "
            "the backup was signed with, or --allow-unsigned to restore "
            "WITHOUT authenticity",
            EXIT_AUTHENTICITY,
        )
    if not signature.is_file():
        if allow_unsigned:
            return "not-checked(no-signature)"
        raise ManifestError(
            f"{signature.name} missing - unsigned snapshot refused",
            EXIT_AUTHENTICITY,
        )
    result = subprocess.run(
        [
            _openssl(),
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            str(public_key),
            "-rawin",
            "-in",
            str(manifest),
            "-sigfile",
            str(signature),
        ],
        capture_output=True,
        check=False,
    )
    if result.returncode != 0:
        raise ManifestError(
            f"SLH-DSA signature INVALID for {manifest} (key {public_key})",
            EXIT_AUTHENTICITY,
        )
    return "valid"


def _safe_relpath(directory: Path, rel: object) -> Path:
    if not isinstance(rel, str) or not rel:
        raise ManifestError(
            f"manifest entry has no usable path: {rel!r}", EXIT_INTEGRITY
        )
    pure = PurePosixPath(rel)
    if pure.is_absolute() or ".." in pure.parts or "\\" in rel:
        raise ManifestError(
            f"manifest path escapes the snapshot: {rel}", EXIT_INTEGRITY
        )
    resolved = (directory / Path(*pure.parts)).resolve()
    if directory.resolve() not in resolved.parents:
        raise ManifestError(
            f"manifest path escapes the snapshot: {rel}", EXIT_INTEGRITY
        )
    return resolved


def verify_snapshot(
    directory: Path, public_key: Path | None, allow_unsigned: bool = False
) -> dict:
    manifest_path = directory / MANIFEST_NAME
    if not manifest_path.is_file():
        raise ManifestError(f"{MANIFEST_NAME} missing in {directory}", EXIT_INTEGRITY)

    verdict = _verify_signature(directory, public_key, allow_unsigned)

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ManifestError(
            f"{MANIFEST_NAME} unreadable: {exc}", EXIT_INTEGRITY
        ) from exc
    entries = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(entries, list):
        raise ManifestError(f"{MANIFEST_NAME} has no file list", EXIT_INTEGRITY)

    listed: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ManifestError(f"malformed manifest entry: {entry!r}", EXIT_INTEGRITY)
        rel = entry.get("path")
        full = _safe_relpath(directory, rel)
        listed.add(str(rel))
        if not full.is_file() or full.is_symlink():
            raise ManifestError(f"listed file missing: {rel}", EXIT_INTEGRITY)
        expected_bytes = entry.get("bytes")
        if isinstance(expected_bytes, int) and full.stat().st_size != expected_bytes:
            raise ManifestError(
                f"size mismatch: {rel} ({full.stat().st_size} != {expected_bytes})",
                EXIT_INTEGRITY,
            )
        if _sha256(full) != str(entry.get("sha256", "")).lower():
            raise ManifestError(f"SHA-256 mismatch: {rel}", EXIT_INTEGRITY)

    unlisted = [rel for rel in _walk_files(directory) if rel not in listed]
    if unlisted:
        shown = ", ".join(unlisted[:5])
        raise ManifestError(
            f"{len(unlisted)} file(s) not covered by the manifest: {shown}",
            EXIT_INTEGRITY,
        )
    manifest["_signature"] = verdict
    return manifest


def _parse_meta(pairs: list[str]) -> dict[str, str]:
    meta: dict[str, str] = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key:
            raise ManifestError(f"--meta expects KEY=VALUE, got {pair!r}", EXIT_USAGE)
        meta[key] = value
    return meta


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)

    p_build = sub.add_parser("build", help="write MANIFEST.json for a snapshot dir")
    p_build.add_argument("directory", type=Path)
    p_build.add_argument("--tier", required=True)
    p_build.add_argument("--meta", action="append", default=[])

    p_sign = sub.add_parser("sign", help="sign MANIFEST.json with SLH-DSA")
    p_sign.add_argument("directory", type=Path)
    p_sign.add_argument("--key", required=True, type=Path)

    p_verify = sub.add_parser("verify", help="verify signature and every file")
    p_verify.add_argument("directory", type=Path)
    p_verify.add_argument("--pubkey", type=Path, default=None)
    p_verify.add_argument("--allow-unsigned", action="store_true")

    p_get = sub.add_parser("get", help="print one top-level manifest value")
    p_get.add_argument("directory", type=Path)
    p_get.add_argument("key")

    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            manifest = build_manifest(args.directory, args.tier, _parse_meta(args.meta))
            print(f"manifest: {len(manifest['files'])} file(s)")
        elif args.command == "sign":
            print(f"signed: {sign_manifest(args.directory, args.key)}")
        elif args.command == "verify":
            manifest = verify_snapshot(args.directory, args.pubkey, args.allow_unsigned)
            print(
                f"verified: {len(manifest['files'])} file(s), "
                f"signature={manifest['_signature']}, tier={manifest.get('tier', '?')}, "
                f"created={manifest.get('snapshot_iso', '?')}"
            )
        else:
            data = json.loads(
                (args.directory / MANIFEST_NAME).read_text(encoding="utf-8")
            )
            value = data.get(args.key) if isinstance(data, dict) else None
            if value is None or isinstance(value, dict | list):
                return EXIT_INTEGRITY
            print(value)
    except ManifestError as exc:
        print(f"backup_manifest: {exc}", file=sys.stderr)
        return exc.code
    except OSError as exc:
        print(f"backup_manifest: {exc}", file=sys.stderr)
        return EXIT_USAGE
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
