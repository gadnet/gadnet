#!/usr/bin/env python3
"""Sign and assemble a local GADNET offline SD-card package."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import tarfile
import tempfile
from pathlib import Path


def sha256(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def manifest_for(version: str, image: Path, bmap: Path) -> dict:
    refusal = image.with_name(
        image.name.removesuffix(".img.gz") + ".NOT-FIT-TO-PUBLISH.txt"
    )
    if refusal.exists():
        raise ValueError("the image failed its release checks")
    checksum_path = image.with_name(image.name + ".sha256")
    checksum, filename = checksum_path.read_text(encoding="utf-8").split(maxsplit=1)
    if filename.strip().lstrip("*") != image.name or sha256(image) != checksum:
        raise ValueError("the compressed image does not match its build checksum")
    return {
        "channel": "local",
        "releases": [
            {
                "version": version,
                "image": {
                    "path": f"images/gadnet-{version}.img.gz",
                    "sha256": checksum,
                    "size": image.stat().st_size,
                    "bmap_path": f"images/gadnet-{version}.bmap",
                    "bmap_sha256": sha256(bmap),
                },
            }
        ],
    }


def pack(
    version: str, image: Path, bmap: Path, out: Path, key: Path, public_key: Path
) -> None:
    manifest = manifest_for(version, image, bmap)
    asset = manifest["releases"][0]["image"]
    image_name = Path(asset["path"]).name
    bmap_name = Path(asset["bmap_path"]).name
    info = json.dumps(
        {
            "schema": 1,
            "version": version,
            "image": image_name,
            "bmap": bmap_name,
            "manifest": "manifest.json",
            "keyset": "",
        },
        sort_keys=True,
    ).encode()
    out.mkdir(parents=True, exist_ok=True)
    target = out / f"gadnet-{version}.gadnet-package"
    with tempfile.TemporaryDirectory() as directory:
        document = Path(directory) / "manifest.json"
        document.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        signature = document.with_suffix(".json.slhdsa.sig")
        openssl = ["openssl", "pkeyutl", "-rawin", "-in", str(document)]
        subprocess.run(
            [*openssl, "-sign", "-inkey", str(key), "-out", str(signature)],
            check=True,
            stdin=subprocess.DEVNULL,
        )
        subprocess.run(
            [
                *openssl,
                "-verify",
                "-pubin",
                "-inkey",
                str(public_key),
                "-sigfile",
                str(signature),
            ],
            check=True,
        )
        with tempfile.NamedTemporaryFile(
            dir=out, suffix=".part", delete=False
        ) as package:
            pending = Path(package.name)
        try:
            with pending.open("wb") as stream:
                with tarfile.open(
                    fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT
                ) as archive:
                    header = tarfile.TarInfo("package.json")
                    header.size = len(info)
                    archive.addfile(header, io.BytesIO(info))
                    for path, name in (
                        (document, document.name),
                        (signature, signature.name),
                        (bmap, bmap_name),
                        (image, image_name),
                    ):
                        with path.open("rb") as member:
                            header = tarfile.TarInfo(name)
                            header.mode = 0o644
                            header.size = os.fstat(member.fileno()).st_size
                            archive.addfile(header, member)
                stream.write(struct.pack("<QQ8s", 0, stream.tell(), b"GADNETPK"))
            with tarfile.open(pending) as archive:
                for name, digest in (
                    (image_name, asset["sha256"]),
                    (bmap_name, asset["bmap_sha256"]),
                ):
                    member = archive.extractfile(name)
                    if member is None:
                        raise ValueError(f"missing archive member {name}")
                    with member:
                        if hashlib.file_digest(member, "sha256").hexdigest() != digest:
                            raise ValueError(
                                f"archive checksum does not match for {name}"
                            )
            pending.chmod(0o644)
            os.replace(pending, target)
        finally:
            pending.unlink(missing_ok=True)
    print(target)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("image", type=Path)
    parser.add_argument("bmap", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--public-key", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z._+-]{0,63}", args.version):
        parser.error("invalid version")
    key = os.environ.get("GADNET_SLHDSA_SIGN_KEY")
    if not key:
        parser.error("set GADNET_SLHDSA_SIGN_KEY to the release signing key")
    try:
        pack(
            args.version, args.image, args.bmap, args.output, Path(key), args.public_key
        )
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Offline package failed: {exc}\n")


if __name__ == "__main__":
    main()
