#!/usr/bin/env python3
"""Vendor the hash-verified npm Forge distribution with explicit API restrictions."""

import argparse
import base64
import hashlib
import io
import json
import tarfile
from pathlib import Path
from urllib.request import urlopen


def verify(root: Path) -> None:
    folder = root / "router/api/static/js/libs"
    metadata = json.loads((folder / "forge.metadata.json").read_text())
    locked = json.loads((root / "scripts/package-lock.json").read_text())["packages"][
        "node_modules/node-forge"
    ]
    bundle = (folder / "forge.min.js").read_bytes()
    guard = (root / "scripts/vendor/forge-capabilities.js").read_bytes()
    if (
        metadata["version"] != locked["version"]
        or metadata["npm_integrity"] != locked["integrity"]
    ):
        raise ValueError("Forge metadata differs from the npm lock")
    suffix = b"\n" + guard
    if not bundle.endswith(suffix):
        raise ValueError("Forge signature-verification restriction is absent or stale")
    upstream = bundle[: -len(suffix)]
    if hashlib.sha256(upstream).hexdigest() != metadata["upstream_sha256"]:
        raise ValueError("Forge upstream bytes differ from the reviewed provenance")
    if hashlib.sha256(bundle).hexdigest() != metadata["sha256"]:
        raise ValueError("Forge bundle differs from its reviewed hash")


def vendor(root: Path) -> None:
    locked = json.loads((root / "scripts/package-lock.json").read_text())["packages"][
        "node_modules/node-forge"
    ]
    version = locked["version"]
    url = f"https://registry.npmjs.org/node-forge/-/node-forge-{version}.tgz"
    with urlopen(url, timeout=30) as response:
        archive = response.read()
    actual = "sha512-" + base64.b64encode(hashlib.sha512(archive).digest()).decode()
    if actual != locked["integrity"]:
        raise ValueError("Forge npm archive failed integrity verification")
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as contents:
        handle = contents.extractfile("package/dist/forge.min.js")
        if handle is None:
            raise ValueError("Forge distribution is missing")
        upstream = handle.read()
    guard = (root / "scripts/vendor/forge-capabilities.js").read_bytes()
    bundle = upstream + b"\n" + guard
    folder = root / "router/api/static/js/libs"
    (folder / "forge.min.js").write_bytes(bundle)
    metadata = {
        "name": "node-forge",
        "version": version,
        "source": url,
        "npm_integrity": actual,
        "upstream_sha256": hashlib.sha256(upstream).hexdigest(),
        "sha256": hashlib.sha256(bundle).hexdigest(),
        "restriction": "RSA and certificate-chain signature verification disabled; encrypted PKCS#12 export only",
        "advisory": "CVE-2026-85393",
    }
    (folder / "forge.metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    verify(root)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument(
        "--project-root", type=Path, default=Path(__file__).resolve().parents[1]
    )
    args = parser.parse_args()
    try:
        if args.check:
            verify(args.project_root)
        else:
            vendor(args.project_root)
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as exc:
        print(f"Vendored Forge could not be verified: {exc}")
        return 2
    print("Vendored Forge integrity and capability restriction verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
