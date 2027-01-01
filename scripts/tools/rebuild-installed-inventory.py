#!/usr/bin/env python3
"""Recover a missing inventory from the running apk database and Python venv.

This records installed package-manager components, not build tooling or an
unverified release manifest. Run with the router's own venv interpreter.
"""

import argparse
import importlib.metadata
import json
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote


def installed_components(apk_database: Path) -> list[dict[str, str]]:
    components = []
    for dist in importlib.metadata.distributions():
        name = dist.metadata.get("Name")
        if not name:
            continue
        normalized = re.sub(r"[-_.]+", "-", name).lower()
        components.append(
            {
                "name": name,
                "version": dist.version,
                "surface": "python",
                "type": "library",
                "purl": f"pkg:pypi/{normalized}@{quote(dist.version, safe='')}",
            }
        )
    arch = subprocess.check_output(["apk", "--print-arch"], text=True).strip()
    for block in apk_database.read_text().split("\n\n"):
        fields = dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
        name, version = fields.get("P"), fields.get("V")
        if not name or not version:
            continue
        components.append(
            {
                "name": name,
                "version": version,
                "surface": "alpine",
                "type": "library",
                "purl": f"pkg:apk/alpine/{quote(name, safe='')}@{quote(version, safe='')}?arch={arch}",
            }
        )
    if not components or not any(c["surface"] == "alpine" for c in components):
        raise ValueError("No installed Alpine packages found; refusing empty inventory")
    return sorted(
        components, key=lambda component: (component["surface"], component["purl"])
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument(
        "--apk-database", type=Path, default=Path("/lib/apk/db/installed")
    )
    args = parser.parse_args()
    content = {
        "version": args.version,
        "generated": datetime.now(UTC).isoformat(),
        "provenance": "installed apk database and Python importlib.metadata",
        "scope": "package-manager inventory; unmanaged binaries are not enumerated",
        "components": installed_components(args.apk_database),
    }
    staging = args.out.with_name(f".{args.out.name}.recovery")
    staging.write_text(json.dumps(content, indent=2) + "\n")
    staging.chmod(0o644)
    staging.replace(args.out)
    print(f"Recovered {len(content['components'])} installed components")


if __name__ == "__main__":
    main()
