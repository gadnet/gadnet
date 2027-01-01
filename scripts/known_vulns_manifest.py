#!/usr/bin/env python3
"""List the waived vulnerabilities an image ships, for the setup wizard.

A waiver lets the CVE gate publish an image that still carries a finding no
upstream release fixes yet. The image itself carries no CVE data - the device
only learns about findings from the update server's signed report, which a
freshly flashed router has not fetched while its admin is still in the setup
wizard. So the build writes this manifest into the rootfs (Phase 9a, next to
the component inventory) and the wizard discloses it before the admin exists.

Only waivers that are unexpired and scoped to a component present in *this*
build's inventory are listed: a waiver for a package the build dropped is not
something the device ships. Severity comes from the last committed CVE report
when one is given; without it a finding is ``unknown`` rather than omitted.

Waiver parsing and scoping are imported from ``sbom_vex_report`` so the
manifest judges the same entries, with the same expiry, as the gate did.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from sbom_vex_report import (  # noqa: E402
    DEFAULT_WAIVERS,
    _normalise_severity,
    load_waivers,
    purl_component,
    waiver_for,
)

SCHEMA = "gadnet-known-vulnerabilities/1"
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}


def _severities(report: dict[str, Any] | None) -> dict[tuple[str, str], str]:
    out: dict[tuple[str, str], str] = {}
    for purl, findings in ((report or {}).get("vulnerabilities") or {}).items():
        name = purl_component(purl)[0]
        for finding in findings or []:
            cve = str(finding.get("cve", ""))
            if cve:
                out[(name, cve)] = _normalise_severity(finding.get("severity"))
    return out


def build_manifest(
    inventory: dict[str, Any],
    waivers: dict[str, dict[str, Any]],
    report: dict[str, Any] | None = None,
    *,
    generated: str | None = None,
) -> dict[str, Any]:
    severities = _severities(report)
    items: dict[str, dict[str, Any]] = {}
    for component in inventory.get("components") or []:
        purl = str(component.get("purl", ""))
        full, short = purl_component(purl)
        for cve, waiver in sorted(waivers.items()):
            scope = waiver.get("components") or []
            if full not in scope and short not in scope:
                continue
            if (
                waiver.get("status") == "fixed"
                or waiver_for(waivers, cve, purl) is None
            ):
                continue
            item = items.setdefault(
                full,
                {
                    "component": full,
                    "version": str(component.get("version", "")),
                    "surface": str(component.get("surface", "")),
                    "cves": [],
                    "severity": "unknown",
                    "review_by": waiver["review_by"],
                    "reasons": [],
                },
            )
            if cve not in item["cves"]:
                item["cves"].append(cve)
            severity = severities.get((full, cve), "unknown")
            if _SEVERITY_RANK[severity] > _SEVERITY_RANK[item["severity"]]:
                item["severity"] = severity
            item["review_by"] = min(item["review_by"], waiver["review_by"])
            reason = waiver.get("justification", "")
            if reason and reason not in item["reasons"]:
                item["reasons"].append(reason)
    ordered = sorted(
        items.values(),
        key=lambda i: (-_SEVERITY_RANK[i["severity"]], i["component"]),
    )
    return {
        "schema": SCHEMA,
        "version": str(inventory.get("version", "")),
        "generated": generated
        or datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "items": ordered,
    }


def _read_json(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a JSON object")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--waivers", type=Path, default=DEFAULT_WAIVERS)
    parser.add_argument("--cve-report", type=Path)
    args = parser.parse_args()

    inventory = _read_json(args.inventory)
    waivers = load_waivers(args.waivers if args.waivers.is_file() else None)
    report = None
    if args.cve_report is not None and args.cve_report.is_file():
        try:
            report = _read_json(args.cve_report)
        except (OSError, ValueError) as exc:
            print(f"known-vulns: severity lookup skipped: {exc}", file=sys.stderr)

    manifest = build_manifest(inventory, waivers, report)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"known-vulns: {len(manifest['items'])} component(s) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
