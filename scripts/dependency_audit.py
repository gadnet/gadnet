#!/usr/bin/env python3
"""Audit exact production locks, without resolving or installing dependencies.

Exit 0: all scans completed and found no advisories; 1: advisories; 2: unknown
because an input, scanner or response failed. Missing severity stays unknown.

An advisory is waived only by an unexpired ``not_affected`` entry in
``audit-reports/waivers/cve-waivers.json`` (the same triage file as the image
scan) whose key is the advisory id or one of its aliases, and whose
``components`` and ``versions`` name the exact locked package and version. A
waived advisory stays in the report under ``waived``; an expired or mismatched
entry waives nothing.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any
from urllib.request import urlopen

PIN = re.compile(r"^([\w.-]+)(?:\[[^]]+\])?==([^\s;#\\]+)(?:\s*[;#].*)?$", re.ASCII)
DEFAULT_LOCKS = ("requirements.lock", "services/browser-relay/requirements.lock")
DEFAULT_WAIVERS = "audit-reports/waivers/cve-waivers.json"
WAIVER_MAX_DAYS = 30


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def read_pins(path: Path) -> dict[str, str]:
    pins: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip().removesuffix("\\").strip()
        if not line or line.startswith(("#", "--hash=")):
            continue
        match = PIN.fullmatch(line)
        if not match:
            raise ValueError(f"Not an exact package pin in {path}: {line}")
        name, version = canonical(match[1]), match[2]
        if name in pins and pins[name] != version:
            raise ValueError(f"Conflicting pins for {name} in {path}")
        pins[name] = version
    if not pins:
        raise ValueError(f"No exact package pins in {path}")
    return pins


def parse_scan(payload: str, returncode: int, pins: dict[str, str]) -> dict[str, Any]:
    if returncode not in (0, 1):
        raise ValueError(f"pip-audit failed with exit {returncode}")
    data = json.loads(payload)
    if not isinstance(data, dict) or not isinstance(data.get("dependencies"), list):
        raise ValueError("pip-audit response has no dependency inventory")
    seen: dict[str, str] = {}
    findings: list[dict[str, Any]] = []
    for dependency in data["dependencies"]:
        if not isinstance(dependency, dict) or dependency.get("skip_reason"):
            raise ValueError("pip-audit skipped or could not identify a dependency")
        name = canonical(dependency["name"])
        seen[name] = dependency["version"]
        vulnerabilities = dependency.get("vulns")
        if not isinstance(vulnerabilities, list):
            raise ValueError(f"Missing advisory list for {name}")
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict) or not vulnerability.get("id"):
                raise ValueError(f"Invalid advisory for {name}")
            findings.append(
                {
                    "package": name,
                    "version": dependency["version"],
                    "id": vulnerability["id"],
                    "aliases": vulnerability.get("aliases", []),
                    "fix_versions": vulnerability.get("fix_versions", []),
                    "severity": vulnerability.get("severity") or "unknown",
                }
            )
    if seen != pins:
        raise ValueError(
            "Scanner inventory differs from the exact locked package versions"
        )
    if bool(findings) != (returncode == 1):
        raise ValueError("Scanner exit code disagrees with its advisory report")
    return {
        "status": "vulnerable" if findings else "clean",
        "packages_checked": len(seen),
        "advisory_count": len(findings),
        "severity_unknown": sum(f["severity"] == "unknown" for f in findings),
        "findings": findings,
    }


def load_waivers(path: Path) -> dict[str, dict[str, Any]]:
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Waiver file is not an object: {path}")
    return {str(k): v for k, v in data.items() if isinstance(v, dict)}


def _waiver_for(
    finding: dict[str, Any], waivers: dict[str, dict[str, Any]], today: date
) -> str | None:
    for key in [finding["id"], *finding.get("aliases", [])]:
        entry = waivers.get(str(key))
        if entry is None or entry.get("status") != "not_affected":
            continue
        try:
            filed = date.fromisoformat(str(entry.get("filed")))
            review_by = date.fromisoformat(str(entry.get("review_by")))
        except ValueError:
            continue
        if not 0 <= (review_by - filed).days <= WAIVER_MAX_DAYS:
            continue
        components = {canonical(str(c)) for c in entry.get("components") or []}
        if (
            review_by >= today
            and finding["package"] in components
            and finding["version"] in {str(v) for v in entry.get("versions") or []}
        ):
            return str(key)
    return None


def apply_waivers(
    scan: dict[str, Any], waivers: dict[str, dict[str, Any]], today: date
) -> dict[str, Any]:
    if scan.get("status") == "error":
        return scan
    open_findings: list[dict[str, Any]] = []
    waived: list[dict[str, Any]] = []
    for finding in scan.get("findings", []):
        key = _waiver_for(finding, waivers, today)
        if key is None:
            open_findings.append(finding)
        else:
            waived.append({**finding, "waiver": key})
    if not waived:
        return {**scan, "waived": []}
    return {
        **scan,
        "status": "vulnerable" if open_findings else "clean",
        "advisory_count": len(open_findings),
        "severity_unknown": sum(f["severity"] == "unknown" for f in open_findings),
        "findings": open_findings,
        "waived": waived,
    }


def audit_lock(path: Path) -> dict[str, Any]:
    try:
        pins = read_pins(path)
        with tempfile.TemporaryDirectory(prefix="gadnet-dependency-audit-") as temp:
            exact = Path(temp) / "pins.txt"
            exact.write_text("".join(f"{n}=={v}\n" for n, v in sorted(pins.items())))
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pip_audit",
                    "-r",
                    str(exact),
                    "--no-deps",
                    "--disable-pip",
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
        return {"lock": str(path), **parse_scan(result.stdout, result.returncode, pins)}
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as exc:
        return {"lock": str(path), "status": "error", "error": str(exc)}


def check_versions(pins: dict[str, str]) -> list[dict[str, Any]]:
    def check(item: tuple[str, str]) -> dict[str, Any]:
        name, installed = item
        try:
            with urlopen(f"https://pypi.org/pypi/{name}/json", timeout=20) as response:
                data = json.load(response)
            latest = data["info"]["version"]
            return {"package": name, "pinned": installed, "latest": latest}
        except (OSError, ValueError, KeyError, TypeError) as exc:
            return {"package": name, "pinned": installed, "error": str(exc)}

    with ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(check, sorted(pins.items())))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--project-root", type=Path, default=Path(__file__).resolve().parents[1]
    )
    parser.add_argument(
        "--lock", action="append", help="Exact lock path; repeat to audit more"
    )
    parser.add_argument("--report", type=Path)
    parser.add_argument(
        "--waivers",
        type=Path,
        help=f"Triage overlay (default: {DEFAULT_WAIVERS} under the project root)",
    )
    parser.add_argument(
        "--freshness", action="store_true", help="Check every locked PyPI version"
    )
    args = parser.parse_args(argv)
    locks = args.lock or DEFAULT_LOCKS
    if not args.lock and not (args.project_root / "services").is_dir():
        print("SKIP: no services/ in this tree, auditing the router lock only")
        locks = DEFAULT_LOCKS[:1]
    paths = [args.project_root / name for name in locks]
    if args.freshness:
        try:
            entries = check_versions(read_pins(paths[0]))
        except (OSError, ValueError) as exc:
            print(f"Version check unavailable: {exc}", file=sys.stderr)
            return 2
        for entry in entries:
            if "error" in entry:
                print(
                    f"  {entry['package']}: latest version unavailable ({entry['error']})"
                )
            elif entry["pinned"] != entry["latest"]:
                print(
                    f"  {entry['package']}: pinned {entry['pinned']}, PyPI stable {entry['latest']}"
                )
        print(f"Version freshness: {len(entries)} packages checked")
        return 2 if any("error" in e for e in entries) else 0
    try:
        waivers = load_waivers(args.waivers or args.project_root / DEFAULT_WAIVERS)
    except (OSError, ValueError) as exc:
        print(f"Waiver file unreadable: {exc}", file=sys.stderr)
        return 2
    today = datetime.now(UTC).date()
    scans = [apply_waivers(audit_lock(path), waivers, today) for path in paths]
    code = (
        2
        if any(s["status"] == "error" for s in scans)
        else int(any(s["status"] == "vulnerable" for s in scans))
    )
    report = {
        "generated": datetime.now(UTC).isoformat(),
        "status": ("clean", "vulnerable", "error")[code],
        "scans": scans,
    }
    if args.report:
        try:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(
                json.dumps(report, indent=2) + "\n", encoding="utf-8"
            )
        except OSError as exc:
            print(f"Dependency audit report could not be saved: {exc}", file=sys.stderr)
            return 2
    for scan in scans:
        if scan["status"] == "error":
            print(f"Dependency audit unavailable: {scan['lock']}: {scan['error']}")
            continue
        print(
            f"Dependency audit {scan['status']}: {scan['lock']}: "
            f"{scan['packages_checked']} packages, {scan['advisory_count']} advisories, "
            f"{scan['severity_unknown']} with unknown severity"
        )
        for finding in scan["findings"]:
            print(
                f"  {finding['package']}=={finding['version']}: {finding['id']}; "
                f"fix: {', '.join(finding['fix_versions']) or 'not reported'}"
            )
        for finding in scan.get("waived", []):
            print(
                f"  waived {finding['package']}=={finding['version']}: "
                f"{finding['id']} (entry {finding['waiver']})"
            )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
