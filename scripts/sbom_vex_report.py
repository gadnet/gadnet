#!/usr/bin/env python3

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any, NoReturn
from urllib.parse import parse_qs

REPO_ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = REPO_ROOT / "config" / "pyproject.toml"
ARTIFACTS = REPO_ROOT / "artifacts"

DEFAULT_WAIVERS = REPO_ROOT / "audit-reports" / "waivers" / "cve-waivers.json"

WAIVER_MAX_DAYS = 30

WAIVER_TODAY_ENV = "CVE_WAIVER_TODAY"

SCHEMA_VERSION = 1

KNOWN_SEVERITIES = frozenset(
    {"negligible", "low", "medium", "high", "critical", "unknown"}
)

VALID_STATUSES = frozenset({"affected", "not_affected", "fixed", "under_investigation"})

SURFACES = ("python", "pwa", "alpine")
ALPINE_KERNEL_PREFIX = "pkg:apk/alpine/linux-rpi@"
GENERIC_KERNEL_PREFIX = "pkg:generic/linux-kernel@"
HISTORY_SURFACE_RE = re.compile(r"^sbom-(alpine|python|pwa|runtime)-")


def _project_version() -> str:
    match = re.search(
        r'^version\s*=\s*"([^"]+)"', PYPROJECT.read_text(encoding="utf-8"), re.MULTILINE
    )
    if not match:
        _fail("could not parse project.version from config/pyproject.toml")
    return match.group(1)


def _fail(message: str) -> NoReturn:
    print(f"sbom-vex: {message}", file=sys.stderr)
    raise SystemExit(2)


def _warn(message: str) -> None:
    print(f"sbom-vex: WARNING: {message}", file=sys.stderr)


def surface_sboms(artifacts: Path, version: str) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    for surface in SURFACES:
        path = artifacts / f"sbom-{surface}-{version}.json"
        if path.is_file():
            found.append((surface, path))
        else:
            _warn(f"{path.name} is absent - report will omit the {surface} surface")
    return found


def run_grype(sbom: Path, *, quiet: bool = True) -> dict[str, Any]:
    cmd = ["grype", f"sbom:{sbom}", "--output", "json"]
    if quiet:
        cmd.append("--quiet")
    try:
        result = subprocess.run(cmd, capture_output=True, check=False)
    except OSError as exc:
        _fail(f"grype could not be executed: {exc}")
    if result.returncode != 0:
        _fail(
            f"grype failed on {sbom.name}: {result.stderr.decode(errors='replace').strip()}"
        )
    try:
        parsed = json.loads(result.stdout)
        if not isinstance(parsed, dict):
            _fail(f"grype output for {sbom.name} is not a JSON object")
        return parsed
    except json.JSONDecodeError as exc:
        _fail(f"grype output for {sbom.name} is not JSON: {exc}")


def refresh_grype_db() -> None:
    try:
        result = subprocess.run(
            ["grype", "db", "update"], capture_output=True, check=False
        )
    except OSError as exc:
        _fail(f"grype could not be executed: {exc}")
    if result.returncode != 0:
        _fail(
            "grype db update failed; refusing to scan against a stale database: "
            f"{result.stderr.decode(errors='replace').strip()}"
        )


def waiver_today() -> date:
    pinned = os.environ.get(WAIVER_TODAY_ENV, "").strip()
    if pinned:
        try:
            return date.fromisoformat(pinned)
        except ValueError:
            _fail(f"{WAIVER_TODAY_ENV}={pinned!r} is not an ISO date")
    return datetime.now(UTC).date()


def _waiver_date(cve: str, entry: dict[str, Any], field: str) -> date:
    raw = entry.get(field)
    if not isinstance(raw, str) or not raw.strip():
        _fail(f"waiver for {cve} is missing '{field}' (ISO date)")
    try:
        return date.fromisoformat(str(raw).strip())
    except ValueError:
        _fail(f"waiver for {cve} has {field}={raw!r}; expected an ISO date")
    raise AssertionError("unreachable")


def load_waivers(
    path: Path | None, *, today: date | None = None
) -> dict[str, dict[str, Any]]:
    if path is None:
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        _fail(f"waivers file {path} is unreadable: {exc}")
    if not isinstance(raw, dict):
        _fail(f"waivers file {path} must be a JSON object keyed by CVE id")
    today = today or waiver_today()
    waivers: dict[str, dict[str, Any]] = {}
    for cve, entry in raw.items():
        if not isinstance(entry, dict):
            _fail(f"waiver for {cve} must be an object")
        status = str(entry.get("status", "not_affected")).strip().lower()
        if status not in VALID_STATUSES:
            _fail(
                f"waiver for {cve} has status {status!r}; expected one of {sorted(VALID_STATUSES)}"
            )
        filed = _waiver_date(cve, entry, "filed")
        review_by = _waiver_date(cve, entry, "review_by")
        if review_by < filed:
            _fail(f"waiver for {cve} has review_by {review_by} before filed {filed}")
        if (review_by - filed).days > WAIVER_MAX_DAYS:
            _fail(
                f"waiver for {cve} runs {(review_by - filed).days} days; the cap "
                f"is {WAIVER_MAX_DAYS} (docs/security/sbom-operator.md, Triage)"
            )
        components = entry.get("components", [])
        if not isinstance(components, list) or not all(
            isinstance(c, str) and c.strip() for c in components
        ):
            _fail(f"waiver for {cve} has 'components' that is not a list of names")
        versions = entry.get("versions")
        if "versions" in entry and (
            not isinstance(versions, list)
            or not versions
            or not all(
                isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9._+~-]{1,128}", v)
                for v in versions
            )
        ):
            _fail(
                f"waiver for {cve} has 'versions' that is not a nonempty exact-version list"
            )
        if review_by < today:
            _warn(
                f"waiver for {cve} expired on {review_by.isoformat()}; the "
                "finding is reported as affected again until it is re-reviewed"
            )
            continue
        waivers[cve] = {
            "status": status,
            "justification": str(entry.get("justification", "")),
            "components": [c.strip() for c in components],
            "filed": filed.isoformat(),
            "review_by": review_by.isoformat(),
            "approved_by": str(entry.get("approved_by", "")),
        }
        if versions is not None:
            waivers[cve]["versions"] = versions
    return waivers


def purl_component(purl: str) -> tuple[str, str]:
    body = purl.split("?", 1)[0]
    head = body.rpartition("@")[0] if "@" in body else body
    without_type = head.split("/", 1)[1] if "/" in head else head
    if head.startswith("pkg:apk/") or head.startswith("pkg:pypi/"):
        full = without_type.split("/")[-1]
    else:
        full = without_type
    return full, full.split("/")[-1]


def waiver_for(
    waivers: dict[str, dict[str, Any]], cve: str, purl: str
) -> dict[str, Any] | None:
    entry = waivers.get(cve)
    if entry is None:
        return None
    components = entry.get("components") or []
    if components:
        full, short = purl_component(purl)
        if full not in components and short not in components:
            return None
    versions = entry.get("versions")
    if versions:
        body = purl.split("?", 1)[0].split("#", 1)[0]
        version = body.rpartition("@")[2] if "@" in body else ""
        if version not in versions:
            return None
    return entry


def apply_waivers(
    report: dict[str, Any], waivers: dict[str, dict[str, Any]]
) -> set[str]:
    matched: set[str] = set()
    for purl, findings in (report.get("vulnerabilities") or {}).items():
        for finding in findings:
            cve = str(finding.get("cve", ""))
            waiver = waiver_for(waivers, cve, purl)
            if waiver is None:
                continue
            matched.add(cve)
            finding["status"] = waiver["status"]
            if waiver.get("justification"):
                finding["justification"] = waiver["justification"]
            if waiver.get("review_by"):
                finding["review_by"] = waiver["review_by"]
    return matched


def warn_stale_waivers(waivers: dict[str, dict[str, Any]], matched: set[str]) -> None:
    stale = sorted(set(waivers) - matched)
    if stale:
        _warn(
            f"{len(stale)} waiver(s) match no finding and can be deleted: "
            + ", ".join(stale)
        )


def _normalise_severity(value: object) -> str:
    severity = str(value or "unknown").strip().lower()
    return severity if severity in KNOWN_SEVERITIES else "unknown"


def build_report(
    scans: list[dict[str, Any]],
    *,
    version: str,
    waivers: dict[str, dict[str, Any]] | None = None,
    generated: str | None = None,
    scanned_purls: set[str] | None = None,
) -> dict[str, Any]:
    waivers = waivers or {}
    vulnerabilities: dict[str, list[dict[str, Any]]] = {}
    seen: set[tuple[str, str]] = set()
    matched_waivers: set[str] = set()
    skipped_unversioned = 0

    for scan in scans:
        for match in scan.get("matches") or []:
            artifact = match.get("artifact") or {}
            vulnerability = match.get("vulnerability") or {}
            purl = str(artifact.get("purl") or "").strip()
            cve = str(vulnerability.get("id") or "").strip()
            if not purl or not cve:
                continue
            if "@" not in purl:
                skipped_unversioned += 1
                continue
            if (purl, cve) in seen:
                continue
            seen.add((purl, cve))

            fix_versions = (vulnerability.get("fix") or {}).get("versions") or []
            waiver = waiver_for(waivers, cve, purl)
            finding: dict[str, Any] = {
                "cve": cve,
                "severity": _normalise_severity(vulnerability.get("severity")),
                "fixed_in": str(fix_versions[0]) if fix_versions else None,
                "status": waiver["status"] if waiver else "affected",
                "urls": [str(u) for u in (vulnerability.get("urls") or [])],
            }
            if waiver:
                matched_waivers.add(cve)
                if waiver.get("justification"):
                    finding["justification"] = waiver["justification"]
                if waiver.get("review_by"):
                    finding["review_by"] = waiver["review_by"]
            vulnerabilities.setdefault(purl, []).append(finding)

    if skipped_unversioned:
        _warn(
            f"{skipped_unversioned} finding(s) dropped: their purl carries no "
            "version, so the device could not correlate them"
        )
    warn_stale_waivers(waivers, matched_waivers)

    for findings in vulnerabilities.values():
        findings.sort(key=lambda f: f["cve"])

    result = {
        "schema": SCHEMA_VERSION,
        "generated": generated or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "version": version,
        "vulnerabilities": dict(sorted(vulnerabilities.items())),
    }
    if scanned_purls is not None:
        result["scanned_purls"] = sorted(scanned_purls)
    return result


def _filter_scannable_components(
    components: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    has_apk_kernel = any(
        str(c.get("purl") or "").startswith(ALPINE_KERNEL_PREFIX) for c in components
    )
    if not has_apk_kernel:
        return components
    return [
        c
        for c in components
        if not str(c.get("purl") or "").startswith(GENERIC_KERNEL_PREFIX)
    ]


def _component_distro(purl: str) -> str | None:
    if "?" not in purl:
        return None
    query = purl.split("?", 1)[1].split("#", 1)[0]
    values = parse_qs(query).get("distro")
    return values[0] if values and values[0] else None


def _surface_from_sbom(path: Path, doc: dict[str, Any]) -> str:
    match = HISTORY_SURFACE_RE.match(path.name)
    if match:
        return match.group(1)
    for prop in (doc.get("metadata") or {}).get("properties") or []:
        if prop.get("name") == "gadnet:surface" and prop.get("value"):
            return str(prop["value"])
    return "other"


def _component_richness(comp: dict[str, Any]) -> tuple[int, int, int]:
    return (
        1 if comp.get("cpe") else 0,
        len(comp.get("properties") or []),
        len(comp),
    )


def _os_component_for_distro(distro: str) -> dict[str, Any] | None:
    if not distro.startswith("alpine-"):
        return None
    version = distro.removeprefix("alpine-")
    if not version:
        return None
    return {
        "bom-ref": f"os:alpine@{version}",
        "type": "operating-system",
        "name": "alpine",
        "version": version,
        "properties": [
            {"name": "syft:distro:id", "value": "alpine"},
            {"name": "syft:distro:versionID", "value": version},
        ],
    }


def build_batched_history_sboms(
    history_paths: list[Path], tmp_dir: Path
) -> list[tuple[str, Path, set[str]]]:
    buckets: dict[tuple[str, str | None], dict[str, dict[str, Any]]] = {}
    os_components: dict[tuple[str, str | None], dict[str, Any]] = {}

    for path in history_paths:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            _fail(f"history snapshot {path} is unreadable: {exc}")
        surface = _surface_from_sbom(path, doc)
        raw_components = doc.get("components") or []
        doc_os = next(
            (c for c in raw_components if c.get("type") == "operating-system"), None
        )
        filtered = _filter_scannable_components(raw_components)
        for comp in filtered:
            if comp.get("type") == "operating-system":
                continue
            purl = str(comp.get("purl") or "").strip()
            if not purl:
                continue
            distro = _component_distro(purl)
            key = ("alpine", distro) if distro else (surface, None)
            bucket = buckets.setdefault(key, {})
            existing = bucket.get(purl)
            if existing is None or _component_richness(comp) > _component_richness(
                existing
            ):
                bucket[purl] = comp
            if doc_os is not None and key not in os_components:
                os_components[key] = doc_os

    batches: list[tuple[str, Path, set[str]]] = []
    for key in sorted(buckets, key=lambda k: (k[0], k[1] or "")):
        surface, distro = key
        by_purl = buckets[key]
        components: list[dict[str, Any]] = []
        os_comp = os_components.get(key) or (
            _os_component_for_distro(distro) if distro else None
        )
        if os_comp is not None:
            components.append(os_comp)
        used_refs: set[str] = {
            str(c["bom-ref"]) for c in components if c.get("bom-ref")
        }
        for purl in sorted(by_purl):
            comp = dict(by_purl[purl])
            ref = str(comp.get("bom-ref") or purl)
            if ref in used_refs:
                ref = purl
            comp["bom-ref"] = ref
            used_refs.add(ref)
            components.append(comp)
        safe_distro = re.sub(r"[^A-Za-z0-9._-]+", "_", distro or "none")
        batch_path = tmp_dir / f"batch-{surface}-{safe_distro}.json"
        batch_doc = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": components,
        }
        batch_path.write_text(
            json.dumps(batch_doc, sort_keys=True, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
        label = f"{surface}/{distro}" if distro else surface
        batches.append((label, batch_path, set(by_purl)))
    return batches


def _prepare_surface_sbom(path: Path, tmp_dir: Path) -> Path:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return path
    raw_components = doc.get("components")
    if not isinstance(raw_components, list):
        return path
    filtered = _filter_scannable_components(raw_components)
    if len(filtered) == len(raw_components):
        return path
    filtered_doc = dict(doc)
    filtered_doc["components"] = filtered
    target = tmp_dir / path.name
    target.write_text(json.dumps(filtered_doc) + "\n", encoding="utf-8")
    return target


def inventory_purls(condensed: Path) -> set[str]:
    try:
        raw = json.loads(condensed.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        _fail(f"condensed inventory {condensed} is unreadable: {exc}")
    components = _filter_scannable_components(raw.get("components", []))
    return {str(c.get("purl", "")) for c in components if c.get("purl")}


def check_against_inventory(report: dict[str, Any], condensed: Path) -> None:
    reported = set(report.get("vulnerabilities", {}))
    if not reported:
        return
    known = inventory_purls(condensed)
    if not known:
        _fail(f"{condensed.name} lists no purls; cannot validate the report")
    overlap = reported & known
    if not overlap:
        _fail(
            f"none of the {len(reported)} reported purls appear in "
            f"{condensed.name}. The device correlates by exact purl, so this "
            "report would silently produce zero findings on every device."
        )
    missing = reported - known
    if missing:
        _warn(
            f"{len(missing)} reported purl(s) are absent from {condensed.name} "
            "and will not correlate on device"
        )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate the purl-keyed VEX-lite CVE report from a grype scan."
    )
    parser.add_argument(
        "--version",
        default=None,
        help="Release version; defaults to config/pyproject.toml project.version.",
    )
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        default=ARTIFACTS,
        help="Directory holding the SBOMs (default: artifacts/).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output path (default: <artifacts-dir>/cve-<version>.json).",
    )
    parser.add_argument(
        "--waivers",
        type=Path,
        default=None,
        help=(
            "Triage overlay (JSON). Default: audit-reports/waivers/cve-waivers.json when it exists."
        ),
    )
    parser.add_argument(
        "--today",
        type=date.fromisoformat,
        default=None,
        help="Evaluate waiver expiry as of this ISO date (tests; default: today).",
    )
    parser.add_argument(
        "--grype-json",
        type=Path,
        action="append",
        default=None,
        help="Consume captured grype JSON instead of running grype. Repeatable.",
    )
    parser.add_argument(
        "--skip-db-update",
        action="store_true",
        help="Do not refresh the grype database first. For reruns only.",
    )
    parser.add_argument(
        "--runtime-inventory",
        type=Path,
        action="append",
        default=[],
        help="Observed runtime-sbom.json to scan and preserve. Repeat for routers/package sets.",
    )
    parser.add_argument(
        "--current-only",
        action="store_true",
        help="Explicitly limit to current surfaces (also for captured scan fixtures).",
    )
    parser.add_argument(
        "--include-history",
        action="store_true",
        help="Re-scan archived package sets as well as this release (device report).",
    )
    parser.add_argument(
        "--no-check-inventory",
        action="store_true",
        help="Skip the purl cross-check against the condensed inventory.",
    )
    args = parser.parse_args()
    if args.current_only:
        if args.runtime_inventory:
            parser.error("--current-only cannot import runtime inventories")
        args.include_history = False
    if (args.include_history or args.runtime_inventory) and args.grype_json:
        parser.error("--include-history requires real scans, not captured matches")

    version = args.version or _project_version()
    artifacts: Path = args.artifacts_dir
    output: Path = args.output or artifacts / f"cve-{version}.json"

    scans: list[dict[str, Any]] = []
    scanned_purls: set[str] = set()
    if args.grype_json:
        for path in args.grype_json:
            try:
                scans.append(json.loads(path.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError) as exc:
                _fail(f"{path} is not readable grype JSON: {exc}")
        scanned_purls.update(
            str((match.get("artifact") or {}).get("purl") or "")
            for scan in scans
            for match in scan.get("matches") or []
        )
        scanned_purls.discard("")
    else:
        if args.include_history or args.runtime_inventory:
            try:
                from sbom_history import archive as archive_history
                from sbom_history import import_runtime
            except ModuleNotFoundError:
                from scripts.sbom_history import archive as archive_history
                from scripts.sbom_history import import_runtime
        for source in args.runtime_inventory:
            try:
                import_runtime(artifacts, source)
            except (OSError, ValueError, KeyError) as exc:
                _fail(f"cannot import runtime inventory: {exc}")
        sboms = surface_sboms(artifacts, version)
        if not sboms:
            _fail(
                f"no SBOMs for version {version} under {artifacts}. "
                "Run scripts/sbom_regen_local.sh first."
            )
        scan_source_names: list[str] | None = None
        if args.include_history or args.runtime_inventory:
            try:
                historical = archive_history(artifacts)
            except (OSError, ValueError) as exc:
                _fail(f"cannot preserve/verify SBOM history: {exc}")
            scan_source_names = [path.name for path in historical]
            if not args.skip_db_update:
                refresh_grype_db()
            with tempfile.TemporaryDirectory(prefix="sbom-vex-batch-") as tmp:
                batches = build_batched_history_sboms(historical, Path(tmp))
                for label, batch_path, batch_purls in batches:
                    print(
                        f"sbom-vex: scanning batched history {label} "
                        f"({len(batch_purls)} unique component(s))"
                    )
                    scans.append(run_grype(batch_path))
                    scanned_purls.update(batch_purls)
        else:
            if not args.skip_db_update:
                refresh_grype_db()
            with tempfile.TemporaryDirectory(prefix="sbom-vex-current-") as tmp:
                tmp_dir = Path(tmp)
                for surface, path in sboms:
                    print(f"sbom-vex: scanning {surface} ({path.name})")
                    scans.append(run_grype(_prepare_surface_sbom(path, tmp_dir)))
                    scanned_purls.update(inventory_purls(path))

    waivers_path = args.waivers
    if waivers_path is None and DEFAULT_WAIVERS.is_file():
        waivers_path = DEFAULT_WAIVERS
    waivers = load_waivers(waivers_path, today=args.today)
    if waivers_path is not None:
        print(f"sbom-vex: {len(waivers)} active waiver(s) from {waivers_path}")
    report = build_report(
        scans, version=version, waivers=waivers, scanned_purls=scanned_purls
    )
    if args.include_history or args.runtime_inventory:
        report["scope"] = "package-history"
        report["scan_sources"] = scan_source_names or []

    if not args.no_check_inventory:
        condensed = artifacts / f"sbom-condensed-{version}.json"
        if condensed.is_file():
            if args.include_history or args.runtime_inventory:
                missing = inventory_purls(condensed) - scanned_purls
                if missing:
                    _fail(f"current inventory contains {len(missing)} unscanned purls")
            else:
                check_against_inventory(report, condensed)
        else:
            _warn(
                f"{condensed.name} is absent - skipping the correlation "
                "cross-check. Run scripts/sbom_regen_local.sh to produce it."
            )

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    total = sum(len(v) for v in report["vulnerabilities"].values())
    print(
        f"sbom-vex: {total} finding(s) across "
        f"{len(report['vulnerabilities'])} component(s) -> {output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
