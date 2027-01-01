from __future__ import annotations

import hashlib
import importlib.util
import json
from datetime import date
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
OVERLAY = REPO_ROOT / "audit-reports" / "waivers" / "cve-waivers.json"
GENERATOR = REPO_ROOT / "scripts" / "sbom_vex_report.py"

pytestmark = pytest.mark.skipif(
    not OVERLAY.is_file(), reason="no committed waiver overlay in this checkout"
)


def _vex():
    spec = importlib.util.spec_from_file_location("sbom_vex_report", GENERATOR)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _raw() -> dict:
    return json.loads(OVERLAY.read_text(encoding="utf-8"))


def test_the_overlay_loads_through_the_producers_loader():
    vex = _vex()
    raw = _raw()
    earliest = min(date.fromisoformat(e["filed"]) for e in raw.values())
    loaded = vex.load_waivers(OVERLAY, today=earliest)
    assert set(loaded) == set(raw), "every entry must be live as of its filing"


def test_every_waiver_is_scoped_named_and_justified():
    for cve, entry in _raw().items():
        assert entry.get("components"), f"{cve}: name the component(s) it covers"
        assert entry.get("approved_by"), f"{cve}: say who accepted the risk"
        assert (
            len(entry.get("justification", "")) >= 40
        ), f"{cve}: the justification must say why the code is not reached"


def test_the_default_path_is_the_committed_one():
    assert _vex().DEFAULT_WAIVERS == OVERLAY


def test_no_waiver_covers_a_finding_that_no_longer_exists():
    reports = sorted((REPO_ROOT / "artifacts").glob("cve-*.json"))
    reports = [p for p in reports if not p.name.startswith("cve-autoheal")]
    if not reports:
        pytest.skip("no committed artifacts/cve-*.json to match waivers against")

    advisories: set[str] = set()
    for report in reports:
        data = json.loads(report.read_text(encoding="utf-8"))
        for findings in (data.get("vulnerabilities") or {}).values():
            for finding in findings or []:
                if cve := str(finding.get("cve", "")).strip():
                    advisories.add(cve)

    overlay = _raw()
    pending = set(overlay) - advisories
    _backport_evidence = {
        "openssl-backport-scan.json": "image/build-lib/openssl-security",
        "sqlite-backport-scan.json": "image/build-lib/security-backports/sqlite",
    }
    backports = {
        cve for cve in pending if overlay[cve].get("evidence") in _backport_evidence
    }
    if backports:
        vex = _vex()
        by_evidence: dict[str, list[str]] = {}
        for cve in sorted(backports):
            by_evidence.setdefault(overlay[cve]["evidence"], []).append(cve)
        for ev_name, cves in by_evidence.items():
            evidence = json.loads(
                (OVERLAY.parent / ev_name).read_text(encoding="utf-8")
            )
            assert evidence["scope"] == "signed-apk-backport"
            recipe = REPO_ROOT / _backport_evidence[ev_name]
            digests = "".join(
                f"{hashlib.sha256(p.read_bytes()).hexdigest()}  ./{p.relative_to(recipe).as_posix()}\n"
                for p in sorted(recipe.rglob("*"))
                if p.is_file()
            )
            assert (
                hashlib.sha256(digests.encode()).hexdigest()
                == evidence["recipe_sha256"]
            )
            for cve in cves:
                entry = overlay[cve]
                assert entry["status"] == "fixed"
                assert entry["versions"] == [evidence["version"]]
                scopes = {
                    vex.purl_component(purl)[1]
                    for purl, findings in evidence["vulnerabilities"].items()
                    if vex.waiver_for({cve: entry}, cve, purl)
                    and any(finding["cve"] == cve for finding in findings)
                }
                assert scopes == set(entry["components"])
        pending -= backports

    locked = {
        cve for cve in pending if overlay[cve].get("evidence") == "dependency-audit"
    }
    if locked:
        from scripts import dependency_audit as audit

        pins: dict[str, set[str]] = {}
        for lock in audit.DEFAULT_LOCKS:
            for name, version in audit.read_pins(REPO_ROOT / lock).items():
                pins.setdefault(name, set()).add(version)
        for cve in sorted(locked):
            entry = overlay[cve]
            for component in entry["components"]:
                shipped = pins.get(audit.canonical(component), set())
                assert shipped & set(entry["versions"]), (
                    f"{cve}: {component} is no longer locked at {entry['versions']}; "
                    "delete the waiver"
                )
        pending -= locked

    stale = sorted(pending)
    assert not stale, (
        "these waivers match no finding in "
        f"{', '.join(p.name for p in reports)} and must be deleted: "
        f"{', '.join(stale)}"
    )
