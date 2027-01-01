from __future__ import annotations

import importlib.util
import json
from datetime import date, timedelta
from pathlib import Path

import pytest

from api.updates.models import CveReport

_GENERATOR = Path("scripts/sbom_vex_report.py")


def _load_generator():
    spec = importlib.util.spec_from_file_location("sbom_vex_report", _GENERATOR)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


vex = _load_generator()


def _match(purl: str, cve: str, severity: str = "High", fix: list[str] | None = None):
    return {
        "artifact": {
            "name": purl.rsplit("/", 1)[-1].split("@", maxsplit=1)[0],
            "purl": purl,
        },
        "vulnerability": {
            "id": cve,
            "severity": severity,
            "fix": {"versions": fix or []},
            "urls": [f"https://nvd.nist.gov/vuln/detail/{cve}"],
        },
    }


UNBOUND = "pkg:apk/alpine/unbound@1.25.1-r0?arch=aarch64&distro=alpine-3.24.1"
FASTAPI = "pkg:pypi/fastapi@0.137.1"


def test_report_validates_against_the_device_model():
    scan = {"matches": [_match(UNBOUND, "CVE-2026-1234", fix=["1.25.2"])]}

    report = vex.build_report([scan], version="2.1.0")

    parsed = CveReport.model_validate(report)
    assert parsed.version == "2.1.0"
    assert parsed.schema_version == 1
    finding = parsed.vulnerabilities[UNBOUND][0]
    assert finding.cve == "CVE-2026-1234"
    assert finding.severity == "high"
    assert finding.fixed_in == "1.25.2"
    assert finding.is_actionable


def test_report_carries_explicit_scope_including_clean_components():
    report = vex.build_report(
        [{"matches": [_match(FASTAPI, "CVE-2026-1")]}],
        version="2.1.0",
        scanned_purls={UNBOUND, FASTAPI},
    )
    assert CveReport.model_validate(report).scanned_purls == sorted([UNBOUND, FASTAPI])
    assert UNBOUND not in report["vulnerabilities"]


def test_findings_are_keyed_by_purl_not_by_package_name():
    scan = {"matches": [_match(UNBOUND, "CVE-2026-1234")]}

    report = vex.build_report([scan], version="2.1.0")

    assert list(report["vulnerabilities"]) == [UNBOUND]
    assert "unbound" not in report["vulnerabilities"]


def test_same_finding_on_two_surfaces_is_counted_once():
    scan_a = {"matches": [_match(FASTAPI, "CVE-2026-5678")]}
    scan_b = {"matches": [_match(FASTAPI, "CVE-2026-5678")]}

    report = vex.build_report([scan_a, scan_b], version="2.1.0")

    assert len(report["vulnerabilities"][FASTAPI]) == 1


def test_unversioned_purl_is_dropped():
    scan = {"matches": [_match("pkg:golang/github.com/rclone/rclone", "CVE-2026-1")]}

    report = vex.build_report([scan], version="2.1.0")

    assert report["vulnerabilities"] == {}


def test_unknown_severity_is_normalised_not_passed_through():
    scan = {"matches": [_match(FASTAPI, "CVE-2026-9", severity="Moderate")]}

    report = vex.build_report([scan], version="2.1.0")

    assert report["vulnerabilities"][FASTAPI][0]["severity"] == "unknown"


def test_waiver_suppresses_a_finding_without_deleting_it():
    scan = {"matches": [_match(FASTAPI, "CVE-2026-5678")]}
    waivers = {"CVE-2026-5678": {"status": "not_affected", "justification": "no TLS"}}

    report = vex.build_report([scan], version="2.1.0", waivers=waivers)

    finding = report["vulnerabilities"][FASTAPI][0]
    assert finding["status"] == "not_affected"
    assert finding["justification"] == "no TLS"
    assert (
        not CveReport.model_validate(report).vulnerabilities[FASTAPI][0].is_actionable
    )


def test_report_disjoint_from_inventory_is_refused(tmp_path):
    condensed = tmp_path / "sbom-condensed-2.1.0.json"
    condensed.write_text(
        json.dumps({"components": [{"purl": FASTAPI, "name": "fastapi"}]}),
        encoding="utf-8",
    )
    report = vex.build_report(
        [{"matches": [_match(UNBOUND, "CVE-2026-1234")]}], version="2.1.0"
    )

    with pytest.raises(SystemExit):
        vex.check_against_inventory(report, condensed)


def test_report_overlapping_inventory_is_accepted(tmp_path):
    condensed = tmp_path / "sbom-condensed-2.1.0.json"
    condensed.write_text(
        json.dumps({"components": [{"purl": FASTAPI, "name": "fastapi"}]}),
        encoding="utf-8",
    )
    report = vex.build_report(
        [{"matches": [_match(FASTAPI, "CVE-2026-5678")]}], version="2.1.0"
    )

    vex.check_against_inventory(report, condensed)


def test_empty_scan_produces_a_valid_empty_report():
    report = vex.build_report([{"matches": []}], version="2.1.0")

    assert report["vulnerabilities"] == {}
    assert CveReport.model_validate(report).vulnerabilities == {}


@pytest.mark.skipif(
    not _GENERATOR.is_file(), reason="generator not present in this checkout"
)
def test_generator_is_executable_as_a_script():
    assert _GENERATOR.read_text(encoding="utf-8").startswith("#!/usr/bin/env python3")


GOLANG_CRYPTO = "pkg:golang/golang.org/x/crypto@v0.50.0"
HOSTAPD = "pkg:apk/alpine/hostapd@2.11-r4?arch=aarch64&distro=alpine-3.24.1"


def _overlay(tmp_path: Path, entries: dict) -> Path:
    path = tmp_path / "cve-waivers.json"
    path.write_text(json.dumps(entries), encoding="utf-8")
    return path


def _entry(**overrides):
    entry = {
        "status": "not_affected",
        "justification": "test",
        "filed": "2026-09-17",
        "review_by": "2026-10-17",
        "approved_by": "tests",
    }
    entry.update(overrides)
    return entry


@pytest.mark.parametrize("missing", ["filed", "review_by"])
def test_a_waiver_needs_both_dates(missing):
    entry = _entry()
    entry.pop(missing)
    with pytest.raises(SystemExit):
        vex.load_waivers(_overlay_from(entry), today=date(2026, 9, 17))


def _overlay_from(entry: dict, cve: str = "CVE-2026-1") -> Path:
    import tempfile

    directory = Path(tempfile.mkdtemp(prefix="vex-waiver-"))
    return _overlay(directory, {cve: entry})


def test_a_review_date_beyond_the_cap_is_rejected():
    with pytest.raises(SystemExit):
        vex.load_waivers(
            _overlay_from(_entry(review_by="2026-11-17")), today=date(2026, 9, 17)
        )


def test_a_review_date_before_filing_is_rejected():
    with pytest.raises(SystemExit):
        vex.load_waivers(
            _overlay_from(_entry(review_by="2026-09-01")), today=date(2026, 9, 17)
        )


def test_an_expired_waiver_is_dropped_not_extended(capsys):
    waivers = vex.load_waivers(_overlay_from(_entry()), today=date(2026, 10, 18))

    assert waivers == {}
    assert "expired on 2026-10-17" in capsys.readouterr().err


def test_a_live_waiver_is_kept_on_its_last_day():
    waivers = vex.load_waivers(_overlay_from(_entry()), today=date(2026, 10, 17))

    assert "CVE-2026-1" in waivers
    assert waivers["CVE-2026-1"]["review_by"] == "2026-10-17"


def test_the_pinned_today_env_drives_expiry(monkeypatch):
    monkeypatch.setenv(vex.WAIVER_TODAY_ENV, "2027-01-01")

    assert vex.load_waivers(_overlay_from(_entry())) == {}


def test_a_waiver_carries_its_review_date_into_the_report():
    today = date.today()
    review_by = (today + timedelta(days=30)).isoformat()
    scan = {"matches": [_match(FASTAPI, "CVE-2026-1")]}
    waivers = vex.load_waivers(
        _overlay_from(_entry(filed=today.isoformat(), review_by=review_by)),
        today=today,
    )

    report = vex.build_report([scan], version="2.1.0", waivers=waivers)

    finding = report["vulnerabilities"][FASTAPI][0]
    assert finding["status"] == "not_affected"
    assert finding["review_by"] == review_by
    assert (
        not CveReport.model_validate(report).vulnerabilities[FASTAPI][0].is_actionable
    )


def test_components_scope_a_shared_cve_id_to_the_named_packages():
    scan = {
        "matches": [
            _match(HOSTAPD, "CVE-2026-58374"),
            _match(FASTAPI, "CVE-2026-58374"),
        ]
    }
    waivers = vex.load_waivers(
        _overlay_from(_entry(components=["hostapd"]), cve="CVE-2026-58374"),
        today=date(2026, 9, 17),
    )

    report = vex.build_report([scan], version="2.1.0", waivers=waivers)

    assert report["vulnerabilities"][HOSTAPD][0]["status"] == "not_affected"
    assert report["vulnerabilities"][FASTAPI][0]["status"] == "affected"


def test_components_accept_the_full_go_module_path_or_its_last_segment():
    scan = {"matches": [_match(GOLANG_CRYPTO, "GO-2026-1")]}
    for name in ("golang.org/x/crypto", "crypto"):
        waivers = vex.load_waivers(
            _overlay_from(_entry(components=[name]), cve="GO-2026-1"),
            today=date(2026, 9, 17),
        )
        report = vex.build_report([scan], version="2.1.0", waivers=waivers)
        assert report["vulnerabilities"][GOLANG_CRYPTO][0]["status"] == "not_affected"


def test_a_waiver_that_matches_nothing_is_reported_as_stale(capsys):
    scan = {"matches": [_match(FASTAPI, "CVE-2026-2")]}
    waivers = vex.load_waivers(_overlay_from(_entry()), today=date(2026, 9, 17))

    vex.build_report([scan], version="2.1.0", waivers=waivers)

    err = capsys.readouterr().err
    assert "match no finding" in err and "CVE-2026-1" in err


def test_apply_waivers_overlays_an_existing_report_in_place():
    report = vex.build_report(
        [{"matches": [_match(FASTAPI, "CVE-2026-1")]}], version="2.1.0"
    )
    assert report["vulnerabilities"][FASTAPI][0]["status"] == "affected"
    waivers = vex.load_waivers(_overlay_from(_entry()), today=date(2026, 9, 17))

    matched = vex.apply_waivers(report, waivers)

    assert matched == {"CVE-2026-1"}
    assert report["vulnerabilities"][FASTAPI][0]["status"] == "not_affected"
    assert report["vulnerabilities"][FASTAPI][0]["review_by"] == "2026-10-17"


@pytest.mark.parametrize("versions", [None, [], "2.88.1-r2", [1], [""], [" 2.88.1-r2"]])
def test_invalid_exact_version_scope_refuses_overlay(tmp_path, versions):
    with pytest.raises(SystemExit):
        vex.load_waivers(
            _overlay(tmp_path, {"CVE-TEST": _entry(versions=versions)}),
            today=date(2026, 9, 17),
        )


def test_backport_fixed_status_does_not_clear_unpatched_versions(tmp_path):
    waivers = vex.load_waivers(
        _overlay(
            tmp_path,
            {
                "CVE-TEST": _entry(
                    status="fixed", components=["glib"], versions=["2.88.1-r2"]
                )
            },
        ),
        today=date(2026, 9, 17),
    )
    old = "pkg:apk/alpine/glib@2.88.1-r1?arch=aarch64"
    patched = "pkg:apk/alpine/glib@2.88.1-r2?arch=aarch64"
    other = "pkg:apk/alpine/other@2.88.1-r2?arch=aarch64"
    report = {
        "vulnerabilities": {
            purl: [{"cve": "CVE-TEST", "status": "affected"}]
            for purl in (old, patched, other)
        }
    }
    vex.apply_waivers(report, waivers)
    assert report["vulnerabilities"][old][0]["status"] == "affected"
    assert report["vulnerabilities"][patched][0]["status"] == "fixed"
    assert report["vulnerabilities"][other][0]["status"] == "affected"


def test_inventory_purls_drops_generic_linux_kernel_only_with_apk_kernel(tmp_path):
    apk_kernel = "pkg:apk/alpine/linux-rpi@6.18.64-r0?arch=aarch64&distro=alpine-3.24.4"
    generic_kernel = "pkg:generic/linux-kernel@6.18.64-0-rpi"

    with_apk = tmp_path / "with-apk.json"
    with_apk.write_text(
        json.dumps(
            {
                "components": [
                    {"purl": apk_kernel},
                    {"purl": generic_kernel},
                ]
            }
        ),
        encoding="utf-8",
    )
    assert vex.inventory_purls(with_apk) == {apk_kernel}

    without_apk = tmp_path / "without-apk.json"
    without_apk.write_text(
        json.dumps({"components": [{"purl": generic_kernel}]}),
        encoding="utf-8",
    )
    assert vex.inventory_purls(without_apk) == {generic_kernel}
