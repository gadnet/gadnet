from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from api.updates.cve_correlator import correlate, summarise
from api.updates.models import CveReport, SbomComponent
from api.updates.sbom_local import LocalInventory, condense, load_inventory


def _inventory(*components: SbomComponent) -> LocalInventory:
    return LocalInventory(
        components=tuple(components),
        generated="2026-08-30T00:00:00Z",
        version="2.0.0",
        source_path="<test>",
    )


def _component(
    name: str, version: str | None, surface: str = "python"
) -> SbomComponent:
    purl = f"pkg:pypi/{name}@{version}" if version else f"pkg:pypi/{name}"
    return SbomComponent(
        purl=purl, name=name, version=version, type="library", surface=surface
    )


def _report(**vulns) -> CveReport:
    return CveReport.model_validate(
        {
            "schema": 1,
            "generated": datetime(2026, 8, 30, tzinfo=UTC).isoformat(),
            "version": "2.0.0",
            "vulnerabilities": vulns,
        }
    )


def test_affected_component_is_reported() -> None:
    inv = _inventory(_component("fastapi", "0.137.1"))
    report = _report(
        **{
            "pkg:pypi/fastapi@0.137.1": [
                {"cve": "CVE-2026-1111", "severity": "High", "fixed_in": "0.137.2"}
            ]
        }
    )

    result = correlate(inv, report)

    assert result.total_actionable == 1
    assert result.worst_severity == "high"
    assert result.findings[0].vulnerability.cve == "CVE-2026-1111"
    assert result.matched_purls == 1
    assert result.unknown == ()


def test_not_affected_is_suppressed() -> None:
    inv = _inventory(_component("fastapi", "0.137.1"))
    report = _report(
        **{
            "pkg:pypi/fastapi@0.137.1": [
                {
                    "cve": "CVE-2026-2222",
                    "severity": "Critical",
                    "status": "not_affected",
                }
            ]
        }
    )

    result = correlate(inv, report)

    assert result.total_actionable == 0
    assert result.worst_severity is None


def test_versionless_purl_is_unknown_not_clean() -> None:
    inv = _inventory(_component("rich", None))
    report = _report()

    result = correlate(inv, report)

    assert result.matched_purls == 0, "a versionless purl must not count as matched"
    assert len(result.unknown) == 1
    assert result.unknown[0].name == "rich"
    assert result.total_actionable == 0

    summary = summarise(result)
    assert summary["unmatchable_components"] == 1
    assert summary["total"] == 0


def test_missing_report_marks_everything_unknown() -> None:
    inv = _inventory(_component("fastapi", "0.137.1"), _component("rich", "15.0.0"))

    result = correlate(inv, None)

    assert result.matched_purls == 0
    assert len(result.unknown) == 2
    assert result.total_actionable == 0


def test_explicit_signed_scope_is_authoritative_even_for_same_release():
    known, missing = _component("known", "1.0"), _component("missing", "1.0")
    report = _report()
    report.scanned_purls = [known.purl]
    result = correlate(_inventory(known, missing), report)
    assert result.matched_purls == 1
    assert result.unknown_reasons == {missing.purl: "outside_report"}
    summary = summarise(result)
    assert summary["coverage_percent"] == 50
    assert summary["unique_components"] == 2


def test_empty_explicit_scope_never_reads_as_a_clean_scan():
    component = _component("known", "1.0")
    report = _report()
    report.scanned_purls = []
    result = correlate(_inventory(component), report)
    assert result.matched_purls == 0
    assert result.unknown == (component,)


def test_unknown_reasons_separate_missing_version_from_outside_scope():
    versioned, versionless = _component("known", "1.0"), _component("missing", None)
    report = _report()
    report.scanned_purls = []
    result = correlate(_inventory(versioned, versionless, versioned), report)
    assert result.unknown_reasons == {
        versioned.purl: "outside_report",
        versionless.purl: "no_version",
    }
    assert summarise(result)["unique_components"] == 2


def test_findings_sorted_worst_first_and_at_least_filters() -> None:
    inv = _inventory(
        _component("a", "1.0"), _component("b", "1.0"), _component("c", "1.0")
    )
    report = _report(
        **{
            "pkg:pypi/a@1.0": [{"cve": "CVE-1", "severity": "Low"}],
            "pkg:pypi/b@1.0": [{"cve": "CVE-2", "severity": "Critical"}],
            "pkg:pypi/c@1.0": [{"cve": "CVE-3", "severity": "Medium"}],
        }
    )

    result = correlate(inv, report)

    assert [f.severity for f in result.findings] == ["critical", "medium", "low"]
    assert {f.vulnerability.cve for f in result.at_least("medium")} == {
        "CVE-2",
        "CVE-3",
    }
    assert result.counts == {"critical": 1, "medium": 1, "low": 1}


def test_unrecognised_severity_becomes_unknown_not_dropped() -> None:
    inv = _inventory(_component("a", "1.0"))
    report = _report(**{"pkg:pypi/a@1.0": [{"cve": "CVE-9", "severity": "banana"}]})

    result = correlate(inv, report)

    assert result.total_actionable == 1
    assert result.findings[0].severity == "unknown"


def test_condense_keeps_only_purl_bearing_components() -> None:
    docs = {
        "alpine": {
            "components": [
                {"name": "busybox", "version": "1.37", "purl": "pkg:apk/busybox@1.37"},
                {"name": "/etc/hosts", "type": "file"},
            ]
        },
        "python": {
            "components": [
                {"name": "rich", "version": "15.0.0", "purl": "pkg:pypi/rich@15.0.0"}
            ]
        },
    }

    condensed = condense(docs)

    names = [c["name"] for c in condensed["components"]]
    assert names == ["busybox", "rich"]
    assert all("purl" in c for c in condensed["components"])


def test_load_inventory_missing_file_is_empty_not_fatal(tmp_path) -> None:
    inv = load_inventory(tmp_path / "nope.json")
    assert inv.total == 0


def test_load_inventory_survives_malformed_entries(tmp_path) -> None:
    path = tmp_path / "components.json"
    path.write_text(
        json.dumps(
            {
                "version": "2.0.0",
                "components": [
                    {"purl": "pkg:pypi/ok@1.0", "name": "ok", "version": "1.0"},
                    "this is not an object",
                    {"no_purl_field": True},
                ],
            }
        ),
        encoding="utf-8",
    )

    inv = load_inventory(path)

    assert inv.total == 1
    assert inv.components[0].name == "ok"


@pytest.mark.parametrize("payload", ["{ not json", "[]", '{"components": 5}'])
def test_load_inventory_rejects_bad_documents(tmp_path, payload: str) -> None:
    path = tmp_path / "bad.json"
    path.write_text(payload, encoding="utf-8")
    assert load_inventory(path).total == 0


def test_duplicate_rows_count_once() -> None:
    dup = _component("qrcode", "8.2", surface="alpine")
    inv = _inventory(dup, dup, _component("qrcode", "8.2", surface="python"))
    report = _report(
        **{
            "pkg:pypi/qrcode@8.2": [
                {"cve": "CVE-1", "severity": "high"},
                {"cve": "CVE-1", "severity": "high"},
            ]
        }
    )

    result = correlate(inv, report)

    assert result.total_actionable == 1
    assert result.counts == {"high": 1}
    assert result.matched_purls == 1


def test_matched_counts_only_purls_checked_against_the_report() -> None:
    inv = _inventory(
        _component("a", "1.0"), _component("a", "1.0"), _component("rich", None)
    )
    result = correlate(inv, _report())
    assert result.matched_purls == 1
    assert [c.name for c in result.unknown] == ["rich"]


def test_suppressed_findings_are_counted_with_their_worst_severity() -> None:
    inv = _inventory(_component("a", "1.0"))
    report = _report(
        **{
            "pkg:pypi/a@1.0": [
                {"cve": "CVE-1", "severity": "low"},
                {
                    "cve": "CVE-2",
                    "severity": "critical",
                    "status": "not_affected",
                    "justification": "not reachable",
                    "review_by": "2999-12-31",
                },
            ]
        }
    )

    result = correlate(inv, report)
    summary = summarise(result)

    assert result.worst_severity == "low"
    assert summary["suppressed_total"] == 1
    assert summary["suppressed_worst_severity"] == "critical"
    assert summary["suppressed_counts"] == {"critical": 1}
    assert result.suppressed[0].vulnerability.justification == "not reachable"


def test_an_expired_waiver_is_actionable_again() -> None:
    inv = _inventory(_component("a", "1.0"))
    report = _report(
        **{
            "pkg:pypi/a@1.0": [
                {
                    "cve": "CVE-1",
                    "severity": "high",
                    "status": "not_affected",
                    "review_by": "2020-01-01",
                }
            ]
        }
    )

    result = correlate(inv, report)

    assert result.total_actionable == 1
    assert result.findings[0].vulnerability.effective_status == "waiver_expired"
    assert result.suppressed == ()


def test_vex_fields_are_parsed_and_dates_judged() -> None:
    from datetime import date

    from api.updates.models import Vulnerability

    waiver = Vulnerability.model_validate(
        {
            "cve": "CVE-1",
            "status": "not_affected",
            "justification": "why",
            "review_by": "2026-10-17",
        }
    )
    assert waiver.justification == "why"
    assert waiver.review_by == "2026-10-17"
    assert waiver.waiver_expired(date(2026, 10, 17)) is False
    assert waiver.waiver_expired(date(2026, 10, 18)) is True
    assert Vulnerability(cve="x", status="not_affected").waiver_expired() is False
    garbled = Vulnerability(cve="x", status="not_affected", review_by="soon")
    assert garbled.waiver_expired() is True
    assert garbled.is_actionable is True


def test_the_newest_real_report_parses_with_its_waivers() -> None:
    import re
    from pathlib import Path

    versioned = [
        (tuple(int(n) for n in m.group(1).split(".")), p)
        for p in Path("artifacts").glob("cve-*.json")
        if (m := re.fullmatch(r"cve-(\d+(?:\.\d+)*)\.json", p.name))
    ]
    if not versioned:
        pytest.skip("release artefact not present")
    path = max(versioned)[1]
    report = CveReport.model_validate_json(path.read_bytes())
    waivers = [
        v
        for entries in report.vulnerabilities.values()
        for v in entries
        if v.status == "not_affected"
    ]
    assert report.version == path.stem.removeprefix("cve-")
    assert all(v.review_by and v.justification for v in waivers)
