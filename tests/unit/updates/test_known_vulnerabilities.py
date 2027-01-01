from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from api.updates.known_vulnerabilities import load_known_vulnerabilities

REPO = Path(__file__).resolve().parents[3]
MANIFEST_SCRIPT = REPO / "scripts" / "known_vulns_manifest.py"


def _manifest_module():
    spec = importlib.util.spec_from_file_location(
        "known_vulns_manifest", MANIFEST_SCRIPT
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _write(path: Path, data: object) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _waiver(components: list[str], review_by: str = "2026-09-30") -> dict:
    return {
        "status": "not_affected",
        "justification": f"why {components[0]}",
        "components": components,
        "filed": "2026-09-01",
        "review_by": review_by,
        "approved_by": "tester",
    }


def _inventory() -> dict:
    return {
        "version": "0.1.2",
        "components": [
            {
                "purl": "pkg:apk/alpine/bind-tools@9.20.27-r0?arch=aarch64",
                "version": "9.20.27-r0",
                "surface": "alpine",
            },
            {
                "purl": "pkg:apk/alpine/rclone@1.74.1-r2?arch=aarch64",
                "version": "1.74.1-r2",
                "surface": "alpine",
            },
        ],
    }


def _build(tmp_path: Path, waivers: dict, report: dict | None = None) -> dict:
    mod = _manifest_module()
    loaded = mod.load_waivers(_write(tmp_path / "w.json", waivers), today=None)
    return mod.build_manifest(_inventory(), loaded, report, generated="x")


def test_manifest_groups_cves_per_shipped_component(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("CVE_WAIVER_TODAY", "2026-09-25")
    report = {
        "vulnerabilities": {
            "pkg:apk/alpine/bind-tools@9.20.26-r0": [
                {"cve": "CVE-A", "severity": "high"},
                {"cve": "CVE-B", "severity": "critical"},
            ]
        }
    }
    manifest = _build(
        tmp_path,
        {
            "CVE-A": _waiver(["bind-libs", "bind-tools"]),
            "CVE-B": _waiver(["bind-tools"], review_by="2026-09-28"),
        },
        report,
    )
    [item] = manifest["items"]
    assert item["component"] == "bind-tools"
    assert item["cves"] == ["CVE-A", "CVE-B"]
    assert item["severity"] == "critical"
    assert item["review_by"] == "2026-09-28"


def test_manifest_drops_expired_waivers_and_absent_components(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("CVE_WAIVER_TODAY", "2026-09-25")
    manifest = _build(
        tmp_path,
        {
            "CVE-OLD": _waiver(["rclone"], review_by="2026-09-24"),
            "CVE-GONE": _waiver(["cups-libs"]),
        },
    )
    assert manifest["items"] == []


def test_manifest_without_a_report_says_unknown_rather_than_omitting(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("CVE_WAIVER_TODAY", "2026-09-25")
    manifest = _build(tmp_path, {"CVE-R": _waiver(["rclone"])})
    assert [(i["component"], i["severity"]) for i in manifest["items"]] == [
        ("rclone", "unknown")
    ]


def test_loader_is_empty_for_missing_or_damaged_file(tmp_path: Path) -> None:
    assert load_known_vulnerabilities(str(tmp_path / "absent.json")) == ()
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert load_known_vulnerabilities(str(bad)) == ()


def test_loader_keeps_only_high_and_critical(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "kv.json",
        {
            "items": [
                {
                    "component": "a",
                    "version": "1",
                    "severity": "critical",
                    "cves": ["C1"],
                },
                {
                    "component": "b",
                    "version": "UNKNOWN",
                    "severity": "high",
                    "cves": ["C2"],
                },
                {
                    "component": "c",
                    "version": "1",
                    "severity": "unknown",
                    "cves": ["C3"],
                },
                {
                    "component": "d",
                    "version": "1",
                    "severity": "medium",
                    "cves": ["C4"],
                },
            ]
        },
    )
    got = load_known_vulnerabilities(str(path))
    assert [(v.component, v.version) for v in got] == [("a", "1"), ("b", "")]


def test_setup_pages_do_not_list_vulnerabilities() -> None:
    templates = REPO / "router/api" / "templates"
    for name in ("setup_certificate.html", "http_captive_portal.html"):
        assert "known_vulnerabilities" not in (templates / name).read_text(
            encoding="utf-8"
        ), name
    assert not (templates / "partials" / "known_vulnerabilities_notice.html").exists()
    admin = (templates / "admin_settings.html").read_text(encoding="utf-8")
    assert 'id="updates-accepted-list"' in admin


def test_fixed_backport_is_not_listed_as_an_accepted_vulnerability(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("CVE_WAIVER_TODAY", "2026-09-25")
    waiver = _waiver(["bind-tools"])
    waiver.update(status="fixed", versions=["9.20.27-r0"])
    assert _build(tmp_path, {"CVE-PATCHED": waiver})["items"] == []


def test_manifest_honors_exact_version_scope(tmp_path, monkeypatch):
    monkeypatch.setenv("CVE_WAIVER_TODAY", "2026-09-25")
    waiver = _waiver(["bind-tools"])
    waiver["versions"] = ["9.20.28-r0"]
    assert _build(tmp_path, {"CVE-OTHER-VERSION": waiver})["items"] == []
    waiver["versions"] = ["9.20.27-r0"]
    assert len(_build(tmp_path, {"CVE-MATCH": waiver})["items"]) == 1
