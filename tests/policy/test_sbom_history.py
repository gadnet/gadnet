import importlib.util
import json
import sys
from pathlib import Path

import pytest
from scripts import sbom_history as history

from api.updates import compare
from api.updates.models import CveReport, SbomComponent


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, Path("scripts") / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def sbom(directory, version, purl):
    path = directory / f"sbom-alpine-{version}.json"
    path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {
                        "purl": purl,
                        "bom-ref": purl,
                        "name": "openssl",
                        "version": purl.split("@")[1],
                        "type": "library",
                    },
                    {"name": "/usr/bin/openssl", "type": "file", "bom-ref": "file"},
                ],
                "dependencies": [{"ref": "file", "dependsOn": []}],
            }
        )
    )
    return path


OLD = "pkg:apk/alpine/openssl@3.5.0-r0?arch=aarch64&distro=alpine-3.24.3"
NEW = "pkg:apk/alpine/openssl@3.5.1-r0?arch=aarch64&distro=alpine-3.24.3"


def test_history_preserves_same_version_rebuild_and_excludes_file_records(tmp_path):
    source = sbom(tmp_path, "1.0", OLD)
    first = history.archive(tmp_path)
    sbom(tmp_path, "1.0", NEW)
    second = history.archive(tmp_path)
    assert len(first) == 1 and len(second) == 2
    source.unlink()
    for path in history.snapshots(tmp_path):
        doc = json.loads(path.read_text())
        assert len(doc["components"]) == 1
        assert "dependencies" not in doc


def test_modified_history_fails_closed(tmp_path):
    sbom(tmp_path, "1.0", OLD)
    path = history.archive(tmp_path)[0]
    path.write_text("{}")
    with pytest.raises(ValueError, match="checksum"):
        history.snapshots(tmp_path)


def test_empty_legacy_placeholder_is_reported_without_fabricating_inventory(
    tmp_path, capsys
):
    (tmp_path / "sbom-alpine-0.1.67.json").write_bytes(b"")
    sbom(tmp_path, "0.1.69", NEW)
    snapshots = history.archive(tmp_path)
    assert len(snapshots) == 1
    assert "empty historical SBOM" in capsys.readouterr().err
    assert "0.1.69" in snapshots[0].name


def test_nonempty_corrupt_legacy_inventory_still_fails_closed(tmp_path):
    (tmp_path / "sbom-alpine-0.1.67.json").write_text("corrupt")
    with pytest.raises(json.JSONDecodeError):
        history.archive(tmp_path)


def test_device_report_rescans_both_generations_but_image_gate_only_current(
    tmp_path, monkeypatch
):
    vex = load_script("sbom_vex_report")
    healer = load_script("cve_autoheal")
    sbom(tmp_path, "1.0", OLD)
    history.archive(tmp_path)
    sbom(tmp_path, "1.1", NEW)
    (tmp_path / "sbom-condensed-1.1.json").write_text(
        json.dumps({"components": [{"purl": NEW}]})
    )
    scans = []

    def scan(path):
        purls = vex.inventory_purls(path)
        scans.append(purls)
        return (
            {
                "matches": [
                    {
                        "artifact": {"name": "openssl", "purl": OLD},
                        "vulnerability": {"id": "CVE-OLD", "severity": "High"},
                    }
                ]
            }
            if OLD in purls
            else {"matches": []}
        )

    monkeypatch.setattr(vex, "run_grype", scan)
    monkeypatch.setattr(vex, "refresh_grype_db", lambda: None)
    monkeypatch.setattr(vex, "DEFAULT_WAIVERS", tmp_path / "no-waivers.json")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "scan",
            "--artifacts-dir",
            str(tmp_path),
            "--version",
            "1.1",
            "--include-history",
        ],
    )
    assert vex.main() == 0
    report = json.loads((tmp_path / "cve-1.1.json").read_text())
    assert set(report["scanned_purls"]) == {OLD, NEW}
    assert len(scans) == 1
    assert OLD in report["vulnerabilities"]
    assert healer.current_image_report(report, tmp_path)["vulnerabilities"] == {}
    broken = {**report, "scanned_purls": [OLD]}
    with pytest.raises(ValueError, match="current image"):
        healer.current_image_report(broken, tmp_path)


def test_runtime_import_cannot_turn_unverified_payload_into_scan_coverage(tmp_path):
    source = tmp_path / "runtime-sbom.json"
    source.write_text(
        json.dumps(
            {
                "components": [
                    {
                        "name": "openssl",
                        "version": "3.5.1-r0",
                        "purl": NEW,
                        "inventory_status": "observed",
                    },
                    {
                        "name": "openssl",
                        "version": "3.5.0-r0",
                        "purl": OLD,
                        "inventory_status": "unverified",
                    },
                ]
            }
        )
    )
    path = history.import_runtime(tmp_path, source)
    assert {c["purl"] for c in json.loads(path.read_text())["components"]} == {NEW}


def test_update_comparison_ignores_other_devices_historical_versions():
    report = CveReport.model_validate(
        {
            "schema": 1,
            "version": "1.1",
            "generated": "2026-10-28T12:00:00Z",
            "scope": "package-history",
            "scanned_purls": [OLD, NEW],
            "vulnerabilities": {OLD: [{"cve": "CVE-OLD", "severity": "high"}]},
        }
    )
    installed = [
        SbomComponent(purl=NEW, name="openssl", version="3.5.1-r0", surface="alpine")
    ]
    assert compare.report_for_inventory(report, installed).vulnerabilities == {}
    assert compare.report_for_inventory(report, None) is None
    assert (
        compare.report_for_inventory(
            report.model_copy(update={"scanned_purls": [OLD]}), installed
        )
        is None
    )


def test_archive_drops_generic_linux_kernel_when_apk_kernel_present(tmp_path):
    apk_kernel = "pkg:apk/alpine/linux-rpi@6.18.64-r0?arch=aarch64&distro=alpine-3.24.4"
    generic_kernel = "pkg:generic/linux-kernel@6.18.64-0-rpi"
    (tmp_path / "sbom-alpine-0.1.85.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {"name": "linux-rpi", "type": "library", "purl": apk_kernel},
                    {"name": "linux-kernel", "type": "library", "purl": generic_kernel},
                ],
            }
        )
    )
    snap = history.archive(tmp_path)[0]
    purls = {c["purl"] for c in json.loads(snap.read_text())["components"]}
    assert purls == {apk_kernel}


def test_archive_keeps_generic_linux_kernel_without_apk_kernel(tmp_path):
    generic_kernel = "pkg:generic/linux-kernel@6.18.64-0-rpi"
    (tmp_path / "sbom-alpine-0.1.85.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {"name": "linux-kernel", "type": "library", "purl": generic_kernel}
                ],
            }
        )
    )
    snap = history.archive(tmp_path)[0]
    purls = {c["purl"] for c in json.loads(snap.read_text())["components"]}
    assert purls == {generic_kernel}


def test_history_batching_separates_distros_and_prefers_rich_cpe_record(
    tmp_path, monkeypatch
):
    vex = load_script("sbom_vex_report")
    old_3243 = "pkg:apk/alpine/openssl@3.5.0-r0?arch=aarch64&distro=alpine-3.24.3"
    new_3244 = "pkg:apk/alpine/openssl@3.5.1-r0?arch=aarch64&distro=alpine-3.24.4"
    py_pkg = "pkg:pypi/fastapi@0.120.0"

    (tmp_path / "sbom-alpine-1.0.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {
                        "name": "openssl",
                        "type": "library",
                        "purl": old_3243,
                        "bom-ref": old_3243,
                        "cpe": "cpe:2.3:a:openssl:openssl:3.5.0:*:*:*:*:*:*:*",
                        "properties": [
                            {"name": "syft:package:foundBy", "value": "apk"}
                        ],
                    }
                ],
            }
        )
    )
    (tmp_path / "sbom-alpine-1.1.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {"name": "openssl", "type": "library", "purl": new_3244}
                ],
            }
        )
    )
    (tmp_path / "sbom-python-1.1.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [{"name": "fastapi", "type": "library", "purl": py_pkg}],
            }
        )
    )
    (tmp_path / "sbom-condensed-1.1.json").write_text(
        json.dumps({"components": [{"purl": new_3244}, {"purl": py_pkg}]})
    )
    runtime_src = tmp_path / "runtime-sbom.json"
    runtime_src.write_text(
        json.dumps(
            {
                "components": [
                    {
                        "name": "openssl",
                        "version": "3.5.0-r0",
                        "purl": old_3243,
                        "inventory_status": "observed",
                    }
                ]
            }
        )
    )
    history.import_runtime(tmp_path, runtime_src)

    captured = []

    def fake_scan(path):
        doc = json.loads(path.read_text())
        captured.append((path.name, doc))
        return {"matches": []}

    monkeypatch.setattr(vex, "run_grype", fake_scan)
    monkeypatch.setattr(vex, "refresh_grype_db", lambda: None)
    monkeypatch.setattr(vex, "DEFAULT_WAIVERS", tmp_path / "no-waivers.json")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "scan",
            "--artifacts-dir",
            str(tmp_path),
            "--version",
            "1.1",
            "--include-history",
        ],
    )
    assert vex.main() == 0
    assert len(captured) == 3
    by_name = dict(captured)
    doc_3243 = by_name["batch-alpine-alpine-3.24.3.json"]
    openssl_entry = next(c for c in doc_3243["components"] if c.get("purl") == old_3243)
    assert openssl_entry["cpe"] == "cpe:2.3:a:openssl:openssl:3.5.0:*:*:*:*:*:*:*"
    assert openssl_entry["properties"] == [
        {"name": "syft:package:foundBy", "value": "apk"}
    ]
    assert any(
        c.get("type") == "operating-system" and c.get("version") == "3.24.3"
        for c in doc_3243["components"]
    )
    assert "batch-alpine-alpine-3.24.4.json" in by_name
    assert "batch-python-none.json" in by_name
