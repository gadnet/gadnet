import json
from dataclasses import replace
from pathlib import Path

import pytest

from api.updates import runtime_sbom as live
from api.updates.cve_correlator import correlate, summarise
from api.updates.models import CveReport, SbomComponent, Vulnerability
from api.updates.sbom_local import LocalInventory


def rootfs(tmp_path, kernel="6.18.58-r0", openssl="3.5.1-r0"):
    (tmp_path / "lib/apk/db").mkdir(parents=True, exist_ok=True)
    (tmp_path / "etc").mkdir(exist_ok=True)
    (tmp_path / "etc/alpine-release").write_text("3.24.3\n")
    (tmp_path / "lib/apk/db/installed").write_text(
        f"P:linux-rpi\nV:{kernel}\nA:aarch64\no:linux-rpi\n\n"
        f"P:openssl\nV:{openssl}\nA:aarch64\no:openssl\n\n"
    )
    return tmp_path


def baseline():
    record = {"P": "linux-rpi", "V": "6.18.52-r0", "A": "aarch64"}
    return LocalInventory(
        components=(live.apk_component(record, "3.24.3"),),
        generated=None,
        version="0.1.60",
        source_path="image",
    )


def report(purls):
    return CveReport.model_validate(
        {
            "schema": 1,
            "version": "0.1.60",
            "generated": "2026-10-28T12:00:00Z",
            "scanned_purls": purls,
            "vulnerabilities": {},
        }
    )


def test_refresh_uses_installed_kernel_and_never_inherits_old_scan(tmp_path):
    image = baseline()
    observed = live.collect(rootfs(tmp_path), "6.18.58-0-rpi", image)
    kernel = next(c for c in observed.components if c.name == "linux-rpi")
    assert kernel.version == "6.18.58-r0"
    assert "upstream=" not in kernel.purl
    assert not any(c.name == "linux-running" for c in observed.components)
    assert len(correlate(observed, report([image.components[0].purl])).unknown) == 2
    legacy = report([]).model_copy(update={"scanned_purls": None})
    assert len(correlate(observed, legacy).unknown) == 2
    assessed = correlate(observed, report([c.purl for c in observed.components]))
    assert summarise(assessed)["coverage_percent"] == 100.0
    assert summarise(assessed)["no_known_vulnerabilities_components"] == 2


def test_old_running_kernel_is_recorded_beside_new_installed_kernel(tmp_path):
    observed = live.collect(rootfs(tmp_path), "6.18.52-0-rpi", baseline())
    by_name = {c.name: c for c in observed.components}
    assert by_name["linux-rpi"].version == "6.18.58-r0"
    assert by_name["linux-running"].version == "6.18.52-0-rpi"
    installed_only = [c.purl for c in observed.components if c.name != "linux-running"]
    assert [c.name for c in correlate(observed, report(installed_only)).unknown] == [
        "linux-running"
    ]


def test_observes_actual_python_and_npm_metadata(tmp_path):
    rootfs(tmp_path)
    venv = tmp_path / "opt/gadnet/venv/lib/python3.14/site-packages"
    dist = venv / "Example_Pkg-2.0.dist-info"
    dist.mkdir(parents=True)
    (dist / "METADATA").write_text("Name: Example_Pkg\nVersion: 2.0\n")
    npm = venv / "vendored/package.json"
    npm.parent.mkdir()
    npm.write_text('{"name":"@scope/example","version":"3.0"}')
    image = replace(
        baseline(),
        components=(
            *baseline().components,
            SbomComponent(
                name="old",
                purl="pkg:pypi/old@1.0",
                version="1.0",
                surface="python",
            ),
        ),
    )
    observed = live.collect(tmp_path, "6.18.58-0-rpi", image)
    assert "pkg:pypi/example-pkg@2.0" in observed.purls()
    assert "pkg:npm/%40scope/example@3.0" in observed.purls()
    assert "pkg:pypi/old@1.0" not in observed.purls()


def test_package_change_invalidates_legacy_embedded_payload_evidence(tmp_path):
    embedded = SbomComponent(
        name="crypto",
        purl="pkg:golang/golang.org/x/crypto@v0.1.0",
        version="v0.1.0",
        surface="alpine",
    )
    image = replace(baseline(), components=(*baseline().components, embedded))
    observed = live.collect(rootfs(tmp_path), "6.18.58-0-rpi", image)
    result = correlate(observed, report(list(observed.purls())))
    assert result.unknown_reasons[embedded.purl] == "inventory_changed"


def test_history_tracks_upgrade_and_rollback_without_growing_on_reads(tmp_path):
    root = rootfs(tmp_path / "root")
    staging = tmp_path / "staging"
    first = live.collect(root, "6.18.58-0-rpi", baseline())
    live.persist(first, staging)
    live.persist(first, staging)
    assert len(list((staging / "sbom-history").glob("*.json"))) == 1
    rootfs(root, openssl="3.5.2-r0")
    second = live.collect(root, "6.18.58-0-rpi", baseline())
    live.persist(second, staging)
    delta = json.loads((staging / live.OBSERVED_FILENAME).read_text())
    assert any("openssl@3.5.2-r0" in p for p in delta["added_purls"])
    assert any("openssl@3.5.1-r0" in p for p in delta["removed_purls"])
    live.persist(first, staging)
    delta = json.loads((staging / live.OBSERVED_FILENAME).read_text())
    assert any("openssl@3.5.1-r0" in p for p in delta["added_purls"])
    assert len(list((staging / "sbom-history").glob("*.json"))) == 2


def test_observation_can_read_without_creating_persistent_history(
    tmp_path, monkeypatch
):
    root = rootfs(tmp_path / "root")
    staging = tmp_path / "staging"
    image = baseline()
    observed = live.collect(root, "6.18.58-0-rpi", image)
    monkeypatch.setattr(live.platform, "system", lambda: "Linux")
    monkeypatch.setattr(live, "APK_DB", root / "lib/apk/db/installed")
    monkeypatch.setattr(live, "ALPINE_RELEASE", root / "etc/alpine-release")
    monkeypatch.setattr(live, "_collect_cached", lambda _key, _baseline: observed)

    read = live.observe(image, staging, retain_history=False)
    assert read.components == observed.components
    assert not staging.exists()
    live.observe(image, staging)
    assert (staging / live.OBSERVED_FILENAME).exists()


def varint(value):
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def test_collects_embedded_go_modules_including_replacements(tmp_path):
    rootfs(tmp_path)
    binary = tmp_path / "usr/bin/service"
    binary.parent.mkdir(parents=True)
    version = b"go1.26.9"
    modules = (
        b"X" * 16
        + b"mod\texample.org/service\tv1.0.0\n"
        + b"dep\texample.org/dep\tv1.0.0\n=>\texample.org/fork\tv1.2.0\n"
        + b"X" * 16
    )
    header = b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16)
    binary.write_bytes(
        header + varint(len(version)) + version + varint(len(modules)) + modules
    )
    with (tmp_path / "lib/apk/db/installed").open("a") as stream:
        stream.write("P:service\nV:1.0-r0\nA:aarch64\nF:usr/bin\nR:service\n\n")
    observed = live.collect(tmp_path, "6.18.58-0-rpi", baseline())
    assert "pkg:golang/example.org/fork@v1.2.0" in observed.purls()
    assert "pkg:golang/stdlib@1.26.9" in observed.purls()
    assert "pkg:golang/example.org/dep@v1.0.0" not in observed.purls()


def test_empty_or_partial_apk_database_is_not_a_valid_inventory():
    with pytest.raises(ValueError):
        live.apk_records("")
    with pytest.raises(ValueError):
        live.apk_records("P:openssl\nA:aarch64\n")


def test_malformed_npm_metadata_marks_discovery_incomplete(tmp_path):
    rootfs(tmp_path)
    npm = tmp_path / "usr/lib/node_modules/broken/package.json"
    npm.parent.mkdir(parents=True)
    npm.write_text("[]")
    observed = live.collect(tmp_path, "6.18.58-0-rpi", baseline())
    assert "not an object" in observed.observation_error


def test_runtime_inventory_rejects_symlink_outside_root(tmp_path):
    root = rootfs(tmp_path / "root")
    external = tmp_path / "root-other"
    external.mkdir()
    metadata = external / "package.json"
    metadata.write_text('{"name":"external","version":"1.0"}')
    npm = root / "usr/lib/node_modules/external/package.json"
    npm.parent.mkdir(parents=True)
    try:
        npm.symlink_to(metadata)
    except OSError as exc:
        pytest.skip(f"Cannot create symlink: {exc}")

    observed = live.collect(root, "6.18.58-0-rpi", baseline())

    assert "pkg:npm/external@1.0" not in observed.purls()
    assert observed.observation_error and str(npm) in observed.observation_error


def test_report_counts_keep_exceptions_separate_from_negative_results():
    purls = [f"pkg:pypi/pkg{i}@1.0" for i in range(4)]
    inv = replace(
        baseline(),
        components=tuple(
            SbomComponent(name=f"pkg{i}", version="1.0", purl=p)
            for i, p in enumerate(purls)
        ),
    )
    assessment = report(purls[:3]).model_copy(
        update={
            "vulnerabilities": {
                purls[0]: [Vulnerability(cve="CVE-A", severity="high")],
                purls[1]: [
                    Vulnerability(cve="CVE-B", severity="high", status="not_affected")
                ],
            }
        }
    )
    counts = summarise(correlate(inv, assessment))
    assert counts["affected_components"] == 1
    assert counts["not_affected_components"] == 1
    assert counts["no_known_vulnerabilities_components"] == 1
    assert counts["unmatchable_components"] == 1
