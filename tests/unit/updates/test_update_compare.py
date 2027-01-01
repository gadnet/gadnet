from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from tests.unit.updates.test_manifest_client import (
    BASE,
    _client,
    _FakeResponse,
    _FakeSession,
)

from api.updates import candidate, checker, compare, sbom_local, state
from api.updates.manifest import SIG_SUFFIX, UpdateVerificationError
from api.updates.models import CveReport, Manifest, ReleaseInventory, SbomComponent

INSTALLED = "2.0.0"
OFFERED = "2.0.1"


def _c(
    name: str, version: str | None, surface: str = "alpine", qual: str = ""
) -> SbomComponent:
    purl = f"pkg:apk/alpine/{name}" + (f"@{version}" if version else "") + qual
    return SbomComponent(purl=purl, name=name, version=version, surface=surface)


def _report(version: str, findings: dict[str, list[dict]]) -> CveReport:
    return CveReport.model_validate(
        {
            "schema": 1,
            "generated": datetime(2026, 9, 22, tzinfo=UTC).isoformat(),
            "version": version,
            "vulnerabilities": findings,
        }
    )


def test_a_version_bump_is_a_change_not_a_removal_plus_an_addition() -> None:
    delta = compare.sbom_delta(
        [_c("openssl", "3.5.0-r0"), _c("busybox", "1.37.0-r1")],
        [
            _c("openssl", "3.5.1-r0"),
            _c("busybox", "1.37.0-r1"),
            _c("curl", "8.14.0-r0"),
        ],
    )
    assert delta.comparable
    assert [(c.name, c.old_version, c.new_version) for c in delta.changed] == [
        ("openssl", "3.5.0-r0", "3.5.1-r0")
    ]
    assert [c.name for c in delta.added] == ["curl"]
    assert delta.removed == []


def test_a_distro_qualifier_bump_does_not_churn_every_package() -> None:
    delta = compare.sbom_delta(
        [_c("musl", "1.2.5-r10", qual="?distro=alpine-3.24.1")],
        [_c("musl", "1.2.5-r10", qual="?distro=alpine-3.24.2")],
    )
    assert delta.comparable
    assert not (delta.added or delta.removed or delta.changed)


def test_the_same_name_on_two_surfaces_is_two_components() -> None:
    delta = compare.sbom_delta(
        [_c("zlib", "1.3", surface="alpine")],
        [_c("zlib", "1.3", surface="alpine"), _c("zlib", "1.3", surface="python")],
    )
    assert [(c.name, c.surface) for c in delta.added] == [("zlib", "python")]


def test_a_missing_inventory_is_not_comparable() -> None:
    assert not compare.sbom_delta(None, [_c("a", "1")]).comparable
    assert not compare.sbom_delta([_c("a", "1")], []).comparable


def test_a_finding_absent_from_the_new_report_counts_as_fixed() -> None:
    before = _report(
        INSTALLED,
        {
            "pkg:apk/alpine/openssl@3.5.0-r0": [{"cve": "CVE-1", "severity": "high"}],
            "pkg:apk/alpine/curl@8.13.0-r0": [{"cve": "CVE-2", "severity": "critical"}],
        },
    )
    after = _report(
        OFFERED,
        {
            "pkg:apk/alpine/openssl@3.5.1-r0": [{"cve": "CVE-1", "severity": "high"}],
            "pkg:apk/alpine/busybox@1.37.0-r2": [
                {"cve": "CVE-3", "severity": "medium"}
            ],
        },
    )
    delta = compare.cve_delta(before, after)
    assert delta.comparable
    assert [c.cve for c in delta.fixed] == ["CVE-2"]
    assert [c.cve for c in delta.introduced] == ["CVE-3"]
    assert [c.cve for c in delta.remaining] == ["CVE-1"]
    assert delta.fixed[0].name == "curl"


def test_not_affected_findings_never_count() -> None:
    before = _report(
        INSTALLED,
        {
            "pkg:apk/alpine/a@1": [
                {"cve": "CVE-9", "severity": "high", "status": "not_affected"}
            ],
        },
    )
    after = _report(OFFERED, {})
    assert compare.cve_delta(before, after).fixed == []


def _waived(cve: str, severity: str = "high", review_by: str = "2999-01-01") -> dict:
    return {
        "cve": cve,
        "severity": severity,
        "status": "not_affected",
        "justification": "not reachable",
        "review_by": review_by,
    }


def test_a_waiver_in_the_new_report_is_a_reclassification_not_a_fix() -> None:
    purl = "pkg:apk/alpine/openssl@3.5.0-r0"
    before = _report(INSTALLED, {purl: [{"cve": "CVE-1", "severity": "high"}]})
    after = _report(OFFERED, {purl: [_waived("CVE-1")]})

    delta = compare.cve_delta(before, after)

    assert delta.fixed == [] and delta.introduced == []
    [change] = delta.reclassified
    assert (change.previous_status, change.status) == ("affected", "not_affected")


def test_an_expired_waiver_is_a_reclassification_not_new() -> None:
    purl = "pkg:apk/alpine/openssl@3.5.0-r0"
    before = _report(INSTALLED, {purl: [_waived("CVE-1")]})
    after = _report(OFFERED, {purl: [_waived("CVE-1", review_by="2020-01-01")]})

    delta = compare.cve_delta(before, after)

    assert delta.introduced == [] and delta.fixed == []
    [change] = delta.reclassified
    assert (change.previous_status, change.status) == (
        "not_affected",
        "waiver_expired",
    )


def test_a_scanner_fixed_status_counts_as_fixed() -> None:
    purl = "pkg:apk/alpine/curl@8.13.0-r0"
    before = _report(INSTALLED, {purl: [{"cve": "CVE-2", "severity": "high"}]})
    after = _report(OFFERED, {purl: [{"cve": "CVE-2", "status": "fixed"}]})
    assert [c.cve for c in compare.cve_delta(before, after).fixed] == ["CVE-2"]


def test_an_ota_is_not_credited_with_system_package_fixes() -> None:
    apk = "pkg:apk/alpine/openssl@3.5.0-r0"
    app = "pkg:generic/gadnet@2.0.0"
    before = _report(
        INSTALLED,
        {
            apk: [{"cve": "CVE-APK", "severity": "critical"}],
            app: [{"cve": "CVE-APP", "severity": "high"}],
        },
    )
    after = _report(
        OFFERED,
        {"pkg:apk/alpine/busybox@1.37": [{"cve": "CVE-NEW", "severity": "low"}]},
    )
    surfaces = compare.surfaces_by_identity(
        [
            _c("openssl", "3.5.0-r0"),
            _c("busybox", "1.37"),
            SbomComponent(purl=app, name="gadnet", version="2.0.0", surface="app"),
        ]
    )

    delta = compare.cve_delta(
        before,
        after,
        surfaces=surfaces,
        delivered_surfaces=sbom_local.OTA_DELIVERED_SURFACES,
    )

    assert delta.scoped
    assert [c.cve for c in delta.fixed] == ["CVE-APP"]
    assert [c.cve for c in delta.system_fixed] == ["CVE-APK"]
    assert [c.cve for c in delta.system_introduced] == ["CVE-NEW"]
    assert delta.introduced == []
    assert delta.system_fixed[0].surfaces == ("alpine",)


def test_a_package_on_a_delivered_and_an_undelivered_surface_is_not_the_updates() -> (
    None
):
    purl = "pkg:pypi/qrcode@8.2"
    before = _report(INSTALLED, {purl: [{"cve": "CVE-1", "severity": "high"}]})
    after = _report(OFFERED, {})
    surfaces = compare.surfaces_by_identity(
        [
            SbomComponent(purl=purl, name="qrcode", version="8.2", surface="app"),
            SbomComponent(purl=purl, name="qrcode", version="8.2", surface="alpine"),
        ]
    )
    delta = compare.cve_delta(
        before, after, surfaces=surfaces, delivered_surfaces=frozenset({"app"})
    )
    assert delta.fixed == []
    assert [c.cve for c in delta.system_fixed] == ["CVE-1"]


def test_a_reflash_owns_every_difference() -> None:
    purl = "pkg:apk/alpine/openssl@3.5.0-r0"
    before = _report(INSTALLED, {purl: [{"cve": "CVE-1", "severity": "high"}]})
    delta = compare.cve_delta(before, _report(OFFERED, {}))
    assert not delta.scoped
    assert [c.cve for c in delta.fixed] == ["CVE-1"]
    assert delta.system_fixed == []


def test_a_missing_report_is_not_comparable_rather_than_clean() -> None:
    assert not compare.cve_delta(None, _report(OFFERED, {})).comparable
    assert not compare.cve_delta(_report(INSTALLED, {}), None).comparable


SBOM_URL = BASE.rsplit("/", 1)[0] + f"/sbom/sbom-{OFFERED}.json"


def _inventory_bytes(version: str) -> bytes:
    return json.dumps(
        {
            "version": version,
            "generated": "2026-09-22T00:00:00Z",
            "components": [
                {
                    "purl": "pkg:pypi/fastapi@0.138.0",
                    "name": "fastapi",
                    "version": "0.138.0",
                    "surface": "python",
                }
            ],
        }
    ).encode()


@pytest.mark.asyncio
async def test_fetch_sbom_returns_the_verified_inventory(tmp_path: Path) -> None:
    session = _FakeSession(
        {
            SBOM_URL: _FakeResponse(200, _inventory_bytes(OFFERED)),
            SBOM_URL + SIG_SUFFIX: _FakeResponse(200, b"sig"),
        }
    )
    async with _client(session, tmp_path) as client:
        with patch(
            "api.certificates.openssl_cli.verify_slhdsa", AsyncMock(return_value=True)
        ):
            inventory = await client.fetch_sbom(OFFERED)
    assert inventory.version == OFFERED
    assert inventory.components[0].name == "fastapi"


@pytest.mark.asyncio
async def test_fetch_sbom_refuses_an_inventory_for_another_version(
    tmp_path: Path,
) -> None:
    session = _FakeSession(
        {
            SBOM_URL: _FakeResponse(200, _inventory_bytes("1.9.9")),
            SBOM_URL + SIG_SUFFIX: _FakeResponse(200, b"sig"),
        }
    )
    async with _client(session, tmp_path) as client:
        with patch(
            "api.certificates.openssl_cli.verify_slhdsa", AsyncMock(return_value=True)
        ):
            with pytest.raises(UpdateVerificationError, match=r"describes 1\.9\.9"):
                await client.fetch_sbom(OFFERED)


@pytest.mark.asyncio
async def test_fetch_sbom_verifies_before_it_parses(tmp_path: Path) -> None:
    session = _FakeSession(
        {
            SBOM_URL: _FakeResponse(200, b"not json"),
            SBOM_URL + SIG_SUFFIX: _FakeResponse(200, b"sig"),
        }
    )
    async with _client(session, tmp_path) as client:
        with patch(
            "api.certificates.openssl_cli.verify_slhdsa", AsyncMock(return_value=False)
        ):
            with pytest.raises(
                UpdateVerificationError, match="signature verification failed"
            ):
                await client.fetch_sbom(OFFERED)


def _cfg(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        updates=SimpleNamespace(
            ENABLED=True,
            STAGING_DIR=str(tmp_path),
            SBOM_PATH=str(tmp_path / "inventory.json"),
            MANIFEST_URL=BASE,
            PUBKEY_PATH=str(tmp_path / "pub.pem"),
            ALLOW_PRIVATE_MIRROR=False,
            DEVICE_CERT_PATH=str(tmp_path / "c.pem"),
            DEVICE_KEY_PATH=str(tmp_path / "c.key"),
            CHANNEL="stable",
            AUTO_SECURITY=False,
            AUTO_FEATURE=False,
            NOTIFY_PUSH=False,
            MANIFEST_MAX_AGE_DAYS=90,
            KEYSET_DIR=str(tmp_path / "ks"),
            KEYSET_ENABLED=False,
            KEYSET_FILENAME="keyset.json",
            KEYSET_MAX_KEYS=4,
            KEYSET_ALLOW_RESCUE=False,
            POLICY_CATALOG_FILENAME="policies.json",
        )
    )


def _manifest(versions: list[str]) -> Manifest:
    return Manifest.model_validate(
        {
            "schema": 1,
            "generated": datetime.now(UTC).isoformat(),
            "channel": "stable",
            "releases": [
                {
                    "version": v,
                    "released": "2026-09-22",
                    "kind": "security",
                    "artifact": {
                        "path": f"bundles/gadnet-{v}.tar.gz",
                        "sha256": "a" * 64,
                        "size": 10,
                    },
                }
                for v in versions
            ],
        }
    )


def _wire(monkeypatch, tmp_path: Path, *, versions: list[str], sbom=None, reports=None):
    reports = reports or {}

    class _Client:
        def __init__(self, **_: object) -> None: ...
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_: object):
            return None

        def set_trust_store(self, _store: object) -> None: ...
        async def fetch_manifest(self):
            return _manifest(versions)

        async def fetch_cve_report(self, version: str):
            if version not in reports:
                raise checker.UpdateFetchError(f"no report for {version}")
            return reports[version]

        async def fetch_sbom(self, version: str):
            if isinstance(sbom, Exception):
                raise sbom
            if sbom is None:
                raise checker.UpdateFetchError("404")
            return sbom

        async def fetch_policy_catalog(self, _name: str):
            raise checker.UpdateFetchError("no catalogue in this test")

    monkeypatch.setattr(checker, "get_config", lambda: _cfg(tmp_path))
    monkeypatch.setattr(checker, "_ensure_device_identity", AsyncMock())
    monkeypatch.setattr(checker, "UpdateClient", _Client)
    monkeypatch.setattr(checker, "_installed_version", lambda: INSTALLED)
    monkeypatch.setattr(checker, "local_requirements_digest", lambda: None)
    monkeypatch.setattr(checker, "_audit", AsyncMock())
    monkeypatch.setattr(checker, "_broadcast", AsyncMock())
    monkeypatch.setattr(checker, "_notify", AsyncMock())
    monkeypatch.setattr(checker, "_stage_bundle", AsyncMock())


def _offered_inventory() -> ReleaseInventory:
    return ReleaseInventory.model_validate(json.loads(_inventory_bytes(OFFERED)))


@pytest.mark.asyncio
async def test_an_offered_release_brings_its_evidence_home(
    tmp_path: Path, monkeypatch
) -> None:
    _wire(
        monkeypatch,
        tmp_path,
        versions=[OFFERED],
        sbom=_offered_inventory(),
        reports={INSTALLED: _report(INSTALLED, {}), OFFERED: _report(OFFERED, {})},
    )

    await checker.run_update_check(triggered_by="test")

    status = candidate.load_status(tmp_path)
    assert status is not None and status.version == OFFERED
    assert not status.sbom_error and not status.cve_error
    assert candidate.load_inventory(tmp_path).components[0].name == "fastapi"
    assert candidate.load_report(tmp_path).version == OFFERED
    assert state.load(tmp_path).available_version == OFFERED


@pytest.mark.asyncio
async def test_missing_evidence_is_recorded_and_the_check_still_succeeds(
    tmp_path: Path, monkeypatch
) -> None:
    _wire(
        monkeypatch,
        tmp_path,
        versions=[OFFERED],
        sbom=None,
        reports={INSTALLED: _report(INSTALLED, {})},
    )

    await checker.run_update_check(triggered_by="test")

    saved = state.load(tmp_path)
    assert not saved.last_check_error
    assert saved.available_version == OFFERED
    status = candidate.load_status(tmp_path)
    assert status.sbom_error and status.cve_error
    assert candidate.load_inventory(tmp_path) is None


@pytest.mark.asyncio
async def test_a_report_for_another_version_is_not_kept_as_evidence(
    tmp_path: Path, monkeypatch
) -> None:
    _wire(
        monkeypatch,
        tmp_path,
        versions=[OFFERED],
        sbom=_offered_inventory(),
        reports={INSTALLED: _report(INSTALLED, {}), OFFERED: _report("1.9.9", {})},
    )

    await checker.run_update_check(triggered_by="test")

    assert candidate.load_report(tmp_path) is None
    assert "1.9.9" in candidate.load_status(tmp_path).cve_error


@pytest.mark.asyncio
async def test_no_offer_means_no_stale_evidence(tmp_path: Path, monkeypatch) -> None:
    candidate.store(
        tmp_path,
        version=OFFERED,
        fetched_at="x",
        inventory=_offered_inventory(),
        report=None,
    )
    _wire(monkeypatch, tmp_path, versions=[INSTALLED])

    await checker.run_update_check(triggered_by="test")

    assert candidate.load_status(tmp_path) is None
    assert not candidate.candidate_dir(tmp_path).exists()


@pytest.mark.asyncio
async def test_the_installed_report_fetch_outcome_is_recorded(
    tmp_path: Path, monkeypatch
) -> None:
    _wire(
        monkeypatch,
        tmp_path,
        versions=[INSTALLED],
        reports={INSTALLED: _report(INSTALLED, {})},
    )
    await checker.run_update_check(triggered_by="test")
    first = state.load(tmp_path)
    assert first.cve_report_fetched_at
    assert not first.cve_report_error

    _wire(monkeypatch, tmp_path, versions=[INSTALLED], reports={})
    await checker.run_update_check(triggered_by="test")
    second = state.load(tmp_path)
    assert second.cve_report_fetched_at == first.cve_report_fetched_at
    assert "no report for" in (second.cve_report_error or "")
    assert second.cve_report_error_at
    assert (tmp_path / checker.CVE_REPORT_FILENAME).exists()
