from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.updates import checker, state
from api.updates.models import CveReport, Manifest
from api.updates.state import UpdateState

INSTALLED = "2.0.0"


def _cfg(tmp_path: Path, *, max_age_days: int = 90) -> SimpleNamespace:
    return SimpleNamespace(
        updates=SimpleNamespace(
            ENABLED=True,
            STAGING_DIR=str(tmp_path),
            SBOM_PATH=str(tmp_path / "inventory.json"),
            MANIFEST_URL="https://updates.example.invalid/v1/manifest.json",
            PUBKEY_PATH=str(tmp_path / "pub.pem"),
            ALLOW_PRIVATE_MIRROR=False,
            DEVICE_CERT_PATH=str(tmp_path / "cert.pem"),
            DEVICE_KEY_PATH=str(tmp_path / "cert.key"),
            CHANNEL="stable",
            AUTO_SECURITY=False,
            AUTO_FEATURE=False,
            NOTIFY_PUSH=False,
            MANIFEST_MAX_AGE_DAYS=max_age_days,
            KEYSET_DIR=str(tmp_path / "keyset"),
            KEYSET_ENABLED=False,
            KEYSET_FILENAME="keyset.json",
            KEYSET_MAX_KEYS=4,
            KEYSET_ALLOW_RESCUE=False,
        )
    )


def _manifest(generated: datetime, versions: list[str]) -> Manifest:
    return Manifest.model_validate(
        {
            "schema": 1,
            "generated": generated.isoformat(),
            "channel": "stable",
            "releases": [
                {
                    "version": v,
                    "released": "2026-08-30",
                    "kind": "security",
                    "artifact": {
                        "path": f"artifacts/api-{v}.tar.gz",
                        "sha256": "a" * 64,
                        "size": 10,
                    },
                }
                for v in versions
            ],
        }
    )


def _report(generated: datetime, version: str) -> CveReport:
    return CveReport.model_validate(
        {
            "schema": 1,
            "generated": generated.isoformat(),
            "version": version,
            "vulnerabilities": {},
        }
    )


def _install(
    monkeypatch,
    tmp_path: Path,
    *,
    manifest: Manifest,
    report: CveReport | None = None,
    max_age_days: int = 90,
) -> list[tuple[str, str]]:
    audits: list[tuple[str, str]] = []

    class _Client:
        def __init__(self, **kwargs: object) -> None:
            pass

        async def __aenter__(self) -> _Client:
            return self

        async def __aexit__(self, *exc: object) -> None:
            return None

        def set_trust_store(self, store: object) -> None:
            return None

        async def fetch_manifest(self) -> Manifest:
            return manifest

        async def fetch_cve_report(self, version: str) -> CveReport:
            if report is None:
                raise checker.UpdateFetchError("no report in this test")
            return report

        async def fetch_sbom(self, version: str) -> None:
            raise checker.UpdateFetchError("no inventory in this test")

    async def _audit(event_type: str, severity: str, **details: object) -> None:
        audits.append((event_type, severity))

    monkeypatch.setattr(
        checker, "get_config", lambda: _cfg(tmp_path, max_age_days=max_age_days)
    )
    monkeypatch.setattr(checker, "_ensure_device_identity", AsyncMock())
    monkeypatch.setattr(checker, "UpdateClient", _Client)
    monkeypatch.setattr(checker, "_installed_version", lambda: INSTALLED)
    monkeypatch.setattr(checker, "local_requirements_digest", lambda: None)
    monkeypatch.setattr(checker, "_audit", _audit)
    monkeypatch.setattr(checker, "_broadcast", AsyncMock())
    monkeypatch.setattr(checker, "_notify", AsyncMock())
    monkeypatch.setattr(checker, "_stage_bundle", AsyncMock())
    return audits


@pytest.mark.asyncio
async def test_a_fresh_manifest_advances_both_watermarks(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    _install(monkeypatch, tmp_path, manifest=_manifest(now, ["2.0.1", "2.0.3"]))

    await checker.run_update_check(triggered_by="test")

    saved = state.load(tmp_path)
    assert saved.highest_version_seen == "2.0.3"
    assert saved.manifest_generated_seen == now.isoformat()
    assert not saved.last_check_error


@pytest.mark.asyncio
async def test_a_replayed_older_manifest_is_refused(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    state.save(
        tmp_path,
        UpdateState(
            highest_version_seen="2.0.3",
            manifest_generated_seen=now.isoformat(),
        ),
    )
    audits = _install(
        monkeypatch,
        tmp_path,
        manifest=_manifest(now - timedelta(days=10), ["2.0.1", "2.0.3"]),
    )

    summary = await checker.run_update_check(triggered_by="test")

    assert "older than" in summary
    saved = state.load(tmp_path)
    assert "older than" in (saved.last_check_error or "")
    assert ("update_manifest_refused", "high") in audits
    assert saved.manifest_generated_seen == now.isoformat()
    assert saved.highest_version_seen == "2.0.3"


@pytest.mark.asyncio
async def test_a_manifest_older_than_the_max_age_is_refused_on_first_contact(
    tmp_path: Path, monkeypatch
) -> None:
    stale = datetime.now(UTC) - timedelta(days=120)
    _install(monkeypatch, tmp_path, manifest=_manifest(stale, ["2.0.1"]))

    summary = await checker.run_update_check(triggered_by="test")

    assert "90 days old" in summary
    assert state.load(tmp_path).highest_version_seen is None


@pytest.mark.asyncio
async def test_the_max_age_comes_from_the_operator_knob(
    tmp_path: Path, monkeypatch
) -> None:
    stale = datetime.now(UTC) - timedelta(days=120)
    _install(
        monkeypatch,
        tmp_path,
        manifest=_manifest(stale, ["2.0.1"]),
        max_age_days=365,
    )

    summary = await checker.run_update_check(triggered_by="test")

    assert "days old" not in summary
    assert state.load(tmp_path).highest_version_seen == "2.0.1"


@pytest.mark.asyncio
async def test_a_manifest_that_dropped_a_known_release_is_refused(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    state.save(tmp_path, UpdateState(highest_version_seen="2.0.3"))
    _install(monkeypatch, tmp_path, manifest=_manifest(now, ["2.0.1"]))

    summary = await checker.run_update_check(triggered_by="test")

    assert "no release at or above 2.0.3" in summary


@pytest.mark.asyncio
async def test_the_same_highest_release_is_accepted(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    state.save(
        tmp_path,
        UpdateState(
            highest_version_seen="2.0.3",
            manifest_generated_seen=(now - timedelta(days=1)).isoformat(),
        ),
    )
    _install(monkeypatch, tmp_path, manifest=_manifest(now, ["2.0.3"]))

    await checker.run_update_check(triggered_by="test")

    saved = state.load(tmp_path)
    assert not saved.last_check_error
    assert saved.manifest_generated_seen == now.isoformat()


@pytest.mark.asyncio
async def test_a_prerelease_does_not_satisfy_the_watermark_of_its_release(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    state.save(tmp_path, UpdateState(highest_version_seen="2.1.0"))
    _install(monkeypatch, tmp_path, manifest=_manifest(now, ["2.1.0-rc1"]))

    summary = await checker.run_update_check(triggered_by="test")

    assert "no release at or above 2.1.0" in summary


@pytest.mark.asyncio
async def test_a_naive_generated_timestamp_is_read_as_utc(
    tmp_path: Path, monkeypatch
) -> None:
    naive = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=200)
    _install(monkeypatch, tmp_path, manifest=_manifest(naive, ["2.0.1"]))

    summary = await checker.run_update_check(triggered_by="test")

    assert "days old" in summary, "a naive timestamp must not bypass the age check"


@pytest.mark.asyncio
async def test_an_empty_catalogue_leaves_the_version_watermark_unset(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    _install(monkeypatch, tmp_path, manifest=_manifest(now, []))

    await checker.run_update_check(triggered_by="test")

    saved = state.load(tmp_path)
    assert saved.highest_version_seen is None
    assert saved.manifest_generated_seen == now.isoformat()


@pytest.mark.asyncio
async def test_a_cve_report_for_another_version_is_not_stored(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    audits = _install(
        monkeypatch,
        tmp_path,
        manifest=_manifest(now, ["2.0.1"]),
        report=_report(now, "1.9.0"),
    )

    await checker.run_update_check(triggered_by="test")

    assert not (tmp_path / checker.CVE_REPORT_FILENAME).exists()
    assert ("update_cve_report_refused", "medium") in audits
    assert state.load(tmp_path).cve_report_generated_seen is None


@pytest.mark.asyncio
async def test_a_replayed_cve_report_is_not_stored(tmp_path: Path, monkeypatch) -> None:
    now = datetime.now(UTC)
    state.save(
        tmp_path,
        UpdateState(cve_report_generated_seen=now.isoformat()),
    )
    _install(
        monkeypatch,
        tmp_path,
        manifest=_manifest(now, ["2.0.1"]),
        report=_report(now - timedelta(days=300), INSTALLED),
    )

    await checker.run_update_check(triggered_by="test")

    assert not (tmp_path / checker.CVE_REPORT_FILENAME).exists()
    assert state.load(tmp_path).cve_report_generated_seen == now.isoformat()


@pytest.mark.asyncio
async def test_a_matching_fresh_cve_report_is_stored_and_watermarked(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    _install(
        monkeypatch,
        tmp_path,
        manifest=_manifest(now, ["2.0.1"]),
        report=_report(now, INSTALLED),
    )

    await checker.run_update_check(triggered_by="test")

    assert (tmp_path / checker.CVE_REPORT_FILENAME).exists()
    assert state.load(tmp_path).cve_report_generated_seen == now.isoformat()


@pytest.mark.asyncio
@pytest.mark.parametrize("state_writable", [True, False])
async def test_verified_cve_timestamp_survives_a_later_check_failure(
    tmp_path: Path, monkeypatch, state_writable: bool
) -> None:
    now = datetime.now(UTC)
    current = _report(now, INSTALLED)
    _install(monkeypatch, tmp_path, manifest=_manifest(now, ["2.0.1"]), report=current)

    async def unavailable(*args, **kwargs):
        raise checker.UpdateFetchError("Update evidence unavailable")

    with monkeypatch.context() as scoped:
        scoped.setattr(checker, "_refresh_optional_artifacts", unavailable)
        if not state_writable:
            scoped.setattr(state, "save", lambda *_args: False)
        summary = await checker.run_update_check(triggered_by="test")

    assert summary.startswith("Update check failed: Update evidence unavailable")
    assert state.load_cve_report(tmp_path) == current
    saved = state.load(tmp_path)
    assert saved.cve_report_generated_seen == (
        now.isoformat() if state_writable else None
    )

    _install(
        monkeypatch,
        tmp_path,
        manifest=_manifest(now, ["2.0.1"]),
        report=_report(now - timedelta(days=1), INSTALLED),
    )
    await checker.run_update_check(triggered_by="test")

    assert state.load_cve_report(tmp_path) == current
    saved = state.load(tmp_path)
    assert saved.cve_report_generated_seen == now.isoformat()
    assert saved.cve_report_error_kind == "fetch_failed"


@pytest.mark.asyncio
async def test_a_refused_cve_report_does_not_fail_the_whole_check(
    tmp_path: Path, monkeypatch
) -> None:
    now = datetime.now(UTC)
    _install(
        monkeypatch,
        tmp_path,
        manifest=_manifest(now, ["2.0.1"]),
        report=_report(now, "1.0.0"),
    )

    summary = await checker.run_update_check(triggered_by="test")

    assert "2.0.1" in summary
    assert not state.load(tmp_path).last_check_error
