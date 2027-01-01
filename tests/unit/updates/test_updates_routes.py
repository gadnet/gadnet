from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.admin.routes import updates as updates_module
from api.admin.voice import operations_status, software_inventory_status
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.knowledge import answer
from api.admin.voice.status_reads import read_status
from api.auth.dependencies import (
    get_current_user_from_request,
    rate_limit_dependency,
    require_admin,
    require_update_admin_proof,
    verify_csrf_token_state_changing,
)
from api.updates import sbom_local, state
from api.updates.models import SbomComponent, UpdatePhase
from api.updates.state import UpdateState


@dataclass
class _FakeUpdateCfg:
    STAGING_DIR: str
    SBOM_PATH: str
    ENABLED: bool = True
    CHANNEL: str = "stable"
    MANIFEST_URL: str = "https://updates.example.invalid/v1/manifest.json"
    SITE_URL: str = ""
    AUTO_SECURITY: bool = True
    AUTO_FEATURE: bool = False
    AUTO_REBOOT: bool = True
    WINDOW_START: str = "03:10"
    WINDOW_END: str = "03:50"
    PUBKEY_PATH: str = "/etc/gadnet-release-keys/release-public-key-slhdsa.pem"
    KEYSET_DIR: str = "/etc/gadnet-release-keys/keys"
    KEYSET_ENABLED: bool = True
    KEYSET_FILENAME: str = "keyset.json"
    KEYSET_MAX_KEYS: int = 4
    KEYSET_ALLOW_RESCUE: bool = True


@dataclass
class _FakeCfg:
    updates: _FakeUpdateCfg


class _FakeUser:
    username = "admin"


def test_manual_rollback_handoff(client, monkeypatch):
    monkeypatch.setattr(
        updates_module.applier, "preflight_rollback", lambda _staging: "1.9.0"
    )
    calls = []
    monkeypatch.setattr(
        updates_module.applier,
        "spawn",
        lambda _staging, **kw: calls.append(kw) or "rollback123",
    )
    response = client.post("/updates/rollback")
    assert response.status_code == 200, response.text
    assert response.json()["correlation_id"] == "rollback123"
    assert calls == [{"track": "rollback"}]


def test_manual_rollback_reports_missing_copy(client, monkeypatch):
    def refuse(_staging):
        raise updates_module.applier.ApplyRefused("No local rollback copy")

    monkeypatch.setattr(updates_module.applier, "preflight_rollback", refuse)
    response = client.post("/updates/rollback")
    assert response.status_code == 400
    assert "No local rollback copy" in response.text


@pytest.mark.parametrize("path", ["/updates/apply", "/updates/rollback"])
def test_updates_apply_and_rollback_require_fresh_proof(path: str) -> None:
    from unittest.mock import AsyncMock, patch

    app = FastAPI()
    app.include_router(updates_module.updates_router)
    app.dependency_overrides[require_admin] = lambda: _FakeUser()
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
    app.dependency_overrides[rate_limit_dependency] = lambda: True
    with patch("api.auth.fresh_proof.has_fresh_proof", AsyncMock(return_value=False)):
        resp = TestClient(app).post(path)
    assert resp.status_code == 401
    assert resp.json()["detail"]["step_up_required"] is True


@pytest.fixture
def client(tmp_path: Path, monkeypatch) -> TestClient:
    sbom = tmp_path / "components.json"
    sbom.write_text(
        json.dumps(
            {
                "version": "2.0.0",
                "generated": "2026-08-30T00:00:00Z",
                "components": [
                    {
                        "purl": "pkg:pypi/fastapi@0.137.1",
                        "name": "fastapi",
                        "version": "0.137.1",
                        "type": "library",
                        "surface": "python",
                    },
                    {
                        "purl": "pkg:golang/github.com/rclone/rclone",
                        "name": "rclone",
                        "version": None,
                        "type": "library",
                        "surface": "alpine",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    cfg = _FakeCfg(
        updates=_FakeUpdateCfg(STAGING_DIR=str(tmp_path), SBOM_PATH=str(sbom))
    )
    monkeypatch.setattr(updates_module, "get_config", lambda: cfg)
    monkeypatch.setattr(updates_module, "BACKEND_VERSION", "2.0.0")
    monkeypatch.setattr(updates_module, "load_known_vulnerabilities", lambda: ())

    app = FastAPI()
    app.include_router(updates_module.updates_router)
    app.dependency_overrides[get_current_user_from_request] = lambda: _FakeUser()
    app.dependency_overrides[require_update_admin_proof] = lambda: _FakeUser()
    app.dependency_overrides[verify_csrf_token_state_changing] = lambda: True
    app.dependency_overrides[rate_limit_dependency] = lambda: True
    return TestClient(app)


def _report(tmp_path: Path) -> None:
    (tmp_path / "cve-report.json").write_text(
        json.dumps(
            {
                "schema": 1,
                "generated": datetime(2026, 8, 30, tzinfo=UTC).isoformat(),
                "version": "2.0.0",
                "vulnerabilities": {
                    "pkg:pypi/fastapi@0.137.1": [
                        {
                            "cve": "CVE-2026-9999",
                            "severity": "High",
                            "fixed_in": "0.137.2",
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )


def test_status_renders_with_no_state_file(client: TestClient) -> None:
    body = client.get("/updates/status").json()

    assert body["enabled"] is True
    assert body["phase"] == UpdatePhase.IDLE.value
    assert body["phase_label"] == "Idle"
    assert body["in_flight"] is False
    assert body["pending"] is None
    assert body["versions"]["backend"]


def test_status_reports_a_pending_release(client: TestClient, tmp_path: Path) -> None:
    state.save(
        tmp_path,
        UpdateState(
            phase=UpdatePhase.PENDING_APPROVAL.value,
            available_version="2.0.1",
            available_kind="security",
            available_summary="Fixes CVE-2026-9999",
            reboot_required=True,
        ),
    )

    body = client.get("/updates/status").json()

    assert body["pending"]["version"] == "2.0.1"
    assert body["pending"]["kind"] == "security"
    assert body["pending"]["reboot_required"] is True
    assert body["pending"]["staged"] is False


def test_status_hides_the_installed_release_until_the_next_check(
    client: TestClient, tmp_path: Path
) -> None:
    version = client.get("/updates/status").json()["versions"]["backend"]
    state.save(
        tmp_path,
        UpdateState(
            phase=UpdatePhase.IDLE.value,
            available_version=version,
            available_summary="Release is available and awaiting approval.",
            target_version=version,
            reboot_required=True,
        ),
    )

    body = client.get("/updates/status").json()

    assert body["pending"] is None
    assert body["target_version"] == version


def test_status_separates_the_last_attempt_from_the_last_success(
    client: TestClient, tmp_path: Path
) -> None:
    state.save(
        tmp_path,
        UpdateState(
            last_check_at="2026-09-02T03:00:00+00:00",
            last_check_error="connect timeout to updates.example",
            last_success_at="2026-08-28T03:00:00+00:00",
        ),
    )

    body = client.get("/updates/status").json()

    assert body["last_check_at"] == "2026-09-02T03:00:00+00:00"
    assert body["last_check_error"] == "connect timeout to updates.example"
    assert body["last_success_at"] == "2026-08-28T03:00:00+00:00"


def test_status_reports_no_success_on_a_device_that_never_checked(
    client: TestClient,
) -> None:
    body = client.get("/updates/status").json()

    assert body["last_check_at"] is None
    assert body["last_success_at"] is None


def test_status_marks_an_in_flight_apply(client: TestClient, tmp_path: Path) -> None:
    state.save(tmp_path, UpdateState(phase=UpdatePhase.PROBING.value))
    body = client.get("/updates/status").json()

    assert body["in_flight"] is True
    assert body["phase_label"] == "Checking the service came back"


def test_status_skips_the_root_rollback_probe_while_in_flight(
    client: TestClient, tmp_path: Path, monkeypatch
) -> None:
    calls: list[int] = []

    def _probe() -> dict:
        calls.append(1)
        return {"available": True, "version": "2.0.0"}

    monkeypatch.setattr(updates_module.applier, "rollback_status", _probe)
    state.save(tmp_path, UpdateState(phase=UpdatePhase.RESTARTING.value))
    body = client.get("/updates/status").json()
    assert calls == []
    assert body["rollback_available"] is False

    state.save(tmp_path, UpdateState(phase=UpdatePhase.IDLE.value))
    body = client.get("/updates/status").json()
    assert calls == [1]
    assert body["rollback_available"] is True
    assert body["rollback_version"] == "2.0.0"


def test_vulnerabilities_separate_findings_from_unmatchable(
    client: TestClient, tmp_path: Path
) -> None:
    _report(tmp_path)

    body = client.get("/updates/vulnerabilities").json()

    assert body["summary"]["total"] == 1
    assert body["summary"]["worst_severity"] == "high"
    assert body["findings"][0]["cve"] == "CVE-2026-9999"
    assert body["findings"][0]["fixed_in"] == "0.137.2"

    assert body["unmatchable"] == ["pkg:golang/github.com/rclone/rclone"]
    assert body["summary"]["unmatchable_components"] == 1
    assert body["summary"]["unique_components"] == 2
    assert body["summary"]["coverage_percent"] == 50
    assert body["unmatchable_reasons"] == {
        "pkg:golang/github.com/rclone/rclone": "no_version"
    }


@pytest.mark.parametrize(
    "source, checked, findings",
    [
        ("missing", 0, None),
        ("wrong_release", 0, None),
        ("stale", 1, 1),
        ("clear", 1, 0),
        ("outside_scope", 0, None),
    ],
)
def test_assistant_and_panel_use_same_installed_assessment(
    client, tmp_path, monkeypatch, source, checked, findings
):
    monkeypatch.setattr(operations_status, "get_config", updates_module.get_config)
    monkeypatch.setattr(operations_status, "BACKEND_VERSION", "2.0.0")
    history = []

    def observe(inventory, staging, *, retain_history=True):
        assert Path(staging) == tmp_path
        history.append(retain_history)
        return inventory

    monkeypatch.setattr(updates_module.runtime_sbom, "observe", observe)
    if source != "missing":
        _report(tmp_path)
        path = tmp_path / "cve-report.json"
        report = json.loads(path.read_text())
        if source == "wrong_release":
            report["version"] = "2.0.1"
        if source == "stale":
            report["generated"] = "2001-01-01T00:00:00+00:00"
        if source in {"clear", "outside_scope"}:
            report["generated"] = datetime.now(UTC).isoformat()
            report["vulnerabilities"] = {}
        if source == "outside_scope":
            report["scanned_purls"] = []
        path.write_text(json.dumps(report))
    state.save(tmp_path, UpdateState(cve_report_error="private release endpoint"))

    assert answer("Czy router ma znane podatności?", "pl") is None
    panel = client.get("/updates/vulnerabilities")
    assert panel.status_code == 200
    summary = panel.json()["summary"]
    result = asyncio.run(read_status("get_vulnerability_status", "en"))
    assert history == [True, False]
    assert result.success is (checked > 0)
    assert (
        result.details["checked_components"] == summary["matched_components"] == checked
    )
    assert result.details["unchecked_components"] == summary["unmatchable_components"]
    assert result.details["actionable_findings"] == findings
    assert result.details["report_stale"] is (
        None if source in {"missing", "wrong_release"} else source == "stale"
    )
    assert result.details["report_fetch_failed"] is True
    assert "private" not in result.model_dump_json()
    assert ("Actionable findings" in result.message) is bool(checked)


def test_inventory_reports_running_kernel_drift_without_rewriting_sbom(
    client, tmp_path, monkeypatch
):
    import platform

    path = tmp_path / "components.json"
    doc = json.loads(path.read_text())
    doc["components"].append(
        {
            "purl": "pkg:apk/alpine/linux-rpi@6.18.52-r0",
            "name": "linux-rpi",
            "version": "6.18.52-r0",
            "surface": "alpine",
        }
    )
    path.write_text(json.dumps(doc))
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(platform, "release", lambda: "6.18.58-0-rpi")
    body = client.get("/updates/sbom/summary").json()
    assert body["kernel_inventory_matches"] is False
    assert body["inventory_kernel"] == "6.18.52-r0"
    assert body["runtime_kernel"] == "6.18.58-0-rpi"
    assert body["unique_components"] == 3
    assert json.loads(path.read_text()) == doc


def test_installed_inventory_and_coverage_exclude_build_only_tools(client, tmp_path):
    path = tmp_path / "components.json"
    doc = json.loads(path.read_text())
    doc["components"].append(
        {
            "name": "unshipped-build-tool",
            "version": "1.0",
            "purl": "pkg:npm/unshipped-build-tool@1.0",
            "surface": "pwa",
        }
    )
    path.write_text(json.dumps(doc))
    _report(tmp_path)
    summary = client.get("/updates/sbom/summary").json()
    assert summary["total"] == 2
    assert summary["excluded_build_components"] == 1
    components = client.get("/updates/sbom/components").json()
    assert all(c["surface"] != "pwa" for c in components["components"])
    vulnerabilities = client.get("/updates/vulnerabilities").json()
    assert vulnerabilities["summary"]["unique_components"] == 2
    assert "pkg:npm/unshipped-build-tool@1.0" not in vulnerabilities["unmatchable"]
    assert json.loads(path.read_text()) == doc


def test_a_report_for_another_version_is_not_evidence(
    client: TestClient, tmp_path: Path, monkeypatch
) -> None:
    _report(tmp_path)
    monkeypatch.setattr(updates_module, "BACKEND_VERSION", "2.0.1")

    body = client.get("/updates/vulnerabilities").json()

    assert body["summary"]["report_version"] is None
    assert body["findings"] == []
    assert len(body["unmatchable"]) == 2


def test_no_report_means_everything_unknown_not_clean(client: TestClient) -> None:
    body = client.get("/updates/vulnerabilities").json()

    assert body["summary"]["total"] == 0
    assert body["summary"]["matched_components"] == 0
    assert len(body["unmatchable"]) == 2


def test_accepted_vulnerabilities_come_from_the_image_without_a_report(
    client: TestClient, tmp_path: Path, monkeypatch
) -> None:
    from api.updates.known_vulnerabilities import load_known_vulnerabilities

    manifest = tmp_path / "known-vulnerabilities.json"
    manifest.write_text(
        json.dumps(
            {
                "items": [
                    {
                        "component": "bind-tools",
                        "version": "9.20.27-r0",
                        "severity": "high",
                        "cves": ["CVE-2026-19666", "CVE-2026-19667"],
                        "reasons": ["only dig, against 127.0.0.1"],
                    },
                    {
                        "component": "zlib",
                        "version": "1",
                        "severity": "medium",
                        "cves": ["CVE-X"],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        updates_module,
        "load_known_vulnerabilities",
        lambda: load_known_vulnerabilities(str(manifest)),
    )

    body = client.get("/updates/vulnerabilities").json()

    assert body["summary"]["total"] == 0
    assert body["accepted"] == [
        {
            "component": "bind-tools",
            "version": "9.20.27-r0",
            "severity": "high",
            "cves": ["CVE-2026-19666", "CVE-2026-19667"],
            "reasons": ["only dig, against 127.0.0.1"],
            "assessments": {},
        }
    ]


@pytest.mark.parametrize(
    ("review_by", "assessment"),
    [("2999-01-01", "not_affected"), ("2000-01-01", "waiver_expired")],
)
def test_accepted_assessment_uses_report_for_exact_package_version(
    client: TestClient, tmp_path: Path, monkeypatch, review_by, assessment
) -> None:
    from api.updates.known_vulnerabilities import KnownVulnerability

    cve = "CVE-2026-9999"
    monkeypatch.setattr(
        updates_module,
        "load_known_vulnerabilities",
        lambda: tuple(
            KnownVulnerability("fastapi", version, "high", (cve,), ())
            for version in ("0.137.1", "0.137.0")
        ),
    )
    _report(tmp_path)
    report_path = tmp_path / "cve-report.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    finding = report["vulnerabilities"]["pkg:pypi/fastapi@0.137.1"][0]
    finding.update(status="not_affected", review_by=review_by)
    report_path.write_text(json.dumps(report), encoding="utf-8")

    rows = client.get("/updates/vulnerabilities").json()["accepted"]
    assert rows[0]["assessments"] == {cve: assessment}
    assert rows[1]["assessments"] == {}


def test_nothing_accepted_is_an_empty_list(client: TestClient) -> None:
    assert client.get("/updates/vulnerabilities").json()["accepted"] == []


def test_sbom_summary_counts_per_surface(client: TestClient) -> None:
    body = client.get("/updates/sbom/summary").json()

    assert body["total"] == 2
    assert body["by_surface"]["python"] == 1
    assert body["by_surface"]["alpine"] == 1
    assert body["unmatchable"] == 1


def test_sbom_summary_links_the_public_release_page(client: TestClient) -> None:
    body = client.get("/updates/sbom/summary").json()

    assert body["release_url"] == (
        "https://updates.example.invalid/releases/stable/2.0.0"
    )


@pytest.mark.parametrize(
    "question, operation, target",
    [
        ("Czy mam zainstalowany curl?", "get_installed_software", "curl"),
        ("Jaka jest wersja pakietu openssl?", "get_installed_software", "openssl"),
        (
            "Is @example/lib installed on the router?",
            "get_installed_software",
            "@example/lib",
        ),
        ("Which version of openssl is installed?", "get_installed_software", "openssl"),
        ("How many packages are installed?", "get_installed_software", None),
        ("Which version of GADNET is installed?", "get_update_status", None),
        ("Is FRR installed?", "get_frr_status", None),
    ],
)
def test_installed_software_intents(question, operation, target):
    command = quick_plan_request(question, "admin")
    assert (command.operation, command.target) == (operation, target)


def test_assistant_shares_installed_inventory_and_explicit_evidence(
    client, monkeypatch
):
    monkeypatch.setattr(
        software_inventory_status, "get_config", updates_module.get_config
    )
    history = []
    observed = SbomComponent(
        purl="pkg:apk/alpine/shared@1.2.3",
        name="shared",
        version="1.2.3",
        surface="alpine",
        inventory_status="observed",
        locations=["/private/on-router/path"],
    )
    recorded = SbomComponent(
        purl="pkg:pypi/shared@2.0.0",
        name="shared",
        version="2.0.0",
        surface="python",
    )
    tools = SbomComponent(
        purl="pkg:npm/build-only@3.0.0",
        name="build-only",
        version="3.0.0",
        surface="pwa",
    )
    unresolved = SbomComponent(purl="pkg:generic/legacy", name="legacy")
    inventory = sbom_local.LocalInventory(
        (observed, recorded, tools, unresolved),
        None,
        None,
        "private source",
        observation_error="private error",
    )

    def observe(*_args, retain_history=True):
        history.append(retain_history)
        return inventory

    monkeypatch.setattr(updates_module.runtime_sbom, "observe_running_release", observe)
    panel = client.get("/updates/sbom/summary")
    assert panel.status_code == 200
    result = asyncio.run(read_status("get_installed_software", "pl"))
    assert result.success
    assert result.details["components"] == panel.json()["unique_components"] == 3
    assert result.details["observed_components"] == 1
    named = asyncio.run(read_status("get_installed_software", "en", target="shared"))
    assert named.success and named.details["observed"] is True
    assert named.details["versions"] == [
        {"ecosystem": "apk", "version": "1.2.3", "evidence": "observed"},
        {"ecosystem": "pypi", "version": "2.0.0", "evidence": "recorded"},
    ]
    assert named.details["observation_incomplete"]
    assert "private" not in named.model_dump_json()
    absent = asyncio.run(
        read_status("get_installed_software", "pl", target="build-only")
    )
    assert not absent.success and absent.details["observed"] is None
    legacy = asyncio.run(read_status("get_installed_software", "en", target="legacy"))
    assert legacy.success and legacy.details["versions"][0]["version"] is None
    assert legacy.details["observed"] is None
    assert history == [True, False, False, False, False]


def test_sbom_components_lists_the_whole_local_inventory(client: TestClient) -> None:
    body = client.get("/updates/sbom/components").json()

    assert body["total"] == 2
    assert body["version"] == "2.0.0"
    assert body["generated"] == "2026-08-30T00:00:00Z"
    by_name = {c["name"]: c for c in body["components"]}
    assert by_name["fastapi"] == {
        "name": "fastapi",
        "version": "0.137.1",
        "purl": "pkg:pypi/fastapi@0.137.1",
        "surface": "python",
        "type": "library",
        "resolvable": True,
    }
    assert by_name["rclone"]["resolvable"] is False


def test_sbom_components_are_grouped_by_surface_then_name(client: TestClient) -> None:
    body = client.get("/updates/sbom/components").json()
    keys = [(c["surface"], c["name"].lower()) for c in body["components"]]
    assert keys == sorted(keys)


def test_sbom_components_survive_a_missing_inventory(
    client: TestClient, tmp_path: Path
) -> None:
    (tmp_path / "components.json").unlink()
    body = client.get("/updates/sbom/components").json()
    assert body["total"] == 0
    assert body["components"] == []


def test_compare_is_unavailable_with_nothing_on_offer(client: TestClient) -> None:
    body = client.get("/updates/compare").json()
    assert body["available"] is False
    assert body["vulnerabilities"]["comparable"] is False
    assert body["components"]["comparable"] is False


def test_compare_shows_what_the_offered_release_changes(
    client: TestClient, tmp_path: Path
) -> None:
    from api.updates import candidate
    from api.updates.models import CveReport, ReleaseInventory

    _report(tmp_path)
    state.save(tmp_path, UpdateState(available_version="2.0.1"))
    candidate.store(
        tmp_path,
        version="2.0.1",
        fetched_at="2026-09-22T10:00:00+00:00",
        inventory=ReleaseInventory.model_validate(
            {
                "version": "2.0.1",
                "components": [
                    {
                        "purl": "pkg:pypi/fastapi@0.137.2",
                        "name": "fastapi",
                        "version": "0.137.2",
                        "surface": "python",
                    },
                    {
                        "purl": "pkg:pypi/httpx@0.28.1",
                        "name": "httpx",
                        "version": "0.28.1",
                        "surface": "python",
                    },
                ],
            }
        ),
        report=CveReport.model_validate(
            {
                "schema": 1,
                "generated": "2026-09-22T00:00:00+00:00",
                "version": "2.0.1",
                "vulnerabilities": {},
            }
        ),
    )

    body = client.get("/updates/compare").json()

    assert body["available"] is True
    assert body["candidate_version"] == "2.0.1"
    vulns = body["vulnerabilities"]
    assert vulns["scope"] == "update"
    assert vulns["fixed"] == []
    assert [v["cve"] for v in vulns["system_fixed"]] == ["CVE-2026-9999"]
    assert vulns["system_fixed"][0]["surfaces"] == ["python"]
    assert vulns["introduced"] == []
    changed = body["components"]["changed"]
    assert [(c["name"], c["old_version"], c["new_version"]) for c in changed] == [
        ("fastapi", "0.137.1", "0.137.2")
    ]
    assert [c["name"] for c in body["components"]["added"]] == ["httpx"]
    assert [c["name"] for c in body["components"]["removed"]] == ["rclone"]
    spoken = asyncio.run(read_status("get_update_comparison", "pl"))
    assert spoken.details["components"] == {
        "added": 1,
        "removed": 1,
        "changed": 1,
        "examples": [{"name": "fastapi", "from": "0.137.1", "to": "0.137.2"}],
    }
    assert spoken.details["vulnerabilities"]["fixed"] == 0
    assert spoken.details["vulnerabilities"]["system_fixed"] == 1
    assert "2026-09-22" in spoken.message and "fastapi" in spoken.message


def test_compare_ignores_evidence_for_a_withdrawn_offer(
    client: TestClient, tmp_path: Path
) -> None:
    from api.updates import candidate

    state.save(tmp_path, UpdateState(available_version="2.0.2"))
    candidate.store(
        tmp_path, version="2.0.1", fetched_at="x", inventory=None, report=None
    )
    body = client.get("/updates/compare").json()
    assert body["available"] is False
    assert body["candidate_version"] == "2.0.2"
    spoken = asyncio.run(read_status("get_update_comparison", "en"))
    assert spoken.details["offered_version"] == "2.0.2"
    assert "2.0.1" not in spoken.message and "unavailable" in spoken.message


def test_compare_names_what_could_not_be_fetched(
    client: TestClient, tmp_path: Path
) -> None:
    from api.updates import candidate

    state.save(tmp_path, UpdateState(available_version="2.0.1"))
    candidate.store(
        tmp_path,
        version="2.0.1",
        fetched_at="x",
        inventory=None,
        report=None,
        sbom_error="HTTP 404",
        cve_error="signature verification failed",
    )
    body = client.get("/updates/compare").json()
    assert body["available"] is True
    assert body["sbom_error"] == "HTTP 404"
    assert body["cve_error"] == "signature verification failed"
    assert body["components"]["comparable"] is False
    assert body["vulnerabilities"]["comparable"] is False
    spoken = asyncio.run(read_status("get_update_comparison", "en"))
    assert spoken.details["components"] is None
    assert spoken.details["vulnerabilities"] is None
    assert "signature verification failed" not in spoken.model_dump_json()


def test_compare_rechecks_the_offer_after_reading_the_installed_inventory(
    client, tmp_path, monkeypatch
):
    from api.updates import candidate

    state.save(tmp_path, UpdateState(available_version="2.0.1"))
    candidate.store(
        tmp_path, version="2.0.1", fetched_at="x", inventory=None, report=None
    )

    async def observe(*, retain_history):
        assert not retain_history
        state.save(tmp_path, UpdateState(available_version="2.0.2"))
        return sbom_local.LocalInventory((), None, None, "")

    monkeypatch.setattr(updates_module, "_observed_inventory", observe)
    spoken = asyncio.run(read_status("get_update_comparison", "en"))
    assert spoken.details["offered_version"] == "2.0.2"
    assert "unavailable" in spoken.message and "2.0.1" not in spoken.message


@pytest.mark.parametrize(
    "question", ["Co zmieni aktualizacja?", "What changes in the offered release?"]
)
def test_comparison_questions_choose_the_saved_read(question):
    assert quick_plan_request(question, "admin").operation == "get_update_comparison"


def _detail_message(response) -> str:
    detail = response.json()["detail"]
    if isinstance(detail, dict):
        return str(detail.get("message", ""))
    return str(detail)


def test_apply_refuses_with_a_readable_reason(client: TestClient) -> None:
    response = client.post("/updates/apply")

    assert response.status_code == 400
    assert "staged" in _detail_message(response).lower()


def test_apply_refuses_while_an_update_is_in_flight(
    client: TestClient, tmp_path: Path
) -> None:
    state.save(
        tmp_path,
        UpdateState(phase=UpdatePhase.RESTARTING.value, target_version="2.0.1"),
    )
    response = client.post("/updates/apply")

    assert response.status_code == 400
    assert "already in progress" in _detail_message(response)


def test_apply_reports_a_held_lock_without_starting_the_progress_view(
    client: TestClient, tmp_path: Path, monkeypatch
) -> None:
    fcntl = pytest.importorskip("fcntl")
    applier = updates_module.applier
    lock_path = tmp_path / "update.lock"
    monkeypatch.setattr(applier, "APPLY_LOCK_PATH", str(lock_path))
    state.save(
        tmp_path,
        UpdateState(phase=UpdatePhase.PENDING_APPROVAL.value, target_version="2.0.1"),
    )
    bundle = applier.bundle_path(tmp_path, "2.0.1")
    bundle.parent.mkdir(parents=True, exist_ok=True)
    bundle.write_bytes(b"bundle")
    applier.mark_verified(tmp_path, "2.0.1", hashlib.sha256(b"bundle").hexdigest())
    with lock_path.open("wb") as holder:
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        response = client.post("/updates/apply")
    assert response.status_code == 400
    assert "installation has not started" in _detail_message(response)
    assert state.load(tmp_path).phase == UpdatePhase.PENDING_APPROVAL.value


def test_status_reports_the_package_track_on_its_own(
    client: TestClient, tmp_path: Path
) -> None:
    state.save(
        tmp_path,
        UpdateState(
            apk_last_run_at=datetime.now(UTC).isoformat(),
            apk_last_result="rolled_back",
            apk_last_error="upgrade of openssl failed the health gate",
            apk_changed="openssl libcrypto3",
        ),
    )
    body = client.get("/updates/status").json()

    assert body["last_error"] is None
    assert body["needs_attention"] is False
    packages = body["packages"]
    assert packages["last_result"] == "rolled_back"
    assert packages["changed"] == ["openssl", "libcrypto3"]
    assert packages["needs_attention"] is True


def test_installed_reboot_flag_comes_from_the_package_track(
    client: TestClient, tmp_path: Path, monkeypatch
) -> None:
    import psutil

    state.save(tmp_path, UpdateState(available_version="2.0.1", reboot_required=True))
    body = client.get("/updates/status").json()
    assert body["reboot_required"] is False
    assert body["pending"]["reboot_required"] is True

    ran = datetime.now(UTC)
    state.save(
        tmp_path,
        UpdateState(apk_reboot_required=True, apk_last_run_at=ran.isoformat()),
    )
    monkeypatch.setattr(psutil, "boot_time", lambda: ran.timestamp() - 3600)
    assert client.get("/updates/status").json()["reboot_required"] is True

    monkeypatch.setattr(psutil, "boot_time", lambda: ran.timestamp() + 60)
    assert client.get("/updates/status").json()["reboot_required"] is False


def test_apply_clears_the_previous_attempts_error(
    client: TestClient, tmp_path: Path, monkeypatch
) -> None:
    state.save(
        tmp_path,
        UpdateState(
            phase=UpdatePhase.PENDING_APPROVAL.value,
            target_version="2.0.1",
            last_error="bundle signature did not verify",
        ),
    )
    monkeypatch.setattr(updates_module.applier, "preflight", lambda _s: "2.0.1")
    monkeypatch.setattr(updates_module.applier, "spawn", lambda *_a, **_k: "corr")

    async def _noop(*_a, **_k) -> None:
        return None

    from api.updates import checker

    monkeypatch.setattr(checker, "broadcast_state_changed", _noop)
    monkeypatch.setattr(updates_module.audit_logger, "log_security_event", _noop)

    response = client.post("/updates/apply")

    assert response.status_code == 200, response.text
    saved = state.load(tmp_path)
    assert saved.phase == UpdatePhase.SCHEDULED.value
    assert not saved.last_error


def test_check_is_refused_when_updates_are_disabled(
    client: TestClient, monkeypatch
) -> None:
    cfg = updates_module.get_config()
    monkeypatch.setattr(cfg.updates, "ENABLED", False)

    response = client.post("/updates/check")

    assert response.status_code == 400


def _offer(tmp_path: Path, *, requires_offline: bool, vulnerabilities: dict) -> None:
    from api.updates import candidate
    from api.updates.models import CveReport, ReleaseInventory

    state.save(
        tmp_path,
        UpdateState(
            available_version="2.0.1", requires_offline_update=requires_offline
        ),
    )
    candidate.store(
        tmp_path,
        version="2.0.1",
        fetched_at="2026-09-22T10:00:00+00:00",
        inventory=ReleaseInventory.model_validate(
            {
                "version": "2.0.1",
                "components": [
                    {
                        "purl": "pkg:pypi/fastapi@0.137.2",
                        "name": "fastapi",
                        "version": "0.137.2",
                        "surface": "python",
                    }
                ],
            }
        ),
        report=CveReport.model_validate(
            {
                "schema": 1,
                "generated": "2026-09-22T00:00:00+00:00",
                "version": "2.0.1",
                "vulnerabilities": vulnerabilities,
            }
        ),
    )


def test_a_reflash_offer_owns_the_whole_delta(
    client: TestClient, tmp_path: Path
) -> None:
    _report(tmp_path)
    _offer(tmp_path, requires_offline=True, vulnerabilities={})

    vulns = client.get("/updates/compare").json()["vulnerabilities"]

    assert vulns["scope"] == "full_image"
    assert [v["cve"] for v in vulns["fixed"]] == ["CVE-2026-9999"]
    assert vulns["system_fixed"] == []


def test_a_waiver_is_a_reclassification_not_a_fix(
    client: TestClient, tmp_path: Path
) -> None:
    _report(tmp_path)
    _offer(
        tmp_path,
        requires_offline=True,
        vulnerabilities={
            "pkg:pypi/fastapi@0.137.2": [
                {
                    "cve": "CVE-2026-9999",
                    "severity": "high",
                    "status": "not_affected",
                    "justification": "vulnerable path not reachable",
                    "review_by": "2999-01-01",
                }
            ]
        },
    )

    vulns = client.get("/updates/compare").json()["vulnerabilities"]

    assert vulns["fixed"] == []
    assert vulns["introduced"] == []
    [row] = vulns["reclassified"]
    assert row["cve"] == "CVE-2026-9999"
    assert (row["previous_status"], row["status"]) == ("affected", "not_affected")


def test_vulnerabilities_date_the_report_and_flag_it_stale(
    client: TestClient, tmp_path: Path
) -> None:
    _report(tmp_path)

    body = client.get("/updates/vulnerabilities").json()

    assert body["report_generated"].startswith("2026-08-30")
    assert body["report_max_age_days"] == 14
    assert body["report_age_days"] > 14
    assert body["report_stale"] is True


def test_a_fresh_report_is_not_stale_and_a_failed_fetch_is_named(
    client: TestClient, tmp_path: Path
) -> None:
    (tmp_path / "cve-report.json").write_text(
        json.dumps(
            {
                "schema": 1,
                "generated": datetime.now(UTC).isoformat(),
                "version": "2.0.0",
                "vulnerabilities": {},
            }
        ),
        encoding="utf-8",
    )
    state.save(
        tmp_path,
        UpdateState(
            cve_report_fetched_at="2026-09-20T00:00:00+00:00",
            cve_report_error="HTTP 503 from updates.example.invalid",
            cve_report_error_at="2026-09-24T03:00:00+00:00",
        ),
    )

    body = client.get("/updates/vulnerabilities").json()

    assert body["report_stale"] is False
    assert body["report_age_days"] == 0
    assert body["report_fetched_at"] == "2026-09-20T00:00:00+00:00"
    assert body["report_error"] == "HTTP 503 from updates.example.invalid"
    assert body["report_error_at"] == "2026-09-24T03:00:00+00:00"


def test_report_max_age_comes_from_system_conf(
    client: TestClient, tmp_path: Path, monkeypatch
) -> None:
    import api.core.config as core_config

    real = core_config._get_system_value

    def fake(key, default=None):
        if key == "UPDATE_CVE_REPORT_MAX_AGE_DAYS":
            return "3650"
        return real(key, default)

    monkeypatch.setattr(core_config, "_get_system_value", fake)
    _report(tmp_path)

    body = client.get("/updates/vulnerabilities").json()

    assert body["report_max_age_days"] == 3650
    assert body["report_stale"] is False


def test_suppressed_findings_are_counted_not_hidden(
    client: TestClient, tmp_path: Path
) -> None:
    (tmp_path / "cve-report.json").write_text(
        json.dumps(
            {
                "schema": 1,
                "generated": datetime.now(UTC).isoformat(),
                "version": "2.0.0",
                "vulnerabilities": {
                    "pkg:pypi/fastapi@0.137.1": [
                        {"cve": "CVE-A", "severity": "low"},
                        {
                            "cve": "CVE-B",
                            "severity": "critical",
                            "status": "not_affected",
                            "review_by": "2999-01-01",
                        },
                    ]
                },
            }
        ),
        encoding="utf-8",
    )

    body = client.get("/updates/vulnerabilities").json()

    assert body["summary"]["worst_severity"] == "low"
    assert body["summary"]["suppressed_total"] == 1
    assert body["summary"]["suppressed_worst_severity"] == "critical"
    assert [f["cve"] for f in body["suppressed"]] == ["CVE-B"]


@pytest.mark.parametrize(
    ("result", "attention"),
    [
        ("upgrade_failed", True),
        ("some_future_failure", True),
        ("no_updates", False),
        ("ok", False),
        ("offline", False),
    ],
)
def test_an_unknown_package_result_is_a_failure_not_no_updates(
    client: TestClient, tmp_path: Path, result: str, attention: bool
) -> None:
    state.save(
        tmp_path,
        UpdateState(
            apk_last_run_at=datetime.now(UTC).isoformat(), apk_last_result=result
        ),
    )
    packages = client.get("/updates/status").json()["packages"]
    assert packages["last_result"] == result
    assert packages["needs_attention"] is attention


def test_stale_processes_ride_with_a_pending_reboot(
    client: TestClient, tmp_path: Path, monkeypatch
) -> None:
    import psutil

    ran = datetime.now(UTC)
    state.save(
        tmp_path,
        UpdateState(
            apk_last_run_at=ran.isoformat(),
            apk_last_result="ok",
            apk_reboot_required=True,
            apk_stale_processes="unbound hostapd",
        ),
    )
    assert state.load(tmp_path).apk_stale_processes == "unbound hostapd"

    monkeypatch.setattr(psutil, "boot_time", lambda: ran.timestamp() - 3600)
    body = client.get("/updates/status").json()
    assert body["reboot_required"] is True
    assert body["packages"]["stale_processes"] == ["unbound", "hostapd"]

    monkeypatch.setattr(psutil, "boot_time", lambda: ran.timestamp() + 60)
    assert client.get("/updates/status").json()["packages"]["stale_processes"] == []
