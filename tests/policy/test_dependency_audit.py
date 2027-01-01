import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from scripts import dependency_audit as audit


def response(vulns=None, version="12.3.0"):
    return json.dumps(
        {"dependencies": [{"name": "Pillow", "version": version, "vulns": vulns or []}]}
    )


def test_all_advisories_are_counted_without_inventing_severity():
    vulnerabilities = [
        {"id": f"CVE-test-{n}", "fix_versions": ["13.0.0"]} for n in range(9)
    ]
    result = audit.parse_scan(response(vulnerabilities), 1, {"pillow": "12.3.0"})
    assert result["status"] == "vulnerable"
    assert result["advisory_count"] == 9
    assert result["severity_unknown"] == 9


@pytest.mark.parametrize(
    "payload,code",
    [("", 2), ("", 1), ("not json", 0), ("{}", 0), (response(), 1), (response(), 3)],
)
def test_scanner_error_or_inconsistent_report_never_clears_publication(payload, code):
    with pytest.raises(ValueError):
        audit.parse_scan(payload, code, {"pillow": "12.3.0"})


def test_resolved_newer_dependency_cannot_substitute_for_the_shipped_version():
    with pytest.raises(ValueError, match="inventory differs"):
        audit.parse_scan(response(version="13.0.0"), 0, {"pillow": "12.3.0"})


def test_empty_inventory_is_not_a_clean_scan():
    with pytest.raises(ValueError, match="inventory differs"):
        audit.parse_scan('{"dependencies": []}', 0, {"pillow": "12.3.0"})


def test_lock_parser_includes_extras_and_target_markers(tmp_path):
    lock = tmp_path / "requirements.lock"
    lock.write_text(
        'redis[hiredis]==8.0.0 \\\n  --hash=sha256:abc\nuvloop==0.22.1 ; python_version >= "3.14"\n'
    )
    assert audit.read_pins(lock) == {"redis": "8.0.0", "uvloop": "0.22.1"}


def test_unpinned_or_conflicting_lock_cannot_be_audited_as_clean(tmp_path):
    lock = tmp_path / "requirements.lock"
    lock.write_text("certifi>=2026.10.19\n")
    assert audit.audit_lock(lock)["status"] == "error"
    lock.write_text("certifi==2026.7.22\ncertifi==2026.10.19\n")
    assert audit.audit_lock(lock)["status"] == "error"


def test_target_pins_are_audited_without_host_resolution_or_install(tmp_path):
    lock = tmp_path / "requirements.lock"
    lock.write_text('Pillow==12.3.0 ; python_version >= "3.14"\n')

    def scanner(command, **kwargs):
        exact = Path(command[command.index("-r") + 1]).read_text()
        assert exact == "pillow==12.3.0\n"
        assert "--no-deps" in command and "--disable-pip" in command
        return subprocess.CompletedProcess(command, 0, response(), "")

    with patch.object(audit.subprocess, "run", side_effect=scanner):
        assert audit.audit_lock(lock)["status"] == "clean"


def test_timeout_is_unknown_and_the_cli_exits_nonzero(tmp_path):
    for relative in audit.DEFAULT_LOCKS:
        lock = tmp_path / relative
        lock.parent.mkdir(parents=True, exist_ok=True)
        lock.write_text("pillow==12.3.0\n")
    report = tmp_path / "report.json"
    with patch.object(
        audit.subprocess, "run", side_effect=subprocess.TimeoutExpired("scan", 180)
    ):
        assert (
            audit.main(["--project-root", str(tmp_path), "--report", str(report)]) == 2
        )
    saved = json.loads(report.read_text())
    assert saved["status"] == "error"
    assert len(saved["scans"]) == 2


def test_main_audits_relay_even_when_router_is_clean(tmp_path):
    def scan(path):
        return {
            "lock": str(path),
            "status": "vulnerable" if "relay" in str(path) else "clean",
            "packages_checked": 1,
            "advisory_count": int("relay" in str(path)),
            "severity_unknown": 0,
            "findings": [],
        }

    with patch.object(audit, "audit_lock", side_effect=scan):
        assert audit.main(["--project-root", str(tmp_path)]) == 1


@pytest.mark.parametrize("scan_exit", [1, 2])
def test_final_publication_gate_refuses_advisories_and_unavailable_scan(
    tmp_path, scan_exit
):
    root = Path(__file__).resolve().parents[2]
    command = f"""
source "{root.as_posix()}/image/build-lib/security-scan.sh"
source "{root.as_posix()}/image/build-lib/cve-autoheal.sh"
export PATH="{Path(sys.executable).parent.as_posix()}:$PATH"
scan_python_cves() {{ return {scan_exit}; }}
export GADNET_RELEASE_BUILD=1
ALPINE_SECURITY_SCAN_STATUS=clean
CVE_PUBLICATION_VERDICT=fit
if dependency_publication_gate; then exit 99; fi
test "$CVE_PUBLICATION_VERDICT" = unfit:dependency-audit
"""
    result = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr + result.stdout


def test_alpine_command_failure_is_unknown_not_no_pending_updates(tmp_path):
    root = Path(__file__).resolve().parents[2]
    command = f"""
source "{root.as_posix()}/image/build-lib/security-scan.sh"
log() {{ echo "$*"; }}
info() {{ echo "$*"; }}
warn() {{ echo "$*"; }}
error() {{ echo "$*"; }}
chroot() {{ echo "simulated unavailable apk" >&2; return 1; }}
MOUNT_DIR="{tmp_path.as_posix()}"
CVE_REPORT_DIR="{tmp_path.as_posix()}/reports"
scan_alpine_cves
rc=$?
test "$rc" = 2 && test "$ALPINE_SECURITY_SCAN_STATUS" = error
"""
    result = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr + result.stdout
    assert "latest available" not in result.stdout


def test_a_clean_python_scan_preserves_an_earlier_publication_refusal():
    root = Path(__file__).resolve().parents[2]
    command = f"""
source "{root.as_posix()}/image/build-lib/security-scan.sh"
source "{root.as_posix()}/image/build-lib/cve-autoheal.sh"
export PATH="{Path(sys.executable).parent.as_posix()}:$PATH"
scan_python_cves() {{ return 0; }}
ALPINE_SECURITY_SCAN_STATUS=clean
CVE_PUBLICATION_VERDICT=unfit:refused
dependency_publication_gate
test "$CVE_PUBLICATION_VERDICT" = unfit:refused
"""
    result = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr + result.stdout


def test_service_lock_does_not_retain_older_versions_than_the_main_lock():
    root = Path(__file__).resolve().parents[2]
    if not (root / "services").is_dir():
        pytest.skip("needs services/, absent from the published tree")
    main_pins = audit.read_pins(root / "requirements.lock")
    relay_pins = audit.read_pins(root / "services/browser-relay/requirements.lock")
    assert relay_pins
    assert {name: main_pins[name] for name in relay_pins} == relay_pins


def _finding(**extra):
    base = {
        "package": "pillow",
        "version": "13.0.0",
        "id": "PYSEC-test-1",
        "aliases": ["CVE-2026-137940", "GHSA-rr9w-vmjp-9cg9"],
        "fix_versions": [],
        "severity": "unknown",
    }
    base.update(extra)
    return base


def _waiver(**extra):
    entry = {
        "status": "not_affected",
        "components": ["Pillow"],
        "versions": ["13.0.0"],
        "filed": "2026-12-22",
        "review_by": "2027-01-21",
    }
    entry.update(extra)
    return {"CVE-2026-137940": entry}


def _scan(*findings):
    return {
        "lock": "requirements.lock",
        "status": "vulnerable",
        "packages_checked": 79,
        "advisory_count": len(findings),
        "severity_unknown": len(findings),
        "findings": list(findings),
    }


TODAY = audit.date(2026, 12, 22)


def test_an_exactly_scoped_waiver_clears_only_its_advisory():
    other = _finding(id="CVE-other", aliases=[])
    result = audit.apply_waivers(_scan(_finding(), other), _waiver(), TODAY)
    assert result["status"] == "vulnerable"
    assert [f["id"] for f in result["findings"]] == ["CVE-other"]
    assert result["waived"][0]["waiver"] == "CVE-2026-137940"
    alone = audit.apply_waivers(_scan(_finding()), _waiver(), TODAY)
    assert alone["status"] == "clean" and alone["advisory_count"] == 0


@pytest.mark.parametrize(
    "waiver,finding",
    [
        (_waiver(review_by="2026-12-21"), _finding()),
        (_waiver(review_by="2027-03-01"), _finding()),
        (_waiver(versions=["12.3.0"]), _finding()),
        (_waiver(components=["numpy"]), _finding()),
        (_waiver(status="affected"), _finding()),
        (_waiver(), _finding(aliases=[])),
    ],
)
def test_a_waiver_that_does_not_fit_exactly_waives_nothing(waiver, finding):
    result = audit.apply_waivers(_scan(finding), waiver, TODAY)
    assert result["status"] == "vulnerable" and result.get("waived") == []


def test_scanner_errors_are_never_waived():
    error = {"lock": "requirements.lock", "status": "error", "error": "boom"}
    assert audit.apply_waivers(error, _waiver(), TODAY) == error


def test_the_repository_waiver_file_loads(tmp_path):
    root = Path(__file__).resolve().parents[2]
    waivers = audit.load_waivers(root / audit.DEFAULT_WAIVERS)
    assert "CVE-2026-137940" in waivers
    assert audit.load_waivers(tmp_path / "missing.json") == {}
