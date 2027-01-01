import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SH = shutil.which("sh")
pytestmark = pytest.mark.skipif(
    os.name != "posix" or SH is None, reason="requires POSIX shell isolation"
)


@pytest.fixture
def gate(tmp_path):
    root = tmp_path / "project"
    scripts = root / "scripts"
    scripts.mkdir(parents=True)
    shutil.copyfile(ROOT / "scripts/ci-gate.sh", scripts / "ci-gate.sh")
    (root / "router/api/static").mkdir(parents=True)
    (root / "router/system/init.d").mkdir(parents=True)
    (root / "services/wp-agent").mkdir(parents=True)
    for name in ("shell-gate.sh", "sbom_scan.sh"):
        (scripts / name).write_text("exit 0\n", encoding="utf-8")
    bins = tmp_path / "bin"
    bins.mkdir()
    for name in ("sh", "bash", "find", "xargs", "dirname"):
        executable = shutil.which(name)
        assert executable, name
        (bins / name).symlink_to(executable)
    for name in ("python", "node", "git", "pip-audit", "jq", "grype", "go", "gofmt"):
        stub = bins / name
        stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub.chmod(0o755)

    def run(*, missing=(), sbom_exit=0, args=(), stubs=None, **flags):
        for name, body in (stubs or {}).items():
            (bins / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (scripts / "sbom_scan.sh").write_text(
            f'printf "Scanner arguments: %s\\n" "$*"\nexit {sbom_exit}\n',
            encoding="utf-8",
        )
        for name in missing:
            (bins / name).unlink()
        env = {
            **os.environ,
            "PATH": str(bins),
            "SKIP_SLOW": "0",
            "CI_GATE_ALLOW_NO_PIP_AUDIT": "0",
            **flags,
        }
        return subprocess.run(
            [SH, str(scripts / "ci-gate.sh"), *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    return run


@pytest.mark.parametrize("missing", [("jq",), ("grype",), ("jq", "grype")])
def test_missing_sbom_tools_fail_the_full_gate(gate, missing):
    result = gate(missing=missing)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "[FAIL] jq or grype missing" in result.stdout
    assert "ALL PASSED" not in result.stdout


def test_all_tools_and_checks_pass(gate):
    result = gate()
    assert result.returncode == 0, result.stdout + result.stderr
    assert "CI gate: ALL PASSED" in result.stdout


def test_a_release_needs_the_agent_tests(gate):
    preflight = ("--image-preflight",)
    broken = gate(args=preflight, stubs={"go": '[ "$1" != test ]'})
    assert broken.returncode == 1, broken.stdout + broken.stderr
    unformatted = gate(args=preflight, stubs={"go": "exit 0", "gofmt": "echo a.go"})
    assert unformatted.returncode == 1 and "a.go" in unformatted.stdout
    missing = gate(args=preflight, stubs={"gofmt": "exit 0"}, missing=("go",))
    assert missing.returncode == 1 and "[FAIL] go not installed" in missing.stdout


def test_image_preflight_still_runs_scanner(gate):
    result = gate(args=("--image-preflight",))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Scanner arguments: --image-preflight" in result.stdout
    assert "CI gate: ALL PASSED" in result.stdout


@pytest.mark.parametrize("exit_code", [1, 2])
def test_scanner_failure_is_not_reported_as_success(gate, exit_code):
    result = gate(sbom_exit=exit_code)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "[FAIL] sbom_scan" in result.stdout
    assert "ALL PASSED" not in result.stdout


def test_fast_checks_do_not_claim_full_verification(gate):
    result = gate(missing=("jq", "grype", "pip-audit"), SKIP_SLOW="1")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "FAST CHECKS PASSED" in result.stdout
    assert "ALL PASSED" not in result.stdout


def test_missing_dependency_auditor_fails_without_override(gate):
    result = gate(missing=("pip-audit",))
    assert result.returncode == 1, result.stdout + result.stderr
    assert "ALL PASSED" not in result.stdout


def test_explicit_dependency_audit_override_reports_incomplete(gate):
    result = gate(missing=("pip-audit",), CI_GATE_ALLOW_NO_PIP_AUDIT="1")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "CI gate: INCOMPLETE" in result.stdout
    assert "ALL PASSED" not in result.stdout
