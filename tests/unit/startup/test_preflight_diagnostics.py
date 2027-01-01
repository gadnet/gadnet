from __future__ import annotations

import importlib.util
import os
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from api.startup.preflight_report import preflight_failure_lines

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "scripts" / "diagnostics" / "preflight-check.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("preflight_check", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_package_check_survives_a_package_without_dunder_version():
    import aiofiles

    assert not hasattr(aiofiles, "__version__")
    checker = _load_module().PreFlightChecker()
    result = checker.check_required_packages()
    assert result.passed, result.message
    assert result.details["aiofiles"]


def test_a_crashing_check_becomes_a_failed_result_and_the_run_continues(capsys):
    module = _load_module()
    checker = module.PreFlightChecker()

    def boom():
        raise AttributeError("module 'x' has no attribute '__version__'")

    checker.run_check("Broken", boom)
    checker.run_check("Python Version", checker.check_python_version)
    names = [(r.name, r.passed) for r in checker.results]
    assert names == [("Broken", False), ("Python Version", True)]
    assert "AttributeError" in checker.results[0].message


@pytest.mark.parametrize("api_path", ["api", "router/api"])
def test_certs_directory_needs_read_not_write(monkeypatch, tmp_path, api_path):
    module = _load_module()
    checker = module.PreFlightChecker()
    checker.project_root = tmp_path
    (tmp_path / api_path).mkdir(parents=True)
    for name in ("log", "lib", "certs"):
        (tmp_path / name).mkdir()
    mapping = {
        "/var/log/gadnet": tmp_path / "log",
        "/var/lib/gadnet": tmp_path / "lib",
        "/etc/gadnet/certs": tmp_path / "certs",
    }
    real_path = module.Path

    def fake_path(value, *rest):
        key = str(value).replace("\\", "/")
        return real_path(mapping.get(key, value), *rest)

    certs = str(tmp_path / "certs")
    real_access = os.access

    def fake_access(path, mode):
        if str(path) == certs and mode & os.W_OK:
            return False
        return real_access(path, mode)

    monkeypatch.setattr(module, "Path", fake_path)
    monkeypatch.setattr(module.os, "access", fake_access)
    monkeypatch.setattr(checker, "_is_first_boot", lambda: False)

    result = checker.check_filesystem()
    assert result.passed, result.recommendation


@pytest.mark.parametrize("failed", [False, True])
def test_main_reports_summary_and_exit_status(monkeypatch, capsys, failed):
    module = _load_module()
    checks = []
    for name in vars(module.PreFlightChecker):
        if not name.startswith("check_"):
            continue
        result = module.DiagnosticResult(
            name, not (failed and name == "check_filesystem"), "diagnostic fixture"
        )
        check = Mock(return_value=result)
        checks.append(check)
        monkeypatch.setattr(module.PreFlightChecker, name, check)
    monkeypatch.setattr(sys, "argv", [str(SCRIPT)])

    assert module.main() == int(failed)

    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    assert captured.out.count("DIAGNOSTIC SUMMARY") == 1
    assert ("Failed checks:" in captured.out) is failed
    for check in checks:
        check.assert_called_once_with()


def test_failure_lines_carry_the_failed_checks_block():
    stdout = (
        "\x1b[0;32m✅ Python Version\x1b[0m\n"
        "Failed checks:\n"
        "  • Filesystem: Filesystem has 1 issues\n"
        "    → No write permission: /etc/gadnet/certs\n"
    )
    lines = preflight_failure_lines(stdout, "")
    assert lines[0] == "Failed checks:"
    assert "  • Filesystem: Filesystem has 1 issues" in lines
    assert not any("\x1b" in line for line in lines)


def test_failure_lines_carry_a_crash_traceback():
    stderr = (
        "Traceback (most recent call last):\n"
        '  File "preflight-check.py", line 188, in check_required_packages\n'
        "AttributeError: module 'aiofiles' has no attribute '__version__'\n"
    )
    lines = preflight_failure_lines("✅ Virtual Environment\n", stderr)
    assert "stderr:" in lines
    assert (
        lines[-1] == "AttributeError: module 'aiofiles' has no attribute '__version__'"
    )
