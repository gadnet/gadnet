from __future__ import annotations

import io
import logging
import subprocess
import sys
import types

import pytest
from _cov_api_root_helpers import import_main


@pytest.fixture(scope="module")
def m(tmp_path_factory):
    return import_main(tmp_path_factory.mktemp("main_import"))


@pytest.fixture(autouse=True)
def _emergency_log(m, monkeypatch, tmp_path):
    path = tmp_path / "startup.log"
    monkeypatch.setattr(m, "EMERGENCY_LOG", str(path))
    return path


def test_emergency_log_appends_line_with_pid(m, _emergency_log, capsys):
    m.emergency_log("hello")
    m.emergency_log("again")

    lines = _emergency_log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert lines[0].endswith("hello") and "[PID:" in lines[0]
    assert "[EMERGENCY LOG]" in capsys.readouterr().out


def test_emergency_log_rotates_when_too_large(m, _emergency_log, monkeypatch):
    monkeypatch.setattr(m, "MAX_EMERGENCY_LOG_SIZE", 10)
    _emergency_log.write_text("x" * 50, encoding="utf-8")
    old = _emergency_log.with_name("startup.log.old")
    old.write_text("previous backup", encoding="utf-8")

    m.emergency_log("fresh")

    assert old.read_text(encoding="utf-8") == "x" * 50
    assert _emergency_log.read_text(encoding="utf-8").strip().endswith("fresh")


def test_emergency_log_unwritable_reports_on_stderr(m, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(m, "EMERGENCY_LOG", str(tmp_path))

    m.emergency_log("lost")

    assert "[EMERGENCY LOG FAILED] lost" in capsys.readouterr().err


def test_fatal_startup_error_exits_1_with_steps_and_recent_log(m, capsys):
    m.emergency_log("an earlier line")
    try:
        raise ValueError("inner")
    except ValueError as exc:
        with pytest.raises(SystemExit) as info:
            m.fatal_startup_error("it broke", exception=exc, troubleshooting=["do X"])

    assert info.value.code == 1
    err = capsys.readouterr().err
    assert "GADNET STARTUP FAILED" in err
    assert "Error: it broke" in err
    assert "Exception: ValueError: inner" in err
    assert "  - do X" in err
    assert "an earlier line" in err
    assert "Common fixes" not in err


def test_fatal_startup_error_default_fixes_and_missing_log(m, monkeypatch, capsys):
    def _boom(msg):
        raise AssertionError("not used")

    monkeypatch.setattr(m, "EMERGENCY_LOG", "Z:/definitely/missing/startup.log")
    with pytest.raises(SystemExit) as info:
        m.fatal_startup_error("no storage")
    assert info.value.code == 1
    err = capsys.readouterr().err
    assert "Common fixes" in err
    assert "Recent startup log entries" not in err


def _fake_open(content=None, exc=None):
    def _open(path, *a, **k):
        if exc is not None:
            raise exc
        return io.StringIO(content)

    return _open


@pytest.mark.parametrize(
    ("content", "exc", "expected"),
    [
        ("1\n", None, True),
        ("0\n", None, False),
        (None, FileNotFoundError(), True),
        (None, PermissionError("denied"), True),
    ],
)
def test_check_redis_overcommit(m, monkeypatch, content, exc, expected):
    monkeypatch.setattr(m, "open", _fake_open(content, exc), raising=False)
    assert m.check_redis_system_requirements() is expected


class _Sock:
    result = 1
    exc = None
    instances: list = []

    def __init__(self, *a):
        self.closed = False
        self.target = None
        _Sock.instances.append(self)

    def settimeout(self, t):
        self.timeout = t

    def connect_ex(self, addr):
        self.target = addr
        if _Sock.exc:
            raise _Sock.exc
        return _Sock.result

    def close(self):
        self.closed = True


@pytest.mark.parametrize(
    ("result", "exc", "expected"),
    [(0, None, False), (111, None, True), (0, OSError("no net"), True)],
)
def test_check_port_available(m, monkeypatch, result, exc, expected):
    import socket

    monkeypatch.setattr(_Sock, "result", result)
    monkeypatch.setattr(_Sock, "exc", exc)
    monkeypatch.setattr(_Sock, "instances", [])
    monkeypatch.setattr(socket, "socket", _Sock)

    assert m.check_port_available(8443, "api") is expected
    assert _Sock.instances[0].target == ("127.0.0.1", 8443)
    if exc is None:
        assert _Sock.instances[0].closed


@pytest.mark.parametrize(
    ("content", "exc", "expected"),
    [
        (
            "Hardware: BCM2712\nModel\t: Raspberry Pi 5 Model B Rev 1.0\n",
            None,
            (True, "Raspberry Pi 5"),
        ),
        (
            "Hardware: BCM2711\nModel\t\t: Raspberry Pi 4 Model B Rev 1.4\n",
            None,
            (False, "Raspberry Pi 4 Model B Rev 1.4"),
        ),
        (
            "Hardware: Raspberry Pi something\n",
            None,
            (False, "Unknown Raspberry Pi model"),
        ),
        ("model name: Intel\n", None, (False, "Generic Linux system")),
        (None, FileNotFoundError(), (False, "Unknown system")),
        (None, PermissionError(), (False, "Unknown system")),
    ],
)
def test_detect_raspberry_pi(m, monkeypatch, content, exc, expected):
    monkeypatch.setattr(m, "open", _fake_open(content, exc), raising=False)
    assert m.detect_raspberry_pi() == expected


def test_check_directories_tolerates_errors_and_ensures_encrypted_dirs(m, monkeypatch):
    made = []

    class _P:
        def __init__(self, p):
            self.p = p

        def mkdir(self, parents, exist_ok):
            assert parents and exist_ok
            made.append(self.p)
            if self.p == "/var/lib/gadnet":
                raise PermissionError
            if self.p == "/etc/gadnet/certs":
                raise OSError("ro fs")

    import api.startup as startup_pkg

    ensured = []
    monkeypatch.setattr(m, "Path", _P)
    monkeypatch.setattr(
        startup_pkg, "ensure_encrypted_storage_directories", lambda: ensured.append(1)
    )

    m.check_directories()

    assert made == [
        "/var/log/gadnet",
        "/var/lib/gadnet",
        "/var/lib/gadnet/backups",
        "/etc/gadnet/certs",
    ]
    assert ensured == [1]


def test_check_directories_encrypted_dir_failure_is_not_fatal(m, monkeypatch, caplog):
    import api.startup as startup_pkg

    class _P:
        def __init__(self, p):
            pass

        def mkdir(self, **k):
            pass

    def _fail():
        raise OSError("disk")

    monkeypatch.setattr(m, "Path", _P)
    monkeypatch.setattr(startup_pkg, "ensure_encrypted_storage_directories", _fail)
    caplog.set_level(logging.WARNING, logger="gadnet.startup")

    m.check_directories()

    assert "Failed to ensure encrypted storage directories" in caplog.text


@pytest.fixture
def fake_repo(m, monkeypatch, tmp_path):
    api_dir = tmp_path / "api"
    api_dir.mkdir()
    monkeypatch.setattr(m, "__file__", str(api_dir / "main.py"))
    monkeypatch.setattr(sys, "path", list(sys.path))
    return tmp_path


def _logs(caplog):
    return "\n".join(r.getMessage() for r in caplog.records)


def test_preflight_missing_script_skips(m, fake_repo, monkeypatch, caplog):
    caplog.set_level(logging.INFO)

    def _no_run(*a, **k):
        raise AssertionError("must not run")

    monkeypatch.setattr(subprocess, "run", _no_run)
    m.run_preflight_diagnostics()
    assert "script not found" in _logs(caplog)


def _script(fake_repo):
    d = fake_repo / "scripts" / "diagnostics"
    d.mkdir(parents=True)
    (d / "preflight-check.py").write_text("", encoding="utf-8")


def test_preflight_pass(m, fake_repo, monkeypatch, caplog, capsys):
    _script(fake_repo)
    seen = {}

    def _run(argv, **k):
        seen["argv"] = argv
        seen["timeout"] = k["timeout"]
        return types.SimpleNamespace(returncode=0, stdout="all good", stderr="")

    monkeypatch.setattr(subprocess, "run", _run)
    caplog.set_level(logging.INFO)

    m.run_preflight_diagnostics()

    assert seen["argv"][0] == sys.executable
    assert seen["argv"][1].endswith("preflight-check.py")
    assert seen["timeout"] == 30
    assert "all good" in capsys.readouterr().out
    assert "Pre-flight diagnostics passed" in _logs(caplog)


def test_preflight_failure_logs_failed_checks_and_continues(
    m, fake_repo, monkeypatch, caplog
):
    _script(fake_repo)
    out = "header\nFailed checks:\n  - redis down\n"
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: types.SimpleNamespace(returncode=1, stdout=out, stderr="trace"),
    )
    caplog.set_level(logging.INFO)

    m.run_preflight_diagnostics()

    text = _logs(caplog)
    assert "found issues" in text
    assert "- redis down" in text
    assert "stderr:" in text and "trace" in text
    assert "will attempt to continue" in text


def test_preflight_exception_is_not_fatal(m, fake_repo, monkeypatch, caplog):
    _script(fake_repo)

    def _boom(*a, **k):
        raise subprocess.TimeoutExpired("x", 30)

    monkeypatch.setattr(subprocess, "run", _boom)
    caplog.set_level(logging.INFO)
    m.run_preflight_diagnostics()
    assert "Failed to run pre-flight diagnostics" in _logs(caplog)


def _summary(**over):
    s = {
        "environment_detection": {
            "detected_type": "development",
            "confidence_score": 0.9,
            "inconsistencies": [],
            "detection_reasons": ["reason-a"],
        },
        "validation_results": {
            "total_variables_checked": 3,
            "total_passed": 3,
            "total_failed": 0,
        },
        "production_readiness": {"is_ready": True, "blocking_issues": 0},
        "security_status": {
            "encryption_keys_validated": True,
            "weak_keys_detected": 0,
            "default_keys_detected": 0,
        },
        "critical_failures": [],
        "high_priority_failures": [],
    }
    s.update(over)
    return s


@pytest.fixture
def validator(m, monkeypatch):
    import api.infrastructure.configuration.enhanced_env_validator as eev
    from api.infrastructure.security.crypto_utils import CryptoUtils

    state = types.SimpleNamespace(
        valid=True, summary=_summary(), keys={"overall_valid": True, "keys": {}}
    )

    class _V:
        def validate_all_variables(self):
            return state.valid, {}

        def get_validation_summary(self):
            return state.summary

    monkeypatch.setattr(eev, "enhanced_env_validator", _V())
    monkeypatch.setattr(
        CryptoUtils, "validate_production_keys", staticmethod(lambda: state.keys)
    )
    state.set_debug = lambda d: monkeypatch.setattr(
        m, "config", types.SimpleNamespace(debug_mode=d)
    )
    state.set_debug(True)
    return state


def test_validate_env_passes_in_debug(m, validator):
    m.validate_startup_environment()


def test_validate_env_not_ready_and_inconsistencies_only_warn(m, validator, caplog):
    validator.summary = _summary(
        production_readiness={"is_ready": False, "blocking_issues": 2},
        environment_detection={
            "detected_type": "x",
            "confidence_score": 0.2,
            "inconsistencies": ["env says prod, hw says dev"],
        },
    )
    caplog.set_level(logging.WARNING)
    m.validate_startup_environment()
    text = _logs(caplog)
    assert "env says prod, hw says dev" in text
    assert "Blocking issues: 2" in text


def test_validate_env_production_weak_keys_exit(m, validator, caplog):
    validator.set_debug(False)
    validator.keys = {
        "overall_valid": False,
        "keys": {
            "JWT_SECRET_KEY": {"valid": False, "issues": ["short"], "entropy": 1.5},
            "OTHER": {"valid": True},
        },
    }
    caplog.set_level(logging.CRITICAL)
    with pytest.raises(SystemExit) as info:
        m.validate_startup_environment()
    assert info.value.code == 1
    assert "Key JWT_SECRET_KEY" in _logs(caplog)
    assert "Key OTHER" not in _logs(caplog)


def test_validate_env_production_good_keys_pass(m, validator):
    validator.set_debug(False)
    m.validate_startup_environment()


def test_validate_env_critical_failure_exit(m, validator, caplog):
    validator.summary = _summary(
        critical_failures=[
            {
                "variable": "ENCRYPTION_KEY",
                "message": "default",
                "recommendation": "rotate",
            },
            {"variable": "B", "message": "m"},
        ]
    )
    caplog.set_level(logging.CRITICAL)
    with pytest.raises(SystemExit):
        m.validate_startup_environment()
    text = _logs(caplog)
    assert "ENCRYPTION_KEY: default" in text and "Fix: rotate" in text


def test_validate_env_high_failure_exit(m, validator, caplog):
    validator.summary = _summary(
        high_priority_failures=[
            {
                "variable": "REDIS_PASSWORD",
                "message": "missing",
                "recommendation": "set",
            },
            {"variable": "C", "message": "n"},
        ]
    )
    caplog.set_level(logging.CRITICAL)
    with pytest.raises(SystemExit):
        m.validate_startup_environment()
    assert "REDIS_PASSWORD: missing" in _logs(caplog)


def test_validate_env_invalid_without_listed_failures_still_exits(m, validator):
    validator.valid = False
    with pytest.raises(SystemExit):
        m.validate_startup_environment()


async def test_persist_certs_noop_on_windows(m, monkeypatch):
    import api.infrastructure.system.lbu_debounce as lbu

    monkeypatch.setattr(m._platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        lbu,
        "request_startup_lbu_commit",
        lambda reason: (_ for _ in ()).throw(AssertionError("no commit on Windows")),
    )
    await m._persist_certs_to_lbu()


@pytest.mark.parametrize("outcome", [True, False, RuntimeError("lbu")])
async def test_persist_certs_requests_debounced_commit(m, monkeypatch, outcome):
    import api.infrastructure.system.lbu_debounce as lbu

    reasons = []

    def _req(reason):
        reasons.append(reason)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(m._platform, "system", lambda: "Linux")
    monkeypatch.setattr(lbu, "request_startup_lbu_commit", _req)

    await m._persist_certs_to_lbu()

    assert reasons == ["server certificate generated at startup"]
