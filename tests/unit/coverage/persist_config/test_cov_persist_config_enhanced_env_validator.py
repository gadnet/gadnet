from __future__ import annotations

import secrets
import socket as real_socket
import types

import pytest

from api.infrastructure.configuration import enhanced_env_validator as eev

ET = eev.EnvironmentType
SEV = eev.ValidationSeverity

PROBE_VARS = [
    "DOCKER_CONTAINER",
    "KUBERNETES_SERVICE_HOST",
    "AWS_REGION",
    "GOOGLE_CLOUD_PROJECT",
    "AZURE_RESOURCE_GROUP",
    "CI",
    "JENKINS_URL",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "HTTP_X_FORWARDED_FOR",
    "HTTP_X_REAL_IP",
]


class _FakePath:
    existing: set[str] = set()

    def __init__(self, p):
        self.p = str(p)

    def exists(self):
        return self.p in self.existing


@pytest.fixture
def host(monkeypatch):
    for var in PROBE_VARS:
        monkeypatch.delenv(var, raising=False)

    class FP(_FakePath):
        existing: set[str] = set()

    state = types.SimpleNamespace(hostname="box", ip="192.168.1.2", paths=FP.existing)

    def gethostbyname(name):
        if state.ip is None:
            raise real_socket.gaierror("no")
        return state.ip

    fake_socket = types.SimpleNamespace(
        gethostname=lambda: state.hostname,
        gethostbyname=gethostbyname,
        gaierror=real_socket.gaierror,
    )
    monkeypatch.setattr(eev, "Path", FP)
    monkeypatch.setattr(eev, "socket", fake_socket)
    monkeypatch.setattr(eev, "ENVIRONMENT", "")
    return state


@pytest.fixture
def v():
    return eev.EnhancedEnvironmentValidator()


def test_deployment_indicators(v, host, monkeypatch):
    assert v._check_deployment_indicators() == {"reasons": [], "confidence": 0.0}
    host.paths.add("/.dockerenv")
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "k")
    monkeypatch.setenv("AWS_REGION", "eu")
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "g")
    monkeypatch.setenv("CI", "1")
    res = v._check_deployment_indicators()
    assert res["reasons"] == [
        "Running in Docker container",
        "Running in Kubernetes",
        "Cloud environment detected: AWS_REGION",
        "CI/CD environment: CI",
    ]
    assert res["confidence"] == pytest.approx(0.8)


@pytest.mark.parametrize(
    ("hostname", "reason_prefix"),
    [("prod-router", "Production hostname"), ("dev-box", "Development hostname")],
)
def test_system_characteristics_hostname(v, host, monkeypatch, hostname, reason_prefix):
    host.hostname = hostname
    monkeypatch.setattr(eev.os, "getuid", lambda: 0, raising=False)
    res = v._check_system_characteristics()
    assert res["reasons"][0].startswith(reason_prefix)
    assert "Running as root user" in res["reasons"]


def test_system_characteristics_neutral_and_uid_error(v, host, monkeypatch):
    def boom():
        raise OSError("no uid")

    monkeypatch.setattr(eev.os, "getuid", boom, raising=False)
    res = v._check_system_characteristics()
    assert not any("hostname" in r for r in res["reasons"])
    assert "Running as root user" not in res["reasons"]


def test_system_characteristics_without_psutil(v, host, monkeypatch):
    import builtins

    real_import = builtins.__import__

    def fake_import(name, *a, **k):
        if name == "psutil":
            raise ImportError("no psutil")
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    res = v._check_system_characteristics()
    assert not any("memory" in r for r in res["reasons"])


def test_network_environment(v, host, monkeypatch):
    assert v._check_network_environment() == {"reasons": [], "confidence": 0.0}
    monkeypatch.setenv("HTTP_X_REAL_IP", "1")
    host.ip = "8.8.8.8"
    res = v._check_network_environment()
    assert res["reasons"] == ["Load balancer detected", "Public IP address detected"]
    host.ip = None
    assert v._check_network_environment()["reasons"] == ["Load balancer detected"]


def test_network_environment_unexpected_error(v, host, monkeypatch):
    def boom():
        raise RuntimeError("hostname")

    monkeypatch.setattr(eev.socket, "gethostname", boom)
    assert v._check_network_environment() == {"reasons": [], "confidence": 0.0}


def test_filesystem_indicators(v, host):
    assert v._check_filesystem_indicators()["confidence"] == 0.0
    host.paths.update(
        {
            "/etc/gadnet",
            "/etc/systemd/system/gadnet.service",
            "/etc/init.d/gadnet",
            "/etc/gadnet/.first-boot-completed",
        }
    )
    res = v._check_filesystem_indicators()
    assert res["reasons"] == [
        "Production path exists: /etc/gadnet",
        "Systemd service installed",
        "OpenRC service installed (Alpine Linux)",
        "First-boot completed (deployed system)",
    ]
    assert res["confidence"] == pytest.approx(0.65)


@pytest.mark.parametrize(
    ("env_var", "reasons", "expected"),
    [
        ("production", [], ET.PRODUCTION),
        ("staging", [], ET.STAGING),
        ("testing", [], ET.TESTING),
        ("development", [], ET.DEVELOPMENT),
        ("", ["Running in Kubernetes"], ET.PRODUCTION),
        ("", ["staging cluster"], ET.STAGING),
        ("", ["CI/CD environment: CI"], ET.TESTING),
        ("", ["Running in Docker container"], ET.DEVELOPMENT),
        ("", ["nothing"], ET.UNKNOWN),
    ],
)
def test_determine_environment_type(v, env_var, reasons, expected):
    assert v._determine_environment_type(env_var, reasons) == expected


def test_inconsistencies(v, monkeypatch):
    monkeypatch.setattr(eev, "ENVIRONMENT", "production")
    assert v._check_environment_inconsistencies(
        ET.PRODUCTION, ["Development hostname detected"]
    ) == ["Environment variable claims production but development indicators found"]
    monkeypatch.setattr(eev, "ENVIRONMENT", "development")
    assert len(v._check_environment_inconsistencies(ET.DEVELOPMENT, ["cloud x"])) == 1
    assert v._check_environment_inconsistencies(ET.DEVELOPMENT, ["x"]) == []


def test_detect_environment_type(v, host, monkeypatch):
    monkeypatch.setattr(eev, "ENVIRONMENT", "production")
    host.hostname = "dev-box"
    host.paths.add("/etc/gadnet")
    res = v.detect_environment_type()
    assert res.detected_environment == ET.PRODUCTION
    assert "ZT_ENVIRONMENT=production" in res.detection_reasons
    assert res.inconsistencies
    assert 0.0 < res.confidence_score <= 1.0
    assert v.environment_detection is res


def test_validate_key_strength(v):
    assert v.validate_key_strength("") == (False, ["Key is empty"])
    ok, issues = v.validate_key_strength("password")
    assert ok is False
    assert "Using known weak/default key" in issues
    assert any("too short" in i for i in issues)
    ok, issues = v.validate_key_strength("a" * 40)
    assert any("repeated" in i for i in issues)
    assert any("diversity" in i for i in issues)
    assert any("low entropy" in i for i in issues)
    ok, issues = v.validate_key_strength("Ab1!" + secrets.token_urlsafe(48))
    assert (ok, issues) == (True, [])


def test_validate_variable_paths(v, monkeypatch):
    monkeypatch.delenv("COVPC_E", raising=False)
    r = v.validate_environment_variable("COVPC_E", {"required": True})
    assert (r.passed, r.severity) == (False, SEV.HIGH)
    r = v.validate_environment_variable("COVPC_E", {"default": "d"})
    assert r.passed and r.severity == SEV.INFO and r.current_value_hash
    r = v.validate_environment_variable("COVPC_E", {})
    assert r.passed and r.severity == SEV.LOW

    monkeypatch.setenv("COVPC_E", "Weird")
    r = v.validate_environment_variable(
        "COVPC_E", {"valid_values": ["a"], "security_critical": True}
    )
    assert (r.passed, r.severity) == (False, SEV.CRITICAL)
    r = v.validate_environment_variable("COVPC_E", {"min_length": 10})
    assert "too short" in r.message

    monkeypatch.setenv("COVPC_E", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    r = v.validate_environment_variable("COVPC_E", {"entropy_required": True})
    assert "weak cryptographic strength" in r.message

    monkeypatch.setenv("COVPC_E", "Ab1!" + secrets.token_urlsafe(48))
    r = v.validate_environment_variable("COVPC_E", {"entropy_required": True})
    assert r.passed and r.message.endswith("validation passed")


@pytest.mark.parametrize("prod", [True, False])
def test_validate_variable_dev_fixture(v, monkeypatch, prod):
    import api.core.config as cfg

    monkeypatch.setattr(cfg, "IS_PRODUCTION", prod)
    monkeypatch.setenv("COVPC_E", "Ab1!_for_testing_" + secrets.token_urlsafe(48))
    r = v.validate_environment_variable("COVPC_E", {"entropy_required": True})
    if prod:
        assert r.passed is False and "DEV FIXTURE" in r.message
    else:
        assert r.passed is True


def test_summary_without_results(v):
    assert v.get_validation_summary() == {"error": "No validation results available"}


def test_validate_all_and_summary(v, host, monkeypatch):
    monkeypatch.setattr(eev, "ENVIRONMENT", "production")
    v.REQUIRED_VARIABLES = {
        "COVPC_CRIT": {"required": True, "security_critical": True},
        "COVPC_HIGH": {"required": True},
        "COVPC_ENCRYPTION_KEY": {"min_length": 3},
        "COVPC_PRODONLY": {"production_only": True, "default": "x"},
        "COVPC_WEAK": {"entropy_required": True},
    }
    for name in ("COVPC_CRIT", "COVPC_HIGH"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("COVPC_ENCRYPTION_KEY", "abcd")
    monkeypatch.delenv("COVPC_PRODONLY", raising=False)
    monkeypatch.setenv("COVPC_WEAK", "default")
    ok, results = v.validate_all_variables()
    assert ok is False
    assert [r.variable_name for r in results] == list(v.REQUIRED_VARIABLES)
    s = v.get_validation_summary()
    assert s["environment_detection"]["detected_type"] == "production"
    assert s["validation_results"]["total_failed"] == 3
    assert [f["variable"] for f in s["critical_failures"]] == ["COVPC_CRIT"]
    assert {f["variable"] for f in s["high_priority_failures"]} == {
        "COVPC_HIGH",
        "COVPC_WEAK",
    }
    assert s["production_readiness"]["is_ready"] is False
    assert s["security_status"]["encryption_keys_validated"] == 1
    assert s["security_status"]["weak_keys_detected"] == 1
    assert s["security_status"]["default_keys_detected"] == 1


def test_validate_all_success_skips_production_only(v, host, monkeypatch):
    monkeypatch.setattr(eev, "ENVIRONMENT", "development")
    v.REQUIRED_VARIABLES = {
        "COVPC_OK": {"required": False},
        "COVPC_PRODONLY": {"production_only": True, "required": True},
    }
    monkeypatch.delenv("COVPC_OK", raising=False)
    ok, results = v.validate_all_variables()
    assert ok is True
    assert [r.variable_name for r in results] == ["COVPC_OK"]
    v.environment_detection = None
    s = v.get_validation_summary()
    assert s["environment_detection"]["detected_type"] == "unknown"
    assert not s["production_readiness"]["is_ready"]


def test_entropy_delegates(v):
    assert v.calculate_entropy("abcd") == pytest.approx(2.0)


def test_lazy_exports():
    import importlib

    basic = importlib.import_module("api.infrastructure.configuration.env_validator")
    assert eev.__getattr__("env_validator") is basic.env_validator
    assert eev.__getattr__("EnvironmentValidator") is basic.EnvironmentValidator
    with pytest.raises(AttributeError):
        eev.__getattr__("nope")


def test_lazy_exports_import_error(monkeypatch):
    import builtins

    real_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "env_validator" and level == 1:
            raise ImportError("gone")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    assert eev._get_basic_env_validator() is None
    assert eev._get_basic_env_validator_class() is None


@pytest.mark.parametrize("error", [PermissionError, OSError])
def test_inaccessible_marker_does_not_discard_other_evidence(
    v, host, monkeypatch, error
):
    host.paths.add("/etc/gadnet")
    monkeypatch.setattr(
        v, "_check_system_characteristics", lambda: {"reasons": [], "confidence": 0.0}
    )
    path_type = eev.Path
    original = path_type.exists

    def exists(path):
        if path.p == "/var/log/gadnet":
            raise error("probe inaccessible")
        return original(path)

    monkeypatch.setattr(path_type, "exists", exists)
    result = v.detect_environment_type()
    assert result.detected_environment == ET.PRODUCTION
    assert "Production path exists: /etc/gadnet" in result.detection_reasons
    assert result.confidence_score == pytest.approx(0.15)


def test_inaccessible_docker_marker_preserves_explicit_production(v, host, monkeypatch):
    monkeypatch.setattr(
        v, "_check_system_characteristics", lambda: {"reasons": [], "confidence": 0.0}
    )
    monkeypatch.setattr(eev, "ENVIRONMENT", "production")

    def denied(path):
        raise PermissionError("probe inaccessible")

    monkeypatch.setattr(eev.Path, "exists", denied)
    result = v.detect_environment_type()
    assert result.detected_environment == ET.PRODUCTION
    assert result.confidence_score == pytest.approx(0.4)
    assert result.detection_reasons == ["ZT_ENVIRONMENT=production"]


@pytest.mark.parametrize(
    "requirements",
    [
        {"default": "development", "valid_values": ["production"]},
        {"default": "short", "min_length": 32},
        {"default": "a" * 40, "entropy_required": True},
        {"default": {"unexpected": "object"}},
    ],
)
def test_default_values_are_validated(v, monkeypatch, requirements):
    monkeypatch.delenv("COVPC_DEFAULT_SECRET", raising=False)
    result = v.validate_environment_variable("COVPC_DEFAULT_SECRET", requirements)
    assert result.passed is False


def test_validated_default_never_discloses_value(v, monkeypatch):
    monkeypatch.delenv("COVPC_DEFAULT_SECRET", raising=False)
    value = "Ab1!" + secrets.token_urlsafe(48)
    result = v.validate_environment_variable(
        "COVPC_DEFAULT_SECRET",
        {"default": value, "min_length": 32, "entropy_required": True},
    )
    assert result.passed is True
    assert value not in result.message
    assert "default" in result.message
    assert result.current_value_hash


@pytest.mark.parametrize(
    "environment", [ET.DEVELOPMENT, ET.TESTING, ET.STAGING, ET.UNKNOWN, None]
)
def test_summary_does_not_claim_production_readiness_without_production(v, environment):
    v.validation_results = [eev.EnvValidationResult("COVPC_OK", SEV.INFO, True, "ok")]
    if environment is not None:
        v.environment_detection = eev.EnvironmentDetectionResult(
            environment, 0.99, [], []
        )
    result = v.get_validation_summary()["production_readiness"]
    assert result["is_ready"] is False


def test_production_readiness_requires_production_checks(v, host, monkeypatch):
    monkeypatch.setattr(eev, "ENVIRONMENT", "development")
    host.paths.update(
        {"/var/log/gadnet", "/etc/gadnet", "/opt/gadnet", "/etc/init.d/gadnet"}
    )
    v.REQUIRED_VARIABLES = {
        "COVPC_OK": {"required": False},
        "COVPC_PROD": {"production_only": True, "required": True},
    }
    monkeypatch.delenv("COVPC_OK", raising=False)
    monkeypatch.delenv("COVPC_PROD", raising=False)
    assert v.validate_all_variables()[0] is True
    summary = v.get_validation_summary()
    assert summary["environment_detection"]["confidence_score"] > 0.7
    assert summary["production_readiness"]["is_ready"] is False

    monkeypatch.setattr(eev, "ENVIRONMENT", "production")
    assert v.validate_all_variables()[0] is False
    blocked = v.get_validation_summary()["production_readiness"]
    assert blocked["is_ready"] is False
    assert blocked["blocking_issues"] == 1
    monkeypatch.setenv("COVPC_PROD", "configured")
    assert v.validate_all_variables()[0] is True
    assert v.get_validation_summary()["production_readiness"]["is_ready"] is True


@pytest.mark.parametrize(
    "confidence,severity,expected",
    [
        (0.9, None, True),
        (0.7, None, False),
        (0.9, SEV.CRITICAL, False),
        (0.9, SEV.HIGH, False),
    ],
)
def test_production_readiness_preserves_confidence_and_failure_gates(
    v, confidence, severity, expected
):
    v.environment_detection = eev.EnvironmentDetectionResult(
        ET.PRODUCTION, confidence, [], []
    )
    v.validation_results = [
        eev.EnvValidationResult(
            "COVPC_OK", severity or SEV.INFO, severity is None, "checked"
        )
    ]
    assert v.get_validation_summary()["production_readiness"]["is_ready"] is expected


@pytest.mark.parametrize(
    "phase", ["detect_probe", "validate_probe", "validate_variable"]
)
def test_interrupted_revalidation_cannot_reuse_previous_success(
    v, host, monkeypatch, phase
):
    monkeypatch.setattr(eev, "ENVIRONMENT", "production")
    host.paths.update({"/var/log/gadnet", "/etc/gadnet", "/opt/gadnet"})
    v.REQUIRED_VARIABLES = {"COVPC_OK": {"required": False}}
    assert v.validate_all_variables()[0] is True
    previous_results = v.validation_results
    previous_summary = v.get_validation_summary()
    assert previous_summary["production_readiness"]["is_ready"] is True

    def fail(*args, **kwargs):
        if phase.endswith("probe"):
            raise OSError("synthetic host probe failure")
        raise RuntimeError("synthetic variable validation failure")

    target = (
        "_check_system_characteristics"
        if phase.endswith("probe")
        else "validate_environment_variable"
    )
    monkeypatch.setattr(v, target, fail)
    operation = (
        v.detect_environment_type
        if phase.startswith("detect")
        else v.validate_all_variables
    )
    with pytest.raises(OSError if phase.endswith("probe") else RuntimeError):
        operation()
    assert v.get_validation_summary() == {"error": "No validation results available"}
    assert previous_results
    assert previous_summary["production_readiness"]["is_ready"] is True


def test_detection_does_not_pair_new_production_mode_with_old_development_checks(
    v, host, monkeypatch
):
    monkeypatch.setattr(eev, "ENVIRONMENT", "development")
    host.paths.update({"/var/log/gadnet", "/etc/gadnet", "/opt/gadnet"})
    v.REQUIRED_VARIABLES = {
        "COVPC_OK": {"required": False},
        "COVPC_PROD": {"production_only": True, "required": True},
    }
    monkeypatch.delenv("COVPC_PROD", raising=False)
    assert v.validate_all_variables()[0] is True
    monkeypatch.setattr(eev, "ENVIRONMENT", "production")
    v.detect_environment_type()
    assert v.get_validation_summary() == {"error": "No validation results available"}
    assert v.validate_all_variables()[0] is False
    assert v.get_validation_summary()["production_readiness"]["is_ready"] is False
