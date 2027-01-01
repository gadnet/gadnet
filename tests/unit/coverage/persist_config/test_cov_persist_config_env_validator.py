from __future__ import annotations

import importlib
import os
import warnings

import pytest

with warnings.catch_warnings():
    warnings.simplefilter("ignore", DeprecationWarning)
    ev = importlib.import_module("api.infrastructure.configuration.env_validator")

L = ev.ValidationLevel
STRONG = "Qx7!mZ2@pL9#vR4$kT8%nW3^bY6&cH1*"


@pytest.fixture
def val(monkeypatch):
    v = ev.EnvironmentValidator()
    v.is_production = False
    v.is_testing = False
    return v


def run(v, env_var, value, spec, monkeypatch):
    if value is None:
        monkeypatch.delenv(env_var, raising=False)
    else:
        monkeypatch.setenv(env_var, value)
    v.results = []
    v._validate_variable(env_var, spec)
    return v.results


def levels(results):
    return [r.level for r in results]


def test_detect_dev_fixture():
    assert ev._detect_dev_fixture("abc_for_testing_xyz") == "_for_testing_"
    assert ev._detect_dev_fixture("clean") is None


def test_required_missing(val, monkeypatch):
    res = run(val, "COVPC_V", None, {"required": True, "description": "x"}, monkeypatch)
    assert levels(res) == [L.ERROR] and "is not set" in res[0].message


def test_required_in_production(val, monkeypatch):
    val.is_production = True
    res = run(val, "COVPC_V", None, {"required_in_production": True}, monkeypatch)
    assert levels(res) == [L.ERROR]
    assert val.critical_failures[-1]["variable"] == "COVPC_V"


def test_required_in_testing(val, monkeypatch):
    val.is_testing = True
    res = run(val, "COVPC_V", None, {"required_in_testing": True}, monkeypatch)
    assert "required in testing" in res[0].message


def test_default_used_or_silent(val, monkeypatch):
    res = run(val, "COVPC_V", None, {"default": "d"}, monkeypatch)
    assert levels(res) == [L.INFO] and res[0].current_value is None
    assert run(val, "COVPC_V", None, {}, monkeypatch) == []


def test_allowed_values(val, monkeypatch):
    res = run(val, "COVPC_V", "zzz", {"allowed_values": ["a", "b"]}, monkeypatch)
    assert "Allowed" in res[0].message


def test_min_length(val, monkeypatch):
    res = run(val, "COVPC_V", "ab", {"min_length": 5}, monkeypatch)
    assert res[0].current_value == "length=2"


def test_dev_fixture_in_production(val, monkeypatch):
    val.is_production = True
    value = "Aa1!" + "_for_testing_" + STRONG
    res = run(val, "COVPC_V", value, {"entropy_check": True}, monkeypatch)
    assert any("DEV FIXTURE" in r.message for r in res)
    assert any("DEV FIXTURE" in f["message"] for f in val.critical_failures)


@pytest.mark.parametrize("prod", [True, False])
def test_low_entropy(val, monkeypatch, prod):
    val.is_production = prod
    res = run(val, "COVPC_V", "aaaaaaaa", {"entropy_check": True}, monkeypatch)
    assert levels(res) == [L.ERROR if prod else L.WARNING]
    assert bool(val.critical_failures) is prod


@pytest.mark.parametrize("prod", [True, False])
def test_complexity(val, monkeypatch, prod):
    val.is_production = prod
    res = run(val, "COVPC_V", "alllowercase", {"complexity_check": True}, monkeypatch)
    assert "missing uppercase letters" in res[0].message
    assert "missing numbers" in res[0].message
    assert bool(val.critical_failures) is prod


@pytest.mark.parametrize("prod", [True, False])
def test_forbidden_patterns(val, monkeypatch, prod):
    val.is_production = prod
    spec = {"forbidden_patterns": ["password", "file"]}
    res = run(val, "COVPC_V", "my password here", spec, monkeypatch)
    assert levels(res) == [L.ERROR] and "password" in res[0].message
    assert run(val, "COVPC_V", "xfileQr8vN2Kp", spec, monkeypatch) == []


@pytest.mark.parametrize(
    ("kind", "good", "bad"),
    [("int", "5", "five"), ("float", "1.5", "x"), ("bool", "yes", "maybe")],
)
def test_type_validation(val, monkeypatch, kind, good, bad):
    assert run(val, "COVPC_V", good, {"type": kind}, monkeypatch) == []
    res = run(val, "COVPC_V", bad, {"type": kind}, monkeypatch)
    assert f"Expected: {kind}" in res[0].message
    assert val._validate_type("anything", "str") is True


def test_range(val, monkeypatch):
    spec = {"type": "int", "range": (1, 10)}
    assert run(val, "COVPC_V", "5", spec, monkeypatch) == []
    res = run(val, "COVPC_V", "50", spec, monkeypatch)
    assert "out of range" in res[0].message


def test_ip_validation(val, monkeypatch):
    spec = {"ip_validation": True, "allow_private_ip": True}
    assert run(val, "COVPC_V", "127.0.0.1", spec, monkeypatch) == []
    res = run(val, "COVPC_V", "999.1.1.1", spec, monkeypatch)
    assert "Invalid IP" in res[0].message


def test_network_list(val, monkeypatch):
    spec = {"network_list_validation": True}
    assert run(val, "COVPC_V", "10.0.0.0/8, ,192.168.1.0/24", spec, monkeypatch) == []
    res = run(val, "COVPC_V", "10.0.0.0/8,nope", spec, monkeypatch)
    assert "nope" in res[0].message


def test_url_validation(val, monkeypatch):
    spec = {"url_validation": True}
    assert run(val, "COVPC_V", "https://example.com/x", spec, monkeypatch) == []
    assert run(val, "COVPC_V", "http://localhost:8080", spec, monkeypatch) == []
    res = run(val, "COVPC_V", "ftp://x", spec, monkeypatch)
    assert "Invalid URL" in res[0].message


def test_size_format(val, monkeypatch):
    spec = {"size_format_validation": True}
    assert run(val, "COVPC_V", "10MB", spec, monkeypatch) == []
    assert run(val, "COVPC_V", "1.5gb", spec, monkeypatch) == []
    res = run(val, "COVPC_V", "ten", spec, monkeypatch)
    assert "size format" in res[0].message


def test_production_debug_warning(val, monkeypatch):
    val.is_production = True
    res = run(val, "COVPC_V", "TRUE", {"production_warning": True}, monkeypatch)
    assert levels(res) == [L.WARNING]
    assert run(val, "COVPC_V", "false", {"production_warning": True}, monkeypatch) == []


def test_long_value_is_truncated_in_result(val, monkeypatch):
    res = run(val, "COVPC_V", "x" * 30, {"allowed_values": ["a"]}, monkeypatch)
    assert res[0].current_value == "x" * 20 + "..."


def test_entropy(val):
    assert val._check_entropy("") == 0.0
    assert val._check_entropy("aaaa") == 0.0
    assert val._check_entropy("abcd") == pytest.approx(2.0)


def test_complexity_flags_from_system_conf(val, monkeypatch):
    import api.core.config as cfg

    monkeypatch.setattr(cfg, "_get_system_value", lambda k, d, t=None: False)
    assert val._check_complexity("x") == []


def test_unknown_variables(val, monkeypatch):
    monkeypatch.setenv("ZT_COVPC_UNKNOWN_FLAG", "y" * 30)
    monkeypatch.setenv("ZT_COVPC_SECRET_THING", "topsecret")
    monkeypatch.setenv("ZT_COVPC_SHORT", "abc")
    val.results = []
    val._check_unknown_variables()
    by_var = {r.variable: r.current_value for r in val.results}
    assert by_var["ZT_COVPC_UNKNOWN_FLAG"] == "y" * 20 + "..."
    assert by_var["ZT_COVPC_SECRET_THING"] == "[REDACTED - sensitive]"
    assert by_var["ZT_COVPC_SHORT"] == "abc"


def test_validate_all_and_summary(val, monkeypatch):
    val.env_specs = {
        "COVPC_A": {"required": True},
        "COVPC_B": {"default": "x"},
        "COVPC_C": {"type": "int"},
    }
    monkeypatch.delenv("COVPC_A", raising=False)
    monkeypatch.delenv("COVPC_B", raising=False)
    monkeypatch.setenv("COVPC_C", "nope")
    ok, results = val.validate_all()
    assert ok is False
    summary = val.get_validation_summary()
    assert summary["environment"] == "development"
    assert summary["errors"] == 2
    assert summary["info"] == 1
    assert summary["deployment_readiness"]["status"] == "NOT_READY"


def test_summary_environment_labels_and_blocked(val):
    val.results = []
    val.is_testing = True
    assert val.get_validation_summary()["environment"] == "testing"
    val.is_production = True
    val.critical_failures = [{"variable": "x"}]
    s = val.get_validation_summary()
    assert s["environment"] == "production"
    assert s["deployment_readiness"]["status"] == "BLOCKED"
    assert s["security_compliant"] is False


def test_readiness_ready_and_production(val, monkeypatch):
    val.env_specs = {"COVPC_CHECK": {"required": False}}
    monkeypatch.delenv("COVPC_CHECK", raising=False)
    monkeypatch.setattr(val, "_check_unknown_variables", lambda: None)
    assert val.validate_all()[0] is True
    assert val._assess_deployment_readiness()["status"] == "READY"
    assert val._validate_production_requirements() is True
    val.is_production = True
    crit = [
        "JWT_SECRET_KEY",
        "ENCRYPTION_KEY",
        "ZT_FILE_ENCRYPTION_KEY",
        "ZT_FILE_STORAGE_SALT",
        "ZT_BACKUP_ENCRYPTION_KEY",
        "API_SECRET_KEY",
    ]
    for name in crit:
        monkeypatch.setenv(name, "short")
    assert val._assess_deployment_readiness()["status"] == "PRODUCTION_NOT_READY"
    for name in crit:
        monkeypatch.setenv(name, "a" * 40)
    assert val._validate_production_requirements() is False
    import secrets

    for name in crit:
        monkeypatch.setenv(name, secrets.token_urlsafe(64))
    assert val._validate_production_requirements() is True
    assert val._assess_deployment_readiness()["can_deploy"] is True


def test_critical_failure_timestamp(val, monkeypatch):
    monkeypatch.setenv("TIMESTAMP", "t0")
    val._add_critical_failure("V", "m")
    assert val.critical_failures[-1] == {
        "variable": "V",
        "message": "m",
        "timestamp": "t0",
    }
    assert os.environ["TIMESTAMP"] == "t0"


@pytest.mark.parametrize(
    "spec",
    [
        {"default": "development", "allowed_values": ["production"]},
        {"default": "short", "min_length": 32},
        {"default": "a" * 40, "entropy_check": True},
        {"default": {"invalid": "object"}},
        {"default": "", "min_length": 1},
    ],
)
def test_legacy_defaults_cannot_bypass_constraints(val, monkeypatch, spec):
    val.is_production = True
    results = run(val, "COVPC_DEFAULT", None, spec, monkeypatch)
    assert L.ERROR in levels(results)


@pytest.mark.parametrize("source", ["default", "environment"])
@pytest.mark.parametrize("constraint", ["type", "network", "pattern"])
def test_sensitive_diagnostics_never_echo_values(
    val, monkeypatch, caplog, source, constraint
):
    value = "SensitiveFixture9Z"
    spec = {
        "type": {"type": "int"},
        "network": {"network_list_validation": True},
        "pattern": {"forbidden_patterns": [value]},
    }[constraint]
    if source == "default":
        spec = {**spec, "default": value}
    caplog.clear()
    val.is_production = True
    results = run(
        val,
        "COVPC_SECRET",
        value if source == "environment" else None,
        spec,
        monkeypatch,
    )
    assert L.ERROR in levels(results)
    assert value not in repr(results)
    assert value not in repr(val.critical_failures)
    assert value not in caplog.text


def test_builtin_defaults_satisfy_their_constraints(val, monkeypatch):
    for name, spec in val.env_specs.items():
        if "default" not in spec:
            continue
        results = run(val, name, None, spec, monkeypatch)
        assert L.ERROR not in levels(results), name


def test_localhost_exception_is_scoped_to_opted_in_specs(val, monkeypatch):
    strict = run(val, "COVPC_IP", "localhost", {"ip_validation": True}, monkeypatch)
    assert L.ERROR in levels(strict)
    assert (
        run(val, "REDIS_HOST", "localhost", val.env_specs["REDIS_HOST"], monkeypatch)
        == []
    )
    invalid = run(
        val, "REDIS_HOST", "not-a-host", val.env_specs["REDIS_HOST"], monkeypatch
    )
    assert L.ERROR in levels(invalid)


def test_validation_retry_replaces_stale_critical_failures(val, monkeypatch):
    val.is_production = True
    val.env_specs = {
        "COVPC_SECRET": {"required_in_production": True, "entropy_check": True}
    }
    monkeypatch.delenv("COVPC_SECRET", raising=False)
    first_ok, first_results = val.validate_all()
    first_summary = val.get_validation_summary()
    assert first_ok is False
    assert first_summary["critical_failures"] == 1
    assert first_summary["deployment_readiness"]["status"] == "BLOCKED"

    monkeypatch.setenv("COVPC_SECRET", "".join(chr(i) for i in range(33, 97)))
    second_ok, second_results = val.validate_all()
    second_summary = val.get_validation_summary()
    assert second_ok is True
    assert second_summary["is_valid"] is True
    assert second_summary["security_compliant"] is True
    assert second_summary["critical_failures"] == 0
    assert second_summary["deployment_readiness"]["status"] != "BLOCKED"
    assert first_summary["security_failures"]
    assert first_results is not second_results


def test_repeated_failure_is_reported_once_per_validation_run(val, monkeypatch):
    val.is_production = True
    val.env_specs = {"COVPC_SECRET": {"required_in_production": True}}
    monkeypatch.delenv("COVPC_SECRET", raising=False)
    for _ in range(2):
        assert val.validate_all()[0] is False
        assert val.get_validation_summary()["critical_failures"] == 1


def test_unrun_validation_does_not_claim_readiness(val):
    summary = val.get_validation_summary()
    assert summary["is_valid"] is False
    assert summary["security_compliant"] is False
    assert summary["deployment_readiness"]["can_deploy"] is False


@pytest.mark.parametrize("phase", ["variable", "unknown_variables"])
def test_interrupted_legacy_validation_does_not_publish_success(
    val, monkeypatch, phase
):
    val.env_specs = {"COVPC_CHECK": {"required": False}}
    monkeypatch.delenv("COVPC_CHECK", raising=False)
    monkeypatch.setattr(val, "_check_unknown_variables", lambda: None)
    assert val.validate_all()[0] is True
    previous = val.get_validation_summary()
    assert previous["deployment_readiness"]["can_deploy"] is True

    def fail(*args):
        raise OSError("synthetic validation failure")

    target = "_validate_variable" if phase == "variable" else "_check_unknown_variables"
    original = getattr(val, target)
    monkeypatch.setattr(val, target, fail)
    with pytest.raises(OSError):
        val.validate_all()
    interrupted = val.get_validation_summary()
    assert interrupted["is_valid"] is False
    assert interrupted["security_compliant"] is False
    assert interrupted["deployment_readiness"]["can_deploy"] is False
    assert previous["deployment_readiness"]["can_deploy"] is True

    monkeypatch.setattr(val, target, original)
    assert val.validate_all()[0] is True
    assert val.get_validation_summary()["deployment_readiness"]["can_deploy"] is True


def test_validator_instances_cannot_weaken_each_others_secret_rules():
    first = ev.EnvironmentValidator()
    second = ev.EnvironmentValidator()
    first.env_specs["JWT_SECRET_KEY"]["min_length"] = 1
    first.env_specs["JWT_SECRET_KEY"]["forbidden_patterns"].clear()
    third = ev.EnvironmentValidator()
    for unaffected in (second, third):
        assert unaffected.env_specs["JWT_SECRET_KEY"]["min_length"] == 32
        assert (
            "password" in unaffected.env_specs["JWT_SECRET_KEY"]["forbidden_patterns"]
        )
