from __future__ import annotations

import os
import types
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from api.core import config as cfgmod


@pytest.fixture
def sysconf(monkeypatch):
    data: dict[str, str] = {}
    monkeypatch.setattr(cfgmod, "SYSTEM_CONFIG", data)
    return data


def test_production_security_enforcement(monkeypatch):
    monkeypatch.setattr(cfgmod, "IS_PRODUCTION", True)
    monkeypatch.setenv("ZT_CRYPTO_VERIFICATION", "true")
    sec = cfgmod.SecurityConfig(
        ACCESS_TOKEN_EXPIRE_MINUTES=120,
        REFRESH_TOKEN_EXPIRE_DAYS=30,
        MAX_FAILED_ATTEMPTS=50,
        LOCKOUT_DURATION_MINUTES=1,
        MIN_PASSWORD_LENGTH=8,
        CSRF_PROTECTION_ENABLED=False,
    )
    assert sec.ACCESS_TOKEN_EXPIRE_MINUTES == 60
    assert sec.REFRESH_TOKEN_EXPIRE_DAYS == 7
    assert sec.MAX_FAILED_ATTEMPTS == 10
    assert sec.LOCKOUT_DURATION_MINUTES == 10
    assert sec.MIN_PASSWORD_LENGTH == 12
    assert sec.CSRF_PROTECTION_ENABLED is True


def test_production_refuses_disabled_crypto_verification(monkeypatch):
    monkeypatch.setattr(cfgmod, "IS_PRODUCTION", True)
    monkeypatch.setenv("ZT_CRYPTO_VERIFICATION", "false")
    with pytest.raises(ValueError, match="CRYPTO_SIGNATURE_VERIFICATION"):
        cfgmod.SecurityConfig()


def test_secret_key_validation():
    with pytest.raises(ValidationError, match="at least 32 bytes"):
        cfgmod.SecurityConfig(JWT_SECRET_KEY="short")
    with pytest.raises(ValidationError, match="must be strings"):
        cfgmod.SecurityConfig(ENCRYPTION_KEY=12345)


def test_security_derived_properties(sysconf):
    sec = cfgmod.SecurityConfig(
        WEBAUTHN_REGISTRATION_TIMEOUT=0,
        WEBAUTHN_CHALLENGE_TIMEOUT=111,
        WEBAUTHN_AAGUID_BLACKLIST=["ABC"],
        WEBAUTHN_AAGUID_WHITELIST=["DeF"],
    )
    assert sec.webauthn_registration_timeout_effective == 111
    assert {"abc"} == sec.WEBAUTHN_AAGUID_BLACKLIST_SET
    assert {"def"} == sec.WEBAUTHN_AAGUID_WHITELIST_SET
    assert sec.COOKIE_DOMAIN is None
    sysconf["COOKIE_DOMAIN"] = ".gadnet.lan"
    assert cfgmod.SecurityConfig().COOKIE_DOMAIN == ".gadnet.lan"


def test_ips_auto_types_validator_keeps_value(monkeypatch):
    sec = cfgmod.SecurityConfig(IPS_AUTO_TYPES="security_threat,not_a_type")
    assert sec.IPS_AUTO_TYPES == "security_threat,not_a_type"
    assert cfgmod.SecurityConfig(IPS_AUTO_TYPES="").IPS_AUTO_TYPES == ""
    assert (
        cfgmod.SecurityConfig(IPS_AUTO_TYPES="security_threat").IPS_AUTO_TYPES
        == "security_threat"
    )


async def test_ips_auto_types_validator_emits_audit_in_loop(monkeypatch):
    from api.infrastructure.logging import audit_logger as audit_mod

    events = []

    async def fake_log(**kw):
        events.append(kw)

    monkeypatch.setattr(audit_mod.audit_logger, "log_security_event", fake_log)
    cfgmod.SecurityConfig(IPS_AUTO_TYPES="ghost_type")
    import asyncio

    for _ in range(5):
        await asyncio.sleep(0)
    assert events and events[0]["details"]["unknown_types"] == ["ghost_type"]


def test_monitoring_presets():
    mon = cfgmod.MonitoringConfig(
        TRAFFIC_ACCT_MODE="off", TRAFFIC_ACCT_PRESET="forensic"
    )
    assert mon.TRAFFIC_ACCT_ENABLED is False
    assert mon.flow_enabled is False
    assert mon.apply_traffic_acct_mode("bogus") is False
    assert mon.apply_traffic_acct_mode("per-device") is True
    assert mon.TRAFFIC_ACCT_ENABLED is True and mon.flow_enabled is True
    mon2 = cfgmod.MonitoringConfig(
        TRAFFIC_ACCT_PRESET="tightened",
        TRAFFIC_ACCT_TIGHTENED_HOURS=2,
        TRAFFIC_ACCT_FORENSIC_RETENTION_DAYS=3,
    )
    assert mon2.effective_aggregate_ttl_seconds() == 7200
    assert mon2.effective_retention_hours() == 2
    assert mon2.effective_flow_ttl_seconds() == 3 * 86400 + 3600
    mon3 = cfgmod.MonitoringConfig(
        TRAFFIC_ACCT_PRESET="standard", TRAFFIC_ACCT_RETENTION_HOURS=5
    )
    assert mon3.effective_aggregate_ttl_seconds() == 5 * 3600


@pytest.mark.parametrize(
    "kwargs,error",
    [
        ({"LOG_LEVEL": "loud"}, "Log level"),
        ({"LOG_MAX_SIZE": "ten"}, "LOG_MAX_SIZE"),
        ({"LOG_ROTATION_WHEN": "weekly"}, "LOG_ROTATION_WHEN"),
    ],
)
def test_logging_validators_reject(kwargs, error):
    with pytest.raises(ValidationError, match=error):
        cfgmod.LoggingConfig(**kwargs)


def test_logging_validators_normalise():
    log = cfgmod.LoggingConfig(LOG_LEVEL="debug", LOG_MAX_SIZE="", LOG_ROTATION_WHEN="")
    assert log.LOG_LEVEL == "DEBUG"
    assert log.LOG_MAX_SIZE == "10MB"
    assert log.LOG_ROTATION_WHEN == "midnight"
    assert cfgmod.LoggingConfig(LOG_MAX_SIZE="1048576").LOG_MAX_SIZE == "1048576"
    assert cfgmod.LoggingConfig(LOG_MAX_SIZE=" 5gb").LOG_MAX_SIZE == "5GB"
    assert cfgmod.LoggingConfig(LOG_ROTATION_WHEN="w3").LOG_ROTATION_WHEN


def test_update_config_validators():
    with pytest.raises(ValidationError, match="https"):
        cfgmod.UpdateConfig(MANIFEST_URL="http://updates.example/m.json")
    with pytest.raises(ValidationError, match="HH:MM"):
        cfgmod.UpdateConfig(WINDOW_START="3am")
    with pytest.raises(ValidationError, match="valid HH:MM"):
        cfgmod.UpdateConfig(WINDOW_END="25:00")
    up = cfgmod.UpdateConfig(
        MANIFEST_URL=" https://u.example/m.json ", WINDOW_START="3:5"
    )
    assert up.MANIFEST_URL == "https://u.example/m.json"
    assert up.WINDOW_START == "03:05"


def _make_sysfs(root, ifaces):
    for name, kind in ifaces.items():
        d = root / name
        d.mkdir(parents=True)
        (d / "type").write_text("1" if kind != "loop" else "772")
        if kind == "wifi":
            (d / "wireless").mkdir()
        if kind == "phy":
            (d / "phy80211").write_text("")
    return root


def test_enumerate_and_probe_sysfs(tmp_path):
    root = _make_sysfs(
        tmp_path / "net",
        {
            "eth1": "wired",
            "enx001122": "wired",
            "eth10": "wired",
            "eth2": "wired",
            "wlan0": "wired",
            "wlx1": "wifi",
            "wlp2": "phy",
            "lo": "loop",
            "br-lan": "wired",
            "odd0": "loop",
        },
    )
    (root / "notype").mkdir()
    wired = cfgmod._enumerate_wired_from_sysfs(str(root))
    assert wired[0] == "eth1"
    assert set(wired) == {"eth1", "enx001122", "eth10", "eth2"}
    assert wired.index("eth2") < wired.index("eth10")
    assert cfgmod._probe_wan_iface_from_sysfs(str(root)) == "eth1"
    assert cfgmod._enumerate_wired_from_sysfs(str(tmp_path / "missing")) == []
    assert cfgmod._probe_wan_iface_from_sysfs(str(tmp_path / "missing")) is None


def test_wan_sort_key_bus_ranks(monkeypatch):
    paths = {
        "usbnet0": "/sys/devices/pcie/usb1/x",
        "pcinet0": "/sys/devices/pci0000/x",
        "soc0": "/sys/devices/platform/x",
    }
    monkeypatch.setattr(
        cfgmod.os.path, "realpath", lambda p: paths.get(p.split(os.sep)[-2], "")
    )
    monkeypatch.setattr(cfgmod, "SYSFS_NET_ROOT", "")
    assert cfgmod._wan_sort_key("usbnet0")[0] == 2
    assert cfgmod._wan_sort_key("pcinet0")[0] == 1
    assert cfgmod._wan_sort_key("soc0")[0] == 0

    def boom(p):
        raise OSError("x")

    monkeypatch.setattr(cfgmod.os.path, "realpath", boom)
    assert cfgmod._wan_sort_key("enx0011223344556677") == (
        3,
        "enx",
        0,
        "enx0011223344556677",
    )


def test_interfaces_conf_parsing(tmp_path):
    conf = tmp_path / "ifaces.conf"
    conf.write_text(
        "# header\n\nexport WAN_IFACE='end0'\nLAN_INTERFACES=\"eth1 eth2\"\n"
        "1BAD=x\nIFACE_DETECT_STATUS=ok\nnoequals\n",
        encoding="utf-8",
    )
    assert cfgmod._read_wan_iface_from_interfaces_conf(str(conf)) == "end0"
    roles = cfgmod.read_interface_roles(str(conf))
    assert roles["WAN_IFACE"] == "end0" and "1BAD" not in roles
    assert cfgmod.resolve_lan_interfaces(interfaces_conf=str(conf)) == [
        "eth1",
        "eth2",
    ]
    old = tmp_path / "old.conf"
    old.write_text("WAN_IFACE=\n", encoding="utf-8")
    assert cfgmod._read_wan_iface_from_interfaces_conf(str(old)) is None
    assert cfgmod.read_interface_roles(str(old))["IFACE_DETECT_STATUS"] == "partial"
    nokey = tmp_path / "nokey.conf"
    nokey.write_text("OTHER=1\n", encoding="utf-8")
    assert cfgmod._read_wan_iface_from_interfaces_conf(str(nokey)) is None
    missing = str(tmp_path / "missing")
    assert cfgmod._read_wan_iface_from_interfaces_conf(missing) is None
    assert cfgmod.read_interface_roles(missing) == {}


def test_resolve_wan_interface_precedence(tmp_path, sysconf, monkeypatch):
    monkeypatch.setitem(cfgmod._wan_interface_cache, "name", None)
    sysfs = _make_sysfs(tmp_path / "net", {"eth1": "wired"})
    conf = tmp_path / "ifaces.conf"
    sysconf["WAN_INTERFACE"] = "wan9"
    kw = {"interfaces_conf": str(conf), "sysfs_root": str(sysfs), "use_cache": False}
    assert cfgmod.resolve_wan_interface(**kw) == "wan9"
    sysconf["WAN_INTERFACE"] = "bad name!"
    conf.write_text("WAN_IFACE=end7\n", encoding="utf-8")
    assert cfgmod.resolve_wan_interface(**kw) == "end7"
    conf.unlink()
    assert cfgmod.resolve_wan_interface(**kw) == "eth1"
    empty = tmp_path / "empty"
    empty.mkdir()
    kw["sysfs_root"] = str(empty)
    assert cfgmod.resolve_wan_interface(**kw) == cfgmod.WAN_INTERFACE_FALLBACK
    conf.write_text("IFACE_DETECT_STATUS=ok\nIFACE_TOPOLOGY=wifi-only\n", "utf-8")
    assert cfgmod.resolve_wan_interface(**kw) == cfgmod.WAN_INTERFACE_FALLBACK
    assert cfgmod.resolve_wan_interface_optional(interfaces_conf=str(conf)) is None


def test_resolve_wan_interface_cache(tmp_path, sysconf, monkeypatch):
    monkeypatch.setitem(cfgmod._wan_interface_cache, "name", None)
    sysfs = _make_sysfs(tmp_path / "net", {"eth1": "wired", "eth3": "wired"})
    conf = str(tmp_path / "none.conf")
    assert cfgmod.resolve_wan_interface(
        interfaces_conf=conf, sysfs_root=str(sysfs)
    ) == ("eth1")
    assert cfgmod._wan_interface_cache["name"] == "eth1"
    sysconf["WAN_INTERFACE"] = "eth3"
    assert cfgmod.resolve_wan_interface(
        interfaces_conf=conf, sysfs_root=str(sysfs)
    ) == ("eth1")
    import shutil

    shutil.rmtree(sysfs / "eth1")
    assert cfgmod.resolve_wan_interface(
        interfaces_conf=conf, sysfs_root=str(sysfs)
    ) == ("eth3")
    sysconf["WAN_INTERFACE"] = "wan0"
    assert cfgmod.resolve_wan_interface_optional(interfaces_conf=conf) is not None


def test_optional_wan_resolver_follows_role_file_after_failover(tmp_path, monkeypatch):
    conf = tmp_path / "roles"
    previous = Mock(return_value="wanv42")
    monkeypatch.setattr(cfgmod, "resolve_wan_interface", previous)

    conf.write_text("IFACE_DETECT_STATUS=ok\nWAN_IFACE=eth0\nWAN_L3_IFACE=wanv42\n")
    assert cfgmod.resolve_wan_interface_optional(interfaces_conf=str(conf)) == "wanv42"
    conf.write_text("IFACE_DETECT_STATUS=ok\nWAN_IFACE=eth1\nWAN_L3_IFACE=eth1\n")
    assert cfgmod.resolve_wan_interface_optional(interfaces_conf=str(conf)) == "eth1"
    previous.assert_not_called()
    conf.write_text("WAN_IFACE=eth1\nWAN_L3_IFACE=unsafe name\n")
    assert cfgmod.resolve_wan_interface_optional(interfaces_conf=str(conf)) == "wanv42"
    previous.assert_called_once_with(interfaces_conf=str(conf))


@pytest.fixture
def net():
    return cfgmod.get_config().network


def test_network_list_properties(net, monkeypatch):
    monkeypatch.setattr(net, "PKI_REVOCATION_DOMAINS", " A.com, a.com ,b.com,,")
    monkeypatch.setattr(
        net, "PUSH_SERVICE_DOMAINS", "fcm.googleapis.com,FCM.googleapis.com"
    )
    monkeypatch.setattr(net, "PUSH_EGRESS_FCM_PORTS", "5228, 5229,,")
    monkeypatch.setattr(net, "BROWSER_OS_ALLOW_DOMAINS", "x.com,X.com,y.com")
    monkeypatch.setattr(net, "BROWSER_OS_ALLOW_CIDRS", "17.0.0.0/8, ,10.0.0.0/8")
    monkeypatch.setattr(net, "BROWSER_OS_ALLOW_PORTS", "80,443")
    assert net.pki_revocation_domains_list == ["a.com", "b.com"]
    assert net.push_service_domains_list == ["fcm.googleapis.com"]
    assert net.push_egress_fcm_ports_list == ["5228", "5229"]
    assert net.browser_os_allow_domains_list == ["x.com", "y.com"]
    assert net.browser_os_allow_cidrs_list == ["17.0.0.0/8", "10.0.0.0/8"]
    assert net.browser_os_allow_ports_list == ["80", "443"]


def test_allowed_zones_includes_live_zones(net, monkeypatch):
    from api.network import zones

    fake = types.SimpleNamespace(_initialized=True, zones={"lab": object()})
    monkeypatch.setattr(zones, "zone_manager", fake)
    assert "lab" in net.allowed_zones()
    assert set(net.ALLOWED_ZONES) <= net.allowed_zones()
    monkeypatch.setattr(zones, "zone_manager", types.SimpleNamespace(_initialized=True))
    assert net.allowed_zones() == set(net.ALLOWED_ZONES)


@pytest.fixture
def ula_path(tmp_path, monkeypatch):
    target = tmp_path / "gadnet" / "ula_prefix"
    real_path = cfgmod.Path

    def fake_path(p, *rest):
        if str(p) == "/etc/gadnet/ula_prefix":
            return target
        return real_path(p, *rest)

    monkeypatch.setattr(cfgmod, "Path", fake_path)
    return target


def test_ula_prefix_generate_load_and_zone_subnets(net, ula_path, sysconf, monkeypatch):
    monkeypatch.setattr(net, "IPV6_ULA_PREFIX", "")
    prefix = net.get_or_generate_ula_prefix()
    assert prefix.startswith("fd") and prefix.endswith("::/48")
    assert ula_path.read_text().strip() == prefix
    monkeypatch.setattr(net, "IPV6_ULA_PREFIX", "")
    assert net.get_or_generate_ula_prefix() == prefix
    base = prefix.replace("::/48", "")
    assert net.get_zone_ipv6_subnet("admin") == f"{base}:5::/64"
    custom = net.get_zone_ipv6_subnet("lab")
    assert custom.startswith(base) and custom != f"{base}:ff::/64"
    sysconf["IPV6_GUEST_SUBNET"] = "fd00:1:2:3::1/64"
    assert net.get_zone_ipv6_subnet("guest") == "fd00:1:2:3::/64"
    sysconf["IPV6_GUEST_SUBNET"] = "garbage"
    assert net.get_zone_ipv6_subnet("guest") == f"{base}:19::/64"


def test_ula_prefix_unpersistable(net, tmp_path, monkeypatch):
    blocker = tmp_path / "blocker"
    blocker.write_text("x")
    target = blocker / "ula_prefix"
    real_path = cfgmod.Path
    monkeypatch.setattr(
        cfgmod,
        "Path",
        lambda p, *r: (
            target if str(p) == "/etc/gadnet/ula_prefix" else real_path(p, *r)
        ),
    )
    monkeypatch.setattr(net, "IPV6_ULA_PREFIX", "")
    prefix = net.get_or_generate_ula_prefix()
    assert prefix.startswith("fd")
    monkeypatch.setattr(
        cfgmod.NetworkConfig, "get_or_generate_ula_prefix", lambda self: ""
    )
    assert net.get_zone_ipv6_subnet("trusted") == ""


@pytest.fixture
def app_cfg():
    return cfgmod.get_config()


def test_app_config_get_and_flags(app_cfg, monkeypatch):
    assert app_cfg.get("security.JWT_ALGORITHM") == "HS256"
    assert app_cfg.get("security.nope", "d") == "d"

    class Explodes:
        def __getattr__(self, name):
            raise RuntimeError("x")

    monkeypatch.setattr(app_cfg, "pwa", types.SimpleNamespace(bad=Explodes()))
    assert app_cfg.get("pwa.bad.anything", "fallback") == "fallback"
    monkeypatch.setenv("ZT_DEBUG", "true")
    assert app_cfg.debug_mode is True and app_cfg.DEBUG is True
    monkeypatch.setenv("ZT_DEBUG", "false")
    assert app_cfg.debug_mode is False


def test_debug_mode_denied_in_production(app_cfg, monkeypatch):
    monkeypatch.setattr(cfgmod, "IS_PRODUCTION", True)
    monkeypatch.setenv("ZT_DEBUG", "true")
    monkeypatch.setattr(app_cfg, "_security_violations", [], raising=False)
    assert app_cfg.debug_mode is False
    assert app_cfg._security_violations[-1]["type"] == "debug_mode_attempt"


def test_frontend_debug_mode(app_cfg, sysconf, monkeypatch):
    from api.dev import seed

    monkeypatch.setattr(seed, "_seed_is_enabled", lambda: True)
    assert app_cfg.frontend_debug_mode is True
    monkeypatch.setattr(seed, "_seed_is_enabled", lambda: False)
    assert app_cfg.frontend_debug_mode is False
    sysconf["DEBUG_MODE"] = "true"
    assert app_cfg.frontend_debug_mode is True


def _summary(**over):
    base = {
        "environment": "development",
        "total_variables_checked": 3,
        "errors": 1,
        "warnings": 0,
        "security_compliant": False,
        "security_failures": [{"variable": "X", "message": "m"}],
        "critical_issues": [{"variable": "Y", "message": "n"}],
        "critical_failures": 0,
        "deployment_readiness": {
            "status": "BLOCKED",
            "reason": "r",
            "can_deploy": False,
        },
        "recommendations": [{"variable": "Z", "message": "o"}],
    }
    base.update(over)
    return base


@pytest.fixture
def validator(monkeypatch):
    from api.infrastructure.configuration import env_validator as ev

    state = {"valid": False, "summary": _summary()}
    fake = types.SimpleNamespace(
        validate_all=lambda: (state["valid"], []),
        get_validation_summary=lambda: state["summary"],
    )
    monkeypatch.setattr(ev, "env_validator", fake)
    return state


def test_validate_environment_paths(app_cfg, validator, monkeypatch):
    monkeypatch.setattr(app_cfg, "_validation_summary", None, raising=False)
    assert app_cfg.validate_environment() is False
    assert app_cfg.get_validation_summary()["deployment_readiness"]["status"] == (
        "BLOCKED"
    )
    monkeypatch.setattr(cfgmod, "IS_PRODUCTION", True)
    with pytest.raises(RuntimeError, match="Environment validation failed: r"):
        app_cfg.validate_environment()
    monkeypatch.setattr(cfgmod, "IS_PRODUCTION", False)
    validator["valid"] = True
    validator["summary"] = _summary(
        security_compliant=True,
        deployment_readiness={"status": "OK", "reason": "", "can_deploy": True},
    )
    assert app_cfg.validate_environment() is True


def test_validate_environment_system_failure(app_cfg, monkeypatch):
    from api.infrastructure.configuration import env_validator as ev

    def boom():
        raise OSError("validator broken")

    monkeypatch.setattr(ev, "env_validator", types.SimpleNamespace(validate_all=boom))
    assert app_cfg.validate_environment() is False
    monkeypatch.setattr(cfgmod, "IS_PRODUCTION", True)
    with pytest.raises(RuntimeError, match="validation system failed"):
        app_cfg.validate_environment()


def test_get_validation_summary_default():
    obj = cfgmod.AppConfig.__new__(cfgmod.AppConfig)
    assert obj.get_validation_summary()["environment"] == "unknown"


def test_runtime_security_validation(app_cfg, monkeypatch):
    assert app_cfg._validate_runtime_security() is True
    monkeypatch.setattr(cfgmod, "IS_PRODUCTION", True)
    monkeypatch.setenv("ZT_DEBUG", "false")
    monkeypatch.setattr(app_cfg.security, "ENCRYPT_REDIS_DATA", True)
    for name in (
        "ENHANCED_WEBAUTHN_ENABLED",
        "STRICT_VALIDATION_ENABLED",
        "CRYPTO_SIGNATURE_VERIFICATION",
        "ANTI_REPLAY_PROTECTION",
        "ENHANCED_AUDIT_LOGGING",
        "SESSION_BINDING_ENABLED",
        "CSRF_PROTECTION_ENABLED",
    ):
        monkeypatch.setattr(app_cfg.security, name, True)
    assert app_cfg._validate_runtime_security() is True
    monkeypatch.setattr(app_cfg.security, "SESSION_BINDING_ENABLED", False)
    monkeypatch.setattr(app_cfg, "_security_violations", [], raising=False)
    assert app_cfg._validate_runtime_security() is False
    assert app_cfg._security_violations[-1]["type"] == "runtime_security_failure"
    monkeypatch.setattr(app_cfg.security, "ENCRYPT_REDIS_DATA", False)
    with pytest.raises(RuntimeError, match="ENCRYPT_REDIS_DATA"):
        app_cfg._validate_runtime_security()


@pytest.fixture
def fresh_config(monkeypatch):
    from api.infrastructure.security import crypto_utils

    monkeypatch.setattr(crypto_utils, "_config", crypto_utils._config)
    monkeypatch.setattr(cfgmod, "_config_instance", None)


def test_get_config_creates_instance(fresh_config, monkeypatch):
    calls = []

    def fake_validate(self):
        calls.append("validate")
        return False

    monkeypatch.setattr(cfgmod.AppConfig, "validate_environment", fake_validate)
    from api.infrastructure.security import crypto_utils

    created = cfgmod.get_config()
    assert isinstance(created, cfgmod.AppConfig)
    assert cfgmod.get_config() is created
    assert calls == ["validate"]
    assert crypto_utils._config is created


def test_get_config_validation_errors(fresh_config, monkeypatch):

    def runtime(self):
        raise RuntimeError("prod abort")

    monkeypatch.setattr(cfgmod.AppConfig, "validate_environment", runtime)
    with pytest.raises(RuntimeError, match="prod abort"):
        cfgmod.get_config()

    monkeypatch.setattr(cfgmod, "_config_instance", None)

    def other(self):
        raise ValueError("odd")

    monkeypatch.setattr(cfgmod.AppConfig, "validate_environment", other)
    assert isinstance(cfgmod.get_config(), cfgmod.AppConfig)


def test_get_config_construction_failure(fresh_config, monkeypatch):

    def broken_init(self):
        raise ValueError("bad settings")

    monkeypatch.setattr(cfgmod.AppConfig, "__init__", broken_init)
    with pytest.raises(ValueError, match="bad settings"):
        cfgmod.get_config()


def test_get_config_before_env_loaded(fresh_config, monkeypatch):
    import api.core.startup_state as ss

    monkeypatch.setattr(ss, "get_phase", lambda: ss.StartupPhase.NOT_STARTED)

    def refuse():
        raise RuntimeError("env not ready")

    monkeypatch.setattr(ss, "assert_env_ready", refuse)
    with pytest.raises(RuntimeError, match="env not ready"):
        cfgmod.get_config()


def test_initialize_crypto_utils_import_error(monkeypatch):
    import builtins

    real_import = builtins.__import__

    def fake_import(name, globals=None, locals=None, fromlist=(), level=0):
        if fromlist and "set_config" in fromlist:
            raise ImportError("no crypto")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    assert cfgmod._initialize_crypto_utils(object()) is None


def test_validate_environment_critical_failures_abort(app_cfg, validator):
    validator["summary"] = _summary(critical_failures=2)
    with pytest.raises(RuntimeError, match="Environment validation failed"):
        app_cfg.validate_environment()


@pytest.mark.parametrize("production", [False, True])
def test_validation_system_failure_invalidates_cached_success(
    app_cfg, validator, monkeypatch, production
):
    from api.infrastructure.configuration import env_validator as ev

    validator["valid"] = True
    validator["summary"] = _summary(
        security_compliant=True,
        deployment_readiness={"status": "READY", "can_deploy": True},
    )
    assert app_cfg.validate_environment() is True
    previous = app_cfg.get_validation_summary()
    assert previous["deployment_readiness"]["can_deploy"] is True

    def fail():
        raise OSError("synthetic validator failure")

    monkeypatch.setattr(cfgmod, "IS_PRODUCTION", production)
    monkeypatch.setattr(ev, "env_validator", types.SimpleNamespace(validate_all=fail))
    if production:
        with pytest.raises(RuntimeError, match="validation system failed"):
            app_cfg.validate_environment()
    else:
        assert app_cfg.validate_environment() is False
    assert (
        app_cfg.get_validation_summary()["deployment_readiness"]["can_deploy"] is False
    )
    assert previous["deployment_readiness"]["can_deploy"] is True


def test_validation_abort_replaces_cached_success_with_current_failure(
    app_cfg, validator
):
    validator["valid"] = True
    validator["summary"] = _summary(
        security_compliant=True,
        deployment_readiness={"status": "READY", "can_deploy": True},
    )
    assert app_cfg.validate_environment() is True
    previous = app_cfg.get_validation_summary()
    validator["valid"] = False
    validator["summary"] = _summary(critical_failures=1)
    with pytest.raises(RuntimeError, match="Environment validation failed"):
        app_cfg.validate_environment()
    assert (
        app_cfg.get_validation_summary()["deployment_readiness"]["can_deploy"] is False
    )
    assert app_cfg.get_validation_summary()["critical_failures"] == 1
    assert previous["deployment_readiness"]["can_deploy"] is True


@pytest.mark.parametrize("production", [False, True])
@pytest.mark.parametrize("readiness", [False, None, 1, "true"])
def test_environment_validation_requires_explicit_deployment_readiness(
    app_cfg, validator, monkeypatch, production, readiness
):
    monkeypatch.setattr(cfgmod, "IS_PRODUCTION", production)
    validator["valid"] = True
    validator["summary"] = _summary(
        errors=0,
        security_compliant=True,
        security_failures=[],
        critical_issues=[],
        deployment_readiness={
            "status": "PRODUCTION_NOT_READY",
            "reason": "Production-specific requirements not met",
            "can_deploy": readiness,
        },
    )
    if production:
        with pytest.raises(
            RuntimeError, match="Production-specific requirements not met"
        ):
            app_cfg.validate_environment()
    else:
        assert app_cfg.validate_environment() is False
    assert app_cfg.get_validation_summary() == validator["summary"]
