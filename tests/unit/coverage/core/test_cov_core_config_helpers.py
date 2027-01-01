from __future__ import annotations

import os

import pytest

from api.core import config as cfgmod


@pytest.fixture
def sysconf(monkeypatch):
    data: dict[str, str] = {}
    monkeypatch.setattr(cfgmod, "SYSTEM_CONFIG", data)
    return data


@pytest.mark.parametrize(
    "value,expected",
    [("staging", "staging"), (" Testing ", "testing"), ("bogus", "production")],
)
def test_get_environment(monkeypatch, value, expected):
    monkeypatch.setenv("ZT_ENVIRONMENT", value)
    assert cfgmod._get_environment() == expected


def test_resolve_env_file(monkeypatch):
    monkeypatch.setenv("GADNET_DEV_ENV_FILE", "/x/dev.env")
    assert cfgmod._resolve_env_file() == "/x/dev.env"
    monkeypatch.delenv("GADNET_DEV_ENV_FILE")
    monkeypatch.setattr(cfgmod.os.path, "exists", lambda p: p == "/opt/gadnet/.env")
    assert cfgmod._resolve_env_file() == "/opt/gadnet/.env"
    monkeypatch.setattr(cfgmod.os.path, "exists", lambda p: False)
    assert cfgmod._resolve_env_file() == ".env"


def test_load_system_conf_parses_shell_syntax(tmp_path, monkeypatch, capsys):
    conf = tmp_path / "system.conf"
    lines = (
        "# comment",
        "",
        'export A="quoted" # trailing',
        'B="unterminated',
        "C='single' # x",
        "D='open",
        "E=plain value # inline",
        "F=bare",
        "no_equals_line",
    )
    conf.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    real_exists = os.path.exists
    monkeypatch.setattr(
        cfgmod.os.path,
        "exists",
        lambda p: p == "/etc/gadnet/system.conf" or real_exists(p),
    )
    real_open = open

    def fake_open(p, *a, **kw):
        if p == "/etc/gadnet/system.conf":
            return real_open(conf, *a, **kw)
        return real_open(p, *a, **kw)

    monkeypatch.setattr("builtins.open", fake_open)
    monkeypatch.setenv("GADNET_SYSTEM_CONF_VERBOSE", "1")
    parsed = cfgmod._load_system_conf()
    assert parsed == {
        "A": "quoted",
        "B": "unterminated",
        "C": "single",
        "D": "open",
        "E": "plain value",
        "F": "bare",
    }
    assert "Loaded 6 settings" in capsys.readouterr().err


def test_load_system_conf_error_and_empty(monkeypatch, capsys):
    monkeypatch.setattr(cfgmod.os.path, "exists", lambda p: True)

    def boom(*a, **kw):
        raise OSError("denied")

    monkeypatch.setattr("builtins.open", boom)
    assert cfgmod._load_system_conf() == {}
    err = capsys.readouterr().err
    assert "Error loading" in err and "No config loaded" in err


def test_find_system_conf_path(monkeypatch):
    monkeypatch.setattr(
        cfgmod.os.path, "exists", lambda p: p == "/opt/gadnet/config/system.conf"
    )
    assert cfgmod._find_system_conf_path() == "/opt/gadnet/config/system.conf"
    monkeypatch.setattr(cfgmod.os.path, "exists", lambda p: False)
    assert cfgmod._find_system_conf_path() is None


@pytest.mark.parametrize(
    "raw,vtype,default,expected",
    [
        ("yes", bool, False, True),
        ("off", bool, True, False),
        (1, bool, False, True),
        ("12", int, 0, 12),
        ("x", int, 7, 7),
        ("1.5", float, 0.0, 1.5),
        ("nan?", float, 2.0, 2.0),
        (5, str, "", "5"),
    ],
)
def test_get_system_value_types(sysconf, raw, vtype, default, expected):
    sysconf["K"] = raw
    assert cfgmod._get_system_value("K", default, vtype) == expected


def test_get_system_value_missing(sysconf):
    assert cfgmod._get_system_value("MISSING", "d") == "d"
    assert cfgmod._get_system_value("MISSING") is None


def test_router_hostnames(sysconf):
    sysconf.update({"GADNET_HOSTNAME": "home.lan", "LEGACY_HOSTNAME": "Old"})
    assert cfgmod.router_hostname() == "home.lan"
    assert cfgmod.legacy_router_hostname() == "old"
    names = cfgmod.router_host_names()
    assert names[0] == "home.lan" and "admin.old" in names
    assert "onboarding.home.lan" in names
    assert "old" not in cfgmod.router_host_names(include_legacy=False)
    sysconf["LEGACY_HOSTNAME"] = "HOME.LAN"
    assert cfgmod.legacy_router_hostname() == ""


def test_system_json_dict(sysconf):
    assert cfgmod._get_system_json_dict("J", {"a": 1}) == {"a": 1}
    sysconf["J"] = '{"z": 2}'
    assert cfgmod._get_system_json_dict("J") == {"z": 2}
    sysconf["J"] = "[1, 2]"
    assert cfgmod._get_system_json_dict("J", {"d": 0}) == {"d": 0}
    sysconf["J"] = "{bad"
    assert cfgmod._get_system_json_dict("J") == {}
    sysconf["J"] = {"already": True}
    assert cfgmod._get_system_json_dict("J") == {"already": True}


@pytest.mark.parametrize(
    "value,expected",
    [
        ("/push/", "/push"),
        ("/", "/notifications"),
        ("", "/notifications"),
        ("/a?b", "/notifications"),
        ("/admin/x", "/notifications"),
        ("/static", "/notifications"),
    ],
)
def test_webpush_page_path(sysconf, value, expected):
    sysconf["WEBPUSH_PAGE_PATH"] = value
    assert cfgmod.get_webpush_page_path() == expected


def test_faq_page_path_collisions(sysconf):
    sysconf["WEBPUSH_PAGE_PATH"] = "/help"
    sysconf["FAQ_PAGE_PATH"] = "/help"
    assert cfgmod.get_faq_page_path() == "/faq"
    sysconf["FAQ_PAGE_PATH"] = "/help/faq"
    assert cfgmod.get_faq_page_path() == "/faq"
    sysconf["FAQ_PAGE_PATH"] = "/questions"
    assert cfgmod.get_faq_page_path() == "/questions"


def test_data_and_log_dirs(sysconf, monkeypatch):
    monkeypatch.setenv("ZT_DATA_DIR", "/d")
    monkeypatch.setenv("ZT_LOG_DIR", "/l")
    assert cfgmod._resolve_data_dir() == "/d"
    assert cfgmod._resolve_log_dir() == "/l"
    monkeypatch.delenv("ZT_DATA_DIR")
    monkeypatch.delenv("ZT_LOG_DIR")
    monkeypatch.setattr(cfgmod, "IS_WINDOWS", True)
    assert cfgmod._resolve_data_dir() == "./data"
    assert cfgmod._resolve_log_dir() == "./logs"
    monkeypatch.setattr(cfgmod, "IS_WINDOWS", False)
    sysconf["GADNET_LIB_DIR"] = "/srv/lib"
    assert cfgmod._resolve_data_dir() == "/srv/lib"
    assert cfgmod._data_subpath("x") == os.path.join("/srv/lib", "x")
    assert cfgmod._resolve_log_dir() == "/var/log/gadnet"
    assert cfgmod._log_subpath("api.log") == os.path.join("/var/log/gadnet", "api.log")


@pytest.mark.parametrize(
    "key,value",
    [
        ("lower", "v"),
        ("A-B", "v"),
        (None, "v"),
        ("KEY", 5),
        ("KEY", 'a"b'),
        ("KEY", "$(id)"),
        ("KEY", "line\nbreak"),
    ],
)
def test_assert_safe_conf_value_rejects(key, value):
    with pytest.raises(ValueError):
        cfgmod._assert_safe_conf_value(key, value)


def test_set_system_value_replaces_and_appends(tmp_path, sysconf, monkeypatch):
    conf = tmp_path / "system.conf"
    conf.write_text('export NETWORK_MODE="flat"\nOTHER=1\n', encoding="utf-8")
    monkeypatch.setattr(cfgmod, "_find_system_conf_path", lambda: str(conf))
    scheduled = []
    from api.infrastructure.system import lbu_debounce

    monkeypatch.setattr(
        lbu_debounce, "schedule_lbu_commit_debounced", lambda r: scheduled.append(r)
    )
    cfgmod._set_system_value("NETWORK_MODE", "vlan")
    cfgmod._set_system_value("NEW_KEY", "x y")
    text = conf.read_text(encoding="utf-8")
    assert text == 'export NETWORK_MODE="vlan"\nOTHER=1\nexport NEW_KEY="x y"\n'
    assert sysconf == {"NETWORK_MODE": "vlan", "NEW_KEY": "x y"}
    assert scheduled == [
        "system.conf write (NETWORK_MODE)",
        "system.conf write (NEW_KEY)",
    ]
    assert list(tmp_path.glob(".system.conf.*")) == []


def test_set_system_value_without_file(monkeypatch):
    monkeypatch.setattr(cfgmod, "_find_system_conf_path", lambda: None)
    with pytest.raises(FileNotFoundError):
        cfgmod._set_system_value("KEY", "v")


def test_write_conf_atomic_privileged_path(tmp_path, monkeypatch):
    target = tmp_path / "system.conf"
    target.write_text("old", encoding="utf-8")
    monkeypatch.setattr(cfgmod, "IS_WINDOWS", False)
    monkeypatch.setattr(cfgmod, "IS_DEVELOPMENT", False)
    from api.infrastructure.system import privileged

    moves, chowns = [], []
    stage_dir = tmp_path / "stage"
    stage_dir.mkdir()
    real_mkstemp = __import__("tempfile").mkstemp

    def fake_mkstemp(prefix, suffix, dir):
        return real_mkstemp(prefix=prefix, suffix=suffix, dir=str(stage_dir))

    monkeypatch.setattr("tempfile.mkstemp", fake_mkstemp)

    def fake_move(src, dst):
        moves.append((src, dst))
        os.replace(src, dst)

    def fake_chown(owner, path):
        chowns.append((owner, path))
        raise OSError("not root")

    monkeypatch.setattr(privileged, "priv_move", fake_move)
    monkeypatch.setattr(privileged, "priv_chown", fake_chown)
    cfgmod._write_system_conf_atomic(str(target), b"new")
    assert target.read_bytes() == b"new"
    assert moves[0][1] == str(target)
    assert chowns == [("root:gadnet", str(target))]

    def failing_move(src, dst):
        raise OSError("doas refused")

    monkeypatch.setattr(privileged, "priv_move", failing_move)
    cfgmod._write_system_conf_atomic(str(target), b"fallback")
    assert target.read_bytes() == b"fallback"
    assert list(stage_dir.iterdir()) == []


def test_write_conf_atomic_direct_rename_failure(tmp_path, monkeypatch):
    target = tmp_path / "missing" / "system.conf"
    (tmp_path / "missing").mkdir()
    monkeypatch.setattr(cfgmod, "IS_WINDOWS", True)

    def bad_replace(a, b):
        raise OSError("busy")

    monkeypatch.setattr(cfgmod.os, "replace", bad_replace)
    with pytest.raises(OSError, match="busy"):
        cfgmod._write_system_conf_atomic(str(target), b"x")
    assert list((tmp_path / "missing").iterdir()) == []


def test_secure_key_generation_and_strength():
    key = cfgmod._generate_secure_key(32)
    assert len(key) >= 32 and any(c in "!@#$%^&*" for c in key)
    assert cfgmod._validate_key_strength(key) is True
    assert cfgmod._validate_key_strength("short") is False
    assert cfgmod._validate_key_strength("a" * 40) is False
    assert cfgmod._validate_key_strength("abcdefghijklmnopqrstuvwxyzabcdefgh") is False
    assert cfgmod._calculate_entropy("aaaa") == 0.0


_KEY_GETTERS = [
    ("_get_persistent_jwt_key", "JWT_SECRET_KEY", "jwt_key", 32),
    ("_get_persistent_encryption_key", "ENCRYPTION_KEY", "encryption_key", 32),
    ("_get_persistent_pin_pepper", "ZT_PIN_PEPPER", "pin_pepper", 16),
    ("_get_persistent_pin_hmac_secret", "ZT_PIN_HMAC_SECRET", "pin_hmac_secret", 32),
]


@pytest.fixture
def key_env(monkeypatch):
    monkeypatch.setattr(cfgmod, "_persistent_key_cache", {})
    persisted = []
    from api.infrastructure.persistence import secret_persistence

    monkeypatch.setattr(
        secret_persistence,
        "persist_secret_to_env",
        lambda name, value: persisted.append((name, value)),
    )
    return persisted


@pytest.mark.parametrize("func,env,cache_key,min_len", _KEY_GETTERS)
def test_persistent_key_from_env_and_cache(
    key_env, monkeypatch, func, env, cache_key, min_len
):
    value = "Aa1!" * 12
    monkeypatch.setenv(env, value)
    assert getattr(cfgmod, func)() == value
    monkeypatch.setenv(env, "changed" * 10)
    assert getattr(cfgmod, func)() == value
    assert cfgmod._persistent_key_cache[cache_key] == value
    cfgmod._persistent_key_cache.clear()
    monkeypatch.setenv(env, "x" * (min_len - 1))
    with pytest.raises(ValueError, match="at least"):
        getattr(cfgmod, func)()


@pytest.mark.parametrize("func,env,cache_key,min_len", _KEY_GETTERS)
def test_persistent_key_first_boot_generates(
    key_env, monkeypatch, func, env, cache_key, min_len
):
    monkeypatch.delenv(env, raising=False)
    from api.startup import first_boot

    monkeypatch.setattr(first_boot, "is_first_boot", lambda: True)
    value = getattr(cfgmod, func)()
    assert key_env == [(env, value)] and len(value) >= min_len
    cfgmod._persistent_key_cache.clear()
    monkeypatch.setattr(first_boot, "is_first_boot", lambda: False)
    with pytest.raises(ValueError, match="missing"):
        getattr(cfgmod, func)()


@pytest.mark.parametrize("func,env,cache_key,min_len", _KEY_GETTERS)
def test_persistent_key_first_boot_persist_failure(
    monkeypatch, func, env, cache_key, min_len
):
    monkeypatch.setattr(cfgmod, "_persistent_key_cache", {})
    monkeypatch.delenv(env, raising=False)
    from api.infrastructure.persistence import secret_persistence
    from api.startup import first_boot

    monkeypatch.setattr(first_boot, "is_first_boot", lambda: True)

    def boom(name, value):
        raise OSError("read-only")

    monkeypatch.setattr(secret_persistence, "persist_secret_to_env", boom)
    with pytest.raises(RuntimeError, match="FIRST BOOT ERROR"):
        getattr(cfgmod, func)()


@pytest.mark.parametrize("func,env", [(f, e) for f, e, _, _ in _KEY_GETTERS[:2]])
def test_persistent_key_weak_in_production(key_env, monkeypatch, func, env):
    monkeypatch.setattr(cfgmod, "IS_PRODUCTION", True)
    monkeypatch.setenv(env, "a" * 40)
    with pytest.raises(ValueError, match="insufficient entropy"):
        getattr(cfgmod, func)()


def test_redis_password(monkeypatch):
    monkeypatch.setenv("REDIS_PASSWORD", "")
    assert cfgmod._get_redis_password() == ""
    monkeypatch.setattr(cfgmod, "IS_PRODUCTION", True)
    with pytest.raises(ValueError, match="must be set"):
        cfgmod._get_redis_password()
    monkeypatch.setenv("REDIS_PASSWORD", "short")
    assert cfgmod._get_redis_password() == "short"
    monkeypatch.setenv("REDIS_PASSWORD", "x" * 20)
    assert cfgmod._get_redis_password() == "x" * 20


def test_redis_password_common_rejected_in_production(monkeypatch):
    monkeypatch.setattr(cfgmod, "IS_PRODUCTION", True)
    monkeypatch.setenv("REDIS_PASSWORD", "password")
    with pytest.raises(ValueError, match="too common"):
        cfgmod._get_redis_password()


@pytest.fixture
def overlay_dir(tmp_path, monkeypatch, sysconf):
    monkeypatch.setattr(
        cfgmod, "_printing_overlay_path", lambda name: str(tmp_path / name)
    )
    monkeypatch.setattr(
        cfgmod, "_get_pq_listener_override_path", lambda: str(tmp_path / "pq")
    )
    monkeypatch.setattr(
        cfgmod,
        "_get_mdns_reflector_override_path",
        lambda: str(tmp_path / "mdns"),
    )
    return tmp_path


def test_override_paths_by_platform(monkeypatch):
    monkeypatch.setattr(cfgmod, "IS_WINDOWS", False)
    monkeypatch.setattr(cfgmod, "IS_DEVELOPMENT", False)
    assert cfgmod._get_pq_listener_override_path() == (
        "/etc/gadnet/config/pq_listener_enabled"
    )
    assert cfgmod._get_mdns_reflector_override_path() == (
        "/etc/gadnet/config/mdns_reflector_enabled"
    )
    assert cfgmod._printing_overlay_path("x") == "/etc/gadnet/config/x"
    monkeypatch.setattr(cfgmod, "IS_WINDOWS", True)
    assert cfgmod._printing_overlay_path("x").endswith(os.path.join("config", "x"))
    assert cfgmod._get_mdns_reflector_override_path().endswith("mdns_reflector_enabled")


@pytest.mark.parametrize(
    "resolver,fname,conf_key",
    [
        ("_resolve_pq_listener_enabled", "pq", "PQ_LISTENER_ENABLED"),
        ("_resolve_mdns_reflector_enabled", "mdns", "MDNS_REFLECTOR_ENABLED"),
    ],
)
def test_bool_override_files(overlay_dir, sysconf, resolver, fname, conf_key):
    fn = getattr(cfgmod, resolver)
    assert fn() is False
    sysconf[conf_key] = "true"
    assert fn() is True
    (overlay_dir / fname).write_text("0")
    assert fn() is False
    (overlay_dir / fname).write_text("on")
    assert fn() is True
    (overlay_dir / fname).write_text("maybe")
    assert fn() is True


def test_bool_override_unreadable(overlay_dir, monkeypatch, sysconf):
    (overlay_dir / "pq").write_text("1")
    (overlay_dir / "mdns").write_text("1")
    real_open = open

    def fake_open(p, *a, **kw):
        if str(p).startswith(str(overlay_dir)):
            raise OSError("denied")
        return real_open(p, *a, **kw)

    monkeypatch.setattr("builtins.open", fake_open)
    assert cfgmod._resolve_pq_listener_enabled() is False
    assert cfgmod._resolve_mdns_reflector_enabled() is False
    assert cfgmod._read_overlay_text("pq") is None


@pytest.mark.parametrize(
    "resolver,overlay,conf_key,valid,default",
    [
        ("_resolve_print_mode", "print_mode", "PRINT_MODE", "audit", "disabled"),
        ("_resolve_camera_mode", "camera_mode", "CAMERA_MODE", "preview", "disabled"),
        (
            "_resolve_printer_upstream_protocol",
            "printer_upstream_protocol",
            "PRINTER_UPSTREAM_PROTOCOL",
            "ipp_unsafe",
            "ipps_verify",
        ),
    ],
)
def test_enum_resolvers(
    overlay_dir, sysconf, resolver, overlay, conf_key, valid, default
):
    fn = getattr(cfgmod, resolver)
    assert fn() == default
    sysconf[conf_key] = valid.upper()
    assert fn() == valid
    sysconf[conf_key] = "typo"
    assert fn() == default
    (overlay_dir / overlay).write_text(valid)
    assert fn() == valid
    (overlay_dir / overlay).write_text("junk")
    assert fn() == default


def test_printing_int_resolvers(overlay_dir, sysconf):
    assert cfgmod._resolve_printer_job_retention_hours() == 72
    assert cfgmod._resolve_printer_daily_page_quota() == 100
    assert cfgmod._resolve_printer_daily_bytes_quota() == 52_428_800
    assert cfgmod._resolve_printer_drain_timeout_sec() == 60
    assert cfgmod._resolve_printer_forward_timeout_sec() == 30
    (overlay_dir / "printer_job_retention_hours").write_text("9999")
    assert cfgmod._resolve_printer_job_retention_hours() == 168
    (overlay_dir / "printer_drain_timeout_sec").write_text("abc")
    assert cfgmod._resolve_printer_drain_timeout_sec() == 60
    sysconf["PRINTER_FORWARD_TIMEOUT_SEC"] = "1"
    assert cfgmod._resolve_printer_forward_timeout_sec() == 5


def test_airprint_resolvers(overlay_dir, sysconf):
    assert cfgmod._resolve_airprint_uuid_stable() is False
    assert cfgmod._resolve_airprint_note() == ""
    assert cfgmod._resolve_airprint_advertised_name() == "GADNET-Printer"
    sysconf.update({"AIRPRINT_NOTE": " hi ", "AIRPRINT_ADVERTISED_NAME": "  "})
    assert cfgmod._resolve_airprint_note() == "hi"
    assert cfgmod._resolve_airprint_advertised_name() == "GADNET-Printer"
    (overlay_dir / "airprint_uuid_stable").write_text("yes")
    (overlay_dir / "airprint_note").write_text(" overlay note ")
    (overlay_dir / "airprint_advertised_name").write_text("Office")
    assert cfgmod._resolve_airprint_uuid_stable() is True
    assert cfgmod._resolve_airprint_note() == "overlay note"
    assert cfgmod._resolve_airprint_advertised_name() == "Office"


def test_sni_mode_and_pki_fqdn(sysconf, monkeypatch):
    assert cfgmod._resolve_sni_mode() == "off"
    sysconf["SNI_MODE"] = "Monitor"
    assert cfgmod._resolve_sni_mode() == "monitor"
    sysconf["SNI_MODE"] = "loud"
    assert cfgmod._resolve_sni_mode() == "off"
    monkeypatch.delenv("ZT_PKI_FQDN", raising=False)
    sysconf["GADNET_HOSTNAME"] = "r.lan"
    assert cfgmod._resolve_pki_fqdn() == "pki.r.lan"
    sysconf["PKI_FQDN"] = "pki.gadnet"
    assert cfgmod._resolve_pki_fqdn() == "pki.gadnet"
    monkeypatch.setenv("ZT_PKI_FQDN", " env.pki ")
    assert cfgmod._resolve_pki_fqdn() == "env.pki"


def test_setup_ap_helpers(sysconf):
    assert cfgmod.get_setup_ap_prefix() == "192.168.100."
    sysconf["SETUP_AP_SUBNET"] = "10.9.8.0/24"
    assert cfgmod.get_setup_ap_prefix() == "10.9.8."
    assert cfgmod.is_setup_ap_ip("10.9.8.7") is True
    assert cfgmod.is_setup_ap_ip("10.9.9.7") is False


def test_module_getattr_guards():
    with pytest.raises(AttributeError):
        cfgmod.__getattr__("does_not_exist")


def test_module_getattr_config_before_init(monkeypatch):
    monkeypatch.setattr(cfgmod, "config", None)
    with pytest.raises(RuntimeError, match="accessed before initialization"):
        cfgmod.__getattr__("config")
