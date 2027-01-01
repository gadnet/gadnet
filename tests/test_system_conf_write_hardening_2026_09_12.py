from __future__ import annotations

import os
import re
import stat
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]

ROOT_SOURCERS = (
    REPO / "router" / "system" / "init.d" / "gadnet-watchdog",
    REPO / "router" / "system" / "init.d" / "gadnet-boot-progress",
    REPO / "router" / "system" / "lbu-hooks" / "99-verify-critical-files.sh",
)

ROOT_NO_SOURCE = ROOT_SOURCERS + (
    REPO / "router" / "system" / "init.d" / "gadnet",
    REPO / "scripts" / "security" / "gadnet-priv.sh",
)

FORBIDDEN_CHARS = ('"', "$", "`", "\\", "\n", "\r", "\0")


@pytest.fixture
def conf(tmp_path, monkeypatch):
    from api.core import config as config_mod
    from api.infrastructure.system import lbu_debounce

    path = tmp_path / "system.conf"
    path.write_text(
        'export GEOBLOCK_ENABLED="false"\nNETWORK_MODE="flat"\n', encoding="utf-8"
    )
    monkeypatch.setattr(config_mod, "_find_system_conf_path", lambda: str(path))
    monkeypatch.setattr(config_mod, "IS_DEVELOPMENT", True)
    monkeypatch.setattr(config_mod, "SYSTEM_CONFIG", dict(config_mod.SYSTEM_CONFIG))
    monkeypatch.setattr(
        lbu_debounce, "schedule_lbu_commit_debounced", lambda reason: None
    )
    return path


def _set(key: str, value: str) -> None:
    from api.core.config import _set_system_value

    _set_system_value(key, value)


def test_parallel_page_writers_preserve_every_change(conf, monkeypatch):
    import time
    from concurrent.futures import ThreadPoolExecutor

    from api.core import config as cfg

    write = cfg._write_system_conf_atomic

    def slow_write(path, payload):
        time.sleep(0.01)
        write(path, payload)

    monkeypatch.setattr(cfg, "_write_system_conf_atomic", slow_write)
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda n: _set(f"PAGE_{n}", str(n)), range(16)))
    text = conf.read_text(encoding="utf-8")
    for n in range(16):
        assert f'export PAGE_{n}="{n}"\n' in text


def test_batch_failure_keeps_disk_and_memory_unchanged(conf, monkeypatch):
    from api.core import config as cfg

    before_disk, before_memory = conf.read_bytes(), dict(cfg.SYSTEM_CONFIG)

    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr(cfg, "_write_system_conf_atomic", fail)
    with pytest.raises(OSError):
        cfg._set_system_values({"GEOBLOCK_ENABLED": "true", "NETWORK_MODE": "vlan"})
    assert conf.read_bytes() == before_disk
    assert before_memory == cfg.SYSTEM_CONFIG


def test_batch_validates_every_value_before_writing(conf):
    from api.core import config as cfg

    before = conf.read_bytes()
    with pytest.raises(ValueError):
        cfg._set_system_values({"NETWORK_MODE": "vlan", "BAD_VALUE": "$(id)"})
    assert conf.read_bytes() == before


def test_duplicate_assignments_cannot_override_saved_value(conf):
    conf.write_text('SNI_MODE="off"\nexport SNI_MODE="hide"\n', encoding="utf-8")
    _set("SNI_MODE", "monitor")
    assert conf.read_text(encoding="utf-8") == (
        'SNI_MODE="monitor"\nexport SNI_MODE="monitor"\n'
    )


def test_append_preserves_unterminated_last_line(conf):
    conf.write_text('NETWORK_MODE="flat"', encoding="utf-8")
    _set("SNI_MODE", "monitor")
    assert conf.read_text(encoding="utf-8") == (
        'NETWORK_MODE="flat"\nexport SNI_MODE="monitor"\n'
    )


def test_stale_form_cannot_overwrite_a_newer_edit(conf):
    from api.core import config as cfg

    _set("NETWORK_MODE", "vlan")
    before = conf.read_bytes()
    with pytest.raises(cfg.SystemConfigConflictError) as exc:
        cfg._set_system_values(
            {"NETWORK_MODE": "auto", "GEOBLOCK_ENABLED": "true"},
            expected_values={"NETWORK_MODE": "flat", "GEOBLOCK_ENABLED": False},
        )
    assert exc.value.keys == ["NETWORK_MODE"]
    assert conf.read_bytes() == before


def test_traffic_mode_epoch_is_atomic_and_changes_only_on_transition(conf, monkeypatch):
    from api.core import config as cfg

    key = cfg.TRAFFIC_ACCT_MODE_EPOCH_KEY
    conf.write_text('TRAFFIC_ACCT_MODE="per-device"\n', encoding="utf-8")
    _set("TRAFFIC_ACCT_MODE", "off")
    disabled = cfg._read_system_conf(str(conf))
    assert disabled["TRAFFIC_ACCT_MODE"] == "off"
    assert re.fullmatch(r"[0-9a-f]{32}", disabled[key])
    assert cfg.SYSTEM_CONFIG[key] == disabled[key]

    _set("TRAFFIC_ACCT_MODE", "off")
    assert cfg._read_system_conf(str(conf))[key] == disabled[key]

    write = cfg._write_system_conf_atomic

    def fail(*_args):
        raise OSError("write failed")

    monkeypatch.setattr(cfg, "_write_system_conf_atomic", fail)
    with pytest.raises(OSError):
        _set("TRAFFIC_ACCT_MODE", "per-device")
    assert cfg._read_system_conf(str(conf)) == disabled
    assert cfg.SYSTEM_CONFIG[key] == disabled[key]

    monkeypatch.setattr(cfg, "_write_system_conf_atomic", write)
    _set("TRAFFIC_ACCT_MODE", "per-device")
    enabled = cfg._read_system_conf(str(conf))
    assert enabled["TRAFFIC_ACCT_MODE"] == "per-device"
    assert enabled[key] != disabled[key]


def test_expected_bool_uses_the_loader_conversion(conf):
    from api.core import config as cfg

    conf.write_text('GEOBLOCK_ENABLED="yes"\n', encoding="utf-8")
    cfg._set_system_values(
        {"GEOBLOCK_ENABLED": "false"}, expected_values={"GEOBLOCK_ENABLED": True}
    )
    assert 'GEOBLOCK_ENABLED="false"' in conf.read_text(encoding="utf-8")


def test_removed_key_is_a_conflict_instead_of_an_unchecked_write(conf):
    from api.core import config as cfg

    with pytest.raises(cfg.SystemConfigConflictError):
        cfg._set_system_values(
            {"SNI_MODE": "monitor"}, expected_values={"SNI_MODE": "hide"}
        )
    assert "SNI_MODE" not in conf.read_text(encoding="utf-8")


def test_absent_key_compares_its_effective_default(conf):
    from api.core import config as cfg

    cfg._set_system_values(
        {"SNI_MODE": "monitor"},
        expected_values={"SNI_MODE": "off"},
        default_values={"SNI_MODE": "off"},
    )
    assert 'SNI_MODE="monitor"' in conf.read_text(encoding="utf-8")


def test_removed_nondefault_key_rejects_stale_edit(conf):
    from api.core import config as cfg

    with pytest.raises(cfg.SystemConfigConflictError):
        cfg._set_system_values(
            {"SNI_MODE": "monitor"},
            expected_values={"SNI_MODE": "hide"},
            default_values={"SNI_MODE": "off"},
        )


@pytest.mark.skipif(sys.platform == "win32", reason="production flock uses Unix fork")
def test_process_writers_share_the_same_lock(conf, monkeypatch):
    import multiprocessing
    import time

    from api.core import config as cfg

    write = cfg._write_system_conf_atomic

    def slow_write(path, payload):
        time.sleep(0.03)
        write(path, payload)

    monkeypatch.setattr(cfg, "_write_system_conf_atomic", slow_write)
    context = multiprocessing.get_context("fork")
    processes = [
        context.Process(target=_set, args=(f"PROCESS_{n}", str(n))) for n in range(6)
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(10)
        if process.is_alive():
            process.terminate()
            process.join()
            pytest.fail("config writer deadlocked")
        assert process.exitcode == 0
    text = conf.read_text(encoding="utf-8")
    for n in range(6):
        assert f'export PROCESS_{n}="{n}"\n' in text


class TestSetSystemValueRejects:
    @pytest.mark.parametrize(
        "ch", FORBIDDEN_CHARS, ids=[repr(c) for c in FORBIDDEN_CHARS]
    )
    def test_forbidden_character_raises_and_leaves_file_untouched(self, conf, ch):
        before = conf.read_bytes()
        with pytest.raises(ValueError, match="forbidden character"):
            _set("UPDATE_SERVER_URL", f"https://a.b/x{ch}y")
        assert conf.read_bytes() == before

    def test_the_audit_payload_is_rejected(self, conf):
        with pytest.raises(ValueError):
            _set("UPDATE_SERVER_URL", "https://a.b/$(sh /tmp/x)")
        assert "$(" not in conf.read_text(encoding="utf-8")

    @pytest.mark.parametrize(
        "key",
        ["lower_case", "1ABC", "A-B", "A B", "", "A=B", "ABC\n", "$PATH"],
    )
    def test_bad_key_raises(self, conf, key):
        before = conf.read_bytes()
        with pytest.raises(ValueError, match="key must match"):
            _set(key, "true")
        assert conf.read_bytes() == before

    def test_non_string_value_raises(self, conf):
        with pytest.raises(ValueError):
            _set("GEOBLOCK_ENABLED", 5)  # type: ignore[arg-type]


class TestSetSystemValueAccepts:
    @pytest.mark.parametrize(
        ("key", "value"),
        [
            ("GEOBLOCK_ENABLED", "true"),
            ("GEOBLOCK_ENABLED", "false"),
            ("NETWORK_MODE", "vlan"),
            ("GEOBLOCK_DIRECTION", "both"),
            ("GEOBLOCK_COUNTRIES", "PL,DE,US"),
            ("ROUTER_IP", "192.168.1.1"),
            ("ADMIN_SUBNET", "10.0.0.0/24"),
            ("TRAFFIC_ACCT_FORENSIC_CONSENT_ADMIN", "admin.user-1_x"),
            ("TRAFFIC_ACCT_FORENSIC_CONSENT_TS", "2026-09-12T10:00:00.123456+00:00"),
            ("TRAFFIC_ACCT_FORENSIC_CONSENT_TS", ""),
            ("UPDATE_SERVER_URL", "https://updates.example.org/manifest.json"),
            ("UPDATE_WINDOW_START", "03:10"),
            ("IPS_ENFORCEMENT_MODE", "auto"),
            ("SNI_MODE", "monitor"),
            ("ZT_C2_BEACON_ENABLED", "true"),
        ],
    )
    def test_value_is_written_quoted(self, conf, key, value):
        _set(key, value)
        lines = conf.read_text(encoding="utf-8").splitlines()
        assert f'{key}="{value}"' in [ln.replace("export ", "", 1) for ln in lines]

    def test_existing_key_keeps_its_prefix_and_position(self, conf):
        _set("GEOBLOCK_ENABLED", "true")
        _set("NETWORK_MODE", "vlan")
        assert conf.read_text(encoding="utf-8") == (
            'export GEOBLOCK_ENABLED="true"\nNETWORK_MODE="vlan"\n'
        )

    def test_new_key_is_appended_with_export(self, conf):
        _set("P2P_BLOCK_ENABLED", "true")
        assert conf.read_text(encoding="utf-8").endswith(
            'export P2P_BLOCK_ENABLED="true"\n'
        )

    def test_in_memory_config_updated(self, conf):
        from api.core import config as config_mod

        _set("SNI_MODE", "hide")
        assert config_mod.SYSTEM_CONFIG["SNI_MODE"] == "hide"


class TestAtomicWrite:
    def test_no_temp_file_left_behind(self, conf):
        _set("GEOBLOCK_ENABLED", "true")
        assert [p.name for p in conf.parent.iterdir()] == ["system.conf"]

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")
    def test_mode_is_preserved_across_the_rename(self, conf):
        conf.chmod(0o640)
        _set("GEOBLOCK_ENABLED", "true")
        assert stat.S_IMODE(conf.stat().st_mode) == 0o640

    def test_failed_rename_leaves_original_intact_and_cleans_temp(
        self, conf, monkeypatch
    ):
        before = conf.read_bytes()

        def boom(src, dst):
            raise OSError("simulated rename failure")

        monkeypatch.setattr(os, "replace", boom)
        with pytest.raises(OSError, match="simulated"):
            _set("GEOBLOCK_ENABLED", "true")
        assert conf.read_bytes() == before
        assert [p.name for p in conf.parent.iterdir()] == ["system.conf"]

    def test_device_path_stages_in_var_tmp_and_moves_privileged(
        self, conf, monkeypatch, tmp_path
    ):
        from api.core import config as config_mod
        from api.infrastructure.system import privileged

        monkeypatch.setattr(config_mod, "IS_DEVELOPMENT", False)
        monkeypatch.setattr(config_mod, "IS_WINDOWS", False)
        staging = tmp_path / "var-tmp"
        staging.mkdir()
        import tempfile

        real_mkstemp = tempfile.mkstemp
        seen: dict[str, object] = {}

        def fake_mkstemp(*args, **kwargs):
            seen["dir"] = kwargs.get("dir")
            kwargs["dir"] = str(staging)
            return real_mkstemp(*args, **kwargs)

        def fake_move(src, dst):
            seen["move"] = (str(src), str(dst))
            os.replace(src, dst)

        def fake_chown(owner, path):
            seen["chown"] = (owner, str(path))

        monkeypatch.setattr(tempfile, "mkstemp", fake_mkstemp)
        monkeypatch.setattr(privileged, "priv_move", fake_move)
        monkeypatch.setattr(privileged, "priv_chown", fake_chown)

        _set("GEOBLOCK_ENABLED", "true")

        assert seen["dir"] == "/var/tmp"
        assert seen["move"][0].startswith(str(staging))
        assert seen["move"][1] == str(conf)
        assert seen["chown"] == ("root:gadnet", str(conf))
        assert 'GEOBLOCK_ENABLED="true"' in conf.read_text(encoding="utf-8")
        assert list(staging.iterdir()) == []


class TestValidateHttpsUrl:
    @pytest.mark.parametrize(
        "url",
        [
            "https://a.b/$(x)",
            'https://a.b/"',
            "https://a.b/`id`",
            "https://a.b/\\x",
            "https://a.b/x\ny",
            "https://a.b/x y",
            "https://u:p@a.b/",
            "https://u@a.b/",
            "http://a.b/",
            "https://",
            "https:///path",
            "ftp://a.b/",
            "a.b/manifest.json",
            42,
        ],
    )
    def test_rejects(self, url):
        from api.admin.routes.settings_schema import _validate_https_url

        with pytest.raises(ValueError):
            _validate_https_url(url)

    @pytest.mark.parametrize(
        "url",
        [
            "https://updates.example.org/manifest.json",
            "https://updates.example.org:8443/v2/manifest.json?channel=stable",
            "  https://updates.example.org/  ",
        ],
    )
    def test_accepts(self, url):
        from api.admin.routes.settings_schema import _validate_https_url

        assert _validate_https_url(url) == url.strip()


_RAW_SOURCE_RE = re.compile(r"^\s*(\.|source)\s+\S*system\.conf\b")


class TestRootReadersDoNotSourceSystemConf:
    @pytest.mark.parametrize(
        "script", ROOT_NO_SOURCE, ids=[p.name for p in ROOT_NO_SOURCE]
    )
    def test_no_raw_dot_source_of_system_conf(self, script):
        assert script.is_file(), script
        text = script.read_text(encoding="utf-8")
        offenders = [
            f"{script.name}:{n}: {ln.strip()}"
            for n, ln in enumerate(text.splitlines(), 1)
            if not ln.lstrip().startswith("#") and _RAW_SOURCE_RE.match(ln)
        ]
        assert not offenders, "\n".join(offenders)

    @pytest.mark.parametrize(
        "script", ROOT_SOURCERS, ids=[p.name for p in ROOT_SOURCERS]
    )
    def test_uses_the_standardized_loader(self, script):
        text = script.read_text(encoding="utf-8")
        assert "/opt/gadnet/scripts/lib/load-system-conf.sh" in text
        assert re.search(r"^\s*load_system_conf\b", text, re.MULTILINE), script.name

    @pytest.mark.parametrize(
        "script", ROOT_NO_SOURCE, ids=[p.name for p in ROOT_NO_SOURCE]
    )
    def test_no_crlf(self, script):
        assert b"\r" not in script.read_bytes(), f"{script.name} contains CR bytes"
