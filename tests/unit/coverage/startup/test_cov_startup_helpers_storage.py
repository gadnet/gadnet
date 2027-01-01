from __future__ import annotations

import logging
import pathlib
import subprocess
import types

import pytest
from _cov_startup_helpers_fakes import FakeDB

from api.startup import startup_helpers as sh

ENCRYPTED_SUBS = 11


@pytest.fixture
def data_root(tmp_path, monkeypatch):
    root = tmp_path / "data"
    monkeypatch.setattr(sh, "_data_subpath", lambda s: str(root / s))
    return root


@pytest.fixture
def priv_calls(monkeypatch):
    calls: list[tuple] = []
    monkeypatch.setattr(sh, "priv_chmod", lambda *a, **k: calls.append(("chmod", a)))
    monkeypatch.setattr(sh, "priv_chown", lambda *a, **k: calls.append(("chown", a)))
    return calls


@pytest.fixture
def prod(monkeypatch):
    monkeypatch.setattr(sh, "IS_WINDOWS", False)
    monkeypatch.setattr(sh, "IS_DEVELOPMENT", False)


def test_storage_dirs_created_then_verified(data_root, priv_calls):
    assert sh.ensure_encrypted_storage_directories() is True
    for sub in ("encrypted", "encrypted/general", "encrypted/.tmp", "encrypted/users"):
        assert (data_root / sub).is_dir()
    assert not list(data_root.rglob(".write_test"))
    assert sh.ensure_encrypted_storage_directories() is True
    assert priv_calls == []


def test_storage_dir_permission_error_falls_back_to_doas(
    data_root, priv_calls, monkeypatch
):
    orig_mkdir = pathlib.Path.mkdir
    target = data_root / "encrypted" / "sessions"

    def mkdir(self, *a, **k):
        if self == target:
            raise PermissionError("denied")
        return orig_mkdir(self, *a, **k)

    run_calls = []

    def fake_run(argv, **kw):
        run_calls.append(argv)
        orig_mkdir(pathlib.Path(argv[-1]), parents=True, exist_ok=True)
        return types.SimpleNamespace(returncode=0)

    monkeypatch.setattr(pathlib.Path, "mkdir", mkdir)
    monkeypatch.setattr(subprocess, "run", fake_run)
    assert sh.ensure_encrypted_storage_directories() is True
    assert run_calls == [["doas", "/bin/mkdir", "-p", str(target)]]
    assert ("chmod", ("700", str(target))) in priv_calls
    assert ("chown", ("gadnet:gadnet", str(target))) in priv_calls


def test_storage_dir_doas_failure_reports_failure(data_root, priv_calls, monkeypatch):
    orig_mkdir = pathlib.Path.mkdir
    target = data_root / "encrypted" / "policies"

    def mkdir(self, *a, **k):
        if self == target:
            raise PermissionError("denied")
        return orig_mkdir(self, *a, **k)

    def fake_run(argv, **kw):
        raise subprocess.CalledProcessError(1, argv)

    monkeypatch.setattr(pathlib.Path, "mkdir", mkdir)
    monkeypatch.setattr(subprocess, "run", fake_run)
    assert sh.ensure_encrypted_storage_directories() is False


def test_storage_dir_generic_error_reports_failure(data_root, priv_calls, monkeypatch):
    orig_mkdir = pathlib.Path.mkdir
    target = data_root / "encrypted" / "cache"

    def mkdir(self, *a, **k):
        if self == target:
            raise OSError("disk full")
        return orig_mkdir(self, *a, **k)

    monkeypatch.setattr(pathlib.Path, "mkdir", mkdir)
    assert sh.ensure_encrypted_storage_directories() is False


def test_storage_write_probe_repaired_via_priv(data_root, priv_calls, monkeypatch):
    orig_touch = pathlib.Path.touch
    failed: list[pathlib.Path] = []
    target = data_root / "encrypted" / "devices" / ".write_test"

    def touch(self, *a, **k):
        if self == target and not failed:
            failed.append(self)
            raise PermissionError("root-owned")
        return orig_touch(self, *a, **k)

    monkeypatch.setattr(pathlib.Path, "touch", touch)
    assert sh.ensure_encrypted_storage_directories() is True
    dev_dir = str(data_root / "encrypted" / "devices")
    assert ("chown", ("gadnet:gadnet", dev_dir)) in priv_calls
    assert ("chmod", ("700", dev_dir)) in priv_calls


def test_storage_write_probe_unfixable(data_root, priv_calls, monkeypatch):
    target = data_root / "encrypted" / "emergency" / ".write_test"
    orig_touch = pathlib.Path.touch

    def touch(self, *a, **k):
        if self == target:
            raise PermissionError("still root-owned")
        return orig_touch(self, *a, **k)

    monkeypatch.setattr(pathlib.Path, "touch", touch)
    assert sh.ensure_encrypted_storage_directories() is False


def test_storage_chown_to_gadnet_user_when_pwd_present(
    data_root, priv_calls, monkeypatch
):
    import os
    import sys

    chowns = []
    fake_pwd = types.SimpleNamespace(
        getpwnam=lambda name: types.SimpleNamespace(pw_uid=1000, pw_gid=1001)
    )
    monkeypatch.setitem(sys.modules, "pwd", fake_pwd)
    monkeypatch.setattr(
        os, "chown", lambda p, u, g: chowns.append((p, u, g)), raising=False
    )
    assert sh.ensure_encrypted_storage_directories() is True
    assert len(chowns) == ENCRYPTED_SUBS
    assert all(u == 1000 and g == 1001 for _, u, g in chowns)


def _cfg(enabled):
    return types.SimpleNamespace(
        security=types.SimpleNamespace(ENCRYPT_REDIS_DATA=enabled)
    )


@pytest.mark.parametrize("enabled", [True, False])
def test_redis_encryption_dev_is_acceptable(monkeypatch, enabled):
    import api.core.config as cfg

    monkeypatch.setattr(sh, "IS_PRODUCTION", False)
    monkeypatch.setattr(cfg, "get_config", lambda: _cfg(enabled))
    assert sh.verify_redis_encryption_status() is True


def test_redis_encryption_disabled_in_production_blocks(monkeypatch):
    import api.core.config as cfg

    monkeypatch.setattr(sh, "IS_PRODUCTION", True)
    monkeypatch.setattr(cfg, "get_config", lambda: _cfg(False))
    with pytest.raises(RuntimeError, match="ENCRYPT_REDIS_DATA must be enabled"):
        sh.verify_redis_encryption_status()


def test_redis_encryption_enabled_in_production_passes(monkeypatch):
    import api.core.config as cfg

    monkeypatch.setattr(sh, "IS_PRODUCTION", True)
    monkeypatch.setattr(cfg, "get_config", lambda: _cfg(True))
    assert sh.verify_redis_encryption_status() is True


def test_redis_encryption_config_error_dev_returns_false(monkeypatch):
    import api.core.config as cfg

    def boom():
        raise ValueError("bad config")

    monkeypatch.setattr(sh, "IS_PRODUCTION", False)
    monkeypatch.setattr(cfg, "get_config", boom)
    assert sh.verify_redis_encryption_status() is False


def test_redis_encryption_config_error_production_raises(monkeypatch):
    import api.core.config as cfg

    def boom():
        raise ValueError("bad config")

    monkeypatch.setattr(sh, "IS_PRODUCTION", True)
    monkeypatch.setattr(cfg, "get_config", boom)
    with pytest.raises(RuntimeError, match="Cannot verify Redis encryption"):
        sh.verify_redis_encryption_status()


@pytest.fixture
def backend_env(monkeypatch, prod):
    import api.network.netfilter as nf
    from api.network.netfilter import backend as be
    from api.network.netfilter import nft

    state = {"effective": "nftables", "configured": "nftables", "present": True}
    probes = []

    async def chain_exists(chain, **kw):
        probes.append(chain)
        if isinstance(state["present"], Exception):
            raise state["present"]
        return state["present"]

    monkeypatch.setattr(nf, "firewall_backend", lambda: state["effective"])
    monkeypatch.setattr(be, "configured_backend", lambda: state["configured"])
    monkeypatch.setattr(nft, "chain_exists", chain_exists)
    state["probes"] = probes
    return state


async def test_firewall_backend_nft_skeleton_present(backend_env, caplog):
    caplog.set_level(logging.INFO)
    assert await sh.log_firewall_backend() == "nftables"
    assert backend_env["probes"] == ["GADNET_SETUP_AP_INPUT"]
    assert "ready" in caplog.text


async def test_firewall_backend_nft_skeleton_missing_logs_error(backend_env, caplog):
    backend_env["present"] = False
    assert await sh.log_firewall_backend() == "nftables"
    assert any(
        r.levelno == logging.ERROR and "no skeleton" in r.getMessage()
        for r in caplog.records
    )


async def test_firewall_backend_probe_error_is_not_raised(backend_env, caplog):
    backend_env["present"] = RuntimeError("nft missing")
    assert await sh.log_firewall_backend() == "nftables"
    assert "skeleton probe failed" in caplog.text


async def test_firewall_backend_fallback_to_iptables_skips_probe(backend_env, caplog):
    backend_env["effective"] = "iptables"
    assert await sh.log_firewall_backend() == "iptables"
    assert backend_env["probes"] == []
    assert "iptables effective" in caplog.text


async def test_firewall_backend_dev_mode_skips_probe(backend_env, monkeypatch):
    monkeypatch.setattr(sh, "IS_DEVELOPMENT", True)
    assert await sh.log_firewall_backend() == "nftables"
    assert backend_env["probes"] == []


@pytest.fixture
def fake_db(monkeypatch):
    from api.core import database

    db = FakeDB()
    monkeypatch.setattr(database, "db", db)
    return db


async def test_zone_counters_rebuilt_from_assignments(fake_db):
    from api.network.zones.services.device_service import zone_count_key

    fake_db.data.update(
        {
            "zone_assignment:a": {"zone_id": "trusted", "is_active": True},
            "zone_assignment:b": {"zone_id": "trusted"},
            "zone_assignment:c": {"zone_id": "guest"},
            "zone_assignment:d": {"zone_id": "guest", "is_active": False},
            "zone_assignment:e": "not-a-dict",
            "zone_assignment:f": {"zone_id": ""},
            "zone_assignment:g": {"zone_id": 5},
            "unrelated:x": {"zone_id": "trusted"},
        }
    )
    fake_db.scan_page = 3
    assert await sh.reconcile_zone_assignment_counters() == 2
    assert fake_db.data[zone_count_key("trusted")] == 2
    assert fake_db.data[zone_count_key("guest")] == 1


async def test_zone_counters_set_failure_is_tolerated(fake_db):
    from api.network.zones.services.device_service import zone_count_key

    fake_db.data["zone_assignment:a"] = {"zone_id": "iot"}
    fake_db.fail_set.add(zone_count_key("iot"))
    assert await sh.reconcile_zone_assignment_counters() == 1


async def test_zone_counters_scan_failure_returns_zero(fake_db):
    fake_db.fail_scan = True
    assert await sh.reconcile_zone_assignment_counters() == 0


@pytest.fixture
def zone_assigner(monkeypatch):
    import importlib

    za_mod = importlib.import_module("api.auth.services.zone_assigner")

    calls = []
    results: dict[str, object] = {}

    async def create(ip, mac):
        calls.append((ip, mac))
        r = results.get(ip, True)
        if isinstance(r, Exception):
            raise r
        return r

    fake = types.SimpleNamespace(_create_cross_bridge_admin_rules=create)
    monkeypatch.setattr(za_mod, "zone_assigner", fake)
    return calls, results


async def test_cross_bridge_skipped_in_development(monkeypatch, fake_db, zone_assigner):
    monkeypatch.setattr(sh, "IS_DEVELOPMENT", True)
    fake_db.data["cross_bridge_admin:1"] = {"ip_address": "10.0.0.5"}
    assert await sh.restore_cross_bridge_admin_rules() == 0
    assert zone_assigner[0] == []


async def test_cross_bridge_restores_each_entry(prod, fake_db, zone_assigner):
    calls, results = zone_assigner
    fake_db.data.update(
        {
            "cross_bridge_admin:a": {"ip_address": "10.0.0.5", "mac_address": "aa"},
            "cross_bridge_admin:b": {"ip_address": "10.0.0.6", "mac_address": "bb"},
            "cross_bridge_admin:c": {"ip_address": "10.0.0.7"},
            "cross_bridge_admin:d": {"mac_address": "dd"},
            "cross_bridge_admin:e": None,
            "cross_bridge_admin:f": {"ip_address": "10.0.0.8"},
        }
    )
    fake_db.fail_get.add("cross_bridge_admin:f")
    results["10.0.0.6"] = False
    results["10.0.0.7"] = RuntimeError("iptables")
    assert await sh.restore_cross_bridge_admin_rules() == 1
    assert sorted(calls) == [
        ("10.0.0.5", "aa"),
        ("10.0.0.6", "bb"),
        ("10.0.0.7", None),
    ]


async def test_cross_bridge_no_keys(prod, fake_db, zone_assigner):
    assert await sh.restore_cross_bridge_admin_rules() == 0


async def test_cross_bridge_keys_failure(prod, fake_db, zone_assigner):
    fake_db.fail_keys = True
    assert await sh.restore_cross_bridge_admin_rules() == 0


async def test_cross_bridge_import_failure(prod, fake_db, monkeypatch):
    import sys

    monkeypatch.setitem(sys.modules, "api.auth.services.zone_assigner", None)
    assert await sh.restore_cross_bridge_admin_rules() == 0
