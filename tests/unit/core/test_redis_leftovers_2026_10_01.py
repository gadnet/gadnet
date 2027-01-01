from __future__ import annotations

import asyncio
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.core import database
from api.core.database import RedisBackend
from api.infrastructure.security import crypto_utils

KEY = "test-key-for-at-rest-envelopes-0123456789abcdef0123456789abcdef"


def _backend() -> RedisBackend:
    backend = RedisBackend.__new__(RedisBackend)
    backend.client = MagicMock()
    backend.client.ttl = AsyncMock(return_value=1234)
    backend.set = AsyncMock(return_value=True)
    backend._rewrite_observed_value = AsyncMock(return_value=True)
    return backend


@pytest.fixture
def encryption_on(monkeypatch):
    cfg = SimpleNamespace(
        security=SimpleNamespace(ENCRYPT_REDIS_DATA=True, ENCRYPTION_KEY=KEY)
    )
    monkeypatch.setattr(crypto_utils, "_get_crypto_config", lambda: cfg)
    return cfg


@pytest.mark.parametrize(
    "key", ["browser:session_certs:AMKcbL4v0p8Lw1-4_kv0dQ", "device_fp_macs:ab12"]
)
def test_set_keyspaces_are_registered(key):
    assert database._is_set_keyspace(key)
    assert database._is_non_string_keyspace(key)
    assert database._is_sync_excluded(key)


@pytest.mark.parametrize(
    ("key", "raw"),
    [
        (
            "browser:session_by_thumbprint:Hfu0qzOu1_yIYPshgCMnHjNa8JkOl4ju00xC3aQYhIQ",
            "AMKcbL4v0p8Lw1-4_kv0dQ",
        ),
        ("browser:token_ip:a3eb8b0c", "192.168.1.7"),
    ],
)
def test_raw_string_keyspaces_parse_without_warning(caplog, key, raw):
    backend = _backend()
    with caplog.at_level(logging.WARNING, logger="api.core.database"):
        value = backend._parse_json_value(key, raw)
    assert value == raw
    assert not [r for r in caplog.records if "JSON decode error" in r.getMessage()]


def test_setup_ap_info_is_encrypted_at_rest():
    backend = _backend()
    assert backend._is_sensitive_key("system:setup_ap_info")


@pytest.mark.asyncio
async def test_plaintext_sensitive_entry_is_named_and_reencrypted(
    encryption_on, caplog, monkeypatch
):
    monkeypatch.setattr(database, "_LEGACY_PLAINTEXT_KEYS_LOGGED", set())
    backend = _backend()
    key = "cert_pin:legacy"
    with caplog.at_level(logging.WARNING):
        value = await backend._decrypt_value(key, '{"pin_hash": "x"}')
        for _ in range(5):
            await asyncio.sleep(0)
    assert value == {"pin_hash": "x"}
    named = [r for r in caplog.records if f"key={key}" in r.getMessage()]
    assert len(named) == 1
    backend._rewrite_observed_value.assert_awaited_once_with(
        key, {"pin_hash": "x"}, '{"pin_hash": "x"}'
    )
    backend.set.assert_not_awaited()
    backend.client.ttl.assert_not_awaited()


@pytest.mark.asyncio
async def test_double_encrypt_probe_is_silent(encryption_on, caplog, monkeypatch):
    monkeypatch.setattr(crypto_utils, "_LEGACY_FALLBACK_REASONS_LOGGED", set())
    backend = _backend()
    with caplog.at_level(logging.WARNING):
        assert (
            backend._try_double_encrypt_recovery("refresh_token:x", "sess_ab") is None
        )
    assert not [
        r
        for r in caplog.records
        if "legacy_plaintext_decrypt_fallback" in r.getMessage()
    ]


def test_first_run_setup_request_has_a_ttl():
    from api.network.wireless import setup_ap

    with patch.object(
        setup_ap, "_get_system_value", side_effect=lambda k, d=None, t=None: "6"
    ):
        assert setup_ap.first_run_setup_request_ttl_seconds() == 6 * 3600
    with patch.object(
        setup_ap, "_get_system_value", side_effect=lambda k, d=None, t=None: "junk"
    ):
        assert setup_ap.first_run_setup_request_ttl_seconds() == 24 * 3600


@pytest.mark.asyncio
async def test_hosts_generation_drops_dangling_index_members(tmp_path, monkeypatch):
    from api.network.zones.services.dhcp_service import DHCPService

    monkeypatch.setattr(DHCPService, "DHCP_HOSTS_DIR", str(tmp_path))
    svc = DHCPService.__new__(DHCPService)
    svc._logger = MagicMock()
    live = "zone_assignment:c2a8210053c2_admin"
    dead = "zone_assignment:c2a8210053c2_isolation"
    store = {
        live: {"zone_id": "admin", "device_mac": "c2:a8:21:00:53:c2"},
    }
    db = MagicMock()
    db.get = AsyncMock(side_effect=lambda k, *a, **kw: store.get(k))
    db.mget = AsyncMock(side_effect=lambda keys: [store.get(key) for key in keys])
    db.exists = AsyncMock(side_effect=lambda k, **kw: k in store)
    db.keys = AsyncMock(return_value=[])
    db.smembers = AsyncMock(return_value={live, dead})
    db.sadd = AsyncMock()
    db.srem = AsyncMock()
    with (
        patch("api.core.database.db", db),
        patch(
            "api.network.zones.services.dhcp_service._execute_validated_command",
            new=AsyncMock(return_value=(0, "", "")),
        ),
    ):
        await svc.generate_flat_mode_hosts("admin")
    db.srem.assert_awaited_once_with("index:zone_assignment", dead)
