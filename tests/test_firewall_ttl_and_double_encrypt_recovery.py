from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

def _make_firewall_with_mocked_db(captured: list[dict]):
    from unittest.mock import PropertyMock

    from api.network.firewall import FirewallManager

    fw = FirewallManager()
    fw.zones = {"admin": MagicMock()}

    async def fake_db_set(key, value, expire=None):
        captured.append({"key": key, "value": value, "expire": expire})
        return True

    fake_db = MagicMock()
    fake_db.set = AsyncMock(side_effect=fake_db_set)
    fake_db.set_durable = AsyncMock(side_effect=fake_db_set)
    fake_db.get = AsyncMock(return_value=[])
    fake_db.delete = AsyncMock(return_value=True)

    patchers = [
        patch.object(
            FirewallManager,
            "enabled",
            new_callable=PropertyMock,
            return_value=True,
        ),
        patch("api.network.firewall.db", fake_db),
        patch.object(fw, "_apply_rule", new=AsyncMock(return_value=True)),
    ]
    return fw, patchers


@pytest.mark.asyncio
async def test_add_certificate_rule_permanent_duration_zero_passes_expire_none():
    from contextlib import ExitStack

    from api.network.firewall import FirewallAction

    captured: list[dict] = []
    fw, patchers = _make_firewall_with_mocked_db(captured)
    with ExitStack() as stack:
        for p in patchers:
            stack.enter_context(p)
        stack.enter_context(patch("api.core.config.is_setup_ap_ip", return_value=False))
        await fw.add_certificate_rule(
            certificate_serial="DEADBEEFCAFE0000abcd",
            current_ip="192.168.1.2",
            zone="admin",
            action=FirewallAction.ACCEPT,
            duration_hours=0,
        )

    ip_rule = next(c for c in captured if c["key"].startswith("firewall_ip_rule:"))
    cert_rule = next(c for c in captured if c["key"].startswith("firewall_cert_rules:"))
    assert ip_rule["expire"] is None
    assert cert_rule["expire"] is None


@pytest.mark.asyncio
async def test_add_certificate_rule_half_hour_passes_int_expire():
    from contextlib import ExitStack

    from api.network.firewall import FirewallAction

    captured: list[dict] = []
    fw, patchers = _make_firewall_with_mocked_db(captured)
    with ExitStack() as stack:
        for p in patchers:
            stack.enter_context(p)
        stack.enter_context(patch("api.core.config.is_setup_ap_ip", return_value=True))
        await fw.add_certificate_rule(
            certificate_serial="DEADBEEFCAFE0001abcd",
            current_ip="192.168.100.7",
            zone="admin",
            action=FirewallAction.ACCEPT,
            duration_hours=0.5,
        )

    for c in captured:
        if c["expire"] is None:
            continue
        assert isinstance(c["expire"], int), (
            f"expire for {c['key']} must be int, "
            f"got {type(c['expire']).__name__}: {c['expire']!r}"
        )
        assert c["expire"] == 1800


def _real_encrypt(plaintext: str) -> str:
    from api.infrastructure.security.crypto_utils import CryptoUtils

    return CryptoUtils.encrypt_data(plaintext)


@pytest.mark.asyncio
async def test_decrypt_value_recovers_double_encrypted_legacy(monkeypatch):
    from api.core import database as db_mod

    db_mod._DOUBLE_ENCRYPT_RECOVERY_PREFIXES_LOGGED.clear()

    original = {"credential_id": "abc", "public_key": "deadbeef", "sign_count": 1}
    inner_cipher = _real_encrypt(json.dumps(original))
    outer_cipher = _real_encrypt(inner_cipher)

    backend = db_mod.RedisBackend()
    backend._initialized = True
    backend.client = MagicMock()
    backend.client.get = AsyncMock(return_value=outer_cipher.encode())
    backend.client.set = AsyncMock(return_value=True)

    cfg = MagicMock()
    cfg.security.ENCRYPT_REDIS_DATA = True
    cfg.is_production = False
    monkeypatch.setattr(db_mod, "get_config", lambda: cfg)

    parsed = await backend._decrypt_value(
        "webauthn_credential:test_user_uuid", outer_cipher.encode()
    )

    assert parsed == original

    captured_warns: list[str] = []
    with patch.object(
        db_mod.get_module_logger(db_mod.__name__),
        "warning",
        side_effect=lambda *a, **k: captured_warns.append(a[0] if a else ""),
    ):
        again = await backend._decrypt_value(
            "webauthn_credential:another_user", outer_cipher.encode()
        )
    assert again == original
    assert not any("legacy_double_encrypt_recovery" in w for w in captured_warns)


@pytest.mark.asyncio
async def test_decrypt_value_returns_string_for_plain_token(monkeypatch):
    from api.core import database as db_mod

    plain_token = "session_id_12345"
    cipher = _real_encrypt(plain_token)

    backend = db_mod.RedisBackend()
    backend._initialized = True
    backend.client = MagicMock()
    backend.client.get = AsyncMock(return_value=cipher.encode())
    backend.client.set = AsyncMock(return_value=True)

    cfg = MagicMock()
    cfg.security.ENCRYPT_REDIS_DATA = True
    cfg.is_production = False
    monkeypatch.setattr(db_mod, "get_config", lambda: cfg)

    result = await backend._decrypt_value("refresh_token:user-uuid", cipher.encode())
    assert result == plain_token


@pytest.mark.asyncio
async def test_webauthn_credential_register_writes_dict_not_encrypted_blob():
    from api.auth.webauthn import manager as wam

    captured: list = []

    async def fake_set_nx(key, value, expire=None):
        captured.append({"key": key, "value": value})
        return True

    cred = MagicMock()
    cred.credential_id = "TESTCREDID"
    cred.to_dict = MagicMock(
        return_value={"credential_id": "TESTCREDID", "sign_count": 0}
    )

    user = MagicMock()
    user.username = "alice"
    user.user_uuid = "alice-uuid"

    instance = wam.WebAuthnManager.__new__(wam.WebAuthnManager)
    instance._logger = MagicMock()

    instance._save_user_credentials = AsyncMock(return_value=None)
    instance._mark_admin_configured = AsyncMock(return_value=None)
    instance._log_failed_registration = AsyncMock(return_value=None)
    instance._get_user_credentials = AsyncMock(return_value=[])

    fake_db = MagicMock()
    fake_db.set_nx = AsyncMock(side_effect=fake_set_nx)
    fake_db.set = AsyncMock(return_value=True)

    with patch("api.auth.webauthn.manager.db", fake_db):
        try:
            await instance.persist_credential(user=user, credential=cred)
        except Exception:
            pass

    assert captured, "db.set_nx was never called"
    payload = captured[0]["value"]
    assert isinstance(payload, (dict, str))
    if isinstance(payload, str):
        assert json.loads(payload) == cred.to_dict.return_value
    else:
        assert payload == cred.to_dict.return_value


def test_webauthn_credential_prefix_in_sensitive_prefixes():
    from api.core.db_utils.constants import SENSITIVE_KEY_PREFIXES

    assert "webauthn_credential:" in SENSITIVE_KEY_PREFIXES


def test_verify_authentication_uses_isinstance_for_credential_data():
    import inspect
    import re

    from api.auth.webauthn.manager import WebAuthnManager

    coordinator = inspect.getsource(WebAuthnManager.verify_authentication)
    assert "self._load_authentication_credential(" in coordinator
    src = inspect.getsource(WebAuthnManager._load_authentication_credential)

    assert "isinstance(credential_data, dict)" in src, (
        "verify_authentication must check `isinstance(credential_data, dict)`. "
        "`db.get` for webauthn_credential:* returns a dict; calling "
        "CryptoUtils.decrypt_data() on a dict raises AttributeError."
    )

    bare_decrypt = re.search(
        r"^\s*\w+\s*=\s*CryptoUtils\.decrypt_data\(credential_data\)\s*$",
        src,
        re.MULTILINE,
    )
    assert bare_decrypt is None, (
        "Unconditional `... = CryptoUtils.decrypt_data(credential_data)` found "
        "in verify_authentication — the dict-shape branch was bypassed. "
        "This is the 2026-05-23 regression."
    )
