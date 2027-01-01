#!/usr/bin/env python3

import base64
from unittest import mock

import pytest

from api.infrastructure.crypto import vapid


@pytest.fixture
def key_store(tmp_path, monkeypatch):
    monkeypatch.setenv("ZT_KEY_STORE_PATH", str(tmp_path / "zt-keys"))
    return tmp_path


@pytest.mark.asyncio
async def test_persisted_private_key_is_sealed_and_roundtrips(key_store):
    stored = {}

    class _FakeDB:
        async def get(self, key):
            return stored.get(key)

        async def set(self, key, value, *args, **kwargs):
            stored[key] = value
            return True

    fake_db = _FakeDB()

    with (
        mock.patch.object(vapid, "_get_db", return_value=fake_db),
        mock.patch.object(vapid.audit_logger, "log_event", mock.AsyncMock()),
    ):
        created = await vapid.get_or_create_keypair()

        record = stored[vapid.VAPID_KEYPAIR_KEY]
        assert "private_pem" not in record
        assert "private_pem_sealed" in record
        assert "BEGIN PRIVATE KEY" not in base64.b64decode(
            record["private_pem_sealed"]
        ).decode("latin-1")

        again = await vapid.get_or_create_keypair()
        assert again.private_pem == created.private_pem
        assert "BEGIN PRIVATE KEY" in again.private_pem


@pytest.mark.asyncio
async def test_legacy_plaintext_record_is_resealed_on_read(key_store):
    legacy = vapid._generate()
    stored = {
        vapid.VAPID_KEYPAIR_KEY: {
            "private_pem": legacy.private_pem,
            "public_b64url": legacy.public_b64url,
        }
    }

    class _FakeDB:
        async def get(self, key):
            return stored.get(key)

        async def set(self, key, value, *args, **kwargs):
            stored[key] = value
            return True

    fake_db = _FakeDB()

    with (
        mock.patch.object(vapid, "_get_db", return_value=fake_db),
        mock.patch.object(vapid.audit_logger, "log_event", mock.AsyncMock()),
    ):
        kp = await vapid.get_or_create_keypair()
        assert kp.private_pem == legacy.private_pem
        assert "private_pem_sealed" in stored[vapid.VAPID_KEYPAIR_KEY]
        assert "private_pem" not in stored[vapid.VAPID_KEYPAIR_KEY]
