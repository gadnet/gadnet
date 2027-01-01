from __future__ import annotations

import sys

import pytest

import api.infrastructure.persistence.encrypted_file_backend  # noqa: F401
import api.security.key_manager  # noqa: F401
from api.infrastructure.persistence import key_rotation_relay as relay


class _FakeClient:
    def __init__(self) -> None:
        self.published: list[tuple[str, str]] = []

    async def publish(self, channel: str, payload: str) -> int:
        self.published.append((channel, payload))
        return 1


@pytest.mark.asyncio
async def test_publish_keys_rotated_uses_channel(monkeypatch):
    client = _FakeClient()
    monkeypatch.setattr(relay, "_redis_client", lambda: client)

    await relay.publish_keys_rotated()

    assert client.published == [(relay.KEYS_ROTATED_CHANNEL, "1")]


@pytest.mark.asyncio
async def test_publish_no_client_is_silent(monkeypatch):
    monkeypatch.setattr(relay, "_redis_client", lambda: None)
    await relay.publish_keys_rotated()


@pytest.mark.asyncio
async def test_apply_reloads_fetched_key(monkeypatch, tmp_path):
    fetched = {"count": 0}
    reloaded = {"key": None}
    (tmp_path / "encryption_master.key").write_bytes(b"sealed")

    class _KM:
        key_store_path = tmp_path

        def get_or_create_key(self, name, key_length=32):
            fetched["count"] += 1
            assert name == "encryption_master"
            return "new-master-key"

    class _Backend:
        def reload_encryption_key(self, key):
            reloaded["key"] = key
            return True

    monkeypatch.setattr(sys.modules["api.security.key_manager"], "key_manager", _KM())
    monkeypatch.setattr(
        sys.modules["api.infrastructure.persistence.encrypted_file_backend"],
        "encrypted_file_backend",
        _Backend(),
    )

    await relay._apply_keys_rotated()

    assert fetched["count"] == 1
    assert reloaded["key"] == "new-master-key"


@pytest.mark.asyncio
async def test_apply_skips_when_key_missing(monkeypatch, tmp_path):
    reloaded = {"called": False}

    class _KM:
        key_store_path = tmp_path

        def get_or_create_key(self, name, key_length=32):
            raise AssertionError("must not mint a key on a rotation signal")

    class _Backend:
        def reload_encryption_key(self, key):
            reloaded["called"] = True
            return True

    monkeypatch.setattr(sys.modules["api.security.key_manager"], "key_manager", _KM())
    monkeypatch.setattr(
        sys.modules["api.infrastructure.persistence.encrypted_file_backend"],
        "encrypted_file_backend",
        _Backend(),
    )

    await relay._apply_keys_rotated()

    assert reloaded["called"] is False
