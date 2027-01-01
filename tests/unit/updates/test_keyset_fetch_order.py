from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from tests.unit.updates.test_keyset_models import slhdsa_spki

from api.updates.checker import _reconcile_keyset
from api.updates.manifest import SIG_SUFFIX, UpdateClient
from api.updates.models import key_fingerprint

BASE = "https://updates.example.invalid/v1/manifest.json"
KEYSET_URL = "https://updates.example.invalid/v1/keyset.json"

from tests.unit.updates.test_manifest_client import (  # noqa: E402
    _FakeResponse,
    _FakeSession,
    _manifest_bytes,
)


class _Cfg:

    def __init__(self, keyset_dir: Path, pubkey: Path, **over):
        self.KEYSET_ENABLED = True
        self.KEYSET_DIR = str(keyset_dir)
        self.KEYSET_FILENAME = "keyset.json"
        self.KEYSET_MAX_KEYS = 4
        self.KEYSET_ALLOW_RESCUE = True
        self.PUBKEY_PATH = str(pubkey)
        self.MANIFEST_URL = BASE
        for k, v in over.items():
            setattr(self, k, v)


def _keyset_bytes(sequence: int, spki: bytes = b"SPKIk1") -> bytes:
    import base64

    spki = slhdsa_spki(spki)
    b64 = base64.b64encode(spki).decode("ascii")
    return json.dumps(
        {
            "schema": 1,
            "generated": datetime(2026, 9, 1, tzinfo=UTC).isoformat(),
            "sequence": sequence,
            "keys": [
                {
                    "id": key_fingerprint(spki),
                    "algorithm": "SLH-DSA-SHA2-128s",
                    "spki": b64,
                    "status": "current",
                }
            ],
        }
    ).encode()


def _anchor(tmp_path: Path) -> Path:
    key = tmp_path / "release-public-key-slhdsa.pem"
    key.write_text(
        "-----BEGIN PUBLIC KEY-----\nQUJD\n-----END PUBLIC KEY-----\n",
        encoding="ascii",
    )
    return key


@pytest.mark.asyncio
async def test_the_keyset_is_requested_before_the_manifest(tmp_path: Path) -> None:
    session = _FakeSession(
        {
            KEYSET_URL: _FakeResponse(200, _keyset_bytes(1)),
            KEYSET_URL + SIG_SUFFIX: _FakeResponse(200, b"sig"),
            BASE: _FakeResponse(200, _manifest_bytes()),
            BASE + SIG_SUFFIX: _FakeResponse(200, b"sig"),
        }
    )
    anchor = _anchor(tmp_path)
    cfg = _Cfg(tmp_path / "release-keys", anchor)

    async with UpdateClient(
        manifest_url=BASE, pubkey_path=anchor, session=session
    ) as client:
        with patch(
            "api.certificates.openssl_cli.verify_slhdsa", AsyncMock(return_value=True)
        ):
            with patch("api.updates.checker._audit", AsyncMock()):
                with patch("api.updates.checker._broadcast", AsyncMock()):
                    await _reconcile_keyset(client, cfg)
                    await client.fetch_manifest()

    assert session.requested.index(KEYSET_URL) < session.requested.index(BASE)


@pytest.mark.asyncio
async def test_a_server_with_no_keyset_does_not_break_the_check(
    tmp_path: Path,
) -> None:
    session = _FakeSession(
        {
            BASE: _FakeResponse(200, _manifest_bytes()),
            BASE + SIG_SUFFIX: _FakeResponse(200, b"sig"),
        }
    )
    anchor = _anchor(tmp_path)
    cfg = _Cfg(tmp_path / "release-keys", anchor)

    async with UpdateClient(
        manifest_url=BASE, pubkey_path=anchor, session=session
    ) as client:
        store = await _reconcile_keyset(client, cfg)
        with patch(
            "api.certificates.openssl_cli.verify_slhdsa", AsyncMock(return_value=True)
        ):
            client.set_trust_store(store)
            manifest = await client.fetch_manifest()

    assert manifest.channel == "stable"
    assert len(store.keys) == 1
    assert store.keys[0].is_anchor
    assert store.sequence == 0


@pytest.mark.asyncio
async def test_the_keyset_is_not_fetched_at_all_when_the_feature_is_off(
    tmp_path: Path,
) -> None:
    session = _FakeSession({})
    anchor = _anchor(tmp_path)
    cfg = _Cfg(tmp_path / "release-keys", anchor, KEYSET_ENABLED=False)

    async with UpdateClient(
        manifest_url=BASE, pubkey_path=anchor, session=session
    ) as client:
        store = await _reconcile_keyset(client, cfg)

    assert session.requested == []
    assert store.sequence == 0
