from __future__ import annotations

import asyncio
import base64
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from api.certificates.openssl_cli import (
    is_openssl_cli_slhdsa_available,
    verify_slhdsa,
)
from api.updates import keyset
from api.updates.models import KeySet, key_fingerprint

pytestmark = pytest.mark.skipif(
    not is_openssl_cli_slhdsa_available(),
    reason="needs an openssl CLI with SLH-DSA-SHA2-128s (OpenSSL >= 3.5)",
)

ALGORITHM = "SLH-DSA-SHA2-128s"


def _keypair(directory: Path, name: str) -> tuple[Path, Path, bytes]:
    private = directory / f"{name}-priv.pem"
    public = directory / f"{name}-pub.pem"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", ALGORITHM, "-out", str(private)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(private), "-pubout", "-out", str(public)],
        check=True,
        capture_output=True,
    )
    der = subprocess.run(
        ["openssl", "pkey", "-pubin", "-in", str(public), "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    return private, public, der


def _sign(payload: bytes, private: Path, tmp: Path) -> bytes:
    doc = tmp / "payload.bin"
    sig = tmp / "payload.sig"
    doc.write_bytes(payload)
    subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-sign",
            "-inkey",
            str(private),
            "-rawin",
            "-in",
            str(doc),
            "-out",
            str(sig),
        ],
        check=True,
        capture_output=True,
    )
    return sig.read_bytes()


def _keyset_doc(sequence: int, *entries: tuple[bytes, str]) -> bytes:
    import json

    return json.dumps(
        {
            "schema": 1,
            "generated": datetime(2026, 9, 1, tzinfo=UTC).isoformat(),
            "sequence": sequence,
            "keys": [
                {
                    "id": key_fingerprint(der),
                    "algorithm": ALGORITHM,
                    "spki": base64.b64encode(der).decode("ascii"),
                    "status": status,
                }
                for der, status in entries
            ],
        }
    ).encode("utf-8")


def test_the_full_rotation_works_with_real_signatures(tmp_path: Path) -> None:
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    k1_priv, k1_pub, k1_der = _keypair(keys_dir, "k1")
    k2_priv, _k2_pub, k2_der = _keypair(keys_dir, "k2")

    store_dir = tmp_path / "release-keys"
    store_dir.mkdir()
    anchor = tmp_path / "release-public-key-slhdsa.pem"
    anchor.write_bytes(k1_pub.read_bytes())

    store = keyset.load_store(store_dir, anchor)
    assert len(store.keys) == 1
    assert store.keys[0].id == key_fingerprint(k1_der)

    manifest = b'{"schema":1,"channel":"stable","releases":[]}'
    manifest_sig_k2 = _sign(manifest, k2_priv, tmp_path)
    assert (
        asyncio.run(
            keyset.verify_with_any(manifest, manifest_sig_k2, store.candidates(None))
        )
        is None
    ), "K2 must not be trusted before the key set that introduces it"

    doc2 = _keyset_doc(2, (k1_der, "current"), (k2_der, "next"))
    sig2 = _sign(doc2, k1_priv, tmp_path)

    verified = asyncio.run(keyset.verify_with_any(doc2, sig2, store.candidates(None)))
    assert verified is not None, "the key set must verify under the anchor"

    offered = KeySet.model_validate_json(doc2)
    decision = keyset.reconcile(store, offered, verified, None)
    assert decision.outcome is keyset.Outcome.ACCEPTED

    store = asyncio.run(keyset.apply_decision(store_dir, decision, doc2, sig2, anchor))

    assert (
        asyncio.run(
            keyset.verify_with_any(manifest, manifest_sig_k2, store.candidates(None))
        )
        is not None
    ), "K2 must be trusted once the key set introducing it has been consumed"


def test_a_tampered_keyset_does_not_verify(tmp_path: Path) -> None:
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    priv, pub, der = _keypair(keys_dir, "k1")

    doc = _keyset_doc(1, (der, "current"))
    sig = _sign(doc, priv, tmp_path)

    assert asyncio.run(verify_slhdsa(doc, sig, pub)) is True
    assert (
        asyncio.run(
            verify_slhdsa(doc.replace(b'"sequence": 1', b'"sequence": 9'), sig, pub)
        )
        is False
    )


def test_a_keyset_signed_by_an_untrusted_key_becomes_an_offer(
    tmp_path: Path,
) -> None:
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    _k1_priv, k1_pub, _k1_der = _keypair(keys_dir, "k1")
    k3_priv, _k3_pub, k3_der = _keypair(keys_dir, "k3")

    store_dir = tmp_path / "release-keys"
    store_dir.mkdir()
    anchor = tmp_path / "release-public-key-slhdsa.pem"
    anchor.write_bytes(k1_pub.read_bytes())
    store = keyset.load_store(store_dir, anchor)

    doc = _keyset_doc(5, (k3_der, "current"))
    sig = _sign(doc, k3_priv, tmp_path)

    verified = asyncio.run(keyset.verify_with_any(doc, sig, store.candidates(None)))
    assert verified is None

    offered = KeySet.model_validate_json(doc)
    decision = keyset.reconcile(store, offered, verified, None)
    assert decision.outcome is keyset.Outcome.UNTRUSTED_OFFER
    assert not decision.changes_trust
