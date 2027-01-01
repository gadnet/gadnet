from __future__ import annotations

import base64
import hashlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from pydantic import ValidationError

from api.updates.models import (
    MAX_KEYSET_ENTRIES,
    MAX_SPKI_BYTES,
    KeyEntry,
    KeySet,
    key_fingerprint,
)

GENERATED = "2026-09-01T00:00:00Z"


def slhdsa_spki(seed: bytes) -> bytes:
    return (
        bytes.fromhex("3030300b0609608648016503040314032100")
        + hashlib.sha256(seed).digest()
    )


def _spki(seed: bytes = b"one") -> str:
    return base64.b64encode(slhdsa_spki(seed)).decode("ascii")


def _entry(seed: bytes = b"one", **over) -> dict:
    body = {
        "id": key_fingerprint(slhdsa_spki(seed)),
        "algorithm": "SLH-DSA-SHA2-128s",
        "spki": _spki(seed),
        "status": "current",
    }
    body.update(over)
    return body


def _doc(*entries: dict, **over) -> dict:
    body = {
        "schema": 1,
        "generated": GENERATED,
        "sequence": 1,
        "keys": list(entries) or [_entry()],
    }
    body.update(over)
    return body


def test_fingerprint_is_sha256_over_the_der():
    der = b"whatever bytes"
    assert key_fingerprint(der) == "sha256:" + hashlib.sha256(der).hexdigest()


def test_a_well_formed_entry_round_trips_to_the_same_der():
    entry = KeyEntry.model_validate(_entry())
    assert entry.spki_der == slhdsa_spki(b"one")
    assert entry.id == key_fingerprint(entry.spki_der)


def test_an_id_that_does_not_match_its_own_key_is_refused():
    with pytest.raises(ValidationError, match="does not match sha256 of its own spki"):
        KeyEntry.model_validate(_entry(id="sha256:" + "0" * 64))


def test_pem_in_the_spki_field_is_refused():
    with pytest.raises(ValidationError, match="base64 DER, not PEM"):
        KeyEntry.model_validate(_entry(spki="-----BEGIN PUBLIC KEY-----\n" + _spki()))


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("spki", "not base64 !!"),
        ("algorithm", "ML-DSA-65"),
        ("status", "probationary"),
        ("id", "66b274b0"),
    ],
)
def test_malformed_fields_are_refused(field, value):
    with pytest.raises(ValidationError):
        KeyEntry.model_validate(_entry(**{field: value}))


def test_an_oversized_key_is_refused_before_it_reaches_disk():
    oversized = base64.b64encode(b"A" * (MAX_SPKI_BYTES + 1)).decode("ascii")
    with pytest.raises(ValidationError, match="over the"):
        KeyEntry.model_validate(_entry(spki=oversized, id=key_fingerprint(b"A" * 8)))


def test_unknown_fields_are_refused():
    with pytest.raises(ValidationError):
        KeyEntry.model_validate({**_entry(), "trust_me": True})


def test_the_outer_document_tolerates_unknown_fields():
    doc = KeySet.model_validate({**_doc(), "future_field": "ignored"})
    assert doc.sequence == 1


def test_duplicate_key_ids_are_refused():
    with pytest.raises(ValidationError, match="same key id twice"):
        KeySet.model_validate(_doc(_entry(), _entry()))


def test_an_empty_key_list_is_refused():
    with pytest.raises(ValidationError, match="at least one key"):
        KeySet.model_validate(_doc(keys=[]))


def test_sequence_must_start_at_one():
    with pytest.raises(ValidationError):
        KeySet.model_validate(_doc(sequence=0))


def test_current_must_name_a_listed_key():
    with pytest.raises(ValidationError, match="not in the key list"):
        KeySet.model_validate(_doc(current="sha256:" + "1" * 64))


def test_too_many_keys_are_refused_at_parse_time():
    entries = [_entry(bytes([i])) for i in range(MAX_KEYSET_ENTRIES + 1)]
    with pytest.raises(ValidationError, match="over the"):
        KeySet.model_validate(_doc(*entries))


def test_usable_orders_current_before_next_and_drops_retired():
    doc = KeySet.model_validate(
        _doc(
            _entry(b"n", status="next"),
            _entry(b"r", status="retired"),
            _entry(b"c", status="current"),
        )
    )
    usable = doc.usable(None)
    assert [k.status for k in usable] == ["current", "next"]


def test_classical_key_cannot_be_labeled_slhdsa():
    der = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    with pytest.raises(
        ValidationError, match="must contain an SLH-DSA-SHA2-128s public key"
    ):
        KeyEntry.model_validate(
            _entry(spki=base64.b64encode(der).decode(), id=key_fingerprint(der))
        )
