from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from tests.unit.updates.test_keyset_models import slhdsa_spki

from api.updates.keyset import (
    Outcome,
    TrustedKey,
    TrustStore,
    reconcile,
)
from api.updates.models import KeySet

NOW = datetime(2026, 9, 1, 12, 0, tzinfo=UTC)


def _spki(seed: bytes) -> str:
    return base64.b64encode(slhdsa_spki(seed)).decode("ascii")


def _kid(seed: bytes) -> str:
    return "sha256:" + hashlib.sha256(slhdsa_spki(seed)).hexdigest()


def _entry(seed: bytes, status: str = "current", **over) -> dict:
    body = {
        "id": _kid(seed),
        "algorithm": "SLH-DSA-SHA2-128s",
        "spki": _spki(seed),
        "status": status,
    }
    body.update(over)
    return body


def _keyset(sequence: int, *entries: dict, **over) -> KeySet:
    body = {
        "schema": 1,
        "generated": NOW.isoformat(),
        "sequence": sequence,
        "keys": list(entries),
    }
    body.update(over)
    return KeySet.model_validate(body)


def _trusted(seed: bytes, status: str = "current", anchor: bool = False) -> TrustedKey:
    return TrustedKey(
        id=_kid(seed),
        algorithm="SLH-DSA-SHA2-128s",
        path=Path(f"/etc/gadnet/release-keys/{seed.decode()}.pem"),
        status=status,
        is_anchor=anchor,
    )


K1, K2, K3 = b"k1", b"k2", b"k3"


def _store(*keys: TrustedKey, sequence: int = 1) -> TrustStore:
    return TrustStore(keys=tuple(keys), sequence=sequence)


def test_no_document_published_is_not_an_error():
    decision = reconcile(_store(_trusted(K1)), None, None, NOW, fetched=False)
    assert decision.outcome is Outcome.NO_KEYSET


def test_malformed_never_becomes_a_pending_offer():
    decision = reconcile(
        _store(_trusted(K1)), None, None, NOW, parse_error="keys: field required"
    )
    assert decision.outcome is Outcome.MALFORMED
    assert "field required" in decision.reason


def test_same_sequence_is_a_no_op():
    offered = _keyset(1, _entry(K1))
    decision = reconcile(_store(_trusted(K1), sequence=1), offered, None, NOW)
    assert decision.outcome is Outcome.UNCHANGED
    assert not decision.changes_trust


def test_older_sequence_is_refused_as_a_rollback():
    offered = _keyset(2, _entry(K1))
    decision = reconcile(_store(_trusted(K1), sequence=5), offered, None, NOW)
    assert decision.outcome is Outcome.ROLLBACK_REFUSED
    assert "older than the stored" in decision.reason


def test_unverified_successor_becomes_an_offer_not_a_trust_change():
    offered = _keyset(2, _entry(K2))
    decision = reconcile(_store(_trusted(K1), sequence=1), offered, None, NOW)
    assert decision.outcome is Outcome.UNTRUSTED_OFFER
    assert not decision.changes_trust
    assert decision.added == ()


def test_verified_successor_is_accepted_and_reports_what_changed():
    offered = _keyset(2, _entry(K1, "retired"), _entry(K2, "current"))
    store = _store(_trusted(K1), sequence=1)
    decision = reconcile(store, offered, _trusted(K1), NOW)
    assert decision.outcome is Outcome.ACCEPTED
    assert decision.verified_by == _kid(K1)
    assert decision.added == (_kid(K2),)
    assert decision.removed == (_kid(K1),)


def test_overlap_keeps_both_keys_during_a_rotation():
    offered = _keyset(2, _entry(K1, "current"), _entry(K2, "next"))
    decision = reconcile(_store(_trusted(K1), sequence=1), offered, _trusted(K1), NOW)
    assert decision.outcome is Outcome.ACCEPTED
    assert decision.removed == ()
    assert decision.added == (_kid(K2),)


def test_a_keyset_that_revokes_everything_is_refused():
    offered = _keyset(2, _entry(K1, "revoked"), _entry(K2, "retired"))
    decision = reconcile(_store(_trusted(K1), sequence=1), offered, _trusted(K1), NOW)
    assert decision.outcome is Outcome.SELF_REVOKING_REFUSED
    assert not decision.changes_trust


def test_absence_from_the_document_does_not_retire_the_anchor():
    offered = _keyset(2, _entry(K2, "current"))
    store = _store(_trusted(K1, anchor=True), sequence=1)
    decision = reconcile(store, offered, _trusted(K1, anchor=True), NOW)
    assert decision.outcome is Outcome.ACCEPTED
    assert _kid(K1) not in decision.removed
    assert decision.added == (_kid(K2),)


def test_explicitly_retiring_the_anchor_does_remove_it():
    offered = _keyset(2, _entry(K1, "retired"), _entry(K2, "current"))
    store = _store(_trusted(K1, anchor=True), sequence=1)
    decision = reconcile(store, offered, _trusted(K1, anchor=True), NOW)
    assert decision.outcome is Outcome.ACCEPTED
    assert decision.removed == (_kid(K1),)


def test_revoking_the_anchor_with_no_survivor_is_still_refused():
    offered = _keyset(2, _entry(K1, "revoked"))
    store = _store(_trusted(K1, anchor=True), sequence=1)
    decision = reconcile(store, offered, _trusted(K1, anchor=True), NOW)
    assert decision.outcome is Outcome.SELF_REVOKING_REFUSED


def test_a_key_outside_its_validity_window_is_not_counted_as_a_survivor():
    future = (NOW + timedelta(days=30)).isoformat()
    offered = _keyset(
        2,
        _entry(K1, "retired"),
        _entry(K2, "current", not_before=future),
    )
    decision = reconcile(_store(_trusted(K1), sequence=1), offered, _trusted(K1), NOW)
    assert decision.outcome is Outcome.SELF_REVOKING_REFUSED


def test_an_unset_clock_ignores_validity_windows_rather_than_refusing():
    future = (NOW + timedelta(days=30)).isoformat()
    offered = _keyset(
        2,
        _entry(K1, "retired"),
        _entry(K2, "current", not_before=future),
    )
    decision = reconcile(_store(_trusted(K1), sequence=1), offered, _trusted(K1), None)
    assert decision.outcome is Outcome.ACCEPTED
    assert decision.added == (_kid(K2),)


def test_sequence_is_compared_before_verification_is_consulted():
    unchanged = reconcile(
        _store(_trusted(K1), sequence=4), _keyset(4, _entry(K1)), None, NOW
    )
    older = reconcile(
        _store(_trusted(K1), sequence=4), _keyset(3, _entry(K1)), None, NOW
    )
    assert unchanged.outcome is Outcome.UNCHANGED
    assert older.outcome is Outcome.ROLLBACK_REFUSED


@pytest.mark.parametrize(
    "outcome",
    [
        Outcome.NO_KEYSET,
        Outcome.UNCHANGED,
        Outcome.ROLLBACK_REFUSED,
        Outcome.UNTRUSTED_OFFER,
        Outcome.SELF_REVOKING_REFUSED,
        Outcome.MALFORMED,
    ],
)
def test_only_acceptance_changes_trust(outcome):
    from api.updates.keyset import Decision

    assert Decision(outcome).changes_trust is False
    assert Decision(Outcome.ACCEPTED).changes_trust is True
