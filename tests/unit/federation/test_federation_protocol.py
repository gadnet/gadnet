from __future__ import annotations

import json
from datetime import timedelta

import pytest
from _federation_helpers import NOW, issue, make_fleet, requires_pq, revocations

from api.federation import protocol as P
from api.federation.crypto import (
    ED25519,
    MLDSA65,
    FederationSignatureError,
    HybridPrivateKey,
    b64d,
    b64e,
)

pytestmark = requires_pq


def _flip(signature: dict[str, str], field: str) -> dict[str, str]:
    raw = bytearray(b64d(signature[field]))
    raw[0] ^= 1
    return {**signature, field: b64e(bytes(raw))}


@pytest.mark.parametrize("field", [ED25519, MLDSA65])
def test_both_halves_of_the_hybrid_signature_are_required(field):
    key = HybridPrivateKey.generate()
    signature = key.sign(b"label", b"message")
    key.public.verify(b"label", b"message", signature)
    with pytest.raises(FederationSignatureError):
        key.public.verify(b"label", b"message", _flip(signature, field))


def test_missing_post_quantum_half_is_rejected():
    key = HybridPrivateKey.generate()
    signature = key.sign(b"label", b"message")
    with pytest.raises(FederationSignatureError):
        key.public.verify(b"label", b"message", {ED25519: signature[ED25519]})


def test_signature_for_one_purpose_does_not_verify_for_another():
    key = HybridPrivateKey.generate()
    signature = key.sign(P.LABEL_PASSPORT, b"body")
    with pytest.raises(FederationSignatureError):
        key.public.verify(P.LABEL_PRESENTATION, b"body", signature)


def test_encrypted_key_round_trip_and_wrong_passphrase():
    key = HybridPrivateKey.generate()
    pem = key.to_pem(b"a long passphrase")
    assert HybridPrivateKey.from_pem(pem, b"a long passphrase").public == key.public
    with pytest.raises(ValueError):
        HybridPrivateKey.from_pem(pem, b"wrong passphrase!")


def test_document_size_and_shape_limits():
    with pytest.raises(P.FederationDocumentError):
        P.parse_document("x" * (P.MAX_DOCUMENT_BYTES + 1))
    with pytest.raises(P.FederationDocumentError):
        P.parse_document("[1, 2]")
    with pytest.raises(P.FederationDocumentError):
        P.load(P.Passport, {"type": "gadnet-federation-passport", "extra": 1})


def _setup():
    home = make_fleet("home", "Home")
    friends = make_fleet("friends", "Friends")
    router = HybridPrivateKey.generate()
    held = [issue(home, router, "member"), issue(friends, router, "guest")]
    return home, friends, router, held


def _verify(raw, challenge, anchors, crls=None, now=NOW):
    return P.verify_presentation(
        raw, challenge=challenge, anchors=anchors, revocations=crls or {}, now=now
    )


def test_member_of_own_fleet_and_guest_elsewhere_discloses_only_what_is_asked():
    home, friends, router, held = _setup()
    verifier = HybridPrivateKey.generate().public.fingerprint
    anchors = {friends.fp: P.TrustedAnchor(anchor=friends.anchor)}
    challenge = P.new_challenge(verifier, NOW, timedelta(minutes=10), list(anchors))
    presentation = P.present(router, "anna", held, challenge, NOW)

    assert [p.fleet_id for p in presentation.passports] == ["friends"]
    verdict = _verify(presentation.model_dump(mode="json"), challenge, anchors)
    assert verdict.identity_verified
    assert verdict.membership == "trusted_fleet"
    [membership] = verdict.memberships
    assert (membership.role, membership.status) == ("guest", "valid")
    assert membership.revocation == "missing"


def test_official_anchor_marks_membership_official():
    home, _, router, held = _setup()
    anchors = {home.fp: P.TrustedAnchor(anchor=home.anchor, official=True)}
    challenge = P.new_challenge("0" * 64, NOW, timedelta(minutes=5), list(anchors))
    raw = P.present(router, "r", held, challenge, NOW).model_dump(mode="json")
    verdict = _verify(raw, challenge, anchors, {home.fp: revocations(home, [])})
    assert verdict.membership == "official"
    assert verdict.memberships[0].revocation == "current"


def test_router_without_trusted_passport_still_proves_its_key():
    router = HybridPrivateKey.generate()
    challenge = P.new_challenge("0" * 64, NOW, timedelta(minutes=5), [])
    raw = P.present(router, "r", [], challenge, NOW).model_dump(mode="json")
    verdict = _verify(raw, challenge, {})
    assert verdict.identity_verified
    assert verdict.membership == "none"
    assert verdict.router_fingerprint == router.public.fingerprint


def test_unknown_fleet_is_reported_not_trusted():
    home, friends, router, held = _setup()
    challenge = P.new_challenge("0" * 64, NOW, timedelta(minutes=5), [home.fp])
    raw = P.present(router, "r", held, challenge, NOW).model_dump(mode="json")
    verdict = _verify(raw, challenge, {})
    assert verdict.membership == "unknown_fleet"
    assert verdict.memberships[0].status == "unknown_fleet"


@pytest.mark.parametrize(
    "mutate, code",
    [
        (
            lambda d: d.update(
                nonce=P.new_challenge("0" * 64, NOW, timedelta(1), []).nonce
            ),
            "challenge_mismatch",
        ),
        (lambda d: d.update(router_name="evil"), "presentation_signature_invalid"),
        (
            lambda d: d["passports"][0].update(role="member"),
            "presentation_signature_invalid",
        ),
    ],
)
def test_tampered_or_foreign_answers_are_refused(mutate, code):
    home, friends, router, held = _setup()
    anchors = {friends.fp: P.TrustedAnchor(anchor=friends.anchor)}
    challenge = P.new_challenge("0" * 64, NOW, timedelta(minutes=5), list(anchors))
    raw = P.present(router, "r", held, challenge, NOW).model_dump(mode="json")
    mutate(raw)
    verdict = _verify(raw, challenge, anchors)
    assert not verdict.identity_verified
    assert verdict.problems == [code]


def test_untrusted_clock_expiry_and_skew_fail_closed():
    _, friends, router, held = _setup()
    anchors = {friends.fp: P.TrustedAnchor(anchor=friends.anchor)}
    challenge = P.new_challenge("0" * 64, NOW, timedelta(minutes=5), list(anchors))
    raw = P.present(router, "r", held, challenge, NOW).model_dump(mode="json")
    assert _verify(raw, challenge, anchors, now=None).problems == ["clock_untrusted"]
    late = NOW + timedelta(minutes=6)
    assert _verify(raw, challenge, anchors, now=late).problems == ["challenge_expired"]
    old = P.present(router, "r", held, challenge, NOW - timedelta(minutes=6))
    assert _verify(old.model_dump(mode="json"), challenge, anchors).problems == [
        "clock_skew"
    ]


def test_passport_from_another_router_or_expired_is_invalid():
    _, friends, router, _ = _setup()
    other = HybridPrivateKey.generate()
    stolen = issue(friends, other, "guest")
    expired = issue(friends, router, "guest", not_after=NOW - timedelta(seconds=1))
    anchors = {friends.fp: P.TrustedAnchor(anchor=friends.anchor)}
    challenge = P.new_challenge("0" * 64, NOW, timedelta(minutes=5), list(anchors))
    raw = P.sign_document(
        P.Presentation,
        router,
        P.LABEL_PRESENTATION,
        router_key=router.public.to_json(),
        router_name="r",
        passports=[stolen.model_dump(mode="json")],
        nonce=challenge.nonce,
        verifier=challenge.verifier,
        issued_at=P.iso(NOW),
    ).model_dump(mode="json")
    verdict = _verify(raw, challenge, anchors)
    assert verdict.memberships[0].problems == ["passport_key_mismatch"]
    assert verdict.membership == "invalid"

    raw = P.present(router, "r", [expired], challenge, NOW).model_dump(mode="json")
    assert _verify(raw, challenge, anchors).memberships[0].problems == [
        "passport_expired"
    ]


def test_revoked_and_stale_revocation_lists():
    _, friends, router, held = _setup()
    anchors = {friends.fp: P.TrustedAnchor(anchor=friends.anchor)}
    challenge = P.new_challenge("0" * 64, NOW, timedelta(minutes=5), list(anchors))
    raw = P.present(router, "r", held, challenge, NOW).model_dump(mode="json")
    guest_serial = held[1].serial

    revoked = {friends.fp: revocations(friends, [guest_serial])}
    assert (
        _verify(raw, challenge, anchors, revoked).memberships[0].revocation == "revoked"
    )
    stale = {
        friends.fp: revocations(friends, [], next_update=NOW - timedelta(seconds=1))
    }
    result = _verify(raw, challenge, anchors, stale)
    assert result.memberships[0].revocation == "stale"
    assert result.membership == "invalid"


def test_duplicate_fleet_passports_are_refused():
    _, friends, router, _ = _setup()
    anchors = {friends.fp: P.TrustedAnchor(anchor=friends.anchor)}
    challenge = P.new_challenge("0" * 64, NOW, timedelta(minutes=5), list(anchors))
    two = [issue(friends, router, "guest"), issue(friends, router, "member")]
    raw = P.sign_document(
        P.Presentation,
        router,
        P.LABEL_PRESENTATION,
        router_key=router.public.to_json(),
        router_name="r",
        passports=[p.model_dump(mode="json") for p in two],
        nonce=challenge.nonce,
        verifier=challenge.verifier,
        issued_at=P.iso(NOW),
    ).model_dump(mode="json")
    assert "passport_duplicate_fleet" in _verify(raw, challenge, anchors).problems


def test_canonical_bytes_ignore_key_order():
    assert (
        P.canonical({"b": 1, "a": 2, "signature": {}})
        == json.dumps({"a": 2, "b": 1}, separators=(",", ":")).encode()
    )


def test_official_badge_needs_a_current_revocation_list():
    home, _, router, held = _setup()
    anchors = {home.fp: P.TrustedAnchor(anchor=home.anchor, official=True)}
    challenge = P.new_challenge("0" * 64, NOW, timedelta(minutes=5), list(anchors))
    raw = P.present(router, "r", held, challenge, NOW).model_dump(mode="json")
    verdict = _verify(raw, challenge, anchors)
    assert verdict.membership == "trusted_fleet"
    assert "official_revocation_unknown" in verdict.warnings


def test_a_passport_longer_than_the_fleet_limit_is_refused():
    home = make_fleet("home", "Home")
    router = HybridPrivateKey.generate()
    held = [
        issue(
            home,
            router,
            not_before=NOW - timedelta(days=1),
            not_after=NOW + timedelta(days=P.MAX_PASSPORT_DAYS),
        )
    ]
    anchors = {home.fp: P.TrustedAnchor(anchor=home.anchor)}
    challenge = P.new_challenge("0" * 64, NOW, timedelta(minutes=5), list(anchors))
    raw = P.present(router, "r", held, challenge, NOW).model_dump(mode="json")
    [membership] = _verify(raw, challenge, anchors).memberships
    assert membership.status == "invalid"
    assert membership.problems == ["passport_validity_invalid"]


def test_the_fleet_signed_name_is_reported_apart_from_the_declared_one():
    home = make_fleet("home", "Home")
    router = HybridPrivateKey.generate()
    held = [issue(home, router, router_name="kowalski-home")]
    anchors = {home.fp: P.TrustedAnchor(anchor=home.anchor)}
    challenge = P.new_challenge("0" * 64, NOW, timedelta(minutes=5), list(anchors))
    raw = P.present(router, "bank-branch", held, challenge, NOW).model_dump(mode="json")
    verdict = _verify(raw, challenge, anchors)
    assert verdict.router_name == "bank-branch"
    assert verdict.attested_name == "kowalski-home"
    assert "router_name_differs" in verdict.warnings
