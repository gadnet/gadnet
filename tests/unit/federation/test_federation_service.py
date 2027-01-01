from __future__ import annotations

import json
import os
from datetime import timedelta

import pytest
from _federation_helpers import NOW, dumps, issue, make_fleet, requires_pq, revocations

from api.federation import service as S
from api.federation.crypto import HybridPrivateKey

pytestmark = requires_pq


def _grouped(fp: str) -> str:
    return " ".join(fp[i : i + 4] for i in range(0, 64, 4)).upper()


def test_fleet_is_trusted_only_with_the_matching_fingerprint(routers):
    fleet = make_fleet("friends", "Friends")
    other = make_fleet("other", "Other")
    with pytest.raises(S.FederationError) as exc:
        S.add_anchor(dumps(fleet.anchor), other.fp)
    assert exc.value.code == "fingerprint_mismatch"
    S.add_anchor(dumps(fleet.anchor), _grouped(fleet.fp))
    assert list(S.anchors()) == [fleet.fp]
    with pytest.raises(S.FederationError) as exc:
        S.add_anchor(dumps(fleet.anchor), fleet.fp)
    assert exc.value.code == "anchor_exists"


def test_builtin_anchor_is_official_and_cannot_be_removed(routers):
    fleet = make_fleet("gadnet", "GADNET")
    (routers.builtin / "gadnet.json").write_text(dumps(fleet.anchor))
    (routers.builtin / "broken.json").write_text("{}")
    trusted = S.anchors()
    assert trusted[fleet.fp].official is True
    with pytest.raises(S.FederationError) as exc:
        S.remove_anchor(fleet.fp)
    assert exc.value.code == "anchor_builtin"
    summary = S.summary()
    assert summary["fleets"][0]["official"] is True
    assert summary["router"]["fingerprint"] is None


def test_member_and_guest_passports_coexist_and_renewal_replaces(routers):
    home, friends = make_fleet("home", "Home"), make_fleet("friends", "Friends")
    for fleet in (home, friends):
        S.add_anchor(dumps(fleet.anchor), fleet.fp)
    key = S.ensure_key()
    S.import_passport(dumps(issue(home, key, "member")))
    S.import_passport(dumps(issue(friends, key, "guest")))
    S.import_passport(dumps(issue(friends, key, "member")))
    roles = {p["fleet_id"]: p["role"] for p in S.summary()["passports"]}
    assert roles == {"home": "member", "friends": "member"}
    S.remove_passport(friends.fp)
    assert [p.fleet_id for p in S.passports()] == ["home"]


def test_passport_checks_on_import(routers):
    fleet = make_fleet("friends", "Friends")
    key = S.ensure_key()
    with pytest.raises(S.FederationError) as exc:
        S.import_passport(dumps(issue(fleet, key)))
    assert exc.value.code == "anchor_not_found"
    S.add_anchor(dumps(fleet.anchor), fleet.fp)
    with pytest.raises(S.FederationError) as exc:
        S.import_passport(dumps(issue(fleet, HybridPrivateKey.generate())))
    assert exc.value.code == "passport_not_ours"
    with pytest.raises(S.FederationError) as exc:
        S.import_passport(dumps(issue(fleet, key, not_after=NOW - timedelta(days=1))))
    assert exc.value.code == "passport_expired"
    impostor = make_fleet("friends", "Friends")
    forged = issue(impostor, key).model_dump(mode="json")
    forged["fleet_fingerprint"] = fleet.fp
    with pytest.raises(S.FederationError) as exc:
        S.import_passport(json.dumps(forged))
    assert exc.value.code == "passport_invalid"


def test_older_revocation_list_cannot_replace_a_newer_one(routers):
    fleet = make_fleet("friends", "Friends")
    S.add_anchor(dumps(fleet.anchor), fleet.fp)
    S.import_revocations(dumps(revocations(fleet, ["a" * 32], number=2)))
    with pytest.raises(S.FederationError) as exc:
        S.import_revocations(dumps(revocations(fleet, [], number=1)))
    assert exc.value.code == "revocations_older"
    assert S.revocation_lists()[fleet.fp].is_revoked("a" * 32)
    S.remove_anchor(fleet.fp)
    assert S.revocation_lists() == {}


def test_full_exchange_between_two_routers(routers):
    friends = make_fleet("friends", "Friends")
    routers.use("a")
    S.add_anchor(dumps(friends.anchor), friends.fp)
    S.import_passport(dumps(issue(friends, S.ensure_key(), "guest")))

    routers.use("b")
    S.add_anchor(dumps(friends.anchor), friends.fp)
    challenge = dumps(S.create_challenge())

    routers.use("a")
    verifier = json.loads(challenge)["verifier"]
    with pytest.raises(S.FederationError) as exc:
        S.present(challenge, "0" * 32 if verifier[-32:] != "0" * 32 else "1" * 32)
    assert exc.value.code == "verifier_fingerprint_mismatch"
    assert S.challenge_preview(challenge)["verifier"] == verifier
    answer = json.dumps(S.present(challenge, _grouped(verifier)[-39:]))

    routers.use("b")
    verdict = S.verify(answer)
    assert verdict.identity_verified and verdict.membership == "trusted_fleet"
    assert verdict.memberships[0].role == "guest"
    with pytest.raises(S.FederationError) as exc:
        S.verify(answer)
    assert exc.value.code == "challenge_unknown"

    fp = verdict.router_fingerprint
    for typed in (fp[-16:], fp[-31:], "0" * 32 if fp[-32:] != "0" * 32 else "1" * 32):
        with pytest.raises(S.FederationError) as exc:
            S.trust_router(fp, "Anna", "admin", typed)
        assert exc.value.code == "router_fingerprint_mismatch"
    entry = S.trust_router(fp, "Anna", "admin", _grouped(fp)[-39:])
    assert entry["memberships"][0]["role"] == "guest"
    with pytest.raises(S.FederationError) as exc:
        S.trust_router(fp, "again", "admin", fp)
    assert exc.value.code == "router_not_verified"
    S.untrust_router(verdict.router_fingerprint)
    assert S.trusted_routers() == []


def test_own_challenge_and_untrusted_clock_are_refused(routers):
    challenge = dumps(S.create_challenge())
    with pytest.raises(S.FederationError) as exc:
        S.present(challenge, json.loads(challenge)["verifier"])
    assert exc.value.code == "challenge_own"
    routers.clock["now"] = None
    with pytest.raises(S.FederationError) as exc:
        S.create_challenge()
    assert exc.value.code == "clock_untrusted"


def test_unverified_router_cannot_be_trusted(routers):
    with pytest.raises(S.FederationError) as exc:
        S.trust_router("ab" * 32, "x", "admin", "ab" * 16)
    assert exc.value.code == "router_not_verified"
    with pytest.raises(S.FederationError) as exc:
        S.trust_router("not hex", "x", "admin", "ab" * 16)
    assert exc.value.code == "fingerprint_format"


def test_key_is_created_once_and_private(routers):
    S.ensure_key()
    path = S.state_dir() / S.KEY_FILE
    assert path.exists()
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
    assert S.ensure_key().public == S.ensure_key().public
    assert S.own_history()["origin"] == S.ensure_key().public.fingerprint


def test_verified_anchors_are_cached_until_a_file_changes(routers, monkeypatch):
    fleet = make_fleet("friends", "Friends")
    S.add_anchor(dumps(fleet.anchor), fleet.fp)
    S.import_revocations(dumps(revocations(fleet, [])))
    checks = []
    real = S.P.FleetAnchor.verify_self

    def counted(self):
        checks.append(self.fleet_id)
        return real(self)

    monkeypatch.setattr(S.P.FleetAnchor, "verify_self", counted)
    S._memo.clear()
    for _ in range(3):
        S.summary()
    assert checks == ["friends"]

    other = make_fleet("other", "Other")
    (routers.builtin / "other.json").write_text(dumps(other.anchor))
    assert set(S.anchors()) == {fleet.fp, other.fp}
    S.remove_anchor(fleet.fp)
    assert set(S.anchors()) == {other.fp}
    assert S.revocation_lists() == {}


def _entry(fp: str, **extra: object) -> dict:
    return {"fingerprint": fp, "label": "P", **extra}


def test_trusted_routers_file_is_signed_by_the_router_key(routers):
    routers.use("a")
    key = S.ensure_key()
    with S._lock:
        S._write_trusted([_entry("ab" * 32)])
    raw = json.loads((S.state_dir() / S.TRUSTED_FILE).read_text(encoding="utf-8"))
    assert raw["v"] == 1 and raw["key"] == key.public.fingerprint
    assert set(raw["signature"]) == {"ed25519", "mldsa65"}
    assert [r["fingerprint"] for r in S.trusted_routers()] == ["ab" * 32]
    assert S.trusted_integrity() == "ok"


def test_an_edited_trusted_routers_file_admits_nobody(routers):
    routers.use("a")
    S.ensure_key()
    with S._lock:
        S._write_trusted([_entry("ab" * 32)])
    path = S.state_dir() / S.TRUSTED_FILE
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["routers"].append(_entry("cd" * 32, offered=[{"id": "0a1b2c3d"}]))
    path.write_text(json.dumps(raw), encoding="utf-8")
    assert S.trusted_routers() == []
    assert S.trusted_integrity() == "invalid"
    assert S.summary()["trusted_integrity"] == "invalid"
    with S._lock, pytest.raises(S.FederationError) as exc:
        S.routers_for_update()
    assert exc.value.code == "trusted_file_invalid"
    with S._lock:
        assert S.routers_for_update(start_over=True) == []


def test_a_list_signed_by_another_key_is_invalid(routers):
    routers.use("a")
    S.ensure_key()
    other = HybridPrivateKey.generate()
    body = {"v": 1, "key": other.public.fingerprint, "routers": [_entry("ab" * 32)]}
    from api.federation import protocol as P

    body["signature"] = other.sign(P.LABEL_TRUSTED, P.canonical(body))
    (S.state_dir() / S.TRUSTED_FILE).write_text(json.dumps(body), encoding="utf-8")
    assert S.trusted_routers() == [] and S.trusted_integrity() == "invalid"


def test_a_list_from_before_signing_is_signed_once_and_kept(routers):
    routers.use("a")
    S.ensure_key()
    path = S.state_dir() / S.TRUSTED_FILE
    path.write_text(json.dumps([_entry("ab" * 32), "junk"]), encoding="utf-8")
    assert S.trusted_routers() == [] and S.trusted_integrity() == "unsigned"
    assert S.migrate_trusted_routers() is True
    assert S.migrate_trusted_routers() is False
    assert [r["fingerprint"] for r in S.trusted_routers()] == ["ab" * 32]
    assert S.trusted_integrity() == "ok"


def test_a_change_never_drops_an_unsigned_list(routers):
    routers.use("a")
    S.ensure_key()
    path = S.state_dir() / S.TRUSTED_FILE
    path.write_text(json.dumps([_entry("ab" * 32)]), encoding="utf-8")
    with S._lock:
        routers_now = S.routers_for_update()
    assert [r["fingerprint"] for r in routers_now] == ["ab" * 32]


def test_callers_get_their_own_copy_of_the_cached_list(routers):
    routers.use("a")
    S.ensure_key()
    with S._lock:
        S._write_trusted([_entry("ab" * 32)])
    S.trusted_routers()[0]["label"] = "changed in memory"
    assert S.trusted_routers()[0]["label"] == "P"


def test_suspend_and_resume_preserve_terms_and_names(routers):
    from api.federation import gateway as G
    from api.federation import terms as T

    routers.use("a")
    S.ensure_key()
    fp = "ab" * 32
    entry = _entry(fp)
    entry.update(
        offered=[
            {
                "id": "01020304",
                "name": "Panel",
                "protocol": "https",
                "port": 443,
                "target_host": "10.0.1.20",
                "public_name": "panel.example",
            }
        ],
        allowed_zones=["trusted"],
        approved_names=["panel.example"],
        name_prefix=fp[:12],
        received_offer={
            "number": 2,
            "services": [
                {
                    "id": "05060708",
                    "name": "Remote",
                    "protocol": "https",
                    "port": 443,
                    "public_name": "remote.example",
                }
            ],
            "relay": {
                "url": "wss://relay.example/v1",
                "channel": "c" * 24,
                "client_secret": "s" * 32,
            },
        },
    )
    with S._lock:
        S._write_trusted([entry])

    suspended = S.suspend_router(fp, "admin", "audit hold")
    assert suspended["suspended"] is True
    assert suspended["suspended_by"] == "admin"
    assert suspended["suspended_reason"] == "audit hold"
    assert suspended["offered"] == entry["offered"]
    assert suspended["approved_names"] == ["panel.example"]
    assert T.public_view(suspended)["suspended"] is True

    import ipaddress

    routes, _, _ = G.plan(
        S.trusted_routers(), {}, ipaddress.IPv4Network("198.18.77.0/24"), 47100
    )
    assert routes == []

    resumed = S.resume_router(fp)
    assert "suspended" not in resumed
    assert resumed["offered"] == entry["offered"]
    assert resumed["approved_names"] == ["panel.example"]
    assert T.public_view(resumed)["suspended"] is False
