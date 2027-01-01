from __future__ import annotations

import base64
import json
import os
import socket
import sys
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from _federation_helpers import requires_pq

from api.federation import gateway as G
from api.federation import handshake as H
from api.federation import keystore as K
from api.federation import serve as SV
from api.federation import service as S
from api.federation import signer as SG
from api.federation import terms as T
from api.federation.crypto import HybridPrivateKey

pytestmark = requires_pq

ROOT = Path(__file__).resolve().parents[3]
SIGNER = ROOT / "scripts" / "security" / "federation-signer.py"
NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
CERT = "c0" * 32
SERVICE = "0a1b2c3d"


def test_rotation_link_is_signed_by_the_old_key_and_chains(tmp_path):
    store = K.KeyStore(tmp_path)
    first = store.ensure(NOW).public.fingerprint
    store.rotate("routine", NOW)
    second = store.load().public.fingerprint
    store.rotate("routine", NOW)
    third = store.load().public.fingerprint
    history = store.history()
    assert history["origin"] == first
    path = K.follow(history["links"], first, third)
    assert [(x.old, x.new) for x in path] == [(first, second), (second, third)]
    assert [x.old for x in K.follow(history["links"], second, third)] == [second]
    assert K.chain_from(history, second) == history["links"][1:]


def test_a_tampered_link_does_not_verify(tmp_path):
    store = K.KeyStore(tmp_path)
    first = store.ensure(NOW).public.fingerprint
    link = store.rotate("routine", NOW)
    forged = dict(link, new="ab" * 32)
    with pytest.raises(K.SuccessionError) as exc:
        K.follow([forged], first, "ab" * 32)
    assert exc.value.code == "signature"
    stranger = HybridPrivateKey.generate()
    other = K.make_link(stranger, "cd" * 32, "routine", 1, NOW)
    with pytest.raises(K.SuccessionError):
        K.follow([other], first, "cd" * 32)


def test_the_signer_never_signs_a_retirement_on_request(tmp_path):
    store = K.KeyStore(tmp_path)
    key = store.ensure(NOW)
    with pytest.raises(K.KeyStoreError) as exc:
        store.sign(K.LABEL_RETIREMENT, b"{}")
    assert exc.value.code == "label_forbidden"
    with pytest.raises(K.KeyStoreError) as exc:
        store.sign(b"x", b"y", expect="00" * 32)
    assert exc.value.code == "key_changed"
    signature = store.sign(b"label", b"msg", expect=key.public.fingerprint)
    key.public.verify(b"label", b"msg", signature)


def test_an_interrupted_rotation_ends_on_a_key_that_matches_its_history(tmp_path):
    store = K.KeyStore(tmp_path)
    store.ensure(NOW)
    link = store.rotate("routine", NOW)
    new = store.load()
    (tmp_path / K.KEY_FILE).rename(tmp_path / K.NEXT_KEY_FILE)
    old = HybridPrivateKey.generate()
    (tmp_path / K.KEY_FILE).write_bytes(old.to_pem())
    assert store.load().public == new.public
    assert link["new"] == new.public.fingerprint


def test_the_legacy_key_is_adopted_flagged_and_removed(tmp_path):
    legacy = tmp_path / "certs" / "federation-identity.key"
    legacy.parent.mkdir()
    old = HybridPrivateKey.generate()
    legacy.write_bytes(old.to_pem())
    store = K.KeyStore(tmp_path / "fedkey")
    assert store.ensure(NOW, legacy).public == old.public
    assert store.history()["legacy_exposed"] is True
    assert not legacy.exists()
    store.rotate("routine", NOW)
    assert store.history()["legacy_exposed"] is False


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_key_files_are_private(tmp_path):
    store = K.KeyStore(tmp_path / "fedkey")
    store.ensure(NOW)
    assert (tmp_path / "fedkey").stat().st_mode & 0o777 == 0o700
    assert (tmp_path / "fedkey" / K.KEY_FILE).stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "fedkey" / K.HISTORY_FILE).stat().st_mode & 0o777 == 0o644


@pytest.fixture
def helper(tmp_path, monkeypatch):
    monkeypatch.setenv("PYTHONPATH", str(ROOT / "router"))
    backend = SG.HelperBackend(
        [sys.executable, str(SIGNER), "--key-dir", str(tmp_path / "fedkey")]
    )
    SG.set_backend_for_tests(backend)
    yield backend
    SG.set_backend_for_tests(None)
    backend._kill()


def test_the_root_signer_signs_without_handing_out_the_key(helper):
    key = SG.ensure()
    signature = key.sign(b"gadnet-test/v1", b"payload")
    key.public.verify(b"gadnet-test/v1", b"payload", signature)
    answer = SG.state()
    assert set(answer) >= {"fingerprint", "public", "history"}
    assert "PRIVATE" not in json.dumps(answer)
    with pytest.raises(SG.SignerUnavailable) as exc:
        helper.request(
            {
                "op": "sign",
                "label": base64.b64encode(K.LABEL_RETIREMENT).decode(),
                "message": "e30=",
            }
        )
    assert exc.value.code == "label_forbidden"
    assert SG.custody() == "root_signer"


def test_the_root_signer_rotates_and_restarts(helper):
    before = SG.ensure()
    answer = SG.rotate("routine")
    after = SG.ensure()
    assert after.public != before.public
    assert answer["link"]["new"] == after.public.fingerprint
    with pytest.raises(SG.SignerUnavailable) as exc:
        before.sign(b"l", b"m")
    assert exc.value.code == "key_changed"
    helper._kill()
    assert SG.ensure().public == after.public


def _entry(fingerprint: str, **extra):
    return {"fingerprint": fingerprint, "label": "B", **extra}


def test_rotation_keeps_the_trusted_list_and_the_published_prefix(routers):
    first = S.ensure_key().public.fingerprint
    with S._lock:
        S._write_trusted([_entry("ab" * 32)])
    status = S.rotate_key("routine")
    assert status["fingerprint"] != first
    assert status["rotations"] == 1 and status["last_reason"] == "routine"
    raw = json.loads((S.state_dir() / S.TRUSTED_FILE).read_text(encoding="utf-8"))
    assert raw["key"] == status["fingerprint"]
    assert S.trusted_integrity() == "ok"
    [entry] = S.trusted_routers()
    assert entry["own_prefix"] == first[:12]
    assert T.own_prefix(entry, status["fingerprint"]) == first[:12]


def test_a_list_signed_by_the_retired_key_still_holds_and_is_resigned(routers):
    S.ensure_key()
    with S._lock:
        S._write_trusted([_entry("ab" * 32)])
    path = S.state_dir() / S.TRUSTED_FILE
    stale = path.read_text(encoding="utf-8")
    S.rotate_key("routine")
    path.write_text(stale, encoding="utf-8")
    S._memo.clear()
    assert [r["fingerprint"] for r in S.trusted_routers()] == ["ab" * 32]
    assert S.migrate_trusted_routers() is True
    assert S.migrate_trusted_routers() is False


def test_rotation_is_scheduled(routers, monkeypatch):
    S.ensure_key()
    monkeypatch.setattr(S, "rotation_days", lambda: 30)
    created = datetime.fromisoformat(S.own_history()["created_at"])
    routers.clock["now"] = created
    assert S.rotate_if_due() is False
    routers.clock["now"] = created + timedelta(days=31)
    assert S.rotate_if_due() is True
    rotated = datetime.fromisoformat(S.own_history()["rotated_at"])
    routers.clock["now"] = rotated + timedelta(days=29)
    assert S.rotate_if_due() is False
    monkeypatch.setattr(S, "rotation_days", lambda: 0)
    routers.clock["now"] = created + timedelta(days=400)
    assert S.rotate_if_due() is False


def _partner_rotates(routers, reason="routine"):
    routers.use("b")
    old = S.ensure_key().public.fingerprint
    routers.stolen = HybridPrivateKey.from_pem(
        (S.state_dir() / K.KEY_FILE).read_bytes()
    )
    routers.use("a")
    S.ensure_key()
    with S._lock:
        S._write_trusted([_entry(old, allowed_zones=["trusted"])])
    routers.use("b")
    S.rotate_key(reason)
    new = S.ensure_key().public.fingerprint
    links = S.own_history()["links"]
    routers.use("a")
    return old, new, links


def test_a_routine_rotation_is_followed_with_terms_and_names(routers):
    old, new, links = _partner_rotates(routers)
    succession = S.judge_succession(links, new)
    S.apply_succession(succession)
    [entry] = S.trusted_routers()
    assert entry["fingerprint"] == new
    assert entry["allowed_zones"] == ["trusted"]
    assert entry["name_prefix"] == old[:12] == T.name_prefix(entry)
    assert entry["retired_keys"] == {old: new}
    S.apply_succession(succession)


def test_a_compromised_rotation_suspends_the_partner(routers):
    old, new, links = _partner_rotates(routers, "compromised")
    with pytest.raises(S.KeyEvent) as exc:
        S.judge_succession(links, new)
    assert exc.value.kind == "compromised"
    assert S.trusted_routers() == []
    [held] = S.suspended_routers()
    assert held["fingerprint"] == old and held["successor"] == new
    assert held["entry"]["allowed_zones"] == ["trusted"]


def test_a_retired_key_speaking_again_suspends_the_partner(routers):
    old, new, links = _partner_rotates(routers)
    S.apply_succession(S.judge_succession(links, new))
    event = S.report_retired_key(old)
    assert event is not None and event.kind == "retired_key_used"
    assert S.trusted_routers() == []
    assert S.report_retired_key("ee" * 32) is None


def test_two_successors_of_one_key_are_a_fork(routers):
    old, new, links = _partner_rotates(routers)
    S.apply_succession(S.judge_succession(links, new))
    thief = HybridPrivateKey.generate().public.fingerprint
    forged = K.make_link(routers.stolen, thief, "routine", 1, NOW)
    with pytest.raises(S.KeyEvent) as exc:
        S.judge_succession([forged], thief)
    assert exc.value.kind == "fork"
    assert S.trusted_routers() == []
    assert S.suspended_routers()[0]["reason"] == "fork"


def test_a_thief_rotating_first_is_caught_when_the_owner_rotates(routers):
    old, new, links = _partner_rotates(routers)
    thief = HybridPrivateKey.generate().public.fingerprint
    forged = K.make_link(routers.stolen, thief, "routine", 1, NOW)
    S.apply_succession(S.judge_succession([forged], thief))
    with pytest.raises(S.KeyEvent) as exc:
        S.judge_succession(links, new)
    assert exc.value.kind == "fork"
    assert S.trusted_routers() == []


def test_links_from_an_untrusted_key_prove_nothing(routers):
    S.ensure_key()
    stranger = K.KeyStore(S.state_dir().parent / "stranger")
    stranger.ensure(NOW)
    stranger.rotate("routine", NOW)
    links = stranger.history()["links"]
    new = stranger.load().public.fingerprint
    with pytest.raises(S.FederationError) as exc:
        S.judge_succession(links, new)
    assert exc.value.code == "succession_no_path"


def _echo_listener():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def echo():
        conn, _ = listener.accept()
        with conn:
            conn.sendall(conn.recv(1024).upper())

    threading.Thread(target=echo, daemon=True).start()
    return listener


def test_a_rotated_partner_is_followed_inside_the_handshake(routers, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    listener = _echo_listener()
    port = listener.getsockname()[1]
    svc = {
        "id": SERVICE,
        "name": "Echo",
        "protocol": "tcp",
        "port": port,
        "target_host": "127.0.0.1",
        "public_name": None,
    }
    routers.use("b")
    old = S.ensure_key().public.fingerprint
    routers.use("a")
    server = S.ensure_key()
    with S._lock:
        S._write_trusted([_entry(old, offered=[svc])])
    routers.use("b")
    S.rotate_key("routine")
    client = S.ensure_key()
    links = S.own_history()["links"]
    routers.use("a")
    monkeypatch.setattr(
        T,
        "_zones",
        lambda: {"lan": {"subnet": "127.0.0.0/8", "gateway": "127.255.255.254"}},
    )
    monkeypatch.setattr(SV, "own_certificate_sha256", lambda: CERT)
    app = FastAPI()
    app.include_router(SV.federation_stream_router)
    with TestClient(app).websocket_connect("/federation/v1/stream") as ws:
        hello, nonce = H.client_hello(client, SERVICE, expect=server.public.fingerprint)
        ws.send_bytes(hello)
        assert H.message_type(ws.receive_bytes()) == "key_unknown"
        ws.send_bytes(H.client_succession(links))
        proof = H.client_proof(
            client,
            ws.receive_bytes(),
            expected_server=server.public.fingerprint,
            observed_cert=CERT,
            client_nonce=nonce,
            service=SERVICE,
        )
        ws.send_bytes(proof)
        H.decode(ws.receive_bytes(), "ready")
        ws.send_bytes(b"after rotation")
        assert ws.receive_bytes() == b"AFTER ROTATION"
    listener.close()
    [entry] = S.trusted_routers()
    assert entry["fingerprint"] == client.public.fingerprint
    assert entry["retired_keys"] == {old: client.public.fingerprint}


def test_a_rotated_server_hands_its_links_to_the_dialling_router(routers):
    routers.use("a")
    old_a = S.ensure_key().public.fingerprint
    routers.use("b")
    client = S.ensure_key()
    with S._lock:
        S._write_trusted([_entry(old_a)])
    routers.use("a")
    S.rotate_key("routine")
    server = S.ensure_key()
    hello, nonce = H.client_hello(client, SERVICE, expect=old_a)
    expect = H.hello_expect(hello)
    challenge, state = H.server_challenge(
        server, hello, own_cert=CERT, succession=S.own_succession(expect)
    )
    routers.use("b")
    fingerprint, links = H.challenge_key(challenge)
    assert fingerprint == server.public.fingerprint and len(links) == 1
    succession = G._partner_succession(old_a, fingerprint, links)
    proof = H.client_proof(
        client,
        challenge,
        expected_server=fingerprint,
        observed_cert=CERT,
        client_nonce=nonce,
        service=SERVICE,
    )
    H.server_verify(state, proof)
    S.apply_succession(succession)
    assert S.trusted_routers()[0]["fingerprint"] == server.public.fingerprint
    with pytest.raises(H.HandshakeError):
        G._partner_succession(server.public.fingerprint, "ab" * 32, [])


def test_the_key_is_fixed_unless_the_admin_chose_automatic(routers, monkeypatch):
    S.ensure_key()
    monkeypatch.setattr(S, "_get_system_value", lambda key, default=None: default)
    assert S.rotation_days() == 0
    status = S.key_status()
    assert status["rotation_mode"] == "fixed" and status["next_rotation"] is None
    routers.clock["now"] = datetime(2030, 1, 1, tzinfo=UTC)
    assert S.rotate_if_due() is False


def test_automatic_rotation_needs_the_partners_agreement(routers, monkeypatch):
    S.ensure_key()
    stored: dict[str, str] = {}
    import api.core.config as C

    monkeypatch.setattr(C, "_set_system_value", stored.__setitem__)
    monkeypatch.setattr(
        S, "_get_system_value", lambda key, default=None: stored.get(key, default)
    )
    with pytest.raises(S.FederationError) as exc:
        S.set_rotation_policy("automatic", 90, agreed=False)
    assert exc.value.code == "rotation_not_agreed"
    with pytest.raises(S.FederationError) as exc:
        S.set_rotation_policy("automatic", 3, agreed=True)
    assert exc.value.code == "rotation_days_invalid"
    status = S.set_rotation_policy("automatic", 30, agreed=True)
    assert stored["FEDERATION_KEY_ROTATION_DAYS"] == "30"
    assert status["rotation_mode"] == "automatic" and status["rotation_days"] == 30
    status = S.set_rotation_policy("fixed", 0, agreed=False)
    assert stored["FEDERATION_KEY_ROTATION_DAYS"] == "0"
    assert status["rotation_mode"] == "fixed"


def test_the_signer_takes_over_the_legacy_key_on_first_contact(tmp_path):
    import importlib.util

    spec = importlib.util.spec_from_file_location("fed_signer", SIGNER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    legacy = tmp_path / "certs" / "federation-identity.key"
    legacy.parent.mkdir()
    old = HybridPrivateKey.generate()
    legacy.write_bytes(old.to_pem())
    store = K.KeyStore(tmp_path / "fedkey")
    answer = module.handle(store, {"op": "state"}, legacy)
    assert answer["fingerprint"] == old.public.fingerprint
    assert answer["history"]["legacy_exposed"] is True
    assert not legacy.exists()
    empty = K.KeyStore(tmp_path / "other")
    assert module.handle(empty, {"op": "state"}, None)["fingerprint"] is None
