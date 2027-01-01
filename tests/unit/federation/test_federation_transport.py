from __future__ import annotations

import ipaddress
import json
import socket
import threading

import pytest
from _federation_helpers import requires_pq

from api.federation import gateway as G
from api.federation import handshake as H
from api.federation import serve as SV
from api.federation import service as S
from api.federation import terms as T
from api.federation.crypto import HybridPrivateKey

pytestmark = requires_pq

CERT = "c0" * 32
ZONES = {
    "trusted": {"name": "Trusted", "subnet": "10.0.1.0/24"},
    "iot": {"name": "IoT", "subnet": "10.0.3.0/24"},
    "admin": {"name": "Admin", "subnet": "10.0.9.0/24"},
    "isolation": {"name": "Isolation", "subnet": "10.0.99.0/24"},
}
RELAY = {
    "url": "wss://relay.example/remote/v1",
    "certificate_sha256": None,
    "channel": "c" * 32,
    "client_secret": "s" * 43,
}


@pytest.fixture(scope="module")
def keys():
    return HybridPrivateKey.generate(), HybridPrivateKey.generate()


def _exchange(server, client, *, server_cert=CERT, client_cert=CERT, expect=None):
    hello, nonce = H.client_hello(client, "0a1b2c3d")
    challenge, state = H.server_challenge(server, hello, own_cert=server_cert)
    proof = H.client_proof(
        client,
        challenge,
        expected_server=expect or server.public.fingerprint,
        observed_cert=client_cert,
        client_nonce=nonce,
        service="0a1b2c3d",
    )
    H.server_verify(state, proof)
    return state


def test_both_routers_prove_their_keys(keys):
    server, client = keys
    state = _exchange(server, client)
    assert state.client_key.fingerprint == client.public.fingerprint
    assert state.transcript.service == "0a1b2c3d"


def test_a_middlebox_with_its_own_certificate_is_caught(keys):
    server, client = keys
    with pytest.raises(H.HandshakeError) as exc:
        _exchange(server, client, client_cert="d1" * 32)
    assert exc.value.code == "signature"


def test_another_router_answering_is_refused(keys):
    server, client = keys
    with pytest.raises(H.HandshakeError) as exc:
        _exchange(server, client, expect="ab" * 32)
    assert exc.value.code == "wrong_router"


def test_proof_for_one_session_does_not_open_another(keys):
    server, client = keys
    hello, nonce = H.client_hello(client, "0a1b2c3d")
    challenge, _ = H.server_challenge(server, hello, own_cert=CERT)
    proof = H.client_proof(
        client,
        challenge,
        expected_server=server.public.fingerprint,
        observed_cert=CERT,
        client_nonce=nonce,
        service="0a1b2c3d",
    )
    _, fresh_state = H.server_challenge(server, hello, own_cert=CERT)
    with pytest.raises(H.HandshakeError) as exc:
        H.server_verify(fresh_state, proof)
    assert exc.value.code == "signature"


def test_malformed_and_refused_messages(keys):
    server, _ = keys
    for raw in (b"not json", b"[]", json.dumps({"type": "hello", "v": 2}).encode()):
        with pytest.raises(H.HandshakeError) as exc:
            H.server_challenge(server, raw, own_cert=CERT)
        assert exc.value.code == "protocol"
    with pytest.raises(H.HandshakeError) as exc:
        H.decode(H.refused("not_offered"), "ready")
    assert exc.value.code == "not_offered"
    with pytest.raises(H.HandshakeError):
        H.decode(b"x" * (H.MAX_MESSAGE_BYTES + 1), "ready")


@pytest.fixture
def zones(monkeypatch):
    monkeypatch.setattr(T, "_zones", lambda: ZONES)


def _trusted(fp, offered):
    return [{"fingerprint": fp, "label": "B", "offered": offered}]


def test_admit_checks_trust_offer_and_target_zone(monkeypatch, zones):
    svc = {
        "id": "0a1b2c3d",
        "name": "Chat",
        "protocol": "wss",
        "port": 8443,
        "target_host": "10.0.1.20",
        "public_name": None,
    }
    fp = "ab" * 32
    monkeypatch.setattr(S, "trusted_routers", lambda: _trusted(fp, [svc]))
    assert SV.admit("cd" * 32, "0a1b2c3d") == "untrusted"
    assert SV.admit(fp, "ffffffff") == "not_offered"
    assert SV.admit(fp, "0a1b2c3d").port == 8443
    moved = dict(svc, target_host="10.0.9.4")
    monkeypatch.setattr(S, "trusted_routers", lambda: _trusted(fp, [moved]))
    assert SV.admit(fp, "0a1b2c3d") == "target_unavailable"


def test_stream_end_to_end_through_the_websocket(routers, monkeypatch, keys):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def echo():
        conn, _ = listener.accept()
        with conn:
            conn.sendall(conn.recv(1024).upper())

    threading.Thread(target=echo, daemon=True).start()

    routers.use("a")
    server_key = S.ensure_key()
    client = keys[1]
    monkeypatch.setattr(
        T,
        "_zones",
        lambda: {"lan": {"subnet": "127.0.0.0/8", "gateway": "127.255.255.254"}},
    )
    monkeypatch.setattr(SV, "own_certificate_sha256", lambda: CERT)
    svc = {
        "id": "0a1b2c3d",
        "name": "Echo",
        "protocol": "tcp",
        "port": port,
        "target_host": "127.0.0.1",
        "public_name": None,
    }
    monkeypatch.setattr(
        S, "trusted_routers", lambda: _trusted(client.public.fingerprint, [svc])
    )
    app = FastAPI()
    app.include_router(SV.federation_stream_router)
    with TestClient(app).websocket_connect("/federation/v1/stream") as ws:
        hello, nonce = H.client_hello(client, "0a1b2c3d")
        ws.send_bytes(hello)
        proof = H.client_proof(
            client,
            ws.receive_bytes(),
            expected_server=server_key.public.fingerprint,
            observed_cert=CERT,
            client_nonce=nonce,
            service="0a1b2c3d",
        )
        ws.send_bytes(proof)
        H.decode(ws.receive_bytes(), "ready")
        ws.send_bytes(b"hello partner")
        assert ws.receive_bytes() == b"HELLO PARTNER"
    listener.close()


def test_untrusted_router_is_refused_before_this_router_signs(
    routers, monkeypatch, keys
):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from api.federation.crypto import HybridPrivateKey

    routers.use("a")
    S.ensure_key()
    client = keys[1]
    monkeypatch.setattr(SV, "own_certificate_sha256", lambda: CERT)
    monkeypatch.setattr(S, "trusted_routers", list)
    signed: list[bytes] = []
    real_sign = HybridPrivateKey.sign

    def spy(self, label, message):
        signed.append(label)
        return real_sign(self, label, message)

    monkeypatch.setattr(HybridPrivateKey, "sign", spy)
    app = FastAPI()
    app.include_router(SV.federation_stream_router)
    with TestClient(app).websocket_connect("/federation/v1/stream") as ws:
        hello, _nonce = H.client_hello(client, "0a1b2c3d")
        ws.send_bytes(hello)
        assert H.message_type(ws.receive_bytes()) == "key_unknown"
        ws.send_bytes(H.client_succession([]))
        with pytest.raises(H.HandshakeError) as exc:
            H.decode(ws.receive_bytes(), "challenge")
        assert exc.value.code == "untrusted"
    assert H.LABEL_STREAM not in signed
    assert SV.status()["handshakes"] == 0


def test_handshakes_have_their_own_budget(routers, monkeypatch, keys):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    routers.use("a")
    S.ensure_key()
    monkeypatch.setattr(SV, "own_certificate_sha256", lambda: CERT)
    monkeypatch.setattr(SV, "_handshaking", 8)
    monkeypatch.setattr(SV, "max_handshakes", lambda: 8)
    app = FastAPI()
    app.include_router(SV.federation_stream_router)
    with TestClient(app).websocket_connect("/federation/v1/stream") as ws:
        with pytest.raises(H.HandshakeError) as exc:
            H.decode(ws.receive_bytes(), "challenge")
        assert exc.value.code == "busy"
    assert SV.status()["open_streams"] == 0


SUBNET = ipaddress.IPv4Network("198.18.77.0/24")


def _partner(
    fp, services, zones=("trusted",), at="2026-12-20T00:00:00+00:00", approved=None
):
    names = [s["public_name"] for s in services if s.get("public_name")]
    return {
        "fingerprint": fp,
        "label": "P" + fp[:2],
        "trusted_at": at,
        "allowed_zones": list(zones),
        "received_offer": {"services": services, "relay": RELAY},
        "approved_names": names if approved is None else list(approved),
    }


def _svc(sid, name="Chat", public="chat.example", port=443, protocol="https"):
    return {
        "id": sid,
        "name": name,
        "public_name": public,
        "port": port,
        "protocol": protocol,
    }


def test_plan_allocates_stably_and_shares_an_address_per_host(zones, monkeypatch):
    monkeypatch.setattr(G.T, "name_refusal", lambda name: None)
    a = "aa" * 32
    routers = [
        _partner(a, [_svc("00000001"), _svc("00000002", port=8443, protocol="wss")])
    ]
    routes, alloc, skipped = G.plan(routers, {}, SUBNET, 47100)
    assert skipped == []
    assert {r.address for r in routes} == {"198.18.77.1"}
    assert sorted(r.local_port for r in routes) == [47100, 47101]
    assert routes[0].sources == ("10.0.1.0/24",)

    b = "bb" * 32
    more = [
        _partner(
            b, [_svc("00000003", public="nas.example")], at="2026-12-19T00:00:00+00:00"
        )
    ] + routers
    routes2, alloc2, _ = G.plan(more, alloc, SUBNET, 47100)
    by_service = {r.service: r for r in routes2}
    assert by_service["00000001"].address == "198.18.77.1"
    assert by_service["00000001"].local_port == 47100
    assert by_service["00000003"].address == "198.18.77.2"

    routes3, alloc3, _ = G.plan(routers[:0], alloc2, SUBNET, 47100)
    assert routes3 == [] and alloc3 == {"addresses": {}, "ports": {}}


def test_plan_prefixes_each_partners_names_and_skips_unusable_partners(
    zones, monkeypatch
):
    monkeypatch.setattr(
        G.T,
        "name_refusal",
        lambda name: "name_protected" if name.endswith(".dns.google") else None,
    )
    a, b, c = "aa" * 32, "bb" * 32, "cc" * 32
    routers = [
        _partner(a, [_svc("00000001", public="nas.gadnet.lan")], at="1"),
        _partner(b, [_svc("00000002", public="nas.gadnet.lan")], at="2"),
        _partner(c, [_svc("00000003", public="dns.google")], at="3"),
        _partner("dd" * 32, [_svc("00000004", public="x.example")], zones=()),
        _partner(
            "ee" * 32, [_svc("00000005", public="y.example")], zones=("isolation",)
        ),
        _partner(
            "ff" * 32, [_svc("00000006", public="z.example")], at="4", approved=()
        ),
    ]
    routes, _, skipped = G.plan(routers, {}, SUBNET, 47100)
    assert {r.public_name for r in routes} == {
        "aaaaaaaaaaaa.nas.gadnet.lan",
        "bbbbbbbbbbbb.nas.gadnet.lan",
    }
    assert len({r.address for r in routes}) == 2
    assert {s["reason"] for s in skipped} == {"name_protected", "name_pending"}
    long = ".".join(["a" * 60] * 4) + ".example"
    routes2, _, skipped2 = G.plan(
        [_partner(a, [_svc("00000007", public=long)])], {}, SUBNET, 47100
    )
    assert routes2 == [] and skipped2[0]["reason"] == "name_too_long"


def test_firewall_and_dns_follow_the_routes(zones, monkeypatch):
    monkeypatch.setattr(G.T, "name_refusal", lambda name: None)
    routers = [_partner("aa" * 32, [_svc("00000001")], zones=("trusted", "iot"))]
    routes, _, _ = G.plan(routers, {}, SUBNET, 47100)
    rules = G.nft_rules(routes, 47100)
    pre = rules[G.PREROUTING_CHAIN]
    assert pre == [
        "meta nfproto ipv4 ip saddr { 10.0.1.0/24, 10.0.3.0/24 } ip daddr 198.18.77.1 "
        "tcp dport 443 counter redirect to :47100"
    ]
    assert rules[G.INPUT_CHAIN] == [
        "meta nfproto ipv4 ip saddr { 10.0.1.0/24, 10.0.3.0/24 } tcp dport 47100 "
        "ct status dnat counter accept",
        "ct state new tcp dport 47100-47355 counter drop",
        "ct state new udp dport 47100-47355 counter drop",
    ]
    dns = G.dns_config(routes)
    assert 'local-zone: "aaaaaaaaaaaa.chat.example." transparent' in dns
    assert "static" not in dns
    assert 'local-data: "aaaaaaaaaaaa.chat.example. 60 IN A 198.18.77.1"' in dns
    assert G.nft_rules([], 47100)[G.INPUT_CHAIN] == [
        "ct state new tcp dport 47100-47355 counter drop",
        "ct state new udp dport 47100-47355 counter drop",
    ]
    assert "local-zone" not in G.dns_config([])


def test_source_check_and_zone_overlap(zones):
    assert G._source_allowed("10.0.1.7", ("10.0.1.0/24",))
    assert not G._source_allowed("10.0.3.7", ("10.0.1.0/24",))
    assert not G._source_allowed("nonsense", ("10.0.1.0/24",))
    assert not G._overlaps_zone(SUBNET)
    assert G._overlaps_zone(ipaddress.IPv4Network("10.0.0.0/16"))


async def test_reconcile_applies_firewall_before_dns(routers, zones, monkeypatch):

    monkeypatch.setattr(G.T, "name_refusal", lambda name: None)
    monkeypatch.setattr(G, "_applied", None)
    monkeypatch.setattr(
        S, "trusted_routers", lambda: [_partner("aa" * 32, [_svc("00000001")])]
    )
    calls = []

    async def firewall(rules):
        calls.append(("nft", rules[G.PREROUTING_CHAIN][0]))

    async def dns(content):
        calls.append(("dns", "chat.example" in content))

    async def listeners(routes):
        calls.append(("listen", [r.local_port for r in routes]))

    monkeypatch.setattr(G, "_apply_firewall", firewall)
    monkeypatch.setattr(G, "_apply_dns", dns)
    monkeypatch.setattr(G, "_sync_listeners", listeners)
    await G.reconcile()
    assert [c[0] for c in calls] == ["nft", "dns", "listen"]
    assert G.STATE["routes"][0]["address"] == "198.18.77.1"
    calls.clear()
    await G.reconcile()
    assert [c[0] for c in calls] == ["listen"]


def test_offer_carries_relay_admission_but_the_panel_hides_it(routers, zones):
    from test_federation_terms import _pair, _service

    _, fp_b = _pair(routers)
    routers.use("a")
    T.set_terms(fp_b, [_service()], [], {})
    offer = T.create_offer(fp_b, RELAY)
    assert offer["relay"]["client_secret"] == RELAY["client_secret"]
    fp_a = offer["router_key"] and S.ensure_key().public.fingerprint
    routers.use("b")
    T.import_offer(json.dumps(offer))
    entry = next(r for r in S.summary()["trusted_routers"] if r["fingerprint"] == fp_a)
    assert entry["received"]["relay"] == {
        "url": RELAY["url"],
        "certificate_sha256": None,
    }
    assert RELAY["client_secret"] not in json.dumps(entry)


def test_relays_follow_the_partners_terms(monkeypatch):
    from api.federation import relays as R

    monkeypatch.setattr(
        S,
        "trusted_routers",
        lambda: [
            {"fingerprint": "aa" * 32, "offered": [{}], "relay": {"mode": "router"}},
            {
                "fingerprint": "bb" * 32,
                "offered": [{}],
                "relay": {
                    "mode": "custom",
                    "url": "wss://own.example/v1",
                    "certificate_sha256": "ab" * 32,
                },
            },
            {
                "fingerprint": "cc" * 32,
                "offered": [],
                "relay": {"mode": "custom", "url": "wss://idle.example"},
            },
        ],
    )
    assert R.uses_router_relay() is True
    assert R.custom_relays() == {"wss://own.example/v1": "ab" * 32}


def test_admit_rechecks_the_media_hosts_of_a_call_service(monkeypatch, zones):
    svc = {
        "id": "0a1b2c3d",
        "name": "Calls",
        "protocol": "turn",
        "port": 3478,
        "target_host": "10.0.1.20",
        "public_name": "turn.example",
        "peer_hosts": ["10.0.3.7"],
    }
    fp = "ab" * 32
    monkeypatch.setattr(S, "trusted_routers", lambda: _trusted(fp, [svc]))
    assert SV.admit(fp, "0a1b2c3d").peer_hosts == ["10.0.3.7"]
    moved = dict(svc, peer_hosts=["10.0.99.5"])
    monkeypatch.setattr(S, "trusted_routers", lambda: _trusted(fp, [moved]))
    assert SV.admit(fp, "0a1b2c3d") == "target_unavailable"


async def test_a_call_stream_goes_to_the_turn_relay_with_a_header(monkeypatch):
    import asyncio
    import time

    from api.browser import turn

    lines: list[bytes] = []

    async def handle(reader, writer):
        lines.append(await reader.readline())
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    async def secret():
        return b"k" * 32

    monkeypatch.setattr(turn, "federation_turn_port", lambda: port)
    monkeypatch.setattr(turn, "load_secret", secret)
    local = T.LocalService(
        id="0a1b2c3d",
        name="Calls",
        protocol="turn",
        port=3478,
        target_host="10.0.1.20",
        public_name="turn.example",
    )
    _reader, writer = await SV._open_target("ab" * 32, local)
    writer.close()
    for _ in range(50):
        if lines:
            break
        await asyncio.sleep(0.02)
    server.close()
    assert turn.parse_federation_header(b"k" * 32, lines[0], time.time()) == (
        "ab" * 32,
        "0a1b2c3d",
    )


def test_the_range_drop_spares_replies_to_the_routers_own_connections():
    drops = G.nft_rules([], 47100)[G.INPUT_CHAIN]
    assert len(drops) == 2
    assert all(drop.startswith("ct state new ") for drop in drops)


def test_a_udp_service_is_dnated_to_the_routers_address_in_each_zone(
    zones, monkeypatch
):
    monkeypatch.setattr(G.T, "name_refusal", lambda name: None)
    with_gateway = dict(ZONES, trusted=dict(ZONES["trusted"], gateway="10.0.1.254"))
    monkeypatch.setattr(T, "_zones", lambda: with_gateway)
    svc = _svc("00000002", name="Game", public="game.example", port=27015)
    routers = [
        _partner("aa" * 32, [dict(svc, protocol="udp")], zones=("trusted", "iot"))
    ]
    (route,) = G.plan(routers, {}, SUBNET, 47100)[0]
    assert route.gateways == (
        ("10.0.1.0/24", "10.0.1.254"),
        ("10.0.3.0/24", "10.0.3.1"),
    )
    rules = G.nft_rules([route], 47100)
    assert rules[G.PREROUTING_CHAIN] == [
        "meta nfproto ipv4 ip saddr 10.0.1.0/24 ip daddr 198.18.77.1 "
        "udp dport 27015 counter dnat ip to 10.0.1.254:47100",
        "meta nfproto ipv4 ip saddr 10.0.3.0/24 ip daddr 198.18.77.1 "
        "udp dport 27015 counter dnat ip to 10.0.3.1:47100",
    ]
    assert rules[G.INPUT_CHAIN][0] == (
        "meta nfproto ipv4 ip saddr { 10.0.1.0/24, 10.0.3.0/24 } udp dport 47100 "
        "ct status dnat counter accept"
    )
    (tcp_route,) = G.plan([_partner("aa" * 32, [svc])], {}, SUBNET, 47100)[0]
    assert tcp_route.gateways == ()


def test_admit_enforces_manual_suspend_and_live_fleet_crl(monkeypatch, zones):
    from datetime import UTC, datetime, timedelta

    from api.federation import protocol as P

    svc = {
        "id": "0a1b2c3d",
        "name": "Chat",
        "protocol": "https",
        "port": 8443,
        "target_host": "10.0.1.20",
        "public_name": None,
    }
    fp = "ab" * 32
    fleet_fp = "11" * 32
    serial = "22" * 16
    now = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
    monkeypatch.setattr(S, "_now", lambda: now)

    def crl(revoked, next_update):
        return P.RevocationList(
            v=1,
            fleet_id="corp",
            fleet_fingerprint=fleet_fp,
            number=1,
            issued_at=P.iso(now - timedelta(days=1)),
            next_update=P.iso(next_update),
            revoked=[{"serial": s, "revoked_at": P.iso(now)} for s in revoked],
            signature={"ed25519": "A" * 86, "ml_dsa_65": "A" * 86},
        )

    passported = [
        {
            "fingerprint": fp,
            "label": "B",
            "offered": [svc],
            "memberships": [
                {
                    "fleet_id": "corp",
                    "fleet_fingerprint": fleet_fp,
                    "role": "member",
                    "status": "valid",
                    "serial": serial,
                    "not_after": P.iso(now + timedelta(days=30)),
                }
            ],
        }
    ]
    monkeypatch.setattr(S, "trusted_routers", lambda: passported)
    monkeypatch.setattr(
        S, "revocation_lists", lambda: {fleet_fp: crl([], now + timedelta(days=10))}
    )
    assert SV.admit(fp, "0a1b2c3d").port == 8443

    monkeypatch.setattr(
        S,
        "revocation_lists",
        lambda: {fleet_fp: crl([serial], now + timedelta(days=10))},
    )
    assert SV.admit(fp, "0a1b2c3d") == "passport_revoked"

    monkeypatch.setattr(
        S, "revocation_lists", lambda: {fleet_fp: crl([], now - timedelta(seconds=1))}
    )
    assert SV.admit(fp, "0a1b2c3d") == "revocation_stale"

    monkeypatch.setattr(S, "revocation_lists", dict)
    passported[0]["memberships"][0]["not_after"] = P.iso(now - timedelta(seconds=1))
    assert SV.admit(fp, "0a1b2c3d") == "passport_expired"

    passportless = [{"fingerprint": fp, "label": "B", "offered": [svc]}]
    monkeypatch.setattr(S, "trusted_routers", lambda: passportless)
    assert SV.admit(fp, "0a1b2c3d").port == 8443
    passportless[0]["suspended"] = True
    assert SV.admit(fp, "0a1b2c3d") == "suspended"


async def test_kick_recheck_closes_stream_immediately_on_suspend(monkeypatch, zones):
    import asyncio

    svc = T.LocalService(
        id="0a1b2c3d",
        name="Chat",
        protocol="https",
        port=8443,
        target_host="10.0.1.20",
        public_name=None,
    )
    fp = "ab" * 32
    state = {"suspended": False}
    monkeypatch.setattr(
        S,
        "trusted_routers",
        lambda: [
            {
                "fingerprint": fp,
                "label": "B",
                "offered": [svc.model_dump(mode="json")],
                "suspended": state["suspended"],
            }
        ],
    )
    monkeypatch.setattr(SV, "recheck_seconds", lambda: 60)

    class _Ws:
        async def receive_bytes(self):
            await asyncio.Event().wait()

        async def send_bytes(self, _data):
            pass

    class _Reader:
        async def read(self, _n):
            await asyncio.Event().wait()

    class _Writer:
        def write(self, _data):
            pass

        async def drain(self):
            pass

    task = asyncio.create_task(SV._pipe(_Ws(), _Reader(), _Writer(), fp, svc))
    await asyncio.sleep(0.05)
    state["suspended"] = True
    SV.kick_recheck()
    assert await asyncio.wait_for(task, timeout=2.0) == "suspended"


@pytest.mark.parametrize(
    "code",
    [
        "suspended",
        "passport_revoked",
        "revocation_stale",
        "passport_expired",
        "clock_untrusted",
    ],
)
def test_refusal_codes_preserve_live_revocation_and_suspension_reasons(code):
    with pytest.raises(H.HandshakeError) as exc:
        H.decode(H.refused(code), "ready")
    assert exc.value.code == code


def test_gateway_plan_skips_crl_revoked_partner(monkeypatch, zones):
    from datetime import UTC, datetime, timedelta

    from api.federation import protocol as P

    fp = "ab" * 32
    fleet_fp = "11" * 32
    serial = "22" * 16
    now = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)
    monkeypatch.setattr(S, "_now", lambda: now)
    monkeypatch.setattr(
        S,
        "revocation_lists",
        lambda: {
            fleet_fp: P.RevocationList(
                v=1,
                fleet_id="corp",
                fleet_fingerprint=fleet_fp,
                number=1,
                issued_at=P.iso(now - timedelta(days=1)),
                next_update=P.iso(now + timedelta(days=10)),
                revoked=[{"serial": serial, "revoked_at": P.iso(now)}],
                signature={"ed25519": "A" * 86, "ml_dsa_65": "A" * 86},
            )
        },
    )
    entry = _partner(
        fp,
        [
            {
                "id": "0a1b2c3d",
                "name": "Panel",
                "protocol": "https",
                "port": 443,
                "public_name": None,
            }
        ],
    )
    entry["memberships"] = [
        {
            "fleet_id": "corp",
            "fleet_fingerprint": fleet_fp,
            "role": "member",
            "status": "valid",
            "serial": serial,
            "not_after": P.iso(now + timedelta(days=30)),
        }
    ]
    routes, _alloc, _skipped = G.plan([entry], {}, SUBNET, 47100)
    assert routes == []


@pytest.mark.asyncio
async def test_gateway_sync_listeners_cancels_active_tcp_and_udp_flows(monkeypatch):
    import asyncio

    from api.federation import datagram as D

    fp_a = "aa" * 32
    route = G.Route(
        partner=fp_a,
        partner_label="A",
        service="0a1b2c3d",
        name="Panel",
        public_name=None,
        protocol="https",
        port=443,
        address="198.18.77.1",
        local_port=47100,
        sources=("10.0.1.0/24",),
        relay={},
    )
    cancelled = asyncio.Event()

    async def worker():
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise

    task = asyncio.create_task(worker())
    await asyncio.sleep(0)
    G._active_tcp[47100] = {(task, fp_a, "10.0.1.20")}

    udp_cancelled = asyncio.Event()

    async def udp_worker():
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            udp_cancelled.set()
            raise

    udp_task = asyncio.create_task(udp_worker())
    await asyncio.sleep(0)
    flow_srv = D.FlowServer(lambda: None, lambda _ip: True)  # type: ignore[arg-type]
    fake_flow = D._Flow(("10.0.1.20", 12345))
    fake_flow.task = udp_task
    flow_srv.flows[fake_flow.addr] = fake_flow

    class _FakeTransport:
        def __init__(self):
            self.closed = False

        def close(self):
            self.closed = True

    fake_transport = _FakeTransport()
    G._udp_servers[47101] = {"10.0.1.1": (fake_transport, flow_srv)}  # type: ignore[assignment]
    G._udp_partners[47101] = fp_a

    await G._sync_listeners([])
    await asyncio.sleep(0.05)
    assert cancelled.is_set()
    assert udp_cancelled.is_set()
    assert fake_transport.closed
    assert 47100 not in G._active_tcp
    assert 47101 not in G._udp_servers

    cancelled_zone = asyncio.Event()

    async def zone_worker():
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled_zone.set()
            raise

    ztask = asyncio.create_task(zone_worker())
    await asyncio.sleep(0)
    G._active_tcp[47100] = {(ztask, fp_a, "10.0.3.20")}
    await G._sync_listeners([route])
    await asyncio.sleep(0.05)
    assert cancelled_zone.is_set()
    for srv in list(G._servers.values()):
        srv.close()
    G._servers.clear()
    G._active_tcp.clear()
    G._routes.clear()
