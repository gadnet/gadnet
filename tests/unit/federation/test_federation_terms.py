from __future__ import annotations

import json

import pytest
from _federation_helpers import dumps, requires_pq

from api.federation import service as S
from api.federation import terms as T

pytestmark = requires_pq

ZONES = {
    "trusted": {"name": "Trusted", "subnet": "10.0.1.0/24"},
    "iot": {"name": "IoT", "subnet": "10.0.3.0/24"},
    "admin": {"name": "Admin", "subnet": "10.0.9.0/24"},
    "isolation": {"name": "Isolation", "subnet": "10.0.99.0/24"},
}
RELAY = "wss://relay.example/remote/v1"


@pytest.fixture
def zones(monkeypatch):
    monkeypatch.setattr(T, "_zones", lambda: ZONES)
    import api.browser.remote_config as rc

    monkeypatch.setattr(rc, "relay_url", lambda: "wss://gadnet.example/remote/v1")


def _trust(routers, verifier: str, prover: str) -> str:
    routers.use(verifier)
    challenge = dumps(S.create_challenge())
    routers.use(prover)
    answer = json.dumps(S.present(challenge, json.loads(challenge)["verifier"]))
    routers.use(verifier)
    verdict = S.verify(answer)
    fp = verdict.router_fingerprint
    S.trust_router(fp, prover, "admin", fp[-32:])
    return fp


def _pair(routers):
    fp_b = _trust(routers, "a", "b")
    fp_a = _trust(routers, "b", "a")
    return fp_a, fp_b


def _service(**extra):
    data = {"name": "Chat", "protocol": "wss", "port": 8443, "target_host": "10.0.1.20"}
    data.update(extra)
    return data


def test_offer_carries_terms_without_internal_address(routers, zones):
    fp_a, fp_b = _pair(routers)

    routers.use("a")
    view = T.set_terms(
        fp_b,
        [_service(public_name="Chat.Example.")],
        ["iot"],
        {"mode": "custom", "url": RELAY + "/", "certificate_sha256": "AB" * 32},
    )
    assert view["allowed_zones"] == ["iot"]
    assert view["offered"][0]["public_name"] == "chat.example"
    assert view["relay"] == {
        "mode": "custom",
        "url": RELAY,
        "certificate_sha256": "ab" * 32,
    }
    offer = T.create_offer(fp_b)
    assert offer["number"] == 1 and offer["recipient"] == fp_b
    assert "target_host" not in json.dumps(offer)
    assert offer["relay"]["url"] == RELAY

    routers.use("b")
    T.import_offer(json.dumps(offer))
    entry = next(r for r in S.summary()["trusted_routers"] if r["fingerprint"] == fp_a)
    assert entry["received"]["services"][0]["name"] == "Chat"
    assert "received_offer" not in entry
    with pytest.raises(S.FederationError) as exc:
        T.import_offer(json.dumps(offer))
    assert exc.value.code == "offer_older"

    routers.use("a")
    T.set_terms(fp_b, [], [], {"mode": "router"})
    withdrawn = T.create_offer(fp_b)
    assert withdrawn["number"] == 2 and withdrawn["relay"]["url"].startswith(
        "wss://gadnet"
    )
    routers.use("b")
    T.import_offer(json.dumps(withdrawn))
    with pytest.raises(S.FederationError):
        T.import_offer(json.dumps(offer))


@pytest.mark.parametrize(
    ("service", "code"),
    [
        (_service(target_host="10.0.9.5"), "service_target_zone"),
        (_service(target_host="10.0.99.5"), "service_target_zone"),
        (_service(target_host="192.0.2.7"), "service_target_zone"),
        (_service(target_host="nas.local"), "service_target"),
        (_service(port=0), "service_invalid"),
        (_service(protocol="sctp"), "service_invalid"),
        (_service(protocol="udp", peer_hosts=["10.0.1.21"]), "service_invalid"),
        (_service(public_name="not a name"), "service_invalid"),
    ],
)
def test_bad_services_are_refused(routers, zones, service, code):
    _, fp_b = _pair(routers)
    routers.use("a")
    with pytest.raises(S.FederationError) as exc:
        T.set_terms(fp_b, [service], [], {})
    assert exc.value.code == code


def test_zones_and_relay_are_checked(routers, zones):
    _, fp_b = _pair(routers)
    routers.use("a")
    assert "isolation" not in {z["id"] for z in T.usable_zones()}
    with pytest.raises(S.FederationError) as exc:
        T.set_terms(fp_b, [], ["isolation"], {})
    assert exc.value.code == "zone_unknown"
    for relay in ({"mode": "custom", "url": "https://relay.example"}, {"mode": "x"}):
        with pytest.raises(S.FederationError) as exc:
            T.set_terms(fp_b, [], [], relay)
        assert exc.value.code == "relay_invalid"
    with pytest.raises(S.FederationError) as exc:
        T.set_terms("cd" * 32, [], [], {})
    assert exc.value.code == "router_not_found"


def test_offers_from_strangers_for_others_or_altered_are_refused(routers, zones):
    _, fp_b = _pair(routers)
    routers.use("a")
    T.set_terms(fp_b, [_service()], [], {})
    offer = T.create_offer(fp_b)

    routers.use("c")
    with pytest.raises(S.FederationError) as exc:
        T.import_offer(json.dumps(offer))
    assert exc.value.code == "offer_not_ours"

    routers.use("b")
    altered = dict(offer, services=[dict(offer["services"][0], port=22)])
    with pytest.raises(S.FederationError) as exc:
        T.import_offer(json.dumps(altered))
    assert exc.value.code == "offer_invalid"

    S.untrust_router(next(r["fingerprint"] for r in S.trusted_routers()))
    with pytest.raises(S.FederationError) as exc:
        T.import_offer(json.dumps(offer))
    assert exc.value.code == "offer_unknown_router"


def test_reverifying_a_router_keeps_its_terms(routers, zones):
    _, fp_b = _pair(routers)
    routers.use("a")
    T.set_terms(fp_b, [_service()], ["trusted"], {})
    T.create_offer(fp_b)
    assert _trust(routers, "a", "b") == fp_b
    entry = next(r for r in S.trusted_routers() if r["fingerprint"] == fp_b)
    assert entry["allowed_zones"] == ["trusted"] and entry["offer_number"] == 1
    assert T.create_offer(fp_b)["number"] == 2


def test_a_call_service_needs_a_name_and_keeps_its_media_hosts_private(routers, zones):
    _fp_a, fp_b = _pair(routers)
    routers.use("a")
    turn = _service(name="Calls", protocol="turn", port=3478)
    with pytest.raises(S.FederationError) as exc:
        T.set_terms(fp_b, [turn], [], None)
    assert exc.value.code == "service_turn_name"
    with pytest.raises(S.FederationError) as exc:
        T.set_terms(
            fp_b,
            [dict(turn, public_name="turn.example", peer_hosts=["10.0.9.4"])],
            [],
            None,
        )
    assert exc.value.code == "service_target_zone"
    with pytest.raises(S.FederationError) as exc:
        T.set_terms(fp_b, [_service(peer_hosts=["10.0.1.21"])], [], None)
    assert exc.value.code == "service_invalid"
    view = T.set_terms(
        fp_b,
        [
            dict(
                turn,
                public_name="turn.example",
                peer_hosts=["10.0.3.7", "10.0.1.20", "10.0.3.7"],
            )
        ],
        [],
        None,
    )
    assert view["offered"][0]["peer_hosts"] == ["10.0.3.7"]
    offer = json.dumps(T.create_offer(fp_b))
    assert "10.0.3.7" not in offer and "peer_hosts" not in offer
    assert '"protocol": "turn"' in offer or '"protocol":"turn"' in offer


def test_a_udp_service_is_offered_like_a_stream_service(routers, zones):
    _, fp_b = _pair(routers)
    routers.use("a")
    service = _service(
        name="Game", protocol="udp", port=27015, public_name="game.example"
    )
    view = T.set_terms(fp_b, [service], ["trusted"], None)
    assert view["offered"][0]["protocol"] == "udp"
    offer = T.create_offer(fp_b)
    assert offer["services"][0]["protocol"] == "udp"
    assert "10.0.1.20" not in json.dumps(offer)
    routers.use("b")
    assert T.import_offer(json.dumps(offer)).services[0].protocol == "udp"


def _offer_with_names(routers, fp_b, *names, relay=None):
    routers.use("a")
    services = [
        _service(name=f"S{i}", public_name=n, port=8000 + i)
        for i, n in enumerate(names)
    ]
    T.set_terms(fp_b, services, [], relay or {"mode": "router"})
    return T.create_offer(fp_b)


def _entry(fp):
    return next(r for r in S.trusted_routers() if r["fingerprint"] == fp)


def test_a_partners_names_wait_for_approval_and_protected_ones_never_pass(
    routers, zones
):
    fp_a, fp_b = _pair(routers)
    offer = _offer_with_names(
        routers, fp_b, "nas.example", "pko.pl", "use-application-dns.net"
    )

    routers.use("b")
    T.import_offer(json.dumps(offer))
    view = T.public_view(_entry(fp_a))
    assert view["approved_names"] == []
    assert view["pending_names"] == ["nas.example", "pko.pl"]
    assert view["refused_names"] == {"use-application-dns.net": "name_protected"}

    with pytest.raises(S.FederationError) as exc:
        T.approve_names(fp_a, ["use-application-dns.net"])
    assert exc.value.code == "name_protected"
    with pytest.raises(S.FederationError) as exc:
        T.approve_names(fp_a, ["other.example"])
    assert exc.value.code == "name_not_offered"

    view = T.approve_names(fp_a, ["NAS.example."])
    assert view["approved_names"] == ["nas.example"]
    assert view["pending_names"] == ["pko.pl"]

    newer = _offer_with_names(routers, fp_b, "pko.pl")
    routers.use("b")
    T.import_offer(json.dumps(newer))
    assert _entry(fp_a)["approved_names"] == []


def test_protected_names_cover_dns_updates_time_and_the_relay(zones, monkeypatch):
    values = {
        "UPDATE_MANIFEST_URL": "https://updates.example.net/v1/manifest.json",
        "NTP_SERVERS": "pool.example.org time.example.com",
    }
    monkeypatch.setattr(S, "_get_system_value", lambda k, d=None: values.get(k, d))
    for name in (
        "updates.example.net",
        "a.pool.example.org",
        "time.example.com",
        "gadnet.example",
        "dns.google",
        "mask.icloud.com",
    ):
        assert T.name_refusal(name) == "name_protected", name
    assert T.name_refusal("chat.partner.example") is None


@pytest.mark.parametrize(
    "url",
    [
        "ws://relay.example/remote/v1",
        "https://relay.example/remote/v1",
        "wss://127.0.0.1:6379",
        "wss://10.0.1.5/remote/v1",
        "wss://198.18.77.9/remote/v1",
        "wss://[::1]/x",
    ],
)
def test_an_offer_naming_a_relay_inside_or_in_clear_text_is_refused(
    routers, zones, url
):
    fp_a, fp_b = _pair(routers)
    routers.use("a")
    T.set_terms(fp_b, [_service()], [], {"mode": "router"})
    offer = T.create_offer(
        fp_b, {"url": url, "channel": "c" * 16, "client_secret": "s" * 32}
    )
    routers.use("b")
    with pytest.raises(S.FederationError) as exc:
        T.import_offer(json.dumps(offer))
    assert exc.value.code == "offer_relay_invalid"


def test_an_older_offer_stays_refused_after_trusting_the_router_again(routers, zones):
    fp_a, fp_b = _pair(routers)
    first = _offer_with_names(routers, fp_b)
    second = _offer_with_names(routers, fp_b)
    routers.use("b")
    T.import_offer(json.dumps(second))
    S.untrust_router(fp_a)
    assert S.offer_floor(fp_a) == second["number"]
    _trust(routers, "b", "a")
    routers.use("b")
    with pytest.raises(S.FederationError) as exc:
        T.import_offer(json.dumps(first))
    assert exc.value.code == "offer_older"
    with pytest.raises(S.FederationError):
        T.import_offer(json.dumps(second))
    third = _offer_with_names(routers, fp_b)
    routers.use("b")
    assert T.import_offer(json.dumps(third)).number == third["number"]


def test_names_are_published_under_the_partners_key_prefix(routers, zones):
    fp_a, fp_b = _pair(routers)
    offer = _offer_with_names(routers, fp_b, "nas.gadnet.lan")
    routers.use("b")
    T.import_offer(json.dumps(offer))
    view = T.public_view(_entry(fp_a))
    assert view["published_names"] == {"nas.gadnet.lan": f"{fp_a[:12]}.nas.gadnet.lan"}


def test_service_url_formats_web_and_ws_and_ignores_other_protocols():
    assert T.service_url("https", "a.panel.example", 443) == "https://a.panel.example"
    assert (
        T.service_url("https", "a.panel.example", 443, "/login")
        == "https://a.panel.example/login"
    )
    assert (
        T.service_url("https", "a.panel.example", 8443, "/login?next=/home")
        == "https://a.panel.example:8443/login?next=/home"
    )
    assert T.service_url("http", "a.panel.example", 80, "/") == "http://a.panel.example"
    assert (
        T.service_url("http", "a.panel.example", 8080, "/admin")
        == "http://a.panel.example:8080/admin"
    )
    assert T.service_url("wss", "a.ws.example", 443, "/login") == "wss://a.ws.example"
    assert T.service_url("ws", "a.ws.example", 8081) == "ws://a.ws.example:8081"
    assert T.service_url("tcp", "a.db.example", 5432) is None
    assert T.service_url("udp", "a.game.example", 27015) is None
    assert T.service_url("turn", "a.turn.example", 3478) is None


@pytest.mark.parametrize(
    "bad_path",
    [
        "login",
        "/bad path",
        "/../secret",
        "/a/../b",
        "/frag#ment",
        "/back\\slash",
        "/" + "a" * 256,
    ],
)
def test_entry_path_validation_rejects_bad_paths(routers, zones, bad_path):
    _, fp_b = _pair(routers)
    routers.use("a")
    with pytest.raises(S.FederationError) as exc:
        T.set_terms(
            fp_b,
            [
                _service(
                    protocol="https", public_name="panel.example", entry_path=bad_path
                )
            ],
            [],
            {"mode": "router"},
        )
    assert exc.value.code == "service_invalid"


def test_entry_path_only_allowed_for_web_protocols(routers, zones):
    _, fp_b = _pair(routers)
    routers.use("a")
    with pytest.raises(S.FederationError) as exc:
        T.set_terms(
            fp_b,
            [_service(protocol="wss", public_name="ws.example", entry_path="/login")],
            [],
            {"mode": "router"},
        )
    assert exc.value.code == "service_invalid"


def test_entry_path_excluded_from_offer_and_own_prefix_per_partner(routers, zones):
    fp_a, fp_b = _pair(routers)
    routers.use("a")
    old_prefix = fp_a[:12]
    view_b = T.set_terms(
        fp_b,
        [
            _service(
                name="Panel",
                protocol="https",
                port=8443,
                public_name="panel.example",
                entry_path="/login",
            )
        ],
        [],
        {"mode": "router"},
    )
    assert view_b["own_prefix"] == old_prefix
    assert view_b["offered_links"] == [
        {
            "id": view_b["offered"][0]["id"],
            "name": "Panel",
            "protocol": "https",
            "port": 8443,
            "public_name": "panel.example",
            "published_name": f"{old_prefix}.panel.example",
            "entry_path": "/login",
            "upstream_host": None,
            "url": f"https://{old_prefix}.panel.example:8443/login",
        }
    ]
    offer = T.create_offer(fp_b)
    assert "entry_path" not in json.dumps(offer)

    routers.use("b")
    imported = T.import_offer(json.dumps(offer))
    assert imported.services[0].public_name == "panel.example"

    routers.use("a")
    S.rotate_key("routine")
    new_fp = S.own_fingerprint()
    assert new_fp and new_fp[:12] != old_prefix
    fp_c = _trust(routers, "a", "c")
    view_c = T.set_terms(
        fp_c,
        [
            _service(
                name="Panel",
                protocol="https",
                port=443,
                public_name="panel.example",
                entry_path="/signin",
            )
        ],
        [],
        {"mode": "router"},
    )
    summary = S.summary()
    by_fp = {r["fingerprint"]: r for r in summary["trusted_routers"]}
    assert by_fp[fp_b]["own_prefix"] == old_prefix
    assert (
        by_fp[fp_b]["offered_links"][0]["url"]
        == f"https://{old_prefix}.panel.example:8443/login"
    )
    assert by_fp[fp_c]["own_prefix"] == new_fp[:12]
    assert (
        by_fp[fp_c]["offered_links"][0]["url"]
        == f"https://{new_fp[:12]}.panel.example/signin"
    )
    assert (
        view_c["offered_links"][0]["url"]
        == f"https://{new_fp[:12]}.panel.example/signin"
    )


def test_target_rejects_gateway_network_broadcast_ipv6_and_router_ip(
    routers, monkeypatch
):
    _, fp_b = _pair(routers)
    routers.use("a")
    custom_zones = {
        "trusted": {
            "name": "Trusted",
            "subnet": "10.0.1.0/24",
            "gateway": "10.0.1.254",
        },
        "lan": {"name": "LAN", "subnet": "10.0.2.0/24"},
    }
    monkeypatch.setattr(T, "_zones", lambda: custom_zones)
    monkeypatch.setattr(T, "_router_addresses", lambda: {"10.0.1.50"})

    for bad_ip, expected in [
        ("10.0.1.0", "service_target_zone"),
        ("10.0.1.255", "service_target_zone"),
        ("10.0.1.254", "service_target_zone"),
        ("10.0.2.1", "service_target_zone"),
        ("10.0.1.50", "service_target_zone"),
        ("fd00::1", "service_target"),
    ]:
        with pytest.raises(S.FederationError) as exc:
            T.set_terms(fp_b, [_service(target_host=bad_ip)], [], {"mode": "router"})
        assert exc.value.code == expected

    view = T.set_terms(
        fp_b, [_service(target_host="10.0.1.20")], [], {"mode": "router"}
    )
    assert view["offered"][0]["target_host"] == "10.0.1.20"
