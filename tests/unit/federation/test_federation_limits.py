from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from _federation_helpers import requires_pq, routers  # noqa: F401
from pydantic import ValidationError

from api.browser import remote_config, remote_connector
from api.federation import gateway as G
from api.federation import protocol as P
from api.federation import service as S
from api.federation import terms as T

ROOT = Path(__file__).resolve().parents[3]
LIMITS = {
    "FEDERATION_MAX_TRUSTED_ROUTERS": (S.max_trusted_routers, 256, 2048),
    "FEDERATION_MAX_FLEETS": (S.max_fleets, 32, 256),
    "FEDERATION_MAX_PASSPORTS": (S.max_passports, 16, 64),
    "FEDERATION_MAX_SERVICES_PER_PARTNER": (T.max_offered_services, 32, 256),
    "FEDERATION_MAX_USED_SERVICES": (G.max_routes, 256, 4096),
    "BROWSER_REMOTE_RELAY_MAX_STREAMS": (remote_connector.max_bridges, 32, 256),
}


@pytest.fixture
def conf(monkeypatch):
    values: dict[str, str] = {}

    def read(key, default=None, value_type=str):
        return value_type(values.get(key, default))

    monkeypatch.setattr(S, "_get_system_value", read)
    monkeypatch.setattr(remote_config, "_get_system_value", read)
    return values


@pytest.mark.parametrize("key", LIMITS)
def test_a_limit_is_read_from_system_conf_and_clamped(conf, key):
    read, default, highest = LIMITS[key]
    assert read() == default
    for text, value in (("7", 7), ("0", 1), ("999999", highest), ("many", default)):
        conf[key] = text
        assert read() == value


@pytest.mark.parametrize("key", LIMITS)
def test_the_shipped_value_is_the_default_and_root_scripts_know_the_key(key):
    shipped = (ROOT / "config" / "system.conf").read_text(encoding="utf-8")
    assert re.findall(rf'^export {key}="(\d+)"$', shipped, re.MULTILINE) == [
        str(LIMITS[key][1])
    ]
    keys = (ROOT / "scripts" / "lib" / "system-conf-keys.list").read_text("utf-8")
    assert key in keys.split()


def _partners(count: int) -> list[dict]:
    return [
        {
            "fingerprint": f"{i:064x}",
            "label": f"P{i}",
            "trusted_at": f"{i:05d}",
            "allowed_zones": ["lan"],
            "received_offer": {
                "relay": {"url": "wss://r/v1", "channel": "c", "client_secret": "s"},
                "services": [
                    {"id": "00000001", "name": "s", "protocol": "tcp", "port": 443}
                ],
            },
        }
        for i in range(count)
    ]


def test_more_used_services_with_a_wider_subnet(monkeypatch):
    monkeypatch.setattr(G, "_zone_subnets", lambda zones: ("192.168.1.0/24",))
    monkeypatch.setattr(G, "_zone_gateways", lambda zones: ())
    wide = ipaddress.IPv4Network("198.18.64.0/20")
    routes, allocation, skipped = G.plan(_partners(600), {}, wide, 47100, 500)
    assert len(routes) == 500
    assert (
        len({r.address for r in routes}) == len({r.local_port for r in routes}) == 500
    )
    assert {s["reason"] for s in skipped} == {"limit"}
    assert G.plan(_partners(600), allocation, wide, 47100, 500)[1] == allocation
    assert "47100-47599" in G.nft_rules(routes, 47100, 500)[G.INPUT_CHAIN][-1]


def test_the_port_range_never_passes_the_last_port(conf):
    conf["FEDERATION_GATEWAY_PORT_BASE"] = "65000"
    conf["FEDERATION_MAX_USED_SERVICES"] = "4096"
    assert G.port_base() + G.max_routes() - 1 == 65535


def _service(n: int, name: str = "s", public: str | None = None) -> dict:
    return {
        "id": f"{n:08x}",
        "name": name,
        "protocol": "https",
        "port": 443,
        "target_host": "192.168.1.20",
        "public_name": public,
    }


def test_services_per_partner_follow_the_setting(conf, monkeypatch):
    monkeypatch.setattr(T, "_check_target", lambda host: host)
    with pytest.raises(S.FederationError, match="services_limit"):
        T._services([_service(n) for n in range(33)])
    conf["FEDERATION_MAX_SERVICES_PER_PARTNER"] = "40"
    assert len(T._services([_service(n) for n in range(40)])) == 40


def test_a_challenge_takes_more_fleets_than_the_default():
    def challenge(count: int) -> P.Challenge:
        fleets = [f"{i:064x}" for i in range(count)]
        return P.new_challenge(
            "a" * 64, datetime.now(UTC), timedelta(minutes=5), fleets
        )

    assert len(challenge(100).fleets) == 100
    body = challenge(1).model_dump(mode="json")
    with pytest.raises(ValidationError):
        P.Challenge.model_validate({**body, "fleets": ["a" * 64] * 257})


@requires_pq
def test_an_offer_the_partner_could_not_load_is_not_issued(
    routers, monkeypatch  # noqa: F811
):
    routers.use("a")
    S.ensure_key()
    partner = "b" * 64
    long_name = ".".join(["n" * 60] * 4)
    entry = {
        "fingerprint": partner,
        "offered": [_service(n, "x" * 64, long_name) for n in range(256)],
    }
    monkeypatch.setattr(S, "routers_for_update", lambda: [entry])
    written: list = []
    monkeypatch.setattr(S, "_write_trusted", lambda *a, **k: written.append(a))
    with pytest.raises(S.FederationError, match="offer_too_large"):
        T.create_offer(partner)
    assert written == [] and "offer_number" not in entry
    entry["offered"] = entry["offered"][:32]
    assert len(T.create_offer(partner)["services"]) == 32


def test_loopback_listener_concurrency_scales_with_stream_limits(conf):
    assert remote_connector._listener_concurrency() == 136
    conf["BROWSER_REMOTE_MAX_STREAMS"] = "1"
    conf["FEDERATION_MAX_STREAMS"] = "1"
    conf["FEDERATION_MAX_HANDSHAKES"] = "1"
    conf["BROWSER_REMOTE_RELAY_MAX_STREAMS"] = "1"
    assert remote_connector._listener_concurrency() == 96
    conf["BROWSER_REMOTE_MAX_STREAMS"] = "512"
    conf["FEDERATION_MAX_STREAMS"] = "256"
    conf["FEDERATION_MAX_HANDSHAKES"] = "64"
    conf["BROWSER_REMOTE_RELAY_MAX_STREAMS"] = "256"
    assert remote_connector._listener_concurrency() == 1024
