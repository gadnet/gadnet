from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from api.wp_agent import firewall, listener


def _write_self_signed_pair(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gadnet.lan")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "server.pem"
    key_path = tmp_path / "server.key"
    ca_path = tmp_path / "ca-bundle.pem"
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    cert_path.write_bytes(cert_pem)
    ca_path.write_bytes(cert_pem)
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path), str(ca_path)


def test_direct_app_rejects_misdirected_host_and_sets_headers() -> None:
    app = listener.build_wp_agent_direct_app()
    client = TestClient(app)
    r = client.post(
        "/agent/v1/enroll",
        headers={"host": "evil.attacker.example"},
        json={"csr_pem": "x" * 80},
    )
    assert r.status_code == 421
    assert r.headers.get("cache-control") == "no-store"

    r_ok_host = client.post(
        "/agent/v1/enroll",
        headers={"host": "gadnet.lan"},
        json={"csr_pem": "x" * 80},
    )
    assert r_ok_host.status_code != 421
    assert r_ok_host.headers.get("x-content-type-options") == "nosniff"
    assert r_ok_host.headers.get("referrer-policy") == "no-referrer"


def test_firewall_excludes_wan_isolation_and_admin() -> None:
    def _zone(bridge: str):
        z = MagicMock()
        z.bridge_name = bridge
        return z

    zones_map = {
        "wan": _zone("eth0"),
        "isolation": _zone("br-iso"),
        "admin": _zone("br-admin"),
        "dmz": _zone("br-dmz"),
        "trusted": _zone("br-trusted"),
    }
    bridges, _, _, _ = firewall._resolve_zone_targets(
        zones_map,
        ["wan", "isolation", "admin", "dmz", "trusted"],
        is_flat=False,
    )
    assert bridges == ["br-dmz", "br-trusted"]


@pytest.mark.asyncio
async def test_firewall_opens_the_port_for_allowed_zones_only(monkeypatch) -> None:
    from types import SimpleNamespace

    from api.network import zones
    from api.network.netfilter import nft
    from api.network.zones.models import NetworkTopology

    monkeypatch.setattr("api.core.config.IS_WINDOWS", False)
    monkeypatch.setattr("api.core.config.IS_DEVELOPMENT", False)

    def zone(start, end):
        return SimpleNamespace(flat_mode_ip_start=start, flat_mode_ip_end=end)

    monkeypatch.setattr(
        zones,
        "zone_manager",
        SimpleNamespace(
            zones={
                "trusted": zone("192.0.2.10", "192.0.2.20"),
                "guest": zone("192.0.2.30", "192.0.2.40"),
            },
            _topology=NetworkTopology.FLAT_NETWORK,
        ),
    )
    with nft.capture() as sent:
        assert await firewall.sync_wp_agent_firewall_rules(
            enabled=True, listen_port=8449, allowed_zones=["trusted"]
        )
    script = str(sent.scripts)
    assert "192.0.2.10-192.0.2.20" in script and "192.0.2.30" not in script
    assert script.index("accept") < script.index("tcp dport 8449 counter drop")


@pytest.mark.asyncio
async def test_listener_stage1_gate_and_advertise_ca_args(
    monkeypatch, tmp_path
) -> None:
    cert_file, key_file, ca_bundle = _write_self_signed_pair(tmp_path)
    monkeypatch.setattr(listener, "IS_WINDOWS", False)
    monkeypatch.setattr(listener, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: {
            "WP_AGENT_ENABLED": True,
            "WP_AGENT_DIRECT_ENABLED": True,
            "WP_AGENT_DIRECT_PORT": 8449,
        }.get(k, d),
    )
    monkeypatch.setattr(listener, "_server_tls_files", lambda: (cert_file, key_file))
    monkeypatch.setattr(listener, "_ca_bundle_path", lambda: ca_bundle)
    fw_mock = AsyncMock(return_value=True)
    monkeypatch.setattr(listener, "sync_wp_agent_firewall_rules", fw_mock)

    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=False)
    )
    started = await listener.start_wp_agent_listener()
    assert started is False

    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
    )
    ca_names_mock = MagicMock(return_value=True)
    monkeypatch.setattr(listener, "advertise_client_ca_names", ca_names_mock)

    class _DummyServer:
        def __init__(self, cfg):
            self.cfg = cfg
            self.should_exit = False

        async def serve(self, sockets=None):
            while not self.should_exit:
                await asyncio.sleep(0.01)

    monkeypatch.setattr(listener, "_quiet_server_class", lambda: _DummyServer)
    started = await listener.start_wp_agent_listener()
    assert started is True
    assert ca_names_mock.call_count == 1
    args = ca_names_mock.call_args[0]
    assert len(args) == 2 and args[1] == ca_bundle

    fw_mock.reset_mock()
    fw_mock.return_value = False
    assert await listener.start_wp_agent_listener() is True
    assert fw_mock.call_args.kwargs["enabled"] is True
    assert "Firewall rules" in listener.get_wp_agent_listener_state()["last_error"]
    fw_mock.return_value = True

    await listener.stop_wp_agent_listener()
    assert fw_mock.call_args.kwargs["enabled"] is False


@pytest.fixture
def live_listener(monkeypatch, tmp_path):
    files = _write_self_signed_pair(tmp_path)
    conf = {"WP_AGENT_ENABLED": True, "WP_AGENT_DIRECT_ENABLED": True}
    monkeypatch.setattr(listener, "IS_WINDOWS", False)
    monkeypatch.setattr(listener, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(
        "api.core.config._get_system_value", lambda k, d=None, t=None: conf.get(k, d)
    )
    monkeypatch.setattr(listener, "_server_tls_files", lambda: files[:2])
    monkeypatch.setattr(listener, "_ca_bundle_path", lambda: files[2])
    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(
        listener,
        "get_config",
        lambda: MagicMock(network=MagicMock(API_HOST="127.0.0.1")),
    )
    monkeypatch.setattr(
        listener, "sync_wp_agent_firewall_rules", AsyncMock(return_value=True)
    )
    return conf


@pytest.mark.asyncio
async def test_a_busy_port_is_an_error_and_not_the_end_of_the_process(
    live_listener,
) -> None:
    import socket

    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        live_listener["WP_AGENT_DIRECT_PORT"] = taken.getsockname()[1]
        assert await listener.start_wp_agent_listener() is False
        await asyncio.sleep(0.05)
    state = listener.get_wp_agent_listener_state()
    assert state["running"] is False and state["last_error"]

    assert await listener.start_wp_agent_listener() is True
    for _ in range(100):
        if listener._server.started:
            break
        await asyncio.sleep(0.02)
    _, writer = await asyncio.open_connection(
        "127.0.0.1", live_listener["WP_AGENT_DIRECT_PORT"]
    )
    writer.close()
    assert listener.get_wp_agent_listener_state()["last_error"] is None
    await listener.stop_wp_agent_listener()


@pytest.mark.asyncio
@pytest.mark.parametrize("port", [8443, 8445, 8447, 80])
async def test_a_reserved_port_already_saved_stops_only_this_listener(
    live_listener, port
) -> None:
    live_listener["WP_AGENT_DIRECT_PORT"] = port
    assert await listener.start_wp_agent_listener() is False
    assert str(port) in listener.get_wp_agent_listener_state()["last_error"]


@pytest.mark.asyncio
async def test_a_busy_est_port_is_an_error_too(monkeypatch, tmp_path) -> None:
    import socket
    from types import SimpleNamespace

    from api.est import listener as est

    cert, key, ca = _write_self_signed_pair(tmp_path)
    monkeypatch.setattr(est, "IS_WINDOWS", False)
    monkeypatch.setattr(est, "IS_DEVELOPMENT", False)
    monkeypatch.setattr(est, "_server_tls_files", lambda: (cert, key))
    monkeypatch.setattr(est, "_sync_fw", AsyncMock())
    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
    )
    monkeypatch.setattr(
        est,
        "get_config",
        lambda: SimpleNamespace(
            security=SimpleNamespace(CA_BUNDLE_PATH=ca),
            network=SimpleNamespace(API_HOST="127.0.0.1"),
        ),
    )
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        cfg = SimpleNamespace(
            EST_ENABLED=True,
            EST_PORT=taken.getsockname()[1],
            EST_PQC_TRANSPORT_MODE="hybrid",
            EST_ALLOWED_ZONES=[],
            UVICORN_EST_CONCURRENCY=16,
        )
        monkeypatch.setattr(est, "resolve_effective_est_config", lambda: (cfg, "x"))
        assert await est.start_est_listener() is False
        await asyncio.sleep(0.05)
        state = est.get_est_runtime_state()
        assert state["running"] is False
        assert "10048" in state["last_error"] or "in use" in state["last_error"]


def test_firewall_resolve_and_build_edge_cases(monkeypatch) -> None:
    from types import SimpleNamespace

    assert (
        firewall._build_nft_rules(
            enabled=False,
            listen_port=8449,
            bridges=["br-trusted"],
            v4_ranges=[],
            v4_cidrs=[],
            v6_cidrs=[],
            is_flat=False,
        )
        == []
    )

    zones_vlan = {
        "trusted": SimpleNamespace(bridge_name="br-trusted", interface_name=None),
        "dmz": SimpleNamespace(bridge_name="wan0", interface_name=None),
        "iot": SimpleNamespace(bridge_name="ppp0", interface_name=None),
        "guest": SimpleNamespace(bridge_name="bad iface!", interface_name=None),
        "empty": SimpleNamespace(bridge_name=None, interface_name=None),
    }
    bridges, _, _, _ = firewall._resolve_zone_targets(
        zones_vlan, ["trusted", "dmz", "iot", "guest", "empty"], is_flat=False
    )
    assert bridges == ["br-trusted"]
    vlan_rules = firewall._build_nft_rules(
        enabled=True,
        listen_port=8449,
        bridges=bridges,
        v4_ranges=[],
        v4_cidrs=[],
        v6_cidrs=[],
        is_flat=False,
    )
    assert vlan_rules[0].startswith(
        'iifname "br-trusted" tcp dport 8449 counter accept'
    )
    assert vlan_rules[-1].startswith("tcp dport 8449 counter drop")

    zones_flat = {
        "trusted": SimpleNamespace(
            flat_mode_ip_start=None,
            flat_mode_ip_end=None,
            subnet="192.0.2.0/24",
            subnet_v6="2001:db8:1::/64",
            ipv6_prefixes=["2001:db8:2::/64", "not-a-prefix"],
        ),
        "dmz": SimpleNamespace(
            flat_mode_ip_start="invalid",
            flat_mode_ip_end="also-invalid",
            subnet="bad-cidr",
            subnet_v6="",
            ipv6_prefixes=[],
        ),
    }
    _, v4_ranges, v4_cidrs, v6_cidrs = firewall._resolve_zone_targets(
        zones_flat, ["trusted", "dmz"], is_flat=True
    )
    assert v4_ranges == []
    assert v4_cidrs == ["192.0.2.0/24"]
    assert v6_cidrs == ["2001:db8:1::/64", "2001:db8:2::/64"]

    monkeypatch.setattr(
        firewall,
        "get_config",
        lambda: SimpleNamespace(network=SimpleNamespace(ROUTER_INTERFACE="br-lan")),
        raising=False,
    )
    flat_rules = firewall._build_nft_rules(
        enabled=True,
        listen_port=8449,
        bridges=[],
        v4_ranges=[],
        v4_cidrs=v4_cidrs,
        v6_cidrs=v6_cidrs,
        is_flat=True,
    )
    assert any("192.0.2.0/24" in r for r in flat_rules)
    assert any("2001:db8:1::/64" in r for r in flat_rules)
    assert flat_rules[-1].startswith("tcp dport 8449 counter drop")


@pytest.mark.asyncio
async def test_firewall_sync_returns_false_on_apply_error(monkeypatch) -> None:
    from types import SimpleNamespace

    from api.network import zones
    from api.network.netfilter import nft
    from api.network.zones.models import NetworkTopology

    monkeypatch.setattr("api.core.config.IS_WINDOWS", False)
    monkeypatch.setattr("api.core.config.IS_DEVELOPMENT", False)
    monkeypatch.setattr(
        zones,
        "zone_manager",
        SimpleNamespace(
            zones={"trusted": SimpleNamespace(bridge_name="br-trusted")},
            _topology=NetworkTopology.VLAN_MANAGED,
        ),
    )
    monkeypatch.setattr(nft, "apply", AsyncMock(side_effect=RuntimeError("nft down")))
    assert (
        await firewall.sync_wp_agent_firewall_rules(
            enabled=True, listen_port=8449, allowed_zones=["trusted"]
        )
        is False
    )
