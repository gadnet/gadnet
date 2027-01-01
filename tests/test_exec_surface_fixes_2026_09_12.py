#!/usr/bin/env python3

import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic import ValidationError

ACCEPTED_TERMINAL_COMMANDS = [
    "ip addr show",
    "ip route",
    "ip -6 neigh show dev br-lan",
    "ip link show br-lan",
    "tc qdisc show",
    "tc filter show dev br-lan parent ffff:",
]

REJECTED_TERMINAL_COMMANDS = [
    "ip route append default via 1.2.3.4",
    "ip route prepend default via 1.2.3.4",
    "ip netns exec x sh",
    "ip netns",
    "iptables -L -n --modprobe=/tmp/x",
    "iptables -L ../x",
    "iptables -t evil -L",
    "iptables -n INPUT",
    "iptables -A INPUT -j DROP",
    "iptables -F",
    "iptables -nvtL",
    "iptables-save -f /tmp/x",
    "ip link set eth0 down",
    "ip addr show dev ../x",
    "tc qdisc add dev eth0 root netem delay 1s",
    "tc qdisc",
    "iptables-restore",
]


@pytest.mark.parametrize("command", ACCEPTED_TERMINAL_COMMANDS)
def test_terminal_accepts_read_only_listing(command):
    from api.admin.routes.firewall_terminal import validate_terminal_command

    ok, err, argv = validate_terminal_command(command)
    assert ok, f"{command!r} rejected: {err}"
    assert argv and argv[0] == command.split()[0]


@pytest.mark.parametrize("command", REJECTED_TERMINAL_COMMANDS)
def test_terminal_rejects_anything_outside_the_grammar(command):
    from api.admin.routes.firewall_terminal import validate_terminal_command

    ok, err, argv = validate_terminal_command(command)
    assert not ok, f"{command!r} must be rejected"
    assert err and argv == []


@pytest.mark.parametrize("command", ACCEPTED_TERMINAL_COMMANDS)
def test_terminal_canonical_argv_passes_command_validator(command):
    from api.admin.routes.firewall_terminal import validate_terminal_command
    from api.infrastructure.validation.validators.command_validator import (
        CommandValidator,
    )

    ok, _, argv = validate_terminal_command(command)
    assert ok
    result = CommandValidator().validate_command(argv)
    assert result.is_valid, f"{argv} rejected by CommandValidator: {result.errors}"


@pytest.mark.asyncio
async def test_terminal_rate_limit_raises_429():
    from api.admin.routes import firewall_terminal as ft
    from api.core.exceptions import HTTPRateLimitError
    from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

    limited = AsyncMock(
        return_value=(RateLimitStatus.LIMITED, {"reset_at": time.time() + 30})
    )
    with patch.object(ft.redis_rate_limiter, "check_rate_limit", limited):
        with pytest.raises(HTTPRateLimitError):
            await ft._enforce_terminal_rate_limit("admin")
    assert limited.await_args.kwargs["identifier"] == "firewall_terminal:admin"


@pytest.mark.asyncio
async def test_terminal_endpoint_checks_rate_limit_before_validation():
    from api.admin.routes import firewall_terminal as ft
    from api.core.exceptions import HTTPRateLimitError

    user = MagicMock()
    user.username = "admin"
    req = ft.TerminalCommandRequest(command="iptables -L")
    with patch.object(
        ft, "_enforce_terminal_rate_limit", AsyncMock(side_effect=HTTPRateLimitError())
    ):
        with pytest.raises(HTTPRateLimitError):
            await ft.execute_terminal_command(req, current_user=user)


def test_command_validator_ip_allowlist_has_no_netns():
    from api.infrastructure.validation.validators.command_validator import (
        CommandValidator,
    )

    assert "netns" not in CommandValidator.ALLOWED_COMMANDS["ip"]["allowed_subcommands"]
    result = CommandValidator().validate_command(["ip", "netns", "exec", "x", "sh"])
    assert not result.is_valid


class TestCaptureConfigInterfaces:
    @pytest.mark.parametrize(
        "bad", ["any", "eth0", "../x", "lo", "br-lan;id", "BR-LAN"]
    )
    def test_rejects(self, bad):
        from api.network.tls_fingerprint.models import CaptureConfig

        with pytest.raises(ValidationError):
            CaptureConfig(interfaces=[bad])

    def test_accepts_lan_bridge(self):
        from api.network.tls_fingerprint.models import CaptureConfig

        assert CaptureConfig(interfaces=["br-lan"]).interfaces == ["br-lan"]

    def test_rejects_more_than_sixteen(self):
        from api.network.tls_fingerprint.models import CaptureConfig

        with pytest.raises(ValidationError):
            CaptureConfig(interfaces=["br-lan"] * 17)

    def test_empty_means_automatic(self):
        from api.network.tls_fingerprint.models import CaptureConfig

        assert CaptureConfig(interfaces=[]).interfaces == []

    def test_assignment_after_construction_is_validated(self):
        from api.network.tls_fingerprint.models import CaptureConfig

        cfg = CaptureConfig()
        with pytest.raises(ValidationError):
            cfg.interfaces = ["any"]
        assert cfg.interfaces == []

    def test_wan_interface_never_allowed_even_if_zone_named_it(self):
        from api.network.tls_fingerprint import models as m

        fake_zone = MagicMock()
        fake_zone.bridge_name = "eth0"
        fake_zm = MagicMock()
        fake_zm.zones = {"eth0": fake_zone}
        with (
            patch("api.core.config.get_config") as config,
            patch("api.network.zones.zone_manager", fake_zm),
        ):
            config.return_value.network.WAN_INTERFACE = "eth0"
            config.return_value.network.ROUTER_INTERFACE = "br-lan"
            allowed = m.allowed_capture_interfaces()
        assert "eth0" not in allowed
        assert "any" not in allowed and "lo" not in allowed
        assert "br-lan" in allowed


def test_topology_request_requires_confirm_and_expected_mode():
    from api.admin.routes.topology import TopologyModeRequest

    with pytest.raises(ValidationError):
        TopologyModeRequest(mode="flat")
    with pytest.raises(ValidationError):
        TopologyModeRequest(mode="flat", confirm=False, expected_current_mode="vlan")
    with pytest.raises(ValidationError):
        TopologyModeRequest(mode="flat", confirm=True, expected_current_mode="auto")
    ok = TopologyModeRequest(mode="flat", confirm=True, expected_current_mode="vlan")
    assert ok.confirm is True


@pytest.fixture
def topology_client(monkeypatch):
    from fastapi import FastAPI
    from fastapi.routing import APIRoute
    from fastapi.testclient import TestClient

    from api.admin.routes.topology import topology_router
    from api.security.manager import security_manager

    monkeypatch.setattr(
        security_manager,
        "validate_jwt_token",
        AsyncMock(
            return_value={
                "type": "access",
                "username": "admin",
                "sid": "test-topology-session",
                "auth_proof_id": "test-topology-login",
            }
        ),
    )

    user = MagicMock()
    user.username = "admin"
    user.roles = ["admin"]

    app = FastAPI()
    app.include_router(topology_router)
    for route in topology_router.routes:
        if not isinstance(route, APIRoute):
            continue
        for dep in route.dependant.dependencies:
            app.dependency_overrides[dep.call] = lambda: user
    return TestClient(app, headers={"Authorization": "Bearer test-access-token"})


def _topology_patches(live_mode: str, fresh_webauthn: bool = True):
    from api.admin.routes import topology as topo
    from api.auth import fresh_proof
    from api.network.services.topology_detector import NetworkTopology

    zm = MagicMock()
    zm.topology = NetworkTopology(live_mode)

    async def apply_mode(mode, *, expected_current_mode):
        from api.network.zones.manager import TopologyModeConflictError

        if expected_current_mode != live_mode:
            raise TopologyModeConflictError(live_mode)
        return {
            "previous_mode": live_mode,
            "new_mode": mode,
            "zones_adapted": 0,
        }

    zm.apply_topology_mode = AsyncMock(side_effect=apply_mode)
    recent = str(int(time.time()) - (10 if fresh_webauthn else 3600))
    fake_db = MagicMock()
    fake_db.get = AsyncMock(return_value=recent)
    return (
        patch.object(topo, "zone_manager", zm),
        patch.object(topo, "_enforce_topology_rate_limit", AsyncMock()),
        patch.object(fresh_proof, "db", fake_db),
        zm,
    )


def test_topology_apply_409_on_expected_mode_mismatch(topology_client):
    p1, p2, p3, zm = _topology_patches(live_mode="flat")
    with p1, p2, p3:
        resp = topology_client.post(
            "/network/topology/apply",
            json={"mode": "vlan", "confirm": True, "expected_current_mode": "vlan"},
        )
    assert resp.status_code == 409, resp.text
    zm.apply_topology_mode.assert_awaited_once_with(
        "vlan", expected_current_mode="vlan"
    )


def test_topology_apply_422_without_confirm(topology_client):
    p1, p2, p3, zm = _topology_patches(live_mode="flat")
    with p1, p2, p3:
        resp = topology_client.post(
            "/network/topology/apply",
            json={"mode": "vlan", "expected_current_mode": "flat"},
        )
        assert resp.status_code == 422, resp.text
        resp = topology_client.post(
            "/network/topology/apply",
            json={"mode": "vlan", "confirm": False, "expected_current_mode": "flat"},
        )
        assert resp.status_code == 422, resp.text
    zm.apply_topology_mode.assert_not_awaited()


def test_topology_apply_401_without_fresh_webauthn(topology_client):
    p1, p2, p3, zm = _topology_patches(live_mode="flat", fresh_webauthn=False)
    with p1, p2, p3:
        resp = topology_client.post(
            "/network/topology/apply",
            json={"mode": "vlan", "confirm": True, "expected_current_mode": "flat"},
        )
    assert resp.status_code == 401, resp.text
    assert resp.json()["detail"]["step_up_required"] is True
    zm.apply_topology_mode.assert_not_awaited()


def test_topology_apply_rejects_marker_without_session_token(topology_client):
    p1, p2, p3, zm = _topology_patches(live_mode="flat")
    with p1, p2, p3:
        resp = topology_client.post(
            "/network/topology/apply",
            headers={"Authorization": ""},
            json={"mode": "vlan", "confirm": True, "expected_current_mode": "flat"},
        )
    assert resp.status_code == 401, resp.text
    assert resp.json()["detail"]["step_up_required"] is True
    zm.apply_topology_mode.assert_not_awaited()


def test_topology_apply_succeeds_when_everything_matches(topology_client):
    p1, p2, p3, zm = _topology_patches(live_mode="flat")
    with p1, p2, p3:
        resp = topology_client.post(
            "/network/topology/apply",
            json={"mode": "vlan", "confirm": True, "expected_current_mode": "flat"},
        )
    assert resp.status_code == 201, resp.text
    zm.apply_topology_mode.assert_awaited_once_with(
        "vlan", expected_current_mode="flat"
    )
