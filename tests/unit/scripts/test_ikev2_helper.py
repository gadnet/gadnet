import json
import os
import runpy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "router/scripts/network/ikev2-helper.py"
SKELETON = SCRIPT.parents[3] / "router/system/nftables/gadnet.nft"


@pytest.fixture
def ikev2():
    return runpy.run_path(str(SCRIPT))


@pytest.fixture
def values():
    return {
        "lan_interface": "br-trusted",
        "peer_ip": "203.0.113.9",
        "local_id": "router.example.test",
        "peer_id": "vpn.partner.example",
        "local_subnet": "10.10.10.0/24",
        "peer_subnet": "10.20.20.0/24",
    }


@pytest.mark.parametrize(
    "override",
    [
        {"peer_subnet": "0.0.0.0/0"},
        {"peer_subnet": "10.10.10.128/25"},
        {"peer_ip": "10.20.20.10"},
        {"peer_id": "*.partner.example"},
        {"peer_id": "vpn.partner.example\ninclude /etc/passwd"},
        {"lan_interface": "br-isolation"},
    ],
)
def test_rejects_unscoped_or_ambiguous_configuration(ikev2, values, override):
    with pytest.raises(ValueError):
        ikev2["Profile"](**(values | override))


def test_profile_requires_validated_peer_and_disallows_unsolicited_lan_access(
    ikev2, values
):
    profile = ikev2["Profile"](**values)
    config = profile.swanctl()
    assert "version = 2" in config
    assert "id = @vpn.partner.example" in config
    assert "cacerts = gadnet-ikev2-partner-ca.pem" in config
    assert "revocation = strict" in config
    assert "if_id_in = 471" in config
    assert "start_action = trap" in config
    rules = profile.firewall("ppp0")
    assert "ip daddr 10.20.20.0/24 counter drop" in rules["G_IPSEC_GUARD"]
    assert 'iifname "gdnipsec0" counter drop' in rules["G_IPSEC_INPUT"]
    assert all("counter" in rule for chain in rules.values() for rule in chain)
    assert "ct state established,related counter accept" in rules["G_IPSEC_FORWARD"][1]
    assert "ct state new" not in rules["G_IPSEC_FORWARD"][1]


def test_ike_rules_follow_active_wan_and_leave_dns_dispatch_intact(ikev2, values):
    from api.network.netfilter.names import PREROUTING_DISPATCH

    profile = ikev2["Profile"](**values)
    initial = profile.firewall("eth0")
    switched = profile.firewall("ppp0")
    assert 'iifname "eth0"' in initial["G_IPSEC_INPUT"][1]
    assert 'iifname "ppp0"' in switched["G_IPSEC_INPUT"][1]
    assert 'oifname != "ppp0"' in switched["G_IPSEC_OUTPUT"][-1]
    assert set(ikev2["CHAINS"]).isdisjoint(PREROUTING_DISPATCH)
    assert "G_IPSEC" not in "\n".join(
        line for line in SKELETON.read_text().splitlines() if "prerouting jump" in line
    )


@pytest.mark.parametrize("lan", ["br-lan", "br-custom"])
def test_shared_bridge_cannot_activate(ikev2, values, lan, monkeypatch):
    activate = ikev2["activate"]
    profile = ikev2["Profile"](**(values | {"lan_interface": lan}))
    run = Mock()
    monkeypatch.setitem(activate.__globals__, "run", run)
    with pytest.raises(ValueError, match="dedicated LAN bridge"):
        activate(profile, "ppp0", "br-custom")
    run.assert_not_called()


def test_migration_moves_valid_root_profile_to_protected_path(
    ikev2, values, tmp_path, monkeypatch
):
    load_profile = ikev2["load_profile"]
    legacy = tmp_path / "legacy.json"
    protected = tmp_path / "protected.json"
    legacy.write_text(json.dumps(values | {"wan_interface": "eth0"}))
    legacy.chmod(0o600)
    monkeypatch.setitem(load_profile.__globals__, "PROFILE", protected)
    monkeypatch.setitem(load_profile.__globals__, "LEGACY_PROFILE", legacy)
    real_fstat = os.fstat

    def root_fstat(fd):
        actual = real_fstat(fd)
        return SimpleNamespace(st_uid=0, st_mode=actual.st_mode, st_size=actual.st_size)

    with monkeypatch.context() as context:
        context.setattr(os, "fstat", root_fstat)
        assert load_profile() == ikev2["Profile"](**values)
        assert not legacy.exists()
        assert json.loads(protected.read_text()) == values
        assert protected.stat().st_mode & 0o777 == 0o600
        legacy.write_text("invalid legacy profile")
        assert load_profile() == ikev2["Profile"](**values)


def test_migration_rejects_legacy_symlink(ikev2, values, tmp_path, monkeypatch):
    load_profile = ikev2["load_profile"]
    real_profile = tmp_path / "original.json"
    real_profile.write_text(json.dumps(values))
    legacy = tmp_path / "legacy.json"
    legacy.symlink_to(real_profile)
    protected = tmp_path / "protected.json"
    monkeypatch.setitem(load_profile.__globals__, "PROFILE", protected)
    monkeypatch.setitem(load_profile.__globals__, "LEGACY_PROFILE", legacy)
    with pytest.raises(OSError):
        load_profile()
    assert not protected.exists()


def test_invalid_profile_cannot_install_xfrm_route(ikev2, values, monkeypatch):
    main = ikev2["main"]
    monkeypatch.setattr("sys.argv", [str(SCRIPT), "--apply", "ppp0", "br-lan"])
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    lock_fd = os.open(os.devnull, os.O_WRONLY)
    with monkeypatch.context() as context:
        context.setattr(os, "open", Mock(return_value=lock_fd))
        profile = ikev2["Profile"](**(values | {"lan_interface": "br-lan"}))
        guard = Mock()
        apply = AsyncMock()
        context.setitem(main.__globals__, "load_profile", lambda: profile)
        context.setitem(main.__globals__, "prepare_routes", guard)
        context.setitem(main.__globals__, "apply_firewall", apply)
        with pytest.raises(ValueError, match="dedicated LAN bridge"):
            main()
        guard.assert_called_once_with(profile)
        apply.assert_not_called()


@pytest.mark.parametrize(
    ("answers", "error"),
    [([""], "XFRM is unavailable"), (["route", ""], "not loaded in charon")],
)
def test_status_reports_which_component_is_unavailable(
    ikev2, answers, error, monkeypatch
):
    status = ikev2["status"]
    monkeypatch.setitem(status.__globals__, "run", Mock(side_effect=answers))
    with pytest.raises(RuntimeError, match=error):
        status()


def test_status_distinguishes_loaded_profile_from_active_sa(ikev2, monkeypatch):
    status = ikev2["status"]
    run = Mock(side_effect=["route", "gadnet-ikev2: IKEv2, no reauthentication", ""])
    monkeypatch.setitem(status.__globals__, "run", run)
    assert status() == "IKEv2: profile loaded, no active IKE SA"


def test_guard_installs_blackhole_before_policy(ikev2, values, monkeypatch):
    prepare_routes = ikev2["prepare_routes"]
    run = Mock(side_effect=["[]", "", "", ""])
    monkeypatch.setitem(prepare_routes.__globals__, "run", run)
    prepare_routes(ikev2["Profile"](**values))
    commands = [call.args for call in run.call_args_list]
    assert commands[2] == (
        "ip",
        "-4",
        "route",
        "replace",
        "blackhole",
        "default",
        "table",
        "471",
    )
    assert commands[3][-4:] == ("to", "10.20.20.0/24", "lookup", "471")


def test_conflicting_host_route_cannot_satisfy_subnet_guard(ikev2, values, monkeypatch):
    prepare_routes = ikev2["prepare_routes"]
    run = Mock(
        return_value=json.dumps(
            [{"priority": 100, "src": "all", "dst": "10.20.20.0", "table": "471"}]
        )
    )
    monkeypatch.setitem(prepare_routes.__globals__, "run", run)
    with pytest.raises(ValueError, match="priority is occupied"):
        prepare_routes(ikev2["Profile"](**values))
    assert run.call_count == 1
