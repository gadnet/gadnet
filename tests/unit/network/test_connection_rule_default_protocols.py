from __future__ import annotations

import importlib

nm = importlib.import_module("api.network.ui.network_map")

X, Y = "02:00:00:00:00:01", "02:00:00:00:00:02"


def _req(**kw):
    return nm.ConnectionRuleRequest(from_device=X, to_device=Y, **kw)


def test_block_without_protocols_covers_tcp_udp_icmp():
    r = _req(rule_type=nm.ConnectionType.BLOCK_COMMUNICATION)
    assert set(r.protocols) == {nm.Protocol.TCP, nm.Protocol.UDP, nm.Protocol.ICMP}


def test_port_scoped_block_covers_tcp_and_udp():
    r = _req(rule_type=nm.ConnectionType.BLOCK_COMMUNICATION, ports=[445])
    assert set(r.protocols) == {nm.Protocol.TCP, nm.Protocol.UDP}


def test_allow_keeps_the_least_privilege_tcp_default():
    r = _req(rule_type=nm.ConnectionType.ALLOW_COMMUNICATION)
    assert r.protocols == [nm.Protocol.TCP]


def test_explicit_protocols_are_respected():
    r = _req(
        rule_type=nm.ConnectionType.BLOCK_COMMUNICATION, protocols=[nm.Protocol.UDP]
    )
    assert r.protocols == [nm.Protocol.UDP]
