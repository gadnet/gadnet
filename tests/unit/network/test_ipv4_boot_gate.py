from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network.routing import ipv4_boot_gate

_GATE = {
    "priority": 1,
    "not": None,
    "src": "all",
    "iif": "lo",
    "action": "8",
    "protocol": "242",
}


@pytest.fixture
def kernel(monkeypatch):
    read = AsyncMock(side_effect=[[_GATE], []])
    delete = AsyncMock()
    monkeypatch.setattr(ipv4_boot_gate, "_gate_installed_at_boot", lambda: True)
    monkeypatch.setattr(ipv4_boot_gate, "_read_ip", read)
    monkeypatch.setattr(
        ipv4_boot_gate,
        "get_packet_router",
        lambda: SimpleNamespace(_execute_command=delete),
    )
    return read, delete


async def test_release_checks_kernel_after_exact_delete(kernel):
    read, delete = kernel
    assert await ipv4_boot_gate.release_ipv4_boot_gate(
        vpn_verified=True, zones_verified=True
    )
    delete.assert_awaited_once_with(
        [
            "ip",
            "-4",
            "rule",
            "del",
            "pref",
            "1",
            "not",
            "iif",
            "lo",
            "prohibit",
            "protocol",
            "242",
        ]
    )
    assert read.await_count == 2


@pytest.mark.parametrize(("vpn", "zones"), [(False, True), (True, False)])
async def test_gate_is_retained_when_policy_checks_fail(kernel, vpn, zones):
    read, delete = kernel
    with pytest.raises(RuntimeError, match="retained"):
        await ipv4_boot_gate.release_ipv4_boot_gate(
            vpn_verified=vpn, zones_verified=zones
        )
    read.assert_awaited_once()
    delete.assert_not_awaited()


async def test_manual_gadnet_restart_does_not_add_gate_again(kernel):
    read, delete = kernel
    read.side_effect = [[]]
    assert await ipv4_boot_gate.release_ipv4_boot_gate(
        vpn_verified=False, zones_verified=False
    )
    delete.assert_not_awaited()


async def test_existing_unrelated_rule_is_preserved(kernel):
    read, delete = kernel
    read.side_effect = [[{**_GATE, "protocol": "static"}]]
    with pytest.raises(RuntimeError, match="Unexpected IPv4 rule"):
        await ipv4_boot_gate.release_ipv4_boot_gate(
            vpn_verified=True, zones_verified=True
        )
    delete.assert_not_awaited()


async def test_no_marker_does_not_read_or_change_kernel(monkeypatch, kernel):
    read, delete = kernel
    monkeypatch.setattr(ipv4_boot_gate, "_gate_installed_at_boot", lambda: False)
    assert not await ipv4_boot_gate.release_ipv4_boot_gate(
        vpn_verified=True, zones_verified=True
    )
    read.assert_not_awaited()
    delete.assert_not_awaited()
