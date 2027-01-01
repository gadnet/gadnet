import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network.ports import service
from api.network.ports.inventory import Port


@pytest.fixture
def restart_setup(monkeypatch):
    port = Port(name="eth0", mac="02:00:00:00:00:01", bus="builtin", admin_up=True)
    monkeypatch.setattr(service, "find_port", AsyncMock(return_value=port))
    monkeypatch.setattr(service, "refuse_during_wan_switch", AsyncMock())
    monkeypatch.setattr(service, "admin_port_name", AsyncMock(return_value="eth1"))
    command = AsyncMock(return_value=(0, ""))
    monkeypatch.setattr(service, "_ip", command)
    return SimpleNamespace(port=port, command=command)


@pytest.mark.asyncio
async def test_restart_restores_link_without_changing_role(restart_setup):
    result = await service.restart_port(restart_setup.port.mac, client_ip="192.0.2.2")
    assert result["restarted"] is True
    assert restart_setup.command.call_args_list == [
        (("link", "set", "dev", "eth0", "down"),),
        (("link", "set", "dev", "eth0", "up"),),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("admin_port", [None, "eth0"])
async def test_restart_refuses_current_or_unverified_admin_path(
    monkeypatch, restart_setup, admin_port
):
    monkeypatch.setattr(service, "admin_port_name", AsyncMock(return_value=admin_port))
    with pytest.raises(service.PortRoleError, match="another adapter"):
        await service.restart_port(restart_setup.port.mac)
    restart_setup.command.assert_not_called()


@pytest.mark.asyncio
async def test_restart_cannot_enable_a_disabled_port(restart_setup):
    restart_setup.port.admin_up = False
    with pytest.raises(service.PortRoleError, match="enabled network adapter"):
        await service.restart_port(restart_setup.port.mac)
    restart_setup.command.assert_not_called()


@pytest.mark.asyncio
async def test_link_is_restored_even_when_request_is_cancelled(restart_setup):
    down = asyncio.Event()
    release = asyncio.Event()

    async def command(*args):
        if args[-1] == "down":
            down.set()
            await release.wait()
        return 0, ""

    restart_setup.command.side_effect = command
    operation = asyncio.create_task(service.restart_port(restart_setup.port.mac))
    await down.wait()
    operation.cancel()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await operation
    assert restart_setup.command.call_args.args[-1] == "up"


@pytest.mark.asyncio
async def test_failure_to_restore_is_not_reported_as_success(restart_setup):
    restart_setup.command.side_effect = [(0, ""), (1, "driver failed")]
    with pytest.raises(service.PortRoleError, match="brought back up"):
        await service.restart_port(restart_setup.port.mac)


@pytest.mark.asyncio
async def test_route_requires_fresh_proof_before_restart(monkeypatch):
    from fastapi import HTTPException

    from api.admin.routes import ports

    proof = AsyncMock(side_effect=HTTPException(status_code=401))
    monkeypatch.setattr(ports, "_require_fresh_proof", proof)
    restart = AsyncMock()
    monkeypatch.setattr(ports.service, "restart_port", restart)
    with pytest.raises(HTTPException):
        await ports.restart_port(
            "02:00:00:00:00:01", SimpleNamespace(), SimpleNamespace(username="admin")
        )
    restart.assert_not_called()
