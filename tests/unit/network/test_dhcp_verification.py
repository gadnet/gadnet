import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.network.zones.services import dhcp_service as mod


@pytest.mark.asyncio
async def test_recent_reload_delays_new_request_instead_of_skipping(monkeypatch):
    svc = mod.DHCPService()
    monkeypatch.setattr(mod.DHCPService, "_reload_lock", asyncio.Lock())
    monkeypatch.setattr(mod.DHCPService, "_last_reload_started_at", 0.0)
    monkeypatch.setattr(mod.DHCPService, "_last_reload_time", mod.time.monotonic())
    sleep = AsyncMock()
    monkeypatch.setattr(mod.asyncio, "sleep", sleep)
    svc.reload_dnsmasq = AsyncMock(return_value=False)
    assert await svc.reload_dnsmasq_debounced() is False
    sleep.assert_awaited_once()
    assert 0 < sleep.await_args.args[0] <= svc.RELOAD_DEBOUNCE_SECONDS
    svc.reload_dnsmasq.assert_awaited_once()


@pytest.mark.asyncio
async def test_change_during_reload_requires_another_reload(monkeypatch):
    svc = mod.DHCPService()
    monkeypatch.setattr(mod.DHCPService, "_reload_lock", asyncio.Lock())
    monkeypatch.setattr(mod.DHCPService, "_last_reload_started_at", 0.0)
    monkeypatch.setattr(mod.DHCPService, "_last_reload_time", 0.0)
    monkeypatch.setattr(svc, "RELOAD_DEBOUNCE_SECONDS", 0.0)
    entered, finish = asyncio.Event(), asyncio.Event()

    async def reload_config():
        entered.set()
        await finish.wait()
        return True

    svc.reload_dnsmasq = AsyncMock(side_effect=reload_config)
    first = asyncio.create_task(svc.reload_dnsmasq_debounced())
    await entered.wait()
    second = asyncio.create_task(svc.reload_dnsmasq_debounced())
    await asyncio.sleep(0)
    finish.set()
    assert await first is True
    assert await second is True
    assert svc.reload_dnsmasq.await_count == 2


@pytest.mark.parametrize(
    "kind",
    [
        "ok",
        "nxdomain",
        "timeout",
        "wrong_id",
        "query",
        "servfail",
        "truncated",
        "short",
        "wrong_question",
    ],
)
def test_probe_requires_matching_dns_response(monkeypatch, kind):
    transaction = b"\x12\x34"
    question = b"\x09localhost\x00\x00\x01\x00\x01"
    response = bytearray(
        transaction + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + question
    )
    if kind == "wrong_id":
        response[0] = 0
    elif kind == "query":
        response[2] = 1
    elif kind == "servfail":
        response[3] = 0x82
    elif kind == "nxdomain":
        response[3] = 0x83
    elif kind == "truncated":
        response[2] |= 2
    elif kind == "short":
        response = response[:8]
    elif kind == "wrong_question":
        response[-1] = 2
    sock = MagicMock()
    sock.recv.return_value = bytes(response)
    if kind == "timeout":
        sock.recv.side_effect = TimeoutError("no DNS response")
    context = MagicMock()
    context.__enter__.return_value = sock
    monkeypatch.setattr("socket.socket", MagicMock(return_value=context))
    monkeypatch.setattr("secrets.token_bytes", lambda count: transaction)
    if kind == "timeout":
        with pytest.raises(TimeoutError):
            mod.DHCPService._dnsmasq_dns_responds()
    else:
        assert mod.DHCPService._dnsmasq_dns_responds() is (kind in ("ok", "nxdomain"))
    context.__exit__.assert_called_once()


@pytest.mark.asyncio
async def test_restart_is_failed_when_dns_does_not_respond(monkeypatch):
    svc = mod.DHCPService()
    monkeypatch.setattr(
        "api.network.wireless.setup_ap.is_pre_admin_dnsmasq_active", lambda: False
    )
    monkeypatch.setattr(
        mod, "_execute_validated_command", AsyncMock(return_value=(0, "", ""))
    )
    svc._validate_dnsmasq_config = AsyncMock(return_value=(True, ""))
    svc._verify_dnsmasq_dns = AsyncMock(return_value=False)
    assert await svc.restart_dnsmasq() is False
