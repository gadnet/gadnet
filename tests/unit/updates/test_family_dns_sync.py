import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, call

import pytest

from api.network.dns_filter.domain_lookup import lists_reaching_device
from api.network.dns_filter.unbound_config_generator import ScopedDomainList
from api.updates import family_dns_sync


def test_family_dns_sync_uses_list_scope_and_preserves_precedence():
    lists = [
        ScopedDomainList(
            name="feed",
            tag="feed",
            scope="source",
            targets=["trusted"],
            blacklist={"example.test", "ads.example.test"},
            excluded_devices=["aa:bb:cc:dd:ee:ff"],
        ),
        ScopedDomainList(
            name="owner",
            tag="owner",
            scope="user",
            targets=["alice"],
            whitelist={"safe.example.test"},
        ),
        ScopedDomainList(
            name="guest",
            tag="guest",
            scope="zone",
            targets=["guest"],
            blacklist={"guest-only.test"},
        ),
    ]
    applicable = lists_reaching_device(lists, [], "trusted", {"phone-id"}, "alice", [])
    assert family_dns_sync._ordered_domains(applicable) == {
        "safe.example.test": 0,
        "ads.example.test": 3,
        "example.test": 3,
    }
    exempt = lists_reaching_device(
        lists, [], "trusted", {"aa:bb:cc:dd:ee:ff"}, "alice", []
    )
    assert family_dns_sync._ordered_domains(exempt) == {"safe.example.test": 0}


@pytest.mark.asyncio
async def test_existing_phone_uploads_list_changes_without_a_new_invitation(
    monkeypatch,
):
    from api.network.dns_filter.category_manager import category_manager

    async def inline(function, *args, **kwargs):
        return function(*args, **kwargs)

    monkeypatch.setattr(family_dns_sync, "asyncio", SimpleNamespace(to_thread=inline))
    load = AsyncMock(
        return_value=(
            [
                ScopedDomainList(
                    name="feed",
                    tag="feed",
                    scope="source",
                    targets=["trusted"],
                    blacklist={"from-list.example"},
                )
            ],
            [],
            [],
        )
    )
    monkeypatch.setattr(
        "api.network.zones.mac_assignment.active_mac_assignments",
        AsyncMock(return_value=[{"zone_id": "trusted"}]),
    )
    monkeypatch.setattr(
        "api.devices.ownership.device_ownership_manager.get_device_owner",
        AsyncMock(return_value=("alice", None)),
    )
    monkeypatch.setattr(
        category_manager,
        "resolve_effective_policy",
        AsyncMock(
            return_value=SimpleNamespace(
                whitelist_domains=[], blacklist_domains=[], roles=[]
            )
        ),
    )
    monkeypatch.setattr(
        family_dns_sync,
        "db",
        SimpleNamespace(mget_confirmed_records=AsyncMock(return_value=({}, None))),
    )
    monkeypatch.setattr(family_dns_sync, "_save", AsyncMock())
    request = AsyncMock(return_value=b"")
    monkeypatch.setattr(family_dns_sync, "_request", request)
    phone = family_dns_sync.Registration(external_id="phone")
    policy = await family_dns_sync._domains("aa:bb:cc:dd:ee:ff", load_scoped=load)
    await family_dns_sync._publish("aa:bb:cc:dd:ee:ff", phone, policy, invite=False)
    assert request.await_args.args[1:4] == ("PUT", "policy", 204)
    assert request.await_args.args[4]["ordered"] == {"from-list.example": 1}
    await family_dns_sync._publish("aa:bb:cc:dd:ee:ff", phone, policy, invite=False)
    request.assert_awaited_once()

    load.return_value = ([], [], [])
    updated = await family_dns_sync._domains("aa:bb:cc:dd:ee:ff", load_scoped=load)
    await family_dns_sync._publish("aa:bb:cc:dd:ee:ff", phone, updated, invite=False)
    assert request.await_count == 2
    assert "ordered" not in request.await_args.args[4]
    assert request.await_args.args[4]["lease_seconds"] > 0
    phone.refresh_at = 0
    await family_dns_sync._publish("aa:bb:cc:dd:ee:ff", phone, updated, invite=False)
    assert request.await_count == 3


@pytest.mark.asyncio
async def test_sync_loop_picks_up_enable_and_disable(monkeypatch):
    state = iter((False, True, False))
    reconcile = AsyncMock()
    iterations = 0

    class TimerEvent:
        def clear(self):
            pass

        async def wait(self):
            nonlocal iterations
            iterations += 1
            if iterations == 3:
                raise asyncio.CancelledError
            raise TimeoutError

    monkeypatch.setattr(family_dns_sync, "enabled", lambda: next(state))
    monkeypatch.setattr(family_dns_sync, "reconcile", reconcile)
    monkeypatch.setattr(
        family_dns_sync,
        "asyncio",
        SimpleNamespace(Event=TimerEvent, timeout=asyncio.timeout),
    )

    with pytest.raises(asyncio.CancelledError):
        await family_dns_sync.sync_loop()

    assert reconcile.await_args_list == [
        call(publish=False),
        call(publish=True),
        call(publish=False),
    ]


@pytest.mark.asyncio
async def test_policy_event_wakes_sync_and_rechecks_edits_during_upload(monkeypatch):
    from api.admin.routes.websocket import _fanout_local

    started: asyncio.Queue[None] = asyncio.Queue()
    resume: asyncio.Queue[None] = asyncio.Queue()

    async def reconcile(*, publish):
        assert publish
        started.put_nowait(None)
        await resume.get()

    monkeypatch.setattr(family_dns_sync, "enabled", lambda: True)
    monkeypatch.setattr(family_dns_sync, "reconcile", reconcile)
    task = asyncio.create_task(family_dns_sync.sync_loop())
    event = {"event": "policy_dirty", "data": {"users": "*"}}
    try:
        await asyncio.wait_for(started.get(), timeout=1)
        await _fanout_local("browser", event)
        resume.put_nowait(None)
        await asyncio.wait_for(started.get(), timeout=1)

        resume.put_nowait(None)
        await asyncio.sleep(0)
        await _fanout_local("browser", event)
        await asyncio.wait_for(started.get(), timeout=1)
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
