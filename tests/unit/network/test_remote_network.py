import base64
import copy
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from pydantic import ValidationError

from api.network.remote_access import ddns, firewall, kernel, service
from api.network.remote_access.models import (
    AccessRule,
    ApplyRequest,
    DdnsConfig,
    Grant,
    Peer,
    ServerPlan,
    ServerSettings,
    allocate_address,
)

KEY = base64.b64encode(bytes(range(1, 33))).decode()
MAC = "02:11:22:33:44:55"
PEER_ID = "9b5665ac-dc14-4fe0-bb3d-f448c00ee004"
TOKEN = "test-provider-token-without-real-credentials"


def plan():
    return ServerPlan(
        settings=ServerSettings(
            enabled=True, endpoint="office.example.com", address="10.77.0.1/24"
        ),
        peers=[
            Peer(
                id=PEER_ID,
                name="Phone",
                public_key=KEY,
                address="10.77.0.2",
                grants=[
                    Grant(
                        device_mac=MAC,
                        protocol="tcp",
                        port=443,
                        assignment_id="binding",
                        assigned_at="2026-10-23",
                        zone_id="trusted",
                    )
                ],
            )
        ],
    )


@pytest.mark.parametrize(
    "body",
    [
        {"hostname": "https://host.example.com"},
        {"hostname": "host.example.com;reboot"},
        {"hostname": "127.0.0.1"},
        {"token": "bad\ntoken"},
        {"enabled": True, "hostname": "attacker.example.com"},
        {"enabled": True, "provider": "cloudflare", "hostname": "office.example.com"},
        {"provider": "other"},
        {"zone_id": "../../etc"},
    ],
)
def test_ddns_rejects_unsafe_configuration(body):
    with pytest.raises(ValidationError):
        DdnsConfig(**body)


def test_ddns_public_view_never_returns_token():
    config = DdnsConfig(enabled=True, hostname="office.duckdns.org", token=TOKEN)
    assert config.public()["has_token"]
    assert TOKEN not in repr(config)
    assert TOKEN not in json.dumps(config.public())


@pytest.mark.parametrize(
    "body",
    [
        {"endpoint": "127.0.0.1"},
        {"endpoint": "https://office.example.com"},
        {"address": "10.77.0.0/24"},
        {"address": "8.8.8.1/24"},
        {"address": "127.0.0.1/24"},
        {"address": "0.1.2.3/24"},
        {"address": "198.18.0.1/24"},
        {"address": "10.77.0.1/16"},
        {"enabled": True},
        {"listen_port": 22},
        {"mtu": 1500},
    ],
)
def test_server_rejects_invalid_configuration(body):
    with pytest.raises(ValidationError):
        ServerSettings(**body)


def test_peer_pool_enforces_identity_and_address_uniqueness():
    current = plan()
    assert allocate_address(current) == "10.77.0.3"
    current.peers.append(current.peers[0])
    with pytest.raises(ValidationError):
        ServerPlan(**current.model_dump())


def test_nft_permissions_are_exact_and_expire_before_established_accepts():
    rules = [
        AccessRule(
            source="10.77.0.2", destination="192.168.1.42", protocol="tcp", port=443
        )
    ]
    output = firewall.nft_rules(plan(), rules, "wan0", 2000000000)
    assert (
        "ip saddr 10.77.0.2 ip daddr 192.168.1.42 tcp dport 443 meta time < 2000000000 counter accept"
        in output[firewall.FORWARD][0]
    )
    assert "ct state established meta time < 2000000000" in output[firewall.FORWARD][1]
    assert output[firewall.FORWARD][-1] == 'oifname "gdnwgs0" counter drop'
    rules[0].source = "10.77.0.99"
    with pytest.raises(ValueError):
        firewall.nft_rules(plan(), rules, "wan0", 2000000000)


@pytest.fixture
def root_state(tmp_path, monkeypatch):
    monkeypatch.setattr(kernel.K, "STATE", tmp_path)
    monkeypatch.setattr(kernel, "apply", AsyncMock())
    monkeypatch.setattr(kernel, "spawn_watchdog", Mock())
    monkeypatch.setattr(kernel, "public_key", lambda: "server-public")
    monkeypatch.setattr(kernel.K, "run", lambda *a, **kw: "")
    return tmp_path


@pytest.mark.asyncio
async def test_unconfirmed_change_is_restored_after_timeout(root_state, monkeypatch):
    assert await kernel.execute("server_maintain", {}) == {"outcome": "idle"}
    result = await kernel.stage(ApplyRequest(plan=plan(), actor="admin"))
    assert result["pending"]["actor"] == "admin"
    assert kernel.load().settings.enabled
    assert await kernel.execute("server_maintain", {}) == {"outcome": "pending"}
    monkeypatch.setattr(kernel.time, "time", lambda: result["pending"]["deadline"] + 1)
    assert await kernel.execute("server_maintain", {}) == {"outcome": "rolled_back"}
    assert not kernel.load().settings.enabled
    assert not kernel.read(kernel.PENDING_NAME, None)
    assert kernel.read(kernel.HISTORY_NAME, [])[-1]["action"] == "rolled_back"
    kernel.apply.assert_awaited_with(ServerPlan(), [])
    assert await kernel.execute("server_maintain", {}) == {"outcome": "idle"}


@pytest.mark.asyncio
async def test_pending_change_is_restored_on_boot_even_before_deadline(root_state):
    await kernel.stage(ApplyRequest(plan=plan(), actor="admin"))
    await kernel.execute("server_boot", {})
    assert not kernel.load().settings.enabled


@pytest.mark.asyncio
async def test_confirm_requires_same_actor_nonce_and_live_deadline(root_state):
    state = await kernel.stage(ApplyRequest(plan=plan(), actor="admin"))
    nonce = state["pending"]["nonce"]
    for payload in (
        {"nonce": nonce, "actor": "another"},
        {"nonce": "0" * 32, "actor": "admin"},
    ):
        with pytest.raises(ValueError):
            await kernel.execute("server_confirm", payload)
    await kernel.execute("server_confirm", {"nonce": nonce, "actor": "admin"})
    await kernel.execute("server_boot", {})
    assert kernel.load().settings.enabled
    assert not kernel.read(kernel.PENDING_NAME, None)


@pytest.mark.asyncio
async def test_failed_apply_restores_previous_settings(root_state):
    kernel.apply.side_effect = [RuntimeError("failed"), None]
    with pytest.raises(RuntimeError):
        await kernel.stage(ApplyRequest(plan=plan(), actor="admin"))
    assert not kernel.load().settings.enabled
    assert kernel.read(kernel.HISTORY_NAME, [])[-1]["action"] == "apply_failed"


@pytest.mark.asyncio
async def test_failed_watchdog_launch_does_not_leave_proposed_settings(
    root_state, monkeypatch
):
    monkeypatch.setattr(
        kernel, "spawn_watchdog", Mock(side_effect=OSError("cannot start"))
    )
    with pytest.raises(OSError):
        await kernel.stage(ApplyRequest(plan=plan(), actor="admin"))
    assert not kernel.load().settings.enabled


@pytest.mark.asyncio
async def test_status_never_exposes_rollback_snapshots_or_private_keys(root_state):
    kernel.K.atomic(root_state / "server.key", "client-secret")
    result = await kernel.stage(ApplyRequest(plan=plan(), actor="admin"))
    assert "previous" not in result["pending"]
    assert "client-secret" not in json.dumps(result)


def live_snapshot():
    return SimpleNamespace(
        candidates=[
            {
                "device_mac": MAC,
                "zone_id": "trusted",
                "assignment_id": "binding",
                "assigned_at": "2026-10-23",
                "current_ip": "192.168.1.42",
            }
        ],
        leases={MAC: "192.168.1.42"},
        router_addresses={"192.168.1.1"},
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["none", "zone", "assignment", "lease", "router"])
async def test_access_follows_live_mac_assignment_and_never_router(change, monkeypatch):
    live = live_snapshot()
    if change == "zone":
        live.candidates[0]["zone_id"] = "admin"
    if change == "assignment":
        live.candidates[0]["assignment_id"] = "new-owner"
    if change == "lease":
        live.leases[MAC] = "192.168.1.43"
    if change == "router":
        live.router_addresses.add("192.168.1.42")
    monkeypatch.setattr(service, "snapshot", AsyncMock(return_value=live))
    rules = await service.access_rules(plan())
    assert bool(rules) == (change == "none")


@pytest.mark.asyncio
async def test_unreadable_admission_clears_grants(monkeypatch):
    monkeypatch.setattr(
        service, "call", AsyncMock(return_value={"plan": plan().model_dump()})
    )
    monkeypatch.setattr(
        service, "snapshot", AsyncMock(side_effect=LookupError("unreadable"))
    )
    with pytest.raises(LookupError):
        await service.reconcile()
    service.call.assert_awaited_with("server_reconcile", {"rules": []})


@pytest.fixture
def ddns_storage(monkeypatch):
    values = {}

    async def get(key):
        return copy.deepcopy(values.get(key))

    async def set_value(key, value):
        values[key] = copy.deepcopy(value)
        return True

    monkeypatch.setattr(ddns, "db", SimpleNamespace(get=get, set=set_value))
    monkeypatch.setattr(
        "api.infrastructure.system.lbu_debounce.schedule_lbu_commit_debounced", Mock()
    )
    return values


@pytest.mark.asyncio
async def test_ddns_retains_write_only_token_and_resets_success_on_name_change(
    ddns_storage,
):
    await ddns.save(DdnsConfig(enabled=True, hostname="first.duckdns.org", token=TOKEN))
    ddns_storage[ddns.STATUS_KEY] = {
        "state": "updated",
        "address": "1.2.3.4",
        "updated_at": 2000000000,
    }
    result = await ddns.save(DdnsConfig(enabled=True, hostname="second.duckdns.org"))
    assert result["has_token"] and "token" not in result
    assert (await ddns.config()).token.get_secret_value() == TOKEN
    assert ddns_storage[ddns.STATUS_KEY]["state"] == "pending"


@pytest.mark.asyncio
async def test_ddns_does_not_publish_without_public_wan(ddns_storage, monkeypatch):
    await ddns.save(
        DdnsConfig(enabled=True, hostname="office.duckdns.org", token=TOKEN)
    )
    monkeypatch.setattr(ddns, "wan_address", AsyncMock(return_value=("wan0", None)))
    monkeypatch.setattr(ddns, "publish", AsyncMock())
    assert (await ddns.update())["state"] == "public_ip_required"
    ddns.publish.assert_not_awaited()


@pytest.mark.asyncio
async def test_ddns_failure_never_returns_provider_secrets(ddns_storage, monkeypatch):
    await ddns.save(
        DdnsConfig(enabled=True, hostname="office.duckdns.org", token=TOKEN)
    )
    monkeypatch.setattr(
        ddns, "wan_address", AsyncMock(return_value=("wan0", "1.2.3.4"))
    )
    monkeypatch.setattr(ddns, "publish", AsyncMock(side_effect=RuntimeError(TOKEN)))
    state = await ddns.update()
    assert state["state"] == "provider_error"
    assert TOKEN not in json.dumps(state)


@pytest.mark.asyncio
async def test_ddns_wan_read_failure_is_not_a_provider_failure(
    ddns_storage, monkeypatch
):
    await ddns.save(
        DdnsConfig(enabled=True, hostname="office.duckdns.org", token=TOKEN)
    )
    monkeypatch.setattr(ddns, "wan_address", AsyncMock(side_effect=RuntimeError(TOKEN)))
    monkeypatch.setattr(ddns, "publish", AsyncMock())
    state = await ddns.update()
    assert state["state"] == "wan_error"
    assert TOKEN not in json.dumps(state)
    ddns.publish.assert_not_awaited()


@pytest.mark.asyncio
async def test_ddns_address_change_updates_even_with_recent_success(
    ddns_storage, monkeypatch
):
    await ddns.save(
        DdnsConfig(enabled=True, hostname="office.duckdns.org", token=TOKEN)
    )
    monkeypatch.setattr(
        ddns,
        "wan_address",
        AsyncMock(side_effect=[("wan0", "1.2.3.4"), ("wan1", "8.8.8.8")]),
    )
    monkeypatch.setattr(ddns, "publish", AsyncMock())
    await ddns.update()
    await ddns.update()
    assert ddns.publish.await_count == 2


@pytest.mark.asyncio
async def test_direct_client_removal_is_confirmed_immediately(monkeypatch):
    call = AsyncMock(return_value={"plan": ServerPlan().model_dump()})
    monkeypatch.setattr(service, "call", call)
    monkeypatch.setattr(service, "access_rules", AsyncMock(return_value=[]))
    monkeypatch.setattr(service, "_commit", Mock())
    await service.delete_peer(PEER_ID, "admin")
    call.assert_awaited_once_with("server_revoke", {"id": PEER_ID, "actor": "admin"})


@pytest.mark.asyncio
async def test_root_revocation_has_no_rollback_snapshot_and_survives_boot(root_state):
    kernel.write(kernel.STATE_NAME, plan().model_dump())
    await kernel.execute("server_revoke", {"id": PEER_ID, "actor": "admin"})
    assert not kernel.load().peers
    assert not kernel.read(kernel.PENDING_NAME, None)
    await kernel.execute("server_boot", {})
    assert not kernel.load().peers


@pytest.mark.asyncio
async def test_failed_revocation_apply_does_not_persist_a_resurrection(root_state):
    kernel.write(kernel.STATE_NAME, plan().model_dump())
    kernel.apply.side_effect = RuntimeError("firewall failure")
    with pytest.raises(RuntimeError):
        await kernel.execute("server_revoke", {"id": PEER_ID, "actor": "admin"})
    assert not kernel.load().peers
    assert not kernel.read(kernel.PENDING_NAME, None)


@pytest.mark.asyncio
@pytest.mark.parametrize("finish", ["server_undo", "server_boot", "server_confirm"])
async def test_revocation_during_another_admin_change_cannot_be_undone(
    root_state, finish
):
    kernel.write(kernel.STATE_NAME, plan().model_dump())
    proposed = plan()
    proposed.settings.listen_port += 1
    state = await kernel.stage(ApplyRequest(plan=proposed, actor="other-admin"))
    await kernel.execute("server_revoke", {"id": PEER_ID, "actor": "admin"})
    assert not kernel.load().peers
    assert not kernel.read(kernel.PENDING_NAME, {})["previous"]["peers"]
    await kernel.execute(
        finish, {"nonce": state["pending"]["nonce"], "actor": "other-admin"}
    )
    assert not kernel.load().peers
    assert not kernel.read(kernel.PENDING_NAME, None)


@pytest.mark.asyncio
async def test_failed_revocation_state_write_still_sanitizes_pending_rollback(
    root_state, monkeypatch
):
    kernel.write(kernel.STATE_NAME, plan().model_dump())
    await kernel.stage(ApplyRequest(plan=plan(), actor="other-admin"))
    write = kernel.write

    def fail_state(name, value):
        if name == kernel.STATE_NAME:
            raise OSError("disk full")
        write(name, value)

    monkeypatch.setattr(kernel, "write", fail_state)
    with pytest.raises(OSError):
        await kernel.execute("server_revoke", {"id": PEER_ID, "actor": "admin"})
    assert not kernel.read(kernel.PENDING_NAME, {})["previous"]["peers"]
    monkeypatch.setattr(kernel, "write", write)
    await kernel.execute("server_boot", {})
    assert not kernel.load().peers


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "condition", ["eligible", "assignment", "lease", "disabled", "error"]
)
async def test_status_distinguishes_suspended_grants_from_unavailable_admission(
    monkeypatch, condition
):
    current = plan()
    live = live_snapshot()
    if condition == "assignment":
        live.candidates[0]["assignment_id"] = "another-assignment"
    elif condition == "lease":
        live.leases[MAC] = "192.168.1.43"
    elif condition == "disabled":
        current.settings.enabled = False
    monkeypatch.setattr(service, "_is_dev_host", lambda: False)
    monkeypatch.setattr(
        service, "call", AsyncMock(return_value={"plan": current.model_dump()})
    )
    monkeypatch.setattr(service.ddns, "status", AsyncMock(return_value={}))
    monkeypatch.setattr(
        service,
        "snapshot",
        AsyncMock(
            return_value=live,
            side_effect=RuntimeError("unavailable") if condition == "error" else None,
        ),
    )
    result = await service.status()
    assert result["devices_available"] == (condition != "error")
    if condition == "error":
        assert result["grant_status"] == {}
    else:
        expected = (
            "server_disabled"
            if condition == "disabled"
            else "suspended" if condition in ("assignment", "lease") else "eligible"
        )
        assert result["grant_status"][PEER_ID][0]["state"] == expected


@pytest.mark.asyncio
async def test_root_disable_preserves_peer_pool_and_is_final(root_state, monkeypatch):
    kernel.write(kernel.STATE_NAME, plan().model_dump())
    monkeypatch.setattr(kernel, "tunnel", Mock())
    await kernel.execute(
        "server_disable", {"settings": {"enabled": False}, "actor": "admin"}
    )
    assert not kernel.load().settings.enabled
    assert kernel.load().settings.address == "10.77.0.1/24"
    assert len(kernel.load().peers) == 1
    assert kernel.read(kernel.PENDING_NAME, None) is None


class ProviderResponse:
    def __init__(self, body, status=200):
        self.status = status
        self.body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.content = self

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    def raise_for_status(self):
        if self.status >= 400:
            raise RuntimeError("provider error")

    async def readexactly(self, size):
        import asyncio

        if len(self.body) < size:
            raise asyncio.IncompleteReadError(self.body, size)
        return self.body[:size]


class ProviderSession:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return next(self.responses)

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)

    def patch(self, url, **kwargs):
        return self.request("PATCH", url, **kwargs)


@pytest.mark.asyncio
async def test_duckdns_uses_explicit_wan_and_keeps_token_out_of_url(monkeypatch):
    session = ProviderSession([ProviderResponse(b"OK\n")])
    monkeypatch.setattr(ddns.aiohttp, "ClientSession", lambda **kw: session)
    await ddns.publish(
        DdnsConfig(enabled=True, hostname="office.duckdns.org", token=TOKEN), "1.2.3.4"
    )
    method, url, kwargs = session.calls[0]
    assert method == "POST" and url == "https://www.duckdns.org/update"
    assert TOKEN not in url
    assert kwargs["data"]["ip"] == "1.2.3.4"
    assert kwargs["allow_redirects"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name,expected", [("office.example.com", True), ("other.example.com", False)]
)
async def test_cloudflare_verifies_record_before_patch_and_disables_proxy(
    name, expected, monkeypatch
):
    session = ProviderSession(
        [
            ProviderResponse({"success": True, "result": {"name": name, "type": "A"}}),
            ProviderResponse({"success": True}),
        ]
    )
    monkeypatch.setattr(ddns.aiohttp, "ClientSession", lambda **kw: session)
    config = DdnsConfig(
        enabled=True,
        provider="cloudflare",
        hostname="office.example.com",
        zone_id="a" * 32,
        record_id="b" * 32,
        token=TOKEN,
    )
    if expected:
        await ddns.publish(config, "1.2.3.4")
        assert session.calls[1][2]["json"] == {"content": "1.2.3.4", "proxied": False}
    else:
        with pytest.raises(ValueError):
            await ddns.publish(config, "1.2.3.4")
        assert len(session.calls) == 1
    assert all(not call[2]["allow_redirects"] for call in session.calls)


@pytest.mark.asyncio
async def test_provider_redirect_is_never_followed(monkeypatch):
    session = ProviderSession([ProviderResponse(b"", status=302)])
    monkeypatch.setattr(ddns.aiohttp, "ClientSession", lambda **kw: session)
    with pytest.raises(RuntimeError):
        await ddns.publish(
            DdnsConfig(enabled=True, hostname="office.duckdns.org", token=TOKEN),
            "1.2.3.4",
        )


@pytest.mark.asyncio
async def test_provider_body_is_bounded():
    with pytest.raises(RuntimeError):
        await ddns._read(ProviderResponse(b"x" * 65537))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "provider,url",
    [
        ("dynu", "https://api.dynu.com/nic/update"),
        ("noip", "https://dynupdate.no-ip.com/nic/update"),
        ("desec", "https://update.dedyn.io/"),
    ],
)
@pytest.mark.parametrize("reply", [b"good 1.2.3.4", b"nochg 1.2.3.4"])
async def test_added_providers_send_explicit_ip_without_url_credentials(
    monkeypatch, provider, url, reply
):
    session = ProviderSession([ProviderResponse(reply)])
    monkeypatch.setattr(ddns.aiohttp, "ClientSession", lambda **kw: session)
    config = DdnsConfig(
        enabled=True,
        provider=provider,
        hostname="office.example.com",
        username="update-user",
        user_agent="Assigned-No-IP-Agent/1.0",
        token=TOKEN,
    )
    await ddns.publish(config, "1.2.3.4")
    method, actual_url, options = session.calls[0]
    assert method == "GET" and actual_url == url
    assert options["params"]["myip"] == "1.2.3.4"
    assert TOKEN not in actual_url and TOKEN not in repr(options["params"])
    assert options["allow_redirects"] is False
    if provider == "desec":
        assert options["headers"]["Authorization"] == "Token " + TOKEN
        assert options["params"]["myipv6"] == "preserve"
    else:
        assert options["auth"].password == TOKEN


@pytest.mark.asyncio
async def test_failed_credentials_block_automatic_retries_until_config_saved(
    ddns_storage, monkeypatch
):
    await ddns.save(
        DdnsConfig(
            enabled=True,
            provider="dynu",
            hostname="office.example.com",
            username="alice",
            token="short!update:password",
        )
    )
    monkeypatch.setattr(
        ddns, "wan_address", AsyncMock(return_value=("wan0", "1.2.3.4"))
    )
    monkeypatch.setattr(
        ddns, "publish", AsyncMock(side_effect=ddns.ProviderRefused(blocked=True))
    )
    assert (await ddns.update())["blocked"] is True
    await ddns.update(force=True)
    assert ddns.publish.await_count == 1
    await ddns.save(
        DdnsConfig(
            enabled=True,
            provider="dynu",
            hostname="office.example.com",
            username="alice",
        )
    )
    assert "blocked" not in ddns_storage[ddns.STATUS_KEY]


def test_noip_requires_update_key_username_and_assigned_agent():
    with pytest.raises(ValidationError):
        DdnsConfig(
            enabled=True, provider="noip", hostname="all.ddnskey.com", token=TOKEN
        )
    with pytest.raises(ValidationError):
        DdnsConfig(provider="noip", user_agent="agent\r\nAuthorization: bad")


def test_unowned_interface_is_never_deleted_or_adopted(root_state, monkeypatch):
    monkeypatch.setattr(kernel.K, "run", Mock(return_value="existing interface"))
    with pytest.raises(ValueError):
        kernel.tunnel(plan())
    with pytest.raises(ValueError):
        kernel.tunnel(ServerPlan())
    assert not any("delete" in call.args for call in kernel.K.run.call_args_list)


async def test_reconcile_reports_an_off_server_as_idle(monkeypatch):
    call = AsyncMock(return_value={"inactive": True})
    monkeypatch.setattr(service, "call", call)

    assert await service.reconcile() is False
    call.assert_awaited_once_with("server_reconcile_state")


def test_idle_loop_backs_off_from_the_root_helper(monkeypatch):
    monkeypatch.setattr(
        service,
        "_get_system_value",
        lambda key, default: {"WIREGUARD_SERVER_RECONCILE_SECONDS": 5}.get(
            key, default
        ),
    )
    assert service._loop_delay(True) == 5
    assert service._loop_delay(False) == 60


async def test_a_change_wakes_the_idle_loop(monkeypatch):
    import asyncio

    calls = 0
    woken = asyncio.Event()

    async def reconcile():
        nonlocal calls
        calls += 1
        if calls == 2:
            woken.set()
        return False

    monkeypatch.setattr(service, "reconcile", reconcile)
    monkeypatch.setattr(service, "_loop_delay", lambda active: 3600)
    task = asyncio.create_task(service._server_loop())
    try:
        while calls < 1:
            await asyncio.sleep(0)
        service._wake.set()
        await asyncio.wait_for(woken.wait(), timeout=2)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    assert calls == 2
