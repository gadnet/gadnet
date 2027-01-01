import base64
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest

from api.admin.voice import assistant_session, remote_status
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.help_catalog import READ_EXAMPLES
from api.admin.voice.intent import simple_read_request
from api.admin.voice.remote_status import (
    browser_relay_snapshot,
    ddns_snapshot,
    wireguard_snapshot,
)
from api.admin.voice.status_reads import read_status
from api.browser import remote_config, remote_connector
from api.network.remote_access import ddns, forwarding_observation, kernel
from api.network.remote_access import service as remote_service
from api.network.remote_access.models import ServerPlan
from api.network.wireguard import kernel as client_kernel
from api.network.wireguard import service


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("outcome", "age", "older"),
    [
        ("unconfigured", 15, False),
        ("rolled_back", 185, True),
        ("failed", 31, False),
        ("pending", -3, None),
        (None, 0, None),
    ],
)
async def test_scheduled_wireguard_read_uses_only_the_record(
    tmp_path, monkeypatch, outcome, age, older
):
    status = tmp_path / "status"
    monkeypatch.setattr(remote_status, "_WIREGUARD_MAINTENANCE_PATH", status)
    call = AsyncMock(side_effect=AssertionError("maintenance status must only read"))
    monkeypatch.setattr(service, "call", call)
    if outcome is not None:
        status.write_text(f"1 {int(time.time()) - age} {outcome}\n", encoding="ascii")
    operation = "get_wireguard_maintenance_status"
    for language, example in zip(("pl", "en"), READ_EXAMPLES[operation], strict=True):
        request = simple_read_request(example)
        assert request is not None and request.operation == operation
        result = await read_status(request.operation, language)
        assert result.success is (older is not None)
        if older is not None:
            assert result.details["outcome"] == outcome
            assert result.details["older_than_expected"] is older
    call.assert_not_awaited()


@pytest.mark.asyncio
async def test_ddns_reports_record_age_without_private_config(monkeypatch):
    load = AsyncMock(
        return_value={
            "config": {"enabled": True, "hostname": "private-host"},
            "status": {
                "state": "updated",
                "updated_at": int(time.time()) - 90,
                "address": "private-address",
            },
        }
    )
    monkeypatch.setattr(ddns, "status", load)
    publish = AsyncMock()
    monkeypatch.setattr(ddns, "update", publish)

    snapshot = await ddns_snapshot("en")

    assert snapshot.details["last_result"] == "updated"
    assert snapshot.details["last_result_age_seconds"] >= 90
    assert "private-" not in snapshot.model_dump_json()
    publish.assert_not_awaited()


@pytest.mark.asyncio
async def test_server_observation_never_reverts_an_expired_pending_change(monkeypatch):
    rollback = AsyncMock()
    monkeypatch.setattr(kernel, "rollback", rollback)
    monkeypatch.setattr(
        kernel, "read", Mock(return_value={"deadline": 1, "nonce": "hidden"})
    )
    monkeypatch.setattr(
        kernel,
        "load",
        Mock(return_value=SimpleNamespace(settings=SimpleNamespace(enabled=True))),
    )
    monkeypatch.setattr(kernel, "public_key", lambda: "key")
    monkeypatch.setattr(kernel, "_operational", lambda _: True)

    result = await kernel.execute("server_observe", {})

    assert result == {"enabled": True, "operational": True, "pending": True}
    rollback.assert_not_awaited()


@pytest.fixture
def vpn_plan():
    return ServerPlan.model_validate(
        {
            "settings": {
                "enabled": True,
                "endpoint": "vpn.example",
                "address": "10.8.0.1/24",
            },
            "peers": [
                {
                    "id": "45633ae7-c748-4e98-b917-31cb2ebc84cd",
                    "name": "Telefon Michała",
                    "address": "10.8.0.2",
                    "public_key": base64.b64encode(b"a" * 32).decode(),
                    "grants": [
                        {
                            "device_mac": "02:00:00:00:00:01",
                            "port": port,
                            "zone_id": "home",
                            "assignment_id": assignment,
                            "assigned_at": "2026-01-02T03:04:05Z",
                        }
                        for port, assignment in [(443, "current"), (8443, "old")]
                    ],
                }
            ],
        }
    )


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Do czego ma dostęp klient VPN Telefon Michała?", "Telefon Michała"),
        ("Jakie uslugi ma klient WireGuard Telefon Michała?", "Telefon Michała"),
        ('What services can VPN client "Telefon Michała" access?', "Telefon Michała"),
        ("What can VPN client Office Access access?", "Office Access"),
        ("Ilu mam klientów VPN?", None),
        ("Check WireGuard client access", None),
        ("Sprawdź reguły przekazywania WireGuard", None),
        ("Show WireGuard forwarding rules", None),
        (
            "Sprawdź reguły zapory WireGuard dla klienta Telefon Michała",
            "Telefon Michała",
        ),
        ('Check WireGuard firewall rules for client "Office Access"', "Office Access"),
    ],
)
def test_vpn_client_access_intent(prompt, target):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_vpn_client_access"
    assert command.target == target


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Czy klient VPN Telefon Michała jest połączony?", "Telefon Michała"),
        (
            "Kiedy ostatnio połączył się klient WireGuard Telefon Michała?",
            "Telefon Michała",
        ),
        ('Is VPN client "Telefon Michała" connected?', "Telefon Michała"),
        ("When did WireGuard client Phone last connect?", "Phone"),
        ("Show last WireGuard handshake for Phone", "Phone"),
        ("Ilu klientów VPN jest połączonych?", None),
        ("How many VPN clients are connected?", None),
    ],
)
def test_vpn_handshake_intent(prompt, target):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_vpn_handshake_status"
    assert command.target == target


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("offset", "state", "age"),
    [
        (5, "recent", 5),
        (180, "older", 180),
        (None, "never", None),
        (-1, "unavailable", None),
    ],
)
async def test_live_vpn_handshakes_are_read_only(
    monkeypatch, vpn_plan, offset, state, age
):
    peer = vpn_plan.peers[0]
    timestamp = 10_000 - offset if offset is not None else 0
    run = Mock(return_value=f"{peer.public_key}\t{timestamp}\nunconfigured-key\t9999\n")
    rollback = AsyncMock()
    monkeypatch.setattr(kernel, "load", lambda: vpn_plan)
    monkeypatch.setattr(kernel, "public_key", lambda: "server-key")
    monkeypatch.setattr(kernel, "_operational", lambda _: True)
    monkeypatch.setattr(kernel.K, "run", run)
    monkeypatch.setattr(kernel.time, "time", lambda: 10_000)
    monkeypatch.setattr(kernel, "read", Mock(return_value={"deadline": 1}))
    monkeypatch.setattr(kernel, "rollback", rollback)
    op = "server_read_handshakes"

    named = await kernel.execute(op, {"target": "telefon michała"})
    assert named == {
        "client": peer.name,
        "state": state,
        "last_handshake_age_seconds": age,
    }
    run.assert_called_once_with(
        "wg", "show", kernel.INTERFACE, "latest-handshakes", check=True
    )
    assert await kernel.execute(op, {}) == {
        "state": "observed",
        "client_count": 1,
        "counts": {state: 1},
    }

    run.return_value = ""
    assert (await kernel.execute(op, {"target": peer.name}))["state"] == "not_loaded"
    assert await kernel.execute(op, {"target": "unknown"}) == {
        "state": "unknown_client"
    }
    rollback.assert_not_awaited()


@pytest.mark.asyncio
async def test_vpn_handshake_missing_and_disabled_are_distinct(monkeypatch, vpn_plan):
    monkeypatch.setattr(kernel, "load", lambda: vpn_plan)
    monkeypatch.setattr(kernel, "public_key", lambda: "server-key")
    run = Mock()
    monkeypatch.setattr(kernel.K, "run", run)
    monkeypatch.setattr(kernel, "_operational", lambda _: False)
    assert kernel.observe_handshakes(None) == {"state": "unavailable"}
    vpn_plan.settings.enabled = False
    assert kernel.observe_handshakes(None) == {"state": "disabled"}
    run.assert_not_called()


@pytest.mark.asyncio
async def test_voice_handshake_read_passes_target_and_reports_live_age(monkeypatch):
    load = AsyncMock(
        return_value={
            "client": "Phone",
            "state": "recent",
            "last_handshake_age_seconds": 5,
        }
    )
    monkeypatch.setattr(remote_service, "call", load)
    operation = "get_vpn_handshake_status"
    answer = await read_status(operation, "en", target="Phone")
    load.assert_awaited_once_with(
        "server_read_handshakes", {"target": "Phone"}, timeout=2.0
    )
    assert answer.success and answer.details["last_handshake_age_seconds"] == 5
    assert "5 s ago" in answer.message and "connected" not in answer.message

    load.side_effect = RuntimeError("private-error")
    unavailable = await read_status(operation, "pl")
    assert not unavailable.success and "niedostępny" in unavailable.message
    assert "private-error" not in unavailable.model_dump_json()


@pytest.mark.asyncio
async def test_read_vpn_plan_keeps_expired_pending_change_read_only(
    monkeypatch, tmp_path, vpn_plan
):
    rollback = AsyncMock()
    monkeypatch.setattr(kernel.K, "STATE", tmp_path)
    kernel.write(kernel.STATE_NAME, vpn_plan.model_dump())
    kernel.write(kernel.PENDING_NAME, {"deadline": 1})
    monkeypatch.setattr(kernel, "rollback", rollback)
    assert await kernel.execute("server_read_plan", {}) == {
        "plan": vpn_plan.model_dump(),
        "pending": True,
    }
    rollback.assert_not_awaited()
    assert kernel.read(kernel.PENDING_NAME, None) == {"deadline": 1}


@pytest.mark.asyncio
async def test_vpn_client_access_reads_current_admission(monkeypatch, vpn_plan):
    row = {
        "device_mac": "02:00:00:00:00:01",
        "zone_id": "home",
        "assignment_id": "current",
        "assigned_at": "2026-01-02T03:04:05Z",
        "current_ip": "192.168.10.3",
        "label": "Serwer zdjęć",
    }
    load = AsyncMock(return_value={"plan": vpn_plan.model_dump(), "pending": True})
    live = AsyncMock(
        return_value=SimpleNamespace(
            candidates=[row],
            leases={row["device_mac"]: row["current_ip"]},
            router_addresses=set(),
        )
    )
    monkeypatch.setattr(remote_service, "call", load)
    monkeypatch.setattr(remote_service, "snapshot", live)
    rules = AsyncMock(
        return_value=forwarding_observation.ForwardingObservation(
            "nftables",
            True,
            frozenset({(vpn_plan.peers[0].address, row["current_ip"], "tcp", 443)}),
        )
    )
    monkeypatch.setattr(forwarding_observation, "installed_forwarding", rules)

    named = await read_status("get_vpn_client_access", "pl", target="telefon michała")
    assert named.success
    assert named.details["services"] == [
        {
            "device": row["label"],
            "protocol": "tcp",
            "port": 443,
            "state": "eligible",
            "forwarding_rules": "installed",
        },
        {"device": row["label"], "protocol": "tcp", "port": 8443, "state": "suspended"},
    ]
    assert named.details["pending_change"]
    assert "w toku" in named.message and "osiągalność" in named.message.lower()
    for private in (row["device_mac"], row["current_ip"], vpn_plan.peers[0].public_key):
        assert private not in named.model_dump_json()
    load.assert_awaited_once_with("server_read_plan", timeout=1.5)
    live.assert_awaited_once_with(fresh=True)
    assert named.details["forwarding_rule_counts"] == {"installed": 1}
    rules.assert_awaited_once()

    rules.return_value = forwarding_observation.ForwardingObservation(
        "nftables", False, frozenset()
    )
    aggregate = await read_status("get_vpn_client_access", "en")
    assert aggregate.details["forwarding_dispatch"] is False
    assert aggregate.details["forwarding_rule_counts"] == {"missing": 1}

    rules.return_value = None
    unavailable = await read_status(
        "get_vpn_client_access", "en", target="Telefon Michała"
    )
    assert unavailable.details["forwarding_rule_counts"] == {"unverified": 1}

    live.side_effect = LookupError("private storage exception")
    aggregate = await read_status("get_vpn_client_access", "en")
    assert aggregate.details["client_count"] == 1
    assert aggregate.details["grant_counts"] == {"unverified": 2}


@pytest.mark.asyncio
async def test_disabled_vpn_and_duplicate_names(monkeypatch, vpn_plan):
    vpn_plan.settings.enabled = False
    first = vpn_plan.peers[0]
    duplicate = first.model_copy(
        update={
            "id": "45633ae7-c748-4e98-b917-31cb2ebc84ce",
            "address": "10.8.0.3",
            "public_key": base64.b64encode(b"b" * 32).decode(),
        }
    )
    vpn_plan.peers.append(duplicate)
    monkeypatch.setattr(
        remote_service, "call", AsyncMock(return_value={"plan": vpn_plan.model_dump()})
    )
    live = AsyncMock()
    monkeypatch.setattr(remote_service, "snapshot", live)

    ambiguous = await read_status("get_vpn_client_access", "en", target=first.name)
    assert not ambiguous.success and "share that name" in ambiguous.message
    unknown = await read_status("get_vpn_client_access", "en", target="Other")
    assert not unknown.success and "No VPN client" in unknown.message
    aggregate = await read_status("get_vpn_client_access", "en")
    assert aggregate.details["grant_counts"] == {"server_disabled": 4}
    live.assert_not_awaited()


@pytest.mark.asyncio
async def test_wireguard_partial_status_keeps_failed_read_unknown(monkeypatch):
    call = AsyncMock(return_value={"client": {"state": "waiting_for_handshake"}})
    monkeypatch.setattr(service, "call", call)

    snapshot = await wireguard_snapshot("en")

    assert snapshot.details == {
        "client": {"state": "waiting_for_handshake", "handshake_state": "unavailable"}
    }
    assert "server status is unavailable" in snapshot.message
    call.assert_awaited_once_with("observe_tunnels", timeout=3.0)


@pytest.mark.parametrize(
    ("language", "question"),
    [
        ("pl", "Kiedy było ostatnie uzgodnienie tunelu wychodzącego WireGuard?"),
        ("en", "When did the outbound WireGuard tunnel last handshake?"),
        ("en", "Show the last WireGuard client handshake"),
        ("pl", "Czy działa wychodzący VPN?"),
        ("en", "Is the WireGuard client up?"),
    ],
)
async def test_named_outbound_wireguard_question_uses_only_client_status(
    monkeypatch, language, question
):
    call = AsyncMock(
        return_value={
            "state": "waiting_for_handshake",
            "handshake_state": "older",
            "last_handshake_age_seconds": 240,
            "endpoint": "private",
        }
    )
    monkeypatch.setattr(service, "call", call)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    command = quick_plan_request(question, "admin")
    assert (command.operation, command.target) == ("get_wireguard_status", "outbound")
    identifier = uuid4()
    user = SimpleNamespace(username="admin")
    answer = await assistant_session.plan(
        None, question, identifier, None, user, language
    )
    assert answer["success"] and answer["details"]["results"][0]["data"] == {
        "client": {
            "state": "waiting_for_handshake",
            "handshake_state": "older",
            "last_handshake_age_seconds": 240,
        }
    }
    assert "240" in answer["message"] and "private" not in str(answer)
    call.assert_awaited_once_with("observe_client", timeout=3.0)
    location = "Gdzie to ustawić?" if language == "pl" else "Where is that setting?"
    followup = assistant_session.informational_reply(
        location, user.username, identifier, language
    )
    assert (
        followup["details"]["navigation"]["path"] == "/admin/internet-access#wireguard"
    )


@pytest.mark.parametrize(
    ("language", "inbound", "outbound", "overview", "location", "label"),
    [
        (
            "pl",
            "Czy działa serwer WireGuard?",
            "Czy działa wychodzący VPN?",
            "Status WireGuard",
            "Gdzie to ustawić?",
            "Serwer WireGuard",
        ),
        (
            "en",
            "Is the WireGuard server up?",
            "Is the outgoing VPN up?",
            "WireGuard status",
            "Where is that setting?",
            "WireGuard server",
        ),
    ],
)
@pytest.mark.parametrize("missing", [None, "server", "client"])
async def test_wireguard_roles_share_a_read_and_keep_the_requested_order(
    monkeypatch, language, inbound, outbound, overview, location, label, missing
):
    server = {"enabled": False, "operational": False, "pending": False}
    client = {"state": "disabled"}
    server_call = AsyncMock(return_value=server)
    complete = {"server": server, "client": client}
    partial = {role: row for role, row in complete.items() if role != missing}
    client_call = AsyncMock(side_effect=[partial, complete, complete])
    monkeypatch.setattr(remote_service, "call", server_call)
    monkeypatch.setattr(service, "call", client_call)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    identifier = uuid4()
    user = SimpleNamespace(username="admin")

    async def ask(prompt):
        return await assistant_session.plan(
            None, prompt, identifier, None, user, language
        )

    assert quick_plan_request(inbound, user.username).target == "inbound"
    answer = await ask(f"{inbound.rstrip('?')}; {outbound}")
    assert answer["success"]
    first, second = answer["details"]["results"]
    for role, result in zip(("server", "client"), (first, second), strict=True):
        assert result["success"] is (role != missing)
        assert set(result["data"]) == ({role} if role != missing else set())
    server_call.assert_not_awaited()
    client_call.assert_awaited_once_with("observe_tunnels", timeout=3.0)
    choice = await ask(location)
    assert choice["needs_clarification"] and label in choice["message"]
    assert (await ask(label))["details"]["navigation"][
        "path"
    ] == "/admin/remote-network#rn-server-section"

    answer = await ask(f"{outbound.rstrip('?')}; {inbound}")
    assert [set(row["data"]) for row in answer["details"]["results"]] == [
        {"client"},
        {"server"},
    ]
    answer = await ask(overview)
    assert set(answer["details"]["results"][0]["data"]) == {"server", "client"}
    assert (await ask(location))["needs_clarification"]


@pytest.mark.asyncio
@pytest.mark.parametrize("unavailable", [None, "client", "server"])
async def test_combined_wireguard_observation_is_read_only_and_minimal(
    monkeypatch, unavailable
):
    rollback = AsyncMock()
    monkeypatch.setattr(kernel, "rollback", rollback)
    server = {"enabled": True, "operational": True, "pending": True}
    server_read = Mock(return_value=server)
    loaded = Mock()
    client_read = Mock(
        return_value={
            "status": {
                "state": "connected",
                "handshake_state": "recent",
                "last_handshake_age_seconds": 37,
                "peer_details": "private",
            },
            "config": {"endpoint": "private"},
        }
    )
    if unavailable == "server":
        server_read.side_effect = ValueError("private")
    elif unavailable == "client":
        loaded.side_effect = OSError("private")
    monkeypatch.setattr(kernel, "observe", server_read)
    monkeypatch.setattr(client_kernel, "load", loaded)
    monkeypatch.setattr(client_kernel, "public", client_read)

    snapshot = await client_kernel.execute("observe_tunnels", {})

    expected = {
        "server": server,
        "client": {
            "state": "connected",
            "handshake_state": "recent",
            "last_handshake_age_seconds": 37,
        },
    }
    if unavailable is not None:
        del expected[unavailable]
    assert snapshot == expected
    with pytest.raises(ValueError, match="accepts no parameters"):
        await client_kernel.execute("observe_tunnels", {"target": "client"})
    server_read.assert_called_once_with()
    loaded.assert_called_once_with()
    rollback.assert_not_awaited()


async def test_outbound_observation_skips_the_inbound_server(monkeypatch):
    server = Mock(side_effect=RuntimeError("Inbound status unavailable"))
    monkeypatch.setattr(kernel, "observe", server)
    monkeypatch.setattr(client_kernel, "load", Mock())
    monkeypatch.setattr(
        client_kernel,
        "public",
        Mock(
            return_value={
                "status": {
                    "state": "waiting_for_handshake",
                    "handshake_state": "never",
                    "last_handshake_age_seconds": None,
                },
                "config": {"endpoint": "private"},
            }
        ),
    )
    observation = await client_kernel.execute("observe_client", {})
    assert observation == {
        "state": "waiting_for_handshake",
        "handshake_state": "never",
        "last_handshake_age_seconds": None,
    }
    with pytest.raises(ValueError, match="accepts no parameters"):
        await client_kernel.execute("observe_client", {"target": "other"})
    server.assert_not_called()


@pytest.mark.asyncio
async def test_relay_enabled_does_not_imply_connected(monkeypatch):
    monkeypatch.setattr(
        remote_config,
        "get_settings",
        AsyncMock(return_value=SimpleNamespace(requested_enabled=True)),
    )
    monkeypatch.setattr(remote_connector, "STATE", {"connected": False})

    snapshot = await browser_relay_snapshot("pl")

    assert snapshot.details == {"enabled": True, "connected": False}
