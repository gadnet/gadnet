import socket
from ipaddress import IPv4Address, IPv6Address
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import psutil
import pytest
from starlette.requests import Request

from api.admin.routes import voice
from api.admin.voice import api_listener_status as status
from api.admin.voice import assistant_session, wan_input_status
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.dispatcher import ExecutionResult
from api.admin.voice.help_catalog import READ_EXAMPLES
from api.admin.voice.status_reads import read_status
from api.browser import listener
from api.network.tcp_observation import process_tcp_listeners


@pytest.mark.parametrize(
    "prompt",
    [
        "Na jakich adresach nasłuchuje API?",
        "Na jakich portach działa API?",
        "Czy API nasłuchuje na wszystkich adresach?",
        "What addresses is the API listening on?",
        "Which ports are the admin and household APIs listening on?",
    ],
)
def test_api_listener_question_is_distinct_from_the_allowlist(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_api_listener_status"


@pytest.mark.parametrize(
    "prompt",
    READ_EXAMPLES["get_admin_wan_listener_status"],
)
def test_admin_wan_listener_question_selects_its_own_read(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert command.operation == "get_admin_wan_listener_status"


@pytest.mark.parametrize(
    "prompt",
    [
        *READ_EXAMPLES["get_admin_wan_input_status"],
        "Czy zapora blokuje panel administratora z internetu?",
        "Does the firewall allow the admin panel from WAN?",
    ],
)
def test_admin_wan_input_question_is_distinct_from_the_listener(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert command.operation == "get_admin_wan_input_status"


@pytest.mark.parametrize(
    "prompt",
    [
        *READ_EXAMPLES["get_admin_wan_access_status"],
        "Czy wejdę do panelu z internetu?",
        "Czy mogę wejść do panelu administratora z internetu?",
        "Is the admin panel accessible from the WAN?",
    ],
)
def test_admin_wan_access_question_selects_both_sources(prompt):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert command.operation == "get_admin_wan_access_status"


@pytest.mark.parametrize(
    ("language", "followup", "wan_prompt"),
    [
        ("pl", "A z internetu?", "Jaki jest adres WAN?"),
        ("en", "What about from the internet?", "What is the WAN IP?"),
    ],
)
async def test_admin_wan_access_followup_rereads_only_within_the_active_context(
    monkeypatch, language, followup, wan_prompt
):
    user = SimpleNamespace(username="admin-wan-followup")
    identifier = uuid4()
    initial = READ_EXAMPLES["get_admin_wan_listener_status"][language == "en"]
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_feedback_enabled", lambda: False)
    monkeypatch.setattr("api.i18n.get_configured_language", lambda: language)
    monkeypatch.setattr(voice.voice_history, "record", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    reader = AsyncMock()

    async def read(operation, language, **kwargs):
        return ExecutionResult(
            action=operation,
            success=True,
            message=operation,
            speech_text=operation,
            details={"sequence": reader.await_count},
        )

    reader.side_effect = read
    monkeypatch.setattr(assistant_session, "read_status", reader)

    def request(proof):
        return Request(
            {
                "type": "http",
                "headers": [],
                "state": {
                    "verified_passkey_claims": {
                        "type": "access",
                        "sid": "admin-wan",
                        "username": user.username,
                        "auth_proof_id": proof,
                    },
                },
            }
        )

    async def ask(prompt, *, conversation=identifier, proof="first"):
        return await voice.plan_assistant_action(
            voice.AssistantRequest(prompt=prompt, conversation_id=conversation),
            request(proof),
            user,
        )

    assert (await ask(followup))["needs_clarification"]
    assert (await ask(initial))["success"]
    assert (await ask(followup, conversation=uuid4()))["needs_clarification"]
    assert (await ask(followup, proof="second"))["needs_clarification"]
    reader.assert_awaited_once()

    for sequence in (2, 3):
        result = await ask(followup)
        assert result["message"] == "get_admin_wan_access_status"
        assert result["details"]["results"][0]["data"] == {"sequence": sequence}
        assert not result.get("confirmation_token")

    assert (await ask(wan_prompt))["message"] == "get_wan_address"
    assert (await ask(followup))["message"] == "get_egress_ipv4"

    assert (await ask(initial))["success"]
    key = await voice.scoped_conversation_id(request("first"), user, identifier)
    assistant_session.conversation(user.username, key).admin_wan_seen_at -= 301
    assert (await ask(followup))["needs_clarification"]


@pytest.mark.parametrize("firewall_interface", ["wan0", "wan1", None])
async def test_admin_wan_access_retains_partial_evidence_and_rejects_mixed_wan(
    monkeypatch,
    firewall_interface,
):
    listener = AsyncMock(
        return_value=ExecutionResult(
            action="get_admin_wan_listener_status",
            message="Listener result",
            speech_text="Listener result",
            success=True,
            details={
                "wan_interface": "wan0",
                "admin_tcp_port": 8443,
                "families": {
                    "ipv4": {"state": "binding_observed"},
                    "ipv6": {"state": "no_binding"},
                },
            },
        )
    )
    firewall = AsyncMock(
        return_value=ExecutionResult(
            action="get_admin_wan_input_status",
            message="Firewall result",
            speech_text="Firewall result",
            success=firewall_interface is not None,
            details=(
                {
                    "wan_interface": firewall_interface,
                    "admin_tcp_port": 8443,
                    "input_tables": {"inet": {"default_policy": "drop"}},
                }
                if firewall_interface
                else {}
            ),
        )
    )
    monkeypatch.setattr(wan_input_status, "admin_wan_listener_snapshot", listener)
    monkeypatch.setattr(wan_input_status, "admin_wan_input_snapshot", firewall)
    request = Request({"type": "http", "server": ("127.0.0.1", 8443)})
    result = await read_status("get_admin_wan_access_status", "en", request=request)
    listener.assert_awaited_once_with("en", request, include_scope_note=False)
    firewall.assert_awaited_once_with("en", request, include_scope_note=False)
    assert result.details["external_reachability_verified"] is False
    if firewall_interface == "wan1":
        assert not result.success
        assert result.details == {"external_reachability_verified": False}
    else:
        assert result.success
        assert "connection from outside your network" in result.message
        assert (
            "Listener result" in result.message and "Firewall result" in result.message
        )
        assert result.details["listener"]["wan_interface"] == "wan0"
        assert bool(result.details["firewall"]) == (firewall_interface is not None)
        assert result.speech_text.startswith(
            "Test from outside your network. WAN listener on IPv4."
        )
        assert ("defaults to deny" in result.speech_text) == (
            firewall_interface == "wan0"
        )
        assert "IPv6" not in result.speech_text


async def test_admin_wan_nft_input_observes_only_explicit_selectors(monkeypatch):
    family = {"family": "inet", "table": "gadnet"}

    def rule(chain, verdict, *, interface="wan0", op="==", port=18443):
        return {
            "rule": {
                **family,
                "chain": chain,
                "expr": [
                    {
                        "match": {
                            "left": {"meta": {"key": "iifname"}},
                            "op": op,
                            "right": interface,
                        }
                    },
                    {
                        "match": {
                            "left": {"payload": {"protocol": "tcp", "field": "dport"}},
                            "op": "in",
                            "right": port,
                        }
                    },
                    {verdict: None},
                ],
            }
        }

    table = {
        "nftables": [
            {
                "chain": {
                    **family,
                    "name": "input",
                    "hook": "input",
                    "type": "filter",
                    "policy": "drop",
                }
            },
            {
                "rule": {
                    **family,
                    "chain": "input",
                    "expr": [{"jump": {"target": "owner"}}],
                }
            },
            rule("owner", "accept", port={"range": [18440, 18445]}),
            rule("input", "reject", interface={"set": ["wan0", "lan0"]}),
            rule("input", "accept", interface="lan0"),
            rule("input", "accept", op="!="),
            rule("input", "drop", port=8443),
            rule("orphan", "accept"),
        ]
    }
    read = AsyncMock(return_value=table)
    monkeypatch.setattr(wan_input_status.nft_state, "_cache", None)
    monkeypatch.setattr(wan_input_status.nft_state, "_inflight", None)
    monkeypatch.setattr(wan_input_status, "recorded_backend", lambda: "nftables")
    monkeypatch.setattr(
        wan_input_status, "resolve_wan_interface_optional", lambda: "wan0"
    )
    monkeypatch.setattr(wan_input_status.nft, "list_table", read)
    request = Request({"type": "http", "server": ("127.0.0.1", 18443)})
    result = await read_status("get_admin_wan_input_status", "en", request=request)
    read.assert_awaited_once_with(terse=True)
    assert result.success
    assert 0 <= result.details.pop("observation_age_ms") < 2000
    assert result.details == {
        "wan_interface": "wan0",
        "admin_tcp_port": 18443,
        "firewall_backend": "nftables",
        "input_tables": {
            "inet": {
                "default_policy": "drop",
                "explicit_accept_rules": 1,
                "explicit_deny_rules": 1,
            }
        },
        "external_reachability_verified": False,
    }
    assert "upstream path" in result.message


async def test_admin_wan_reuses_recent_nft_view_until_write_or_expiration(monkeypatch):
    clock = Mock(return_value=1000.0)
    generation = Mock(return_value=0)
    state = wan_input_status.nft_state
    monkeypatch.setattr(state, "_cache", None)
    monkeypatch.setattr(state, "_inflight", None)
    monkeypatch.setattr(state, "time", SimpleNamespace(monotonic=clock))
    monkeypatch.setattr(wan_input_status, "time", SimpleNamespace(monotonic=clock))
    monkeypatch.setattr(wan_input_status.nft, "write_generation", generation)
    monkeypatch.setattr(wan_input_status, "recorded_backend", lambda: "nftables")
    monkeypatch.setattr(
        wan_input_status, "resolve_wan_interface_optional", lambda: "wan0"
    )
    chain = {
        "family": "inet",
        "table": "gadnet",
        "name": "input",
        "hook": "input",
        "type": "filter",
        "policy": "drop",
    }
    read = AsyncMock(return_value={"nftables": [{"chain": chain}]})
    monkeypatch.setattr(wan_input_status.nft, "list_table", read)
    await state.read_table(max_age=0)

    async def verify_policy(policy, age_ms, calls):
        answer = await read_status("get_admin_wan_input_status", "en")
        assert answer.success
        assert answer.details["input_tables"]["inet"]["default_policy"] == policy
        assert answer.details["observation_age_ms"] == age_ms
        assert read.await_count == calls

    clock.return_value += 1
    await verify_policy("drop", 1000, 1)

    generation.return_value += 1
    chain["policy"] = "accept"
    await verify_policy("accept", 0, 2)

    clock.return_value += 2
    chain["policy"] = "drop"
    await verify_policy("drop", 0, 3)

    generation.side_effect = [1, 1, 2]
    answer = await read_status("get_admin_wan_input_status", "en")
    assert not answer.success and answer.details == {}


@pytest.mark.parametrize(
    ("addresses", "v4_state", "v6_state"),
    [
        ({"127.0.0.1", "::1"}, "no_binding", "no_binding"),
        ({"0.0.0.0"}, "binding_observed", "no_binding"),
        ({"::"}, "dual_stack_unconfirmed", "binding_observed"),
        ({"::ffff:192.0.2.9"}, "binding_observed", "no_binding"),
        ({"2001:db8:1::9"}, "no_binding", "binding_observed"),
    ],
)
async def test_admin_wan_binding_evidence_keeps_families_separate(
    monkeypatch, addresses, v4_state, v6_state
):
    monkeypatch.setattr(status, "resolve_wan_interface_optional", lambda: "wan0")
    monkeypatch.setattr(
        status, "_read_local_wan_ipv4s", lambda: ("wan0", (IPv4Address("192.0.2.9"),))
    )
    monkeypatch.setattr(
        status,
        "_read_local_wan_ipv6s",
        AsyncMock(return_value=("wan0", [IPv6Address("2001:db8:1::9")])),
    )
    monkeypatch.setattr(
        status,
        "process_tcp_listeners",
        lambda: {18080: addresses, 18445: {"0.0.0.0", "::"}},
    )
    request = Request({"type": "http", "server": ("127.0.0.1", 18080)})
    result = await read_status("get_admin_wan_listener_status", "en", request=request)
    assert result.success
    assert result.details["admin_tcp_port"] == 18080
    assert result.details["external_reachability_verified"] is False
    assert result.details["families"]["ipv4"]["state"] == v4_state
    assert result.details["families"]["ipv6"]["state"] == v6_state
    assert "18445" not in result.model_dump_json()


async def test_admin_wan_binding_reports_unavailable_family_and_refuses_a_mixed_sample(
    monkeypatch,
):
    resolve = Mock(return_value="wan0")
    monkeypatch.setattr(status, "resolve_wan_interface_optional", resolve)
    monkeypatch.setattr(status, "_read_local_wan_ipv4s", lambda: ("wan0", ()))
    v6 = AsyncMock(side_effect=OSError("read unavailable"))
    monkeypatch.setattr(status, "_read_local_wan_ipv6s", v6)
    monkeypatch.setattr(
        status, "process_tcp_listeners", lambda: {status.MAIN_HTTPS_PORT: {"0.0.0.0"}}
    )
    result = await read_status("get_admin_wan_listener_status", "pl")
    assert result.success
    assert result.details["families"]["ipv4"]["state"] == "no_wan_address"
    assert result.details["families"]["ipv6"]["state"] == "unavailable"

    resolve.side_effect = ["wan0", "wan1"]
    result = await read_status("get_admin_wan_listener_status", "pl")
    assert not result.success and result.details == {}


def test_process_observation_includes_listening_tcp_but_excludes_bound_only():
    with socket.socket() as listening, socket.socket() as bound:
        listening.bind(("127.0.0.1", 0))
        listening.listen()
        bound.bind(("127.0.0.1", 0))
        observed = process_tcp_listeners(psutil.Process())
        assert observed[listening.getsockname()[1]] == {"127.0.0.1"}
        assert bound.getsockname()[1] not in observed


@pytest.mark.asyncio
async def test_listener_status_uses_current_request_and_household_runtime_ports(
    monkeypatch,
):
    endpoints = {
        18080: {"0.0.0.0", "127.0.0.1"},
        18445: {"::"},
        19999: {"192.0.2.9"},
    }
    monkeypatch.setattr(status, "process_tcp_listeners", lambda: endpoints)
    monkeypatch.setattr(status, "browser_api_port", lambda: 8445)
    monkeypatch.setattr(status, "running_browser_api_port", lambda: 18445)
    monkeypatch.setattr(
        status,
        "get_config",
        lambda: SimpleNamespace(network=SimpleNamespace(API_HOST="192.0.2.1")),
    )
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    request = Request({"type": "http", "server": ("127.0.0.1", 18080)})

    result = await assistant_session.plan(
        None,
        "Na jakich adresach nasłuchuje API?",
        "api-listeners",
        request,
        SimpleNamespace(username="admin"),
        "pl",
    )
    assert result["success"]
    details = result["details"]["results"][0]["data"]
    assert details["configured_host"] == "192.0.2.1"
    assert details["admin"] == {
        "configured_port": status.MAIN_HTTPS_PORT,
        "listening_port": 18080,
        "addresses": ["0.0.0.0", "127.0.0.1"],
        "wildcard_families": [4],
    }
    assert details["household"] == {
        "configured_port": 8445,
        "listening_port": 18445,
        "addresses": ["::"],
        "wildcard_families": [6],
    }
    assert "19999" not in str(result) and "192.0.2.9" not in str(result)


@pytest.mark.asyncio
async def test_socket_on_household_configured_port_is_not_attributed_to_stopped_server(
    monkeypatch,
):
    monkeypatch.setattr(status, "process_tcp_listeners", lambda: {8445: {"127.0.0.1"}})
    monkeypatch.setattr(status, "browser_api_port", lambda: 8445)
    monkeypatch.setattr(status, "running_browser_api_port", lambda: None)
    snapshot = await status.api_listener_snapshot("en")
    assert snapshot.success
    assert snapshot.details["household"] == {
        "configured_port": 8445,
        "listening_port": None,
        "addresses": [],
        "wildcard_families": [],
    }


@pytest.mark.asyncio
async def test_unavailable_kernel_read_does_not_report_closed_ports(monkeypatch):
    def fail():
        raise psutil.AccessDenied()

    monkeypatch.setattr(status, "process_tcp_listeners", fail)
    snapshot = await status.api_listener_snapshot("en")
    assert not snapshot.success and not snapshot.details
    assert "unavailable" in snapshot.message


@pytest.mark.parametrize(
    ("started", "finished", "port"),
    [(True, False, 18445), (False, False, None), (True, True, None)],
)
def test_household_runtime_port_requires_listening_server(
    monkeypatch, started, finished, port
):
    monkeypatch.setattr(
        listener,
        "_server",
        SimpleNamespace(started=started, config=SimpleNamespace(port=18445)),
    )
    monkeypatch.setattr(listener, "_task", SimpleNamespace(done=lambda: finished))
    assert listener.running_browser_api_port() == port
