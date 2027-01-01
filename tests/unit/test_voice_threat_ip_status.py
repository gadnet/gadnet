import asyncio
from ipaddress import ip_address, ip_network
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.voice.intent import quick_read_request
from api.admin.voice.status_reads import read_status
from api.network import threat_ip
from api.network.netfilter import backend, names, nft


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Która lista zagrożeń zawiera IP 203.0.113.27?", "203.0.113.27"),
        ("Z której listy pochodzi adres 2001:DB8::27?", "2001:db8::27"),
        ("Which threat feed lists 2001:0DB8::27?", "2001:db8::27"),
        ("Which feed contains the IP address 203.0.113.27?", "203.0.113.27"),
        ("Which threat feed lists 300.0.113.27?", None),
        ("Which threat feed lists 2001:db8::27%eth0?", None),
        ("Która lista zagrożeń zawiera IP 203.0.113.0/24?", None),
    ],
)
def test_threat_feed_source_intents(prompt, target):
    command = quick_read_request(prompt, "admin")
    if target is None:
        assert command is None
    else:
        assert command is not None
        assert (command.operation, command.target) == ("get_threat_ip_sources", target)


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Czy router blokował połączenia do 203.0.113.27?", "203.0.113.27"),
        ("Did the firewall drop traffic to 2001:0DB8::27?", "2001:db8::27"),
        ("Did the router block connections to 203.0.113.0/24?", None),
        ("Did the router block traffic to 300.0.113.27?", None),
    ],
)
def test_threat_history_intents(prompt, target):
    command = quick_read_request(prompt, "admin")
    if target is None:
        assert command is None
    else:
        assert command is not None
        assert (command.operation, command.target) == ("get_threat_ip_history", target)


@pytest.mark.parametrize(
    ("prompt", "expected"),
    [
        (
            "Czy router blokował połączenia z Laptop do 203.0.113.27 TCP 443?",
            ("203.0.113.27", "tcp", 443),
        ),
        (
            'Did the firewall drop traffic from device "Laptop" to 2001:0DB8::27 on port UDP 53?',
            ("2001:db8::27", "udp", 53),
        ),
        (
            "Did the router block connections from Laptop to 2001:db8::27 TCP 65536?",
            None,
        ),
        (
            "Did the router block connections from Laptop to 2001:db8::27/64 TCP 443?",
            None,
        ),
    ],
)
def test_threat_connection_history_intents(prompt, expected):
    command = quick_read_request(prompt, "admin")
    if expected is None:
        assert command is None
    else:
        assert command is not None
        assert command.operation == "get_threat_connection_history"
        assert command.target == "Laptop"
        assert (command.peer, command.protocol, command.port) == expected


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy router blokował połączenia z Laptop z adresu 192.0.2.10 port źródłowy 50000 do 203.0.113.27 TCP 443?",
        "Did the router block connections from Laptop at 192.0.2.10 source port 50000 to 203.0.113.27 TCP 443?",
    ],
)
def test_connection_history_with_explicit_source(prompt):
    command = quick_read_request(prompt, "admin")
    assert command is not None
    assert command.operation == "get_threat_connection_history"
    assert (command.target, command.source_ip, command.source_port) == (
        "Laptop",
        "192.0.2.10",
        50000,
    )


async def test_named_connection_history_requires_all_recorded_fields(monkeypatch):
    from api.admin.voice import assistant_session, operations_status
    from api.admin.voice.assistant_context import Inventory

    mac = "02:00:00:00:00:01"
    inventory = Inventory(
        devices=[{"id": "test-laptop", "name": "Laptop", "mac": mac, "zone": "guest"}]
    )

    def row(sequence, **updates):
        return (
            f"security_event:{sequence}",
            sequence * 10**9,
            {
                "event_type": "threat_ip_hit",
                "event_id": str(sequence),
                "details": {
                    "destination_ip": "2001:0DB8::27",
                    "protocol": "TCP",
                    "destination_port": "443",
                    "device_mac": mac,
                    "source_ip": "private",
                    "drops_logged": 12,
                    **updates,
                },
            },
        )

    records = [
        row(15, device_mac=None),
        row(14, device_mac="02:00:00:00:00:02"),
        row(13, destination_port=53),
        row(12, protocol="UDP"),
        row(11, destination_ip="2001:db8::99"),
        row(10),
    ]
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    monkeypatch.setattr(assistant_session, "complete_read_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(
        operations_status,
        "_indexed_audit_records",
        AsyncMock(return_value=(True, records)),
    )
    user = SimpleNamespace(username="admin")
    prompt = "Did the router block connections from Laptop to 2001:db8::27 TCP 443?"
    session = uuid4()
    result = await assistant_session.plan(None, prompt, session, None, user, "en")
    assert result["success"]
    details = result["details"]["results"][0]["data"]
    assert details["latest_recorded_block_at"] == "1970-01-01T00:00:10+00:00"
    assert details["drops_in_latest_record"] is None
    assert "private" not in str(result) and mac not in str(result)

    followup = "Z której listy pochodzi ten adres?"
    assert (
        assistant_session.direct_request(followup, user.username, session).target
        == "2001:db8::27"
    )
    assert assistant_session.direct_request(followup, "other-admin", session) is None
    assert assistant_session.direct_request(followup, user.username, uuid4()) is None

    matching = row(9, source_ip="2001:0db8:1::10", source_port="50000")
    records.extend(
        [
            row(9.8, source_ip="2001:db8:1::10", source_port="50001"),
            row(9.6, source_ip="2001:db8:1::11", source_port="50000"),
            row(9.5, source_ip="2001:db8:1::10"),
            matching,
        ]
    )
    flow_prompt = (
        "Did the router block connections from Laptop at 2001:db8:1::10 "
        "source port 50000 to 2001:db8::27 TCP 443?"
    )
    exact = await assistant_session.plan(None, flow_prompt, session, None, user, "en")
    assert exact["success"]
    assert (
        exact["details"]["results"][0]["data"]["latest_recorded_block_at"]
        == "1970-01-01T00:00:09+00:00"
    )
    records.pop()
    absent_flow = await assistant_session.plan(
        None, flow_prompt, session, None, user, "en"
    )
    assert absent_flow["success"]
    assert "checked audit records" in absent_flow["message"]

    del records[5:]
    absent = await assistant_session.plan(None, prompt, uuid4(), None, user, "en")
    assert absent["success"]
    assert "checked audit records" in absent["message"]


async def test_late_connection_history_does_not_replace_newer_context(monkeypatch):
    from api.admin.voice import assistant_session, operations_status
    from api.admin.voice.assistant_context import Inventory
    from api.admin.voice.dispatcher import ExecutionResult

    inventory = Inventory(
        devices=[{"id": "test-laptop", "name": "Laptop", "mac": "02:00:00:00:00:01"}]
    )
    started, release = asyncio.Event(), asyncio.Event()

    async def delayed_audit(*args, **kwargs):
        started.set()
        await release.wait()
        return True, []

    monkeypatch.setattr(operations_status, "_indexed_audit_records", delayed_audit)
    monkeypatch.setattr(
        assistant_session, "load_inventory", AsyncMock(return_value=inventory)
    )
    monkeypatch.setattr(assistant_session, "complete_read_inventory", AsyncMock())
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(
        assistant_session,
        "read_status",
        AsyncMock(
            return_value=ExecutionResult(
                action="get_wan_address",
                success=True,
                message="WAN",
                speech_text="WAN",
            )
        ),
    )
    user, session = SimpleNamespace(username="admin"), uuid4()
    request = "Did the router block connections from Laptop to 203.0.113.27 TCP 443?"
    history = asyncio.create_task(
        assistant_session.plan(None, request, session, None, user, "en")
    )
    try:
        await asyncio.wait_for(started.wait(), 1)
        assert (
            await assistant_session.plan(
                None, "What is the WAN address?", session, None, user, "en"
            )
        )["success"]
    finally:
        release.set()
        await history
    assert (
        assistant_session.direct_request(
            "Which feed listed this address?", user.username, session
        )
        is None
    )


@pytest.mark.parametrize("available", [True, False])
async def test_threat_history_checks_existing_audit_records(monkeypatch, available):
    from api.admin.voice import operations_status
    from api.infrastructure.logging.audit_logger import AUDIT_INDEX_SECURITY

    def row(event_id, score, destination, kind="threat_ip_hit"):
        return (
            f"security_event:{event_id}",
            score * 10**9,
            {
                "event_type": kind,
                "event_id": event_id,
                "details": {
                    "destination_ip": destination,
                    "drops_logged": 3,
                    "source_ip": "private",
                },
            },
        )

    async def read(index, limit, *, now_ns, window_hours):
        assert limit == 128 and window_hours == 24 and now_ns > 0
        if not available:
            raise TimeoutError
        if index == AUDIT_INDEX_SECURITY:
            return False, [
                row("other", 11, "2001:db8::27", kind="other_event"),
                row("old", 9, "2001:0DB8::27"),
            ]
        return True, [row("new", 10, "2001:db8::27"), row("old", 9, "2001:db8::27")]

    monkeypatch.setattr(operations_status, "_indexed_audit_records", read)
    result = await read_status("get_threat_ip_history", "en", target="2001:db8::27")
    assert result.success is available
    assert result.details == {
        "latest_recorded_block_at": "1970-01-01T00:00:10+00:00" if available else None,
        "drops_in_latest_record": 3 if available else None,
        "window_hours": 24,
        "audit_available": available,
    }
    assert "private" not in result.model_dump_json()
    absent = await read_status("get_threat_ip_history", "pl", target="203.0.113.27")
    assert absent.details["latest_recorded_block_at"] is None
    assert (
        "sprawdzonej części dziennika" if available else "niedostępna"
    ) in absent.message


async def test_cached_matches_are_independent_from_live_membership(
    monkeypatch, tmp_path
):
    from api.infrastructure.system import privileged

    urls = [
        "https://one.example/private-path?token=private-value",
        "https://one.example/backup",
        "https://two.example/bad-copy",
        "https://three.example/missing",
    ]
    for url in urls[:2]:
        threat_ip.save_last_good(
            str(tmp_path),
            url,
            [ip_network("203.0.113.0/24"), ip_network("2001:db8::/32")],
        )
    (tmp_path / threat_ip._cache_path(str(tmp_path), urls[2])).write_text(
        f"# {urls[2]}\n203.0.113.0/invalid\n", encoding="ascii"
    )
    monkeypatch.setattr(threat_ip, "cache_dir", lambda: str(tmp_path))
    monkeypatch.setattr(threat_ip, "feed_urls", lambda: urls)
    monkeypatch.setattr(backend, "recorded_backend", lambda: "nftables")
    run = AsyncMock(return_value=b"absent\n")
    monkeypatch.setattr(privileged, "_run_async", run)

    result = await read_status("get_threat_ip_sources", "en", target="2001:db8::27")

    assert result.success
    assert result.details == {
        "member": False,
        "configured_feeds": 4,
        "checked_feeds": 2,
        "matching_hosts": ["one.example"],
    }
    assert "Checked 2 of 4" in result.message
    assert "source of a current firewall entry" in result.message
    assert all("private-" not in part for part in (result.message, str(result.details)))
    run.assert_awaited_once_with(
        "threat_ip_member", ["nftables", "2001:db8::27"], None, 1.0
    )
    assert threat_ip.cached_feed_sources(ip_address("192.0.2.27")) == (4, 2, [])


@pytest.mark.parametrize(
    "scenario", ["same", "other_admin", "other_session", "expired", "wan"]
)
async def test_threat_feed_followup_uses_recent_address_in_same_context(
    monkeypatch, scenario
):
    from api.admin.voice import assistant_session
    from api.admin.voice.dispatcher import ExecutionResult

    reader = AsyncMock(
        side_effect=lambda op, lang, *, target, **kw: ExecutionResult(
            action=op, success=True, target=target, message=op, speech_text=op
        )
    )
    monkeypatch.setattr(assistant_session, "read_status", reader)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    inventory = AsyncMock(side_effect=AssertionError("direct status uses no inventory"))
    monkeypatch.setattr(assistant_session, "load_inventory", inventory)
    now = [400.0]
    monkeypatch.setattr(
        assistant_session, "time", SimpleNamespace(monotonic=lambda: now[0])
    )
    user, session = SimpleNamespace(username="admin"), uuid4()

    async def plan(prompt, language):
        return await assistant_session.plan(None, prompt, session, None, user, language)

    assert (await plan("Is 203.0.113.27 on the threat blocklist?", "en"))["success"]
    if scenario == "other_admin":
        user = SimpleNamespace(username="other-admin")
    elif scenario == "other_session":
        session = uuid4()
    elif scenario == "expired":
        now[0] += 300
    elif scenario == "wan":
        assert (await plan("Jaki jest adres WAN?", "pl"))["success"]

    reply = await plan("Z której listy pochodzi ten adres?", "pl")
    if scenario == "same":
        assert reply["success"]
        assert reader.await_args.args == ("get_threat_ip_sources", "pl")
        assert reader.await_args.kwargs["target"] == "203.0.113.27"
        assert (await plan("Did the router block connections to this address?", "en"))[
            "success"
        ]
        assert reader.await_args.args == ("get_threat_ip_history", "en")
        assert reader.await_args.kwargs["target"] == "203.0.113.27"
    else:
        assert reply["needs_clarification"]
        assert "IPv4 albo IPv6" in reply["message"]
        assert reader.await_count == (2 if scenario == "wan" else 1)
    inventory.assert_not_awaited()


@pytest.mark.parametrize(
    "prompt",
    [
        "Czy router blokuje złośliwe adresy IP?",
        "Kiedy odświeżono listy złośliwych adresów?",
        "Does the router block malicious IP addresses?",
        "When were the IP blocklists last refreshed?",
    ],
)
def test_short_threat_ip_questions(prompt):
    command = quick_read_request(prompt, "admin")
    assert command is not None and command.operation == "get_threat_ip_status"


@pytest.mark.asyncio
async def test_threat_ip_reply_reports_saved_load_and_live_nft_drop_rules(monkeypatch):
    import time

    url = "https://private-feed.example/list"
    now = int(time.time())
    monkeypatch.setattr(threat_ip, "enabled", lambda: True)
    monkeypatch.setattr(threat_ip, "feed_urls", lambda: [url])
    monkeypatch.setattr(threat_ip, "config_signature", lambda: "current")
    monkeypatch.setattr(
        threat_ip,
        "read_state",
        lambda: {
            "applied": True,
            "signature": "older",
            "loaded_at": now - 50,
            "refreshed_at": now - 80,
            "v4": 12,
            "v6": 3,
            "feeds": {url: {"source": "cache", "error": "private error"}},
        },
    )
    monkeypatch.setattr(backend, "recorded_backend", lambda: "nftables")
    forward = nft.NftRule(
        "inet",
        "gadnet",
        "forward",
        1,
        "",
        0,
        0,
        [{"jump": {"target": names.THREAT_IP}}],
    )
    drop = nft.NftRule(
        "inet",
        "gadnet",
        names.THREAT_IP,
        2,
        "",
        12,
        1440,
        [
            {
                "match": {
                    "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                    "op": "==",
                    "right": "@" + threat_ip.SET_V4,
                }
            },
            {"counter": {"packets": 12, "bytes": 1440}},
            {"drop": None},
        ],
    )
    monkeypatch.setattr(nft, "table_rules", AsyncMock(return_value=[forward, drop]))

    reply = await read_status("get_threat_ip_status", "pl")

    assert reply.success
    status = reply.details["saved"]["last_record"]
    assert status["load_age_seconds"] >= 50
    assert status["refresh_age_seconds"] >= 80
    assert status["matches_current_config"] is False
    assert status["networks"] == {"v4": 12, "v6": 3}
    assert status["feed_sources"] == {"fetched": 0, "cache": 1, "none": 0}
    assert reply.details["firewall"] == {
        "backend": "nftables",
        "drop_packets": {"ipv4": 12, "ipv6": None},
    }
    assert "private" not in reply.model_dump_json()


@pytest.mark.asyncio
async def test_threat_ip_unavailable_firewall_does_not_become_inactive(monkeypatch):
    monkeypatch.setattr(
        threat_ip, "read_state", lambda: {"applied": False, "loaded_at": 1}
    )
    monkeypatch.setattr(backend, "recorded_backend", lambda: None)

    reply = await read_status("get_threat_ip_status", "en")

    assert reply.success and reply.details["firewall"] is None
    assert reply.details["saved"]["last_record"]["load_age_seconds"] is None
    assert "Live drop rules are unavailable." in reply.message


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Czy IP 203.0.113.27 jest na liście zagrożeń?", "203.0.113.27"),
        ("Sprawdź adres 2001:DB8::27 na liście złośliwych adresów", "2001:db8::27"),
        ("Is 203.0.113.27 on the malicious IP blocklist?", "203.0.113.27"),
        ("Check address 2001:db8::27 in the threat blocklist", "2001:db8::27"),
    ],
)
def test_one_address_threat_questions(prompt, target):
    command = quick_read_request(prompt, "admin")
    assert command is not None
    assert (command.operation, command.target) == ("get_threat_ip_status", target)


@pytest.mark.parametrize(
    "prompt",
    [
        "Is 300.0.113.27 on the malicious IP blocklist?",
        "Is 2001:db8::27%eth0 on the malicious IP blocklist?",
        "Is 203.0.113.0/24 on the malicious IP blocklist?",
    ],
)
def test_invalid_threat_targets_do_not_start_a_read(prompt):
    command = quick_read_request(prompt, "admin")
    assert command is None or command.operation != "get_threat_ip_status"


@pytest.mark.parametrize(
    ("target", "raw", "drop", "member"),
    [
        ("203.0.113.27", b"present\n", True, True),
        ("2001:db8::27", b"absent\n", False, False),
        ("2001:db8::27", b"Invalid query\n", None, None),
        ("203.0.113.27", b"present\n", False, True),
    ],
)
async def test_live_threat_list_member_is_independent_of_drop_rule(
    monkeypatch, target, raw, drop, member
):
    from api.admin.voice import threat_ip_status
    from api.infrastructure.system import privileged

    run = AsyncMock(return_value=raw)
    monkeypatch.setattr(backend, "recorded_backend", lambda: "nftables")
    monkeypatch.setattr(privileged, "_run_async", run)
    read_drop = AsyncMock(return_value=drop)
    monkeypatch.setattr(threat_ip_status, "_read_family_drop", read_drop)

    result = await read_status("get_threat_ip_status", "en", target=target)

    assert result.success is (member is not None)
    assert result.target == target
    assert result.details == {
        "backend": "nftables",
        "member": member,
        "destination_drop_rule": drop,
    }
    run.assert_awaited_once_with("threat_ip_member", ["nftables", target], None, 1.0)
    read_drop.assert_awaited_once_with(6 if ":" in target else 4)
    assert "Invalid query" not in result.message


async def test_invalid_direct_threat_target_is_rejected(monkeypatch):
    from api.infrastructure.system import privileged

    run = AsyncMock()
    monkeypatch.setattr(privileged, "_run_async", run)
    result = await read_status("get_threat_ip_status", "pl", target="fe80::2%eth0")
    assert result.success is False
    assert result.details == {}
    run.assert_not_called()
