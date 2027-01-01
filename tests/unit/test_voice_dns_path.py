from ipaddress import IPv4Address, IPv6Address
from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.voice import assistant_session, dispatcher, dns_path_status
from api.admin.voice.status_reads import read_status
from api.core import config
from api.infrastructure.notifications import alert_watch
from api.network import dns_redirect_observation as redirect

_IP = "192.0.2.1"
_PORT = 5335


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Pokaż wynik watchdoga DNS", "get_dns_watchdog_status"),
        ("When did the DNS watchdog last run?", "get_dns_watchdog_status"),
        ("Kiedy ostatnio ominięto filtr DNS?", "get_dns_watchdog_incident"),
        ("Kiedy przywrócono filtrowanie DNS?", "get_dns_watchdog_incident"),
        ("How long did the DNS bypass last?", "get_dns_watchdog_incident"),
        ("When was the DNS filter last bypassed?", "get_dns_watchdog_incident"),
        ("Dlaczego ominięto filtr DNS?", "get_dns_watchdog_incident"),
        ("Dlaczego filtr DNS był omijany?", "get_dns_watchdog_incident"),
        ("Why was the DNS filter bypassed?", "get_dns_watchdog_incident"),
        ("Why did the router bypass the DNS filter?", "get_dns_watchdog_incident"),
        ("Czy filtr DNS już wrócił?", "get_dns_policy_path"),
        ("Czy filtrowanie DNS znów działa?", "get_dns_policy_path"),
        ("Is DNS filtering back now?", "get_dns_policy_path"),
        ("Is the DNS filter working again?", "get_dns_policy_path"),
        ("Czy router omija filtr DNS?", "get_dns_policy_path"),
        ("Check client DNS path", "get_dns_policy_path"),
    ],
)
def test_watchdog_report_and_live_path_select_separate_readers(prompt, operation):
    from api.admin.voice.command_intent import quick_plan_request

    assert quick_plan_request(prompt, "admin").operation == operation


async def test_dns_watchdog_reads_recorded_probes_and_partial_switch(
    monkeypatch, tmp_path
):
    path = tmp_path / "status"
    monkeypatch.setattr(dns_path_status, "_DNS_WATCHDOG_STATUS", path)
    monkeypatch.setattr(
        dns_path_status, "time", SimpleNamespace(time=lambda: 1764000400)
    )
    path.write_text(
        "1 1764000000 failed no_response disabled partial_fail_open present\n"
    )

    result = await read_status("get_dns_watchdog_status", "en")
    assert result.success
    assert result.details == {
        "recorded_at": "2025-11-24T16:00:00+00:00",
        "age_seconds": 400,
        "older_than_expected": True,
        "outcome": "failed",
        "front_probe": "no_response",
        "resolver_probe": "disabled",
        "front_action": "partial_fail_open",
        "recorded_bypass_marker": "present",
    }
    assert (
        "IPv6 change failed" in result.message
        and "older than expected" in result.message
    )
    assert "watchdog reported an error" in result.message


@pytest.mark.parametrize(
    "record",
    [
        "",
        "1 1764000001 completed responded responded none absent\n",
        "1 1764000000 completed responded responded none /private/path\n",
    ],
)
async def test_invalid_watchdog_reports_do_not_claim_health(
    monkeypatch, tmp_path, record
):
    path = tmp_path / "status"
    path.write_text(record)
    monkeypatch.setattr(dns_path_status, "_DNS_WATCHDOG_STATUS", path)
    monkeypatch.setattr(
        dns_path_status, "time", SimpleNamespace(time=lambda: 1764000000)
    )
    result = await read_status("get_dns_watchdog_status", "en")
    assert not result.success and not result.details
    assert "unavailable" in result.message and "private" not in result.model_dump_json()


@pytest.mark.parametrize(
    ("record", "status"),
    [
        (None, "absent"),
        ("1 1764000000 fell_back 0 open\n", "open"),
        ("1 1764000000 partial_fail_open 1764000036 restored\n", "restored"),
        ("1 1764000000 fell_back 1764000036 withdrawn\n", "withdrawn"),
        ("1 1764000000 fell_back 1764000036 marker_cleared\n", "marker_cleared"),
        ("1 1764000000 fell_back 0 restored\n", None),
        ("1 1764000000 fell_back 1763999999 restored\n", None),
        ("1 1764000000 fell_back 1764000401 restored\n", None),
        ("1 1764000000 fell_back 1764000036 /private/path\n", None),
    ],
)
async def test_dns_watchdog_incident_distinguishes_recorded_closure(
    monkeypatch, tmp_path, record, status
):
    path = tmp_path / "incident"
    monkeypatch.setattr(dns_path_status, "_DNS_WATCHDOG_INCIDENT", path)
    monkeypatch.setattr(
        dns_path_status, "time", SimpleNamespace(time=lambda: 1764000400)
    )
    if record is not None:
        path.write_text(record)
    for language in ("pl", "en"):
        result = await read_status("get_dns_watchdog_incident", language)
        assert result.success == (status is not None)
        assert result.details.get("incident_status") == status
        assert "private" not in result.model_dump_json()
        if status not in {None, "absent"}:
            assert (
                result.details["trigger"] == "filter_probe_failed_after_restart_attempt"
            )
            expected = "próbie restartu" if language == "pl" else "attempt to restart"
            assert expected in result.message
        else:
            assert "trigger" not in result.details
        if status in {"restored", "withdrawn", "marker_cleared"}:
            assert result.details["recorded_duration_seconds"] == 36
        if status == "marker_cleared":
            assert "unverified" in result.message or "niepotwierdzone" in result.message
        if status == "open":
            assert "ended_at" not in result.details


@pytest.mark.parametrize(
    ("language", "question", "followup"),
    [
        ("pl", "Dlaczego ominięto filtr DNS?", "Czy filtr już wrócił?"),
        ("en", "Why was the DNS filter bypassed?", "Is the filter back now?"),
    ],
)
async def test_dns_filter_followup_requires_recent_context_and_reads_current_redirects(
    monkeypatch, tmp_path, language, question, followup
):
    path = tmp_path / "incident"
    path.write_text("1 1764000000 fell_back 1764000036 restored\n")
    monkeypatch.setattr(dns_path_status, "_DNS_WATCHDOG_INCIDENT", path)
    observed = AsyncMock(return_value={"ipv4": "dnsmasq", "ipv6": "policy_front"})
    monkeypatch.setattr(redirect, "observe_dns_redirects", observed)
    monkeypatch.setattr(alert_watch, "dns_filter_failed_open", lambda: False)
    monkeypatch.setattr(assistant_session._audit, "_safe_log_audit", AsyncMock())
    monkeypatch.setattr(
        dispatcher,
        "_read_local_wan_ipv4s",
        lambda: ("wan-test", [IPv4Address("198.51.100.27")]),
    )
    identifier = uuid4()
    user = SimpleNamespace(username="admin")

    async def ask(prompt, *, actor=user, conversation=identifier):
        return await assistant_session.plan(
            None, prompt, conversation, None, actor, language
        )

    assert (await ask(followup))["needs_clarification"]
    incident = await ask(question)
    assert incident["details"]["results"][0]["data"]["incident_status"] == "restored"
    assert (await ask(followup, conversation=uuid4()))["needs_clarification"]
    assert (await ask(followup, actor=SimpleNamespace(username="other-admin")))[
        "needs_clarification"
    ]
    observed.assert_not_awaited()

    live = await ask(followup)
    assert live["details"]["results"][0]["data"]["ipv4"] == "dnsmasq"
    observed.return_value = {"ipv4": "policy_front", "ipv6": "policy_front"}
    live = await ask(followup)
    assert live["details"]["results"][0]["data"]["ipv4"] == "policy_front"
    assert observed.await_count == 2
    state = assistant_session.conversation(user.username, identifier)
    assert state.dns_filter_seen_at is not None
    state.dns_filter_seen_at -= assistant_session._DNS_QUESTION_TTL_SECONDS
    assert (await ask(followup))["needs_clarification"]

    await ask(question)
    wan = await ask(
        "Jaki jest adres WAN?" if language == "pl" else "What is the WAN address?"
    )
    assert wan["details"]["results"][0]["data"]["wan_ip"] == "198.51.100.27"
    assert (await ask(followup))["needs_clarification"]
    assert observed.await_count == 2


def _nft_rule(proto, port, *, ipv6=False):
    dest = (
        {"redirect": {"port": port}}
        if ipv6
        else {"dnat": {"family": "ip", "addr": _IP, "port": port}}
    )
    return {
        "chain": redirect.names.DNS_FRONT_DNAT,
        "comment": (
            redirect.FORCE_DNS_V6_COMMENT if ipv6 else redirect.DNS_FRONT_COMMENT
        ),
        "expr": [
            {
                "match": {
                    "op": "==",
                    "left": {"meta": {"key": "iifname"}},
                    "right": "br-lan",
                }
            },
            *(
                [
                    {
                        "match": {
                            "op": "==",
                            "left": {"meta": {"key": "nfproto"}},
                            "right": "ipv6",
                        }
                    }
                ]
                if ipv6
                else []
            ),
            {
                "match": {
                    "op": "==",
                    "left": {"payload": {"protocol": proto, "field": "dport"}},
                    "right": 53,
                }
            },
            {"counter": {"packets": 12, "bytes": 570}},
            dest,
        ],
    }


@pytest.mark.parametrize(
    ("v4", "v6", "attached", "expected"),
    [
        ([_PORT, _PORT], [53, 53], True, ("policy_front", "dnsmasq")),
        ([53, _PORT], [], True, ("mixed", "no_redirect")),
        ([_PORT], [8888, 8888], True, ("incomplete", "incomplete")),
        ([_PORT, _PORT], [53, 53], False, ("incomplete", "incomplete")),
    ],
)
async def test_nft_dns_status_checks_tagged_rules_and_prerouting_attachment(
    monkeypatch, v4, v6, attached, expected
):
    prerouting = {
        "chain": "prerouting",
        "expr": [{"jump": {"target": redirect.names.DNS_FRONT_DNAT}}],
    }
    unrelated = _nft_rule("tcp", 1234)
    unrelated["comment"] = "private unrelated rule"
    rules = [prerouting] if attached else []
    for ports, ipv6 in ((v4, False), (v6, True)):
        rules.extend(
            _nft_rule(proto, port, ipv6=ipv6)
            for proto, port in zip(("tcp", "udp"), ports)
        )
    document = {
        "nftables": [
            {"chain": {"name": "prerouting", "type": "nat", "hook": "prerouting"}},
            {"chain": {"name": redirect.names.DNS_FRONT_DNAT}},
            *({"rule": rule} for rule in [*rules, unrelated]),
        ]
    }
    reader = AsyncMock(return_value=document)
    monkeypatch.setattr(redirect.nft, "list_table", reader)
    monkeypatch.setattr(redirect.backend, "recorded_backend", lambda: "nftables")
    monkeypatch.setattr(alert_watch, "dns_filter_failed_open", lambda: True)
    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(
            dns=SimpleNamespace(
                DNS_POLICY_FRONT_ENABLED=True, UNBOUND_FRONT_PORT=_PORT
            ),
            network=SimpleNamespace(ROUTER_IP=_IP),
        ),
    )

    answer = await read_status("get_dns_policy_path", "pl")
    assert answer.success
    assert answer.details == {
        "configured_enabled": True,
        "backend": "nftables",
        "ipv4": expected[0],
        "ipv6": expected[1],
        "watchdog_failopen_marker": True,
    }
    assert "private" not in answer.model_dump_json()
    assert _IP not in answer.model_dump_json()
    reader.assert_awaited_once_with(terse=True)


async def test_dns_watchdog_marker_survives_an_unavailable_kernel_read(monkeypatch):
    monkeypatch.setattr(redirect.backend, "recorded_backend", lambda: "nftables")
    monkeypatch.setattr(redirect.nft, "list_table", AsyncMock(side_effect=OSError()))
    monkeypatch.setattr(alert_watch, "dns_filter_failed_open", lambda: True)
    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(
            dns=SimpleNamespace(
                DNS_POLICY_FRONT_ENABLED=True, UNBOUND_FRONT_PORT=_PORT
            ),
            network=SimpleNamespace(ROUTER_IP=_IP),
        ),
    )

    answer = await read_status("get_dns_policy_path", "en")

    assert answer.success
    assert answer.details["watchdog_failopen_marker"] is True
    assert answer.details["ipv4"] == answer.details["ipv6"] == "unavailable"
    assert "watchdog recorded fallback" in answer.message


@pytest.mark.parametrize("nonstandard", [False, True])
async def test_device_nft_dns_redirects_separate_router_and_other_destinations(
    monkeypatch, nonstandard
):
    rules = [
        {
            "chain": "prerouting",
            "expr": [{"jump": {"target": redirect.names.DNS_FRONT_DNAT}}],
        }
    ]
    for proto in ("udp", "tcp"):
        local = _nft_rule(proto, _PORT)
        local["expr"][0]["match"]["right"] = {"set": ["br-trusted", "br-admin"]}
        local["expr"].insert(
            1,
            {
                "match": {
                    "op": "==",
                    "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                    "right": _IP,
                }
            },
        )
        other = _nft_rule(proto, 53)
        other["comment"] = redirect.FORCE_DNS_COMMENT
        other["expr"][0]["match"]["right"] = "br-trusted"
        other["expr"].insert(
            1,
            {
                "match": {
                    "op": "!=",
                    "left": {"payload": {"protocol": "ip", "field": "daddr"}},
                    "right": _IP,
                }
            },
        )
        if nonstandard:
            local["expr"].insert(
                2,
                {
                    "match": {
                        "op": "==",
                        "left": {"payload": {"protocol": "ip", "field": "saddr"}},
                        "right": "192.0.2.7",
                    }
                },
            )
        rules.extend([local, other, _nft_rule(proto, 53, ipv6=True)])
    monkeypatch.setattr(redirect.backend, "recorded_backend", lambda: "nftables")
    read = AsyncMock(
        return_value={
            "nftables": [
                {"chain": {"name": "prerouting", "type": "nat", "hook": "prerouting"}},
                {"chain": {"name": redirect.names.DNS_FRONT_DNAT}},
                *({"rule": rule} for rule in rules),
            ]
        }
    )
    monkeypatch.setattr(redirect.nft, "list_table", read)
    assert await redirect.observe_device_dns_redirects(
        _PORT, _IP, ipv4_ingress="br-trusted", ipv6_ingress="br-lan"
    ) == {
        "ipv4_router": "incomplete" if nonstandard else "policy_front",
        "ipv4_other": "dnsmasq",
        "ipv6": "dnsmasq",
    }
    read.assert_awaited_once_with(terse=True)
    assert await redirect.observe_device_dns_redirects(
        _PORT, _IP, ipv4_ingress="br-guest", ipv6_ingress=None
    ) == {"ipv4_router": "no_redirect", "ipv4_other": "no_redirect"}


async def test_device_dns_path_discards_changed_ipv4_lease_but_keeps_ipv6(monkeypatch):
    mac = "02:00:00:00:00:01"
    v4 = AsyncMock(
        side_effect=[
            (IPv4Address("192.0.2.45"), "br-trusted"),
            (IPv4Address("192.0.2.46"), "br-trusted"),
        ]
    )
    v6 = AsyncMock(return_value={IPv6Address("fd00::9"): "br-trusted"})
    kernel = AsyncMock(
        return_value={
            "ipv4_router": "policy_front",
            "ipv4_other": "no_redirect",
            "ipv6": "dnsmasq",
        }
    )
    monkeypatch.setattr(dns_path_status, "_device_ingress", v4)
    monkeypatch.setattr(dns_path_status, "_device_ipv6_ingresses", v6)
    monkeypatch.setattr(redirect, "observe_device_dns_redirects", kernel)
    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(
            dns=SimpleNamespace(UNBOUND_FRONT_PORT=_PORT),
            network=SimpleNamespace(ROUTER_IP=_IP),
        ),
    )
    result = await dns_path_status.named_device_dns_path("Laptop", mac, "en")
    assert result["success"]
    assert result["data"]["paths"] == {"ipv6": "dnsmasq"}
    assert "br-trusted" not in str(result) and "192.0.2" not in str(result)
    assert "IPv4 to the router — ingress evidence unverified" in result["message"]
    kernel.assert_awaited_once_with(
        _PORT, _IP, ipv4_ingress="br-trusted", ipv6_ingress="br-trusted"
    )
