from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.routes import devices
from api.admin.voice import device_network_state
from api.admin.voice.assistant_models import RoutinePlan
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.device_network_state import (
    describe_device_block,
    describe_ips_isolation,
    describe_lease,
    describe_static_ip,
    describe_static_ip_options,
    describe_zone_change,
    dns_lease_evidence,
)
from api.core import config
from api.core.database_keys import DatabaseKeys
from api.infrastructure.system import privileged
from api.network import dhcp_verification
from api.network.zones import mac_assignment
from api.network.zones.services import static_ip
from api.network.zones.services.dhcp_service import DHCPService

_MAC = "02:00:00:00:00:09"
_IP = "192.0.2.9"


@pytest.mark.parametrize(
    ("fields", "host_state"),
    [(f",{_IP},laptop,12h", "present"), ("", "missing"), (",192.0.2.12", "missing")],
)
async def test_reservation_separates_saved_address_generated_file_and_lease(
    monkeypatch, tmp_path, fields, host_state
):
    assignment = SimpleNamespace(static_ip=_IP)
    monkeypatch.setattr(
        mac_assignment,
        "find_active_device_by_mac",
        AsyncMock(return_value=("iot", assignment)),
    )
    monkeypatch.setattr(DHCPService, "DHCP_HOSTS_DIR", str(tmp_path))
    (tmp_path / "iot.conf").write_text(f"set:zone_iot,{_MAC}{fields}\n")
    lease_file = AsyncMock(return_value=f"0 {_MAC} 192.0.2.18 laptop *\n".encode())
    monkeypatch.setattr(privileged, "priv_read_async", lease_file)

    answer = await describe_static_ip("Laptop", _MAC, "en")
    assert answer["success"]
    assert answer["data"] == {
        "name": "Laptop",
        "saved_reservation_status": "recorded",
        "saved_ipv4": _IP,
        "generated_host_entry": host_state,
        "lease_status": "present",
        "lease_ipv4": "192.0.2.18",
    }
    assert _MAC not in str(answer)


@pytest.mark.parametrize("lookup_succeeds", [True, False])
async def test_reservation_missing_is_distinct_from_unavailable(
    monkeypatch, lookup_succeeds
):
    read = (
        AsyncMock(return_value=("iot", SimpleNamespace(static_ip=None)))
        if lookup_succeeds
        else AsyncMock(return_value=(None, None))
    )
    monkeypatch.setattr(mac_assignment, "find_active_device_by_mac", read)
    monkeypatch.setattr(privileged, "priv_read_async", AsyncMock(return_value=b""))
    answer = await describe_static_ip("Laptop", _MAC, "pl")
    assert answer["data"]["saved_reservation_status"] == (
        "absent" if lookup_succeeds else "unavailable"
    )
    assert answer["data"]["lease_status"] == "absent"
    assert answer["data"]["generated_host_entry"] == "not_checked"


@pytest.mark.parametrize(
    ("case", "status"),
    [
        ("future", "recorded"),
        ("past", "expired"),
        ("permanent", "recorded"),
        ("legacy_case", "recorded"),
        ("missing", "absent"),
        ("invalid_date", None),
        ("wrong_mac", None),
        ("ambiguous", None),
        ("redis_failure", None),
    ],
)
async def test_manual_block_status_projects_only_verified_record_fields(
    monkeypatch, case, status
):
    mac = "02:00:00:00:00:ab"
    expiry = datetime.now(UTC) + timedelta(days=-1 if case == "past" else 1)
    record = {
        "mac_address": mac,
        "duration": "24h",
        "expires_at": expiry.isoformat(),
        "notes": "private note",
        "blocked_by": "private admin",
    }
    if case == "permanent":
        record.update(duration="permanent", expires_at=None)
    elif case == "invalid_date":
        record["expires_at"] = expiry.replace(tzinfo=None).isoformat()
    elif case == "wrong_mac":
        record["mac_address"] = _MAC

    values = {
        "legacy_case": [None, record],
        "missing": [None, None],
        "ambiguous": [record, {**record, "expires_at": None}],
    }.get(case, [record, None])
    read = AsyncMock(return_value=values)
    if case == "redis_failure":
        read.side_effect = OSError("private Redis error")
    monkeypatch.setattr(
        "api.core.database.get_db", lambda: SimpleNamespace(mget_primary=read)
    )
    monkeypatch.setattr(
        device_network_state, "observe_forward_isolation", AsyncMock(return_value=None)
    )

    result = await describe_device_block("Laptop", mac, "en")

    read.assert_awaited_once_with(
        [f"device_block:{mac}", f"device_block:{mac.upper()}"]
    )
    assert result["success"] is (status is not None)
    assert result["data"].get("block_record_status") == status
    assert mac not in str(result) and "private" not in str(result)
    if status is not None:
        assert result["data"]["basis"] == "redis_device_block_record"
        assert "forwarding isolation is unverified" in result["message"]
        if status != "absent":
            assert result["data"]["expires_at"] == record["expires_at"]


async def test_manual_block_status_also_reports_forwarding_isolation(monkeypatch):
    observed = {"backend": "iptables", "ipv4": "loaded", "ipv6": "not_listed"}
    monkeypatch.setattr(
        device_network_state,
        "observe_forward_isolation",
        AsyncMock(return_value=observed),
    )
    record = AsyncMock(side_effect=OSError("private Redis error"))
    monkeypatch.setattr(device_network_state, "_block_details", record)
    result = await describe_device_block("Laptop", _MAC, "en")
    assert result["success"]
    assert result["data"] == {"name": "Laptop", "firewall_isolation": observed}
    assert "IPv4: isolation rule loaded" in result["message"]
    assert "IPv6: device absent" in result["message"]
    assert "private" not in str(result) and _MAC not in str(result)


@pytest.mark.parametrize(
    "prompt",
    ["Czy Laptop jest zablokowany w zaporze?", "Is Laptop blocked by the firewall?"],
)
def test_firewall_block_question_uses_named_device_read(prompt):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target, command.device_view) == (
        "get_device",
        "Laptop",
        "block_record",
    )


@pytest.mark.parametrize(
    ("case", "expected_record", "expected_assignment"),
    [
        ("active", "active", "ips"),
        ("expired", "expired", "ips"),
        ("orphan", "absent", "ips"),
        ("absent", "absent", "absent"),
        ("record_only", "active", "absent"),
        ("reassigned", "active", "other"),
        ("legacy_case", "active", "ips"),
        ("unknown_owner", "active", "unknown"),
        ("wrong_mac", None, None),
        ("conflict", None, None),
        ("redis_failure", None, None),
    ],
)
async def test_ips_isolation_checks_deadline_and_assignment_separately(
    monkeypatch, case, expected_record, expected_assignment
):
    mac = "02:00:00:00:00:ab"
    expiry = datetime.now(UTC) + timedelta(days=-1 if case == "expired" else 1)
    record = {"mac": mac, "expires_at": expiry.isoformat(), "alert_id": "private alert"}
    assignment = {
        "zone_id": "isolation",
        "device_mac": mac,
        "assigned_by": "ips_enforcer",
    }
    other_owner = {**assignment, "assigned_by": "private admin"}
    values = {
        "orphan": [None, assignment, None],
        "absent": [None, None, None],
        "record_only": [record, {**assignment, "is_active": False}, None],
        "reassigned": [record, other_owner, None],
        "legacy_case": [record, None, assignment],
        "unknown_owner": [record, {**assignment, "assigned_by": None}, None],
        "wrong_mac": [{**record, "mac": _MAC}, assignment, None],
        "conflict": [record, other_owner, assignment],
    }.get(case, [record, assignment, None])
    read = AsyncMock(return_value=values)
    if case == "redis_failure":
        read.side_effect = OSError("private Redis error")
    monkeypatch.setattr(
        "api.core.database.get_db", lambda: SimpleNamespace(mget_primary=read)
    )

    monkeypatch.setattr(
        device_network_state, "observe_forward_isolation", AsyncMock(return_value=None)
    )
    answer = await describe_ips_isolation("Laptop", mac, "en")

    read.assert_awaited_once_with(
        [
            f"ips_isolation:{mac}",
            "zone_assignment:0200000000ab_isolation",
            "zone_assignment:0200000000AB_isolation",
        ]
    )
    assert answer["success"] is (expected_record is not None)
    assert answer["data"].get("ips_isolation_record") == expected_record
    assert answer["data"].get("isolation_assignment") == expected_assignment
    assert mac not in str(answer) and "private" not in str(answer)
    if expected_record in {"active", "expired"}:
        assert answer["data"]["expires_at"] == expiry.isoformat()
    if expected_record is not None:
        assert "forwarding isolation is unverified" in answer["message"]


@pytest.mark.parametrize(
    "case", ["confirmed", "mismatched_mac", "mismatched_revision", "legacy", "expired"]
)
async def test_dns_lease_evidence_requires_the_live_lease_and_matching_indexes(
    monkeypatch, case
):
    revision = "00000000-0000-0000-0000-000000000001:123.45"
    expiry = 100 if case == "expired" else 200
    read = AsyncMock(return_value=f"{expiry} {_MAC} {_IP} device *".encode())
    monkeypatch.setattr(privileged, "priv_read_async", read)
    monkeypatch.setattr(dhcp_verification, "time", SimpleNamespace(time=lambda: 100))
    forward = {
        "ip_address": _IP,
        "last_seen": "2023-11-14T22:13:20+00:00",
        "event_stamp": revision,
    }
    reverse = {"mac_address": _MAC, "event_stamp": revision}
    if case == "mismatched_mac":
        reverse["mac_address"] = "02:00:00:00:00:10"
    if case == "mismatched_revision":
        reverse["event_stamp"] = revision.replace("123.45", "124.00")
    if case == "legacy":
        forward.pop("event_stamp")
    indexes = AsyncMock(return_value=[forward, reverse])
    monkeypatch.setattr(
        "api.core.database.get_db", lambda: SimpleNamespace(mget_primary=indexes)
    )

    evidence = await dns_lease_evidence(_MAC)

    if case == "confirmed":
        assert evidence == (_IP, 1_700_000_000, revision)
        indexes.assert_awaited_once_with(
            [DatabaseKeys.dhcp_lease_key(_MAC), f"dhcp_lease_by_ip:{_IP}"]
        )
    else:
        assert evidence is None
    if case == "expired":
        indexes.assert_not_awaited()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            f"200 {_MAC} {_IP} device *",
            {"lease_ip": _IP, "expires_at": "1970-01-01T00:03:20+00:00"},
        ),
        (f"0 {_MAC} {_IP} device *", {"lease_ip": _IP, "unlimited": True}),
        (f"100 {_MAC} {_IP} device *", {"lease_status": "absent"}),
        (f"200 {_MAC} {_IP} device *\n300 {_MAC} {_IP} device *", {"lease_ip": _IP}),
    ],
)
async def test_device_lease_uses_live_file_and_filters_expired_records(
    monkeypatch, source, expected
):
    read = AsyncMock(return_value=source.encode())
    monkeypatch.setattr(privileged, "priv_read_async", read)
    monkeypatch.setattr(dhcp_verification, "time", SimpleNamespace(time=lambda: 100))

    result = await describe_lease("Laptop", _MAC, "en")

    assert result["success"]
    assert all(result["data"][key] == value for key, value in expected.items())
    if "expires_at" not in expected:
        assert "expires_at" not in result["data"]
    read.assert_awaited_once()
    assert read.await_args.kwargs == {"timeout": 1}


@pytest.mark.parametrize(
    "failure", [OSError("private path"), b"bad 02:00:00:00:00:09 192.0.2.9 device *"]
)
async def test_device_lease_reports_unavailable_for_read_or_parse_error(
    monkeypatch, failure
):
    read = (
        AsyncMock(side_effect=failure)
        if isinstance(failure, OSError)
        else AsyncMock(return_value=failure)
    )
    monkeypatch.setattr(privileged, "priv_read_async", read)
    result = await describe_lease("Laptop", _MAC, "en")
    assert result == {
        "success": False,
        "data": {"name": "Laptop"},
        "message": "Laptop. DHCP lease state is unavailable.",
    }


@pytest.mark.parametrize(
    ("lease", "observed_after", "local_dns", "text"),
    [
        ("matches_zone", True, "responds", "recorded after"),
        ("matches_zone", False, "responds", "recorded before"),
        ("matches_zone", None, "unknown", "could not be confirmed"),
        ("outside_zone", True, "responds", "belongs to a different zone"),
        ("unknown", None, "responds", "loopback query"),
        ("unknown", None, "unknown", "could not confirm"),
    ],
)
async def test_named_dhcp_dns_reports_independent_sources(
    monkeypatch, lease, observed_after, local_dns, text
):
    recorded = AsyncMock(return_value=[{"zone": "iot"}])
    monkeypatch.setattr(
        "api.core.database.get_db", lambda: SimpleNamespace(mget_primary=recorded)
    )
    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
    )
    sample = dhcp_verification.DHCPDNSCheck(
        lease=lease, lease_after_configuration=observed_after, local_dns=local_dns
    )
    check = AsyncMock(return_value=sample)
    monkeypatch.setattr(dhcp_verification, "check_device_dhcp_dns", check)

    answer = await device_network_state.describe_device_dhcp_dns("Laptop", _MAC, "en")

    assert answer["success"] is (lease != "unknown" or local_dns != "unknown")
    assert text in answer["message"]
    assert answer["data"].get("lease_after_configuration") is (
        observed_after if lease == "matches_zone" else None
    )
    check.assert_awaited_once_with(_MAC, "iot", enforced=True)
    assert recorded.await_count == 2
    recorded.assert_awaited_with([DatabaseKeys.device_info_key(_MAC)])


async def test_named_dhcp_dns_discards_read_when_zone_changes(monkeypatch):
    recorded = AsyncMock(side_effect=[[{"zone": "iot"}], [{"zone": "guest"}]])
    monkeypatch.setattr(
        "api.core.database.get_db", lambda: SimpleNamespace(mget_primary=recorded)
    )
    monkeypatch.setattr(
        "api.core.admin_state.is_admin_configured", AsyncMock(return_value=True)
    )
    check = AsyncMock(return_value=dhcp_verification.DHCPDNSCheck(lease="matches_zone"))
    monkeypatch.setattr(dhcp_verification, "check_device_dhcp_dns", check)

    answer = await device_network_state.describe_device_dhcp_dns("Laptop", _MAC, "en")

    assert not answer["success"]
    assert "recorded_zone" not in answer["data"]
    check.assert_awaited_once_with(_MAC, "iot", enforced=True)


async def test_zone_change_reports_current_stage_without_raw_error(monkeypatch):
    read = AsyncMock(
        return_value={
            "stage": "done",
            "zone_id": "trusted",
            "error": "private error",
            "updated_at": "2026-01-01T10:00:00Z",
            "application": {"private": "token"},
        }
    )
    monkeypatch.setattr(devices, "read_zone_change_status", read)
    reply = await describe_zone_change("Laptop", _MAC, "en")
    read.assert_awaited_once_with(_MAC, _MAC)
    assert reply["data"] == {
        "name": "Laptop",
        "stage": "done",
        "target_zone": "trusted",
        "updated_at": "2026-01-01T10:00:00+00:00",
    }
    assert "router's configuration outcome" in reply["message"]
    assert "private" not in reply["message"]


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Kiedy wygasa dzierżawa DHCP dla LAPTOP?", "dhcp_lease"),
        ("Check DHCP lease for LAPTOP", "dhcp_lease"),
        ("Jaką bramę dostał LAPTOP z DHCP?", "dhcp_gateway"),
        ("Sprawdź bramę DHCP dla LAPTOP", "dhcp_gateway"),
        ("What gateway did LAPTOP receive from DHCPv4?", "dhcp_gateway"),
        ("Check the DHCP gateway for device LAPTOP", "dhcp_gateway"),
        ("Rezerwacja DHCP dla LAPTOP?", "static_ip"),
        ("Czy LAPTOP ma stałe IP?", "static_ip"),
        ("Does LAPTOP have a fixed IP?", "static_ip"),
        ("DHCP reservation for LAPTOP", "static_ip"),
        ("Czy zakończyła się zmiana strefy dla LAPTOP?", "zone_change"),
        ("Zone change progress for LAPTOP", "zone_change"),
        ("Jak jest podłączony LAPTOP?", "link"),
        ("How is LAPTOP connected?", "link"),
        ("Czy LAPTOP ma internet?", "internet"),
        ("Does LAPTOP have internet access?", "internet"),
        ("Polityka DNS dla LAPTOP", "dns"),
        ("Show DNS policy for LAPTOP", "dns"),
        ("Dostęp do AI dla LAPTOP", "ai"),
        ("Can LAPTOP use AI service ChatGPT?", "ai"),
    ],
)
def test_device_network_view_resolves_bilingual_requests(question, expected):
    command = quick_plan_request(question, "admin")
    assert command.operation == "get_device"
    assert command.target == "LAPTOP"
    assert command.device_view == expected


@pytest.mark.parametrize(
    "case",
    [
        "match",
        "changed_lease",
        "other_xid",
        "other_pid",
        "old",
        "new_ack",
        "release",
        "reassigned_ip",
        "inform",
        "wrong_size",
        "incomplete_tail",
        "truncated_head",
        "missing_log",
    ],
)
async def test_device_gateway_requires_recent_ack_for_the_current_lease(
    monkeypatch, tmp_path, case
):
    log = tmp_path / "dnsmasq.log"
    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(dns=SimpleNamespace(DHCP_LOG_PATH=str(log))),
    )
    now = datetime.now(UTC).replace(microsecond=0)
    if case == "old":
        now -= timedelta(minutes=6)
    local = now.astimezone()
    stamp = f"{device_network_state._DHCP_LOG_MONTHS[local.month - 1]} {local.day:2} {local:%H:%M:%S}"
    prefix = f"{stamp} dnsmasq-dhcp[42]:"
    first = (
        f"{prefix} 17 DHCPACK(br-test) {_IP} {_MAC} hidden-hostname\n"
        f"{prefix} 17 sent size:  4 option: 51 lease-time 12h\n"
    )
    option_prefix = prefix.replace("[42]", "[43]") if case == "other_pid" else prefix
    xid = "19" if case == "other_xid" else "17"
    size = 4 if case == "wrong_size" else 8
    gateway = f"{option_prefix} {xid} sent size:  {size} option:  3 router  192.0.2.1, 192.0.2.2"
    trailing = {
        "new_ack": f"{prefix} 17 DHCPACK(br-test) {_IP} {_MAC}\n",
        "release": f"{prefix} 17 DHCPRELEASE(br-test) {_IP} {_MAC}\n",
        "reassigned_ip": f"{prefix} 17 DHCPACK(br-test) {_IP} 02:00:00:00:00:08\n",
    }.get(
        case,
        f"{prefix} 17 sent size:  5 option: 121 classless-static-route  00:c0:00:02:01\n",
    )
    if case == "inform":
        first = f"{prefix} 17 DHCPINFORM(br-test) {_IP} {_MAC}\n" + first
    content = first + gateway + "\n" + trailing
    if case == "incomplete_tail":
        content = first + gateway
    elif case == "truncated_head":
        monkeypatch.setattr(
            device_network_state, "_DHCP_GATEWAY_LOG_BYTES", len(content.encode()) - 3
        )
    if case != "missing_log":
        log.write_text(content, encoding="utf-8")
    read = AsyncMock(return_value=f"0 {_MAC} {_IP} private-hostname *\n".encode())
    if case == "changed_lease":
        read.side_effect = [
            f"0 {_MAC} {_IP} private-hostname *\n".encode(),
            f"0 {_MAC} 192.0.2.110 private-hostname *\n".encode(),
        ]
    monkeypatch.setattr(privileged, "priv_read_async", read)
    answer = await device_network_state.describe_device_dhcp_gateway(
        "Laptop", _MAC, "en"
    )
    assert answer["success"] is (case == "match")
    assert "private-hostname" not in str(answer) and "hidden-hostname" not in str(
        answer
    )
    if case == "match":
        assert answer["data"]["gateway_options"] == ["192.0.2.1", "192.0.2.2"]
        assert answer["data"]["classless_routes_logged"]
        assert answer["data"]["lease_ip"] == _IP
        assert answer["data"]["observed_at"] == now.isoformat()
    else:
        assert answer["data"]["gateway_status"] == "unverified"
        assert "192.0.2.1" not in answer["message"]


def test_device_views_preserve_both_targets_in_compound_plan():
    plan = quick_plan_request(
        'DHCP lease for "Office and Lab" and zone change status for Phone', "admin"
    )
    assert isinstance(plan, RoutinePlan)
    assert [(step.target, step.device_view) for step in plan.steps] == [
        ("Office and Lab", "dhcp_lease"),
        ("Phone", "zone_change"),
    ]


@pytest.mark.parametrize("language", ["en", "pl"])
async def test_fixed_ipv4_options_refresh_and_bound_the_panel_candidates(
    monkeypatch, language
):
    state = static_ip.StaticIpState(
        device_mac=_MAC,
        zone_id="iot",
        supported=True,
        reason=None,
        static_ip=None,
        current_ip=_IP,
        range_start="192.0.2.3",
        range_end="192.0.2.30",
        free_addresses=[f"192.0.2.{i}" for i in range(3, 10)],
        current_ip_pinnable=True,
    )
    read = AsyncMock(return_value=state)
    monkeypatch.setattr(static_ip, "describe", read)
    first = await describe_static_ip_options("Laptop", _MAC, language)
    assert first["data"]["candidate_ipv4"] == state.free_addresses[:5]
    assert first["data"]["current_ip_pinnable"]
    assert _IP in first["message"]
    assert "192.0.2.8" not in first["message"]

    state.free_addresses.clear()
    state.current_ip_pinnable = False
    second = await describe_static_ip_options("Laptop", _MAC, language)
    assert second["success"]
    assert second["data"]["candidate_ipv4"] == []
    assert _IP not in second["message"]
    assert read.await_count == 2
    assert all(call.args == (_MAC,) for call in read.await_args_list)


@pytest.mark.parametrize("reason", ["zone_admin", "vlan_mode", None])
async def test_fixed_ipv4_options_distinguish_unsupported_and_unavailable(
    monkeypatch, reason
):
    state = static_ip.StaticIpState(
        device_mac=_MAC,
        zone_id="admin",
        supported=False,
        reason=reason,
        static_ip=None,
        current_ip=None,
        range_start=None,
        range_end=None,
    )
    read = AsyncMock(
        **({"return_value": state} if reason else {"side_effect": OSError})
    )
    monkeypatch.setattr(static_ip, "describe", read)
    answer = await describe_static_ip_options("Laptop", _MAC, "en")
    assert answer["success"] is bool(reason)
    assert answer["data"].get("reason") == reason
    assert "candidate_ipv4" not in answer["data"]


@pytest.mark.parametrize(
    "prompt",
    [
        "Pokaż dostępne stałe adresy IP dla LAPTOP?",
        "Which static IPv4 address can I set for LAPTOP?",
    ],
)
def test_fixed_ipv4_options_match_read_intent(prompt):
    result = quick_plan_request(prompt, "admin")
    assert result is not None
    assert result.operation == "get_device"
    assert result.device_view == "static_ip_options"
    assert result.target == "LAPTOP"
