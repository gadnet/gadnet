import asyncio
import os
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call

import pytest

from api.admin import dashboard_panel_refresher
from api.admin.dashboards import anomaly
from api.admin.voice import (
    dhcp_pool_status,
    dhcp_reservations,
    ips_history,
    security_status,
)
from api.admin.voice.assistant_context import Inventory
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.help_catalog import READ_EXAMPLES
from api.admin.voice.status_reads import read_status
from api.cache.advanced_cache import advanced_cache
from api.core import config, database
from api.detection import anomaly_detector
from api.detection.anomaly_detector import INDEX_ANOMALY_ALERT
from api.detection.enforcement_gate import IPS_ENFORCER_ACTOR
from api.infrastructure.system import subprocess_manager
from api.monitoring import dashboard_health
from api.network import dhcp_verification, firewall
from api.network.dns_filter import dnssec_probe, echconfig_verifier, unbound_utils
from api.network.dns_filter.dns_protocol_manager import dns_protocol_manager
from api.network.dns_filter.dns_protocol_models import (
    DNSProtocolSettings,
    ResolverHealthStatus,
    UpstreamProtocol,
    UpstreamResolver,
)
from api.network.dns_filter.manager import dns_filter_manager
from api.network.dns_filter.models import DNSFilterSettings
from api.network.netfilter import backend
from api.network.zones.services.dhcp_service import DHCPService


@pytest.mark.parametrize(
    ("question", "operation"),
    [
        ("Pokaż ustawienia IPS", "get_ips_config"),
        ("Show IPS settings", "get_ips_config"),
        ("Jaki jest tryb IPS?", "get_ips_config"),
        ("What is the IPS mode?", "get_ips_config"),
        ("Ile zapisano aktywnych blokad IPS?", "get_ips_blocked_inventory"),
        ("How many active IPS blocks are saved?", "get_ips_blocked_inventory"),
    ],
)
def test_ips_questions_select_specific_read(question, operation):
    assert quick_plan_request(question, "admin").operation == operation


@pytest.mark.parametrize(
    ("question", "period"),
    [
        *((prompt, None) for prompt in READ_EXAMPLES["get_ips_drop_history"]),
        ("Czy IPS dzisiaj coś zablokował?", "today"),
        ("Ile blokad urządzeń IPS zapisał dziś?", "today"),
        ("Did IPS block any devices today?", "today"),
        ("How many IPS device blocks were recorded today?", "today"),
        ("Kiedy była ostatnia blokada IPS?", "last_7_days"),
        ("When did IPS last block a device?", "last_7_days"),
    ],
)
def test_ips_audit_questions_select_the_period(question, period):
    command = quick_plan_request(question, "admin")
    assert command is not None
    assert (command.operation, command.target) == ("get_ips_drop_history", period)


async def test_ips_history_classifies_saved_outcomes_and_partial_coverage(monkeypatch):
    clock = datetime(2026, 10, 25, 1, 30, tzinfo=UTC)

    class FixedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock.astimezone(tz)

    def row(event_id, event_type, result, *, at=clock):
        return {
            "event_id": event_id,
            "event_type": event_type,
            "timestamp": at.isoformat(),
            "username": IPS_ENFORCER_ACTOR,
            "details": {
                "target_mac": "02:00:00:00:00:01",
                "actions": {"drop_rule": result, "move_to_isolation": "ok"},
            },
        }

    applied = "threat_enforcement_applied"
    records = [
        row("installed", applied, "rule-1", at=clock - timedelta(minutes=2)),
        row("failed", applied, "error:private"),
        row("disabled", applied, "disabled"),
        row("dry", "threat_enforcement_dryrun", None),
        row("skip", "threat_enforcement_skipped_no_corroboration", None),
        row("old", applied, "rule-2", at=clock - timedelta(hours=5)),
        row("newer", applied, "rule-3", at=clock - timedelta(minutes=1)),
        row("days-old", applied, "rule-4", at=clock - timedelta(days=3)),
        row("missing-action", applied, None),
        None,
    ]
    keys = [
        f"security_event:{record['event_id'] if record else 'missing'}"
        for record in records
    ]
    index = AsyncMock(return_value=[(key, clock.timestamp() * 10**9) for key in keys])
    stored = dict(zip(keys, records, strict=True))
    read = AsyncMock(side_effect=lambda batch: [stored[key] for key in batch])
    monkeypatch.setattr(ips_history, "datetime", FixedClock)
    monkeypatch.setattr(
        ips_history, "WeeklySchedule", lambda: SimpleNamespace(timezone="Europe/Warsaw")
    )
    monkeypatch.setattr(
        ips_history, "get_db", lambda: SimpleNamespace(mget_primary=read)
    )
    monkeypatch.setattr(ips_history, "read_scored_index", index)
    monkeypatch.setattr(ips_history, "_cached_outcomes", {})
    monkeypatch.setattr(ips_history, "_cached_outcomes_until", 0.0)

    answer = await read_status("get_ips_drop_history", "pl", target="today")
    assert answer.success and answer.details == {
        "period": "today",
        "from_time": "2026-10-25T00:00:00+02:00",
        "through": clock.isoformat(),
        "recorded_drop_rules": 2,
        "drop_rules_not_installed": 2,
        "simulated_decisions": 1,
        "audit_rows_scanned": 10,
        "observation_complete": False,
        "latest_recorded_drop_at": "2026-10-25T01:29:00+00:00",
    }
    assert "odczyt audytu był częściowy" in answer.message.lower()
    assert "private" not in answer.model_dump_json()
    assert "02:00:00:00:00:01" not in answer.model_dump_json()
    read.assert_awaited_once_with(keys)
    assert index.await_args.kwargs["primary_only"] is True
    assert (
        index.await_args.args[1]
        == datetime(2026, 10, 24, 22, tzinfo=UTC).timestamp() * 10**9
    )

    rolling = await read_status("get_ips_drop_history", "en")
    assert rolling.success and rolling.details["recorded_drop_rules"] == 3
    assert rolling.details["period"] == "last_24h"
    assert read.await_args_list == [call(keys), call(keys[-2:])]

    weekly = await read_status("get_ips_drop_history", "en", target="last_7_days")
    assert weekly.success and weekly.details["recorded_drop_rules"] == 4
    assert weekly.details["latest_recorded_drop_at"] == "2026-10-25T01:29:00+00:00"
    assert "Latest recorded device DROP found" in weekly.message
    assert weekly.details["from_time"] == (clock - timedelta(days=7)).isoformat()

    monkeypatch.setattr(ips_history, "_RECORD_LIMIT", 4)
    index.return_value = index.return_value[:5]
    capped = await read_status("get_ips_drop_history", "en")
    assert capped.details["audit_rows_scanned"] == 4
    assert not capped.details["observation_complete"]
    assert "partial" in capped.message
    assert index.await_args.kwargs["count"] == 5

    monkeypatch.setattr(ips_history, "_cached_outcomes", {})
    monkeypatch.setattr(ips_history, "_BATCH_SIZE", 2)
    index.return_value = index.return_value[:4]

    async def read_timing_out(batch):
        if batch != keys[:2]:
            raise TimeoutError
        return [stored[key] for key in batch]

    read.side_effect = read_timing_out
    timed = await read_status("get_ips_drop_history", "en")
    assert timed.success and timed.details["audit_rows_scanned"] == 2
    assert timed.details["recorded_drop_rules"] == 1
    assert not timed.details["observation_complete"]

    index.return_value = []
    empty = await read_status("get_ips_drop_history", "en")
    assert empty.success and empty.details["observation_complete"]
    assert empty.details["recorded_drop_rules"] == 0
    assert empty.details["latest_recorded_drop_at"] is None
    index.side_effect = OSError("Redis unavailable")
    missing = await read_status("get_ips_drop_history", "en")
    assert not missing.success and missing.details == {}


async def test_ips_history_tracks_index_changes_and_expires_classifications(
    monkeypatch,
):
    clock = [100.0]
    stamp = datetime.now(UTC)
    sequence = stamp.timestamp() * 10**9
    old, new = "security_event:old", "security_event:new"

    def row(identifier, rule):
        return {
            "event_id": identifier,
            "event_type": "threat_enforcement_applied",
            "timestamp": stamp.isoformat(),
            "username": IPS_ENFORCER_ACTOR,
            "details": {"actions": {"drop_rule": rule}},
        }

    stored = {old: row("old", "rule-1"), new: row("new", "disabled")}
    read = AsyncMock(side_effect=lambda keys: [stored[key] for key in keys])
    index = AsyncMock(return_value=[(old, sequence)])
    monkeypatch.setattr(ips_history, "_cached_outcomes", {})
    monkeypatch.setattr(ips_history, "_cached_outcomes_until", 0.0)
    monkeypatch.setattr(
        ips_history, "time", SimpleNamespace(monotonic=lambda: clock[0])
    )
    monkeypatch.setattr(ips_history, "read_scored_index", index)
    monkeypatch.setattr(
        ips_history, "get_db", lambda: SimpleNamespace(mget_primary=read)
    )

    result = await read_status("get_ips_drop_history", "en")
    assert result.details["recorded_drop_rules"] == 1
    assert result.details["observation_complete"]
    index.return_value = [(new, sequence)]
    result = await read_status("get_ips_drop_history", "en")
    assert result.details["recorded_drop_rules"] == 0
    assert result.details["drop_rules_not_installed"] == 1
    assert index.await_count == 2
    assert read.await_args_list == [call([old]), call([new])]

    stored[new] = row("new", "rule-2")
    result = await read_status("get_ips_drop_history", "en")
    assert result.details["drop_rules_not_installed"] == 1
    assert read.await_count == 2
    clock[0] += ips_history._CACHE_TTL_SECONDS
    result = await read_status("get_ips_drop_history", "en")
    assert result.details["recorded_drop_rules"] == 1
    assert result.details["observation_complete"]
    assert read.await_args_list == [call([old]), call([new]), call([new])]


async def test_ips_configuration_preserves_public_gate_settings(monkeypatch):
    expected = {
        "enforcement_mode": "dry_run",
        "auto_critical": True,
        "auto_types": ["port_scan"],
        "auto_expire_hours": 3,
        "require_tier_agreement": True,
        "enforcement_zones": ["*"],
        "portscan_detection_enabled": True,
        "bruteforce_detection_enabled": False,
    }
    monkeypatch.setattr(
        anomaly,
        "_current_ips_posture",
        lambda: {**expected, "portscan_allow_sources": ["private-source"]},
    )
    result = await read_status("get_ips_config", "pl")
    assert result.success and result.details == expected
    assert "wszystkie strefy" in result.message
    assert "private-source" not in result.model_dump_json()


async def test_ips_inventory_distinguishes_empty_redis_and_read_failure(monkeypatch):
    now = datetime.now(UTC)
    expiry = now + timedelta(hours=1)

    def rule(rule_id, **overrides):
        return {
            "rule_id": rule_id,
            "chain": "FORWARD",
            "action": "DROP",
            "created_at": now - timedelta(hours=2),
            "created_by": IPS_ENFORCER_ACTOR,
            "source_mac": "02:1a:2b:3c:4d:5e",
            "expires_at": expiry,
            **overrides,
        }

    records = {
        "firewall_rule:private-a": rule("private-a"),
        "firewall_rule:private-b": rule(
            "private-b", source_mac="02-1A-2B-3C-4D-5E", expires_at=None
        ),
        "firewall_rule:private-c": rule(
            "private-c", expires_at=now - timedelta(hours=1)
        ),
        "firewall_rule:private-d": rule("private-d", created_by="admin"),
        "firewall_rule:private-e": rule("private-e", action="ACCEPT"),
    }
    keys = list(records)
    scan = AsyncMock(
        side_effect=[
            (17, keys[:2]),
            (0, keys[1:]),
            (0, []),
            ConnectionError("private-error"),
        ]
    )
    read = AsyncMock(side_effect=lambda batch: [records[key] for key in batch])
    monkeypatch.setattr(
        firewall, "db", SimpleNamespace(scan_primary=scan, mget_primary=read)
    )

    inventory = await read_status("get_ips_blocked_inventory", "en")
    assert inventory.success and inventory.details == {
        "unexpired_saved_rules": 2,
        "identified_source_devices": 1,
        "next_expiry_at": expiry.isoformat(timespec="seconds"),
    }
    assert "saved IPS block rules" in inventory.message
    assert "private-" not in inventory.model_dump_json()
    assert "4d:5e" not in inventory.model_dump_json().lower()
    assert (
        sorted(key for invocation in read.await_args_list for key in invocation.args[0])
        == keys
    )

    empty = await read_status("get_ips_blocked_inventory", "pl")
    assert empty.success and empty.details["unexpired_saved_rules"] == 0
    failed = await read_status("get_ips_blocked_inventory", "en")
    assert not failed.success and not failed.details
    assert (
        "unavailable" in failed.message
        and "private-error" not in failed.model_dump_json()
    )


@pytest.mark.parametrize(
    "question",
    [
        "Pokaż wynik ostatniej kontroli zapory stref",
        "Kiedy wykonano ostatnią kontrolę zapory stref?",
        "Czy ostatnia kontrola zapory stref wykryła problemy?",
        "When was the last zone enforcement check?",
        "Show the scheduled zone firewall check result",
    ],
)
def test_scheduled_zone_enforcement_questions_select_recorded_read(question):
    assert (
        quick_plan_request(question, "admin").operation == "get_zone_enforcement_check"
    )


async def test_zone_enforcement_reads_latest_completed_record_and_reports_age(
    monkeypatch, tmp_path
):
    path = tmp_path / "zone-enforcement.log"
    monkeypatch.setattr(security_status, "_ZONE_ENFORCEMENT_LOG", path)
    operation = "get_zone_enforcement_check"

    path.write_bytes(b"private rule data\n" * 800 + b"7 checks run, 0 failure(s)\n")
    current = await read_status(operation, "pl")
    assert current.success and current.details["checks"] == 7
    assert current.details["failures"] == 0
    assert current.details["older_than_expected"] is False
    assert "Bieżący stan zapory" in current.message
    assert "private" not in current.model_dump_json()

    path.write_bytes(b"7 checks run, 9 failure(s)\n")
    old = (datetime.now(UTC) - timedelta(minutes=90)).timestamp()
    os.utime(path, (old, old))
    historical = await read_status(operation, "en")
    assert historical.success and historical.details["failures"] == 9
    assert historical.details["age_seconds"] >= 5400
    assert historical.details["older_than_expected"] is True
    assert "older than expected" in historical.message


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"UNDETERMINED: private output\n",
        b"7 checks run, 0 failure(s)",
        b"7 checks run, 0 failure(s)\nprivate appended data\n",
    ],
)
async def test_zone_enforcement_refuses_partial_or_unsupported_report(
    monkeypatch, tmp_path, content
):
    path = tmp_path / "zone-enforcement.log"
    path.write_bytes(content)
    monkeypatch.setattr(security_status, "_ZONE_ENFORCEMENT_LOG", path)
    report = await read_status("get_zone_enforcement_check", "en")
    assert not report.success and not report.details
    assert "unavailable" in report.message and "private" not in report.model_dump_json()


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="no no-follow support")
async def test_zone_enforcement_does_not_follow_log_links(monkeypatch, tmp_path):
    path = tmp_path / "zone-enforcement.log"
    other = tmp_path / "other"
    other.write_bytes(b"7 checks run, 0 failure(s)\n")
    path.symlink_to(other)
    monkeypatch.setattr(security_status, "_ZONE_ENFORCEMENT_LOG", path)

    report = await read_status("get_zone_enforcement_check", "en")
    assert not report.success and not report.details


@pytest.mark.parametrize(
    "question",
    [
        "Które strefy nie mają ochrony IPv6?",
        "Pokaż ostrzeżenia IPv6 dla stref",
        "Which zones lack IPv6 protection?",
        "Check zone IPv6 warnings",
    ],
)
def test_zone_ipv6_warning_questions_select_a_read(question):
    assert quick_plan_request(question, "admin").operation == "get_zone_ipv6_warnings"


async def test_zone_ipv6_warnings_read_primary_on_each_request(monkeypatch):
    from api.admin.routes import zones

    read_index = AsyncMock(return_value={"iot", "guest"})
    read_flags = AsyncMock(
        side_effect=[
            [
                {"zone_id": "guest", "zone_name": "Guest", "reason": "subnet_v6_unset"},
                {"zone_id": "different", "zone_name": "private mismatched record"},
            ],
            [None, None],
            ConnectionError("private message"),
        ]
    )
    monkeypatch.setattr(
        zones,
        "db",
        SimpleNamespace(smembers_confirmed=read_index, mget_primary=read_flags),
    )

    first = await read_status("get_zone_ipv6_warnings", "pl")
    assert first.success
    assert first.details == {
        "read_complete": False,
        "warnings_found": 1,
        "zones": ["guest"],
    }
    assert "Guest (brak prefiksu IPv6)" in first.message
    assert "niekompletny" in first.message
    assert "private" not in first.model_dump_json()
    read_index.assert_awaited_once_with(
        "zones:ipv6_unprotected:index", primary_only=True
    )
    read_flags.assert_awaited_once_with(
        ["zone_ipv6_unprotected:guest", "zone_ipv6_unprotected:iot"]
    )

    expired = await read_status("get_zone_ipv6_warnings", "en")
    assert expired.success
    assert expired.details == {"read_complete": True, "warnings_found": 0, "zones": []}
    assert "no retained IPv6 zone warnings" in expired.message
    assert "Current firewall enforcement requires a separate check" in expired.message

    unavailable = await read_status("get_zone_ipv6_warnings", "en")
    assert not unavailable.success
    assert unavailable.details == {
        "read_complete": False,
        "warnings_found": None,
        "zones": [],
    }
    assert "private" not in unavailable.model_dump_json()


@pytest.mark.parametrize(
    "question",
    [
        "Jaki jest limit dzierżaw DHCP?",
        "Ile dzierżaw obsłuży serwer DHCP?",
        "Ile maksymalnie dzierżaw może obsłużyć DHCP?",
        "Pokaż globalny limit dzierżaw DHCP",
        "Ile aktywnych dzierżaw ma DHCP?",
        "Czy DHCP osiągnął limit?",
        "What is the DHCP lease limit?",
        "How many leases can the DHCP server handle?",
        "How many active DHCP leases are there?",
        "Has the DHCP server reached its lease limit?",
    ],
)
def test_dhcp_lease_limit_questions_do_not_select_a_zone_pool(question):
    command = quick_plan_request(question, "admin")
    assert command.operation == "get_dhcp_lease_limit"
    assert command.target is None


@pytest.mark.parametrize(
    ("contents", "limit"),
    [
        ("# dhcp-lease-max=100\n dhcp-lease-max = 200 # managed\n", 200),
        ("dhcp-lease-max=0", 0),
        ("# dhcp-lease-max=150\n", None),
        ("dhcp-lease-max=150\ndhcp-lease-max=200", None),
        ("dhcp-lease-max", None),
        ("dhcp-lease-max=2147483648", None),
        ("dhcp-lease-max=-5", None),
        ("dhcp-lease-max=120 devices", None),
    ],
)
async def test_dhcp_lease_limit_returns_only_one_saved_value(
    monkeypatch, contents, limit
):
    reader = AsyncMock(return_value=contents + "\ndhcp-host=private-client")
    monkeypatch.setattr(dhcp_pool_status, "_read_base_config", reader)
    monkeypatch.setattr(
        dhcp_pool_status, "read_leased_ipv4_addresses", AsyncMock(side_effect=OSError)
    )
    for language in ("pl", "en"):
        result = await read_status("get_dhcp_lease_limit", language)
        assert result.success == (limit is not None)
        assert result.details == (
            {"max_leases": limit, "basis": "saved_dnsmasq_config"}
            if limit is not None
            else {}
        )
        assert "private-client" not in result.model_dump_json()
    assert reader.await_count == 2


async def test_dhcp_lease_limit_reports_unreadable_main_config(monkeypatch):
    monkeypatch.setattr(
        dhcp_pool_status, "_read_base_config", AsyncMock(side_effect=OSError("private"))
    )
    monkeypatch.setattr(
        dhcp_pool_status, "read_leased_ipv4_addresses", AsyncMock(side_effect=OSError)
    )
    result = await read_status("get_dhcp_lease_limit", "en")
    assert not result.success and not result.details
    assert "private" not in result.message


@pytest.mark.parametrize("language", ["pl", "en"])
@pytest.mark.parametrize("config_available", [True, False])
@pytest.mark.parametrize("addresses", [set(), {0xC0000201, 0xC0000202}])
async def test_dhcp_lease_limit_reports_ipv4_count_separately(
    monkeypatch, language, config_available, addresses
):
    config = AsyncMock(return_value="dhcp-lease-max=100")
    if not config_available:
        config.side_effect = OSError
    leases = AsyncMock(return_value=addresses)
    monkeypatch.setattr(dhcp_pool_status, "_read_base_config", config)
    monkeypatch.setattr(dhcp_pool_status, "read_leased_ipv4_addresses", leases)

    response = await read_status("get_dhcp_lease_limit", language)

    assert response.success
    expected = {
        "active_ipv4_lease_addresses": len(addresses),
        "lease_basis": "main_dnsmasq_lease_file",
    }
    if config_available:
        expected.update(max_leases=100, basis="saved_dnsmasq_config")
        uncertainty = (
            "Liczba dostępnych adresów pozostaje niepotwierdzona."
            if language == "pl"
            else "the number of available addresses unconfirmed."
        )
        assert uncertainty in response.message
    assert response.details == expected
    config.assert_awaited_once()
    leases.assert_awaited_once()


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Jaki jest czas dzierżawy DHCP?", None),
        ("Na jak długo DHCP przydziela adresy?", None),
        ("Jak długo trwa dzierżawa DHCP w strefie gości?", "gości"),
        ("Pokaż okres dzierżawy DHCP w strefie „Biuro i dom”", "Biuro i dom"),
        ("What is the DHCP lease duration?", None),
        ("How long does a DHCP lease last in the zone Guest?", "Guest"),
    ],
)
def test_dhcp_lease_duration_resolves_questions_separately_from_pool_size(
    prompt, target
):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_dhcp_lease_duration"
    assert command.target == target


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Pokaż bramy w konfiguracji DHCP", None),
        ("Jaką bramę podaje DHCP?", None),
        ("Jaką bramę wysyła DHCPv4 klientom w strefie gości?", "gości"),
        ("What gateway does DHCP advertise?", None),
        ("Which default gateway does the DHCP server send in the Guest zone?", "Guest"),
    ],
)
def test_dhcp_gateway_question_routes_to_saved_options(prompt, target):
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_dhcp_gateway_options"
    assert command.target == target


async def test_dhcp_gateway_options_read_only_supported_includes(monkeypatch, tmp_path):
    zones = [
        SimpleNamespace(zone_id="guest", zone_name="Guest", bridge_name="br-guest"),
        SimpleNamespace(zone_id="iot", zone_name="IoT", bridge_name="br-iot"),
    ]
    monkeypatch.setattr(
        dhcp_pool_status,
        "load_zone_inventory",
        AsyncMock(
            return_value=Inventory(
                zones=[{"id": zone.zone_id, "name": zone.zone_name} for zone in zones],
                zone_records=zones,
            )
        ),
    )
    monkeypatch.setattr(DHCPService, "DHCP_CONFIG_DIR", str(tmp_path))
    monkeypatch.setattr(
        dhcp_pool_status,
        "_read_base_config",
        AsyncMock(return_value=f"conf-dir={tmp_path},*.conf\ndhcp-option=3,192.0.2.1"),
    )
    config = tmp_path / "zone.conf"
    config.write_text(
        "dhcp-option-force=tag:zone_guest,tag:br-guest,option:router,192.0.2.3,0.0.0.0\n"
        "dhcp-option=tag:zone_iot,option:router\n"
        "dhcp-option=tag:zone_guest,vendor:example,3,ignored\n"
        "dhcp-option=tag:zone_guest,option:dns-server,192.0.2.53\n",
        encoding="utf-8",
    )
    result = await read_status("get_dhcp_gateway_options", "en", target="Guest")
    assert result.success
    assert result.details["untagged_options"][0]["addresses"] == ["192.0.2.1"]
    assert result.details["zones"] == [
        {
            "id": "guest",
            "name": "Guest",
            "options": [
                {
                    "tags": ["zone_guest", "br-guest"],
                    "addresses": ["192.0.2.3", "0.0.0.0"],
                    "directive": "dhcp-option-force",
                }
            ],
        }
    ]
    assert "address selected by dnsmasq" in result.message
    assert "specific lease" in result.message
    omitted = await read_status("get_dhcp_gateway_options", "en", target="IoT")
    assert "omit router option" in omitted.message
    config.write_text("dhcp-option=tag:zone_guest,3,192.0.2.4\n", encoding="utf-8")
    refreshed = await read_status("get_dhcp_gateway_options", "en", target="Guest")
    assert "192.0.2.4" in refreshed.message
    config.write_text("dhcp-optsfile=/missing-options\n", encoding="utf-8")
    unavailable = await read_status("get_dhcp_gateway_options", "en")
    assert not unavailable.success


@pytest.mark.parametrize("target", [None, "gości"])
async def test_dhcp_lease_duration_reads_explicit_ipv4_ranges(
    monkeypatch, target, tmp_path
):
    zones = [
        SimpleNamespace(zone_id="guest", zone_name="Guest"),
        SimpleNamespace(zone_id="iot", zone_name="IoT"),
    ]
    monkeypatch.setattr(
        dhcp_pool_status,
        "load_zone_inventory",
        AsyncMock(
            return_value=Inventory(
                zones=[{"id": zone.zone_id, "name": zone.zone_name} for zone in zones],
                zone_records=zones,
            )
        ),
    )
    monkeypatch.setattr(
        dhcp_pool_status,
        "_read_base_config",
        AsyncMock(
            return_value=f"conf-dir={tmp_path},*.conf\n"
            "dhcp-range=tag:zone_guest,192.0.2.10,192.0.2.29,12h\n"
            "dhcp-hostsfile=/not-needed-for-duration\n"
            "dhcp-host=private-client"
        ),
    )
    monkeypatch.setattr(DHCPService, "DHCP_CONFIG_DIR", str(tmp_path))
    (tmp_path / "included.conf").write_text(
        "dhcp-range=set:zone_guest,192.0.2.30,192.0.2.49,255.255.255.0,infinite\n"
        "dhcp-range=set:zone_guest,::,constructor:br-guest,ra-stateless,64,3d\n"
        "dhcp-range=set:zone_iot,192.0.2.60,192.0.2.69,255.255.255.0\n",
        encoding="utf-8",
    )
    (tmp_path / "guest.disabled").write_text(
        "dhcp-range=set:zone_guest,192.0.2.80,192.0.2.89,90m\n", encoding="utf-8"
    )

    result = await read_status("get_dhcp_lease_duration", "pl", target=target)
    assert result.success
    expected = [
        {
            "zone_id": "guest",
            "zone_name": "Guest",
            "lease_durations": ["12h", "infinite"],
        }
    ]
    if target is None:
        expected.append({"zone_id": "iot", "zone_name": "IoT"})
    dhcp_pool_status.load_zone_inventory.assert_awaited_once_with(primary_only=True)
    assert result.details == {"basis": "saved_dnsmasq_ipv4_ranges", "zones": expected}
    assert "12 h, bezterminowo" in result.message and "3 d" not in result.message
    assert "private-client" not in result.model_dump_json()


async def test_dhcp_lease_duration_requires_complete_saved_reads(monkeypatch, tmp_path):
    zone = SimpleNamespace(zone_id="guest", zone_name="Guest")
    monkeypatch.setattr(
        dhcp_pool_status,
        "load_zone_inventory",
        AsyncMock(return_value=Inventory(zone_records=[zone])),
    )
    read_config = AsyncMock(
        side_effect=[
            OSError("private"),
            f"conf-dir={tmp_path / 'missing'},*.conf\n"
            "dhcp-range=tag:zone_guest,192.0.2.10,192.0.2.29,12h",
        ]
    )
    monkeypatch.setattr(DHCPService, "DHCP_CONFIG_DIR", str(tmp_path / "missing"))
    monkeypatch.setattr(dhcp_pool_status, "_read_base_config", read_config)
    for _ in range(2):
        result = await read_status("get_dhcp_lease_duration", "en")
        assert not result.success and not result.details
        assert "private" not in result.message


@pytest.mark.parametrize("target", [None, "gości"])
async def test_dhcp_pool_counts_distinct_active_addresses_in_saved_ranges(
    monkeypatch, tmp_path, target
):
    from api.infrastructure.system import privileged

    zones_dir = tmp_path / "zones"
    zones_dir.mkdir()
    monkeypatch.setattr(DHCPService, "DHCP_CONFIG_DIR", str(zones_dir))
    zones = [
        SimpleNamespace(zone_id="guest", zone_name="Guest"),
        SimpleNamespace(zone_id="isolation", zone_name="Isolation"),
    ]
    monkeypatch.setattr(
        dhcp_pool_status,
        "load_zone_inventory",
        AsyncMock(
            return_value=Inventory(
                zones=[{"id": zone.zone_id, "name": zone.zone_name} for zone in zones],
                zone_records=zones,
            )
        ),
    )
    monkeypatch.setattr(
        dhcp_pool_status,
        "_read_base_config",
        AsyncMock(
            return_value=(
                f"dhcp-hostsdir={tmp_path}\n"
                f"conf-dir={zones_dir},*.conf\n"
                "dhcp-range=tag:zone_isolation,192.0.2.20,192.0.2.29,12h\n"
                "dhcp-host=02:00:00:00:00:02,192.0.2.14,private-duplicate\n"
            )
        ),
    )
    (tmp_path / "guest.conf").write_text(
        "set:zone_guest,02:00:00:00:00:02,192.0.2.14  # duplicate\n"
        "set:zone_guest,02:00:00:00:00:08,192.0.2.13  # private-pending\n"
        "set:zone_guest,02:00:00:00:00:09  # tag only\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(DHCPService, "DHCP_HOSTS_DIR", str(tmp_path))
    (zones_dir / "extra.conf").write_text(
        "dhcp-range=set:zone_guest,192.0.2.10,192.0.2.14,12h\n"
        "dhcp-range=set:zone_guest,::,constructor:br-guest,ra-stateless,64\n",
        encoding="utf-8",
    )
    (zones_dir / "guest.disabled").write_text(
        "dhcp-range=set:zone_guest,192.0.2.30,192.0.2.39,12h\n", encoding="utf-8"
    )
    monkeypatch.setattr(dhcp_verification, "time", SimpleNamespace(time=lambda: 100))
    leases = AsyncMock(
        return_value=(
            b"200 02:00:00:00:00:01 192.0.2.10 private-client *\n"
            b"200 02:00:00:00:00:01 192.0.2.10 private-client *\n"
            b"0 02:00:00:00:00:02 192.0.2.14 private-reservation *\n"
            b"100 02:00:00:00:00:03 192.0.2.12 expired *\n"
            b"200 02:00:00:00:00:04 192.0.2.23 private-other *\n"
            b"duid 00:01:02\n"
            b"200 135501058 2001:db8::1 v6 *\n"
        )
    )
    monkeypatch.setattr(privileged, "priv_read_async", leases)

    result = await read_status("get_dhcp_pool_status", "pl", target=target)
    assert result.success
    guest, *other = result.details["zones"]
    assert guest == {
        "zone_id": "guest",
        "zone_name": "Guest",
        "range_size": 5,
        "ranges": [{"first": "192.0.2.10", "last": "192.0.2.14"}],
        "addresses_leased": 2,
        "addresses_without_recorded_lease": 3,
        "addresses_reserved": 2,
        "addresses_without_lease_or_reservation": 2,
    }
    assert result.details["reservation_sources_read"]
    if target is None:
        assert other[0]["addresses_leased"] == 1
        assert other[0]["addresses_without_recorded_lease"] == 9
    else:
        assert other == []
    dhcp_pool_status.load_zone_inventory.assert_awaited_once_with(primary_only=True)
    assert "private" not in result.model_dump_json()
    assert "02:00:" not in result.model_dump_json()
    assert leases.await_count == 1


def test_saved_reservations_read_configured_gadnet_fragments_without_arbitrary_includes(
    monkeypatch, tmp_path
):
    conf_dir, zones, hosts = [tmp_path / name for name in ("config", "zones", "hosts")]
    for path in (conf_dir, zones, hosts):
        path.mkdir()
    monkeypatch.setattr(dhcp_reservations, "_DNSMASQ_FRAGMENTS", conf_dir)
    legacy = tmp_path / "dhcp-hosts"
    monkeypatch.setattr(dhcp_reservations, "_LEGACY_HOSTS_FILE", legacy)
    legacy.write_text("02:00:00:00:00:05,192.0.2.16,legacy-name\n", encoding="utf-8")
    (conf_dir / "admin-static.conf").write_text(
        "dhcp-host=02:00:00:00:00:01,192.0.2.11,secret-admin,1h\n", encoding="utf-8"
    )
    (zones / "guest.conf").write_text(
        "dhcp-host=02:00:00:00:00:02,192.0.2.12,secret-guest\n"
        f"conf-dir={conf_dir},*.conf\n",
        encoding="utf-8",
    )
    (hosts / "guest").write_text(
        "set:zone_guest,02:00:00:00:00:03,192.0.2.13,[2001:db8::1]\n",
        encoding="utf-8",
    )
    (hosts / ".new-file").write_text("02:00:00:00:00:04,192.0.2.14\n", encoding="utf-8")
    (tmp_path / "ignored.conf").write_text(
        "dhcp-host=02:00:00:00:00:04,192.0.2.15\n", encoding="utf-8"
    )
    from ipaddress import IPv4Address

    saved = dhcp_reservations.read_saved_dhcp_config(
        f"conf-dir={conf_dir},*.conf\nconf-dir={zones},*.conf\n"
        f"dhcp-hostsdir={hosts}\ndhcp-hostsfile={legacy}\n"
        f"conf-file={tmp_path / 'ignored.conf'}\n",
        zones,
        hosts,
    )
    assert saved.addresses == {
        int(IPv4Address(f"192.0.2.{suffix}")) for suffix in (11, 12, 13, 16)
    }
    assert not saved.range_sources_read
    assert not saved.reservation_sources_read
    assert "192.0.2.15" not in saved.contents


async def test_dhcp_pool_reports_partial_reservations_without_a_combined_count(
    monkeypatch,
):
    zone = SimpleNamespace(zone_id="guest", zone_name="Guest")
    monkeypatch.setattr(
        dhcp_pool_status,
        "load_zone_inventory",
        AsyncMock(return_value=Inventory(zone_records=[zone])),
    )
    monkeypatch.setattr(
        dhcp_pool_status,
        "_read_base_config",
        AsyncMock(
            return_value=(
                "dhcp-range=tag:zone_guest,192.0.2.10,192.0.2.14,12h\n"
                "dhcp-host=02:00:00:00:00:01,192.0.2.10\n"
                "dhcp-hostsfile=/unknown-hosts\n"
            )
        ),
    )
    monkeypatch.setattr(
        dhcp_pool_status, "read_leased_ipv4_addresses", AsyncMock(return_value=set())
    )
    result = await read_status("get_dhcp_pool_status", "en")
    assert result.success and not result.details["reservation_sources_read"]
    (row,) = result.details["zones"]
    assert row["addresses_reserved"] == 1
    assert "addresses_without_lease_or_reservation" not in row
    assert "reservation readings are incomplete" in result.message


@pytest.mark.parametrize("include_enabled", [False, True])
async def test_dhcp_pool_uses_only_readable_enabled_includes(
    monkeypatch, tmp_path, include_enabled
):
    zone = SimpleNamespace(zone_id="guest", zone_name="Guest")
    zone_dir = tmp_path / "zones"
    zone_dir.mkdir()
    stray = tmp_path / "not-included.conf"
    stray.write_text("dhcp-range=tag:zone_guest,192.0.2.10,192.0.2.14,12h\n")
    (zone_dir / "guest.conf").symlink_to(stray)
    monkeypatch.setattr(DHCPService, "DHCP_CONFIG_DIR", str(zone_dir))
    monkeypatch.setattr(
        dhcp_pool_status,
        "load_zone_inventory",
        AsyncMock(return_value=Inventory(zone_records=[zone])),
    )
    base = "dhcp-range=tag:zone_guest,192.0.2.30,192.0.2.39,12h\n"
    if include_enabled:
        base += f"conf-dir={zone_dir},*.conf\n"
    monkeypatch.setattr(
        dhcp_pool_status, "_read_base_config", AsyncMock(return_value=base)
    )
    monkeypatch.setattr(
        dhcp_pool_status, "read_leased_ipv4_addresses", AsyncMock(return_value=set())
    )
    result = await read_status("get_dhcp_pool_status", "en")
    if include_enabled:
        assert not result.success and not result.details
        assert "configuration could not be read completely" in result.message
    else:
        assert result.success
        assert result.details["zones"][0]["range_size"] == 10
    assert "192.0.2.10" not in result.message


@pytest.mark.parametrize(
    "fragment",
    [
        "dhcp-range=tag:zone_guest,192.0.2.14,192.0.2.10,12h",
        "dhcp-range=tag:zone_guest,192.0.2.10,192.0.2.14,12h\n"
        "dhcp-range=tag:zone_guest,192.0.2.12,192.0.2.16,12h",
    ],
)
async def test_dhcp_pool_rejects_reversed_and_overlapping_ranges(monkeypatch, fragment):
    zone = SimpleNamespace(zone_id="guest", zone_name="Guest")
    monkeypatch.setattr(
        dhcp_pool_status,
        "load_zone_inventory",
        AsyncMock(return_value=Inventory(zone_records=[zone])),
    )
    monkeypatch.setattr(
        dhcp_pool_status, "_read_base_config", AsyncMock(return_value=fragment)
    )
    monkeypatch.setattr(
        dhcp_pool_status, "read_leased_ipv4_addresses", AsyncMock(return_value=set())
    )
    result = await read_status("get_dhcp_pool_status", "en")
    assert not result.success and result.details == {}
    assert "Saved IPv4 range unavailable" in result.message


async def test_dhcp_pool_uses_saved_range_but_reports_failed_lease_read(monkeypatch):
    from api.infrastructure.system import privileged

    zone = SimpleNamespace(zone_id="guest", zone_name="Guest")
    monkeypatch.setattr(
        dhcp_pool_status,
        "load_zone_inventory",
        AsyncMock(return_value=Inventory(zone_records=[zone])),
    )
    monkeypatch.setattr(
        dhcp_pool_status,
        "_read_base_config",
        AsyncMock(return_value="dhcp-range=tag:zone_guest,192.0.2.10,192.0.2.14,12h"),
    )
    monkeypatch.setattr(
        privileged, "priv_read_async", AsyncMock(return_value=b"malformed")
    )
    result = await read_status("get_dhcp_pool_status", "en")
    assert result.success and result.details["zones"][0]["range_size"] == 5
    assert "addresses_leased" not in result.details["zones"][0]
    assert "Lease readings unavailable" in result.message


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_firewall_engine_reads_current_service_marker(
    monkeypatch, tmp_path, language
):
    marker = tmp_path / "private-path"
    monkeypatch.setattr(backend, "_marker_path", lambda: str(marker))
    monkeypatch.setattr(backend, "_is_dev_host", lambda: True)
    monkeypatch.setattr(backend, "configured_backend", lambda: "nftables")
    marker.write_text("nft\n", encoding="ascii")

    recorded = await read_status("get_firewall_backend", language)
    assert recorded.success and recorded.details == {
        "configured_backend": "nftables",
        "recorded_backend": "nftables",
    }
    assert "nftables" in recorded.message

    marker.write_text("iptables\n", encoding="ascii")
    unavailable = await read_status("get_firewall_backend", language)
    assert unavailable.success and unavailable.details["recorded_backend"] is None
    assert "private-path" not in unavailable.model_dump_json()
    assert "iptables" not in unavailable.message


@pytest.mark.parametrize(
    "question",
    [
        "Jakie mosty są monitorowane?",
        "Co ile router sprawdza stan?",
        "Which bridges are monitored?",
        "What is the dashboard panel refresh timeout?",
    ],
)
def test_health_settings_questions_select_configuration_read(question):
    assert (
        quick_plan_request(question, "admin").operation == "get_health_check_settings"
    )


async def test_health_settings_distinguish_configured_and_observed_bridges(monkeypatch):
    checker = dashboard_health.dashboard_health_checker
    selection = AsyncMock(return_value=([], "saved"))
    monkeypatch.setattr(checker, "read_bridge_selection", selection)
    monkeypatch.setattr(dashboard_health, "ALL_BRIDGES", ["br-lan", "br-guest"])
    cache = AsyncMock(
        return_value={
            "timestamp": (datetime.now(UTC) - timedelta(seconds=2)).isoformat(),
            "checks": {"bridges": {"bridges": {"br-lan": "up"}, "debug": "private"}},
        }
    )
    monkeypatch.setattr(advanced_cache, "get", cache)
    monkeypatch.setattr(
        dashboard_panel_refresher, "refresh_interval_seconds", lambda: 34
    )
    monkeypatch.setattr(
        dashboard_panel_refresher, "panel_refresh_timeout_seconds", lambda: 11
    )

    answer = await read_status("get_health_check_settings", "pl")

    selection.assert_awaited_once_with(strict=True)
    cache.assert_awaited_once_with("cache:admin:dashboard:panel:health_checks")
    assert answer.success and answer.details["configured_bridges"] == []
    assert answer.details["bridge_selection_source"] == "saved"
    assert answer.details["last_bridge_check"]["bridges"] == {"br-lan": "up"}
    assert answer.details["configured_refresh_interval_seconds"] == 34
    assert answer.details["configured_panel_timeout_seconds"] == 11
    assert "private" not in answer.model_dump_json()


async def test_health_settings_do_not_substitute_defaults_on_read_error(monkeypatch):
    checker = dashboard_health.dashboard_health_checker
    selection = AsyncMock(side_effect=RuntimeError("private storage error"))
    monkeypatch.setattr(checker, "read_bridge_selection", selection)
    cache = AsyncMock(
        return_value={
            "timestamp": (datetime.now(UTC) - timedelta(hours=12)).isoformat(),
            "checks": {"bridges": {"bridges": {"br-lan": "up"}}},
        }
    )
    monkeypatch.setattr(advanced_cache, "get", cache)

    answer = await read_status("get_health_check_settings", "en")

    assert "configured_bridges" not in answer.details
    assert "last_bridge_check" not in answer.details
    assert "could not be verified" in answer.message and "unavailable" in answer.message
    assert "private" not in answer.model_dump_json()


@pytest.mark.parametrize(
    ("operation", "component", "status"),
    [
        ("get_router_health", None, None),
    ],
)
async def test_dashboard_health_exposes_reported_components(
    monkeypatch, operation, component, status
):
    payload = {
        "timestamp": datetime.now(UTC).isoformat(),
        "overall_status": "degraded",
        "checks": {
            "firewall": {"status": "initializing", "details": {"private": "command"}},
            "bridges": {"status": "down", "message": "private names"},
            "redis": {"status": "healthy"},
            "security_monitor": {"status": "error", "reason": "check_exception"},
            "wifi": {"status": "disabled"},
            "unbound": {"status": "healthy"},
            "dnsmasq": {"status": "healthy"},
            "unbound_resolver": {"status": "healthy"},
        },
    }
    read = AsyncMock(return_value=payload)
    monkeypatch.setattr(advanced_cache, "get", read)
    runtime = AsyncMock()
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", runtime)

    reply = await read_status(operation, "en")

    assert reply.success
    assert "private" not in reply.model_dump_json()
    assert len(reply.speech_text) < 320
    if component is not None:
        assert reply.details["services"] == {component: status}
        assert "overall_status" not in reply.details
    else:
        assert reply.details["overall_status"] == "degraded"
        assert reply.details["services"]["security_monitor"] == "unknown"
        assert reply.details["services"]["wifi"] == "disabled"
        assert len(reply.details["services"]) == 8
        assert "Network bridges" in reply.message
    read.assert_awaited_once_with("cache:admin:dashboard:panel:health_checks")
    runtime.assert_not_called()


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_firewall_health_projects_live_state_without_dashboard_cache(
    monkeypatch, language
):
    checker = dashboard_health.dashboard_health_checker
    healthy = {
        "status": "healthy",
        "forward_rule_count": 8,
        "zone_chains": {"PRIVATE_ZONE": "present"},
    }
    read = AsyncMock(
        side_effect=[
            healthy,
            {
                "status": "degraded",
                "reason": "forward_flushed",
                "forward_rule_count": 1,
            },
            {**healthy, "zone_chains": {}},
            {"status": "initializing", "reason": "ruleset_loading"},
            {"status": "warning", "reason": "firewall_disabled"},
            {"status": "degraded", "reason": "zone_chains_missing"},
            {
                "status": "degraded",
                "reason": "iptables_probe_failed",
                "details": {"stderr": "PRIVATE"},
            },
            OSError("PRIVATE"),
        ]
    )
    monkeypatch.setattr(checker, "_check_firewall", read)
    panel_cache = AsyncMock(
        return_value={"checks": {"firewall": {"status": "healthy"}}}
    )
    monkeypatch.setattr(advanced_cache, "get", panel_cache)

    for status in (
        "healthy",
        "degraded",
        "partial",
        "initializing",
        "disabled",
        "degraded",
        "unavailable",
        "unavailable",
    ):
        result = await read_status("get_firewall_health", language)
        assert result.details["status"] == status
        assert result.details["basis"] == "live_firewall_check"
        assert result.success == (status != "unavailable")
        assert "PRIVATE" not in result.model_dump_json()
    assert read.await_count == 8
    assert read.await_args_list == [call(max_age=0.0)] * 8
    panel_cache.assert_not_awaited()


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_redis_health_checks_primary_each_time_even_with_healthy_panel_cache(
    monkeypatch, language
):
    cache = AsyncMock(
        return_value={
            "timestamp": datetime.now(UTC).isoformat(),
            "checks": {"redis": {"status": "healthy"}},
        }
    )
    monkeypatch.setattr(advanced_cache, "get", cache)
    ping = AsyncMock(side_effect=[True, OSError("private Redis error"), True])
    fallback = AsyncMock(return_value=True)
    monkeypatch.setattr(
        database,
        "get_db",
        lambda: SimpleNamespace(
            use_redis=False,
            redis_backend=SimpleNamespace(client=SimpleNamespace(ping=ping)),
            file_backend=SimpleNamespace(ping=fallback),
        ),
    )

    for expected in ("responding", "no_reply", "responding"):
        result = await read_status("get_redis_health", language)
        assert result.details["basis"] == "primary_redis_ping"
        assert result.details["probe"] == expected
        assert result.success == (expected == "responding")
        assert ("latency_ms" in result.details) == result.success
        assert "private" not in result.model_dump_json()
    assert ping.await_count == 3
    cache.assert_not_awaited()
    fallback.assert_not_awaited()


async def test_redis_health_distinguishes_unavailable_primary_from_a_failed_probe(
    monkeypatch,
):
    monkeypatch.setattr(
        database,
        "get_db",
        lambda: SimpleNamespace(use_redis=False, redis_backend=None),
    )
    result = await read_status("get_redis_health", "en")
    assert not result.success
    assert result.details == {"basis": "primary_redis_ping", "probe": "unavailable"}


async def test_live_redis_health_check_cancels_a_stalled_ping(monkeypatch):
    cancelled = asyncio.Event()

    async def stalled():
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    monkeypatch.setattr(
        database,
        "get_db",
        lambda: SimpleNamespace(
            redis_backend=SimpleNamespace(client=SimpleNamespace(ping=stalled))
        ),
    )
    result = await asyncio.wait_for(read_status("get_redis_health", "en"), timeout=2)
    assert not result.success and result.details["probe"] == "no_reply"
    assert cancelled.is_set()


@pytest.mark.parametrize("available", [True, False])
async def test_dns_runtime_uses_local_service_status_when_cache_is_missing(
    monkeypatch, available
):
    monkeypatch.setattr(security_status.sys, "platform", "linux")
    monkeypatch.setattr(advanced_cache, "get", AsyncMock(return_value=None))
    monkeypatch.setattr(
        dnssec_probe, "probe_local_dns_replies", AsyncMock(return_value=None)
    )
    run = AsyncMock(
        side_effect=(
            [
                (0, b"private output", b""),
                (3, b"", b"private output"),
                FileNotFoundError("private path"),
            ]
            if available
            else OSError("private command error")
        )
    )
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", run)

    result = await security_status.dns_runtime_snapshot("en")

    assert [call.args[0] for call in run.await_args_list] == [
        ["/sbin/rc-service", name, "status"]
        for name in ("unbound", "dnsmasq", "unbound-resolver")
    ]
    assert "private" not in result.model_dump_json()
    assert result.success is available
    if available:
        assert result.details == {
            "services": {
                "unbound": "running",
                "dnsmasq": "stopped",
                "unbound_resolver": "unknown",
            },
            "basis": "openrc_service_status",
        }
        assert "The local DNS probe is unavailable" in result.message
    else:
        assert result.details == {}


@pytest.mark.parametrize(
    ("status", "language", "expected"),
    [
        ("ok", "en", "rules were applied during application startup"),
        ("failed", "pl", "Nie udało się zastosować reguł DNS"),
        ("skipped", "en", "synchronization was skipped"),
    ],
)
async def test_dns_runtime_reports_startup_filter_apply_separately(
    monkeypatch, status, language, expected
):
    from api.startup import lifespan

    monkeypatch.setattr(
        dnssec_probe, "probe_local_dns_replies", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(
        lifespan,
        "STARTUP_PHASES",
        {"3.6": {"status": status, "duration_ms": 42, "error": "private path"}},
    )
    service = security_status._reply(
        "get_dns_runtime", ["Unbound running"], {"services": {"unbound": "running"}}
    )
    monkeypatch.setattr(
        security_status, "_dns_service_snapshot", AsyncMock(return_value=service)
    )

    result = await security_status.dns_runtime_snapshot(language)

    assert result.success and result.details["services"] == service.details["services"]
    assert result.details["startup_dns_apply"] == {
        "status": status,
        "duration_ms": 42,
    }
    assert expected in result.message and "Unbound running" in result.speech_text
    assert "private" not in result.model_dump_json()


@pytest.mark.parametrize("checks", [{}, {"dnsmasq": {"status": "healthy"}}])
async def test_overall_health_requires_all_component_evidence_for_healthy_status(
    monkeypatch,
    checks,
):
    read = AsyncMock(
        return_value={
            "timestamp": datetime.now(UTC).isoformat(),
            "overall_status": "healthy",
            "checks": checks,
        }
    )
    monkeypatch.setattr(advanced_cache, "get", read)
    reply = await read_status("get_router_health", "en")
    assert reply.success is bool(checks)
    if checks:
        assert reply.details["overall_status"] == "unknown"
    else:
        assert reply.details == {}
    assert "unknown" in reply.message


@pytest.mark.parametrize("dhcp_only", [False, True])
async def test_dns_runtime_uses_panel_snapshot_without_exposing_raw_health(
    monkeypatch, dhcp_only
):
    monkeypatch.setattr(
        security_status, "_read_openrc_service_state", AsyncMock(return_value="unknown")
    )
    monkeypatch.setattr(
        dnssec_probe, "probe_local_dns_replies", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(
        security_status, "_standard_dhcp_ipv4_socket", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(
        dhcp_verification, "read_leased_ipv4_addresses", AsyncMock(side_effect=OSError)
    )
    payload = {
        "timestamp": (datetime.now(UTC) - timedelta(seconds=5)).isoformat(),
        "checks": {
            "unbound": {
                "status": "error",
                "reason": "check_exception",
                "message": "private error",
            },
            "unbound_resolver": {"status": "error", "reason": "resolver_not_running"},
            "dnsmasq": {"status": "healthy"},
            "redis": {"status": "error"},
        },
    }
    read = AsyncMock(return_value=payload)
    monkeypatch.setattr(advanced_cache, "get", read)
    reader = (
        security_status.dhcp_runtime_snapshot
        if dhcp_only
        else security_status.dns_runtime_snapshot
    )

    result = await reader("pl")

    assert result.success
    assert result.details["services"] == (
        {"dnsmasq": "healthy"}
        if dhcp_only
        else {"unbound": "unknown", "dnsmasq": "healthy", "unbound_resolver": "error"}
    )
    assert 5 <= result.details["measurement_age_seconds"] < 10
    assert "private" not in result.model_dump_json()
    read.assert_awaited_once_with("cache:admin:dashboard:panel:health_checks")


@pytest.mark.parametrize("language", ["pl", "en"])
async def test_dns_runtime_keeps_running_service_separate_from_live_reply(
    monkeypatch, language
):
    monkeypatch.setattr(security_status.sys, "platform", "linux")
    services = AsyncMock(
        side_effect=["running"] * 3 + ["crashed", "running", "running"]
    )
    cache = AsyncMock()
    monkeypatch.setattr(security_status, "_read_openrc_service_state", services)
    monkeypatch.setattr(advanced_cache, "get", cache)
    replies = AsyncMock(
        side_effect=[
            {
                "resolver": dnssec_probe.LocalDnsObservation("answered", 0),
                "policy_front": dnssec_probe.LocalDnsObservation("resolver_error", 2),
            },
            {
                "resolver": dnssec_probe.LocalDnsObservation("empty", 0),
                "policy_front": dnssec_probe.LocalDnsObservation("unavailable"),
            },
        ]
    )
    monkeypatch.setattr(dnssec_probe, "probe_local_dns_replies", replies)

    before = await read_status("get_dns_runtime", language)
    after = await read_status("get_dns_runtime", language)

    assert before.details["services"]["unbound"] == "running"
    assert before.details["local_dns_replies"]["resolver"]["status"] == "answered"
    assert before.details["local_dns_replies"]["policy_front"] == {
        "status": "resolver_error",
        "rcode": 2,
    }
    assert after.details["services"]["unbound"] == "crashed"
    assert after.details["local_dns_replies"]["resolver"]["status"] == "empty"
    assert after.details["local_dns_replies"]["policy_front"]["status"] == "unavailable"
    assert replies.await_count == 2
    cache.assert_not_awaited()


@pytest.mark.parametrize("host", ["127.0.0.1", "192.0.2.2"])
async def test_local_dns_probe_stays_on_configured_loopback_services(monkeypatch, host):
    monkeypatch.setattr(
        dnssec_probe,
        "get_config",
        lambda: SimpleNamespace(dns=SimpleNamespace(UNBOUND_RESOLVER_PORT=5354)),
    )
    monkeypatch.setattr(
        dnssec_probe,
        "_get_system_value",
        lambda key, *_: {"UNBOUND_HOST": host, "UNBOUND_PORT": 5353}[key],
    )
    query = AsyncMock(
        side_effect=[
            dnssec_probe._DnsReply(0, 0, True),
            dnssec_probe._DnsReply(0, 0, False),
        ]
    )
    monkeypatch.setattr(dnssec_probe, "_query_local_dns", query)

    result = await dnssec_probe.probe_local_dns_replies()

    assert result["resolver"].status == "answered"
    assert result["policy_front"].status == (
        "empty" if host == "127.0.0.1" else "unavailable"
    )
    expected_endpoints = [None, (host, 5353)] if host == "127.0.0.1" else [None]
    assert [
        entry.kwargs["endpoint"] for entry in query.await_args_list
    ] == expected_endpoints


@pytest.mark.parametrize("age", [90, -20, None])
async def test_dns_runtime_rejects_stale_future_or_missing_samples(monkeypatch, age):
    monkeypatch.setattr(
        security_status, "_read_openrc_service_state", AsyncMock(return_value="unknown")
    )
    monkeypatch.setattr(
        security_status, "_standard_dhcp_ipv4_socket", AsyncMock(return_value=None)
    )
    monkeypatch.setattr(
        dhcp_verification, "read_leased_ipv4_addresses", AsyncMock(side_effect=OSError)
    )
    monkeypatch.setattr(config, "_get_system_value", lambda *args: 90)
    timestamp = (
        (datetime.now(UTC) - timedelta(seconds=age)).isoformat()
        if age is not None
        else None
    )
    monkeypatch.setattr(
        advanced_cache,
        "get",
        AsyncMock(
            return_value={
                "timestamp": timestamp,
                "checks": {"dnsmasq": {"status": "healthy"}},
            }
        ),
    )

    result = await security_status.dhcp_runtime_snapshot("en")

    assert not result.success and result.details == {}


@pytest.mark.parametrize(
    ("service", "socket_result", "leases", "expected"),
    [
        (0, (0, b"UNCONN 0 0 0.0.0.0:67 0.0.0.0:*", b""), {1, 2}, ("running", True, 2)),
        (3, (0, b"", b""), set(), ("stopped", False, 0)),
        (8, (1, b"", b"private error"), None, ("starting", None, None)),
    ],
)
async def test_dhcp_runtime_reads_independent_live_sources(
    monkeypatch, service, socket_result, leases, expected
):
    monkeypatch.setattr(security_status, "sys", SimpleNamespace(platform="linux"))
    cache = AsyncMock(
        side_effect=AssertionError("current service state should take priority")
    )
    monkeypatch.setattr(advanced_cache, "get", cache)
    command = AsyncMock(
        side_effect=[(service, b"private process output", b""), socket_result]
    )
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", command)
    lease_read = (
        AsyncMock(side_effect=OSError("private file path"))
        if leases is None
        else AsyncMock(return_value=leases)
    )
    monkeypatch.setattr(dhcp_verification, "read_leased_ipv4_addresses", lease_read)

    result = await read_status("get_dhcp_runtime", "en")

    assert result.success
    assert (
        result.details.get("openrc_dnsmasq"),
        result.details.get("standard_udp_socket_present"),
        result.details.get("active_ipv4_lease_addresses"),
    ) == expected
    assert "A new lease from a client remains unverified" in result.message
    assert "private" not in result.model_dump_json()
    assert command.await_args_list[1].args[0][-1] == "sport = :bootps"
    cache.assert_not_awaited()


@pytest.mark.asyncio
async def test_dns_projection_reports_settings_without_target_identifiers(monkeypatch):
    from api.network.dns_filter import dnsmasq_fallback
    from api.startup import lifespan

    protocol = DNSProtocolSettings(dnssec_enabled=False)
    filtering = DNSFilterSettings(safe_search_usernames=["private-name"])
    load = AsyncMock(return_value=filtering)
    monkeypatch.setattr(
        dns_protocol_manager, "get_settings", AsyncMock(return_value=protocol)
    )
    monkeypatch.setattr(dns_filter_manager, "get_settings", load)
    monkeypatch.setattr(
        dnsmasq_fallback, "dnsmasq_fallback_state", AsyncMock(return_value="loaded")
    )
    monkeypatch.setattr(lifespan, "STARTUP_PHASES", {"3.8": {"status": "ok"}})
    reader = AsyncMock(
        return_value=(0, b". IN forward +i 192.0.2.1 2001:db8::1\n", b"")
    )
    monkeypatch.setattr(subprocess_manager, "run_command_with_timeout", reader)

    snapshot = await security_status.dns_protection_snapshot("en")

    assert snapshot.details["dnssec"] == "off"
    assert snapshot.details["safe_search"] == "scoped"
    assert snapshot.details["dnsmasq_fallback"] == "loaded"
    assert snapshot.details["startup_dns_check"] == "ok"
    assert snapshot.details["active_root_forwarder_count"] == 2
    assert "192.0.2.1" not in snapshot.model_dump_json()
    reader.assert_any_await(
        [
            "doas",
            "/opt/gadnet/scripts/security/gadnet-priv.sh",
            "unbound-control",
            "-c",
            unbound_utils.resolver_conf_path(),
            "list_forwards",
        ],
        timeout=1.0,
        quiet_timeout=True,
    )
    assert "Dnsmasq has loaded the watchdog fallback servers" in snapshot.message
    assert "private-name" not in snapshot.model_dump_json()
    load.assert_awaited_once_with(for_policy_apply=True)


@pytest.mark.parametrize(
    ("language", "question", "counts", "connected", "expected"),
    [
        (
            "pl",
            "Czy DNS jest szyfrowany?",
            {"dot": 3},
            True,
            "Zaobserwowano szyfrowane",
        ),
        ("en", "Is DNS encrypted?", {"udp": 4}, True, "Unencrypted upstream"),
        (
            "en",
            "Is upstream DNS encrypted right now?",
            {"dot": 2, "udp": 1},
            True,
            "Encrypted and unencrypted",
        ),
        (
            "pl",
            "Czy mam szyfrowany DNS?",
            {"other": 1},
            True,
            "nie pozwala potwierdzić szyfrowania",
        ),
        (
            "en",
            "Is the router actually using encrypted DNS?",
            {},
            True,
            "no recent upstream replies",
        ),
        (
            "pl",
            "Czy nadrzędny DNS jest szyfrowany?",
            {},
            False,
            "Pomiar transportu do nadrzędnego DNS jest niedostępny",
        ),
    ],
)
async def test_dns_encryption_answers_only_from_relevant_sources(
    monkeypatch, language, question, counts, connected, expected
):
    from api.network.dns_filter import dnsmasq_fallback
    from api.network.dns_filter.upstream_transport import (
        UpstreamTransportSnapshot,
        upstream_transport_observer,
    )

    configured = DNSProtocolSettings(upstream_protocol=UpstreamProtocol.DOT)
    saved = AsyncMock(return_value=(configured, "redis"))
    filter_settings = AsyncMock()
    monkeypatch.setattr(dns_protocol_manager, "read_settings", saved)
    monkeypatch.setattr(dns_filter_manager, "get_settings", filter_settings)
    monkeypatch.setattr(
        dnsmasq_fallback, "dnsmasq_fallback_state", AsyncMock(return_value="loaded")
    )
    monkeypatch.setattr(
        upstream_transport_observer,
        "snapshot",
        lambda: UpstreamTransportSnapshot(
            counts, 1234 if counts else None, 180, connected
        ),
    )
    command = quick_plan_request(question, "admin")
    assert (command.operation, command.target) == ("get_dns_protection", "transport")
    result = await read_status(command.operation, language, target=command.target)
    assert result.success and expected in result.message
    assert result.details["configured_transport"] == "dot"
    assert result.details["configuration_source"] == "redis"
    assert result.details["dnsmasq_fallback"] == "loaded"
    assert "SafeSearch" not in result.message and "DNSSEC" not in result.message
    if counts:
        assert result.details["upstream_transport_observed"]["counts"] == counts
    else:
        assert "upstream_transport_observed" not in result.details
    saved.assert_awaited_once_with()
    filter_settings.assert_not_awaited()


@pytest.mark.parametrize(
    ("report", "count"),
    [
        ("", 0),
        ("office.example. IN forward 192.0.2.2\n", 0),
        (". IN forward 192.0.2.1 192.0.2.1\noffice.example. IN forward 192.0.2.2\n", 1),
        (". IN forward +i 192.0.2.1 2001:db8::1\n", 2),
        (". IN forward +i\n", None),
        (". IN forward 192.0.2.1\n. IN forward 192.0.2.2\n", None),
        ("error unavailable\n", None),
    ],
)
def test_root_forwarder_report_distinguishes_empty_and_unavailable(report, count):
    assert security_status._root_forwarder_count(report) == count


@pytest.mark.parametrize(
    "prompt",
    ["Czy resolver przekazuje zapytania DNS?", "Is Unbound forwarding DNS queries?"],
)
def test_short_root_forwarding_questions(prompt):
    assert quick_plan_request(prompt, "admin").operation == "get_dns_protection"


@pytest.mark.parametrize("fallback_marker", [True, False, None])
@pytest.mark.parametrize("collector_connected", [True, False])
@pytest.mark.asyncio
async def test_dns_projection_distinguishes_startup_file_from_live_transport(
    monkeypatch, tmp_path, fallback_marker, collector_connected
):
    from api.network.dns_filter.upstream_transport import (
        UpstreamTransportSnapshot,
        upstream_transport_observer,
    )

    conf = tmp_path / "forward-upstream.conf"
    if fallback_marker is not None:
        header = (
            unbound_utils.STARTUP_PLAIN_DNS_FALLBACK_HEADER
            if fallback_marker
            else "# Managed forwarding settings"
        )
        conf.write_text(f"{header}\nforward-addr: 192.0.2.1\n", encoding="utf-8")
    monkeypatch.setattr(unbound_utils, "resolver_forward_conf_path", lambda: conf)
    monkeypatch.setattr(
        dns_protocol_manager,
        "get_settings",
        AsyncMock(return_value=DNSProtocolSettings()),
    )
    monkeypatch.setattr(
        dns_filter_manager, "get_settings", AsyncMock(return_value=DNSFilterSettings())
    )
    monkeypatch.setattr(
        upstream_transport_observer,
        "snapshot",
        lambda: UpstreamTransportSnapshot({}, None, 180, collector_connected),
    )
    monkeypatch.setattr(
        security_status, "_read_root_forwarder_count", AsyncMock(return_value=None)
    )

    snapshot = await security_status.dns_protection_snapshot("en")

    assert snapshot.details.get("startup_plain_fallback_marker") is fallback_marker
    expected = (
        "The resolver stream has no recent upstream replies"
        if collector_connected
        else "Observation of upstream DNS transport is unavailable"
    )
    assert expected in snapshot.message
    assert "upstream_transport_observed" not in snapshot.details
    assert "active_root_forwarder_count" not in snapshot.details
    assert "active default forwarders could not be checked" in snapshot.message
    assert "192.0.2.1" not in snapshot.model_dump_json()
    if fallback_marker is None:
        assert "configuration is unavailable" in snapshot.message


@pytest.mark.asyncio
async def test_dns_projection_reports_observed_encryption_and_plain_replies(
    monkeypatch,
):
    from api.network.dns_filter.upstream_transport import (
        UpstreamTransportSnapshot,
        upstream_transport_observer,
    )

    monkeypatch.setattr(
        dns_protocol_manager,
        "get_settings",
        AsyncMock(return_value=DNSProtocolSettings()),
    )
    monkeypatch.setattr(
        dns_filter_manager, "get_settings", AsyncMock(return_value=DNSFilterSettings())
    )
    monkeypatch.setattr(
        upstream_transport_observer,
        "snapshot",
        lambda: UpstreamTransportSnapshot({"dot": 2, "udp": 1}, 1234, 180, True),
    )

    for language, plain in (("pl", "nieszyfrowany UDP 1"), ("en", "plain UDP 1")):
        result = await security_status.dns_protection_snapshot(language)
        assert "DoT 2" in result.message and plain in result.message
        assert result.details["upstream_transport_observed"]["last_observed_at"] == 1234


@pytest.mark.asyncio
async def test_dot_read_uses_priority_and_only_configured_servers(monkeypatch):
    def upstream(priority, protocol=UpstreamProtocol.DOT, enabled=True):
        return UpstreamResolver(
            name="private-resolver",
            address="192.0.2.1",
            tls_hostname="private-dns.example",
            priority=priority,
            protocol=protocol,
            enabled=enabled,
        )

    settings = DNSProtocolSettings(
        upstream_protocol=UpstreamProtocol.DOT,
        upstream_resolvers=[
            upstream(30),
            upstream(1, enabled=False),
            upstream(10, protocol=UpstreamProtocol.DOQ),
            upstream(20),
        ],
    )
    monkeypatch.setattr(
        dns_protocol_manager, "get_settings", AsyncMock(return_value=settings)
    )
    probes = AsyncMock(
        side_effect=[
            ResolverHealthStatus(
                resolver_id="private-id",
                address="192.0.2.1",
                reachable=True,
                tls_valid=True,
                resolves=True,
                probe_status="ok",
            ),
            TimeoutError,
        ]
    )
    monkeypatch.setattr(dns_protocol_manager, "check_resolver_health", probes)

    result = await read_status("get_dot_upstream_health", "en")

    targets = [call.args[0] for call in probes.await_args_list]
    assert [r.priority for r in targets] == [10, 20]
    assert all(r.protocol == UpstreamProtocol.DOT for r in targets)
    assert settings.upstream_resolvers[2].protocol == UpstreamProtocol.DOQ
    assert result.details == {
        "attempted": 2,
        "tls_validated": 1,
        "dns_replies": 1,
        "dns_probe_disabled": 0,
        "unavailable": 1,
        "basis": "direct_dot_probe",
    }
    assert "Unbound forwarding is unverified" in result.message
    assert "private-" not in result.model_dump_json()
    assert "192.0.2.1" not in result.model_dump_json()


@pytest.mark.asyncio
async def test_dot_read_skips_probes_in_plain_mode(monkeypatch):
    settings = DNSProtocolSettings(upstream_protocol=UpstreamProtocol.PLAIN)
    monkeypatch.setattr(
        dns_protocol_manager, "get_settings", AsyncMock(return_value=settings)
    )
    probes = AsyncMock()
    monkeypatch.setattr(dns_protocol_manager, "check_resolver_health", probes)

    result = await read_status("get_dot_upstream_health", "pl")

    assert result.details == {"configured_upstream": "plain"}
    probes.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("age", [5, 600, -60, None])
async def test_anomaly_unavailable_counts_are_not_replaced_with_zero(monkeypatch, age):
    sec = SimpleNamespace(IPS_ENFORCEMENT_MODE="dry_run")
    monkeypatch.setattr(config, "get_config", lambda: SimpleNamespace(security=sec))
    timestamp = (
        (datetime.now(UTC) - timedelta(seconds=age)).isoformat()
        if age is not None
        else None
    )
    stats = {
        "system_status": "running",
        "active_alerts": 0,
        "snapshot_timestamp": timestamp,
    }
    monkeypatch.setattr(
        anomaly_detector, "get_detection_stats", AsyncMock(return_value=stats)
    )

    snapshot = await security_status.anomaly_snapshot("pl")

    assert snapshot.details["ips_mode"] == "dry_run"
    if age == 5:
        assert snapshot.details["active_alerts"] == 0
        assert snapshot.details["detector_state"] == "running"
    else:
        assert "active_alerts" not in snapshot.details
        assert "detector_state" not in snapshot.details


@pytest.mark.parametrize(
    ("age", "distribution", "total", "expected"),
    [
        (3, {"critical": 2}, 2, {"critical": 2, "high": 0, "medium": 0, "low": 0}),
        (3, {}, 0, {"critical": 0, "high": 0, "medium": 0, "low": 0}),
        (3, None, 0, None),
        (3, {"critical": 1}, 2, None),
        (3, {"high": True}, 1, None),
        (600, {"critical": 2}, 2, None),
        (-5, {"critical": 2}, 2, None),
    ],
)
async def test_anomaly_alert_severity_uses_fresh_consistent_open_counts(
    monkeypatch, age, distribution, total, expected
):
    stats = {
        "snapshot_timestamp": (datetime.now(UTC) - timedelta(seconds=age)).isoformat(),
        "active_alerts": total,
        "active_severity_distribution": distribution,
        "severity_distribution": {"critical": 400},
        "source": "private-device",
    }
    read = AsyncMock(return_value=stats)
    monkeypatch.setattr(anomaly_detector, "get_detection_stats", read)
    result = await security_status.anomaly_alerts_snapshot("pl")

    assert result.success == (expected is not None)
    assert result.details.get("active_severity_distribution") == expected
    assert "private-device" not in result.model_dump_json()
    read.assert_awaited_once()


@pytest.mark.parametrize(
    ("prompt", "severity"),
    [
        *((prompt, None) for prompt in READ_EXAMPLES["get_security_anomaly_alerts"]),
        ("Czy są krytyczne alerty bezpieczeństwa?", "critical"),
        ("Ile mam wysokich alertów bezpieczeństwa?", "high"),
        ("How many high severity open security alerts are there?", "high"),
        ("Are there any medium severity security anomaly alerts?", "medium"),
        ("Show low severity security alerts", "low"),
    ],
)
def test_security_anomaly_questions_choose_scope_and_severity(prompt, severity):
    command = quick_plan_request(prompt, "admin")
    assert command is not None
    assert (command.operation, command.target) == (
        "get_security_anomaly_alerts",
        severity,
    )


async def test_security_anomaly_count_uses_published_subset_and_severity(monkeypatch):
    stats = {
        "snapshot_timestamp": datetime.now(UTC).isoformat(),
        "active_alerts": 7,
        "active_severity_distribution": {"critical": 4, "high": 2, "low": 1},
        "active_security_severity_distribution": {"high": 2},
        "source": "private-device",
    }
    read = AsyncMock(return_value=stats)
    monkeypatch.setattr(anomaly_detector, "get_detection_stats", read)
    operation = "get_security_anomaly_alerts"

    summary = await read_status(operation, "pl")
    assert summary.success and summary.details["active_security_alerts"] == 2
    assert summary.details["active_security_severity_distribution"] == {
        "critical": 0,
        "high": 2,
        "medium": 0,
        "low": 0,
    }
    assert "private-device" not in summary.model_dump_json()

    critical = await read_status(operation, "en", target="critical")
    assert critical.success and critical.details["severity"] == "critical"
    assert critical.details["active_security_alerts"] == 0
    assert "active_security_severity_distribution" not in critical.details
    assert "critical severity — 0" in critical.message
    assert (await read_status("get_anomaly_alerts", "en")).details["active_alerts"] == 7
    unfiltered_scope = await read_status("get_anomaly_alerts", "en", target="critical")
    assert unfiltered_scope.success and unfiltered_scope.details["active_alerts"] == 4
    assert unfiltered_scope.details["severity"] == "critical"
    assert "active_severity_distribution" not in unfiltered_scope.details

    stats["active_security_severity_distribution"] = {}
    empty = await read_status(operation, "en")
    assert empty.success and empty.details["active_security_alerts"] == 0
    assert not (await read_status(operation, "pl", target="unknown")).success

    for invalid in (None, {"high": 3}, {"medium": 1}, {"high": True}, {"other": 1}):
        stats["active_security_severity_distribution"] = invalid
        result = await read_status(operation, "pl")
        assert not result.success and result.details == {}

    stats["active_security_severity_distribution"] = {"high": 2}
    for elapsed in (600, -30):
        stats["snapshot_timestamp"] = (
            datetime.now(UTC) - timedelta(seconds=elapsed)
        ).isoformat()
        assert not (await read_status(operation, "en", target="critical")).success


@pytest.mark.parametrize(
    "question",
    [
        "Czy anomalii przybywa?",
        "Czy liczba alertów anomalii spada?",
        "Pokaż trend anomalii",
        "Are anomalies increasing?",
        "Compare anomaly alert counts",
    ],
)
def test_anomaly_trend_intents(question):
    assert quick_plan_request(question, "admin").operation == "get_anomaly_trend"


async def test_anomaly_trend_counts_adjacent_windows_in_one_transaction(monkeypatch):
    through = datetime(2026, 12, 5, 12, tzinfo=UTC)
    midpoint = (through - timedelta(days=1)).timestamp()
    pipe = MagicMock(execute=AsyncMock(return_value=[132, 505]))
    client = MagicMock()
    client.pipeline.return_value.__aenter__.return_value = pipe
    store = SimpleNamespace(
        use_redis=True, redis_backend=SimpleNamespace(client=client)
    )
    monkeypatch.setattr(database, "get_db", lambda: store)

    assert await security_status._indexed_anomaly_counts(through) == (132, 505)
    client.pipeline.assert_called_once_with(transaction=True)
    prior, current = pipe.zcount.call_args_list
    assert current == call(INDEX_ANOMALY_ALERT, midpoint, through.timestamp())
    assert prior.args[:2] == (
        INDEX_ANOMALY_ALERT,
        (through - timedelta(days=2)).timestamp(),
    )
    assert prior.args[2] == pytest.approx(midpoint, abs=1e-6)
    assert prior.args[2] < midpoint
    pipe.execute.assert_awaited_once()


@pytest.mark.parametrize(
    "language, sample, excerpt",
    [
        ("pl", (132, 505), "więcej"),
        ("en", (505, 132), "Fewer"),
        ("en", (9, 9), "unchanged"),
        ("pl", (0, 0), "Brakuje danych"),
        ("en", None, "unavailable"),
    ],
)
async def test_anomaly_trend_uses_live_index_evidence(
    monkeypatch, language, sample, excerpt
):
    counts = AsyncMock(return_value=sample)
    monkeypatch.setattr(security_status, "_indexed_anomaly_counts", counts)

    result = await security_status.anomaly_trend_snapshot(language)

    assert excerpt in result.message
    counts.assert_awaited_once()
    if sample and any(sample):
        assert result.success
        assert result.details["last_24h"] == sample[1]
        assert result.details["previous_24h"] == sample[0]
        assert result.details["difference"] == sample[1] - sample[0]
        assert result.details["through"] == counts.await_args.args[0].isoformat()
    else:
        assert not result.success and not result.details


@pytest.mark.parametrize(
    "question, operation",
    [
        ("Ile wolnych adresów zostało w DHCP?", "get_dhcp_pool_status"),
        ("How many free IP addresses are left in DHCP?", "get_dhcp_pool_status"),
        (
            "Ile adresów zostało w statycznej puli administratora?",
            "get_admin_static_pool",
        ),
        (
            "How many addresses are left in the admin static IPv4 pool?",
            "get_admin_static_pool",
        ),
    ],
)
def test_dhcp_capacity_questions_distinguish_dynamic_and_static_pool(
    question, operation
):
    assert quick_plan_request(question, "admin").operation == operation


@pytest.mark.parametrize("used", [0, 3, 10, None])
async def test_admin_static_pool_reports_only_confirmed_reservation_totals(
    monkeypatch, used
):
    from api.certificates.network.ip_binding import cert_ip_binding_manager

    raw = (
        {"error": "private storage failure"}
        if used is None
        else {
            "range_start": "192.0.2.2",
            "range_end": "192.0.2.11",
            "pool_size": 10,
            "used": used,
            "available": 10 - used,
            "utilization_percent": used * 10,
            "warning": used >= 8,
            "critical": used >= 9.5,
            "certificate_serial": "private record",
        }
    )
    read = AsyncMock(return_value=raw)
    monkeypatch.setattr(cert_ip_binding_manager, "get_pool_utilization", read)

    result = await read_status("get_admin_static_pool", "pl")

    read.assert_awaited_once_with(strict=True)
    assert result.success is (used is not None)
    assert "private" not in result.model_dump_json()
    if used is None:
        assert not result.details and "Brak" in result.message
    else:
        assert result.details["reserved"] == used
        assert result.details["without_recorded_reservation"] == 10 - used


@pytest.mark.parametrize(
    "scenario", ["found", "empty", "partial", "bounded", "unavailable"]
)
async def test_latest_open_anomaly_alert_reads_primary_index(monkeypatch, scenario):
    from api.detection.anomaly_detector import INDEX_ANOMALY_ALERT

    stamp = (datetime.now(UTC) - timedelta(minutes=2)).isoformat()
    alert = {
        "type": "network_anomaly",
        "severity": "medium",
        "detected_at": stamp,
        "description": "private description",
        "metadata": {"source": "private device"},
        "confidence": 0.99,
        "resolved": False,
    }
    limit = security_status._LATEST_ALERT_READ_LIMIT
    records = {
        "found": [{**alert, "resolved": True}, alert],
        "empty": [],
        "partial": [None, alert],
        "bounded": [{**alert, "resolved": True}] * (limit + 1),
        "unavailable": [],
    }[scenario]
    ids = [f"anomaly_alert:private-{index}".encode() for index, _ in enumerate(records)]
    index = AsyncMock(return_value=ids)
    if scenario == "unavailable":
        index.side_effect = RuntimeError("private Redis failure")
    values = AsyncMock(return_value=records[:limit])
    monkeypatch.setattr("api.core.worker_mode.is_separate_worker_mode", lambda: True)
    monkeypatch.setattr(
        "api.core.database.get_db",
        lambda: SimpleNamespace(
            use_redis=True,
            redis_backend=SimpleNamespace(client=SimpleNamespace(zrevrange=index)),
            mget_primary=values,
        ),
    )

    result = await security_status.latest_anomaly_alert_snapshot("en")

    index.assert_awaited_once_with(INDEX_ANOMALY_ALERT, 0, limit)
    assert "private" not in result.model_dump_json()
    assert result.success == (scenario != "unavailable")
    if scenario == "unavailable":
        values.assert_not_awaited()
        assert "unavailable" in result.message
        return
    values.assert_awaited_once_with([key.decode() for key in ids[:limit]])
    assert result.details["observation_complete"] == (scenario in {"found", "empty"})
    assert ("incomplete" in result.message) == (scenario in {"partial", "bounded"})
    selected = result.details["alert"]
    if scenario in {"found", "partial"}:
        assert set(selected) == {"type", "severity", "detected_at", "age_seconds"}
        assert selected["type"] == "network_anomaly"
        assert selected["severity"] == "medium"
        assert selected["detected_at"] == stamp
        assert selected["age_seconds"] >= 120
    else:
        assert selected is None


async def test_latest_open_anomaly_alert_reads_local_detector(monkeypatch):
    from api.detection.anomaly_detector import AnomalySeverity, AnomalyType

    alert = SimpleNamespace(
        type=AnomalyType.TRAFFIC_SPIKE,
        severity=AnomalySeverity.HIGH,
        detected_at=datetime.now(UTC) - timedelta(seconds=3),
        resolved=False,
    )
    read = AsyncMock(return_value=[alert])
    monkeypatch.setattr("api.core.worker_mode.is_separate_worker_mode", lambda: False)
    monkeypatch.setattr(anomaly_detector, "get_active_alerts", read)

    result = await security_status.latest_anomaly_alert_snapshot("pl")

    assert result.success
    assert result.details["alert"]["type"] == "traffic_spike"
    assert "skok natężenia ruchu" in result.message
    read.assert_awaited_once_with()


@pytest.mark.parametrize(
    ("enabled", "trained", "age", "expected"),
    [
        (False, None, 3, "disabled"),
        (True, False, 3, "untrained"),
        (True, True, 3, "trained"),
        (True, None, 3, None),
        (True, True, 600, None),
    ],
)
async def test_anomaly_model_readiness_has_no_claim_of_detection_accuracy(
    monkeypatch, enabled, trained, age, expected
):
    stats = {
        "snapshot_timestamp": (datetime.now(UTC) - timedelta(seconds=age)).isoformat(),
        "ml_enabled": enabled,
        "model_trained": trained,
        "model_stale": True,
        "model_cohorts_total": 2,
        "model_cohorts_trained": int(trained is True),
        "model_cohorts": {"private-zone": {}},
        "accuracy": 99,
    }
    monkeypatch.setattr(
        anomaly_detector, "get_detection_stats", AsyncMock(return_value=stats)
    )
    result = await security_status.anomaly_model_snapshot("en")

    assert result.success == (expected is not None)
    assert result.details.get("model_state") == expected
    if expected == "trained":
        assert result.details["model_stale"] is True
        assert result.details["model_cohorts_trained"] == 1
    else:
        assert "model_stale" not in result.details
    assert "private-zone" not in result.model_dump_json()
    assert "accuracy" not in result.model_dump_json()


@pytest.mark.asyncio
@pytest.mark.parametrize(("hours", "expected"), [(2, True), (48, None)])
async def test_sni_status_only_uses_recent_ech_verdict(monkeypatch, hours, expected):
    security = SimpleNamespace(SNI_MODE="hide", SNI_HIDE_VERIFY_INTERVAL_HOURS=24)
    monkeypatch.setattr(
        config, "get_config", lambda: SimpleNamespace(security=security)
    )
    check = {
        "ts": (datetime.now(UTC) - timedelta(hours=hours)).isoformat(),
        "intact": "true",
        "hostname": "private-probe.test",
        "ech_prefix": "private-record",
    }
    monkeypatch.setattr(
        echconfig_verifier, "get_last_check", AsyncMock(return_value=check)
    )

    snapshot = await security_status.sni_snapshot("en")

    assert snapshot.details["sni_mode"] == "hide"
    assert snapshot.details.get("ech_intact") is expected
    assert "private-" not in snapshot.model_dump_json()


@pytest.mark.parametrize(
    ("task_done", "count", "age"),
    [(False, 0, None), (False, 17, 7), (True, OSError("private Redis error"), 70)],
)
async def test_sni_monitor_distinguishes_worker_state_from_confirmed_writes(
    monkeypatch, task_done, count, age
):
    import importlib

    from api.network.tls_fingerprint import capture

    observer = importlib.import_module("api.network.tls_fingerprint.sni_observer")
    backend = capture.TLSCaptureBackend()
    backend._is_running = True
    backend._capture_task = SimpleNamespace(done=lambda: task_done)
    backend._iface_tasks = {"private-iface": SimpleNamespace(done=lambda: False)}
    monkeypatch.setattr(capture, "tls_capture_backend", backend)
    settings = SimpleNamespace(SNI_MODE="monitor", SNI_MONITOR_RETENTION_HOURS=12)
    monkeypatch.setattr(
        config, "get_config", lambda: SimpleNamespace(security=settings)
    )
    read = AsyncMock(return_value=count)
    if isinstance(count, Exception):
        read.side_effect = count
    monkeypatch.setattr(
        observer,
        "sni_observer",
        SimpleNamespace(retained_count=read, retention_write_age=lambda: age),
    )

    snapshot = await security_status.sni_snapshot("en")

    assert snapshot.details == {
        "sni_mode": "monitor",
        "retention_hours": 12,
        "capture_supervisor_running": not task_done,
        "capture_workers": 0 if task_done else 1,
        "retained_observations": None if isinstance(count, Exception) else count,
        "last_retention_write_age_seconds": age,
    }
    assert ("Redis observation count is unavailable" in snapshot.message) is isinstance(
        count, Exception
    )
    assert "private" not in snapshot.model_dump_json()
    read.assert_awaited_once_with()


def test_qualified_dns_question_preserves_a_following_change():
    plan = quick_plan_request(
        'Sprawdź status DNSSEC i zablokuj urządzenie "Laptop"', "admin"
    )
    assert [step.operation for step in plan.steps] == [
        "get_dns_protection",
        "block_device",
    ]
