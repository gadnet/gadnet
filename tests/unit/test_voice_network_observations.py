from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice import device_traffic_history, network_observations
from api.admin.voice.status_reads import read_status
from api.core.database_keys import DatabaseKeys
from api.network.traffic_accounting import aggregator, collector
from api.network.ui import access


async def test_api_allowlist_reads_without_writes_and_deduplicates(monkeypatch):
    database = SimpleNamespace(
        get=AsyncMock(
            return_value={
                "allowed_networks": [
                    {"cidr": "192.0.2.1/24", "created_by": "private-user"},
                    {
                        "cidr": "198.51.100.0/24",
                        "created_by": "admin",
                        "enabled": False,
                    },
                ],
                "use_static_config": True,
            }
        ),
        set=AsyncMock(),
    )
    security = SimpleNamespace(ALLOWED_NETWORKS=["192.0.2.0/24", "::/0", "ignored"])
    monkeypatch.setattr(access, "db", database)
    monkeypatch.setattr(
        network_observations, "get_config", lambda: SimpleNamespace(security=security)
    )
    result = await read_status("get_api_network_status", "en")
    assert result.success
    assert result.details == {
        "enabled_networks": ["192.0.2.0/24", "::/0"],
        "use_static_config": True,
        "has_unrestricted_rule": True,
    }
    assert "192.0.2.0/24" in result.message
    assert "reachability" in result.message
    assert "private-user" not in result.model_dump_json()
    database.get.assert_awaited_once_with(access.NETWORK_ACCESS_KEY)
    database.set.assert_not_awaited()


@pytest.mark.parametrize("data", [None, {"allowed_networks": "invalid"}])
async def test_missing_or_invalid_api_policy_does_not_initialize_defaults(
    monkeypatch, data
):
    database = SimpleNamespace(get=AsyncMock(return_value=data), set=AsyncMock())
    monkeypatch.setattr(access, "db", database)
    result = await read_status("get_api_network_status", "en")
    assert not result.success
    assert result.details == {}
    assert "unavailable" in result.message
    database.set.assert_not_awaited()


@pytest.mark.parametrize(
    ("address", "use_static", "expected_source"),
    [
        ("192.0.2.9", True, "dynamic"),
        ("2001:db8::9", True, "static"),
        ("2001:db8::9", False, None),
        ("198.51.100.9", True, None),
        ("::ffff:192.0.2.9", True, None),
    ],
)
async def test_api_address_preview_matches_panel_without_initializing_policy(
    monkeypatch, address, use_static, expected_source
):
    settings = {
        "allowed_networks": [
            {"cidr": "192.0.2.0/24", "created_by": "private-user"},
            {"cidr": "198.51.100.0/24", "created_by": "admin", "enabled": False},
        ],
        "use_static_config": use_static,
    }
    read = AsyncMock(return_value=[settings])
    write = AsyncMock()
    monkeypatch.setattr(access, "db", SimpleNamespace(mget_primary=read, set=write))
    monkeypatch.setattr(
        access,
        "get_config",
        lambda: SimpleNamespace(
            security=SimpleNamespace(ALLOWED_NETWORKS=["192.0.2.0/24", "2001:db8::/32"])
        ),
    )
    existing_reader = AsyncMock(return_value=access.NetworkAccessSettings(**settings))
    monkeypatch.setattr(access, "get_network_access_settings", existing_reader)
    result = await read_status("get_api_address_policy", "en", target=address)

    assert result.success
    read.assert_awaited_once_with([access.NETWORK_ACCESS_KEY])
    write.assert_not_awaited()
    existing_reader.assert_not_awaited()
    allowed, network, source = await access.check_ip_allowed(address)
    assert source == expected_source
    assert result.details == {
        "basis": "saved_api_network_policy",
        "ip_address": str(ip_address(address)),
        "allowed": allowed,
        "matched_network": network,
        "source": source,
    }
    assert "private-user" not in result.model_dump_json()


@pytest.mark.parametrize(
    ("address", "read_called"),
    [
        ("192.0.2.9", True),
        ("192.0.2.0/24", False),
        ("fe80::1%wlan0", False),
        (None, False),
    ],
)
async def test_api_address_preview_keeps_unavailable_and_invalid_separate(
    monkeypatch, address, read_called
):
    read = AsyncMock(side_effect=OSError("private Redis error"))
    monkeypatch.setattr(access, "db", SimpleNamespace(mget_primary=read))
    result = await read_status("get_api_address_policy", "en", target=address)
    assert not result.success and result.details == {}
    assert "private" not in result.message
    assert ("policy is unavailable" in result.message) is read_called
    assert bool(read.await_count) is read_called


@pytest.fixture
def traffic_sources(monkeypatch):
    monitoring = SimpleNamespace(
        TRAFFIC_ACCT_MODE="aggregate", traffic_acct_mode_revision=1
    )
    monkeypatch.setattr(
        network_observations,
        "get_config",
        lambda: SimpleNamespace(monitoring=monitoring),
    )
    warning = AsyncMock(return_value=False)
    read = AsyncMock()
    monkeypatch.setattr(collector, "no_byte_accounting_reported", warning)
    monkeypatch.setattr(aggregator.traffic_destinations_aggregator, "summarize", read)
    return monitoring, warning, read


async def test_traffic_summary_reports_observed_totals_only(traffic_sources):
    _, _, read = traffic_sources
    start = "2026-12-02T15:00:00+00:00"
    latest = "2026-12-02T15:20:00+00:00"
    end = "2026-12-02T16:00:00+00:00"
    read.return_value = {
        "summary": {
            "total_bytes_in": 8916,
            "total_bytes_out": 72,
            "top_talker": "private-device",
        },
        "items": [{"ip": "192.0.2.23"}],
        "series": [
            {"start": latest, "bytes_in": 8916, "bytes_out": 72},
            {"start": end, "bytes_in": 0, "bytes_out": 0},
        ],
        "window": {
            "since": start,
            "until": end,
            "bucket_seconds": 300,
            "history_since": latest,
        },
    }
    result = await read_status("get_traffic_summary", "en")
    read.assert_awaited_once_with(
        [DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID],
        hours=1,
        classes=("internet",),
        limit=0,
        direction="both",
        include_destinations=False,
    )
    assert result.details["latest_bucket_start"] == latest
    assert result.details["history_since"] == latest
    assert result.details["bytes_received"] == 8916
    assert result.details["bytes_sent"] == 72
    assert "private-device" not in result.model_dump_json()
    assert "192.0.2.23" not in result.model_dump_json()
    assert "Recording began within this window" in result.message


async def test_traffic_summary_does_not_present_missing_volume_as_zero(traffic_sources):
    monitoring, warning, read = traffic_sources
    monitoring.TRAFFIC_ACCT_MODE = "per-device"
    read.return_value = {"series": []}
    result = await read_status("get_traffic_summary", "en")
    assert read.await_args.args == (None,)
    assert result.details == {"mode": "per-device"}
    assert "No recorded" in result.message
    warning.return_value = True
    read.reset_mock()
    result = await read_status("get_traffic_summary", "en")
    assert "unavailable byte counters" in result.message
    read.assert_not_awaited()
    monitoring.TRAFFIC_ACCT_MODE = "off"
    warning.reset_mock()
    result = await read_status("get_traffic_summary", "en")
    assert "disabled" in result.message
    warning.assert_not_awaited()
    read.assert_not_awaited()


async def test_traffic_summary_rejects_snapshot_during_mode_change(traffic_sources):
    monitoring, _, read = traffic_sources

    async def change_mode(*args, **kwargs):
        monitoring.TRAFFIC_ACCT_MODE = "off"
        monitoring.traffic_acct_mode_revision += 1
        return {"series": [{"bytes_in": 101, "bytes_out": 72}]}

    read.side_effect = change_mode
    result = await read_status("get_traffic_summary", "en")
    assert not result.success
    assert result.details == {}
    assert "No recorded" in result.message


@pytest.mark.parametrize(
    ("mode", "operation", "target", "traffic_class", "classes"),
    [
        (
            "aggregate",
            "get_router_traffic",
            [DatabaseKeys.TRAFFIC_ROUTER_DEVICE_ID],
            "local",
            ("local",),
        ),
        (
            "per-device",
            "get_router_traffic",
            [DatabaseKeys.TRAFFIC_ROUTER_DEVICE_ID],
            None,
            ("internet",),
        ),
        (
            "aggregate",
            "get_traffic_summary",
            [DatabaseKeys.TRAFFIC_AGGREGATE_DEVICE_ID],
            "router",
            ("router",),
        ),
        (
            "per-device",
            "get_traffic_summary",
            None,
            "all",
            ("internet", "local", "router"),
        ),
    ],
)
async def test_traffic_period_uses_the_chosen_scope_and_actual_window(
    traffic_sources, mode, operation, target, traffic_class, classes
):
    monitoring, _, read = traffic_sources
    monitoring.TRAFFIC_ACCT_MODE = mode
    since = "2026-12-01T15:00:00+00:00"
    until = "2026-12-02T15:00:00+00:00"
    read.return_value = {
        "series": [{"start": since, "bytes_in": 100, "bytes_out": 40}],
        "summary": {"total_bytes_in": 100, "total_bytes_out": 40},
        "window": {"since": since, "until": until, "bucket_seconds": 300},
    }

    result = await read_status(
        operation, "en", traffic_hours=24, traffic_class=traffic_class
    )

    assert result.success and result.action == operation
    assert result.details["window_start"] == since
    assert result.details["window_end"] == until
    assert result.details["bytes_sent"] == 40
    assert result.details["traffic_class"] == (traffic_class or "internet")
    label = "Router" if operation == "get_router_traffic" else "Household devices"
    assert result.message.startswith(label)
    assert (
        "2026-12-01 15:00" in result.message
        and "2026-12-02 15:00 UTC" in result.message
    )
    read.assert_awaited_once_with(
        target,
        hours=24,
        classes=classes,
        limit=0,
        direction="both",
        include_destinations=False,
    )


@pytest.mark.parametrize(
    "outcome", ["observed", "empty", "limited", "changed", "aggregate"]
)
async def test_named_device_traffic_retains_the_panel_privacy_and_read_boundaries(
    monkeypatch, traffic_sources, outcome
):
    from api.admin.routes import traffic_destinations
    from api.core.exceptions import HTTPRateLimitError
    from api.infrastructure.logging.audit_logger import audit_logger

    monitoring, _, read = traffic_sources
    monitoring.TRAFFIC_ACCT_MODE = (
        "aggregate" if outcome == "aggregate" else "per-device"
    )
    monitoring.TRAFFIC_ACCT_VIEW_RATE_PER_MIN = 30
    limiter = AsyncMock()
    if outcome == "limited":
        limiter.side_effect = HTTPRateLimitError(detail="private rate detail")
    audit = AsyncMock()
    monkeypatch.setattr(
        traffic_destinations, "_limit_traffic_destination_view", limiter
    )
    monkeypatch.setattr(audit_logger, "log_security_event", audit)
    mac = "02:00:00:00:00:09"
    start = "2026-12-01T15:00:00+00:00"
    end = "2026-12-02T15:00:00+00:00"
    sample = {
        "series": [{"start": end, "bytes_in": 8916, "bytes_out": 0}],
        "summary": {"total_bytes_in": 8916, "total_bytes_out": 0},
        "window": {"since": start, "until": end, "bucket_seconds": 300},
        "items": [{"ip": "192.0.2.23"}],
    }

    async def report(*args, **kwargs):
        if outcome == "changed":
            monitoring.traffic_acct_mode_revision += 1
            monitoring.TRAFFIC_ACCT_MODE = "aggregate"
        return {"series": []} if outcome == "empty" else sample

    read.side_effect = report
    result = await network_observations.device_traffic_snapshot(
        "Laptop", mac, "admin", "en", hours=24, traffic_class="router"
    )

    assert result["success"] is (outcome == "observed")
    if outcome in {"observed", "empty", "changed"}:
        read.assert_awaited_once_with(
            [mac],
            hours=24,
            classes=("router",),
            limit=0,
            direction="both",
            include_destinations=False,
        )
    else:
        read.assert_not_awaited()
    if outcome == "aggregate":
        limiter.assert_not_awaited()
    else:
        limiter.assert_awaited_once_with("admin", 30)
    if outcome == "observed":
        assert result["data"]["window_start"] == start
        assert result["data"]["window_end"] == end
        assert result["data"]["bytes_received"] == 8916
        assert result["data"]["bytes_sent"] == 0
        audit.assert_awaited_once_with(
            event_type="security.traffic_device_totals_viewed",
            username="admin",
            details={"device_mac": mac, "hours": 24, "traffic_class": "router"},
            severity="medium",
        )
    else:
        audit.assert_not_awaited()
    if outcome == "limited":
        assert "read limit was reached" in result["message"]
        assert "private rate detail" not in result["message"]
    assert mac not in str(result) and "192.0.2.23" not in str(result)


@pytest.mark.parametrize(
    "outcome",
    ["observed", "empty", "disabled", "changed", "bad_address", "error", "limited"],
)
async def test_exact_destination_history_preserves_privacy_and_distinguishes_absence(
    monkeypatch, outcome
):
    from api.admin.routes import traffic_destinations
    from api.core.exceptions import HTTPRateLimitError
    from api.infrastructure.logging.audit_logger import audit_logger

    mon = SimpleNamespace(
        flow_enabled=outcome != "disabled",
        traffic_acct_mode_revision=1,
        effective_flow_ttl_seconds=lambda: 25 * 3600,
        TRAFFIC_ACCT_VIEW_RATE_PER_MIN=15,
    )
    monkeypatch.setattr(
        device_traffic_history, "get_config", lambda: SimpleNamespace(monitoring=mon)
    )
    limiter = AsyncMock()
    if outcome == "limited":
        limiter.side_effect = HTTPRateLimitError(detail="private detail")
    audit = AsyncMock()
    monkeypatch.setattr(
        traffic_destinations, "_limit_traffic_destination_view", limiter
    )
    monkeypatch.setattr(audit_logger, "log_security_event", audit)
    now = datetime(2026, 12, 2, 15, 30, tzinfo=UTC)
    since = now.replace(minute=0) - timedelta(hours=24)
    observed_hours = 0 if outcome == "empty" else 1

    async def report(*args, **kwargs):
        if outcome == "changed":
            mon.flow_enabled = False
        if outcome == "error":
            raise RuntimeError("private detail")
        return aggregator.DestinationVolume(
            since, now, observed_hours * 100, 0, observed_hours
        )

    read = AsyncMock(side_effect=report)
    monkeypatch.setattr(
        aggregator.traffic_destinations_aggregator, "read_destination_volume", read
    )
    mac = "02:00:00:00:00:09"
    destination = "example.invalid" if outcome == "bad_address" else "2001:db8::9"

    result = await device_traffic_history.device_destination_volume(
        "Laptop", mac, "admin", "en", destination=destination, hours=24
    )

    assert result["success"] is (outcome == "observed")
    if outcome in {"observed", "empty", "changed", "error"}:
        read.assert_awaited_once_with(mac, ip_address(destination), hours=24)
    else:
        read.assert_not_awaited()
    if outcome in {"disabled", "bad_address"}:
        limiter.assert_not_awaited()
    else:
        limiter.assert_awaited_once_with("admin", 15)
    if outcome in {"observed", "empty"}:
        audit.assert_awaited_once()
        assert result["data"]["window_start"] == since.isoformat()
        assert destination not in str(audit.await_args)
    else:
        audit.assert_not_awaited()
    if outcome == "observed":
        assert result["data"]["bytes_sent"] == 100
        assert result["data"]["bytes_received"] == 0
    if outcome == "empty":
        assert "No byte counters recorded" in result["message"]
        assert "bytes_sent" not in result["data"]
    assert destination not in str(result) and mac not in str(result)
    assert "private detail" not in str(result)


@pytest.mark.parametrize(
    ("prompt", "destination", "expected"),
    [
        ("Did Laptop contact 2001:DB8::9?", "2001:db8::9", True),
        ("Check 192.0.2.10.", "192.0.2.10", True),
        ("Check 192.0.2.100 or example.invalid", "192.0.2.10", False),
        ("Check 192.0.2.10/32", "192.0.2.10", False),
        ("Open the latest traffic history", "192.0.2.10", False),
    ],
)
def test_model_destination_requires_a_literal_from_the_request(
    prompt, destination, expected
):
    assert (
        device_traffic_history.destination_was_requested(prompt, destination)
        is expected
    )
