import importlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.voice.assistant_models import RoutinePlan
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.admin.voice.tls_fingerprint_status import zone_tls_fingerprint_snapshot
from api.network.tls_fingerprint import capture, enforcer, observation

manager = importlib.import_module("api.network.tls_fingerprint.manager")


@pytest.mark.parametrize(
    "prompt",
    [
        "Pokaż wpis odcisku TLS o ID entry-123",
        "Show TLS fingerprint entry ID entry-123",
    ],
)
def test_fingerprint_entry_intent_preserves_id(prompt):
    command = quick_plan_request(prompt, "admin")
    assert (command.operation, command.target) == (
        "get_tls_fingerprint_entry",
        "entry-123",
    )


async def test_fingerprint_entry_primary_read_checks_identity_and_expiry(monkeypatch):
    expiry = datetime.now(UTC) - timedelta(minutes=5)
    row = {
        "entry_id": "entry-123",
        "hash_value": "a" * 32,
        "fingerprint_type": "ja3",
        "action": "block",
        "zone_id": "iot",
        "expires_at": expiry.isoformat(),
        "description": "private data",
    }
    db = SimpleNamespace(
        mget_primary=AsyncMock(
            side_effect=[
                [row],
                [None],
                [None],
                [{**row, "entry_id": "other"}],
                OSError("private error"),
            ]
        ),
        absence_confirmed_primary=AsyncMock(side_effect=[True, False]),
    )
    monkeypatch.setattr(manager, "db", db)
    operation = "get_tls_fingerprint_entry"
    report = await read_status(operation, "pl", target="entry-123")
    assert report.success and report.details == {
        "entry_id": "entry-123",
        "fingerprint_type": "ja3",
        "configured_action": "block",
        "zone_id": "iot",
        "source": "manual",
        "expires_at": expiry.isoformat(),
        "expired": True,
    }
    assert "Wpis wygasł" in report.message and "private" not in report.model_dump_json()
    db.mget_primary.assert_awaited_once_with(["tls_fp:entry:entry-123"])
    missing = await read_status(operation, "en", target="entry-123")
    assert not missing.success and "No saved" in missing.message
    for _ in range(3):
        unknown = await read_status(operation, "en", target="entry-123")
        assert not unknown.success and "could not be read" in unknown.message
        assert "private" not in unknown.message


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Pokaż wpisy odcisków TLS", "get_tls_fingerprint_entries"),
        ("Show TLS fingerprint entries", "get_tls_fingerprint_entries"),
        ("Pokaż źródła odcisków TLS", "get_tls_fingerprint_feeds"),
        ("Show TLS fingerprint feeds", "get_tls_fingerprint_feeds"),
        ("Pokaż zaobserwowane odciski TLS", "get_tls_fingerprint_observed"),
        ("Show observed TLS fingerprints", "get_tls_fingerprint_observed"),
        ("Pokaż dziennik dopasowań odcisków TLS", "get_tls_fingerprint_status"),
        ("Show TLS fingerprint block log", "get_tls_fingerprint_status"),
        ("Pokaż statystyki odcisków TLS", "get_tls_fingerprint_statistics"),
        ("Show TLS fingerprint statistics", "get_tls_fingerprint_statistics"),
        ("Podsumuj ostatnie obserwacje SNI", "get_sni_observations"),
        ("Summarize recent SNI observations", "get_sni_observations"),
    ],
)
def test_tls_catalog_intents(prompt, operation):
    plan = quick_plan_request(prompt, "admin")
    assert plan is not None and plan.operation == operation


async def test_sni_sample_checks_mode_and_storage_and_omits_observed_identifiers(
    monkeypatch,
):
    from api.core import config, database
    from api.network.tls_fingerprint.sni_observer import sni_observer

    security = SimpleNamespace(SNI_MODE="off")
    monkeypatch.setattr(
        config, "get_config", lambda: SimpleNamespace(security=security)
    )
    data = AsyncMock(
        return_value=[
            '{"sni":"private.example","src_ip":"192.0.2.3","ts":"2000-01-01T00:00:00+00:00"}',
            '{"sni":"other.private","ts":"unknown"}',
        ]
    )
    redis = SimpleNamespace(
        redis_backend=SimpleNamespace(client=SimpleNamespace(lrange=data)),
        _should_attempt_redis=AsyncMock(return_value=True),
    )
    monkeypatch.setattr(database, "db", redis)

    disabled = await read_status("get_sni_observations", "en")
    assert disabled.success and disabled.details["observations_available"] is False
    data.assert_not_awaited()
    security.SNI_MODE = "monitor"
    answer = await read_status("get_sni_observations", "pl")
    assert answer.success and answer.details["sample_count"] == 2
    assert answer.details["unconfirmed_timestamps"] == 1
    assert answer.details["latest_observation_age_seconds"] > 0
    assert "private" not in repr(answer) and "192.0.2." not in repr(answer)
    data.assert_awaited_once_with("sni:observations:recent", 0, 49)

    data.return_value = []
    empty = await read_status("get_sni_observations", "en")
    assert empty.success and empty.details["sample_count"] == 0

    data.return_value = ["not a record"]
    assert not (await read_status("get_sni_observations", "en")).success
    assert await sni_observer.list_recent() == []
    redis._should_attempt_redis.return_value = False
    assert not (await read_status("get_sni_observations", "en")).success


async def test_tls_statistics_uses_primary_saved_records_and_labels_match_evidence(
    monkeypatch,
):
    records = {
        "tls_fp:entry:e1": {
            "hash_value": "a" * 32,
            "action": "block",
            "label": "private label",
        },
        "tls_fp:zone_policy:trusted": {"zone_id": "trusted", "enabled": True},
        "tls_fp:observed:o1": {
            "hash_value": "a" * 32,
            "fingerprint_type": "ja3",
            "source_ip": "192.0.2.4",
            "destination_ip": "192.0.2.5",
        },
        "tls_fp:blocked_log": [{"timestamp": datetime.now(UTC).isoformat()}],
    }

    async def scan(cursor, pattern, count):
        assert cursor == 0 and count >= 100
        return 0, [key for key in records if key.startswith(pattern[:-1])]

    store = SimpleNamespace(
        scan_primary=AsyncMock(side_effect=scan),
        mget_primary=AsyncMock(side_effect=lambda keys: [records[key] for key in keys]),
    )
    monkeypatch.setattr(manager, "db", store)
    answer = await read_status("get_tls_fingerprint_statistics", "en")
    assert answer.success and answer.details["total_entries"] == 1
    assert answer.details["block_entries"] == 1
    assert answer.details["zones_enabled"] == 1
    assert answer.details["observed_fingerprints_24h"] == 1
    assert answer.details["recorded_block_matches_24h"] == 1
    assert "blocked_connections_24h" not in answer.details
    assert "private" not in repr(answer) and "192.0.2." not in repr(answer)
    store.scan_primary.side_effect = OSError("Redis unavailable")
    assert not (await read_status("get_tls_fingerprint_statistics", "pl")).success


@pytest.mark.parametrize(
    ("prefix", "op", "rows", "expected"),
    [
        (
            manager.PREFIX_ENTRY,
            "get_tls_fingerprint_entries",
            [
                {"hash_value": "a" * 32, "action": "block", "label": "private label"},
                {"hash_value": "b" * 32, "action": "allow"},
                {"hash_value": "c" * 32, "action": "log"},
            ],
            {"saved_entries": 3, "block": 1, "allow": 1, "log": 1},
        ),
        (
            manager.PREFIX_FEED,
            "get_tls_fingerprint_feeds",
            [
                {
                    "name": "private feed",
                    "url": "https://private.example.test",
                    "status": "error",
                },
                {
                    "name": "private feed",
                    "url": "https://private.example.test",
                    "enabled": False,
                },
            ],
            {"saved_feeds": 2, "enabled_feeds": 1, "enabled_feeds_with_error": 1},
        ),
        (
            manager.PREFIX_OBSERVED,
            "get_tls_fingerprint_observed",
            [
                {
                    "hash_value": "private hash",
                    "source_ip": "private source",
                    "destination_ip": "private destination",
                    "fingerprint_type": "ja4",
                },
                None,
            ],
            {"retained_observations": 1, "ja3": 0, "ja4": 1},
        ),
    ],
)
async def test_tls_catalog_reports_primary_aggregate(
    prefix, op, rows, expected, monkeypatch
):
    records = {f"{prefix}:{index}": value for index, value in enumerate(rows)}
    keys = list(records)
    scan = AsyncMock(side_effect=[(19, keys[:1]), (0, keys)])
    read = AsyncMock(side_effect=lambda batch: [records[key] for key in batch])
    monkeypatch.setattr(
        manager, "db", SimpleNamespace(scan_primary=scan, mget_primary=read)
    )

    answer = await read_status(op, "en")
    assert answer.success and answer.details == expected
    assert "private" not in answer.model_dump_json()
    assert [entry.args[:2] for entry in scan.call_args_list] == [
        (0, f"{prefix}:*"),
        (19, f"{prefix}:*"),
    ]
    assert sum(len(call.args[0]) for call in read.call_args_list) == len(keys)

    scan.side_effect = [(0, [])]
    empty = await read_status(op, "en")
    assert empty.success and empty.details == dict.fromkeys(expected, 0)
    scan.side_effect = RuntimeError("private storage failure")
    unavailable = await read_status(op, "pl")
    assert not unavailable.success and not unavailable.details
    assert (
        "niedostępne" in unavailable.message
        and "private" not in unavailable.model_dump_json()
    )


async def test_tls_firewall_answer_keeps_partial_counts_explicit(monkeypatch):
    reader = AsyncMock(
        return_value={
            "backend": "nftables",
            "path": "attached",
            "ipv4_sources": 0,
            "ipv6_sources": None,
        }
    )
    monkeypatch.setattr(observation, "observe_tls_firewall", reader)
    op = "get_tls_fingerprint_firewall"
    answer = await read_status(op, "en")
    assert answer.success and answer.details["ipv4_sources"] == 0
    assert "IPv6 source count unavailable" in answer.message
    reader.side_effect = RuntimeError("private firewall read failure")
    answer = await read_status(op, "pl")
    assert not answer.success and "niedostępny" in answer.message
    assert "private" not in answer.model_dump_json()


@pytest.mark.parametrize(
    ("prompt", "zone"),
    [
        ('Polityka odcisków TLS w strefie "Biuro i lab" i status sieci', "Biuro i lab"),
        (
            'Show TLS fingerprint policy for zone "Office and Lab" and network status',
            "Office and Lab",
        ),
    ],
)
def test_zone_policy_keeps_quoted_names_and_subsequent_questions(prompt, zone):
    plan = quick_plan_request(prompt, "admin")
    assert isinstance(plan, RoutinePlan)
    assert [step.operation for step in plan.steps] == [
        "get_zone_tls_fingerprint_policy",
        "get_status",
    ]
    assert plan.steps[0].target == zone


async def test_tls_fingerprint_observation_distinguishes_matches_from_blocks(
    monkeypatch,
):
    now = datetime.now(UTC)
    rows = [
        {"timestamp": (now - timedelta(days=2)).isoformat()},
        {"timestamp": (now + timedelta(seconds=10)).isoformat()},
        {
            "timestamp": (now - timedelta(hours=1)).isoformat(),
            "source_ip": "private-ip",
        },
        {"timestamp": "bad"},
        {
            "timestamp": (now - timedelta(minutes=2)).isoformat(),
            "hash_value": "private-hash",
        },
    ]
    read = AsyncMock(return_value=[rows])
    monkeypatch.setattr(manager, "db", SimpleNamespace(mget_primary=read))
    monkeypatch.setattr(
        capture,
        "tls_capture_backend",
        SimpleNamespace(supervisor_running=True, interfaces=["private-interface"]),
    )
    monkeypatch.setattr(
        enforcer, "tls_enforcer", SimpleNamespace(tracked_unexpired_count=lambda: 1)
    )
    op = "get_tls_fingerprint_status"
    result = await read_status(op, "en")
    read.assert_awaited_once_with([manager.KEY_BLOCKED_LOG])
    assert result.details["capture_workers"] == 1
    assert result.details["unexpired_blocks_tracked_in_process"] == 1
    assert result.details["block_matches_24h"] == 2
    assert result.details["last_recorded_block_match_at"] == (
        now - timedelta(minutes=2)
    ).isoformat(timespec="seconds")
    assert "private" not in result.model_dump_json()
    assert "before enforcement" in result.message

    read.side_effect = RuntimeError("private storage failure")
    missing = await read_status(op, "pl")
    assert "block_matches_24h" not in missing.details
    assert (
        "niedostępny" in missing.message and "private" not in missing.model_dump_json()
    )


@pytest.mark.parametrize(
    ("saved", "expected"),
    [
        (None, "inherit"),
        (
            {"zone_id": "guest", "enabled": False, "enforcement_mode": "block"},
            "inherit",
        ),
        ({"zone_id": "guest", "enabled": True, "enforcement_mode": "block"}, "block"),
        (
            {"zone_id": "guest", "enabled": True, "enforcement_mode": "disabled"},
            "disabled",
        ),
        ({"zone_id": "different", "enabled": True}, None),
        ({}, None),
    ],
)
async def test_zone_policy_reads_confirmed_primary_record(monkeypatch, saved, expected):
    read = AsyncMock(return_value=[saved])
    monkeypatch.setattr(manager, "db", SimpleNamespace(mget_primary=read))
    from api.core import config

    monkeypatch.setattr(
        config,
        "get_config",
        lambda: SimpleNamespace(security=SimpleNamespace(IPS_ENFORCEMENT_MODE="off")),
    )
    result = await zone_tls_fingerprint_snapshot("guest", "Guest", "en")
    read.assert_awaited_once_with([f"{manager.PREFIX_ZONE_POLICY}:guest"])
    assert result["data"].get("policy_mode") == expected
    assert result["success"] is (expected is not None)
    assert ("Global IPS is disabled" in result["message"]) is (
        expected in {"block", "inherit"}
    )
