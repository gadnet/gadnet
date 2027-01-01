from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_routes_b_helpers import admin_user, module, patch_cache

import api.admin.routes._audit_query as aq
import api.admin.routes.audit as au
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.infrastructure.logging.audit_logger import (
    AUDIT_INDEX_AUTH,
    AUDIT_INDEX_SECURITY,
)


class ZDb:

    def __init__(self):
        self.zsets: dict[str, dict[str, float]] = {
            AUDIT_INDEX_SECURITY: {},
            AUDIT_INDEX_AUTH: {},
        }
        self.docs: dict[str, dict] = {}

    def add(self, index, key, score, doc):
        self.zsets[index][key] = float(score)
        self.docs[key] = doc

    def _range(self, index, a, b):
        lo, hi = min(a, b), max(a, b)
        items = [(k, s) for k, s in self.zsets.get(index, {}).items() if lo <= s <= hi]
        items.sort(key=lambda kv: (kv[1], kv[0]), reverse=True)
        return items

    async def zrevrangebyscore(
        self, index, a, b, offset=0, count=None, withscores=False
    ):
        items = self._range(index, a, b)[offset : offset + count if count else None]
        return items if withscores else [k for k, _s in items]

    async def zcount(self, index, a, b):
        return len(self._range(index, a, b))

    async def mget(self, keys):
        return [self.docs.get(k) for k in keys]


def _sec(n, event="config_changed", severity="HIGH", **extra):
    return {
        "event_type": event,
        "severity": severity,
        "timestamp": f"t{n}",
        "username": "admin",
        **extra,
    }


def _auth(n, success, **extra):
    return {
        "attempt_id": f"a{n}",
        "success": success,
        "timestamp": datetime(2026, 1, n, tzinfo=UTC),
        **extra,
    }


@pytest.fixture
def env(monkeypatch):
    db = ZDb()
    monkeypatch.setattr(aq, "db", db)
    conf = {"AUDIT_VIEW_SCAN_CAP": 2000, "AUDIT_VIEW_SCAN_CHUNK": 2}
    monkeypatch.setattr(
        module("api.core.config"),
        "_get_system_value",
        lambda k, d=None, t=None: conf.get(k, d),
    )
    db.add(
        AUDIT_INDEX_SECURITY,
        "security_event:1",
        10,
        _sec(1, prev_hash="abc", details={"target": "zone-iot"}),
    )
    db.add(
        AUDIT_INDEX_SECURITY,
        "security_event:2",
        30,
        _sec(2, event="api_access", severity=None),
    )
    db.add(
        AUDIT_INDEX_AUTH,
        "auth_attempt:1",
        20,
        _auth(1, False, ip_address="10.0.0.9", failure_reason="bad pin"),
    )
    db.add(AUDIT_INDEX_AUTH, "auth_attempt:2", 40, _auth(2, True, username="kid"))
    db.add(AUDIT_INDEX_SECURITY, "security_event:gone", 5, None)
    db.docs.pop("security_event:gone")
    return SimpleNamespace(db=db, conf=conf, u=admin_user())


def test_parse_params_and_config(env):
    excluded, cap, chunk = aq.audit_view_config()
    assert "api_access" in excluded and (cap, chunk) == (2000, 2)
    assert aq.parse_exclude_param(None, frozenset({"x"})) == frozenset({"x"})
    assert aq.parse_exclude_param("", frozenset({"x"})) == frozenset()
    assert aq.parse_exclude_param(" a, b ,", frozenset()) == frozenset({"a", "b"})
    many = ",".join(f"e{i:02d}" for i in range(40))
    assert len(aq.parse_exclude_param(many, frozenset())) == aq.MAX_EXCLUSIONS
    assert aq.parse_status_exclude_param(None) == frozenset()
    assert aq.parse_status_exclude_param("HIGH,Low") == frozenset({"high", "low"})


def test_normalize_rows():
    auth = aq.normalize_audit_row(_auth(3, False))
    assert (auth["event_type"], auth["severity"], auth["outcome"], auth["chained"]) == (
        "auth_failure",
        "medium",
        "failure",
        False,
    )
    assert auth["timestamp"].startswith("2026-01-03")
    ok = aq.normalize_audit_row(_auth(4, True))
    assert (ok["event_type"], ok["severity"]) == ("auth_success", "low")
    sec = aq.normalize_audit_row(
        {"event_type": "x", "prev_hash": "h", "timestamp": None}
    )
    assert (sec["severity"], sec["chained"], sec["timestamp"], sec["outcome"]) == (
        "medium",
        True,
        "",
        None,
    )
    assert aq._as_text(12) == "12"


def test_row_matches_filters():
    row = aq.normalize_audit_row(_auth(1, False, ip_address="10.0.0.9", method="pin"))
    assert aq.row_matches(
        row, status="failure", event=None, source=None, destination=None
    )
    assert aq.row_matches(
        row, status="medium", event="auth", source="10.0.0", destination="PIN"
    )
    assert not aq.row_matches(
        row, status="high", event=None, source=None, destination=None
    )
    assert not aq.row_matches(
        row, status=None, event="zone", source=None, destination=None
    )
    assert not aq.row_matches(
        row, status=None, event=None, source="bob", destination=None
    )
    assert not aq.row_matches(
        row, status=None, event=None, source=None, destination="dns"
    )


async def test_fast_page_merges_by_score(env):
    out = await au.get_audit_logs(
        limit=3,
        offset=0,
        status_filter=None,
        event=None,
        time_start=None,
        time_end=None,
        source=None,
        destination=None,
        exclude_events="",
        exclude_statuses=None,
        _current_user=env.u,
    )
    assert [r.get("attempt_id") or r["event_type"] for r in out["logs"]] == [
        "a2",
        "api_access",
        "a1",
    ]
    assert out["total"] == 5
    assert out["hidden"] == 0 and out["truncated"] is False


async def test_filtered_page_hides_and_counts(env):
    out = await au.get_audit_logs(
        limit=1,
        offset=1,
        status_filter=None,
        event=None,
        time_start=None,
        time_end=None,
        source=None,
        destination=None,
        exclude_events=None,
        exclude_statuses="low",
        _current_user=env.u,
    )
    assert out["hidden"] == 2
    assert out["total"] == 2
    assert out["logs"][0]["event_type"] == "config_changed"
    assert out["excluded_statuses"] == ["low"]


async def test_audit_page_adds_geoip_outside_hashed_event(env, monkeypatch):
    details = {"source_ip": "192.168.1.9", "destination_ip": "142.250.130.83"}
    row = _sec(3, event="dns_ech_observed", prev_hash="abc", details=details)
    env.db.add(AUDIT_INDEX_SECURITY, "security_event:geo", 50, row)

    def lookup(ip, *, include_registered=False):
        assert ip == details["destination_ip"] and include_registered
        return {"country_code": "US", "country_name": "United States"}

    monkeypatch.setattr(au.geoip_service, "lookup_country", lookup)
    out = await au.get_audit_logs(
        limit=1,
        offset=0,
        status_filter=None,
        event=None,
        time_start=None,
        time_end=None,
        source=None,
        destination=None,
        exclude_events="",
        exclude_statuses=None,
        _current_user=env.u,
    )
    [entry] = out["logs"]
    assert entry["destination_geoip"]["country_code"] == "US"
    assert entry["details"] == details and entry["chained"]
    assert "destination_geoip" not in row


async def test_filtered_page_truncates_at_scan_cap(env):
    env.conf["AUDIT_VIEW_SCAN_CAP"] = 1
    out = await au.get_audit_logs(
        limit=10,
        offset=0,
        status_filter="medium",
        event=None,
        time_start=15,
        time_end=100,
        source=None,
        destination=None,
        exclude_events="",
        exclude_statuses=None,
        _current_user=env.u,
    )
    assert out["truncated"] is True
    assert out["scanned"] == 2


async def test_event_types_and_config(env, monkeypatch):
    patch_cache(monkeypatch)
    env.db.docs["security_event:2"] = {"weird": "row", "attempt_id": None}
    out = await au.get_audit_event_types(_current_user=env.u)
    assert "auth_failure" in out["event_types"] and "auth_success" in out["event_types"]
    assert "api_access" in out["default_excluded"]

    class Store:
        async def get(self, key):
            return {"auto_cleanup_enabled": False}

    monkeypatch.setattr(au, "get_config_store", lambda: Store())
    cfg = await au.get_audit_config(_current_user=env.u)
    assert cfg["max_limit"] == aq.AUDIT_MAX_LIMIT
    assert cfg["auto_cleanup_enabled"] is False
    assert cfg["retention_days"] == 365


@pytest.mark.parametrize(
    ("prompt", "operation"),
    [
        ("Co jest domyślnie ukryte w audycie?", "get_audit_viewer_settings"),
        ("Audit viewer limits", "get_audit_viewer_settings"),
        ("Pokaż ostatnie typy zdarzeń audytu", "get_audit_event_types"),
        ("Show recent audit event types", "get_audit_event_types"),
    ],
)
def test_audit_view_questions_use_the_correct_read(prompt, operation):
    assert quick_plan_request(prompt, "admin").operation == operation


async def test_audit_viewer_settings_refresh_without_showing_arbitrary_values(env):
    env.conf["AUDIT_VIEW_EXCLUDED_EVENTS"] = "api_access,private value"
    first = await read_status("get_audit_viewer_settings", "pl")
    assert first.details["excluded_count"] == 2
    assert first.details["excluded_event_types"] == ["api_access"]
    assert "private value" not in first.model_dump_json()
    assert first.details["default_limit"] == aq.AUDIT_DEFAULT_LIMIT
    assert first.details["auth_retention_days"] == au.TTL_AUTH_ATTEMPT // 86400

    env.conf.update(AUDIT_VIEW_EXCLUDED_EVENTS="", AUDIT_VIEW_SCAN_CAP=314)
    second = await read_status("get_audit_viewer_settings", "en")
    assert second.details["scan_cap"] == 314
    assert second.details["excluded_event_types"] == []


async def test_event_types_use_the_live_indexes_and_omit_event_payloads(
    env, monkeypatch
):
    async def index_rows(index, maximum, minimum, *, start, num, withscores):
        assert num == aq.AUDIT_EVENT_TYPE_SAMPLE_PER_INDEX
        rows = await env.db.zrevrangebyscore(
            index, minimum, maximum, start, num, withscores
        )
        return [(key.encode(), score) for key, score in rows]

    client = SimpleNamespace(zrevrangebyscore=AsyncMock(side_effect=index_rows))
    monkeypatch.setattr(aq, "primary_audit_client", lambda: client)
    primary_batch = AsyncMock(side_effect=env.db.mget)
    monkeypatch.setattr(
        env.db, "mget", AsyncMock(side_effect=AssertionError("fallback used"))
    )
    monkeypatch.setattr(env.db, "mget_primary", primary_batch, raising=False)
    env.db.add(
        AUDIT_INDEX_SECURITY,
        "security_event:bad",
        50,
        _sec(3, event="private event material"),
    )
    env.conf["AUDIT_VIEW_EXCLUDED_EVENTS"] = "api_access,auth_failure"
    first = await read_status("get_audit_event_types", "en")
    assert first.success and first.details["indexed_rows"] == 6
    assert first.details["unclassified_rows"] == 1
    assert first.details["event_types"] == [
        "api_access",
        "auth_failure",
        "auth_success",
        "config_changed",
    ]
    assert "private event material" not in first.model_dump_json()
    assert (
        "zone-iot" not in first.model_dump_json()
        and "bad pin" not in first.model_dump_json()
    )
    primary_batch.assert_awaited_once()

    env.db.add(
        AUDIT_INDEX_SECURITY, "security_event:new", 55, _sec(4, event="new_event")
    )
    assert (
        "new_event"
        in (await read_status("get_audit_event_types", "pl")).details["event_types"]
    )
    assert primary_batch.await_count == 2


async def test_event_types_distinguish_empty_index_from_redis_failure(monkeypatch):
    query = AsyncMock(return_value=[])
    monkeypatch.setattr(
        aq, "primary_audit_client", lambda: SimpleNamespace(zrevrangebyscore=query)
    )
    empty = await read_status("get_audit_event_types", "en")
    assert empty.success and empty.details["event_types"] == []
    query.side_effect = OSError("private-error")
    failed = await read_status("get_audit_event_types", "en")
    assert not failed.success and "private-error" not in failed.model_dump_json()
