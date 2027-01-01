from __future__ import annotations

import importlib
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.admin.routes import _audit_query
from api.admin.routes.audit import audit_router
from api.auth.dependencies import rate_limit_dependency
from api.infrastructure.logging.audit_logger import (
    AUDIT_INDEX_AUTH,
    AUDIT_INDEX_SECURITY,
)


class _FakeUser:

    username = "admin"
    roles = ["admin"]

    def is_admin(self) -> bool:
        return True


class FakeDB:

    def __init__(self, indexes: dict[str, list[tuple[str, float]]], rows: dict):
        self._indexes = indexes
        self._rows = rows
        self.mget_calls: list[int] = []

    async def zrevrangebyscore(
        self, key, min_score, max_score, offset=0, count=None, withscores=False
    ):
        members = [
            (member, score)
            for member, score in self._indexes.get(key, [])
            if min_score <= score <= max_score
        ]
        window = members[offset:] if count is None else members[offset : offset + count]
        return window if withscores else [m for m, _s in window]

    async def zcount(self, key, min_score, max_score):
        return len(
            [
                1
                for _m, score in self._indexes.get(key, [])
                if min_score <= score <= max_score
            ]
        )

    async def mget(self, keys):
        self.mget_calls.append(len(keys))
        return [self._rows.get(k) for k in keys]

    async def set(self, *args, **kwargs):  # pragma: no cover
        raise AssertionError("the audit viewer must never write back")


def _security_row(uid: str, event_type: str, severity: str = "low", **extra) -> dict:
    row = {
        "event_id": uid,
        "event_type": event_type,
        "severity": severity,
        "username": "admin",
        "ip_address": "192.0.2.10",
        "user_agent": "Mozilla/5.0",
        "timestamp": f"2026-09-02T10:00:{int(uid[-2:]):02d}+00:00",
        "details": {"path": "/admin/api/dashboard"},
        "correlation_id": "corr-" + uid,
        "request_id": "req-" + uid,
        "prev_hash": "deadbeef",
    }
    row.update(extra)
    return row


def _auth_row(uid: str, success: bool, **extra) -> dict:
    row = {
        "attempt_id": uid,
        "username": "admin",
        "ip_address": "192.0.2.11",
        "auth_method": "webauthn",
        "success": success,
        "failure_reason": None if success else "invalid_assertion",
        "timestamp": f"2026-09-02T11:00:{int(uid[-2:]):02d}+00:00",
        "user_agent": "Mozilla/5.0",
    }
    row.update(extra)
    return row


def _install(
    monkeypatch, sec: list[tuple[dict, float]], auth: list[tuple[dict, float]], **knobs
):
    rows: dict[str, Any] = {}
    sec_index: list[tuple[str, float]] = []
    auth_index: list[tuple[str, float]] = []

    def _stamp(score: float) -> str:
        return f"2026-09-02T10:00:00.{int(score * 1000):09d}+00:00"

    for row, score in sec:
        key = f"security_event:{row['event_id']}"
        row["timestamp"] = _stamp(score)
        rows[key] = row
        sec_index.append((key, score))
    for row, score in auth:
        key = f"auth_attempt:{row['attempt_id']}"
        row["timestamp"] = _stamp(score)
        rows[key] = row
        auth_index.append((key, score))

    sec_index.sort(key=lambda pair: pair[1], reverse=True)
    auth_index.sort(key=lambda pair: pair[1], reverse=True)

    fake = FakeDB({AUDIT_INDEX_SECURITY: sec_index, AUDIT_INDEX_AUTH: auth_index}, rows)
    monkeypatch.setattr(_audit_query, "db", fake)

    settings = {
        "AUDIT_VIEW_EXCLUDED_EVENTS": "api_access",
        "AUDIT_VIEW_SCAN_CAP": 2000,
        "AUDIT_VIEW_SCAN_CHUNK": 500,
    }
    settings.update(knobs)
    config_mod = importlib.import_module("api.core.config")
    monkeypatch.setattr(
        config_mod,
        "_get_system_value",
        lambda key, default, _cast=None: settings.get(key, default),
    )
    return fake


@pytest.fixture
def client() -> TestClient:
    app = FastAPI()
    app.include_router(audit_router, prefix="/admin/api")
    from api.auth.dependencies import get_current_user_from_request

    app.dependency_overrides[get_current_user_from_request] = lambda: _FakeUser()
    app.dependency_overrides[rate_limit_dependency] = lambda: None
    return TestClient(app)


def _get(client: TestClient, **params):
    response = client.get("/admin/api/audit/logs", params=params)
    assert response.status_code == 200, response.text
    return response.json()


def test_merge_is_time_ordered_not_key_ordered(monkeypatch, client):
    _install(
        monkeypatch,
        sec=[(_security_row("zz01", "device_authorized"), 1_000.0)],
        auth=[(_auth_row("aa02", success=True), 2_000.0)],
        AUDIT_VIEW_EXCLUDED_EVENTS="",
    )

    body = _get(client, limit=10, offset=0)

    assert [row["event_type"] for row in body["logs"]] == [
        "auth_success",
        "device_authorized",
    ]


def test_pagination_has_no_overlap_or_gap(monkeypatch, client):
    sec = [(_security_row(f"s{i:03d}", "zone_changed"), float(i)) for i in range(30)]
    auth = [
        (_auth_row(f"a{i:03d}", success=i % 2 == 0), float(i) + 0.5) for i in range(30)
    ]
    _install(monkeypatch, sec=sec, auth=auth, AUDIT_VIEW_EXCLUDED_EVENTS="")

    first = _get(client, limit=20, offset=0)["logs"]
    second = _get(client, limit=20, offset=20)["logs"]

    def ident(row):
        return row.get("event_id") or row.get("attempt_id")

    ids = [ident(r) for r in first] + [ident(r) for r in second]
    assert len(ids) == 40
    assert len(set(ids)) == 40, "a row appeared on two pages"

    stamps = [r["timestamp"] for r in first + second]
    assert stamps == sorted(stamps, reverse=True), "pages are not in time order"


def test_auth_rows_get_event_type_severity_and_outcome(monkeypatch, client):
    _install(
        monkeypatch,
        sec=[],
        auth=[(_auth_row("a001", success=False), 10.0)],
        AUDIT_VIEW_EXCLUDED_EVENTS="",
    )

    row = _get(client, limit=10)["logs"][0]

    assert row["event_type"] == "auth_failure"
    assert row["severity"] == "medium"
    assert row["outcome"] == "failure"
    assert row["record_kind"] == "auth_attempt"
    assert row["chained"] is False


def test_severity_filter_no_longer_drops_every_auth_row(monkeypatch, client):
    _install(
        monkeypatch,
        sec=[(_security_row("s001", "api_access", severity="low"), 5.0)],
        auth=[(_auth_row("a001", success=False), 10.0)],
        AUDIT_VIEW_EXCLUDED_EVENTS="",
    )

    body = _get(client, limit=10, status="medium")

    assert [r["event_type"] for r in body["logs"]] == ["auth_failure"]


def test_status_filter_accepts_outcome_words(monkeypatch, client):
    _install(
        monkeypatch,
        sec=[],
        auth=[
            (_auth_row("a001", success=True), 10.0),
            (_auth_row("a002", success=False), 9.0),
        ],
        AUDIT_VIEW_EXCLUDED_EVENTS="",
    )

    body = _get(client, limit=10, status="failure")

    assert [r["attempt_id"] for r in body["logs"]] == ["a002"]


def test_security_row_reports_chained_when_hash_linked(monkeypatch, client):
    _install(
        monkeypatch,
        sec=[(_security_row("s001", "cert_issued"), 10.0)],
        auth=[],
        AUDIT_VIEW_EXCLUDED_EVENTS="",
    )

    assert _get(client, limit=10)["logs"][0]["chained"] is True


def test_exclusion_applies_before_pagination(monkeypatch, client):
    sec = [(_security_row(f"s{i:03d}", "api_access"), float(i)) for i in range(10)]
    sec += [(_security_row(f"t{i:03d}", "zone_changed"), 100.0 + i) for i in range(3)]
    _install(monkeypatch, sec=sec, auth=[])

    body = _get(client, limit=10)

    assert [r["event_type"] for r in body["logs"]] == ["zone_changed"] * 3
    assert body["total"] == 3, "total must count only what the view shows"
    assert body["hidden"] == 10
    assert body["excluded_events"] == ["api_access"]


def test_empty_exclude_param_shows_everything(monkeypatch, client):
    _install(
        monkeypatch,
        sec=[(_security_row("s001", "api_access"), 1.0)],
        auth=[],
    )

    body = _get(client, limit=10, exclude_events="")

    assert [r["event_type"] for r in body["logs"]] == ["api_access"]
    assert body["hidden"] == 0
    assert body["excluded_events"] == []


def test_absent_exclude_param_uses_system_conf_default(monkeypatch, client):
    _install(
        monkeypatch,
        sec=[
            (_security_row("s001", "metric"), 2.0),
            (_security_row("s002", "zone_changed"), 1.0),
        ],
        auth=[],
        AUDIT_VIEW_EXCLUDED_EVENTS="metric",
    )

    body = _get(client, limit=10)

    assert [r["event_type"] for r in body["logs"]] == ["zone_changed"]
    assert body["excluded_default"] == ["metric"]


def test_explicit_exclude_param_overrides_the_default(monkeypatch, client):
    _install(
        monkeypatch,
        sec=[
            (_security_row("s001", "api_access"), 2.0),
            (_security_row("s002", "zone_changed"), 1.0),
        ],
        auth=[],
    )

    body = _get(client, limit=10, exclude_events="zone_changed")

    assert [r["event_type"] for r in body["logs"]] == ["api_access"]
    assert body["hidden"] == 1


def test_filtered_total_is_real_not_fabricated(monkeypatch, client):
    sec = [(_security_row(f"s{i:03d}", "zone_changed"), float(i)) for i in range(70)]
    _install(monkeypatch, sec=sec, auth=[], AUDIT_VIEW_EXCLUDED_EVENTS="")

    body = _get(client, limit=50, offset=0, event="zone")

    assert len(body["logs"]) == 50
    assert body["total"] == 70
    assert body["truncated"] is False


def test_scan_is_capped_and_says_so(monkeypatch, client):
    sec = [(_security_row(f"s{i:04d}", "zone_changed"), float(i)) for i in range(3000)]
    fake = _install(
        monkeypatch,
        sec=sec,
        auth=[],
        AUDIT_VIEW_EXCLUDED_EVENTS="",
        AUDIT_VIEW_SCAN_CAP=500,
        AUDIT_VIEW_SCAN_CHUNK=100,
    )

    body = _get(client, limit=50, event="zone")

    assert body["truncated"] is True
    assert body["scanned"] <= 500
    assert len(fake.mget_calls) <= 6, "the scan must stop at the cap, not walk 3000"


def test_fast_path_reads_one_page_of_bodies(monkeypatch, client):
    sec = [(_security_row(f"s{i:03d}", "zone_changed"), float(i)) for i in range(500)]
    fake = _install(monkeypatch, sec=sec, auth=[], AUDIT_VIEW_EXCLUDED_EVENTS="")

    body = _get(client, limit=50, offset=0)

    assert body["total"] == 500, "the fast path still gets an exact ZCOUNT total"
    assert fake.mget_calls == [50], "must not read more bodies than the page shows"


def test_viewer_never_writes_back(monkeypatch, client):
    original = _security_row("s001", "zone_changed")
    _install(monkeypatch, sec=[(original, 1.0)], auth=[], AUDIT_VIEW_EXCLUDED_EVENTS="")
    snapshot = dict(original)

    _get(client, limit=10)

    assert original == snapshot, "normalisation must not mutate the stored row"


def test_an_excluded_severity_is_gone_and_the_rest_survive(monkeypatch, client):
    sec = [
        (_security_row("s001", "zone_changed", severity="low"), 1.0),
        (_security_row("s002", "cert_issued", severity="critical"), 2.0),
        (_security_row("s003", "wifi_saved", severity="low"), 3.0),
    ]
    _install(monkeypatch, sec=sec, auth=[], AUDIT_VIEW_EXCLUDED_EVENTS="")

    body = _get(client, limit=10, exclude_statuses="low")

    assert [r["event_type"] for r in body["logs"]] == ["cert_issued"]
    assert body["total"] == 1, "total must count only what the view shows"
    assert body["hidden"] == 2
    assert body["excluded_statuses"] == ["low"]


def test_severity_exclusion_reaches_the_outcome_of_an_auth_row(monkeypatch, client):
    _install(
        monkeypatch,
        sec=[],
        auth=[
            (_auth_row("a01", success=True), 1.0),
            (_auth_row("a02", success=False), 2.0),
        ],
        AUDIT_VIEW_EXCLUDED_EVENTS="",
    )

    body = _get(client, limit=10, exclude_statuses="failure")

    assert [r["outcome"] for r in body["logs"]] == ["success"]
    assert body["hidden"] == 1


def test_severity_and_event_exclusions_combine(monkeypatch, client):
    sec = [
        (_security_row("s001", "api_access", severity="low"), 1.0),
        (_security_row("s002", "zone_changed", severity="low"), 2.0),
        (_security_row("s003", "zone_changed", severity="high"), 3.0),
    ]
    _install(monkeypatch, sec=sec, auth=[], AUDIT_VIEW_EXCLUDED_EVENTS="")

    body = _get(client, limit=10, exclude_events="api_access", exclude_statuses="low")

    assert [r["event_id"] for r in body["logs"]] == ["s003"]
    assert body["hidden"] == 2


def test_severity_exclusion_ignores_case_and_blank_values(monkeypatch, client):
    sec = [
        (_security_row("s001", "zone_changed", severity="low"), 1.0),
        (_security_row("s002", "cert_issued", severity="high"), 2.0),
    ]
    _install(monkeypatch, sec=sec, auth=[], AUDIT_VIEW_EXCLUDED_EVENTS="")

    body = _get(client, limit=10, exclude_statuses="  LOW , ,")

    assert [r["event_id"] for r in body["logs"]] == ["s002"]
    assert body["hidden"] == 1


def test_severity_exclusion_costs_the_fast_path(monkeypatch, client):
    sec = [
        (_security_row(f"s{i:03d}", "zone_changed", severity="low"), float(i))
        for i in range(60)
    ]
    fake = _install(monkeypatch, sec=sec, auth=[], AUDIT_VIEW_EXCLUDED_EVENTS="")

    body = _get(client, limit=50, exclude_statuses="low")

    assert body["logs"] == [], "every row here is excluded"
    assert body["hidden"] == 60
    assert fake.mget_calls != [50], "a fast-path read would have ignored the denylist"


def test_an_exclusion_list_is_bounded(monkeypatch, client):
    _install(
        monkeypatch,
        sec=[(_security_row("s001", "zone_changed"), 1.0)],
        auth=[],
        AUDIT_VIEW_EXCLUDED_EVENTS="",
    )
    many = ",".join(f"event_{i:03d}" for i in range(80))

    body = _get(client, limit=10, exclude_events=many)

    assert len(body["excluded_events"]) == _audit_query.MAX_EXCLUSIONS
    assert body["excluded_events"] == sorted(body["excluded_events"])
