from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
from _cov_admin_dash_helpers import FakeDb, make_user

from api.admin.dashboards import compliance
from api.core.exceptions import HTTPValidationError

NOW = datetime.now(UTC)


class FakeRetention:
    def __init__(self, next_cleanup="2030-01-01T00:00:00+00:00"):
        self.next_cleanup = next_cleanup

    async def get_retention_status(self, _user):
        return {
            "next_cleanup": self.next_cleanup,
            "last_cleanup": "2026-01-01T00:00:00+00:00",
            "policies": {
                "logs": {"retention_days": 90, "auto_delete": True},
                "archive": {"retention_days": 0, "auto_delete": False},
                "long": {"retention_days": 1000, "auto_delete": True},
            },
        }

    async def get_data_inventory(self, _user):
        return {
            "logs": {"total_items": 80, "age_distribution": {"over_365_days": 20}},
            "archive": {"total_items": 20, "age_distribution": {}},
            "long": {"total_items": 0, "age_distribution": {"over_365_days": 0}},
        }


@pytest.fixture
def env(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(compliance, "db", db)
    monkeypatch.setattr(compliance, "retention_manager", FakeRetention())
    manager = compliance.ComplianceDashboardManager()
    monkeypatch.setattr(compliance, "dashboard_manager", manager)
    return db, manager


def _seed(db: FakeDb) -> None:
    db.store["gdpr_audit:1"] = {
        "event_type": "export",
        "requested_by": "alice",
        "timestamp": "2026-10-01T00:00:00+00:00",
    }
    db.store["gdpr_audit:2"] = {"event_type": "erase", "timestamp": "2026-10-02"}
    db.store["gdpr_audit:3"] = {"type": "rectify", "timestamp": "2026-09-01"}
    db.store["gdpr_audit:4"] = {"event_type": "unknown-kind", "timestamp": "2026-08"}
    old = (NOW - timedelta(days=40)).isoformat()
    db.store["gdpr_request:1"] = {"status": "pending", "created_at": old}
    db.store["gdpr_request:2"] = {"status": "pending", "created_at": "garbage"}
    db.store["gdpr_request:3"] = {"status": "done"}
    recent = (NOW - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    db.store["security_event:1"] = {"severity": "CRITICAL", "timestamp": recent}
    db.store["security_event:2"] = {"severity": "high", "timestamp": recent}
    db.store["security_event:3"] = {"severity": "medium", "timestamp": recent}
    db.store["security_event:4"] = {"severity": "low", "timestamp": "bad"}
    db.store["users:a"] = {}
    db.store["users:b"] = {}
    db.store["user_consent:a"] = {}
    db.store["audit_log:1"] = {"action": "login", "user": "a", "timestamp": recent}
    db.store["audit_log:2"] = {"timestamp": "nope"}
    db.store["audit_log:3"] = {"action": "old", "timestamp": "2000-01-01T00:00:00Z"}


async def test_full_dashboard_data(env):
    db, manager = env
    _seed(db)
    user = make_user()
    data = await manager.get_dashboard_data(user)

    gdpr = data["gdpr_metrics"]
    assert gdpr["data_requests"]["by_type"] == {
        "access": 1,
        "erasure": 1,
        "portability": 0,
        "rectification": 1,
    }
    assert gdpr["consent"] == {
        "consent_rate": 50.0,
        "total_consents": 1,
        "total_users": 2,
    }
    sec = data["security_compliance"]
    assert sec["events_by_severity"] == {
        "critical": 1,
        "high": 1,
        "medium": 1,
        "low": 1,
    }
    assert sec["events_last_7_days"] == 3
    assert sec["security_score"] == 100 - 10 - 5 - 2

    ret = data["retention_status"]
    assert ret["total_data_items"] == 100
    assert ret["expired_items"] == 20
    assert ret["compliance_rate"] == 80.0
    assert ret["policies_active"] == 2

    audit = data["audit_summary"]
    assert audit["total_audit_logs"] == 3
    assert audit["logs_last_30_days"] == 1

    overview = data["overview"]
    assert overview["gdpr_score"] == 76.0
    assert overview["security_score"] == 83.0
    assert overview["retention_score"] == 90.0
    assert overview["audit_score"] == 80.0
    assert overview["overall_score"] == round((76 + 83 + 90 + 80) / 4, 1)
    assert overview["compliance_status"] == "satisfactory"

    actions = data["action_items"]
    assert [a["category"] for a in actions] == ["policy", "gdpr", "retention"]
    assert "Process 2 pending GDPR requests" in actions[1]["action"]
    assert len(data["compliance_trends"]["dates"]) == 30
    assert [a["action"] for a in data["recent_activities"]][0] == "erase"

    db.store.clear()
    assert await manager.get_dashboard_data(user) is data


async def test_collector_failure_degrades_to_empty(env, monkeypatch):
    _db, manager = env
    monkeypatch.setattr(
        manager, "_get_audit_summary", AsyncMock(side_effect=RuntimeError("x"))
    )
    data = await manager.get_dashboard_data(make_user())
    assert data["audit_summary"] == {}
    assert data["overview"]["compliance_status"] in {
        "excellent",
        "good",
        "satisfactory",
    }


async def test_standalone_collectors_scan_themselves(env):
    db, manager = env
    _seed(db)
    user = make_user()
    gdpr = await manager._get_gdpr_metrics(user)
    assert gdpr["data_requests"]["total"] == 3
    sec = await manager._get_security_compliance(user)
    assert sec["events_by_severity"]["critical"] == 1
    acts = await manager._get_recent_activities(user)
    assert len(acts) == 4
    items = await manager._get_action_items(user)
    assert items[1]["priority"] == "high"
    assert await manager._calculate_gdpr_score(user) == 76.0
    assert await manager._calculate_security_score(user) == 83.0


async def test_fetch_prefix_values_fails_soft(env, monkeypatch):
    db, manager = env
    assert await manager._fetch_prefix_values("nothing:*") == []
    monkeypatch.setattr(db, "keys", AsyncMock(side_effect=ConnectionError))
    assert await manager._fetch_prefix_values("x:*") == []


async def test_scores_with_empty_store(env, monkeypatch):
    _db, manager = env
    user = make_user()
    assert await manager._calculate_gdpr_score(user) == 100.0
    assert await manager._calculate_audit_score(user) == 80.0
    retention = await manager._get_retention_status(user)
    assert retention["compliance_rate"] == 80.0

    class EmptyRetention(FakeRetention):
        async def get_data_inventory(self, _user):
            return {}

    monkeypatch.setattr(compliance, "retention_manager", EmptyRetention(None))
    assert await manager._calculate_retention_score(user) == 100.0
    assert (await manager._get_retention_status(user))["compliance_rate"] == 100
    items = await manager._get_action_items(user, gdpr_request_vals=[])
    assert [i["category"] for i in items] == ["policy"]


@pytest.mark.parametrize(
    ("score", "status"),
    [
        (99, "excellent"),
        (90, "good"),
        (75, "satisfactory"),
        (65, "needs_improvement"),
        (10, "critical"),
    ],
)
def test_compliance_status(score, status):
    assert (
        compliance.ComplianceDashboardManager()._get_compliance_status(score) == status
    )


def test_trend_svg_and_action_html():
    mgr = compliance.ComplianceDashboardManager
    assert mgr._generate_trend_svg({}) == "<p>No trend data yet.</p>"
    svg = mgr._generate_trend_svg(
        {"dates": ["d1", "<d2>"], "compliance_scores": [150, "bad"]}
    )
    assert svg.startswith("<svg")
    assert svg.count("<circle") == 2
    assert "&lt;d2&gt;" in svg
    assert "100%" in svg and "0%" in svg
    inst = mgr()
    data = {
        "overview": {
            "compliance_status": "good",
            "overall_score": 90,
            "gdpr_score": 90,
            "security_score": 90,
            "retention_score": 90,
            "audit_score": 90,
        },
        "gdpr_metrics": {"data_requests": {"total": 0}},
        "retention_status": {"compliance_rate": 100},
        "security_compliance": {"security_score": 90},
        "action_items": [],
        "compliance_trends": {},
    }
    assert "<p>No action items at this time.</p>" in inst.generate_dashboard_html(data)
    data["action_items"] = [
        {
            "priority": "high",
            "category": "gdpr",
            "action": "Do it & verify",
            "due_date": "2026-11-01T00:00:00",
            "status": "pending",
        }
    ]
    html = inst.generate_dashboard_html(data)
    assert "Do it &amp; verify" in html
    assert "priority-high" in html and "Due: 2026-11-01 " in html


async def test_routes(env):
    db, manager = env
    _seed(db)
    user = make_user()
    data = await compliance.get_dashboard_data(current_user=user)
    assert set(data) >= {"overview", "gdpr_metrics"}

    view = await compliance.view_dashboard(current_user=user)
    body = view.body.decode()
    assert "Compliance Dashboard" in body
    assert f"{data['overview']['overall_score']}%" in body

    assert await compliance.get_category_metrics("gdpr", current_user=user) == (
        data["gdpr_metrics"]
    )
    assert (await compliance.get_category_metrics("security", current_user=user))[
        "security_score"
    ] == 83
    assert "compliance_rate" in await compliance.get_category_metrics(
        "retention", current_user=user
    )
    assert "total_audit_logs" in await compliance.get_category_metrics(
        "audit", current_user=user
    )
    with pytest.raises(HTTPValidationError):
        await compliance.get_category_metrics("nope", current_user=user)

    assert await compliance.export_dashboard_data(format="json", current_user=user)
    with pytest.raises(HTTPValidationError):
        await compliance.export_dashboard_data(format="csv", current_user=user)

    refreshed = await compliance.refresh_dashboard_data(current_user=user)
    assert refreshed["status"] == "refreshed"
    assert refreshed["metrics_count"] == 8


async def test_cache_older_than_a_day_is_not_served(env):
    db, manager = env
    user = make_user()
    stale = {"overview": "stale"}
    manager.metrics_cache[f"compliance_dashboard:{user.username}"] = {
        "timestamp": datetime.now(UTC) - timedelta(days=1, seconds=10),
        "data": stale,
    }
    data = await manager.get_dashboard_data(user)
    assert data is not stale


async def test_recent_activities_tolerate_record_without_timestamp(env):
    db, manager = env
    db.store["gdpr_audit:1"] = {"event_type": "export", "timestamp": "2026-10-01"}
    db.store["gdpr_audit:2"] = {"event_type": "erase"}
    acts = await manager._get_recent_activities(make_user())
    assert [a["action"] for a in acts] == ["export", "erase"]
