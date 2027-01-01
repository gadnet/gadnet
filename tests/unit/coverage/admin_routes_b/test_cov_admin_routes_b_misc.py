from __future__ import annotations

from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import (
    MemoryDb,
    admin_user,
    module,
    patch_audit,
    patch_cache,
)
from fastapi import HTTPException

import api.admin.routes.dashboard_metrics as dm
import api.admin.routes.gdpr as gd
import api.admin.routes.policies as po
import api.admin.routes.policy_catalog as pc
import api.admin.routes.system_status as ss
from api.admin.routes import rum
from api.infrastructure.gdpr.dsar import DSARError, EraseMode
from api.monitoring.admin_readiness import AdminReadiness, ReadinessIssue

class FakeCatalogModule:
    CatalogUnavailable = pc.policy_catalog.CatalogUnavailable

    def __init__(self):
        self.catalog = SimpleNamespace(
            sequence=7,
            sources=[SimpleNamespace(id="ads", name="Ads")],
            policies=[SimpleNamespace(id="kids", name="Kids")],
            conditional_rules=[SimpleNamespace(id="exam", name="Exam")],
        )
        self.refresh_error = None
        self.installed = []
        self.uninstalled = True

    async def catalog_view(self):
        return {"sources": ["ads"], "installed": []}

    async def refresh_catalog(self, triggered_by):
        if self.refresh_error:
            raise self.refresh_error

    async def cached_catalog(self):
        return self.catalog, {}

    async def install_source(
        self, entry, installed_by, refresh_interval_minutes, catalog_sequence
    ):
        self.installed.append(
            ("source", entry.id, refresh_interval_minutes, catalog_sequence)
        )
        return "src-1"

    async def install_policy(self, entry, installed_by):
        self.installed.append(("policy", entry.id))
        return "pol-1"

    async def install_conditional(self, entry, installed_by):
        self.installed.append(("rule", entry.id))
        return "rule-1"

    async def uninstall(self, catalog_id, removed_by):
        return self.uninstalled


@pytest.fixture
def catalog(monkeypatch):
    fake = FakeCatalogModule()
    monkeypatch.setattr(pc, "policy_catalog", fake)
    patch_audit(monkeypatch)
    return fake


async def test_catalog_view_and_refresh(catalog):
    u = admin_user()
    assert (await pc.get_catalog(current_user=u))["sources"] == ["ads"]
    assert (await pc.refresh_catalog(current_user=u))["success"] is True
    for kind, fragment in (
        ("disabled", "turned off"),
        ("unverified", "did not pass"),
        ("unreachable", "could not be reached"),
    ):
        catalog.refresh_error = catalog.CatalogUnavailable("x", kind=kind)
        with pytest.raises(HTTPException) as exc:
            await pc.refresh_catalog(current_user=u)
        assert exc.value.status_code == 503
        assert fragment in str(exc.value.detail)


async def test_catalog_installs(catalog):
    u = admin_user()
    out = await pc.install_catalog_source(
        catalog_id="ads",
        options=pc.CatalogInstallOptions(refresh_interval_minutes=60),
        current_user=u,
    )
    assert out["source_id"] == "src-1"
    await pc.install_catalog_source(catalog_id="ads", options=None, current_user=u)
    assert catalog.installed[:2] == [
        ("source", "ads", 60, 7),
        ("source", "ads", None, 7),
    ]
    assert (await pc.install_catalog_policy(catalog_id="kids", current_user=u))[
        "policy_id"
    ] == "pol-1"
    assert (await pc.install_catalog_conditional(catalog_id="exam", current_user=u))[
        "rule_id"
    ] == "rule-1"
    assert (await pc.uninstall_catalog_entry(catalog_id="ads", current_user=u))[
        "catalog_id"
    ] == "ads"

    for call in (
        pc.install_catalog_source(catalog_id="nope", options=None, current_user=u),
        pc.install_catalog_policy(catalog_id="nope", current_user=u),
        pc.install_catalog_conditional(catalog_id="nope", current_user=u),
    ):
        with pytest.raises(HTTPException) as exc:
            await call
        assert exc.value.status_code == 404
    catalog.catalog = None
    with pytest.raises(HTTPException):
        await pc.install_catalog_policy(catalog_id="kids", current_user=u)
    catalog.uninstalled = False
    with pytest.raises(HTTPException) as exc:
        await pc.uninstall_catalog_entry(catalog_id="ads", current_user=u)
    assert exc.value.status_code == 404


async def test_dns_stats(monkeypatch):
    cache = patch_cache(monkeypatch)
    stats_mod = module("api.network.dns_filter.dns_stats")

    class Agg:
        fail = False

        async def get_stats(self, top_n, hours):
            if self.fail:
                raise RuntimeError("monitor not running")
            return {"queries": 10, "top_n": top_n, "window_hours": hours}

    agg = Agg()
    monkeypatch.setattr(stats_mod, "dns_stats_aggregator", agg)
    out = await dm.dns_stats(top_n=5, hours=6)
    assert out == {"queries": 10, "top_n": 5, "window_hours": 6}
    assert cache.keys == ["cache:admin:metrics:dns_stats:5:6"]
    agg.fail = True
    out = await dm.dns_stats(top_n=5, hours=24)
    assert out["unavailable"] is True and out["queries"] == 0
    with pytest.raises(HTTPException) as exc:
        await dm.dns_stats(top_n=5, hours=12)
    assert exc.value.status_code == 422


async def test_metrics_history(monkeypatch):
    patch_cache(monkeypatch)

    async def series(name, window):
        return [{"t": 1, "v": len(name)}]

    monkeypatch.setattr(dm.metrics_history, "series", series)
    monkeypatch.setattr(
        dm.metrics_history, "window_for", lambda w: 3600 if w is None else min(w, 3600)
    )
    one = await dm.metrics_history_endpoint(series="cpu_percent", window=120)
    assert (
        one["series"] == "cpu_percent"
        and one["window"] == 120
        and one["window_max"] == 3600
    )
    many = await dm.metrics_history_endpoint(series="cpu_percent, dns_qps", window=None)
    assert set(many["series"]) == {"cpu_percent", "dns_qps"}


def test_rum_page_normalisation():
    assert rum._normalise_page("/admin/devices?x=1#top") == "/admin/devices"
    assert rum._normalise_page("/admin/devices/42") == "/admin/devices/{id}"
    assert rum._normalise_page("/c/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee") == "/c/{id}"
    assert rum._normalise_page("?only=query") == "<unknown>"
    assert rum._looks_like_id("short") is False
    assert rum._looks_like_id("not-hex-but-long-enough") is False


async def test_rum_ingest(monkeypatch):
    observed = []

    class Hist:
        def labels(self, metric, page):
            def observe(value):
                observed.append((metric, page, value))

            return SimpleNamespace(observe=observe)

    monkeypatch.setattr(rum, "client_perf_seconds", Hist())
    payload = rum._RUMPayload(
        marks=[
            rum._Mark(name="time_to_first_byte", ms=120, page="/admin/zones/7"),
            rum._Mark(name="custom_metric", ms=5),
            rum._Mark(name="time_to_interactive", ms=999_999),
        ]
    )
    out = await rum.ingest_rum(payload, current_user=admin_user())
    assert out["accepted"] == 1
    assert observed == [("time_to_first_byte", "/admin/zones/{id}", 0.12)]


@pytest.fixture
def dsar(monkeypatch):
    subject = SimpleNamespace(as_label=lambda: "user:kid")
    state = {"error": None, "audits": []}

    async def resolve(**kwargs):
        if state["error"]:
            raise state["error"]
        state["resolved"] = kwargs
        return subject

    async def export(subj):
        return {"records": [1, 2], "integrity": {"hmac_sha256": "h"}}

    async def erase(subj, mode):
        return {
            "mode": mode.value,
            "deleted": ["k1"],
            "pseudonymized": [],
            "failed": [],
            "complete": True,
        }

    async def record(event, details):
        state["audits"].append((event, details))

    monkeypatch.setattr(gd, "resolve_subject", resolve)
    monkeypatch.setattr(gd, "export_subject", export)
    monkeypatch.setattr(gd, "erase_subject", erase)
    monkeypatch.setattr(gd, "record_audit", record)
    audit = patch_audit(monkeypatch)
    return SimpleNamespace(state=state, audit=audit)


async def test_gdpr_export_and_erase(dsar):
    u = admin_user()
    out = await gd.gdpr_export(
        body=gd._SubjectRequest(user="kid"), current_user=u, _csrf=None
    )
    assert out["records"] == [1, 2]
    assert dsar.state["resolved"]["username"] == "kid"
    assert dsar.state["audits"][0][0] == "dsar.export.executed"
    out = await gd.gdpr_erase(
        body=gd.EraseRequest(user="kid"), current_user=u, _csrf=None
    )
    assert out["legal_basis"].startswith("Art. 17(1) GDPR")
    out = await gd.gdpr_erase(
        body=gd.EraseRequest(user="kid", mode=EraseMode.pseudonymize),
        current_user=u,
        _csrf=None,
    )
    assert "pseudonymisation" in out["legal_basis"]
    assert "security_event:*" in out["retained_categories"]
    assert dsar.audit.event_types() == ["dsar_export", "dsar_erase", "dsar_erase"]


async def test_gdpr_unknown_subject(dsar):
    dsar.state["error"] = DSARError("Subject not found")
    for call in (
        gd.gdpr_export(
            body=gd._SubjectRequest(mac="x"), current_user=admin_user(), _csrf=None
        ),
        gd.gdpr_erase(
            body=gd.EraseRequest(mac="x"), current_user=admin_user(), _csrf=None
        ),
    ):
        with pytest.raises(HTTPException) as exc:
            await call
        assert exc.value.status_code == 404


async def test_startup_status(monkeypatch):
    lifespan = module("api.startup.lifespan")
    monkeypatch.setattr(lifespan, "STARTUP_PHASES", {"3.1": {"status": "ok"}})
    monkeypatch.setattr(
        lifespan, "STARTUP_META", {"yield_at_ms": 12, "completed_at": "now"}
    )
    out = await ss.startup_status()
    assert out == {
        "phases": {"3.1": {"status": "ok"}},
        "yield_at_ms": 12,
        "completed_at": "now",
    }


def _readiness(heal="restart", restarting=False):
    issues = (
        [ReadinessIssue(code="phase_3_5", blocking=True, heal=heal)] if heal else []
    )
    return AdminReadiness(
        ready=not issues,
        issues=issues,
        health_status="degraded",
        restart_in_progress=restarting,
        process_pid=1,
    )


async def test_readiness_and_autoheal(monkeypatch):
    state = {"value": _readiness()}

    async def collect():
        return state["value"]

    monkeypatch.setattr(ss, "collect_admin_readiness", collect)
    db = MemoryDb()
    monkeypatch.setattr(module("api.core.database"), "db", db)
    conf = {"ADMIN_AUTOHEAL_MAX_ATTEMPTS": 1, "ADMIN_AUTOHEAL_WINDOW_SECONDS": 60}
    monkeypatch.setattr(
        module("api.core.config"),
        "_get_system_value",
        lambda k, d=None, t=None: conf.get(k, d),
    )

    assert (await ss.admin_readiness()).health_status == "degraded"
    claim = await ss.claim_autoheal()
    assert (claim.allowed, claim.attempts, claim.heal) == (True, 1, "restart")
    assert db.ttls[ss._AUTOHEAL_KEY] == 60
    refused = await ss.claim_autoheal()
    assert refused.status_code == 429

    state["value"] = _readiness(heal="none")
    none = await ss.claim_autoheal()
    assert (none.allowed, none.heal) == (False, "none")
    state["value"] = _readiness(restarting=True)
    assert (await ss.claim_autoheal()).allowed is False


async def test_device_policies(monkeypatch):
    patch_audit(monkeypatch)

    class Policy(SimpleNamespace):
        def model_dump(self):
            return dict(vars(self))

    class Mgr:
        deleted = True

        async def create_device_policy(self, **kwargs):
            return Policy(username=kwargs["username"], created_by=kwargs["created_by"])

        async def get_user_policies(self, username, current_user):
            return [Policy(username=username)]

        async def delete_device_policy(self, username, mac):
            return self.deleted

    mgr = Mgr()
    monkeypatch.setattr(po, "policy_manager", mgr)

    async def resolve(device_id):
        return ("device:x", "aa:bb:cc:dd:ee:ff")

    monkeypatch.setattr(
        module("api.admin.routes.devices"), "resolve_device_identifier", resolve
    )
    u = admin_user()
    req = SimpleNamespace(
        username="kid",
        device_mac="aa:bb:cc:dd:ee:ff",
        device_name="Tab",
        allowed_zones=["kids"],
        session_duration_hours=2,
    )
    out = await po.create_device_policy(request=req, current_user=u, _csrf=True)
    assert out["policy"] == {"username": "kid", "created_by": "admin"}
    out = await po.get_user_policies(username="kid", current_user=u)
    assert out["count"] == 1
    out = await po.delete_device_policy(
        username="kid", device_id="aa:bb:cc:dd:ee:ff", current_user=u, _csrf=True
    )
    assert out["success"] is True
    mgr.deleted = False
    with pytest.raises(HTTPException) as exc:
        await po.delete_device_policy(
            username="kid", device_id="aa:bb:cc:dd:ee:ff", current_user=u, _csrf=True
        )
    assert exc.value.status_code == 404
