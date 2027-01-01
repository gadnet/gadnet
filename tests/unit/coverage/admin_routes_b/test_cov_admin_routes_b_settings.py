from __future__ import annotations

import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_admin_routes_b_helpers import MemoryDb, admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.settings as st
import api.admin.routes.settings_schema as schema


def _coerce(value, value_type):
    if value_type is bool:
        return str(value).strip().lower() in {"true", "1", "yes"}
    if value_type is int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return value
    return value


class SettingsDb(MemoryDb):
    def __init__(self):
        super().__init__()
        self.published = []
        self.deleted_patterns = []
        client = SimpleNamespace(publish=self._publish)
        self.redis_backend = SimpleNamespace(client=client)

    async def _publish(self, channel, value):
        self.published.append((channel, value))
        return 1

    async def _should_attempt_redis(self):
        return True

    async def delete_pattern(self, pattern):
        self.deleted_patterns.append(pattern)


@pytest.fixture
def env(monkeypatch):
    conf: dict = {}

    def get_value(key, default=None, value_type=str):
        return _coerce(conf.get(key, default), value_type)

    def set_value(key, value):
        if conf.get("__fail_set__"):
            raise OSError("read-only fs")
        conf[key] = value

    monkeypatch.setattr(st, "_get_system_value", get_value)
    monkeypatch.setattr(st, "_set_system_value", set_value)
    monkeypatch.setattr(
        st,
        "_set_system_values",
        lambda values: [set_value(k, v) for k, v in values.items()],
    )
    db = SettingsDb()
    monkeypatch.setattr(st, "db", db)
    lbu = []
    monkeypatch.setattr(
        st, "schedule_lbu_commit_debounced", lambda reason: lbu.append(reason)
    )
    audit = patch_audit(monkeypatch, st)
    monkeypatch.setattr(
        st,
        "get_config",
        lambda: SimpleNamespace(network=SimpleNamespace(ROUTER_IP="10.0.0.1")),
    )
    sched = {"jobs": []}

    class Sched:
        def modify_job(self, job_id, next_run_time):
            sched["jobs"].append(job_id)

    monkeypatch.setattr(
        module("api.scheduling.scheduler"), "get_scheduler", lambda: Sched()
    )
    return SimpleNamespace(
        conf=conf, db=db, lbu=lbu, audit=audit, sched=sched, u=admin_user()
    )


def test_schema_validators():
    assert schema._validate_bool(True) == "true"
    assert schema._validate_bool(" Yes ") == "true"
    assert schema._validate_bool("0") == "false"
    with pytest.raises(ValueError):
        schema._validate_bool("maybe")
    v = schema._make_int_validator(1, 10)
    assert v("5") == "5"
    for bad in ("x", 0, 11):
        with pytest.raises(ValueError):
            v(bad)
    assert schema._validate_rate(" 10 / min ") == "10/minute"
    assert schema._validate_rate("3/hr") == "3/hour"
    for bad in (10, "ten per minute"):
        with pytest.raises(ValueError):
            schema._validate_rate(bad)
    e = schema._make_enum_validator(("Off", "On"))
    assert e(" on ") == "On"
    for bad in (1, "maybe"):
        with pytest.raises(ValueError):
            e(bad)
    assert schema._validate_hhmm("3:10") == "03:10"
    for bad in (310, "25:00"):
        with pytest.raises(ValueError):
            schema._validate_hhmm(bad)


@pytest.mark.parametrize(
    "value",
    [
        5,
        "http://updates.example",
        "https://up date.example",
        "https://",
        "https://u:p@host",
        "https://x$y",
    ],
)
def test_https_url_rejections(value):
    with pytest.raises(ValueError):
        schema._validate_https_url(value)


def test_https_url_and_relay_url():
    assert (
        schema._validate_https_url(" https://updates.example/x ")
        == "https://updates.example/x"
    )
    assert schema._validate_relay_url("wss://relay.example/remote/v1").startswith(
        "wss://"
    )
    with pytest.raises(ValueError):
        schema._validate_relay_url("http://relay.example")


def test_page_path_validator():
    assert schema._validate_page_path("/my-push/") == "/my-push"
    for bad in (5, "/", "/a$b", "no-slash", "/admin/x", "/a b"):
        with pytest.raises(ValueError):
            schema._validate_page_path(bad)


def test_schema_lookups():
    assert schema.get_field("TRAFFIC_ACCT_MODE").section == "privacy"
    assert schema.get_field("NOPE") is None
    keys = {f.key for f in schema.fields_for_section("privacy")}
    assert {"TRAFFIC_ACCT_MODE", "TRAFFIC_ACCT_PRESET"} <= keys


def test_format_capacity_and_health_labels():
    assert st._format_capacity({}) == "Unknown"
    assert st._format_capacity({"used_gb": 1, "total_gb": 4}) == "1 / 4 GB"
    assert (
        st._format_capacity({"used_gb": 1, "total_gb": 4, "usage_percent": 25})
        == "1 / 4 GB (25%)"
    )
    assert st._localize_health_status("HEALTHY") == "Healthy"
    assert st._localize_health_status("weird") == "Weird"


def test_coerce_for_compare():
    assert st._coerce_for_compare("yes", bool) is True
    assert st._coerce_for_compare("30", int) == 30
    assert st._coerce_for_compare("x", int) == "x"
    assert st._coerce_for_compare("x", str) == "x"


async def test_system_info_rich_and_fallback(env, monkeypatch):
    collector_mod = module("api.monitoring.system_info")

    class Collector:
        async def get_system_info(self):
            return {
                "versions": {"alpine_version": "3.24", "kernel_version": "6.18"},
                "cpu": {"cores": 4, "usage_percent": 7, "model": "Cortex-A76"},
                "memory": {"used_gb": 1, "total_gb": 8},
                "disk": {},
                "uptime": {"uptime_formatted": "1d"},
                "cpu_temperature": {"available": True, "celsius": 51},
                "hostname": "gadnet",
            }

    monkeypatch.setattr(collector_mod, "system_info_collector", Collector())

    class Health:
        async def get_all_health_checks(self):
            return {"overall_status": "degraded"}

    monkeypatch.setattr(
        module("api.monitoring.dashboard_health"), "dashboard_health_checker", Health()
    )
    fields = {f.key: f.current_value for f in await st._collect_system_info_fields()}
    assert fields["CPU"] == "Cortex-A76 ×4 (7%)"
    assert fields["CPU_TEMPERATURE"] == "51 °C"
    assert fields["HEALTH"] == "Degraded"
    assert fields["ROUTER_IP"] == "10.0.0.1"

    class Broken:
        async def get_system_info(self):
            raise RuntimeError("psutil missing")

    monkeypatch.setattr(collector_mod, "system_info_collector", Broken())
    fields = {f.key for f in await st._collect_system_info_fields()}
    assert {"PLATFORM", "PYTHON_VERSION", "GADNET_HOSTNAME"} <= fields


async def test_list_and_get_sections(env, monkeypatch):
    async def thin():
        return []

    monkeypatch.setattr(st, "_collect_system_info_fields", thin)
    out = await st.list_sections(_current_user=env.u)
    ids = [s["id"] for s in out["sections"]]
    assert ids == list(schema.SECTION_ORDER)
    privacy = await st.get_section("privacy", _current_user=env.u)
    assert privacy["read_only"] is False
    mode = next(f for f in privacy["fields"] if f["key"] == "TRAFFIC_ACCT_MODE")
    assert mode["current_value"] == "per-device"
    info = await st.get_section("system_info", _current_user=env.u)
    assert info["read_only"] is True
    with pytest.raises(HTTPException) as exc:
        await st.get_section("nope", _current_user=env.u)
    assert exc.value.status_code == 422


def _put(env, section, values):
    return st.update_section(
        section,
        st.SettingsUpdateRequest(values=values),
        http_request=SimpleNamespace(),
        current_user=env.u,
    )


async def test_update_section_refusals(env):
    for section, values in (
        ("nope", {"a": 1}),
        ("system_info", {"a": 1}),
        ("privacy", {"NOT_A_KEY": 1}),
        ("privacy", {"BROWSER_REMOTE_RELAY_URL": "wss://x.example"}),
    ):
        with pytest.raises(HTTPException) as exc:
            await _put(env, section, values)
        assert exc.value.status_code == 422
    with pytest.raises(HTTPException) as exc:
        await _put(env, "privacy", {"TRAFFIC_ACCT_MODE": "everything"})
    assert exc.value.detail["field_errors"].keys() == {"TRAFFIC_ACCT_MODE"}
    out = await _put(env, "privacy", {})
    assert out["changed"] == []


async def test_update_section_persists_and_hot_reloads(env):
    out = await _put(
        env,
        "privacy",
        {"TRAFFIC_ACCT_MODE": "aggregate", "TRAFFIC_ACCT_RETENTION_HOURS": "72"},
    )
    assert out["changed"] == ["TRAFFIC_ACCT_MODE"]
    assert out["unchanged"] == ["TRAFFIC_ACCT_RETENTION_HOURS"]
    assert out["hot_reloaded"] == ["TRAFFIC_ACCT_MODE"]
    assert env.conf["TRAFFIC_ACCT_MODE"] == "aggregate"
    assert env.db.published == [("traffic:acct_mode_changed", "aggregate")]
    assert env.db.deleted_patterns and env.sched["jobs"] == ["traffic_accounting_poll"]
    assert env.lbu == ["settings:privacy"]
    ev = env.audit.events("log_security_event")[-1]
    assert ev["details"]["diff"]["TRAFFIC_ACCT_MODE"] == {
        "before": "per-device",
        "after": "aggregate",
    }

    again = await _put(env, "privacy", {"TRAFFIC_ACCT_MODE": "aggregate"})
    assert (again["changed"], again["unchanged"]) == ([], ["TRAFFIC_ACCT_MODE"])

    env.conf["__fail_set__"] = True
    with pytest.raises(HTTPException) as exc:
        await _put(env, "privacy", {"TRAFFIC_ACCT_MODE": "off"})
    assert exc.value.status_code == 500


async def test_forensic_preset_requires_fresh_webauthn(env, monkeypatch):
    with pytest.raises(HTTPException) as exc:
        await _put(env, "privacy", {"TRAFFIC_ACCT_PRESET": "forensic"})
    assert exc.value.status_code == 401
    assert exc.value.detail["step_up_required"] is True

    await env.db.set("webauthn:recent:admin", str(int(time.time())))
    monkeypatch.setattr(
        "api.auth.fresh_proof.has_fresh_proof", AsyncMock(return_value=True)
    )
    out = await _put(env, "privacy", {"TRAFFIC_ACCT_PRESET": "forensic"})
    assert out["changed"] == ["TRAFFIC_ACCT_PRESET"] and out["restart_required"] is True
    assert env.conf["TRAFFIC_ACCT_FORENSIC_CONSENT_ADMIN"] == "admin"
    assert "privacy.forensic_mode_enabled" in env.audit.event_types()

    out = await _put(env, "privacy", {"TRAFFIC_ACCT_PRESET": "standard"})
    assert env.conf["TRAFFIC_ACCT_FORENSIC_CONSENT_ADMIN"] == ""
    assert "privacy.forensic_mode_disabled" in env.audit.event_types()
    await _put(env, "privacy", {"TRAFFIC_ACCT_PRESET": "tightened"})
    assert env.audit.event_types().count("privacy.preset_changed") == 1


async def test_forensic_step_up_bad_marker_and_noop(env):
    await env.db.set("webauthn:recent:admin", "not-a-number")
    with pytest.raises(HTTPException):
        await st._enforce_forensic_step_up("admin", {"TRAFFIC_ACCT_PRESET": "forensic"})
    assert (
        await st._enforce_forensic_step_up("admin", {"TRAFFIC_ACCT_PRESET": "standard"})
        is None
    )
