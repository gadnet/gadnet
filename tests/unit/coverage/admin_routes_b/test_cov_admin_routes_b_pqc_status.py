from __future__ import annotations

import json
import time
from types import SimpleNamespace

import pytest
from _cov_admin_routes_b_helpers import MemoryDb, admin_user, module, patch_audit
from fastapi import HTTPException

import api.admin.routes.pqc_status as pq
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus


class AuditIndexDb(MemoryDb):
    def __init__(self, payloads=None):
        super().__init__()
        self.payloads = payloads or []
        self.fail_scan = False
        self.fail_mget = False

    async def zrevrangebyscore(self, key, hi, lo, offset, count):
        if self.fail_scan:
            raise ConnectionError("down")
        return [f"k{i}" for i in range(len(self.payloads))][:count]

    async def mget(self, keys):
        if self.fail_mget:
            raise ConnectionError("down")
        return self.payloads[: len(keys)]


def _hs(group, hybrid=False, leaf=False, ts=None):
    return {
        "event_type": "tls_handshake",
        "details": {"group": group, "hybrid_pqc": hybrid, "pq_leaf_served": leaf},
        "timestamp": ts,
    }


@pytest.fixture
def env(monkeypatch, tmp_path):
    db = AuditIndexDb()
    monkeypatch.setattr(pq, "db", db)
    monkeypatch.setitem(pq._PAYLOAD_CACHE, "payload", None)
    monkeypatch.setitem(pq._PAYLOAD_CACHE, "computed_at", 0.0)
    cli = module("api.certificates.openssl_cli")
    monkeypatch.setattr(cli, "is_openssl_cli_pqc_available", lambda: True)
    monkeypatch.setattr(cli, "is_openssl_cli_mlkem_available", lambda: False)
    config_mod = module("api.core.config")
    conf: dict = {"CA_PQ_SERVER_CERT_PATH": str(tmp_path / "leaf.crt")}
    monkeypatch.setattr(
        config_mod, "_get_system_value", lambda k, d=None, *a: conf.get(k, d)
    )
    listener = {"enabled": False}
    monkeypatch.setattr(
        config_mod, "_resolve_pq_listener_enabled", lambda: listener["enabled"]
    )
    override = tmp_path / "override" / "pq_listener_enabled"
    monkeypatch.setattr(
        config_mod, "_get_pq_listener_override_path", lambda: str(override)
    )

    def no_ca():
        raise RuntimeError("no CA in tests")

    monkeypatch.setattr(
        module("api.certificates.internal_ca"), "get_internal_ca_manager", no_ca
    )
    ssl_mgr = module("api.certificates.ssl_manager")
    build_error = {"value": None}
    monkeypatch.setattr(ssl_mgr, "get_pq_ssl_build_error", lambda: build_error["value"])
    audit = patch_audit(monkeypatch, pq)
    return SimpleNamespace(
        db=db,
        conf=conf,
        listener=listener,
        override=override,
        tmp=tmp_path,
        build_error=build_error,
        audit=audit,
        u=admin_user(),
        ssl_mgr=ssl_mgr,
    )


def test_openssl_floor_checks(monkeypatch):
    monkeypatch.setattr(pq.ssl, "OPENSSL_VERSION_INFO", (3, 5, 1, 0, 0))
    assert pq._linked_openssl_meets_pqc_floor() is True
    monkeypatch.setattr(pq.ssl, "OPENSSL_VERSION_INFO", (3, 0, 13, 0, 0))
    assert pq._linked_openssl_meets_pqc_floor() is False
    monkeypatch.setattr(pq.ssl, "OPENSSL_VERSION_INFO", None)
    assert pq._linked_openssl_meets_pqc_floor() is False


def test_tls_groups_state():
    state = pq._collect_tls_groups_state()
    assert state.hybrid_pqc_members[0] == "X25519MLKEM768"
    assert state.advertised


def test_pq_listener_state_variants(env):
    state = pq._collect_pq_listener_state()
    assert (state.enabled, state.misconfigured) == (False, False)
    env.listener["enabled"] = True
    state = pq._collect_pq_listener_state()
    assert state.misconfigured is True and "not found" in state.misconfig_reason
    (env.tmp / "leaf.crt").write_text("pem")
    env.build_error["value"] = "key does not decrypt"
    state = pq._collect_pq_listener_state()
    assert state.misconfig_reason == "key does not decrypt"


def test_listener_status_sources(env):
    out = pq._resolve_listener_status_with_source()
    assert (out["enabled"], out["source"]) == (False, "default")
    env.conf["PQ_LISTENER_ENABLED"] = "true"
    out = pq._resolve_listener_status_with_source()
    assert (out["enabled"], out["source"]) == (True, "system.conf")
    env.override.parent.mkdir(parents=True)
    env.override.write_text("0")
    out = pq._resolve_listener_status_with_source()
    assert (out["enabled"], out["source"]) == (False, "override")


def test_bucket_handshake_events():
    events = [
        _hs("X25519MLKEM768", hybrid=True, leaf=True, ts=1_700_000_000),
        _hs("x25519", ts="2026-10-01T00:00:00Z"),
        _hs("x25519", ts="garbage"),
        {"event_type": "tls_handshake", "details": "x"},
        {"event_type": "other"},
        "not-a-dict",
    ]
    by_group, hybrid, leaf, newest, oldest = pq._bucket_handshake_events(events)
    assert by_group == {"X25519MLKEM768": 1, "x25519": 2, "unknown": 1}
    assert (hybrid, leaf) == (1, 1)
    assert newest.startswith("2026-10-01") and oldest.startswith("2023-11-14")


def test_classify_and_ca_health():
    payloads = [
        None,
        "{bad",
        json.dumps(["list"]),
        json.dumps(_hs("x25519")),
        {"event_type": "pqc_ca_init_ok", "timestamp": "2026-10-02T00:00:00"},
        {"event_type": "pqc_ca_init_failed", "timestamp": "2026-10-01T00:00:00"},
        {"event_type": "pqc_leaf_init_failed", "timestamp": "2026-10-03T00:00:00"},
        {"event_type": "pqc_ca_init_ok", "timestamp": "older"},
    ]
    hs, ok, ca_fail, leaf_fail = pq._classify_audit_payloads(payloads)
    assert len(hs) == 1
    assert (ok, ca_fail, leaf_fail) == (
        "2026-10-02T00:00:00",
        "2026-10-01T00:00:00",
        "2026-10-03T00:00:00",
    )
    assert pq._build_ca_health(ok, ca_fail, leaf_fail).ca_init_ok is False
    assert pq._build_ca_health(None, None, None).ca_init_ok is True
    assert pq._build_ca_health(None, "t", None).ca_init_ok is False
    assert pq._max_iso("a", None) == "a" and pq._max_iso(None, "b") == "b"


def _openssl(ok=True):
    return pq._OpenSSLState(
        version="x",
        pqc_available=ok,
        cli_mldsa_available=True,
        cli_mlkem_available=True,
    )


def _window(total, hybrid):
    return pq._build_handshakes_window(
        [_hs("X25519MLKEM768", hybrid=True)] * hybrid
        + [_hs("x25519")] * (total - hybrid),
        False,
    )


def test_verdict_matrix():
    healthy = pq._build_ca_health(None, None, None)
    broken = pq._build_ca_health(None, "t", None)
    assert pq._compute_verdict(_openssl(), None, broken) == "FAILED"
    assert pq._compute_verdict(_openssl(False), None, healthy) == "INACTIVE"
    assert pq._compute_verdict(_openssl(), None, healthy) == "DEGRADED"
    assert pq._compute_verdict(_openssl(), _window(0, 0), healthy) == "PRISTINE"
    assert pq._compute_verdict(_openssl(), _window(3, 0), healthy) == "AWAITING_CLIENTS"
    assert pq._compute_verdict(_openssl(), _window(2, 2), healthy) == "ACTIVE"
    assert pq._compute_verdict(_openssl(), _window(4, 1), healthy) == "DEGRADED"


async def test_scan_window_and_shims(env, monkeypatch):
    env.db.payloads = [
        _hs("x25519"),
        {"event_type": "pqc_ca_init_failed", "timestamp": "t"},
    ]
    window = await pq._aggregate_handshakes_24h()
    assert window.total == 1
    health = await pq._collect_ca_health()
    assert health.ca_init_ok is False

    monkeypatch.setattr(pq, "_MAX_HANDSHAKES_SCANNED", 1)
    payloads, truncated, ok = await pq._scan_security_audit_window_24h()
    assert (len(payloads), truncated, ok) == (1, True, True)

    env.db.payloads = []
    assert await pq._scan_security_audit_window_24h() == ([], False, True)

    env.db.payloads = [_hs("x")]
    env.db.fail_mget = True
    assert (await pq._scan_security_audit_window_24h())[2] is False
    env.db.fail_scan = True
    assert await pq._aggregate_handshakes_24h() is None
    assert (await pq._collect_ca_health()).ca_init_ok is True


async def test_compute_payload_cache_and_endpoint(env):
    env.db.payloads = [_hs("X25519MLKEM768", hybrid=True)]
    first = await pq.get_pqc_status(current_user=env.u)
    assert first["handshakes_24h"]["total"] == 1
    assert pq.peek_cached_pqc_payload() is first
    env.db.payloads = []
    assert await pq.compute_pqc_status_payload() is first
    fresh = await pq.compute_pqc_status_payload(force_refresh=True)
    assert fresh["handshakes_24h"]["total"] == 0
    env.db.fail_scan = True
    degraded = await pq.compute_pqc_status_payload(force_refresh=True)
    assert degraded["handshakes_24h"] is None


async def test_listener_status_endpoint(env):
    out = await pq.get_pq_listener_status(current_user=env.u)
    assert out["source"] == "default"


def _rate_limiter(monkeypatch, statuses):
    async def check(identifier, max_requests, window_seconds):
        return statuses.pop(0) if statuses else (RateLimitStatus.ALLOWED, {})

    monkeypatch.setattr(pq.redis_rate_limiter, "check_rate_limit", check)


async def test_toggle_rate_limited(env, monkeypatch):
    _rate_limiter(
        monkeypatch, [(RateLimitStatus.LIMITED, {"reset_at": time.time() + 9})]
    )
    with pytest.raises(HTTPException) as exc:
        await pq.toggle_pq_listener(current_user=env.u)
    assert exc.value.status_code == 429


async def test_toggle_on_windows_writes_override(env, monkeypatch):
    _rate_limiter(monkeypatch, [])
    monkeypatch.setattr(pq.sys, "platform", "win32")
    monkeypatch.setitem(pq._PAYLOAD_CACHE, "payload", {"stale": True})
    out = await pq.toggle_pq_listener(current_user=env.u)
    assert env.override.read_text() == "1"
    assert out["data"]["pq_listener_enabled"] is True
    assert out["data"]["restart_scheduled"] is False
    assert pq._PAYLOAD_CACHE["payload"] is None
    ev = env.audit.events("log_security_event")[0]
    assert (ev["event_type"], ev["severity"]) == ("pq_listener_toggled", "critical")


async def test_toggle_on_device_paths(env, monkeypatch):
    _rate_limiter(monkeypatch, [])
    monkeypatch.setattr(pq.sys, "platform", "linux")
    monkeypatch.setattr(env.ssl_mgr, "probe_configured_pq_listener", lambda: "bad key")
    with pytest.raises(HTTPException) as exc:
        await pq.toggle_pq_listener(current_user=env.u)
    assert exc.value.status_code == 422

    monkeypatch.setattr(env.ssl_mgr, "probe_configured_pq_listener", lambda: None)
    sc = module("api.admin.routes.system_control")
    spawn = {"error": None}

    async def schedule(reason):
        return spawn["error"]

    monkeypatch.setattr(sc, "schedule_detached_app_restart", schedule)
    out = await pq.toggle_pq_listener(current_user=env.u)
    assert out["data"]["restart_status_url"] == sc.RESTART_STATUS_URL

    env.listener["enabled"] = False
    spawn["error"] = "fork failed"
    with pytest.raises(HTTPException) as exc:
        await pq.toggle_pq_listener(current_user=env.u)
    assert exc.value.status_code == 500
    assert env.override.read_text() == "0"
    assert "pq_listener_toggle_rollback" in env.audit.event_types()

    env.listener["enabled"] = True
    spawn["error"] = None
    out = await pq.toggle_pq_listener(current_user=env.u)
    assert out["data"]["pq_listener_enabled"] is False


async def test_toggle_override_write_failure(env, monkeypatch):
    _rate_limiter(monkeypatch, [])
    monkeypatch.setattr(pq.sys, "platform", "win32")
    env.override.parent.parent.mkdir(exist_ok=True)
    env.override.parent.write_text("a file where a directory should be")
    with pytest.raises(HTTPException) as exc:
        await pq.toggle_pq_listener(current_user=env.u)
    assert exc.value.status_code == 500


async def test_rollback_failure_is_audited(env, tmp_path):
    missing = tmp_path / "no-such-dir" / "file"
    missing.parent.write_text("not a directory")
    await pq._rollback_pq_listener_override(
        missing,
        current_state=False,
        new_state=True,
        username="admin",
        restart_error="x",
    )
    assert env.audit.event_types() == ["pq_listener_toggle_rollback_failed"]


async def test_reissue_refusals_and_failure(env, monkeypatch):
    _rate_limiter(
        monkeypatch, [(RateLimitStatus.LIMITED, {"reset_at": time.time() + 5})]
    )
    with pytest.raises(HTTPException) as exc:
        await pq.reissue_pq_admin_leaf(current_user=env.u)
    assert exc.value.status_code == 429

    algorithms = module("api.certificates.algorithms")
    monkeypatch.setattr(algorithms, "pq_supported", lambda: False)
    monkeypatch.setattr(
        algorithms, "pq_supported_reason", lambda: "CA_PQ_ENABLED=false"
    )
    with pytest.raises(HTTPException) as exc:
        await pq.reissue_pq_admin_leaf(current_user=env.u)
    assert exc.value.status_code == 422

    monkeypatch.setattr(algorithms, "pq_supported", lambda: True)

    class FailingCA:
        async def _create_pq_leaf_cert(self, force):
            raise RuntimeError("openssl genpkey failed")

    monkeypatch.setattr(
        module("api.certificates.internal_ca"),
        "get_internal_ca_manager",
        lambda: FailingCA(),
    )
    with pytest.raises(HTTPException) as exc:
        await pq.reissue_pq_admin_leaf(current_user=env.u)
    assert exc.value.status_code == 500
    assert env.audit.event_types() == ["pqc_leaf_reissue_failed"]
