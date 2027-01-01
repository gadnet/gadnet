from __future__ import annotations

import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.admin.routes import pqc_status as mod


def _fake_db_with(
    zrevrange_result=None, mget_result=None, zrevrange_exc=None, mget_exc=None
):
    zrevrange = (
        AsyncMock(side_effect=zrevrange_exc)
        if zrevrange_exc is not None
        else AsyncMock(return_value=zrevrange_result or [])
    )
    mget = (
        AsyncMock(side_effect=mget_exc)
        if mget_exc is not None
        else AsyncMock(return_value=mget_result or [])
    )
    return SimpleNamespace(zrevrangebyscore=zrevrange, mget=mget)


def _openssl_ok() -> mod._OpenSSLState:
    return mod._OpenSSLState(
        version="OpenSSL 3.5.0 1 Feb 2025",
        pqc_available=True,
        cli_mldsa_available=True,
        cli_mlkem_available=True,
    )


def _openssl_old() -> mod._OpenSSLState:
    return mod._OpenSSLState(
        version="OpenSSL 3.3.0 1 Jan 2024",
        pqc_available=False,
        cli_mldsa_available=False,
        cli_mlkem_available=False,
    )


def _window(total: int, hybrid: int) -> mod._HandshakesWindow:
    return mod._HandshakesWindow(
        total=total,
        window_hours=24,
        by_group={"X25519MLKEM768": hybrid, "X25519": total - hybrid},
        hybrid_pqc_count=hybrid,
        hybrid_pqc_ratio=(hybrid / total if total else 0.0),
        pq_leaf_served_count=0,
        newest_handshake_ts=None,
        oldest_handshake_ts=None,
    )


def _health_ok() -> mod._CAHealthState:
    return mod._CAHealthState(
        ca_init_ok=True,
        last_ca_init_failure_ts=None,
        last_leaf_init_failure_ts=None,
        last_ok_ts=None,
    )


def _health_failed() -> mod._CAHealthState:
    return mod._CAHealthState(
        ca_init_ok=False,
        last_ca_init_failure_ts="2026-05-17T09:48:18.667786+00:00",
        last_leaf_init_failure_ts=None,
        last_ok_ts=None,
    )


def test_verdict_failed_when_ca_init_broken():
    assert (
        mod._compute_verdict(_openssl_ok(), _window(100, 100), _health_failed())
        == "FAILED"
    )


def test_verdict_failed_even_with_old_openssl():
    assert mod._compute_verdict(_openssl_old(), None, _health_failed()) == "FAILED"


def test_verdict_inactive_when_openssl_too_old():
    assert (
        mod._compute_verdict(_openssl_old(), _window(100, 99), _health_ok())
        == "INACTIVE"
    )


def test_verdict_inactive_overrides_traffic():
    assert mod._compute_verdict(_openssl_old(), None, _health_ok()) == "INACTIVE"


def test_verdict_active_when_majority_hybrid():
    assert (
        mod._compute_verdict(_openssl_ok(), _window(100, 87), _health_ok()) == "ACTIVE"
    )


def test_verdict_active_at_exact_50_percent_threshold():
    assert (
        mod._compute_verdict(_openssl_ok(), _window(100, 50), _health_ok()) == "ACTIVE"
    )


def test_verdict_degraded_below_50_percent():
    assert (
        mod._compute_verdict(_openssl_ok(), _window(100, 49), _health_ok())
        == "DEGRADED"
    )


def test_verdict_pristine_when_no_traffic():
    assert (
        mod._compute_verdict(_openssl_ok(), _window(0, 0), _health_ok()) == "PRISTINE"
    )


def test_verdict_awaiting_clients_when_traffic_but_zero_hybrid():
    assert (
        mod._compute_verdict(_openssl_ok(), _window(100, 0), _health_ok())
        == "AWAITING_CLIENTS"
    )


def test_verdict_awaiting_clients_overridden_by_ca_failure():
    assert (
        mod._compute_verdict(_openssl_ok(), _window(100, 0), _health_failed())
        == "FAILED"
    )


def test_verdict_degraded_below_50_percent_with_some_hybrid():
    assert (
        mod._compute_verdict(_openssl_ok(), _window(100, 1), _health_ok()) == "DEGRADED"
    )


def test_verdict_degraded_when_aggregation_unavailable():
    assert mod._compute_verdict(_openssl_ok(), None, _health_ok()) == "DEGRADED"


def test_bucket_skips_non_tls_handshake_events():
    events = [
        {"event_type": "tls_handshake", "details": {"group": "X25519MLKEM768"}},
        {"event_type": "login_failed", "details": {"username": "x"}},
        {"event_type": "tls_handshake", "details": {"group": "X25519"}},
    ]
    by_group, *_ = mod._bucket_handshake_events(events)
    assert by_group == {"X25519MLKEM768": 1, "X25519": 1}


def test_bucket_counts_hybrid_pqc_and_pq_leaf_served():
    events = [
        {
            "event_type": "tls_handshake",
            "details": {
                "group": "X25519MLKEM768",
                "hybrid_pqc": True,
                "pq_leaf_served": False,
            },
        },
        {
            "event_type": "tls_handshake",
            "details": {
                "group": "SecP256r1MLKEM768",
                "hybrid_pqc": True,
                "pq_leaf_served": True,
            },
        },
        {
            "event_type": "tls_handshake",
            "details": {"group": "X25519", "hybrid_pqc": False},
        },
    ]
    _by_group, hybrid, pq_leaf, _newest, _oldest = mod._bucket_handshake_events(events)
    assert hybrid == 2
    assert pq_leaf == 1


def test_bucket_handles_missing_or_unknown_group():
    events = [
        {"event_type": "tls_handshake", "details": {}},
        {"event_type": "tls_handshake", "details": {"group": None}},
        {"event_type": "tls_handshake"},
    ]
    by_group, *_ = mod._bucket_handshake_events(events)
    assert by_group == {"unknown": 3}


def test_bucket_ignores_garbage_entries():
    events = [None, "not a dict", 42, {"event_type": "tls_handshake"}]
    by_group, *_ = mod._bucket_handshake_events(events)
    assert by_group == {"unknown": 1}


def test_bucket_tracks_newest_and_oldest_timestamps():
    older = "2026-05-16T10:00:00+00:00"
    newer = "2026-05-17T10:00:00+00:00"
    events = [
        {
            "event_type": "tls_handshake",
            "details": {"group": "X25519MLKEM768"},
            "timestamp": older,
        },
        {
            "event_type": "tls_handshake",
            "details": {"group": "X25519MLKEM768"},
            "timestamp": newer,
        },
    ]
    _by_group, _hybrid, _pq_leaf, newest, oldest = mod._bucket_handshake_events(events)
    assert newest is not None and newest.startswith("2026-05-17")
    assert oldest is not None and oldest.startswith("2026-05-16")


@pytest.mark.asyncio
async def test_aggregate_returns_none_when_zrevrangebyscore_raises(monkeypatch):
    monkeypatch.setattr(
        mod, "db", _fake_db_with(zrevrange_exc=RuntimeError("redis down"))
    )
    result = await mod._aggregate_handshakes_24h()
    assert result is None


@pytest.mark.asyncio
async def test_aggregate_returns_none_when_mget_raises(monkeypatch):
    monkeypatch.setattr(
        mod,
        "db",
        _fake_db_with(
            zrevrange_result=["security_event:abc"],
            mget_exc=RuntimeError("redis down"),
        ),
    )
    result = await mod._aggregate_handshakes_24h()
    assert result is None


@pytest.mark.asyncio
async def test_aggregate_truncates_above_max_scanned(monkeypatch):
    cap = mod._MAX_HANDSHAKES_SCANNED
    keys = [f"security_event:{i}" for i in range(cap + 1)]
    payloads = [
        {
            "event_type": "tls_handshake",
            "details": {"group": "X25519MLKEM768", "hybrid_pqc": True},
        }
        for _ in range(cap)
    ]
    monkeypatch.setattr(
        mod,
        "db",
        _fake_db_with(zrevrange_result=keys, mget_result=payloads),
    )
    result = await mod._aggregate_handshakes_24h()
    assert result is not None
    assert result.truncated is True
    assert result.total == cap


@pytest.mark.asyncio
async def test_aggregate_ratio_rounding_to_four_decimals(monkeypatch):
    payloads = [
        {
            "event_type": "tls_handshake",
            "details": {"group": "X25519MLKEM768", "hybrid_pqc": True},
        }
    ] * 7 + [
        {
            "event_type": "tls_handshake",
            "details": {"group": "X25519", "hybrid_pqc": False},
        }
    ] * 3
    monkeypatch.setattr(
        mod,
        "db",
        _fake_db_with(
            zrevrange_result=[f"k{i}" for i in range(len(payloads))],
            mget_result=payloads,
        ),
    )
    result = await mod._aggregate_handshakes_24h()
    assert result is not None
    assert result.total == 10
    assert result.hybrid_pqc_ratio == 0.7


@pytest.mark.asyncio
async def test_aggregate_window_passes_correct_cutoff(monkeypatch):
    captured: dict[str, float] = {}

    async def _fake_zrevrangebyscore(key, hi, lo, offset, count):
        captured["lo"] = float(lo)
        captured["hi"] = float(hi)
        return []

    fake_db = SimpleNamespace(
        zrevrangebyscore=_fake_zrevrangebyscore,
        mget=AsyncMock(return_value=[]),
    )
    monkeypatch.setattr(mod, "db", fake_db)
    before = time.time_ns()
    await mod._aggregate_handshakes_24h()
    after = time.time_ns()

    expected_cutoff = before - 24 * 3600 * 1_000_000_000
    expected_cutoff_max = after - 24 * 3600 * 1_000_000_000
    assert expected_cutoff <= captured["lo"] <= expected_cutoff_max
    assert captured["hi"] == float("inf")


def test_collect_openssl_state_returns_populated_model():
    state = mod._collect_openssl_state()
    assert state.version
    assert isinstance(state.pqc_available, bool)
    assert isinstance(state.cli_mldsa_available, bool)
    assert isinstance(state.cli_mlkem_available, bool)


def test_collect_tls_groups_state_contains_all_three_hybrids():
    state = mod._collect_tls_groups_state()
    assert "X25519MLKEM768" in state.hybrid_pqc_members
    assert "SecP256r1MLKEM768" in state.hybrid_pqc_members
    assert "SecP384r1MLKEM1024" in state.hybrid_pqc_members
    assert isinstance(state.p384_hybrid_active, bool)
    assert len(state.advertised) >= 5


def test_collect_pq_listener_state_reads_system_conf():
    state = mod._collect_pq_listener_state()
    assert isinstance(state.enabled, bool)
    assert isinstance(state.leaf_cert_present, bool)
    assert state.hostname


def _event(event_type: str, ts: str) -> dict:
    return {"event_type": event_type, "timestamp": ts}


def _audit_event_payloads(events: list[dict]) -> list[str]:
    import json as _json

    return [_json.dumps(e) for e in events]


@pytest.mark.asyncio
async def test_collect_ca_health_optimistic_default_when_no_events(monkeypatch):
    monkeypatch.setattr(mod, "db", _fake_db_with(zrevrange_result=[]))
    health = await mod._collect_ca_health()
    assert health.ca_init_ok is True
    assert health.last_ok_ts is None
    assert health.last_ca_init_failure_ts is None


@pytest.mark.asyncio
async def test_collect_ca_health_optimistic_when_redis_down(monkeypatch):
    monkeypatch.setattr(
        mod, "db", _fake_db_with(zrevrange_exc=RuntimeError("redis down"))
    )
    health = await mod._collect_ca_health()
    assert health.ca_init_ok is True


@pytest.mark.asyncio
async def test_collect_ca_health_failed_when_failure_is_newest(monkeypatch):
    failure_ts = "2026-05-17T09:48:18.667786+00:00"
    payloads = _audit_event_payloads([_event("pqc_ca_init_failed", failure_ts)])
    monkeypatch.setattr(
        mod,
        "db",
        _fake_db_with(zrevrange_result=["security_event:1"], mget_result=payloads),
    )
    health = await mod._collect_ca_health()
    assert health.ca_init_ok is False
    assert health.last_ca_init_failure_ts == failure_ts


@pytest.mark.asyncio
async def test_collect_ca_health_recovered_when_ok_is_newer(monkeypatch):
    failure_ts = "2026-05-17T09:48:18+00:00"
    ok_ts = "2026-05-17T10:00:00+00:00"
    payloads = _audit_event_payloads(
        [
            _event("pqc_ca_init_ok", ok_ts),
            _event("pqc_ca_init_failed", failure_ts),
        ]
    )
    monkeypatch.setattr(
        mod,
        "db",
        _fake_db_with(
            zrevrange_result=["security_event:2", "security_event:1"],
            mget_result=payloads,
        ),
    )
    health = await mod._collect_ca_health()
    assert health.ca_init_ok is True
    assert health.last_ok_ts == ok_ts
    assert health.last_ca_init_failure_ts == failure_ts


@pytest.mark.asyncio
async def test_collect_ca_health_failed_on_leaf_failure(monkeypatch):
    leaf_ts = "2026-05-17T11:00:00+00:00"
    payloads = _audit_event_payloads([_event("pqc_leaf_init_failed", leaf_ts)])
    monkeypatch.setattr(
        mod,
        "db",
        _fake_db_with(zrevrange_result=["security_event:1"], mget_result=payloads),
    )
    health = await mod._collect_ca_health()
    assert health.ca_init_ok is False
    assert health.last_leaf_init_failure_ts == leaf_ts


@pytest.mark.asyncio
async def test_collect_ca_health_ignores_unrelated_events(monkeypatch):
    payloads = _audit_event_payloads(
        [
            _event("login_failed", "2026-05-17T12:00:00+00:00"),
            _event("tls_handshake", "2026-05-17T11:00:00+00:00"),
        ]
    )
    monkeypatch.setattr(
        mod,
        "db",
        _fake_db_with(
            zrevrange_result=["security_event:2", "security_event:1"],
            mget_result=payloads,
        ),
    )
    health = await mod._collect_ca_health()
    assert health.ca_init_ok is True
    assert health.last_ca_init_failure_ts is None
    assert health.last_leaf_init_failure_ts is None


def test_openssl_cli_uses_random_serial_not_cacreateserial():
    import ast
    import inspect

    from api.certificates import openssl_cli

    src = inspect.getsource(openssl_cli)
    tree = ast.parse(src)
    string_literals = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    assert "-CAcreateserial" not in string_literals, (
        "`-CAcreateserial` reintroduced as a CLI argv literal in "
        "api/certificates/openssl_cli.py — PQ CA bring-up will fail with "
        "EACCES on /etc/gadnet/ca/pq/*.srl. "
        'Use `-set_serial f"0x{secrets.randbits(159):x}"` instead.'
    )
    assert "-set_serial" in string_literals, (
        "PQ x509 signing path lost its random-serial argv — expected "
        "`-set_serial 0x<random>`."
    )


def test_openssl_state_measures_the_linked_library_not_a_boot_flag():
    import ssl

    expected = tuple(ssl.OPENSSL_VERSION_INFO[:3]) >= (3, 5, 0)
    assert mod._linked_openssl_meets_pqc_floor() is expected
    assert mod._collect_openssl_state().pqc_available is expected


@pytest.mark.parametrize(
    ("version_info", "meets_floor"),
    [
        ((3, 0, 0, 20, 0), False),
        ((3, 4, 9, 0, 0), False),
        ((3, 5, 0, 0, 0), True),
        ((3, 5, 2, 0, 0), True),
        ((4, 0, 0, 0, 0), True),
    ],
)
def test_openssl_state_ignores_the_lifespan_probe_flag(
    monkeypatch, version_info, meets_floor
):
    import ssl

    from api.startup import lifespan as lifespan_mod

    monkeypatch.setattr(lifespan_mod, "_OPENSSL_PQC_OK", False, raising=False)
    monkeypatch.setattr(ssl, "OPENSSL_VERSION_INFO", version_info)

    assert mod._linked_openssl_meets_pqc_floor() is meets_floor
    assert mod._collect_openssl_state().pqc_available is meets_floor


def test_openssl_floor_check_survives_a_malformed_version_tuple(monkeypatch):
    import ssl

    monkeypatch.setattr(ssl, "OPENSSL_VERSION_INFO", ("3", "5", "0"))
    assert mod._linked_openssl_meets_pqc_floor() is False


def test_openssl_floor_is_three_five_zero():
    assert mod._OPENSSL_PQC_FLOOR == (3, 5, 0)


def test_pq_leaf_path_comes_from_the_ca_manager(monkeypatch, tmp_path):
    leaf = tmp_path / "server_leaf_pq.crt"
    leaf.write_bytes(b"-----BEGIN CERTIFICATE-----\n")

    from api.certificates import internal_ca as ca_mod

    monkeypatch.setattr(
        ca_mod,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(pq_server_cert=leaf),
    )
    assert mod._collect_pq_listener_state().leaf_cert_present is True


def test_pq_leaf_absent_when_the_manager_path_does_not_exist(monkeypatch, tmp_path):
    from api.certificates import internal_ca as ca_mod

    monkeypatch.setattr(
        ca_mod,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(pq_server_cert=tmp_path / "missing.crt"),
    )
    state = mod._collect_pq_listener_state()
    assert state.leaf_cert_present is False
    assert state.misconfigured is state.enabled


@pytest.mark.asyncio
@pytest.mark.parametrize("available", [True, False])
async def test_crypto_summary_hybrid_active_follows_openssl_capability(
    monkeypatch, available
):
    from api.admin import pwa as pwa_mod

    async def _payload():
        return {
            "verdict": "ACTIVE",
            "openssl": {"pqc_available": available},
            "tls_groups": {"hybrid_pqc_members": ["X25519MLKEM768"]},
            "pq_listener": {"enabled": False},
            "handshakes_24h": None,
        }

    async def _no_expiry():
        return []

    monkeypatch.setattr(mod, "compute_pqc_status_payload", _payload)
    monkeypatch.setattr(pwa_mod, "_get_cert_expiry_soon", _no_expiry)

    panel = await pwa_mod._compute_crypto_summary_panel()
    assert panel["hybrid_active"] is available
    assert panel["hybrid_groups"] == ["X25519MLKEM768"]
