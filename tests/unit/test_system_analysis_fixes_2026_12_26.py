from __future__ import annotations

import asyncio
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

REPO = Path(__file__).resolve().parents[2]


def test_sg02_router_metrics_never_evicted_and_capacity_handles_40_devices():
    from api.detection.cohort_ml import CohortMLDetector

    d = CohortMLDetector(max_cohorts=64)
    metrics = [
        {"event_type": "metric", "metric_name": name, "value": 1.0}
        for name in (
            "connections",
            "cpu_usage",
            "memory_usage",
            "interface_errors",
            "router_rx_mibps",
        )
    ]
    devices = [
        {
            "event_type": "device_traffic",
            "source_mac": f"aa:bb:cc:00:00:{i:02x}",
            "new_connections": 30,
            "connections": 30,
            "metric_name": "connections",
            "value": 30,
            "interval_seconds": 15,
            "bandwidth": 2.0,
            "upload_rate": 0.5,
        }
        for i in range(40)
    ]
    d.learn_normal(metrics + devices)
    info = d.get_model_info()
    assert info["cohort_evictions"] == 0
    assert info["cohorts_evicting"] is False
    assert info["router_metric_cohorts"] == 5
    assert info["device_cohorts"] == 40

    small = CohortMLDetector(max_cohorts=2)
    small.learn_normal(metrics + devices[:3])
    sinfo = small.get_model_info()
    assert sinfo["router_metric_cohorts"] == 5
    assert sinfo["device_cohorts"] == 2
    assert sinfo["cohort_evictions"] == 1
    assert sinfo["cohorts_evicting"] is True


def test_api27_03_pq_aia_paths_served_on_8443_and_port80(tmp_path: Path, monkeypatch):
    from api.core import config as cfg_mod
    from api.network.captive_portal.pki_distribution import register_pki_routes
    from api.onboarding.hosting import PUBLIC_PORT80_PREFIXES
    from api.routes.pki import pki_router

    pq_root = tmp_path / "root-pq.crt"
    pq_int = tmp_path / "int-pq.crt"
    pq_crl = tmp_path / "int-pq.crl"
    pq_root.write_bytes(b"PQROOT")
    pq_int.write_bytes(b"PQINT")
    pq_crl.write_bytes(b"PQCRL")

    fake_sec = SimpleNamespace(
        CA_PQ_ROOT_CERT_PATH=str(pq_root),
        CA_PQ_INTERMEDIATE_CERT_PATH=str(pq_int),
        CA_PQ_ROOT_CRL_PATH=str(pq_crl),
        CA_PQ_INTERMEDIATE_CRL_PATH=str(pq_crl),
    )
    fake_cfg = SimpleNamespace(security=fake_sec)
    monkeypatch.setattr(cfg_mod, "get_config", lambda: fake_cfg)
    monkeypatch.setattr("api.routes.pki.get_config", lambda: fake_cfg)

    app_8443 = FastAPI()
    app_8443.include_router(pki_router, prefix="/pki")
    c8443 = TestClient(app_8443)
    assert c8443.get("/pki/pq/root_ca.crt").content == b"PQROOT"
    assert c8443.get("/pki/pq/intermediate_ca.crt").content == b"PQINT"

    app_80 = FastAPI()
    register_pki_routes(app_80)
    c80 = TestClient(app_80)
    assert c80.get("/pki/pq/root_ca.crt").content == b"PQROOT"
    assert c80.get("/pki/pq/intermediate_ca.crt").content == b"PQINT"
    assert c80.get("/pki/crl/intermediate-pq.crl").content == b"PQCRL"
    assert "/pki/pq/" in PUBLIC_PORT80_PREFIXES


def test_sg03_member_cert_strict_preserves_index_on_error(monkeypatch):
    from api.browser import member_cert

    class _BadDb:
        async def smembers_confirmed(self, _k):
            raise RuntimeError("redis down")

        async def delete(self, _k):
            raise AssertionError("index must not be deleted on failure")

    monkeypatch.setattr(member_cert, "db", _BadDb())
    with pytest.raises(RuntimeError, match="redis down"):
        asyncio.run(member_cert.revoke_member_certificates("alice", strict=True))

    deleted_keys: list[str] = []

    class _OkIndexDb:
        async def smembers_confirmed(self, _k):
            return {"42"}

        async def delete(self, k):
            deleted_keys.append(k)

        async def srem(self, _k, _v):
            deleted_keys.append("srem")

    monkeypatch.setattr(member_cert, "db", _OkIndexDb())
    fake_ca = SimpleNamespace(
        revoke_certificate=AsyncMock(return_value={"success": False})
    )
    with patch(
        "api.certificates.internal_ca.get_internal_ca_manager", return_value=fake_ca
    ):
        with pytest.raises(RuntimeError, match="failed"):
            asyncio.run(member_cert.revoke_member_certificates("alice", strict=True))
    assert deleted_keys == []


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash unavailable")
def test_sg04_backup_catches_redis_hostapd_wireguard_secrets(tmp_path: Path):
    script = REPO / "router" / "scripts" / "maintenance" / "gadnet-backup.sh"
    (tmp_path / "redis.conf").write_text("requirepass s3cr3t\n", encoding="utf-8")
    (tmp_path / "redis-acl.conf").write_text(
        "user default on >supersecret ~*\n", encoding="utf-8"
    )
    (tmp_path / "hostapd.conf").write_text(
        "wpa_passphrase=wifi1234\n", encoding="utf-8"
    )
    (tmp_path / "wg0.conf").write_text("PrivateKey = abc123==\n", encoding="utf-8")
    (tmp_path / "safe.conf").write_text(
        "# requirepass commented\nrequirepass REDACTED\n", encoding="utf-8"
    )
    cmd = (
        f"source <(sed -n '/^BACKUP_SECRET_SCAN_MAX_KB=/,/^wipe_backup_file()/p' \"{script.as_posix()}\" | sed '$d')\n"
        f'list_cleartext_secrets "{tmp_path.as_posix()}"\n'
    )
    res = subprocess.run(
        ["bash", "-c", cmd], capture_output=True, text=True, check=False
    )
    assert res.returncode == 0, res.stderr
    found = set(res.stdout.splitlines())
    assert {"redis.conf", "redis-acl.conf", "hostapd.conf", "wg0.conf"} <= found
    assert "safe.conf" not in found


def test_sg05_security_events_not_hidden_by_noise(monkeypatch):
    import importlib

    ad_mod = importlib.import_module("api.detection.anomaly_detector")

    det = ad_mod.EnhancedAnomalyDetector.__new__(ad_mod.EnhancedAnomalyDetector)
    det._security_seen = {}
    now_iso = datetime.now(UTC).isoformat()
    keys = [f"noise:{i}" for i in range(150)] + [f"fail:{i}" for i in range(10)]
    payloads = [
        {"event_type": "ml_model_drift", "timestamp": now_iso} for _ in range(150)
    ] + [{"event_type": "failed_login", "timestamp": now_iso} for _ in range(10)]

    fake_db = SimpleNamespace(
        zrevrangebyscore=AsyncMock(return_value=keys),
        mget=AsyncMock(return_value=payloads),
    )
    monkeypatch.setattr(ad_mod, "db", fake_db)
    got = asyncio.run(det._collect_security_events())
    assert len(got) == 10
    assert all(ev["event_type"] == "failed_login" for ev in got)


def test_sg06_safe_search_retains_last_known_or_fails_closed(monkeypatch):
    from api.browser import policy

    policy._safe_search_last_known.clear()
    fake_mgr = SimpleNamespace(
        get_settings=AsyncMock(side_effect=RuntimeError("redis offline"))
    )
    with patch("api.network.dns_filter.manager.dns_filter_manager", fake_mgr):
        assert asyncio.run(policy._safe_search_for("kid", [])) is True

    policy._safe_search_last_known[("parent", ())] = False
    with patch("api.network.dns_filter.manager.dns_filter_manager", fake_mgr):
        assert asyncio.run(policy._safe_search_for("parent", [])) is False


def test_se08_cached_policy_snapshot_does_not_join_stale_inflight(monkeypatch):
    from api.browser import policy

    policy.invalidate_scoped_inputs()
    started = asyncio.Event()
    release = asyncio.Event()
    versions = iter(["v1", "v2"])

    async def fake_effective(_username, _ip=None):
        ver = next(versions)
        if ver == "v1":
            started.set()
            await release.wait()
        return {"policy_version": ver}

    monkeypatch.setattr(policy, "effective_policy_for_user", fake_effective)
    monkeypatch.setattr(policy, "snapshot_memo_seconds", lambda: 60)
    monkeypatch.setattr(policy._generation, "current", AsyncMock(return_value=1))

    async def _run():
        t1 = asyncio.create_task(policy.cached_policy_snapshot("alice"))
        await started.wait()
        policy.invalidate_scoped_inputs()
        snap2 = await policy.cached_policy_snapshot("alice")
        release.set()
        snap1 = await t1
        return snap1, snap2

    snap1, snap2 = asyncio.run(_run())
    assert snap1 is not None and snap2 is not None
    assert snap1.snapshot["policy_version"] == "v1"
    assert snap2.snapshot["policy_version"] == "v2"


def test_se06_se09_smtp_timeout_and_outbound_redaction(monkeypatch):
    from email.mime.multipart import MIMEMultipart

    from api.infrastructure.notifications import notification_system as ns

    channel = ns.EmailNotificationChannel()
    channel.smtp_server = "smtp.example.test"
    channel.smtp_port = 587
    channel.smtp_use_tls = False
    channel.smtp_username = "u"
    channel.smtp_password = "p"
    channel.smtp_timeout = 10

    mock_smtp = MagicMock()
    mock_smtp.__enter__.return_value = mock_smtp
    with patch("smtplib.SMTP", return_value=mock_smtp) as smtp_cls:
        channel._send_email_sync(MIMEMultipart())
    smtp_cls.assert_called_once_with("smtp.example.test", 587, timeout=10)

    monkeypatch.delenv("ZT_NOTIFICATIONS_PII_OUT", raising=False)
    ev = ns.NotificationEvent(
        event_id="e1",
        event_type="alert",
        severity="high",
        title="Login from 192.168.1.42",
        message="User alice@example.com on aa:bb:cc:dd:ee:ff",
        source="auth",
        timestamp="2026-12-26T00:00:00Z",
        details={"client_ip": "192.168.1.42", "password": "secret"},
    )
    payload = ns.WebhookNotificationChannel()._create_webhook_payload(ev)
    assert "192.168.1.42" not in payload["title"]
    assert "alice@example.com" not in payload["message"]
    assert "aa:bb:cc:dd:ee:ff" not in payload["message"]
    assert payload["details"]["client_ip"] != "192.168.1.42"
    assert payload["details"]["password"] == "[REDACTED]"

    monkeypatch.setenv("ZT_NOTIFICATIONS_PII_OUT", "true")
    raw_payload = ns.WebhookNotificationChannel()._create_webhook_payload(ev)
    assert raw_payload["details"]["client_ip"] == "192.168.1.42"
    assert raw_payload["title"] == "Login from 192.168.1.42"
