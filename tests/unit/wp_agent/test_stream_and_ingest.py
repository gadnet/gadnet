from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest

from api.wp_agent import ingest, service, store
from api.wp_agent.models import (
    DBAnomalyItem,
    FIMAlertItem,
    HeartbeatFrame,
    HostMeta,
    ReleaseVerification,
    TelemetryBatch,
    WPAgentRecord,
)


class FakeDB:
    def __init__(self) -> None:
        self.data: dict[str, str] = {}

    async def get(self, key: str):
        raw = self.data.get(key)
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except Exception:
            return raw

    async def set(self, key: str, value, expire=None, **_kw):
        self.data[key] = value if isinstance(value, str) else json.dumps(value)
        return True

    async def set_nx(self, key: str, value, expire=None, **_kw):
        if key in self.data:
            return False
        await self.set(key, value, expire=expire)
        return True

    async def delete(self, key: str):
        self.data.pop(key, None)
        return True


@pytest.mark.asyncio
async def test_ingest_pushes_audits_and_dead_mans_switch(monkeypatch) -> None:
    fake_db = FakeDB()
    monkeypatch.setattr(store, "db", fake_db)
    monkeypatch.setattr(service, "db", fake_db)
    monkeypatch.setattr(ingest, "db", fake_db)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: {"WP_AGENT_ENABLED": True}.get(k, d),
    )

    audit_mock = AsyncMock()
    push_mock = AsyncMock()
    monkeypatch.setattr(service.audit_logger, "log_security_event", audit_mock)
    monkeypatch.setattr(
        ingest,
        "collect_subscription_keys",
        AsyncMock(return_value=["push_subscription:admin-1"]),
    )
    monkeypatch.setattr(ingest, "enqueue_push", push_mock)

    rec = WPAgentRecord(
        agent_id="550e8400-e29b-41d4-a716-446655440001",
        label="srv-waw-01",
        transport_mode="relay",
        status="online",
        heartbeat_timeout_s=120,
        created_by="admin",
        created_at=datetime.now(UTC).isoformat(),
    )
    await store.save_agent(rec)

    now = datetime.now(UTC).isoformat()
    batch = TelemetryBatch(
        seq=1,
        boot_id="boot-0001",
        timestamp=now,
        agent_version="0.1.0",
        host=HostMeta(hostname="srv-waw-01", wp_version="6.7.1", wp_locale="pl_PL"),
        release_verification=ReleaseVerification(
            wp_core_ok=False,
            wp_core_checked_files=1200,
            reason="modified:wp-includes/version.php",
        ),
        fim_alerts=[
            FIMAlertItem(
                event_id="fim_1",
                severity="critical",
                zone="uploads",
                path="wp-content/uploads/shell.php",
                reason="executable_in_uploads",
                heuristics=["eval_base64_decode"],
            )
        ],
        db_anomalies=[
            DBAnomalyItem(
                event_id="db_1",
                severity="critical",
                type="new_admin_user",
                user_id=14,
                user_login="svc_tmp",
                roles=["administrator"],
                email_sha256_16="a1b2c3d4e5f60718",
                observed_at=now,
            )
        ],
    )
    accepted = await ingest.ingest_telemetry_batch(rec.agent_id, batch)
    assert accepted == 3
    assert audit_mock.await_count == 3
    assert push_mock.await_count == 3

    updated = await store.get_agent(rec.agent_id)
    assert (
        updated is not None
        and updated.status == "degraded"
        and updated.open_alert_count == 3
    )

    await ingest.ingest_heartbeat(
        rec.agent_id,
        HeartbeatFrame(seq=500, boot_id="boot-0001", uptime_s=100),
    )
    await ingest.ingest_heartbeat(
        rec.agent_id,
        HeartbeatFrame(seq=1, boot_id="boot-0001", uptime_s=100),
    )
    _, alerts = await store.list_alerts(rec.agent_id)
    assert any(a.category == "seq_anomaly" for a in alerts)

    updated = await store.get_agent(rec.agent_id)
    assert updated is not None
    updated.last_seen_at = (datetime.now(UTC) - timedelta(seconds=300)).isoformat()
    await store.save_agent(updated)

    marked = await ingest.check_offline_agents()
    assert marked == 1
    assert await ingest.check_offline_agents() == 0
    after = await store.get_agent(rec.agent_id)
    assert after is not None and after.status == "offline"


def test_websocket_stream_challenge_pop_and_mitm_rejection(monkeypatch) -> None:
    import base64

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from starlette.websockets import WebSocketDisconnect

    from api.wp_agent import stream

    fake_db = FakeDB()
    monkeypatch.setattr(store, "db", fake_db)
    monkeypatch.setattr(service, "db", fake_db)
    monkeypatch.setattr(ingest, "db", fake_db)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: {"WP_AGENT_ENABLED": True}.get(k, d),
    )
    monkeypatch.setattr(service.audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(
        ingest,
        "collect_subscription_keys",
        AsyncMock(return_value=["push_subscription:admin-1"]),
    )
    monkeypatch.setattr(ingest, "enqueue_push", AsyncMock())

    agent_id = "550e8400-e29b-41d4-a716-446655440077"
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"wp-agent:{agent_id}")])
        )
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    server_sha = "c" * 64

    rec = WPAgentRecord(
        agent_id=agent_id,
        label="ws-host",
        transport_mode="relay",
        status="pending",
        heartbeat_timeout_s=180,
        cert_serial=str(cert.serial_number),
        created_by="admin",
        created_at=now.isoformat(),
    )
    fake_db.data[f"wp_agent:record:{agent_id}"] = rec.model_dump_json()
    fake_db.data["wp_agent:registry"] = json.dumps([agent_id])

    monkeypatch.setattr(
        stream, "_own_server_cert_sha256", lambda use_direct_cert=False: server_sha
    )
    monkeypatch.setattr(
        stream,
        "verify_agent_cert",
        AsyncMock(return_value=(agent_id, cert)),
    )

    app = FastAPI()
    app.include_router(stream.wp_agent_stream_router)
    client = TestClient(app)

    with client.websocket_connect("/agent/v1/stream") as ws:
        challenge = ws.receive_json()
        assert challenge["type"] == "challenge"
        ts_iso = datetime.now(UTC).isoformat()
        transcript = service.build_pop_transcript(
            agent_id=agent_id,
            nonce_b64=challenge["nonce"],
            server_cert_sha256=server_sha,
            ts_iso=ts_iso,
        )
        sig_b64 = base64.b64encode(
            key.sign(transcript, ec.ECDSA(hashes.SHA256()))
        ).decode()
        ws.send_json(
            {"type": "auth", "cert_pem": cert_pem, "signature": sig_b64, "ts": ts_iso}
        )
        ready = ws.receive_json()
        assert ready == {
            "type": "ready",
            "agent_id": agent_id,
            "features": [
                "alert_details_v1",
                "inventory_v1",
                "posture_v1",
                "weblog_v1",
                "php_source_v1",
            ],
        }

        ws.send_json(
            {
                "schema_version": "1.0",
                "type": "heartbeat",
                "seq": 1,
                "boot_id": "boot-ws-1",
                "uptime_s": 10,
                "queue_depth": 0,
                "agent_version": "0.1.0",
            }
        )
        assert ws.receive_json() == {"type": "ack", "seq": 1}

        ws.send_json(
            {
                "schema_version": "1.0",
                "type": "telemetry_batch",
                "seq": 2,
                "boot_id": "boot-ws-1",
                "timestamp": datetime.now(UTC).isoformat(),
                "agent_version": "0.1.0",
                "host": {"hostname": "ws-host", "wp_version": "6.7.1"},
                "fim_alerts": [
                    {
                        "event_id": "fim_ws_1",
                        "severity": "critical",
                        "zone": "uploads",
                        "path": "wp-content/uploads/x.php",
                        "reason": "executable_in_uploads",
                    }
                ],
                "db_anomalies": [],
            }
        )
        ack = ws.receive_json()
        assert ack == {"type": "ack", "seq": 2, "accepted_alerts": 1}

    with client.websocket_connect("/agent/v1/stream") as ws:
        challenge = ws.receive_json()
        ts_iso = datetime.now(UTC).isoformat()
        bad_transcript = service.build_pop_transcript(
            agent_id=agent_id,
            nonce_b64=challenge["nonce"],
            server_cert_sha256="d" * 64,
            ts_iso=ts_iso,
        )
        bad_sig = base64.b64encode(
            key.sign(bad_transcript, ec.ECDSA(hashes.SHA256()))
        ).decode()
        ws.send_json(
            {"type": "auth", "cert_pem": cert_pem, "signature": bad_sig, "ts": ts_iso}
        )
        with pytest.raises(WebSocketDisconnect) as exc_info:
            ws.receive_json()
        assert exc_info.value.code == 1008


@pytest.mark.asyncio
async def test_unverified_release_sets_none_and_listener_uses_cert_optional(
    monkeypatch,
) -> None:
    import ssl
    from pathlib import Path

    fake_db = FakeDB()
    monkeypatch.setattr(store, "db", fake_db)
    monkeypatch.setattr(service, "db", fake_db)
    monkeypatch.setattr(ingest, "db", fake_db)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: {"WP_AGENT_ENABLED": True}.get(k, d),
    )
    monkeypatch.setattr(service.audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(
        ingest,
        "collect_subscription_keys",
        AsyncMock(return_value=["push_subscription:admin-1"]),
    )
    monkeypatch.setattr(ingest, "enqueue_push", AsyncMock())

    rec = WPAgentRecord(
        agent_id="550e8400-e29b-41d4-a716-446655440055",
        label="unverified-host",
        transport_mode="relay",
        status="online",
        heartbeat_timeout_s=120,
        created_by="admin",
        created_at=datetime.now(UTC).isoformat(),
    )
    await store.save_agent(rec)

    batch = TelemetryBatch(
        seq=1,
        boot_id="boot-unv-1",
        timestamp=datetime.now(UTC).isoformat(),
        agent_version="0.1.0",
        host=HostMeta(hostname="unverified-host", wp_version="6.7.1"),
        release_verification=ReleaseVerification(
            wp_core_ok=True,
            wp_core_checked_files=0,
            manifest_signature_ok=None,
        ),
        fim_alerts=[],
        db_anomalies=[],
    )
    accepted = await ingest.ingest_telemetry_batch(rec.agent_id, batch)
    assert accepted == 0
    updated = await store.get_agent(rec.agent_id)
    assert updated is not None and updated.release_ok is None

    listener_src = Path("router/api/wp_agent/listener.py").read_text(encoding="utf-8")
    assert "ssl.CERT_OPTIONAL" in listener_src
    assert "ssl.CERT_REQUIRED" not in listener_src
    assert ssl.CERT_OPTIONAL is not None
