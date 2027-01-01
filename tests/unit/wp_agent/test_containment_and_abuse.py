from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from starlette.websockets import WebSocketDisconnect

from api.wp_agent import ingest, service, store, stream
from api.wp_agent.models import (
    CreateAgentRequest,
    FIMAlertItem,
    HostMeta,
    ProcAnomalyItem,
    ReleaseDiffItem,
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


def test_models_reject_control_characters_and_bad_site_url() -> None:
    with pytest.raises(ValidationError):
        HostMeta(hostname="evil\r\nFAKE_LOG")
    with pytest.raises(ValidationError):
        FIMAlertItem(
            event_id="fim_1",
            severity="high",
            zone="core",
            path="index.php\x1b[31m",
            reason="core_file_modified",
        )
    with pytest.raises(ValidationError):
        FIMAlertItem(
            event_id="bad id with spaces",
            severity="high",
            zone="core",
            path="index.php",
            reason="core_file_modified",
        )
    with pytest.raises(ValidationError):
        CreateAgentRequest(label="ok", site_url="javascript:alert(1)")


@pytest.mark.asyncio
async def test_push_coalescing_baseline_pinning_and_proc_ingest(monkeypatch) -> None:
    fake_db = FakeDB()
    monkeypatch.setattr(store, "db", fake_db)
    monkeypatch.setattr(service, "db", fake_db)
    monkeypatch.setattr(ingest, "db", fake_db)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: {
            "WP_AGENT_ENABLED": True,
            "WP_AGENT_PUSH_COOLDOWN_SECONDS": 60,
            "WP_AGENT_MAX_ALERTS_PER_BATCH": 64,
        }.get(k, d),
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
        agent_id="550e8400-e29b-41d4-a716-446655440123",
        label="vps-flood",
        transport_mode="relay",
        status="online",
        heartbeat_timeout_s=180,
        created_by="admin",
        created_at=datetime.now(UTC).isoformat(),
    )
    await store.save_agent(rec)
    now = datetime.now(UTC).isoformat()

    fim_items = [
        FIMAlertItem(
            event_id=f"fim_{i}",
            severity="critical",
            zone="uploads",
            path=f"wp-content/uploads/s{i}.php",
            reason="executable_in_uploads",
            behaviors=["rce_tainted_os_exec"],
            diff_summary="new file 120B",
            risk_score=80,
        )
        for i in range(30)
    ]
    batch1 = TelemetryBatch(
        seq=1,
        boot_id="boot-c-1",
        timestamp=now,
        host=HostMeta(hostname="vps-flood", wp_version="6.7.1"),
        release_verification=ReleaseVerification(
            wp_core_ok=True,
            wp_core_checked_files=500,
            baseline_hash="a" * 64,
            baseline_signed=True,
        ),
        fim_alerts=fim_items,
        proc_anomalies=[
            ProcAnomalyItem(
                event_id="proc_1",
                severity="critical",
                type="rce_reverse_shell_fd",
                pid=999,
                process_name="bash",
                remote_addr="198.51.100.7:4444",
                observed_at=now,
            )
        ],
    )
    accepted = await ingest.ingest_telemetry_batch(rec.agent_id, batch1)
    assert accepted == 31
    assert push_mock.await_count == 2
    await service.approve_agent_baseline(rec.agent_id, "a" * 64, actor="admin")

    batch2 = TelemetryBatch(
        seq=2,
        boot_id="boot-c-1",
        timestamp=now,
        host=HostMeta(hostname="vps-flood", wp_version="6.7.1"),
        release_verification=ReleaseVerification(
            wp_core_ok=False,
            wp_core_checked_files=500,
            baseline_hash="b" * 64,
            diff_items=[
                ReleaseDiffItem(
                    path="wp-includes/version.php",
                    status="modified",
                    behaviors=["rce_tainted_os_exec"],
                )
            ],
        ),
    )
    await ingest.ingest_telemetry_batch(rec.agent_id, batch2)
    after = await store.get_agent(rec.agent_id)
    assert after is not None
    assert after.pinned_baseline_hash == "a" * 64
    assert after.latest_baseline_hash == "b" * 64
    assert after.release_ok is False
    assert len(after.last_release_diffs) == 1

    approved = await service.approve_agent_baseline(
        rec.agent_id, "b" * 64, actor="admin"
    )
    assert approved.pinned_baseline_hash == "b" * 64


def test_ws_frame_flood_closes_1008(monkeypatch) -> None:
    fake_db = FakeDB()
    monkeypatch.setattr(store, "db", fake_db)
    monkeypatch.setattr(service, "db", fake_db)
    monkeypatch.setattr(ingest, "db", fake_db)
    monkeypatch.setattr(
        "api.core.config._get_system_value",
        lambda k, d=None, t=None: {
            "WP_AGENT_ENABLED": True,
            "WP_AGENT_MAX_FRAMES_PER_MIN": 5,
        }.get(k, d),
    )
    monkeypatch.setattr(service.audit_logger, "log_security_event", AsyncMock())
    monkeypatch.setattr(
        ingest,
        "collect_subscription_keys",
        AsyncMock(return_value=["push_subscription:admin-1"]),
    )
    monkeypatch.setattr(ingest, "enqueue_push", AsyncMock())
    monkeypatch.setattr(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        AsyncMock(),
    )

    agent_id = "550e8400-e29b-41d4-a716-446655440888"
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
    rec = WPAgentRecord(
        agent_id=agent_id,
        label="flood-host",
        transport_mode="relay",
        status="online",
        cert_serial=str(cert.serial_number),
        created_by="admin",
        created_at=now.isoformat(),
    )
    fake_db.data[f"wp_agent:record:{agent_id}"] = rec.model_dump_json()
    fake_db.data["wp_agent:registry"] = json.dumps([agent_id])

    srv_sha = "e" * 64
    monkeypatch.setattr(
        stream, "_own_server_cert_sha256", lambda use_direct_cert=False: srv_sha
    )
    monkeypatch.setattr(
        stream, "verify_agent_cert", AsyncMock(return_value=(agent_id, cert))
    )

    app = FastAPI()
    app.include_router(stream.wp_agent_stream_router)
    client = TestClient(app)
    with client.websocket_connect("/agent/v1/stream") as ws:
        challenge = ws.receive_json()
        ts_iso = datetime.now(UTC).isoformat()
        transcript = service.build_pop_transcript(
            agent_id=agent_id,
            nonce_b64=challenge["nonce"],
            server_cert_sha256=srv_sha,
            ts_iso=ts_iso,
        )
        sig_b64 = base64.b64encode(
            key.sign(transcript, ec.ECDSA(hashes.SHA256()))
        ).decode()
        ws.send_json(
            {"type": "auth", "cert_pem": cert_pem, "signature": sig_b64, "ts": ts_iso}
        )
        assert ws.receive_json()["type"] == "ready"
        for seq in range(1, 6):
            ws.send_json(
                {
                    "schema_version": "1.0",
                    "type": "heartbeat",
                    "seq": seq,
                    "boot_id": "boot-fl-1",
                    "uptime_s": seq,
                }
            )
            assert ws.receive_json() == {"type": "ack", "seq": seq}
        ws.send_json(
            {
                "schema_version": "1.0",
                "type": "heartbeat",
                "seq": 6,
                "boot_id": "boot-fl-1",
                "uptime_s": 6,
            }
        )
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 1008
