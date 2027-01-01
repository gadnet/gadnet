from __future__ import annotations

import asyncio
import ssl
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from tests.unit.wp_agent.test_consistency import AGENT, audit, db  # noqa: F401
from tests.unit.wp_agent.test_plugins_and_wp_config import _build_client

from api.wp_agent import ingest, site_info, store
from api.wp_agent.models import FIMAlertItem, TelemetryBatch, WPAgentRecord

DIFF = {
    "lines": ["@@ -1,1 +1,1 @@", "-old", "+<script>new</script>"],
    "added": 1,
    "removed": 1,
}


def _item(**extra) -> dict:
    return {
        "event_id": "fim_1",
        "severity": "high",
        "zone": "sensitive",
        "path": "wp-config.php",
        "reason": "sensitive_file_modified",
        **extra,
    }


@pytest.mark.parametrize(
    "bad",
    [
        {**DIFF, "lines": []},
        {**DIFF, "lines": ["x without a sign"]},
        {**DIFF, "lines": ["+" + "a" * 500]},
        {**DIFF, "lines": ["+a"] * 201},
        {**DIFF, "lines": ["+a\x00"]},
        {**DIFF, "extra": 1},
        "text",
    ],
)
def test_a_bad_diff_never_costs_the_alert(bad) -> None:
    assert FIMAlertItem.model_validate(_item(diff=bad)).diff is None


def test_the_list_only_marks_the_diff_and_the_audit_log_never_gets_it() -> None:
    item = FIMAlertItem.model_validate(_item(diff=DIFF))
    alert = ingest._fim_alert("agent-0001", item, "t", "t")
    assert alert.diff is not None and alert.diff.lines == DIFF["lines"]
    assert "script" not in str(ingest._audit_details(alert, "site"))


@pytest.mark.asyncio
async def test_diff_and_addresses_are_stored(db) -> None:  # noqa: F811
    batch = TelemetryBatch.model_validate(
        {
            "seq": 1,
            "boot_id": "boot-0001",
            "timestamp": "2026-12-28T00:00:00Z",
            "host": {"hostname": "web", "ip_addresses": ["10.0.0.2", "2001:db8::1"]},
            "fim_alerts": [_item(diff=DIFF)],
        }
    )
    await ingest.ingest_telemetry_batch(AGENT, batch, [])
    stored = await store.get_alert(AGENT, "fim_1")
    assert stored is not None and stored.diff is not None and stored.diff.added == 1
    assert await store.get_alert(AGENT, "other") is None
    record = await store.get_agent(AGENT)
    assert record.ip_addresses == ["10.0.0.2", "2001:db8::1"]


def test_diff_and_site_routes(monkeypatch) -> None:
    client, *_ = _build_client(monkeypatch)
    agent_id = "agent-0001"
    record = WPAgentRecord(
        agent_id=agent_id,
        label="shop",
        site_url="http://localhost:8080",
        status="online",
        created_by="admin",
        created_at="2026-12-28T00:00:00Z",
    )

    async def add() -> None:
        await store.save_agent(record)
        async with store.edit_agent(agent_id) as edit:
            item = FIMAlertItem.model_validate(_item(diff=DIFF))
            plain = FIMAlertItem.model_validate(_item(event_id="fim_2"))
            await edit.add_alerts(
                [ingest._fim_alert(agent_id, i, "t", "t") for i in (item, plain)]
            )

    asyncio.run(add())
    alerts = client.get(f"/wp-agents/{agent_id}/alerts").json()["alerts"]
    assert {a["event_id"]: a["has_diff"] for a in alerts} == {
        "fim_1": True,
        "fim_2": False,
    }
    assert all(a["diff"] is None for a in alerts)
    got = client.get(f"/wp-agents/{agent_id}/alerts/fim_1/diff").json()
    assert got["path"] == "wp-config.php" and got["diff"]["lines"] == DIFF["lines"]
    assert client.get(f"/wp-agents/{agent_id}/alerts/fim_2/diff").status_code == 404
    site = client.get(f"/wp-agents/{agent_id}/site").json()
    assert site == {"state": "local", "addresses": [], "certificate": None}
    assert client.get("/wp-agents/agent-none/site").status_code == 404


def _self_signed(tmp_path) -> tuple[str, datetime]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "shop.example.test")])
    now = datetime.now(UTC).replace(microsecond=0)
    until = now + timedelta(days=30)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(until)
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "site.pem"
    path.write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(path), until


@pytest.mark.asyncio
async def test_site_lookup(monkeypatch, tmp_path) -> None:
    async def resolve(host: str, port: int) -> list[str]:
        if host == "missing.example.test":
            raise OSError("not found")
        return ["127.0.0.1"]

    monkeypatch.setattr(site_info, "_resolve", resolve)
    assert (await site_info.inspect_site("")).state == "no_address"
    assert (await site_info.inspect_site("https://missing.example.test")).state == (
        "unresolved"
    )
    assert (await site_info.inspect_site("https://shop.example.test")).state == "local"
    assert site_info._is_this_device("169.254.1.1")
    assert site_info._is_this_device("fe80::1%eth0")

    monkeypatch.setattr(site_info, "_is_this_device", lambda address: False)
    plain = await site_info.inspect_site("http://shop.example.test")
    assert plain.addresses == ["127.0.0.1"] and plain.certificate is None

    pem, until = _self_signed(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)

    async def hang_up(_reader, writer) -> None:
        writer.close()

    server = await asyncio.start_server(hang_up, "127.0.0.1", 0, ssl=context)
    port = server.sockets[0].getsockname()[1]
    seen = await site_info.inspect_site(f"https://shop.example.test:{port}")
    server.close()
    await server.wait_closed()
    assert seen.certificate is not None
    assert seen.certificate.state == "untrusted" and seen.certificate.problem
    assert datetime.fromisoformat(seen.certificate.not_after or "") == until
    assert seen.certificate.issuer == "shop.example.test"

    down = await site_info.inspect_site(f"https://shop.example.test:{port}")
    assert down.certificate is not None and down.certificate.state == "unreachable"
