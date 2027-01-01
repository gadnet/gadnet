from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from api.wp_agent import stream

AGENT = "550e8400-e29b-41d4-a716-446655440777"
AUTH = {"type": "auth", "cert_pem": "x", "signature": "x", "ts": "x"}
DEEP = "[" * 200_000


@pytest.fixture
def conf(monkeypatch):
    values: dict[str, object] = {
        "WP_AGENT_ENABLED": True,
        "WP_AGENT_MAX_FRAME_BYTES": 1_000_000,
    }
    monkeypatch.setattr(
        "api.core.config._get_system_value", lambda k, d=None, t=None: values.get(k, d)
    )
    monkeypatch.setattr(stream, "_own_server_cert_sha256", lambda use_direct_cert: "c")
    monkeypatch.setattr(
        stream,
        "verify_agent_cert",
        AsyncMock(return_value=(AGENT, SimpleNamespace(serial_number=1))),
    )
    monkeypatch.setattr(stream, "verify_pop_signature", lambda *a, **k: None)
    monkeypatch.setattr(stream, "promote_agent_cert", AsyncMock())
    monkeypatch.setattr(stream.audit_logger, "log_security_event", AsyncMock())
    return values


@pytest.fixture
def client(conf):
    app = FastAPI()
    app.include_router(stream.wp_agent_stream_router)
    yield TestClient(app)
    assert stream._HANDSHAKING == 0
    assert not stream._ACTIVE_STREAMS


def _closed(ws) -> tuple[int, str]:
    with pytest.raises(WebSocketDisconnect) as closed:
        ws.receive_json()
    return closed.value.code, closed.value.reason


def _sign_in(ws) -> None:
    ws.receive_json()
    ws.send_json(AUTH)
    assert ws.receive_json()["type"] == "ready"


def test_binary_frames_end_the_stream_with_a_reason(client) -> None:
    with client.websocket_connect("/agent/v1/stream") as ws:
        ws.receive_json()
        ws.send_bytes(b"x")
        assert _closed(ws) == (1003, "text_frames_only")
    with client.websocket_connect("/agent/v1/stream") as ws:
        _sign_in(ws)
        ws.send_bytes(b"x")
        assert _closed(ws) == (1003, "text_frames_only")


@pytest.mark.parametrize("frame", ["{", "[]", "1", '"auth"', DEEP[:16000]])
def test_a_bad_auth_frame_is_refused(client, frame) -> None:
    with client.websocket_connect("/agent/v1/stream") as ws:
        ws.receive_json()
        ws.send_text(frame)
        assert _closed(ws) == (1008, "auth_required")


def test_deeply_nested_json_is_answered_not_raised(client) -> None:
    with client.websocket_connect("/agent/v1/stream") as ws:
        _sign_in(ws)
        ws.send_text(DEEP)
        assert ws.receive_json() == {"type": "error", "error": "invalid_json"}


def test_plugin_turned_off_during_the_handshake(client, conf) -> None:
    with client.websocket_connect("/agent/v1/stream") as ws:
        ws.receive_json()
        conf["WP_AGENT_ENABLED"] = False
        ws.send_json(AUTH)
        assert _closed(ws) == (1008, "disabled")


def test_limits_on_handshakes_and_frames(client, conf, monkeypatch) -> None:
    conf["WP_AGENT_MAX_FRAMES_PER_MIN"] = 1
    with client.websocket_connect("/agent/v1/stream") as ws:
        _sign_in(ws)
        ws.send_text("{}")
        assert ws.receive_json()["error"] == "unsupported_message_type"
        ws.send_text("{}")
        assert _closed(ws) == (1008, "rate_limited")
    conf["WP_AGENT_MAX_HANDSHAKES"] = 1
    with client.websocket_connect("/agent/v1/stream") as ws:
        ws.receive_json()
        with (
            pytest.raises(WebSocketDisconnect) as refused,
            client.websocket_connect("/agent/v1/stream"),
        ):
            pass
        assert refused.value.code == 1013


def _request(timeout_s: float = 0.05):
    return stream.send_tunnel_request(
        AGENT,
        method="GET",
        path="/wp-admin/",
        query="",
        headers={},
        body=b"",
        timeout_s=timeout_s,  # type: ignore[arg-type]
        max_frame_bytes=4096,
        max_response_bytes=65536,
    )


@pytest.mark.asyncio
async def test_an_agent_that_stops_reading_does_not_hold_the_lock(monkeypatch) -> None:
    async def never(_data) -> None:
        await asyncio.Event().wait()

    handle = stream.AgentStreamHandle(ws=SimpleNamespace(send_json=never))  # type: ignore[arg-type]
    monkeypatch.setitem(stream._ACTIVE_STREAMS, AGENT, handle)
    with pytest.raises(stream.WPAgentTunnelError, match="tunnel_timeout"):
        await asyncio.wait_for(_request(), timeout=2)
    assert not handle.write_lock.locked()
    assert not handle.pending_tunnels


@pytest.mark.asyncio
async def test_requests_over_the_limit_wait_for_their_turn(monkeypatch) -> None:
    sent: list[dict] = []

    async def send(data: dict) -> None:
        sent.append(json.loads(json.dumps(data)))

    handle = stream.AgentStreamHandle(
        ws=SimpleNamespace(send_json=send),  # type: ignore[arg-type]
        tunnel_slots=asyncio.Semaphore(1),
    )
    monkeypatch.setitem(stream._ACTIVE_STREAMS, AGENT, handle)
    tasks = [asyncio.create_task(_request(2)) for _ in range(2)]
    for expected in (1, 2):
        await asyncio.sleep(0.02)
        assert len(sent) == expected
        stream._handle_tunnel_response_frame(
            handle,
            {"type": "tunnel_resp", "req_id": sent[-1]["req_id"], "status": 200},
        )
    assert [r.status for r in await asyncio.gather(*tasks)] == [200, 200]


def test_parse_frame_variants() -> None:
    assert stream._parse_frame("x" * 20, 10) == "frame_too_large"
    assert stream._parse_frame("{", 100) == "invalid_json"
    assert stream._parse_frame("[]", 100) == "invalid_json_object"
    assert stream._parse_frame('{"type":"heartbeat"}', 100) == {"type": "heartbeat"}


def test_handle_tunnel_response_frame_edge_cases() -> None:
    loop = asyncio.new_event_loop()
    try:

        def _make_pending(limit: int = 10):
            fut = loop.create_future()
            pending = stream._PendingTunnel(future=fut, max_response_bytes=limit)
            handle = stream.AgentStreamHandle(
                ws=SimpleNamespace(send_json=AsyncMock())  # type: ignore[arg-type]
            )
            handle.pending_tunnels["r1"] = pending
            return handle, fut

        h, fut = _make_pending()
        stream._handle_tunnel_response_frame(
            h, {"type": "tunnel_resp_chunk", "req_id": "r1", "body_b64": "YWJj"}
        )
        assert not fut.done()

        h, fut = _make_pending()
        stream._handle_tunnel_response_frame(
            h, {"type": "tunnel_resp", "req_id": "r1", "error": "upstream_down"}
        )
        with pytest.raises(stream.WPAgentTunnelError, match="upstream_down"):
            fut.result()

        h, fut = _make_pending()
        stream._handle_tunnel_response_frame(
            h, {"type": "tunnel_resp", "req_id": "r1", "body_b64": "!!!"}
        )
        with pytest.raises(stream.WPAgentTunnelError, match="bad_response_base64"):
            fut.result()

        h, fut = _make_pending(limit=2)
        stream._handle_tunnel_response_frame(
            h, {"type": "tunnel_resp", "req_id": "r1", "body_b64": "YWJjZA=="}
        )
        with pytest.raises(stream.WPAgentTunnelError, match="response_too_large"):
            fut.result()

        h, fut = _make_pending(limit=10)
        stream._handle_tunnel_response_frame(
            h,
            {
                "type": "tunnel_resp",
                "req_id": "r1",
                "status": 200,
                "headers": {"X-One": "a", "X-List": ["b", "c"]},
                "body_b64": "aGVs",
                "more": True,
            },
        )
        assert not fut.done()
        stream._handle_tunnel_response_frame(
            h,
            {
                "type": "tunnel_resp_chunk",
                "req_id": "r1",
                "body_b64": "bG8=",
                "more": False,
            },
        )
        resp = fut.result()
        assert resp.status == 200
        assert resp.body == b"hello"
        assert resp.headers == {"X-One": ["a"], "X-List": ["b", "c"]}

        h, fut = _make_pending(limit=4)
        stream._handle_tunnel_response_frame(
            h,
            {
                "type": "tunnel_resp",
                "req_id": "r1",
                "status": 200,
                "body_b64": "aGVs",
                "more": True,
            },
        )
        stream._handle_tunnel_response_frame(
            h,
            {
                "type": "tunnel_resp_chunk",
                "req_id": "r1",
                "body_b64": "bG8=",
                "more": False,
            },
        )
        with pytest.raises(stream.WPAgentTunnelError, match="response_too_large"):
            fut.result()
    finally:
        loop.close()


def test_enroll_and_reenroll_endpoints(monkeypatch) -> None:
    from api.wp_agent import listener
    from api.wp_agent.models import EnrollResponse

    conf: dict[str, object] = {"WP_AGENT_ENABLED": False}
    monkeypatch.setattr(
        "api.core.config._get_system_value", lambda k, d=None, t=None: conf.get(k, d)
    )
    monkeypatch.setattr(stream, "_check_rate_limit", AsyncMock(return_value=None))
    monkeypatch.setattr(stream, "_own_server_cert_sha256", lambda use_direct_cert: "c")
    monkeypatch.setattr(
        stream,
        "verify_agent_cert",
        AsyncMock(return_value=(AGENT, SimpleNamespace(serial_number=42))),
    )
    monkeypatch.setattr(stream, "verify_pop_signature", lambda *a, **k: None)
    monkeypatch.setattr(stream, "get_tls_peer_cert_pem", lambda _req: None)
    monkeypatch.setattr(
        stream.store, "consume_reenroll_nonce", AsyncMock(return_value=True)
    )
    enrolled = EnrollResponse(
        agent_id=AGENT,
        cert_pem="-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n",
        ca_chain_pem="-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n",
        cert_serial="43",
        cert_not_after="2027-01-28T00:00:00+00:00",
    )
    monkeypatch.setattr(stream, "enroll_agent_csr", AsyncMock(return_value=enrolled))
    monkeypatch.setattr(stream, "reenroll_agent_csr", AsyncMock(return_value=enrolled))

    client = TestClient(listener.build_wp_agent_direct_app())
    headers = {"host": "gadnet.lan"}
    csr_payload = {"csr_pem": "-----BEGIN CERTIFICATE REQUEST-----\n" + "A" * 40 + "\n"}

    assert (
        client.post("/agent/v1/enroll", headers=headers, json=csr_payload).status_code
        == 503
    )
    assert (
        client.post("/agent/v1/reenroll", headers=headers, json=csr_payload).status_code
        == 503
    )

    conf["WP_AGENT_ENABLED"] = True

    assert (
        client.post("/agent/v1/enroll", headers=headers, json=csr_payload).status_code
        == 401
    )

    r_bad = client.post(
        "/agent/v1/enroll",
        headers={**headers, "authorization": "Bearer tok.sec"},
        json={"wrong": 1},
    )
    assert r_bad.status_code == 400

    r_ok = client.post(
        "/agent/v1/enroll",
        headers={**headers, "authorization": "Bearer tok.sec"},
        json=csr_payload,
    )
    assert r_ok.status_code == 201
    assert r_ok.headers.get("cache-control") == "no-store"
    assert r_ok.json()["cert_serial"] == "43"

    r_no_proof = client.post("/agent/v1/reenroll", headers=headers, json=csr_payload)
    assert r_no_proof.status_code == 401

    pop_payload = {
        **csr_payload,
        "cert_pem": "-----BEGIN CERTIFICATE-----\n" + "B" * 40 + "\n",
        "nonce": "n" * 16,
        "timestamp": "2026-12-29T18:00:00+00:00",
        "signature": "s" * 16,
    }

    monkeypatch.setattr(
        stream.store, "consume_reenroll_nonce", AsyncMock(return_value=False)
    )
    assert (
        client.post("/agent/v1/reenroll", headers=headers, json=pop_payload).status_code
        == 401
    )

    monkeypatch.setattr(
        stream.store, "consume_reenroll_nonce", AsyncMock(return_value=True)
    )
    r_re = client.post("/agent/v1/reenroll", headers=headers, json=pop_payload)
    assert r_re.status_code == 200
    assert r_re.headers.get("cache-control") == "no-store"
    assert r_re.json()["cert_serial"] == "43"
