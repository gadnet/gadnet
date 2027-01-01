import asyncio
from collections import OrderedDict
from dataclasses import replace
from threading import Event
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.requests import Request
from starlette.responses import Response
from starlette.websockets import WebSocketDisconnect

from api.admin.routes import voice
from api.admin.voice import service, streaming

ORIGIN = "https://router.test"
STREAM = "wss://router.test/admin/api/voice/stream"
CSRF = "speech-csrf-" + "a" * 32


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(streaming, "_tickets", OrderedDict())
    monkeypatch.setattr(streaming, "_connections", 0)
    lock = asyncio.Lock()
    monkeypatch.setattr(voice, "_speech_job", lock)
    monkeypatch.setattr(service, "speech_lock", lock)
    monkeypatch.setattr(service, "is_enabled", lambda: True)
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    monkeypatch.setattr(streaming.whisper_stt, "is_ready", lambda: True)
    monkeypatch.setattr(streaming, "_get_system_value", lambda key, default, kind: 0.5)

    app = FastAPI()
    app.include_router(voice.voice_router, prefix="/admin/api")
    app.include_router(streaming.stream_router)
    user = SimpleNamespace(username="admin")
    app.dependency_overrides[voice.require_admin] = lambda: user
    app.dependency_overrides[voice.get_current_user_from_request] = lambda: user
    with TestClient(app, base_url=ORIGIN, client=("192.0.2.1", 50000)) as browser:
        browser.cookies.set("__Host-csrf_token", CSRF)
        yield browser


def ticket(client):
    response = client.post(
        "/admin/api/voice/stream-ticket", headers={"X-CSRF-Token": CSRF}
    )
    assert response.status_code == 200, response.text
    return response.json()["ticket"]


def test_pcm_is_processed_before_stop_and_final_text_is_returned(client, monkeypatch):
    decode = MagicMock(return_value="Sprawdź internet")
    monkeypatch.setattr(streaming.whisper_stt, "transcribe_pcm", decode)
    token = ticket(client)
    with client.websocket_connect(STREAM, headers={"origin": ORIGIN}) as socket:
        socket.send_json({"ticket": token})
        assert socket.receive_json()["type"] == "ready"
        pcm = b"\x01\x00" * 8000
        socket.send_bytes(pcm)
        assert socket.receive_json()["type"] == "processing"
        partial = socket.receive_json()
        assert partial == {
            "type": "transcript",
            "text": "Sprawdź internet",
            "final": False,
        }
        socket.send_bytes(pcm)
        socket.send_text("stop")
        while True:
            result = socket.receive_json()
            if result.get("final"):
                break
        assert result["text"] == "Sprawdź internet"
    assert decode.call_args.args[0] == pcm + pcm
    assert token not in streaming._tickets
    assert not voice._speech_job.locked()
    assert streaming._connections == 0


@pytest.mark.parametrize("origin", ["https://foreign.test", "null", ""])
def test_cross_origin_socket_is_rejected(client, origin):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(STREAM, headers={"origin": origin}):
            pytest.fail("Cross-origin socket accepted")
    assert streaming._connections == 0


@pytest.mark.parametrize("unavailable", ["disabled", "busy"])
def test_stream_rechecks_shared_service_before_capture(
    client, monkeypatch, unavailable
):
    token = ticket(client)
    if unavailable == "disabled":
        monkeypatch.setattr(service, "is_enabled", lambda: False)
    else:
        asyncio.run(service.speech_lock.acquire())
    decode = MagicMock()
    monkeypatch.setattr(streaming.whisper_stt, "transcribe_pcm", decode)
    try:
        with client.websocket_connect(STREAM, headers={"origin": ORIGIN}) as socket:
            socket.send_json({"ticket": token})
            assert socket.receive_json() == {
                "type": "error",
                "code": "SPEECH_UNAVAILABLE",
            }
            with pytest.raises(WebSocketDisconnect) as closed:
                socket.receive_json()
            assert closed.value.code == 1013
        assert streaming._connections == 0
        decode.assert_not_called()
    finally:
        if unavailable == "busy":
            service.speech_lock.release()


@pytest.mark.parametrize("expired", [False, True])
def test_missing_or_expired_ticket_is_rejected(client, expired):
    token = ticket(client) if expired else "invalid"
    if expired:
        streaming._tickets[token] = replace(streaming._tickets[token], created=0)
    with client.websocket_connect(STREAM, headers={"origin": ORIGIN}) as socket:
        socket.send_json({"ticket": token})
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_json()
        assert closed.value.code == 1008


def test_ticket_is_bound_to_source_address_and_cannot_be_replayed(client):
    token = ticket(client)
    streaming._tickets[token] = replace(streaming._tickets[token], address="192.0.2.99")
    for _ in range(2):
        with client.websocket_connect(STREAM, headers={"origin": ORIGIN}) as socket:
            socket.send_json({"ticket": token})
            with pytest.raises(WebSocketDisconnect):
                socket.receive_json()


def test_audio_cannot_be_sent_before_authentication(client):
    with client.websocket_connect(STREAM, headers={"origin": ORIGIN}) as socket:
        socket.send_bytes(b"\x01\x00" * 1600)
        with pytest.raises(WebSocketDisconnect) as closed:
            socket.receive_json()
        assert closed.value.code == 1008
    assert not voice._speech_job.locked()


def test_invalid_audio_and_cancellation_release_the_speech_slot(client, monkeypatch):
    decode = MagicMock()
    monkeypatch.setattr(streaming.whisper_stt, "transcribe_pcm", decode)
    for invalid in [True, False]:
        token = ticket(client)
        with client.websocket_connect(STREAM, headers={"origin": ORIGIN}) as socket:
            socket.send_json({"ticket": token})
            assert socket.receive_json()["type"] == "ready"
            if invalid:
                socket.send_bytes(b"odd")
                assert socket.receive_json() == {
                    "type": "error",
                    "code": "INVALID_AUDIO",
                }
        assert not voice._speech_job.locked()
    decode.assert_not_called()


def test_ticket_requires_csrf_and_busy_decoder_refuses_new_ticket(client):
    assert client.post("/admin/api/voice/stream-ticket").status_code == 403
    voice._speech_job._locked = True
    assert (
        client.post(
            "/admin/api/voice/stream-ticket", headers={"X-CSRF-Token": CSRF}
        ).status_code
        == 429
    )


def test_thirty_seconds_of_binary_audio_are_accepted_without_json_upload(
    client, monkeypatch
):
    decode = MagicMock(return_value="Recognized")
    monkeypatch.setattr(streaming.whisper_stt, "transcribe_pcm", decode)
    token = ticket(client)
    with client.websocket_connect(STREAM, headers={"origin": ORIGIN}) as socket:
        socket.send_json({"ticket": token})
        assert socket.receive_json()["type"] == "ready"
        for _ in range(30):
            socket.send_bytes(b"\x01\x00" * 16000)
        while True:
            result = socket.receive_json()
            if result.get("final"):
                break
        assert result["text"] == "Recognized"
    assert len(decode.call_args.args[0]) == streaming.MAX_PCM_BYTES


def test_oversized_frame_is_rejected_before_decoding(client, monkeypatch):
    decode = MagicMock()
    monkeypatch.setattr(streaming.whisper_stt, "transcribe_pcm", decode)
    token = ticket(client)
    with client.websocket_connect(STREAM, headers={"origin": ORIGIN}) as socket:
        socket.send_json({"ticket": token})
        assert socket.receive_json()["type"] == "ready"
        socket.send_bytes(b"x" * (streaming.MAX_FRAME_BYTES + 2))
        assert socket.receive_json() == {"type": "error", "code": "INVALID_AUDIO"}
    decode.assert_not_called()


def test_stop_reuses_the_latest_transcript_when_audio_has_not_changed(
    client, monkeypatch
):
    decode = MagicMock(return_value="Done")
    monkeypatch.setattr(streaming.whisper_stt, "transcribe_pcm", decode)
    token = ticket(client)
    with client.websocket_connect(STREAM, headers={"origin": ORIGIN}) as socket:
        socket.send_json({"ticket": token})
        assert socket.receive_json()["type"] == "ready"
        socket.send_bytes(b"\x01\x00" * 8000)
        assert socket.receive_json()["type"] == "processing"
        assert socket.receive_json()["final"] is False
        socket.send_text("stop")
        assert socket.receive_json() == {
            "type": "transcript",
            "text": "Done",
            "final": True,
        }
    decode.assert_called_once()


def test_short_stream_uses_one_decode_with_two_second_preview_interval(
    client, monkeypatch
):
    started = Event()

    def decode(pcm, language):
        started.set()
        return "Done"

    transcribe = MagicMock(side_effect=decode)
    monkeypatch.setattr(streaming.whisper_stt, "transcribe_pcm", transcribe)
    monkeypatch.setattr(streaming, "_get_system_value", lambda key, default, kind: 2.0)
    token = ticket(client)
    pcm = b"\x01\x00" * 8000
    with client.websocket_connect(STREAM, headers={"origin": ORIGIN}) as socket:
        socket.send_json({"ticket": token})
        assert socket.receive_json()["type"] == "ready"
        socket.send_bytes(pcm)
        assert not started.wait(timeout=0.25)
        socket.send_text("stop")
        assert socket.receive_json()["type"] == "processing"
        assert socket.receive_json() == {
            "type": "transcript",
            "text": "Done",
            "final": True,
        }
    transcribe.assert_called_once()
    assert transcribe.call_args.args[0] == pcm


def test_short_final_answer_is_not_discarded(client, monkeypatch):
    decode = MagicMock(return_value="Yes")
    monkeypatch.setattr(streaming.whisper_stt, "transcribe_pcm", decode)
    token = ticket(client)
    pcm = b"\x01\x00" * 1600
    with client.websocket_connect(STREAM, headers={"origin": ORIGIN}) as socket:
        socket.send_json({"ticket": token})
        assert socket.receive_json()["type"] == "ready"
        socket.send_bytes(pcm)
        socket.send_text("stop")
        assert socket.receive_json()["type"] == "processing"
        assert socket.receive_json() == {
            "type": "transcript",
            "text": "Yes",
            "final": True,
        }
    assert decode.call_args.args[0] == pcm


def test_decoder_failure_is_reported_without_exposing_internal_details(
    client, monkeypatch
):
    monkeypatch.setattr(
        streaming.whisper_stt,
        "transcribe_pcm",
        MagicMock(side_effect=RuntimeError("secret path")),
    )
    token = ticket(client)
    with client.websocket_connect(STREAM, headers={"origin": ORIGIN}) as socket:
        socket.send_json({"ticket": token})
        assert socket.receive_json()["type"] == "ready"
        socket.send_bytes(b"\x01\x00" * 8000)
        assert socket.receive_json()["type"] == "processing"
        assert socket.receive_json() == {
            "type": "error",
            "code": "TRANSCRIPTION_FAILED",
        }
    assert not voice._speech_job.locked()


@pytest.mark.asyncio
async def test_dashboard_csp_allows_only_its_own_secure_speech_origin(monkeypatch):
    from api.admin import pwa

    monkeypatch.setattr(pwa, "_admin_not_ready_response", AsyncMock(return_value=None))
    monkeypatch.setattr(pwa, "render_admin_shell", AsyncMock(return_value=Response()))
    monkeypatch.setattr(
        pwa, "get_config", lambda: SimpleNamespace(frontend_debug_mode=False)
    )
    monkeypatch.setattr(voice, "_is_voice_enabled", lambda: True)
    request = Request(
        {
            "type": "http",
            "scheme": "https",
            "path": "/admin/",
            "query_string": b"view=aura",
            "server": ("router.test", 8443),
            "headers": [(b"host", b"router.test:8443")],
        }
    )
    await pwa.admin_dashboard(
        request, SimpleNamespace(username="admin", uuid="admin-id")
    )
    assert request.state.csp_connect_extra == "wss://router.test:8443"
