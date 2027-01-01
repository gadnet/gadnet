from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from api.infrastructure.middleware import body_size as bs

MW = "api.infrastructure.middleware.body_size"


@pytest.fixture
def audit():
    fake = MagicMock()
    fake.log_security_event = AsyncMock()
    with patch("api.infrastructure.logging.audit_logger.audit_logger", fake):
        yield fake


def _app(**kwargs) -> FastAPI:
    app = FastAPI()

    @app.post("/echo")
    async def echo(request: Request):
        body = await request.body()
        return {
            "len": len(body),
            "limit": getattr(request.state, "body_size_limit", None),
            "kind": getattr(request.state, "body_size_limit_type", None),
        }

    @app.get("/echo")
    async def echo_get():
        return {"ok": True}

    @app.post("/health")
    async def health():
        return {"ok": True}

    app.add_middleware(bs.BodySizeLimitMiddleware, **kwargs)
    return app


def test_small_post_passes_and_get_skips(audit):
    client = TestClient(_app(max_body_size=100, max_json_size=10))
    assert client.post("/echo", content=b"abc").json()["len"] == 3
    assert client.get("/echo").json() == {"ok": True}
    assert client.post("/health", content=b"x" * 500).status_code == 200


def test_json_over_limit_is_413_and_audited(audit):
    client = TestClient(_app(max_body_size=1000, max_json_size=10))
    resp = client.post(
        "/echo",
        content=b'{"a": "0123456789"}',
        headers={"content-type": "application/json"},
    )
    assert resp.status_code == 413
    assert resp.json()["max_allowed"] == 10
    assert resp.json()["message"] == "Request JSON exceeds maximum allowed size"
    details = audit.log_security_event.await_args.kwargs["details"]
    assert details["limit_type"] == "JSON" and details["actual_size"] == 19


@pytest.mark.parametrize(
    ("content_type", "kind", "limit"),
    [
        ('Application/Problem+JSON; charset="utf-8"', "JSON", 10),
        ('multipart/form-data; boundary="abc:123"', "body", 100),
        ('text/plain; name="sample; notes"', "body", 100),
        ("application/ocsp-request", "body", 100),
    ],
)
def test_valid_content_type_selects_the_body_limit(content_type, kind, limit):
    client = TestClient(_app(max_body_size=100, max_json_size=10))
    response = client.post(
        "/echo", content=b"{}", headers={"content-type": content_type}
    )
    assert response.status_code == 200
    assert response.json() == {"len": 2, "kind": kind, "limit": limit}


@pytest.mark.parametrize(
    "content_type", ["", "application", "application/json; charset"]
)
def test_invalid_content_type_is_rejected_before_receiving_body(content_type):
    def unread_body():
        pytest.fail("A request with an invalid Content-Type reached the body reader")
        yield b""

    client = TestClient(_app())
    response = client.post(
        "/echo", content=unread_body(), headers={"content-type": content_type}
    )
    assert response.status_code == 400
    assert response.json()["error"] == "INVALID_CONTENT_TYPE"


def test_json_validation_preserves_finite_decimal_values():
    client = TestClient(_app(validate_json=True))
    content = b'{"value":6.25e2}'
    response = client.post(
        "/echo", content=content, headers={"content-type": "application/json"}
    )
    assert response.status_code == 200
    assert bs.decode_request_json(content) == {"value": 625.0}


@pytest.mark.parametrize("content", [b'{"value":1e400}', b'{"value":-1e400}'])
def test_json_validation_rejects_numbers_outside_the_float_range(content):
    client = TestClient(_app(validate_json=True))
    response = client.post(
        "/echo", content=content, headers={"content-type": "application/json"}
    )
    assert response.status_code == 400
    assert response.json()["error"] == "INVALID_JSON"


def test_full_voice_recording_has_a_bounded_path_limit(audit):
    app = FastAPI()

    @app.post(bs.VOICE_AUDIO_PATH)
    async def transcribe(request: Request):
        body = await request.body()
        assert bs.get_body_size_limit(request) == bs.VOICE_AUDIO_BODY_LIMIT
        return {"bytes": len(body)}

    app.add_middleware(bs.BodySizeLimitMiddleware, max_json_size=1024 * 1024)
    client = TestClient(app)
    content = b'{"audio_base64":"' + b"A" * 1_280_000 + b'"}'
    assert (
        client.post(
            bs.VOICE_AUDIO_PATH,
            content=content,
            headers={"content-type": "application/json"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            bs.VOICE_AUDIO_PATH, content=b"x" * (bs.VOICE_AUDIO_BODY_LIMIT + 1)
        ).status_code
        == 413
    )
    assert (
        client.post(
            "/other", content=content, headers={"content-type": "application/json"}
        ).status_code
        == 413
    )


def test_invalid_content_length_is_400(audit):
    resp = TestClient(_app(max_body_size=100)).post(
        "/echo", content=b"x", headers={"content-length": "abc"}
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "INVALID_CONTENT_LENGTH"


def test_chunked_body_within_limit(audit):
    client = TestClient(_app(max_body_size=100))

    def gen():
        yield b"abc"
        yield b"def"

    resp = client.post("/echo", content=gen())
    assert resp.status_code == 200
    assert resp.json() == {"len": 6, "limit": 100, "kind": "body"}


def test_chunked_body_over_limit_is_413(audit):
    client = TestClient(_app(max_body_size=4))

    def gen():
        yield b"abc"
        yield b"defgh"

    resp = client.post("/echo", content=gen())
    assert resp.status_code == 413
    assert "exceeds maximum allowed size" in resp.json()["message"]
    assert audit.log_security_event.await_args.kwargs["details"]["actual_size"] == 8


def test_actual_bytes_checked_despite_small_declared_length(audit):
    response = TestClient(_app(max_body_size=4)).post(
        "/echo", content=b"more-than-four", headers={"content-length": "1"}
    )
    assert response.status_code == 413


def test_negative_content_length_is_400(audit):
    response = TestClient(_app(max_body_size=4)).post(
        "/echo", content=b"x", headers={"content-length": "-1"}
    )
    assert response.status_code == 400


async def test_post_without_length_is_limited(audit):
    app = _app(max_body_size=4)
    chunks = iter([b"abc", b"def"])

    async def receive():
        return {"type": "http.request", "body": next(chunks), "more_body": True}

    sent = []

    async def send(message):
        sent.append(message)

    await app(
        {
            "type": "http",
            "http_version": "1.1",
            "method": "POST",
            "path": "/echo",
            "query_string": b"",
            "headers": [],
        },
        receive,
        send,
    )
    assert sent[0]["status"] == 413


def test_init_defaults_when_config_fails():
    with patch("api.core.config.get_config", side_effect=RuntimeError("x")):
        mw = bs.BodySizeLimitMiddleware(MagicMock(), exempt_paths={"/up"})
    assert mw.max_body_size == bs.BodySizeLimitMiddleware.DEFAULT_MAX_BODY_SIZE
    assert mw.max_json_size == bs.BodySizeLimitMiddleware.DEFAULT_MAX_JSON_SIZE
    assert mw._is_exempt_path("/upload") is False
    assert mw._is_exempt_path("/up") is True
    assert mw._is_exempt_path("/other") is False


async def test_log_size_violation_swallows_errors():
    fake = MagicMock()
    fake.log_security_event = AsyncMock(side_effect=RuntimeError("x"))
    mw = bs.BodySizeLimitMiddleware(MagicMock())
    request = MagicMock()
    with (
        patch("api.infrastructure.logging.audit_logger.audit_logger", fake),
        patch(f"{MW}.get_client_ip", return_value="1.1.1.1"),
    ):
        assert await mw._log_size_violation(request, 10, 5, "body") is None
    fake.log_security_event.assert_awaited_once()


def _req(headers: dict) -> MagicMock:
    request = MagicMock()
    request.headers = headers
    return request


def test_get_body_size_limit_by_content_type():
    security = SimpleNamespace(MAX_JSON_BODY_SIZE=11, MAX_REQUEST_BODY_SIZE=22)
    cfg = SimpleNamespace(security=security)
    with patch("api.core.config.get_config", return_value=cfg):
        assert bs.get_body_size_limit(_req({"content-type": "application/json"})) == 11
        request = _req({"content-type": "Application/Problem+JSON; charset=utf-8"})
        assert bs.get_body_size_limit(request) == 11
        request.state.body_size_limit = 42
        assert bs.get_body_size_limit(request) == 42
        assert bs.get_body_size_limit(_req({"content-type": "text/plain"})) == 22
    with patch("api.core.config.get_config", side_effect=RuntimeError("x")):
        assert bs.get_body_size_limit(_req({})) == (
            bs.BodySizeLimitMiddleware.DEFAULT_MAX_BODY_SIZE
        )


async def test_check_body_size_variants():
    security = SimpleNamespace(MAX_JSON_BODY_SIZE=10, MAX_REQUEST_BODY_SIZE=10)
    with patch(
        "api.core.config.get_config", return_value=SimpleNamespace(security=security)
    ):
        assert await bs.check_body_size(_req({})) == (True, "")
        assert await bs.check_body_size(_req({"content-length": "x"})) == (
            False,
            "Invalid Content-Length header",
        )
        assert await bs.check_body_size(_req({"content-length": "5"})) == (True, "")
        ok, msg = await bs.check_body_size(_req({"content-length": "50"}))
    assert ok is False and msg == "Body size 50 exceeds limit 10"
