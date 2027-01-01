#!/usr/bin/env python3

from unittest.mock import AsyncMock, patch

import pytest
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from api.infrastructure.middleware.integrity_prefetch import (
    IntegrityPrefetchMiddleware,
    _build_exempt_paths,
    _is_valid_nonce_format,
)

_VALID_NONCE = "abcdef0123456789abcdef0123456789"


def _build_app(prefetch_capture: dict | None = None):

    async def probe(request: Request):
        prefetch = getattr(request.state, "integrity_prefetch", None)
        if prefetch_capture is not None and prefetch is not None:
            prefetch_capture.clear()
            prefetch_capture.update(prefetch)
        return JSONResponse({"prefetch_keys": sorted((prefetch or {}).keys())})

    routes = [
        Route("/probe", probe, methods=["GET", "POST", "PUT", "DELETE"]),
        Route("/health", probe, methods=["GET", "POST"]),
    ]
    app = Starlette(routes=routes)
    app.add_middleware(IntegrityPrefetchMiddleware)
    return app


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/health", "/probe"])
async def test_downstream_failure_is_propagated_after_one_dispatch(path):
    middleware = IntegrityPrefetchMiddleware(app=AsyncMock())
    request = Request({"type": "http", "method": "POST", "path": path, "headers": []})
    downstream = AsyncMock(side_effect=RuntimeError("handler unavailable"))

    with pytest.raises(RuntimeError, match="handler unavailable"):
        await middleware.dispatch(request, downstream)

    downstream.assert_awaited_once_with(request)


@pytest.mark.asyncio
async def test_prefetch_populates_state():
    csrf_token = "x" * 43
    captured: dict = {}
    app = _build_app(prefetch_capture=captured)

    mock_db = AsyncMock()
    mock_db.get = AsyncMock(side_effect=[{"created_at": 1.0}, None])

    with patch(
        "api.infrastructure.middleware.integrity_prefetch._get_db",
        return_value=mock_db,
    ):
        with TestClient(app) as client:
            response = client.post(
                "/probe",
                headers={
                    "X-CSRF-Token": csrf_token,
                    "X-Request-Nonce": _VALID_NONCE,
                },
            )

    assert response.status_code == 200
    assert response.json()["prefetch_keys"] == sorted(
        [f"csrf_token:{csrf_token}", f"request_nonce:{_VALID_NONCE}"]
    )
    assert captured == {
        f"csrf_token:{csrf_token}": {"created_at": 1.0},
        f"request_nonce:{_VALID_NONCE}": None,
    }
    assert mock_db.get.await_count == 2


@pytest.mark.asyncio
async def test_prefetch_skips_exempt_paths():
    app = _build_app()

    mock_db = AsyncMock()
    mock_db.get = AsyncMock()

    with patch(
        "api.infrastructure.middleware.integrity_prefetch._get_db",
        return_value=mock_db,
    ):
        with TestClient(app) as client:
            response = client.post(
                "/health",
                headers={
                    "X-CSRF-Token": "x" * 43,
                    "X-Request-Nonce": _VALID_NONCE,
                },
            )

    assert response.status_code == 200
    assert response.json()["prefetch_keys"] == []
    mock_db.get.assert_not_awaited()


@pytest.mark.asyncio
async def test_prefetch_skips_safe_methods():
    app = _build_app()

    mock_db = AsyncMock()
    mock_db.get = AsyncMock()

    with patch(
        "api.infrastructure.middleware.integrity_prefetch._get_db",
        return_value=mock_db,
    ):
        with TestClient(app) as client:
            response = client.get(
                "/probe",
                headers={
                    "X-CSRF-Token": "x" * 43,
                    "X-Request-Nonce": _VALID_NONCE,
                },
            )

    assert response.status_code == 200
    assert response.json()["prefetch_keys"] == []
    mock_db.get.assert_not_awaited()


@pytest.mark.asyncio
async def test_prefetch_handles_db_failure():
    csrf_token = "y" * 43
    captured: dict = {}
    app = _build_app(prefetch_capture=captured)

    mock_db = AsyncMock()
    mock_db.get = AsyncMock(side_effect=[RuntimeError("redis down"), {"used_at": "x"}])

    with patch(
        "api.infrastructure.middleware.integrity_prefetch._get_db",
        return_value=mock_db,
    ):
        with TestClient(app) as client:
            response = client.post(
                "/probe",
                headers={
                    "X-CSRF-Token": csrf_token,
                    "X-Request-Nonce": _VALID_NONCE,
                },
            )

    assert response.status_code == 200
    assert response.json()["prefetch_keys"] == [f"request_nonce:{_VALID_NONCE}"]
    assert captured == {f"request_nonce:{_VALID_NONCE}": {"used_at": "x"}}


@pytest.mark.asyncio
async def test_csrf_consumes_prefetch():
    from api.infrastructure.middleware.csrf.middleware import (
        CSRFProtectionMiddleware,
    )

    csrf_token = "z" * 43
    token_key = f"csrf_token:{csrf_token}"

    class _State:
        pass

    class _FakeRequest:
        def __init__(self):
            self.state = _State()
            self.state.integrity_prefetch = {token_key: {"created_at": 9999999999.0}}

    middleware = CSRFProtectionMiddleware(app=None)  # type: ignore[arg-type]
    fake_request = _FakeRequest()

    csrf_db_mock = AsyncMock()
    csrf_db_mock.get = AsyncMock()
    csrf_db_mock.delete = AsyncMock()

    with patch(
        "api.infrastructure.middleware.csrf.middleware._get_db",
        return_value=csrf_db_mock,
    ):
        result = await middleware._validate_token_format_and_expiry_constant_time(
            fake_request, csrf_token  # type: ignore[arg-type]
        )

    assert result is True
    csrf_db_mock.get.assert_not_awaited()


def test_prefetch_exempt_set_union():
    from api.infrastructure.middleware.csrf.middleware import (
        CSRFProtectionMiddleware,
    )
    from api.infrastructure.middleware.replay_protection import (
        ReplayProtectionMiddleware,
    )

    exempt_exact, exempt_prefixes = _build_exempt_paths()

    csrf_inst = CSRFProtectionMiddleware(app=None)  # type: ignore[arg-type]
    replay_inst = ReplayProtectionMiddleware(app=None)  # type: ignore[arg-type]

    assert csrf_inst.excluded_exact_paths <= exempt_exact
    assert csrf_inst.origin_only_paths <= exempt_exact
    assert replay_inst.exempt_paths <= exempt_exact
    assert set(replay_inst.exempt_prefixes) <= set(exempt_prefixes)

    for prefix in csrf_inst.excluded_prefixes:
        assert (
            prefix in exempt_prefixes
        ), f"prefetch missing CSRF excluded prefix: {prefix}"

    for prefix in csrf_inst.origin_only_prefixes:
        assert (
            prefix in exempt_prefixes
        ), f"prefetch missing CSRF origin-only prefix: {prefix}"


def test_prefetch_exemptions_respect_path_segments():
    middleware = IntegrityPrefetchMiddleware(app=AsyncMock())
    middleware._ensure_exempt_loaded()
    assert middleware._is_exempt("/health")
    assert middleware._is_exempt("/static/app.css")
    assert not middleware._is_exempt("/health-report")
    assert not middleware._is_exempt("/static-catalog")


def test_nonce_format_gate():
    assert _is_valid_nonce_format(_VALID_NONCE) is True
    assert _is_valid_nonce_format("short") is False
    assert _is_valid_nonce_format("g" * 32) is False
    assert _is_valid_nonce_format("0" * 16) is True
    assert _is_valid_nonce_format("0" * 15) is False
