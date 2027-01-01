import asyncio
import json
from copy import deepcopy
from datetime import UTC, datetime
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import FastAPI, Request
from fastapi.exceptions import (
    RequestValidationError,
    ResponseValidationError,
    WebSocketRequestValidationError,
)
from httpx import ASGITransport, AsyncClient
from pydantic import BaseModel, Field, field_validator
from uvicorn import Config
from uvicorn.server import ServerState

from api.admin.routes import escrow, recovery, vm_simulator
from api.app_factory import create_app
from api.auth import dependencies
from api.auth.member import login
from api.auth.models import User
from api.browser.listener import create_browser_api_app
from api.browser.remote_connector import remote_app
from api.core.db_utils.bytes_json import bytes_default
from api.core.exceptions import StorageError
from api.infrastructure.error_handling import (
    EnhancedErrorHandler,
    ErrorCategory,
    ErrorContext,
    ErrorSeverity,
)
from api.infrastructure.errors.request_validation import (
    register_request_validation_errors,
    request_validation_error,
    websocket_validation_error,
)
from api.infrastructure.middleware import (
    body_size,
    http_protocol,
    replay_protection,
    security,
)
from api.infrastructure.middleware import error as error_middleware
from api.infrastructure.security import url_validator
from api.network.captive_portal.http_app import http_captive_app


@pytest.mark.parametrize(
    ("factory", "path", "size"),
    [
        (lambda: http_captive_app, "/pki/ocsp", body_size.OCSP_BODY_LIMIT),
        (lambda: http_captive_app, "/validate-pin", 4096),
        (create_browser_api_app, "/browser/posture", 4096),
        (create_browser_api_app, "/auth/member-login/complete", 64 * 1024),
    ],
)
async def test_real_listener_rejects_declared_oversize_before_body(factory, path, size):
    async def unread_body():
        pytest.fail("The listener requested a body beyond its size limit")
        yield b""

    with patch.object(
        body_size.BodySizeLimitMiddleware, "_log_size_violation", AsyncMock()
    ):
        async with AsyncClient(
            transport=ASGITransport(factory()), base_url="https://gadnet.lan"
        ) as client:
            response = await client.post(
                path, headers={"Content-Length": str(size + 1)}, content=unread_body()
            )
    assert response.status_code == 413
    assert response.json()["max_allowed"] == size


async def test_household_checks_ceremony_limit_before_receiving_body(monkeypatch):
    monkeypatch.setattr(
        "api.browser.listener._refused_in_isolation", AsyncMock(return_value=False)
    )
    limiter = AsyncMock(return_value=True)
    monkeypatch.setattr(login, "_limited", limiter)

    async def unread_body():
        pytest.fail("The rate-limited request reached the body decoder")
        yield b""

    async with AsyncClient(
        transport=ASGITransport(create_browser_api_app()), base_url="https://gadnet.lan"
    ) as client:
        response = await client.post(
            "/auth/member-login/complete",
            headers={"Content-Type": "application/json"},
            content=unread_body(),
        )
    assert response.status_code == 429
    limiter.assert_awaited_once()


async def test_stalled_body_read_gets_408(monkeypatch):
    monkeypatch.setattr(body_size, "BODY_READ_IDLE_SECONDS", 0.01)
    app = FastAPI()

    @app.post("/")
    async def receive_json(request: Request):
        return await request.json()

    app.add_middleware(body_size.BodySizeLimitMiddleware)

    async def slow_body():
        await asyncio.sleep(10)
        yield b"{}"

    async with AsyncClient(
        transport=ASGITransport(app), base_url="http://testserver"
    ) as client:
        response = await client.post("/", content=slow_body())
    assert response.status_code == 408


async def test_exclusive_upload_admission_releases_after_completion():
    app = FastAPI()
    entered, finish = asyncio.Event(), asyncio.Event()

    @app.post("/upload")
    async def upload():
        entered.set()
        await finish.wait()
        return {"ok": True}

    app.add_middleware(body_size.BodySizeLimitMiddleware, exclusive_paths={"/upload"})
    async with AsyncClient(
        transport=ASGITransport(app), base_url="http://testserver"
    ) as client:
        first = asyncio.create_task(client.post("/upload"))
        try:
            await asyncio.wait_for(entered.wait(), 1)
            assert (await client.post("/upload")).status_code == 503
        finally:
            finish.set()
            assert (await first).status_code == 200
        assert (await client.post("/upload")).status_code == 200


async def test_http_listener_closes_a_connection_without_complete_headers(monkeypatch):
    monkeypatch.setattr(http_protocol, "HEADER_TIMEOUT_SECONDS", 0.01)
    config = Config(FastAPI(), http=http_protocol.BoundedHTTPProtocol)
    config.load()
    protocol = http_protocol.BoundedHTTPProtocol(config, ServerState(), {})
    transport = MagicMock()
    transport.get_extra_info.return_value = None
    protocol.connection_made(transport)
    try:
        await asyncio.sleep(0.03)
        transport.close.assert_called_once()
    finally:
        protocol.connection_lost(None)


async def test_ambiguous_security_header_is_refused():
    app = FastAPI()
    app.add_middleware(body_size.BodySizeLimitMiddleware)
    async with AsyncClient(
        transport=ASGITransport(app), base_url="http://testserver"
    ) as client:
        response = await client.get(
            "/",
            headers=[("Authorization", "Bearer one"), ("Authorization", "Bearer two")],
        )
    assert response.status_code == 400
    assert response.json()["error"] == "DUPLICATE_REQUEST_HEADER"


async def test_json_duplicate_keys_are_refused_by_security_middleware():
    app = FastAPI()

    @app.post("/")
    async def receive_json(request: Request):
        return await request.json()

    middleware = security.SecurityMiddleware.__new__(security.SecurityMiddleware)
    middleware.request_validator = middleware.security_monitor = None
    app.middleware("http")(middleware)
    async with AsyncClient(
        transport=ASGITransport(app), base_url="http://testserver"
    ) as client:
        response = await client.post(
            "/",
            headers={"Content-Type": "application/json"},
            content=b'{"name":"a","name":"b"}',
        )
    assert response.status_code == 400


async def test_household_rejects_duplicate_json_fields_before_login(monkeypatch):
    monkeypatch.setattr(
        "api.browser.listener._refused_in_isolation", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(login, "_limited", AsyncMock(return_value=False))
    async with AsyncClient(
        transport=ASGITransport(create_browser_api_app()), base_url="https://gadnet.lan"
    ) as client:
        response = await client.post(
            "/auth/member-login/complete",
            headers={"Content-Type": "application/json"},
            content=b'{"credential":{},"credential":{}}',
        )
    assert response.status_code == 400
    assert response.json()["error"] == "INVALID_JSON"


async def test_nonce_can_only_be_reserved_once_across_prefetch_misses(monkeypatch):
    stored = set()

    async def claim(key, value, expire):
        await asyncio.sleep(0)
        if key in stored:
            return False
        stored.add(key)
        return True

    monkeypatch.setattr(replay_protection, "_get_db", lambda: MagicMock(set_nx=claim))
    middleware = replay_protection.ReplayProtectionMiddleware(app=None)
    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/write",
            "headers": [(b"x-request-nonce", b"a" * 32)],
            "client": ("192.0.2.1", 1234),
            "state": {"integrity_prefetch": {"request_nonce:" + "a" * 32: None}},
        }
    )
    with patch(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        AsyncMock(),
    ):
        results = await asyncio.gather(
            middleware._validate_nonce(request), middleware._validate_nonce(request)
        )
    assert sum(accepted for accepted, _ in results) == 1


async def test_pinned_connector_rejects_an_unapproved_target_before_connecting():
    approved = "192.0.2.1"
    pinned = url_validator.PinnedURL(f"http://{approved}", approved, 80, (approved,))
    async with url_validator.make_pinned_aiohttp_connector(pinned) as connector:
        addresses = await connector._resolve_host(approved, 80)
        assert addresses[0]["host"] == approved
        with pytest.raises(OSError, match="not approved"):
            await connector._resolve_host("192.0.2.2", 80)


async def test_scanner_discards_response_over_its_decoded_byte_budget(monkeypatch):
    async def chunks(size):
        yield b"abcd"
        yield b"efgh"

    response = MagicMock(status=200, charset="utf-8")
    response.content.iter_chunked = chunks
    session = MagicMock()
    session.get.return_value.__aenter__.return_value = response
    session_context = MagicMock()
    session_context.__aenter__.return_value = session
    monkeypatch.setattr("aiohttp.ClientSession", lambda **kwargs: session_context)
    monkeypatch.setattr(vm_simulator, "make_pinned_aiohttp_connector", MagicMock())
    monkeypatch.setattr(vm_simulator, "_RESOURCE_PAGE_MAX_BYTES", 4)
    pinned = url_validator.PinnedURL(
        "https://example.com", "example.com", 443, ("192.0.2.1",)
    )
    assert (
        await vm_simulator.VMSimulator._fetch_resource_page(pinned.url, pinned) is None
    )
    assert session.get.call_args.kwargs["allow_redirects"] is False


@pytest.mark.parametrize("host", [b"gadnet.lan:8443", b"127.0.0.1", b"[::1]:8443"])
def test_http_host_authority_accepts_router_addresses(host):
    assert (
        body_size.request_header_rejection([(b"host", host)], require_host=True) is None
    )


def test_http11_requires_a_host_authority():
    response = body_size.request_header_rejection([], require_host=True)
    assert response is not None and response.status_code == 400
    response = body_size.request_header_rejection([(b"host", b"gadnet.lan/health")])
    assert response is not None and response.status_code == 400


async def test_http11_admits_a_normal_request_through_the_protocol():
    app = FastAPI()
    written = asyncio.Event()

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    config = Config(app, http=http_protocol.BoundedHTTPProtocol)
    config.load()
    protocol = http_protocol.BoundedHTTPProtocol(config, ServerState(), {})
    transport = MagicMock()
    transport.get_extra_info.return_value = None
    transport.is_closing.return_value = False
    transport.write.side_effect = lambda data: written.set()
    protocol.connection_made(transport)
    try:
        protocol.data_received(b"GET /health HTTP/1.1\r\nHost: gadnet.lan\r\n\r\n")
        await asyncio.wait_for(written.wait(), timeout=1)
        assert any(
            call.args[0].startswith(b"HTTP/1.1 200")
            for call in transport.write.call_args_list
        )
    finally:
        protocol.connection_lost(None)


async def test_portal_refuses_a_non_json_media_type_before_reading_pin():
    async def unread_body():
        pytest.fail("The portal requested a body with an unsupported media type")
        yield b""

    async with AsyncClient(
        transport=ASGITransport(http_captive_app), base_url="http://gadnet.lan"
    ) as client:
        response = await client.post(
            "/validate-pin",
            headers={"Content-Type": "text/plain"},
            content=unread_body(),
        )
    assert response.status_code == 415


async def test_recovery_generation_requires_a_fresh_single_use_request(monkeypatch):
    app = FastAPI()
    app.include_router(recovery.recovery_router)
    app.add_middleware(replay_protection.ReplayProtectionMiddleware)
    app.add_middleware(body_size.BodySizeLimitMiddleware)
    user = User(
        username="boss",
        full_name="Boss",
        email="boss@example.com",
        hashed_password="unused",
        roles=["admin"],
    )
    app.dependency_overrides[dependencies.require_admin] = lambda: user
    app.dependency_overrides[dependencies.require_key_export_proof] = lambda: user
    app.dependency_overrides[dependencies.verify_csrf_token_state_changing] = (
        lambda: None
    )
    claimed = set()

    async def reserve(key, value, expire):
        if key in claimed:
            return False
        claimed.add(key)
        return True

    monkeypatch.setattr(replay_protection, "_get_db", lambda: MagicMock(set_nx=reserve))
    generate = AsyncMock(return_value=(["sample"], "instructions"))
    monkeypatch.setattr(
        recovery.admin_recovery_manager, "generate_admin_seed_phrase", generate
    )
    monkeypatch.setattr(
        "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
        AsyncMock(),
    )
    async with AsyncClient(
        transport=ASGITransport(app), base_url="https://gadnet.lan"
    ) as client:
        url = "/admin/generate-recovery-seed"
        payload = {"username": user.username}
        assert (await client.post(url, json=payload)).status_code == 422
        generate.assert_not_awaited()
        headers = {
            "X-Request-Timestamp": datetime.now(UTC).isoformat(),
            "X-Request-Nonce": "1a" * 16,
        }
        created = await client.post(url, headers=headers, json=payload)
        assert created.status_code == 201
        assert created.headers["Cache-Control"] == "no-store"
        assert created.json()["data"]["seed_words"] == ["sample"]
        assert (
            await client.post(url, headers=headers, json=payload)
        ).status_code == 403
    generate.assert_awaited_once_with(user.username)


def test_escrow_openapi_declares_required_replay_headers():
    app = FastAPI()
    app.include_router(escrow.escrow_router)
    parameters = app.openapi()["paths"]["/admin/escrow/generate"]["post"]["parameters"]
    assert {param["name"] for param in parameters if param["required"]} >= {
        "X-Request-Timestamp",
        "X-Request-Nonce",
    }


async def test_response_validation_diagnostics_omit_returned_values(
    monkeypatch, caplog
):
    handler = EnhancedErrorHandler()
    monkeypatch.setattr(handler, "_attempt_recovery", AsyncMock(return_value=False))
    monkeypatch.setattr(handler, "_store_error", AsyncMock())
    monkeypatch.setattr(handler, "_check_error_patterns", AsyncMock())
    monkeypatch.setattr(handler, "_track_error_frequency", AsyncMock())
    marker = "example-sensitive-response-value"
    try:
        raise ResponseValidationError(
            [{"loc": ("response", "data"), "msg": "Field required", "input": marker}],
            body={"secret": marker},
        )
    except ResponseValidationError as exc:
        context = await handler.handle_error(
            exc, ErrorCategory.SYSTEM, ErrorSeverity.HIGH
        )
    assert marker not in caplog.text
    assert marker not in context.message
    assert marker not in context.stack_trace
    assert "Response does not match" in caplog.text


async def test_concurrent_api_errors_are_counted_and_alert_once(monkeypatch):
    runtime = import_module("api.infrastructure.error_handling.error_handler")
    counters = {}
    ttls = {}

    async def get(key):
        value = counters.get(key)
        await asyncio.sleep(0)
        return value

    async def set_counter(key, value, *, expire):
        await asyncio.sleep(0)
        counters[key] = value
        ttls[key] = expire
        return True

    hour = datetime(2026, 12, 12, 13, tzinfo=UTC)
    monkeypatch.setattr(runtime, "datetime", MagicMock(now=lambda tz: hour))
    monkeypatch.setattr(runtime, "db", SimpleNamespace(get=get, set=set_counter))
    handler = EnhancedErrorHandler()
    alert = AsyncMock()
    monkeypatch.setattr(handler, "_send_frequency_alert", alert)
    categories = [ErrorCategory.SYSTEM] * 100 + [ErrorCategory.DATABASE] * 3

    await asyncio.gather(
        *(
            handler._track_error_frequency(SimpleNamespace(category=category))
            for category in categories
        )
    )

    assert counters == {
        "error_frequency:2026-12-12-13": 103,
        "error_frequency:system:2026-12-12-13": 100,
        "error_frequency:database:2026-12-12-13": 3,
    }
    assert ttls == dict.fromkeys(counters, 86400)
    alert.assert_awaited_once_with(101)


async def test_daily_error_summary_counts_concurrent_writes_and_bounds_history(
    monkeypatch,
):
    runtime = import_module("api.infrastructure.error_handling.error_handler")
    now = datetime.now(UTC)
    date = now.date().isoformat()
    key = f"error_summary:{date}"
    values = {
        key: {
            "date": date,
            "total_errors": 55,
            "by_category": {"system": 55},
            "by_severity": {"critical": 55},
            "critical_errors": [{"error_id": f"legacy-{i}"} for i in range(55)],
        }
    }

    async def get(name):
        stored = deepcopy(values.get(name))
        await asyncio.sleep(0)
        return stored

    async def write(name, value, *, expire):
        await asyncio.sleep(0)
        values[name] = deepcopy(value)
        return True

    monkeypatch.setattr(runtime, "datetime", MagicMock(now=lambda tz: now))
    monkeypatch.setattr(runtime, "db", SimpleNamespace(get=get, set=write))
    handler = EnhancedErrorHandler()
    old_stats = (await handler.get_error_statistics())["today_summary"]
    assert old_stats["total_errors"] == 55
    assert len(old_stats["critical_errors"]) == 50
    contexts = [
        ErrorContext(
            error_id=f"new-{i}",
            category=ErrorCategory.DATABASE,
            severity=ErrorSeverity.CRITICAL if i < 60 else ErrorSeverity.MEDIUM,
            message="Fixture error",
            details={},
            timestamp=now.isoformat(),
        )
        for i in range(70)
    ]

    await asyncio.gather(*(handler._store_error(context) for context in contexts))

    summary = values[key]
    assert summary["total_errors"] == 125
    assert summary["by_category"] == {"system": 55, "database": 70}
    assert summary["by_severity"] == {"critical": 115, "medium": 10}
    history = {record["error_id"] for record in summary["critical_errors"]}
    assert len(history) == 50
    assert history <= {context.error_id for context in contexts[:60]}
    assert all(f"error:{context.error_id}" in values for context in contexts)


@pytest.mark.parametrize("production", [True, False])
async def test_runtime_api_error_diagnostics_keep_only_safe_data(
    production, monkeypatch, caplog
):
    runtime = import_module("api.infrastructure.error_handling.error_handler")
    store = AsyncMock()
    store.get.return_value = None
    monkeypatch.setattr(runtime, "db", store)
    monkeypatch.setattr(runtime, "IS_PRODUCTION", production)
    monkeypatch.setattr(
        error_middleware, "get_config", lambda: MagicMock(debug_mode=not production)
    )
    middleware = error_middleware.ErrorHandlingMiddleware()
    handler = EnhancedErrorHandler()
    middleware.error_handler = handler
    retry = AsyncMock(return_value=False)
    monkeypatch.setattr(handler, "_attempt_recovery", retry)
    monkeypatch.setattr(handler, "_track_error_frequency", AsyncMock())
    monkeypatch.setattr(handler, "_check_error_patterns", AsyncMock())

    app = FastAPI()

    @app.get("/records/{name}")
    async def broken(name: str):
        try:
            raise LookupError("fixture-cause-value")
        except LookupError as exc:
            raise StorageError(f"fixture-message-value for {name}") from exc

    app.middleware("http")(middleware)
    async with AsyncClient(
        transport=ASGITransport(app), base_url="http://testserver"
    ) as client:
        response = await client.get("/records/fixture-path-value")

    assert response.status_code == 500
    reference = response.headers["X-Error-ID"]
    record = next(
        call.args[1]
        for call in store.set.await_args_list
        if call.args[0] == f"error:{reference}"
    )
    assert record["endpoint"] == "/records/{name}"
    assert record["error_id"] == reference
    if production:
        assert record["stack_trace"] == ""
    else:
        assert " in broken" in record["stack_trace"]
        assert response.json()["debug_info"]["endpoint"] == "/records/{name}"
        assert "fixture-message-value" in retry.await_args.args[0].message
    logs = "\n".join(
        entry.getMessage() for entry in caplog.records if entry.name.startswith("api.")
    )
    assert " in broken" in logs
    persisted = json.dumps(record, default=bytes_default)
    for marker in (
        "fixture-cause-value",
        "fixture-path-value",
        "fixture-message-value",
    ):
        assert marker not in logs
        assert marker not in persisted
        assert marker not in response.text


@pytest.mark.parametrize(
    "factory",
    [create_app, create_browser_api_app, remote_app, lambda: http_captive_app],
)
def test_all_fastapi_listeners_register_safe_validation_handlers(factory):
    handlers = factory().exception_handlers
    assert handlers[RequestValidationError] is request_validation_error
    assert handlers[WebSocketRequestValidationError] is websocket_validation_error


async def test_validation_response_omits_submitted_values_and_validator_context():
    class Input(BaseModel):
        passphrase: str = Field(min_length=12)
        verification_code: str

        @field_validator("verification_code")
        @classmethod
        def check_code(cls, value: str) -> str:
            if value != "accept":
                raise ValueError(f"Invalid verification code: {value}")
            return value

    app = FastAPI()
    register_request_validation_errors(app)

    @app.post("/submit")
    async def submit(body: Input):
        pytest.fail("Invalid input must never reach the route")

    async with AsyncClient(
        transport=ASGITransport(app), base_url="http://testserver"
    ) as client:
        response = await client.post(
            "/submit",
            json={"passphrase": "demo-short", "verification_code": "demo-code-value"},
        )

    assert response.status_code == 422
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json()["detail"] == [
        {
            "loc": ["body", "passphrase"],
            "msg": "String is too short.",
            "type": "string_too_short",
        },
        {
            "loc": ["body", "verification_code"],
            "msg": "Invalid value.",
            "type": "value_error",
        },
    ]
    assert "demo-short" not in response.text
    assert "demo-code-value" not in response.text


async def test_validation_response_caps_the_number_and_length_of_diagnostics():
    errors = [{"loc": ("body", "field" * 100), "type": "int_type"}] * 100
    response = await request_validation_error(
        MagicMock(), RequestValidationError(errors)
    )
    assert response.status_code == 422
    details = json.loads(response.body)["detail"]
    assert len(details) == 32
    assert details[0]["loc"] == ["body", "…"]


async def test_websocket_validation_closes_with_a_fixed_reason():
    error = WebSocketRequestValidationError(
        [
            {
                "loc": ("query", "token"),
                "input": "demo-private-token",
                "type": "string_type",
            }
        ]
    )
    websocket = MagicMock(close=AsyncMock())
    await websocket_validation_error(websocket, error)
    websocket.close.assert_awaited_once_with(
        code=1008, reason="Invalid request parameters"
    )
