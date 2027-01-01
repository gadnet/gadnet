from __future__ import annotations

import asyncio
from collections import OrderedDict
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.infrastructure.middleware import tls_handshake_telemetry as tt


@pytest.fixture(autouse=True)
def fresh_cache(monkeypatch):
    monkeypatch.setattr(tt, "_TLS_TELEMETRY_CACHE", OrderedDict())
    monkeypatch.setattr(tt, "_INFLIGHT_EMITS", set())


@pytest.fixture
def audit():
    fake = MagicMock()
    fake.log_security_event = AsyncMock()
    with patch("api.infrastructure.logging.audit_logger.audit_logger", fake):
        yield fake


class _SSL:
    def __init__(self, group="X25519MLKEM768", session_id=b"\x01\x02", context=None):
        self._group = group
        self.session = (
            SimpleNamespace(id=session_id) if session_id is not None else None
        )
        self.context = context

    def cipher(self):
        return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    def group(self):
        return self._group


class _Transport:
    def __init__(self, ssl_object):
        self.ssl_object = ssl_object

    def get_extra_info(self, name):
        return self.ssl_object if name == "ssl_object" else None


def _req(scope):
    return SimpleNamespace(scope=scope)


def test_record_emission_dedups_and_evicts(monkeypatch):
    monkeypatch.setattr(tt, "_TLS_TELEMETRY_CACHE_MAX", 2)
    assert tt._record_emission(("a", "1")) is True
    assert tt._record_emission(("a", "1")) is False
    tt._record_emission(("b", "2"))
    tt._record_emission(("c", "3"))
    assert list(tt._TLS_TELEMETRY_CACHE) == [("b", "2"), ("c", "3")]


def test_extract_facts_none_paths():
    assert tt._extract_ssl_facts(_req({})) is None
    assert tt._extract_ssl_facts(_req({"transport": object()})) is None
    assert tt._extract_ssl_facts(_req({"transport": _Transport(None)})) is None


def test_extract_facts_reads_cipher_group_and_session(monkeypatch):
    monkeypatch.setattr("api.certificates.ssl_manager.get_pq_ssl_context", lambda: None)
    facts = tt._extract_ssl_facts(_req({"transport": _Transport(_SSL())}))
    assert facts == {
        "cipher": "TLS_AES_256_GCM_SHA384",
        "tls_version": "TLSv1.3",
        "group": "X25519MLKEM768",
        "session_id": "0102",
        "pq_leaf_served": False,
    }


def test_extract_facts_empty_session_and_pq_context(monkeypatch):
    pq = object()
    monkeypatch.setattr("api.certificates.ssl_manager.get_pq_ssl_context", lambda: pq)
    transport = _Transport(_SSL(session_id=None, context=pq))
    facts = tt._extract_ssl_facts(_req({"transport": transport}))
    assert facts["session_id"] == f"t{id(transport):x}"
    assert facts["pq_leaf_served"] is True


def test_extract_facts_pq_probe_error(monkeypatch):
    def _boom():
        raise RuntimeError("x")

    monkeypatch.setattr("api.certificates.ssl_manager.get_pq_ssl_context", _boom)
    facts = tt._extract_ssl_facts(_req({"transport": _Transport(_SSL())}))
    assert facts["pq_leaf_served"] is False


async def test_emit_marks_hybrid_group(audit):
    await tt._emit_handshake_event(
        "10.0.0.1",
        {"group": "X25519MLKEM768", "tls_version": "TLSv1.3", "cipher": "C"},
    )
    details = audit.log_security_event.await_args.kwargs["details"]
    assert details["hybrid_pqc"] is True and details["tls_version"] == "TLSv1.3"
    await tt._emit_handshake_event("10.0.0.1", {"group": 5, "tls_version": None})
    details = audit.log_security_event.await_args.kwargs["details"]
    assert details["group"] == "unknown" and details["hybrid_pqc"] is False
    assert details["cipher"] == "unknown"


async def test_middleware_emits_once_per_connection(audit, monkeypatch):
    monkeypatch.setattr(tt, "get_client_ip", lambda request: "10.0.0.2")
    monkeypatch.setattr("api.certificates.ssl_manager.get_pq_ssl_context", lambda: None)
    mw = tt.TLSHandshakeTelemetryMiddleware()
    transport = _Transport(_SSL())
    request = SimpleNamespace(scope={"transport": transport})
    call_next = AsyncMock(return_value="resp")
    assert await mw(request, call_next) == "resp"
    assert await mw(request, call_next) == "resp"
    await asyncio.gather(*list(tt._INFLIGHT_EMITS))
    for _ in range(3):
        await asyncio.sleep(0)
    assert audit.log_security_event.await_count == 1
    assert audit.log_security_event.await_args.kwargs["ip_address"] == "10.0.0.2"


@pytest.mark.parametrize(
    ("address", "path", "rows"),
    [("127.0.0.1", "/livez", 0), ("127.0.0.1", "/admin", 1), ("10.0.0.2", "/livez", 1)],
)
async def test_only_the_local_probe_is_left_out(
    audit, monkeypatch, address, path, rows
):
    monkeypatch.setattr(tt, "get_client_ip", lambda request: address)
    monkeypatch.setattr("api.certificates.ssl_manager.get_pq_ssl_context", lambda: None)
    monkeypatch.setattr(tt, "_record_emission", lambda key: True)
    request = SimpleNamespace(
        scope={"transport": _Transport(_SSL())}, url=SimpleNamespace(path=path)
    )
    await tt.TLSHandshakeTelemetryMiddleware()(request, AsyncMock())
    await asyncio.gather(*list(tt._INFLIGHT_EMITS))
    assert audit.log_security_event.await_count == rows


def test_plain_http_request_passes(audit):
    app = FastAPI()

    @app.get("/x")
    async def x():
        return {"ok": 1}

    app.middleware("http")(tt.TLSHandshakeTelemetryMiddleware())
    assert TestClient(app).get("/x").json() == {"ok": 1}
    audit.log_security_event.assert_not_awaited()


def test_install_transport_scope_on_fake_modules(monkeypatch):
    class Cycle:
        def __init__(self, scope, transport):
            self.scope = scope
            self.transport = transport

    class Done:
        _gadnet_exposes_transport = True

    mods = {
        "uvicorn.protocols.http.h11_impl": SimpleNamespace(RequestResponseCycle=Cycle),
        "uvicorn.protocols.http.httptools_impl": SimpleNamespace(
            RequestResponseCycle=Done
        ),
    }
    monkeypatch.setattr(tt.importlib, "import_module", lambda name: mods[name])
    assert tt.install_uvicorn_transport_scope() == 2
    patched = mods["uvicorn.protocols.http.h11_impl"].RequestResponseCycle
    assert patched is not Cycle and patched.__name__ == "Cycle"
    cycle = patched(scope={}, transport="T")
    assert cycle.scope["transport"] == "T"
    assert mods["uvicorn.protocols.http.httptools_impl"].RequestResponseCycle is Done


def test_install_transport_scope_nothing_available(monkeypatch):
    def _imp(name):
        if name.endswith("h11_impl"):
            raise ImportError("absent")
        return SimpleNamespace(RequestResponseCycle="not-a-class")

    monkeypatch.setattr(tt.importlib, "import_module", _imp)
    assert tt.install_uvicorn_transport_scope() == 0
