from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


@pytest.fixture(autouse=True)
def _reset_telemetry_cache():
    from api.infrastructure.middleware import tls_handshake_telemetry as mod

    mod._TLS_TELEMETRY_CACHE.clear()
    yield
    mod._TLS_TELEMETRY_CACHE.clear()


def test_record_emission_first_time_returns_true():
    from api.infrastructure.middleware.tls_handshake_telemetry import _record_emission

    assert _record_emission(("10.0.0.1", "deadbeef")) is True


def test_record_emission_duplicate_returns_false():
    from api.infrastructure.middleware.tls_handshake_telemetry import _record_emission

    key = ("10.0.0.1", "deadbeef")
    assert _record_emission(key) is True
    assert _record_emission(key) is False
    assert _record_emission(key) is False


def test_record_emission_bounded_at_max():
    from api.infrastructure.middleware import tls_handshake_telemetry as mod

    cap = mod._TLS_TELEMETRY_CACHE_MAX
    for i in range(cap + 5):
        mod._record_emission((f"10.0.0.{i % 256}", f"sess{i:08x}"))

    assert len(mod._TLS_TELEMETRY_CACHE) == cap
    surviving_keys = list(mod._TLS_TELEMETRY_CACHE.keys())
    assert (f"10.0.0.{0 % 256}", "sess00000000") not in surviving_keys
    assert (f"10.0.0.{5 % 256}", "sess00000005") in surviving_keys


def test_extract_ssl_facts_returns_none_on_plain_http():
    from api.infrastructure.middleware.tls_handshake_telemetry import (
        _extract_ssl_facts,
    )

    request = MagicMock()
    request.scope = {"transport": None}
    assert _extract_ssl_facts(request) is None

    request.scope = {}
    assert _extract_ssl_facts(request) is None


def test_extract_ssl_facts_returns_none_when_ssl_object_missing():
    from api.infrastructure.middleware.tls_handshake_telemetry import (
        _extract_ssl_facts,
    )

    transport = MagicMock()
    transport.get_extra_info = MagicMock(return_value=None)
    request = MagicMock()
    request.scope = {"transport": transport}

    assert _extract_ssl_facts(request) is None


def test_extract_ssl_facts_handles_missing_group_method():
    from api.infrastructure.middleware.tls_handshake_telemetry import (
        _extract_ssl_facts,
    )

    ssl_object = MagicMock(spec=["cipher", "session"])
    ssl_object.cipher = MagicMock(
        return_value=("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    )
    ssl_object.session = MagicMock()
    ssl_object.session.id = b"\xde\xad\xbe\xef"

    transport = MagicMock()
    transport.get_extra_info = MagicMock(return_value=ssl_object)

    request = MagicMock()
    request.scope = {"transport": transport}

    facts = _extract_ssl_facts(request)
    assert facts is not None
    assert facts["group"] is None
    assert facts["cipher"] == "TLS_AES_256_GCM_SHA384"
    assert facts["tls_version"] == "TLSv1.3"
    assert facts["session_id"] == "deadbeef"


def test_emit_event_marks_hybrid_pqc_true_for_x25519mlkem768():
    from api.infrastructure.middleware import tls_handshake_telemetry as mod

    facts = {
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "group": "X25519MLKEM768",
        "session_id": "abc",
    }
    mock_logger = MagicMock()
    mock_logger.log_security_event = AsyncMock()

    with patch.object(mod, "__name__", mod.__name__):
        with patch(
            "api.infrastructure.logging.audit_logger.audit_logger",
            mock_logger,
        ):
            asyncio.run(mod._emit_handshake_event("10.0.0.1", facts))

    mock_logger.log_security_event.assert_awaited_once()
    call_kwargs = mock_logger.log_security_event.await_args.kwargs
    assert call_kwargs["event_type"] == "tls_handshake"
    assert call_kwargs["ip_address"] == "10.0.0.1"
    assert call_kwargs["details"]["group"] == "X25519MLKEM768"
    assert call_kwargs["details"]["hybrid_pqc"] is True


def test_emit_event_marks_hybrid_pqc_true_for_secp256r1mlkem768():
    from api.infrastructure.middleware import tls_handshake_telemetry as mod

    facts = {
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "group": "SecP256r1MLKEM768",
        "session_id": "abc",
    }
    mock_logger = MagicMock()
    mock_logger.log_security_event = AsyncMock()

    with patch(
        "api.infrastructure.logging.audit_logger.audit_logger",
        mock_logger,
    ):
        asyncio.run(mod._emit_handshake_event("10.0.0.1", facts))

    call_kwargs = mock_logger.log_security_event.await_args.kwargs
    assert call_kwargs["details"]["group"] == "SecP256r1MLKEM768"
    assert call_kwargs["details"]["hybrid_pqc"] is True


def test_emit_event_marks_hybrid_pqc_false_for_classical_group():
    from api.infrastructure.middleware import tls_handshake_telemetry as mod

    facts = {
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "group": "X25519",
        "session_id": "abc",
    }
    mock_logger = MagicMock()
    mock_logger.log_security_event = AsyncMock()

    with patch(
        "api.infrastructure.logging.audit_logger.audit_logger",
        mock_logger,
    ):
        asyncio.run(mod._emit_handshake_event("10.0.0.1", facts))

    call_kwargs = mock_logger.log_security_event.await_args.kwargs
    assert call_kwargs["details"]["group"] == "X25519"
    assert call_kwargs["details"]["hybrid_pqc"] is False


def test_emit_event_handles_unknown_group_as_false():
    from api.infrastructure.middleware import tls_handshake_telemetry as mod

    facts = {
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "group": None,
        "session_id": "abc",
    }
    mock_logger = MagicMock()
    mock_logger.log_security_event = AsyncMock()

    with patch(
        "api.infrastructure.logging.audit_logger.audit_logger",
        mock_logger,
    ):
        asyncio.run(mod._emit_handshake_event("10.0.0.1", facts))

    call_kwargs = mock_logger.log_security_event.await_args.kwargs
    assert call_kwargs["details"]["group"] == "unknown"
    assert call_kwargs["details"]["hybrid_pqc"] is False


def test_emit_event_records_pq_leaf_served_true_when_pq_context_in_use():
    from api.infrastructure.middleware import tls_handshake_telemetry as mod

    facts = {
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "group": "X25519MLKEM768",
        "session_id": "abc",
        "pq_leaf_served": True,
    }
    mock_logger = MagicMock()
    mock_logger.log_security_event = AsyncMock()

    with patch(
        "api.infrastructure.logging.audit_logger.audit_logger",
        mock_logger,
    ):
        asyncio.run(mod._emit_handshake_event("10.0.0.1", facts))

    call_kwargs = mock_logger.log_security_event.await_args.kwargs
    assert call_kwargs["details"]["pq_leaf_served"] is True


def test_emit_event_records_pq_leaf_served_false_by_default():
    from api.infrastructure.middleware import tls_handshake_telemetry as mod

    facts = {
        "tls_version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "group": "X25519",
        "session_id": "abc",
    }
    mock_logger = MagicMock()
    mock_logger.log_security_event = AsyncMock()

    with patch(
        "api.infrastructure.logging.audit_logger.audit_logger",
        mock_logger,
    ):
        asyncio.run(mod._emit_handshake_event("10.0.0.1", facts))

    call_kwargs = mock_logger.log_security_event.await_args.kwargs
    assert call_kwargs["details"]["pq_leaf_served"] is False


def test_extract_ssl_facts_marks_pq_leaf_served_when_context_matches():
    import ssl

    from api.certificates import ssl_manager
    from api.infrastructure.middleware.tls_handshake_telemetry import (
        _extract_ssl_facts,
    )

    fake_pq_ctx = ssl.create_default_context()
    original = ssl_manager._PQ_SSL_CONTEXT
    ssl_manager._PQ_SSL_CONTEXT = fake_pq_ctx
    try:
        ssl_object = MagicMock(spec=["cipher", "session", "group", "context"])
        ssl_object.cipher = MagicMock(
            return_value=("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        )
        ssl_object.group = MagicMock(return_value="X25519MLKEM768")
        ssl_object.session = MagicMock()
        ssl_object.session.id = b"\xab\xcd"
        ssl_object.context = fake_pq_ctx

        transport = MagicMock()
        transport.get_extra_info = MagicMock(return_value=ssl_object)
        request = MagicMock()
        request.scope = {"transport": transport}

        facts = _extract_ssl_facts(request)
        assert facts is not None
        assert facts["pq_leaf_served"] is True
    finally:
        ssl_manager._PQ_SSL_CONTEXT = original


def test_extract_ssl_facts_pq_leaf_served_false_when_classical_context() -> None:
    import ssl

    from api.certificates import ssl_manager
    from api.infrastructure.middleware.tls_handshake_telemetry import (
        _extract_ssl_facts,
    )

    fake_pq_ctx = ssl.create_default_context()
    classical_ctx = ssl.create_default_context()
    original = ssl_manager._PQ_SSL_CONTEXT
    ssl_manager._PQ_SSL_CONTEXT = fake_pq_ctx
    try:
        ssl_object = MagicMock(spec=["cipher", "session", "group", "context"])
        ssl_object.cipher = MagicMock(
            return_value=("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        )
        ssl_object.group = MagicMock(return_value="X25519")
        ssl_object.session = MagicMock()
        ssl_object.session.id = b"\xab\xcd"
        ssl_object.context = classical_ctx

        transport = MagicMock()
        transport.get_extra_info = MagicMock(return_value=ssl_object)
        request = MagicMock()
        request.scope = {"transport": transport}

        facts = _extract_ssl_facts(request)
        assert facts is not None
        assert facts["pq_leaf_served"] is False
    finally:
        ssl_manager._PQ_SSL_CONTEXT = original
