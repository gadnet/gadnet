from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING
from unittest.mock import AsyncMock, MagicMock

import pytest

from api.core.database import RedisBackend

_SHA3_256_HEX = "7f567ff9afb9f4d3d12f896ae9c54bcf0658b7179c6328f6cf9809e6c1ab66ac"


def _patched_backend(redis_value: bytes | str) -> RedisBackend:
    backend = RedisBackend()
    backend._initialized = True

    client = MagicMock()
    client.get = AsyncMock(return_value=redis_value)
    backend.client = client

    async def _noop_connect() -> None:
        return None

    backend._connect = _noop_connect  # type: ignore[method-assign]
    return backend


def test_audit_chain_head_returns_raw_hex_without_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    backend = _patched_backend(_SHA3_256_HEX.encode())

    with caplog.at_level(logging.WARNING, logger="api.core.database"):
        result = asyncio.run(backend.get("audit_chain:head"))

    assert result == _SHA3_256_HEX, (
        "audit_chain:head must round-trip as the raw hex string the "
        "audit_logger.py:759 reader expects"
    )
    json_warnings = [r for r in caplog.records if "JSON decode error" in r.getMessage()]
    assert not json_warnings, (
        f"audit_chain:head must skip the JSON decode path; got warnings: "
        f"{[r.getMessage() for r in json_warnings]}"
    )


def test_audit_chain_head_letter_prefix_also_silent(
    caplog: pytest.LogCaptureFixture,
) -> None:
    backend = _patched_backend(
        b"ade10e3b54cbe40f4ba1a432b6e1367f2a12c8696339d68bd7" + b"0" * 14
    )

    with caplog.at_level(logging.WARNING, logger="api.core.database"):
        result = asyncio.run(backend.get("audit_chain:head"))

    assert isinstance(result, str)
    assert not [r for r in caplog.records if "JSON decode error" in r.getMessage()]


def test_audit_chain_initialized_at_iso_timestamp_passthrough(
    caplog: pytest.LogCaptureFixture,
) -> None:
    iso = "2026-05-17T08:53:13.301717+00:00"
    backend = _patched_backend(iso.encode())

    with caplog.at_level(logging.WARNING, logger="api.core.database"):
        result = asyncio.run(backend.get("audit_chain:head_initialized_at"))

    assert result == iso
    assert not [r for r in caplog.records if "JSON decode error" in r.getMessage()]


def test_audit_chain_str_value_also_passthrough(
    caplog: pytest.LogCaptureFixture,
) -> None:
    backend = _patched_backend(_SHA3_256_HEX)

    with caplog.at_level(logging.WARNING, logger="api.core.database"):
        result = asyncio.run(backend.get("audit_chain:head"))

    assert result == _SHA3_256_HEX
    assert not [r for r in caplog.records if "JSON decode error" in r.getMessage()]


_SHA256_ZONE_HEX = "2d3020ece0ddafb49e9a21c69dc8ca7fca1c164df42b889cbd1234567890abcd"


def test_reconciler_zone_hash_returns_raw_hex_without_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    backend = _patched_backend(_SHA256_ZONE_HEX.encode())

    with caplog.at_level(logging.WARNING, logger="api.core.database"):
        result = asyncio.run(backend.get("reconciler:zone_hash:admin"))

    assert result == _SHA256_ZONE_HEX
    json_warnings = [r for r in caplog.records if "JSON decode error" in r.getMessage()]
    assert not json_warnings, (
        f"reconciler:zone_hash:* must skip the JSON decode path; "
        f"got warnings: {[r.getMessage() for r in json_warnings]}"
    )


def test_reconciler_zone_hash_str_value_also_passthrough(
    caplog: pytest.LogCaptureFixture,
) -> None:
    backend = _patched_backend(_SHA256_ZONE_HEX)

    with caplog.at_level(logging.WARNING, logger="api.core.database"):
        result = asyncio.run(backend.get("reconciler:zone_hash:guest"))

    assert result == _SHA256_ZONE_HEX
    assert not [r for r in caplog.records if "JSON decode error" in r.getMessage()]


@pytest.mark.parametrize(
    "value",
    ["up", "closed", "ok", "2026-10-14T01:10:13+00:00|no_rollback_material", "true"],
)
def test_alert_watch_seen_values_come_back_verbatim(
    caplog: pytest.LogCaptureFixture, value: str
) -> None:
    backend = _patched_backend(value.encode())

    with caplog.at_level(logging.WARNING, logger="api.core.database"):
        result = asyncio.run(backend.get("alert_watch:seen:guard_down:redis"))

    assert result == value
    assert not [r for r in caplog.records if "JSON decode error" in r.getMessage()]


def test_dpop_nonce_is_not_logged(caplog: pytest.LogCaptureFixture) -> None:
    nonce = "BoDhiMaYNJHtEHQLGVsohUINc3MRf9_L"
    backend = _patched_backend(nonce.encode())

    with caplog.at_level(logging.DEBUG, logger="api.core.database"):
        result = asyncio.run(backend.get("browser:dpop_nonce:C6D_abc"))

    assert result == nonce
    assert nonce not in caplog.text
