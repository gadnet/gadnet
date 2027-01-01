from __future__ import annotations

from datetime import UTC, datetime

import pytest

from api.infrastructure.persistence.retention_manager import DataRetentionManager


@pytest.mark.asyncio
@pytest.mark.parametrize("payload", [b"raw-asset-bytes", "a-plain-string", 12345])
async def test_is_expired_returns_false_for_non_dict(payload):
    mgr = DataRetentionManager()
    cutoff = datetime.now(UTC)
    assert await mgr._is_expired(payload, cutoff) is False
