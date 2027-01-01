from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

import pytest

from api.network.printing import job_retention


class _FakeRedis:

    def __init__(self, hashes: dict[str, dict[str, str]]):
        self._hashes = hashes
        self._set = set(hashes.keys())
        self.body_reads = 0

    async def smembers(self, _key):
        return set(self._set)

    async def hgetall(self, key):
        job_id = key.rsplit(":", 1)[-1]
        return dict(self._hashes.get(job_id, {}))

    async def delete(self, key):
        self._hashes.pop(key.rsplit(":", 1)[-1], None)

    async def srem(self, _key, job_id):
        self._set.discard(job_id)


def _iso(delta_hours: int) -> str:
    return (datetime.now(UTC) + timedelta(hours=delta_hours)).isoformat()


@pytest.mark.asyncio
async def test_expired_job_is_purged(tmp_path):
    body = tmp_path / "job-old.bin"
    body.write_text("ciphertext")
    fake = _FakeRedis(
        {
            "job-old": {
                "ttl_expires_at": _iso(-1),
                "encrypted_path": str(body),
                "owner_mac": "aa:bb:cc:dd:ee:01",
            }
        }
    )
    with patch.object(job_retention.audit_logger, "log_event", AsyncMock()):
        purged, errors = await job_retention.sweep_expired(redis_client=fake)
    assert purged == 1
    assert errors == 0
    assert not body.exists()
    assert "job-old" not in fake._set


@pytest.mark.asyncio
async def test_unexpired_job_kept(tmp_path):
    body = tmp_path / "job-fresh.bin"
    body.write_text("ciphertext")
    fake = _FakeRedis(
        {
            "job-fresh": {
                "ttl_expires_at": _iso(48),
                "encrypted_path": str(body),
            }
        }
    )
    with patch.object(job_retention.audit_logger, "log_event", AsyncMock()):
        purged, errors = await job_retention.sweep_expired(redis_client=fake)
    assert purged == 0
    assert body.exists()
    assert "job-fresh" in fake._set


@pytest.mark.asyncio
async def test_corrupt_ttl_is_purged(tmp_path):
    body = tmp_path / "job-bad.bin"
    body.write_text("ciphertext")
    fake = _FakeRedis(
        {
            "job-bad": {
                "ttl_expires_at": "not-a-timestamp",
                "encrypted_path": str(body),
            }
        }
    )
    with patch.object(job_retention.audit_logger, "log_event", AsyncMock()):
        purged, errors = await job_retention.sweep_expired(redis_client=fake)
    assert purged == 1
    assert not body.exists()


@pytest.mark.asyncio
async def test_stale_set_entry_without_hash_cleaned():
    fake = _FakeRedis({"ghost": {}})
    with patch.object(job_retention.audit_logger, "log_event", AsyncMock()):
        purged, errors = await job_retention.sweep_expired(redis_client=fake)
    assert purged == 0
    assert "ghost" not in fake._set
