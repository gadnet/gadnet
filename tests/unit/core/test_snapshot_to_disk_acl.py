from __future__ import annotations

import re
from pathlib import Path

import pytest
from redis.exceptions import NoPermissionError

from api.core.database import UnifiedDatabase

_REPO_ROOT = Path(__file__).resolve().parents[3]


class _AclClient:

    def __init__(self) -> None:
        self.save_time = 1_789_600_000
        self.bgsave_calls = 0
        self._in_progress = False

    async def lastsave(self):
        raise NoPermissionError(
            "User gadnet-app has no permissions to run the 'lastsave' command"
        )

    async def bgsave(self):
        self.bgsave_calls += 1
        self._in_progress = True

    async def info(self, section: str):
        assert section == "persistence"
        if self._in_progress:
            self._in_progress = False
            return {
                "rdb_last_save_time": self.save_time,
                "rdb_bgsave_in_progress": 1,
                "rdb_last_bgsave_status": "ok",
            }
        if self.bgsave_calls:
            return {
                "rdb_last_save_time": self.save_time + 1,
                "rdb_bgsave_in_progress": 0,
                "rdb_last_bgsave_status": "ok",
            }
        return {
            "rdb_last_save_time": self.save_time,
            "rdb_bgsave_in_progress": 0,
            "rdb_last_bgsave_status": "ok",
        }


class _Backend:
    def __init__(self, client) -> None:
        self.client = client


def _manager_with(client) -> UnifiedDatabase:
    mgr = UnifiedDatabase.__new__(UnifiedDatabase)
    mgr.redis_backend = _Backend(client)
    return mgr


@pytest.mark.asyncio
async def test_snapshot_succeeds_without_lastsave():
    client = _AclClient()
    assert await _manager_with(client).snapshot_to_disk() is True
    assert client.bgsave_calls == 1


@pytest.mark.asyncio
async def test_same_second_save_falls_back_to_bgsave_status():

    class _SameSecond(_AclClient):
        async def info(self, section: str):
            assert section == "persistence"
            return {
                "rdb_last_save_time": self.save_time,
                "rdb_bgsave_in_progress": 0,
                "rdb_last_bgsave_status": "ok",
            }

    assert await _manager_with(_SameSecond()).snapshot_to_disk() is True


@pytest.mark.asyncio
async def test_bgsave_denied_reports_false_not_raise():
    class _Denied(_AclClient):
        async def bgsave(self):
            raise NoPermissionError(
                "User gadnet-app has no permissions to run the 'bgsave' command"
            )

    assert await _manager_with(_Denied()).snapshot_to_disk() is False


def test_first_boot_acl_grants_bgsave_to_the_app_user():
    redis_sh = (
        _REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "apps" / "redis.sh"
    ).read_text(encoding="utf-8")
    acl = next(
        line for line in redis_sh.splitlines() if line.startswith("user gadnet-app ")
    )
    assert re.search(r"\s\+bgsave(\s|$)", acl), acl
    assert "+lastsave" not in acl, "LASTSAVE is @admin and must stay denied"
