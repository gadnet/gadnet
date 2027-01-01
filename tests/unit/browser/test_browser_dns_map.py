from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import patch

import pytest

from api.browser import store

NOW = datetime(2026, 9, 28, 12, 0, tzinfo=UTC)


class _DB:
    def __init__(self) -> None:
        self.kv: dict[str, Any] = {}
        self.batch_sizes: list[int] = []
        self.scan_calls: list[tuple[str, int]] = []

    def add(self, sid, user, seconds_ago, ip="192.168.1.30", revoked=False):
        uuid = f"uuid-{user}"
        self.kv[f"username_index:{user}"] = uuid
        self.kv[f"users:{uuid}"] = {"uuid": uuid, "is_active": True}
        self.kv[f"browser:session:{sid}"] = {
            "session_id": sid,
            "username": user,
            "user_uuid": uuid,
            "revoked": revoked,
        }
        if seconds_ago is not None:
            self.kv[f"browser:session_seen:{sid}"] = {
                "at": (NOW - timedelta(seconds=seconds_ago)).isoformat(),
                "ip": ip,
            }

    async def keys(self, pattern):
        prefix = pattern.rstrip("*")
        return [k for k in self.kv if k.startswith(prefix)]

    async def read_confirmed_keys(self, pattern, count):
        self.scan_calls.append((pattern, count))
        return await self.keys(pattern)

    async def get(self, key):
        return self.kv.get(key)

    async def mget(self, keys):
        self.batch_sizes.append(len(keys))
        return [await self.get(key) for key in keys]

    async def mget_confirmed_records(self, keys):
        return await self.mget(keys)

    async def smembers_confirmed(self, key, *, primary_only=False):
        assert primary_only
        return self.kv[key]


def test_indexed_browser_contacts_excludes_revoked_and_reused_account_records():
    db = _DB()
    db.add("fresh", "kid", 15)
    db.add("stale", "kid", 300)
    db.add("silent", "kid", None)
    db.add("future", "kid", -15)
    db.add("marker", "kid", 10)
    db.kv["browser:session_revoked:marker"] = {"revoked": True}
    db.add("revoked", "kid", 10, revoked=True)
    db.add("someone-else", "parent", 10)
    db.add("reused", "kid", 10)
    db.kv["browser:session:reused"]["user_uuid"] = "previous-user"
    key = "browser:sessions_by_user:kid"
    db.kv[key] = {
        "fresh",
        "stale",
        "silent",
        "future",
        "marker",
        "revoked",
        "someone-else",
        "reused",
        "missing",
    }
    original = db.kv[key].copy()
    with patch.object(store, "db", db), patch.object(store, "_now", return_value=NOW):
        contacts = asyncio.run(store.indexed_browser_contacts("kid", "uuid-kid"))
    assert len(contacts) == 4 and contacts.count(None) == 2
    assert set(contacts) == {
        NOW - timedelta(seconds=15),
        NOW - timedelta(seconds=300),
        None,
    }
    assert db.kv[key] == original
    assert db.batch_sizes == [len(original) * 3]


def _live(db, *, require_complete=False) -> list[tuple[str, str]]:
    with (
        patch.object(store, "db", db),
        patch.object(store, "browser_address_max_age_seconds", return_value=180),
    ):
        return asyncio.run(
            store.live_browser_addresses(NOW, require_complete=require_complete)
        )


@pytest.mark.parametrize("require_complete", [False, True])
def test_only_fresh_unrevoked_single_hosts_are_mapped(require_complete):
    db = _DB()
    db.add("fresh", "kid", 30)
    db.add("stale", "kid", 600, ip="192.168.1.31")
    db.add("gone", "kid", 10, ip="192.168.1.32", revoked=True)
    db.add("silent", "kid", None)
    db.add("net", "kid", 10, ip="192.168.1.0/24")
    db.add("blocked", "kid", 10, ip="192.168.1.33")
    db.kv["browser:session_revoked:blocked"] = {"revoked": True}
    db.add("disabled", "mum", 10, ip="192.168.1.34")
    db.kv["users:uuid-mum"]["is_active"] = False
    db.add("previous-owner", "reused", 10, ip="192.168.1.35")
    db.kv["username_index:reused"] = "uuid-new-owner"
    db.add("invalid-observation", "kid", 10, ip={"bad": True})
    db.add("mapped-address", "kid", 10, ip="::ffff:192.168.1.30")
    assert _live(db, require_complete=require_complete) == [("kid", "192.168.1.30")]


@pytest.mark.parametrize("require_complete", [False, True])
def test_browser_address_reads_are_bounded_by_batch_size(require_complete):
    db = _DB()
    for i in range(130):
        db.add(f"session-{i}", "kid", 30)
    assert _live(db, require_complete=require_complete) == [("kid", "192.168.1.30")]
    assert db.scan_calls == ([("browser:session:*", 1024)] if require_complete else [])
    assert db.batch_sizes == [192, 2, 192, 2, 6, 2]


def test_category_manager_adds_them_to_the_person():
    from api.network.dns_filter.category_manager import CategoryManager

    user_ips: dict[str, list[str]] = {"kid": ["192.168.1.5"]}

    async def fake():
        return [("kid", "192.168.1.30"), ("mum", "192.168.1.40")]

    with patch("api.browser.store.live_browser_addresses", fake):
        asyncio.run(CategoryManager._add_browser_session_ips(user_ips))
    assert user_ips == {
        "kid": ["192.168.1.5", "192.168.1.30"],
        "mum": ["192.168.1.40"],
    }
