from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.browser import block_stats as bs


class _FakeDB:
    def __init__(self):
        self.kv: dict = {}
        self.ttl: dict = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, expire=None):
        self.kv[key] = value
        self.ttl[key] = expire
        return True

    async def delete(self, key):
        return self.kv.pop(key, None) is not None


@pytest.fixture
def fake_db():
    db = _FakeDB()
    with patch.object(bs, "db", db):
        yield db


@pytest.mark.parametrize(
    ("item", "expected"),
    [
        (
            {"kind": "youtube_channel", "entry": "@bad", "n": 3},
            ("youtube_channel:@bad", 3),
        ),
        ({"kind": "keyword", "entry": "Horror"}, ("keyword:Horror", 1)),
        (
            {"kind": "social_handle", "entry": "x:a", "n": 99999},
            ("social_handle:x:a", 1000),
        ),
        ({"kind": "domain", "entry": "example.com"}, None),
        ({"kind": "keyword", "entry": "x" * 200}, None),
        ({"kind": "keyword", "entry": ""}, None),
        ({"kind": "keyword", "entry": "a", "n": 0}, None),
        ({"kind": "keyword", "entry": "a", "n": "lots"}, None),
        ("not a dict", None),
        ({"kind": "allow_only", "entry": "youtube", "n": 4}, ("allow_only:youtube", 4)),
        ({"kind": "allow_only", "entry": "@somechannel"}, None),
    ],
)
def test_report_items_are_checked(item, expected):
    assert bs.clean_item(item) == expected


@pytest.mark.asyncio
async def test_counts_add_up_per_day_and_expire(fake_db):
    await bs.record("kid", [("youtube_channel:@bad", 2), ("keyword:Horror", 1)])
    await bs.record("kid", [("youtube_channel:@bad", 3)])
    rows = await bs.summary("kid", 1)
    assert [(r["kind"], r["entry"], r["total"]) for r in rows] == [
        ("youtube_channel", "@bad", 5),
        ("keyword", "Horror", 1),
    ]
    (key,) = fake_db.kv
    assert key.startswith("browser:block_stats:kid:")
    assert fake_db.ttl[key] == bs.retention_days() * 86400


@pytest.mark.asyncio
async def test_counts_by_kind_reads_one_confirmed_batch_and_respects_retention(
    monkeypatch,
):
    read = AsyncMock(
        side_effect=[
            [
                {"keyword:configured-word": 2, "allow_only:youtube": 1},
                {"keyword:other": 3},
            ],
            [None],
            [{"keyword:corrupt": "4"}],
        ]
    )
    monkeypatch.setattr(bs, "db", SimpleNamespace(mget_confirmed_records=read))
    monkeypatch.setattr(bs, "retention_days", lambda: 2)

    assert await bs.counts_by_kind("kid", 7) == (2, {"keyword": 5, "allow_only": 1})
    read.assert_awaited_once_with(
        [bs._key("kid", bs._day(0)), bs._key("kid", bs._day(1))]
    )
    assert await bs.counts_by_kind("kid", 1) == (1, {})
    with pytest.raises(ValueError, match="Invalid browser block count"):
        await bs.counts_by_kind("kid", 1)


@pytest.mark.asyncio
async def test_a_document_stops_growing_at_its_cap(fake_db):
    with patch.object(bs, "_MAX_ENTRIES", 2):
        kept = await bs.record(
            "kid", [("keyword:a", 1), ("keyword:b", 1), ("keyword:c", 1)]
        )
        assert kept == 2
        assert await bs.record("kid", [("keyword:a", 1)]) == 1


@pytest.mark.asyncio
async def test_erase_drops_every_day(fake_db):
    await bs.record("kid", [("keyword:a", 1)])
    await bs.erase("kid")
    assert fake_db.kv == {}


def test_the_key_prefix_is_encrypted_at_rest():
    from api.core.db_utils.constants import SENSITIVE_KEY_PREFIXES

    assert "browser:block_stats:" in SENSITIVE_KEY_PREFIXES


def test_only_entries_on_the_persons_lists_are_kept():
    listed = {
        bs.entry_key("keyword", "Kowałski"),
        bs.entry_key("youtube_channel", "@Bad"),
        bs.entry_key("youtube_video", "dQw4w9WgXcQ"),
        bs.entry_key("social_handle", "tiktok:someone"),
    }
    items = [
        ("keyword:KOWALSKI", 1),
        ("keyword:how to bypass parental control", 1),
        ("youtube_channel:@bad", 2),
        ("youtube_video:dQw4w9WgXcQ", 1),
        ("youtube_video:dqw4w9wgxcq", 1),
        ("social_handle:TikTok:Someone", 1),
        ("url_pattern:example.com/secret-page", 1),
        ("allow_only:youtube", 3),
    ]
    assert bs.only_listed(items, listed) == [
        ("keyword:KOWALSKI", 1),
        ("youtube_channel:@bad", 2),
        ("youtube_video:dQw4w9WgXcQ", 1),
        ("social_handle:TikTok:Someone", 1),
        ("allow_only:youtube", 3),
    ]
