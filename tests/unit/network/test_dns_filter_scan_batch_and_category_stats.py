from __future__ import annotations

from unittest.mock import AsyncMock

import pytest
from pydantic import BaseModel


class _Row(BaseModel):
    id: str
    name: str = ""


class _BatchDB:

    def __init__(self, pages, values):
        self._pages = list(pages)
        self.mget = AsyncMock(return_value=values)
        self.get = AsyncMock(
            side_effect=AssertionError(
                "scan_and_load must batch via db.mget, not per-key db.get"
            )
        )

    async def scan(self, cursor=0, match="", count=100):
        return self._pages.pop(0)


@pytest.mark.asyncio
async def test_scan_and_load_batches_with_mget():
    from api.core import database
    from api.network.dns_filter._storage import scan_and_load

    keys = ["dns:x:1", "dns:x:2", "dns:x:3"]
    values = [{"id": "1", "name": "a"}, {"id": "2"}, None]
    fake = _BatchDB(pages=[(0, keys)], values=values)

    prev = database._db_instance  # type: ignore[attr-defined]
    database.set_db(fake)
    try:
        result = await scan_and_load("dns:x:*", _Row)
    finally:
        database.set_db(prev)

    fake.mget.assert_awaited_once_with(keys)
    fake.get.assert_not_called()
    assert [r.id for r in result] == ["1", "2"]


def _source(category, *, enabled=True, domain_count=0):
    from api.network.dns_filter.models import CategorySource

    return CategorySource(
        category=category,
        name=f"src-{category.value}-{domain_count}",
        source_url="https://example.test/list.txt",
        enabled=enabled,
        domain_count=domain_count,
    )


@pytest.mark.asyncio
async def test_get_category_statistics_uses_stored_counts_no_union(monkeypatch):
    from api.network.dns_filter.category_manager import CategoryManager
    from api.network.dns_filter.models import DomainCategory

    mgr = CategoryManager()

    sources = [
        _source(DomainCategory.MALWARE, enabled=True, domain_count=10),
        _source(DomainCategory.MALWARE, enabled=True, domain_count=5),
        _source(DomainCategory.MALWARE, enabled=False, domain_count=100),
        _source(DomainCategory.ADULT, enabled=True, domain_count=7),
    ]

    list_sources = AsyncMock(return_value=sources)
    get_domains = AsyncMock(
        side_effect=AssertionError(
            "get_category_statistics must not union domains via get_category_domains()"
        )
    )
    monkeypatch.setattr(mgr, "list_category_sources", list_sources)
    monkeypatch.setattr(mgr, "get_category_domains", get_domains)

    stats = await mgr.get_category_statistics()

    list_sources.assert_awaited_once_with()
    get_domains.assert_not_called()

    by_cat = {c.category: c for c in stats.categories}

    malware = by_cat[DomainCategory.MALWARE]
    assert malware.domain_count == 15
    assert malware.source_count == 3
    assert malware.enabled_sources == 2

    adult = by_cat[DomainCategory.ADULT]
    assert adult.domain_count == 7

    assert stats.total_domains == 22
    assert stats.total_sources == 4
