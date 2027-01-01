from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.updates.models import MAX_CATALOG_ENTRIES, PolicyCatalog

DEVICE_CATALOG = {
    "schema": 1,
    "generated": "2026-09-25T20:00:00Z",
    "sequence": 7,
    "sources": [
        {
            "id": "cert-pl",
            "name": "CERT Polska warning list",
            "url": "https://hole.cert.pl/domains/v2/domains.txt",
            "format": "txt",
            "category": "security",
        }
    ],
    "policies": [
        {
            "id": "family-safe",
            "name": "Family safe",
            "category_rules": [{"category": "gambling", "action": "block"}],
            "category_sources": [
                {
                    "category": "adult",
                    "name": "UT1 adult",
                    "url": "https://a.example/adult.tar.gz",
                    "format": "ut1",
                },
                {
                    "category": "violence",
                    "name": "UT1 violence",
                    "url": "https://a.example/v.tar.gz",
                    "format": "ut1",
                },
                {
                    "category": "gambling",
                    "name": "MF illegal gambling register",
                    "url": "https://hazard.mf.gov.pl/api/Register",
                    "format": "mf_register",
                },
            ],
        }
    ],
}


def _with_future_entries() -> dict:
    doc = {
        k: (list(v) if isinstance(v, list) else v) for k, v in DEVICE_CATALOG.items()
    }
    doc["sources"].append(
        {
            "id": "future-feed",
            "name": "Future",
            "url": "https://f.example/l",
            "format": "brand_new",
        }
    )
    doc["policies"].append(
        {
            "id": "future-policy",
            "name": "Future",
            "category_rules": [{"category": "x", "action": "quarantine"}],
        }
    )
    return doc


def test_the_catalogue_the_device_rejected_now_parses():
    cat = PolicyCatalog.model_validate(DEVICE_CATALOG)
    assert cat.skipped_entries == 0
    assert cat.policies[0].category_sources[2].format == "mf_register"


def test_an_unreadable_entry_is_skipped_and_the_rest_kept():
    cat = PolicyCatalog.model_validate(_with_future_entries())
    assert [s.id for s in cat.sources] == ["cert-pl"]
    assert [p.id for p in cat.policies] == ["family-safe"]
    assert cat.skipped_entries == 2


def test_the_skip_count_survives_the_redis_cache_round_trip():
    cat = PolicyCatalog.model_validate(_with_future_entries())
    cached = PolicyCatalog.model_validate(cat.model_dump(mode="json", by_alias=True))
    assert cached.skipped_entries == 2
    assert [s.id for s in cached.sources] == ["cert-pl"]


def test_document_level_bounds_still_reject():
    too_many = dict(
        DEVICE_CATALOG,
        sources=[DEVICE_CATALOG["sources"][0]] * (MAX_CATALOG_ENTRIES + 1),
    )
    with pytest.raises(ValueError, match="more than"):
        PolicyCatalog.model_validate(too_many)
    dup = dict(DEVICE_CATALOG, sources=[DEVICE_CATALOG["sources"][0]] * 2)
    with pytest.raises(ValueError, match="unique"):
        PolicyCatalog.model_validate(dup)
    with pytest.raises(ValueError):
        PolicyCatalog.model_validate({"schema": 1})


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("error_name", "kind"),
    [("UpdateVerificationError", "unverified"), ("UpdateFetchError", "unreachable")],
)
async def test_refresh_failure_carries_a_kind(error_name, kind):
    from contextlib import asynccontextmanager

    from api.updates import manifest
    from api.updates import policy_catalog as pc

    error = getattr(manifest, error_name)(
        "policy catalogue at https://u/p.json ... long dump"
    )
    client = MagicMock(fetch_policy_catalog=AsyncMock(side_effect=error))

    @asynccontextmanager
    async def _client():
        yield client

    cfg = MagicMock(updates=MagicMock(POLICY_CATALOG_FILENAME="policies.json"))
    with patch.object(pc, "_client", _client), patch(
        "api.core.config.get_config", return_value=cfg
    ):
        with pytest.raises(pc.CatalogUnavailable) as caught:
            await pc.refresh_catalog(triggered_by="test")
    assert caught.value.kind == kind


@pytest.mark.asyncio
async def test_disabled_updates_are_their_own_kind():
    from api.updates import policy_catalog as pc

    cfg = MagicMock(ENABLED=False)
    with patch("api.core.config.get_config", return_value=MagicMock(updates=cfg)):
        with pytest.raises(pc.CatalogUnavailable) as caught:
            await pc.refresh_catalog(triggered_by="test")
    assert caught.value.kind == "disabled"


@pytest.mark.asyncio
async def test_refresh_route_answers_503_without_the_validation_dump():
    from fastapi import HTTPException

    from api.admin.routes import policy_catalog as route
    from api.updates import policy_catalog as pc

    dump = "verified but does not parse: 1 validation error for PolicyCatalog"
    with patch.object(
        pc,
        "refresh_catalog",
        AsyncMock(side_effect=pc.CatalogUnavailable(dump, kind="unverified")),
    ):
        with pytest.raises(HTTPException) as caught:
            await route.refresh_catalog(current_user=MagicMock(username="admin"))
    assert caught.value.status_code == 503
    detail = str(caught.value.detail)
    assert "verification" in detail and "validation error" not in detail


@pytest.mark.asyncio
async def test_catalog_view_reports_skips_and_refusal_codes(monkeypatch):
    from api.updates import policy_catalog as pc

    cat = PolicyCatalog.model_validate(_with_future_entries())
    store = {
        pc.CACHE_KEY: {
            "catalog": cat.model_dump(mode="json", by_alias=True),
            "fetched_at": "t",
        },
        pc.INSTALLED_KEY: {"cert-pl": {"kind": "source", "local_id": "src-1"}},
    }
    monkeypatch.setattr(
        pc, "db", MagicMock(get=AsyncMock(side_effect=lambda k: store.get(k)))
    )
    local = MagicMock(
        source_id="src-1",
        enabled=True,
        refresh_interval_minutes=1440,
        last_refresh=None,
        last_error="List shrank from 900 to 10 entries",
        last_error_code="shrink",
        domain_count=900,
        content_sha256=None,
        expected_sha256=None,
    )
    local.status.value = "error"
    with patch(
        "api.network.dns_filter.manager.dns_filter_manager",
        MagicMock(get_source=AsyncMock(return_value=local)),
    ), patch(
        "api.network.dns_filter.category_manager.category_manager",
        MagicMock(get_policy=AsyncMock(return_value=None)),
    ):
        view = await pc.catalog_view()
    assert view["skipped_entries"] == 2
    assert view["sources"][0]["local"]["last_error_code"] == "shrink"


class _PanelParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.stack: list[tuple[str, str, str]] = []
        self.refresh_parents: list[str] = []
        self.open_prose: list[int] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id") == "btn-refresh-catalog":
            self.refresh_parents = [cls for _t, cls, _i in self.stack]
        self.stack.append((tag, a.get("class") or "", a.get("id") or ""))

    def handle_endtag(self, tag):
        while self.stack:
            if self.stack.pop()[0] == tag:
                break

    def handle_data(self, data):
        inside_panel = any(i == "policy-catalog-panel" for _t, _c, i in self.stack)
        in_details = any(t == "details" for t, _c, _i in self.stack)
        if inside_panel and not in_details and self.stack and self.stack[-1][0] == "p":
            self.open_prose.append(len(data.strip()))


def test_catalogue_header_holds_the_refresh_button_and_prose_is_collapsed():
    html = Path("router/api/templates/dns_filter.html").read_text(encoding="utf-8")
    parser = _PanelParser()
    parser.feed(html)
    assert "section-actions" in parser.refresh_parents
    assert parser.open_prose and max(parser.open_prose) < 140
