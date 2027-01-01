import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.updates.models import CatalogPolicy, CatalogSource, PolicyCatalog

SHA = "a" * 64

CATALOG = {
    "schema": 1,
    "generated": "2026-09-15T10:00:00Z",
    "sources": [
        {
            "id": "oisd-small",
            "name": "OISD small",
            "url": "https://small.oisd.nl/domainswild",
            "format": "txt",
            "category": "advertising",
            "sha256": SHA,
            "recommended": True,
        }
    ],
    "policies": [
        {
            "id": "family-safe",
            "name": "Family safe",
            "category_rules": [
                {"category": "adult", "action": "block"},
                {"category": "not-a-category", "action": "block"},
            ],
            "custom_blacklist": ["bad.example"],
        }
    ],
}


def test_catalog_parses_and_enforces_https_and_ids():
    cat = PolicyCatalog.model_validate(CATALOG)
    assert cat.sources[0].sha256 == SHA and cat.sources[0].recommended
    assert cat.policies[0].category_rules[1].category == "not-a-category"

    with pytest.raises(ValueError, match="https"):
        CatalogSource(id="x1", name="X", url="http://insecure.example/list")
    with pytest.raises(ValueError):
        CatalogSource(id="Bad Id", name="X", url="https://a.example/l")
    dup = dict(CATALOG, sources=[CATALOG["sources"][0], CATALOG["sources"][0]])
    with pytest.raises(ValueError, match="unique"):
        PolicyCatalog.model_validate(dup)


@pytest.mark.asyncio
async def test_fetch_policy_catalog_verifies_before_parsing():
    from api.updates.manifest import UpdateClient, UpdateVerificationError

    client = UpdateClient.__new__(UpdateClient)
    client._manifest_url = "https://updates.example/v1/manifest.json"
    payload = json.dumps(CATALOG).encode()
    fetched = MagicMock(payload=payload, url="u")
    fetch = AsyncMock(return_value=fetched)
    with patch.object(client, "_fetch_signed", fetch), patch.object(
        client, "_verify", AsyncMock()
    ) as verify:
        cat = await client.fetch_policy_catalog("policies.json")
    assert cat.sources[0].id == "oisd-small"
    verify.assert_awaited_once()
    fetch.assert_awaited_once()
    assert fetch.await_args.args[0].endswith("/v1/policies.json")

    bad = MagicMock(payload=b'{"schema": 1}', url="u")
    with patch.object(
        client, "_fetch_signed", AsyncMock(return_value=bad)
    ), patch.object(client, "_verify", AsyncMock()), pytest.raises(
        UpdateVerificationError
    ):
        await client.fetch_policy_catalog("policies.json")


@pytest.mark.asyncio
async def test_install_source_creates_a_pinned_source_and_remembers_it(monkeypatch):
    from api.updates import policy_catalog as pc

    store: dict = {}
    fake_db = MagicMock()
    fake_db.get = AsyncMock(side_effect=lambda k: store.get(k))
    fake_db.set = AsyncMock(side_effect=lambda k, v, **_: store.__setitem__(k, v))
    monkeypatch.setattr(pc, "db", fake_db)

    created = {}

    async def _create_source(request):
        created["request"] = request
        return MagicMock(source_id="src-1")

    fake_mgr = MagicMock(create_source=AsyncMock(side_effect=_create_source))
    fake_mgr.get_source = AsyncMock(return_value=MagicMock())
    with patch("api.network.dns_filter.manager.dns_filter_manager", fake_mgr):
        entry = CatalogSource(**CATALOG["sources"][0])
        local = await pc.install_source(entry, installed_by="admin")
        again = await pc.install_source(entry, installed_by="admin")

    assert local == "src-1" and again == "src-1"
    req = created["request"]
    assert req.expected_sha256 == SHA and req.catalog_id == "oisd-small"
    assert req.url == "https://small.oisd.nl/domainswild" and req.enabled
    assert (await pc.installed_map())["oisd-small"] == {
        "kind": "source",
        "local_id": "src-1",
    }
    fake_mgr.create_source.assert_awaited_once()


@pytest.mark.asyncio
async def test_install_policy_skips_unknown_categories(monkeypatch):
    from api.updates import policy_catalog as pc

    store: dict = {}
    fake_db = MagicMock()
    fake_db.get = AsyncMock(side_effect=lambda k: store.get(k))
    fake_db.set = AsyncMock(side_effect=lambda k, v, **_: store.__setitem__(k, v))
    monkeypatch.setattr(pc, "db", fake_db)

    created = {}

    async def _create_policy(request, created_by=None):
        created["request"] = request
        return MagicMock(policy_id="pol-1")

    fake_cm = MagicMock(create_policy=AsyncMock(side_effect=_create_policy))
    with patch("api.network.dns_filter.category_manager.category_manager", fake_cm):
        local = await pc.install_policy(
            CatalogPolicy(**CATALOG["policies"][0]), installed_by="admin"
        )
    assert local == "pol-1"
    req = created["request"]
    assert [r.category.value for r in req.category_rules] == ["adult"]
    assert req.custom_blacklist == ["bad.example"] and req.is_template is False


@pytest.mark.asyncio
async def test_catalog_view_marks_installed(monkeypatch):
    from api.updates import policy_catalog as pc

    store = {
        pc.CACHE_KEY: {
            "catalog": CATALOG,
            "fetched_at": "t",
            "verified_by": "sha256:k",
        },
        pc.INSTALLED_KEY: {"oisd-small": {"kind": "source", "local_id": "src-1"}},
    }
    fake_db = MagicMock(get=AsyncMock(side_effect=lambda k: store.get(k)))
    monkeypatch.setattr(pc, "db", fake_db)

    local = MagicMock(
        source_id="src-1",
        enabled=True,
        refresh_interval_minutes=1440,
        last_refresh=None,
        last_error=None,
        domain_count=0,
        content_sha256=None,
        expected_sha256=SHA,
    )
    local.status.value = "active"
    fake_mgr = MagicMock(get_source=AsyncMock(return_value=local))
    fake_cm = MagicMock(get_policy=AsyncMock(return_value=None))
    with patch("api.network.dns_filter.manager.dns_filter_manager", fake_mgr), patch(
        "api.network.dns_filter.category_manager.category_manager", fake_cm
    ):
        view = await pc.catalog_view()
    assert view["available"] and view["verified_by"] == "sha256:k"
    assert view["sources"][0]["installed"] and view["sources"][0]["local_id"] == "src-1"
    assert view["policies"][0]["installed"] is False


@pytest.mark.asyncio
async def test_refresh_requires_updates_enabled(monkeypatch):
    from api.updates import policy_catalog as pc

    cfg = MagicMock(ENABLED=False)
    with patch("api.core.config.get_config", return_value=MagicMock(updates=cfg)):
        with pytest.raises(pc.CatalogUnavailable, match="UPDATE_ENABLED"):
            await pc.refresh_catalog(triggered_by="test")


@pytest.mark.asyncio
async def test_refresh_source_and_apply_renders_after_a_successful_fetch():
    from api.network.dns_filter.manager import DNSFilterManager, SourceRefreshOutcome

    mgr = DNSFilterManager.__new__(DNSFilterManager)
    mgr.refresh_source_detailed = AsyncMock(
        return_value=SourceRefreshOutcome(True, "Refreshed: 10 domains", changed=True)
    )
    mgr.apply_all_zones = AsyncMock(return_value=True)
    outcome = await mgr.refresh_source_and_apply("s1")
    assert outcome.success and outcome.message == "Refreshed: 10 domains"
    mgr.apply_all_zones.assert_awaited_once()

    mgr.refresh_source_detailed = AsyncMock(
        return_value=SourceRefreshOutcome(False, "HTTP 404", error_code="fetch")
    )
    mgr.apply_all_zones.reset_mock()
    outcome = await mgr.refresh_source_and_apply("s1")
    assert not outcome.success
    mgr.apply_all_zones.assert_not_awaited()


@pytest.mark.asyncio
async def test_trusted_source_host_bypasses_private_guard(monkeypatch):
    from api.core.exceptions import ValidationError
    from api.network.dns_filter import manager as m

    mgr = m.DNSFilterManager.__new__(m.DNSFilterManager)
    monkeypatch.setattr(
        m, "_get_system_value", lambda key, default, typ=str: "lists.lan, 10.0.0.9"
    )
    await mgr._validate_url_not_private("http://lists.lan/block.txt")
    await mgr._validate_url_not_private("http://10.0.0.9/block.txt")
    monkeypatch.setattr(
        m.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("192.168.1.5", 0))]
    )
    with pytest.raises(ValidationError, match="private"):
        await mgr._validate_url_not_private("http://mirror.example/block.txt")


@pytest.mark.asyncio
async def test_category_snapshot_requires_exact_signed_url_category_and_format(
    monkeypatch,
):
    from types import SimpleNamespace

    from api.network.dns_filter.models import CategorySourceFormat, DomainCategory
    from api.updates import policy_catalog as pc

    source = SimpleNamespace(
        source_url="https://upstream.example/adult.tar.gz",
        category=DomainCategory.ADULT,
        source_format=CategorySourceFormat.UT1,
        refresh_hours=24,
    )
    entry = {
        "category": "adult",
        "name": "Adult",
        "url": source.source_url,
        "format": "ut1",
        "mirror": {"path": f"lists/category-test/{SHA}.txt", "sha256": SHA, "size": 12},
    }
    raw = dict(
        CATALOG, policies=[dict(CATALOG["policies"][0], category_sources=[entry])]
    )
    catalog = PolicyCatalog.model_validate(raw)
    monkeypatch.setattr(pc, "freshen_for_scheduled_refresh", AsyncMock())
    monkeypatch.setattr(pc, "cached_catalog", AsyncMock(return_value=(catalog, {})))
    fetch = AsyncMock(return_value=b"bad.example\n")
    monkeypatch.setattr(pc, "download_mirror", fetch)
    assert await pc.category_snapshot(source) == b"bad.example\n"
    fetch.assert_awaited_once_with(f"lists/category-test/{SHA}.txt", SHA)
    source.source_url = "https://other.example/adult.tar.gz"
    assert await pc.category_snapshot(source) is None
    assert fetch.await_count == 1


@pytest.mark.asyncio
async def test_category_snapshot_never_falls_back_after_mirror_verification_failure(
    monkeypatch,
):
    from types import SimpleNamespace

    from api.network.dns_filter.models import CategorySourceFormat, DomainCategory
    from api.updates import policy_catalog as pc
    from api.updates.manifest import UpdateVerificationError

    source = SimpleNamespace(
        source_url="https://upstream.example/adult.tar.gz",
        category=DomainCategory.ADULT,
        source_format=CategorySourceFormat.UT1,
        refresh_hours=24,
    )
    entry = {
        "category": "adult",
        "name": "Adult",
        "url": source.source_url,
        "format": "ut1",
        "mirror": {"path": f"lists/category-test/{SHA}.txt", "sha256": SHA, "size": 12},
    }
    catalog = PolicyCatalog.model_validate(
        dict(CATALOG, policies=[dict(CATALOG["policies"][0], category_sources=[entry])])
    )
    monkeypatch.setattr(pc, "freshen_for_scheduled_refresh", AsyncMock())
    monkeypatch.setattr(pc, "cached_catalog", AsyncMock(return_value=(catalog, {})))
    monkeypatch.setattr(
        pc,
        "download_mirror",
        AsyncMock(side_effect=UpdateVerificationError("tampered")),
    )
    with pytest.raises(UpdateVerificationError):
        await pc.category_snapshot(source)


@pytest.mark.asyncio
async def test_category_upgrade_refreshes_fresh_legacy_catalogue_immediately(
    monkeypatch,
):
    from types import SimpleNamespace

    from api.network.dns_filter.models import CategorySourceFormat, DomainCategory
    from api.updates import policy_catalog as pc

    source = SimpleNamespace(
        source_url="https://upstream.example/adult.tar.gz",
        category=DomainCategory.ADULT,
        source_format=CategorySourceFormat.UT1,
        refresh_hours=24,
    )
    entry = {
        "category": "adult",
        "name": "Adult",
        "url": source.source_url,
        "format": "ut1",
    }
    old = PolicyCatalog.model_validate(
        dict(CATALOG, policies=[dict(CATALOG["policies"][0], category_sources=[entry])])
    )
    new_entry = dict(
        entry,
        mirror={"path": f"lists/category-test/{SHA}.txt", "sha256": SHA, "size": 12},
    )
    new = PolicyCatalog.model_validate(
        dict(
            CATALOG,
            policies=[dict(CATALOG["policies"][0], category_sources=[new_entry])],
        )
    )
    monkeypatch.setattr(pc, "freshen_for_scheduled_refresh", AsyncMock())
    cache = AsyncMock(return_value=(old, {}))
    monkeypatch.setattr(pc, "cached_catalog", cache)

    async def accept_new(**kwargs):
        cache.return_value = (new, {})
        return new

    refresh = AsyncMock(side_effect=accept_new)
    monkeypatch.setattr(pc, "refresh_catalog", refresh)
    monkeypatch.setattr(pc, "download_mirror", AsyncMock(return_value=b"bad.example\n"))
    assert await pc.category_snapshot(source) == b"bad.example\n"
    refresh.assert_awaited_once_with(triggered_by="category-snapshot-upgrade")
    cache.return_value = (old, {})
    refresh.side_effect = None
    refresh.return_value = new
    assert await pc.category_snapshot(source) is None
    refresh.side_effect = pc.CatalogUnavailable("offline")
    assert await pc.category_snapshot(source) is None


@pytest.mark.asyncio
async def test_catalogue_accept_delegates_without_starting_dns_fetch(monkeypatch):
    from api.network.dns_filter import enforcement_control as ec
    from api.updates import policy_catalog as pc

    monkeypatch.setattr(pc, "store_catalog", AsyncMock(return_value=True))
    monkeypatch.setattr(pc, "reconcile_installed", AsyncMock(return_value=["source-1"]))
    monkeypatch.setattr(pc, "reconcile_conditional_rules", AsyncMock(return_value=[]))
    delegate = AsyncMock(return_value=False)
    monkeypatch.setattr(ec, "request_source_refreshes", delegate)
    from api.network.dns_filter.manager import dns_filter_manager

    fetch = AsyncMock(side_effect=AssertionError("updater must not fetch/apply DNS"))
    monkeypatch.setattr(dns_filter_manager, "refresh_source_and_apply", fetch)
    assert await pc.accept_catalog(
        PolicyCatalog.model_validate(CATALOG), None, "test"
    ) == ["source-1"]
    delegate.assert_awaited_once_with(["source-1"])
    fetch.assert_not_awaited()


@pytest.mark.asyncio
async def test_unchanged_catalogue_retries_failed_enabled_source(monkeypatch):
    from api.network.dns_filter.manager import dns_filter_manager
    from api.updates import policy_catalog as pc

    source = MagicMock(
        source_id="failed-source",
        enabled=True,
        status="error",
        catalog_sequence=0,
        mirror_path=None,
        expected_sha256=SHA,
    )
    monkeypatch.setattr(
        pc,
        "installed_map",
        AsyncMock(
            return_value={"oisd-small": {"kind": "source", "local_id": "failed-source"}}
        ),
    )
    monkeypatch.setattr(
        dns_filter_manager, "get_source", AsyncMock(return_value=source)
    )
    monkeypatch.setattr(dns_filter_manager, "_save_source", AsyncMock())
    catalog = PolicyCatalog.model_validate(CATALOG)
    assert await pc.reconcile_installed(catalog) == ["failed-source"]
    source.enabled = False
    assert await pc.reconcile_installed(catalog) == []
