import hashlib
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.dns_filter import manager as m
from api.network.dns_filter.models import DNSFilterSettings, DNSListSource, ListFormat
from api.updates.models import CatalogSource, PolicyCatalog

BODY = b"ads.example\ntracker.example\n"
BODY_SHA = hashlib.sha256(BODY).hexdigest()
NEW_BODY = b"ads.example\nnew.example\ntracker.example\n"
NEW_SHA = hashlib.sha256(NEW_BODY).hexdigest()


def _gadnet_entry(sha: str = BODY_SHA, **kw) -> dict:
    entry = {
        "id": "cert-pl",
        "name": "CERT Polska warnings",
        "url": "https://hole.cert.pl/domains/v2/domains.txt",
        "format": "txt",
        "category": "security",
        "origin": "gadnet",
        "provider": "CERT Polska (NASK)",
        "mirror": {
            "path": f"lists/cert-pl/{sha}.txt",
            "sha256": sha,
            "size": 30,
            "entries": 2,
        },
    }
    entry.update(kw)
    return entry


def _external_entry(**kw) -> dict:
    entry = {
        "id": "urlhaus",
        "name": "URLhaus",
        "url": "https://urlhaus.abuse.ch/downloads/hostfile/",
        "format": "hosts",
        "category": "security",
        "origin": "external",
    }
    entry.update(kw)
    return entry


def _catalog(sequence: int, sources: list[dict]) -> PolicyCatalog:
    return PolicyCatalog.model_validate(
        {
            "schema": 2,
            "generated": "2026-09-25T10:00:00Z",
            "sequence": sequence,
            "sources": sources,
        }
    )


class _Store:

    def __init__(self):
        self.data: dict = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, expire=None):
        self.data[key] = value
        return True

    async def delete(self, key):
        self.data.pop(key, None)
        return True

    async def exists(self, key):
        return key in self.data


@pytest.fixture
def store(monkeypatch):
    from api.updates import policy_catalog as pc

    s = _Store()
    monkeypatch.setattr(pc, "db", s)
    monkeypatch.setattr(m, "db", s)
    monkeypatch.setattr(
        m.audit_logger, "log_security_event", AsyncMock(return_value=None)
    )
    return s


def _manager() -> m.DNSFilterManager:
    mgr = m.DNSFilterManager.__new__(m.DNSFilterManager)
    mgr._refresh_locks = {}
    mgr._http_session = MagicMock(closed=False)
    mgr._validate_url_not_private = AsyncMock()
    mgr.get_settings = AsyncMock(return_value=DNSFilterSettings())
    mgr._fetch_plain_feed = AsyncMock(side_effect=AssertionError("upstream contacted"))
    return mgr


def _put_source(store: _Store, source: DNSListSource) -> None:
    store.data[f"dns:list_source:{source.source_id}"] = source.model_dump(mode="json")


def _row(store: _Store, source_id: str) -> DNSListSource:
    return DNSListSource(**store.data[f"dns:list_source:{source_id}"])


def test_gadnet_entry_needs_a_content_addressed_mirror_of_its_own():
    assert CatalogSource(**_gadnet_entry()).mirror.sha256 == BODY_SHA
    with pytest.raises(ValueError, match="needs a mirror"):
        CatalogSource(**_gadnet_entry(mirror=None))
    wrong_id = _gadnet_entry()
    wrong_id["mirror"] = dict(wrong_id["mirror"], path=f"lists/other/{BODY_SHA}.txt")
    with pytest.raises(ValueError, match="this id"):
        CatalogSource(**wrong_id)
    wrong_name = _gadnet_entry()
    wrong_name["mirror"] = dict(wrong_name["mirror"], sha256=NEW_SHA)
    with pytest.raises(ValueError, match="named after its sha256"):
        CatalogSource(**wrong_name)
    with pytest.raises(ValueError, match="only a gadnet"):
        CatalogSource(**_external_entry(mirror=_gadnet_entry()["mirror"]))
    with pytest.raises(ValueError):
        CatalogSource(
            **_gadnet_entry(mirror=dict(_gadnet_entry()["mirror"], path="../x"))
        )


def test_schema_1_catalogue_still_parses_as_external_sources():
    cat = PolicyCatalog.model_validate(
        {
            "schema": 1,
            "generated": "2026-09-15T10:00:00Z",
            "sources": [_external_entry(sha256="a" * 64)],
        }
    )
    assert cat.sequence == 0 and cat.sources[0].origin == "external"


def _client():
    from api.updates.manifest import UpdateClient

    client = UpdateClient.__new__(UpdateClient)
    client._manifest_url = "https://updates.example/dist/stable/manifest.json"
    return client


@pytest.mark.asyncio
async def test_mirror_fetch_accepts_only_the_signed_digest():
    from api.updates.manifest import UpdateVerificationError

    client = _client()
    get = AsyncMock(return_value=BODY)
    with patch.object(client, "_get_bytes", get):
        assert (
            await client.fetch_list_mirror(f"lists/cert-pl/{BODY_SHA}.txt", BODY_SHA)
            == BODY
        )
    assert get.await_args.args[0] == (
        f"https://updates.example/dist/stable/lists/cert-pl/{BODY_SHA}.txt"
    )

    with patch.object(client, "_get_bytes", AsyncMock(return_value=NEW_BODY)):
        with pytest.raises(UpdateVerificationError, match="refusing"):
            await client.fetch_list_mirror(f"lists/cert-pl/{BODY_SHA}.txt", BODY_SHA)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path",
    [
        f"https://evil.example/lists/cert-pl/{BODY_SHA}.txt",
        f"../lists/cert-pl/{BODY_SHA}.txt",
        f"lists/cert-pl/{NEW_SHA}.txt",
        "lists/cert-pl/latest.txt",
    ],
)
async def test_mirror_fetch_refuses_paths_off_the_content_address(path):
    from api.updates.manifest import UpdateVerificationError

    client = _client()
    get = AsyncMock(return_value=BODY)
    with patch.object(client, "_get_bytes", get), pytest.raises(
        UpdateVerificationError
    ):
        await client.fetch_list_mirror(path, BODY_SHA)
    get.assert_not_awaited()


@pytest.mark.asyncio
async def test_subscribing_to_a_gadnet_list_pins_its_snapshot_and_schedule(store):
    from api.updates import policy_catalog as pc

    created = {}

    async def _create(request):
        created["req"] = request
        return MagicMock(source_id="src-1")

    fake_mgr = MagicMock(create_source=AsyncMock(side_effect=_create))
    fake_mgr.get_source = AsyncMock(return_value=None)
    long_name = "N" * 120
    with patch("api.network.dns_filter.manager.dns_filter_manager", fake_mgr):
        await pc.install_source(
            CatalogSource(**_gadnet_entry(name=long_name)),
            installed_by="admin",
            refresh_interval_minutes=720,
            catalog_sequence=7,
        )
    req = created["req"]
    assert req.origin == "gadnet"
    assert req.mirror_path == f"lists/cert-pl/{BODY_SHA}.txt"
    assert req.expected_sha256 == BODY_SHA
    assert req.refresh_interval_minutes == 720 and req.catalog_sequence == 7
    assert len(req.name) == 100


@pytest.mark.asyncio
async def test_external_entry_is_fetched_from_the_provider_unpinned(store):
    from api.updates import policy_catalog as pc

    created = {}

    async def _create(request):
        created["req"] = request
        return MagicMock(source_id="src-2")

    fake_mgr = MagicMock(create_source=AsyncMock(side_effect=_create))
    fake_mgr.get_source = AsyncMock(return_value=None)
    with patch("api.network.dns_filter.manager.dns_filter_manager", fake_mgr):
        await pc.install_source(CatalogSource(**_external_entry()), installed_by="a")
    req = created["req"]
    assert req.origin == "external" and req.mirror_path is None
    assert req.expected_sha256 is None
    assert req.refresh_interval_minutes == 1440


@pytest.mark.asyncio
async def test_cancel_deletes_the_local_copy_and_the_mapping(store):
    from api.updates import policy_catalog as pc

    store.data[pc.INSTALLED_KEY] = {"cert-pl": {"kind": "source", "local_id": "src-1"}}
    fake_mgr = MagicMock(delete_source=AsyncMock(return_value=True))
    with patch("api.network.dns_filter.manager.dns_filter_manager", fake_mgr):
        assert await pc.uninstall("cert-pl", removed_by="admin")
        assert not await pc.uninstall("cert-pl", removed_by="admin")
    fake_mgr.delete_source.assert_awaited_once_with("src-1")
    assert store.data[pc.INSTALLED_KEY] == {}


@pytest.mark.asyncio
async def test_an_older_catalogue_is_not_stored(store):
    from api.updates import policy_catalog as pc

    assert await pc.store_catalog(_catalog(5, []), None, "t")
    assert not await pc.store_catalog(_catalog(4, []), None, "t")
    cached, _ = await pc.cached_catalog()
    assert cached.sequence == 5
    assert await pc.store_catalog(_catalog(5, []), None, "t")


@pytest.mark.asyncio
async def test_reconcile_moves_a_subscription_to_the_new_snapshot(store):
    from api.updates import policy_catalog as pc

    src = DNSListSource(
        name="CERT",
        url="https://hole.cert.pl/domains/v2/domains.txt",
        format=ListFormat.TXT,
        origin="gadnet",
        mirror_path=f"lists/cert-pl/{BODY_SHA}.txt",
        expected_sha256=BODY_SHA,
        catalog_id="cert-pl",
        catalog_sequence=1,
        refresh_interval_minutes=720,
    )
    _put_source(store, src)
    ext = DNSListSource(
        name="URLhaus",
        url="https://urlhaus.abuse.ch/downloads/hostfile/",
        catalog_id="urlhaus",
        expected_sha256="b" * 64,
    )
    _put_source(store, ext)
    gone = DNSListSource(name="Old", url="https://old.example/l", catalog_id="old")
    _put_source(store, gone)
    store.data[pc.INSTALLED_KEY] = {
        "cert-pl": {"kind": "source", "local_id": src.source_id},
        "urlhaus": {"kind": "source", "local_id": ext.source_id},
        "old": {"kind": "source", "local_id": gone.source_id},
    }
    mgr = _manager()
    with patch("api.network.dns_filter.manager.dns_filter_manager", mgr):
        moved = await pc.reconcile_installed(
            _catalog(2, [_gadnet_entry(NEW_SHA), _external_entry()])
        )
    assert set(moved) == {src.source_id, ext.source_id}
    row = _row(store, src.source_id)
    assert row.mirror_path == f"lists/cert-pl/{NEW_SHA}.txt"
    assert row.expected_sha256 == NEW_SHA and row.catalog_sequence == 2
    assert row.refresh_interval_minutes == 720
    assert _row(store, ext.source_id).expected_sha256 is None
    assert _row(store, gone.source_id).catalog_withdrawn

    with patch("api.network.dns_filter.manager.dns_filter_manager", mgr):
        assert (
            await pc.reconcile_installed(_catalog(1, [_gadnet_entry(BODY_SHA)])) == []
        )
    assert _row(store, src.source_id).expected_sha256 == NEW_SHA


def _gadnet_source(sha: str = BODY_SHA) -> DNSListSource:
    return DNSListSource(
        name="CERT",
        url="https://hole.cert.pl/domains/v2/domains.txt",
        format=ListFormat.TXT,
        origin="gadnet",
        mirror_path=f"lists/cert-pl/{sha}.txt",
        expected_sha256=sha,
        catalog_id="cert-pl",
    )


@pytest.mark.asyncio
async def test_gadnet_list_is_downloaded_from_the_update_server(store):
    src = _gadnet_source()
    _put_source(store, src)
    mgr = _manager()
    download = AsyncMock(return_value=BODY)
    with patch(
        "api.updates.policy_catalog.freshen_for_scheduled_refresh", AsyncMock()
    ), patch("api.updates.policy_catalog.download_mirror", download):
        outcome = await mgr.refresh_source_detailed(src.source_id)
    assert outcome.success, outcome.message
    download.assert_awaited_once_with(f"lists/cert-pl/{BODY_SHA}.txt", BODY_SHA)
    mgr._fetch_plain_feed.assert_not_awaited()
    mgr._validate_url_not_private.assert_not_awaited()
    assert set(await mgr.get_source_domains(src.source_id)) == {
        "ads.example",
        "tracker.example",
    }
    assert _row(store, src.source_id).content_sha256 == BODY_SHA

    download.reset_mock()
    with patch(
        "api.updates.policy_catalog.freshen_for_scheduled_refresh", AsyncMock()
    ), patch("api.updates.policy_catalog.download_mirror", download):
        again = await mgr.refresh_source_detailed(src.source_id)
    assert again.success and "Unchanged" in again.message
    download.assert_not_awaited()


@pytest.mark.asyncio
async def test_gadnet_list_body_off_its_pin_is_refused_and_last_copy_kept(store):
    src = _gadnet_source()
    _put_source(store, src)
    store.data[f"dns:source_domains:{src.source_id}"] = ["kept.example"]
    mgr = _manager()
    with patch(
        "api.updates.policy_catalog.freshen_for_scheduled_refresh", AsyncMock()
    ), patch(
        "api.updates.policy_catalog.download_mirror", AsyncMock(return_value=NEW_BODY)
    ):
        outcome = await mgr.refresh_source_detailed(src.source_id, force=True)
    assert not outcome.success and outcome.error_code == "checksum"
    assert store.data[f"dns:source_domains:{src.source_id}"] == ["kept.example"]


@pytest.mark.asyncio
async def test_unreachable_update_server_keeps_the_last_good_copy(store):
    from api.updates.manifest import UpdateFetchError

    src = _gadnet_source()
    _put_source(store, src)
    store.data[f"dns:source_domains:{src.source_id}"] = ["kept.example"]
    mgr = _manager()
    with patch(
        "api.updates.policy_catalog.freshen_for_scheduled_refresh", AsyncMock()
    ), patch(
        "api.updates.policy_catalog.download_mirror",
        AsyncMock(side_effect=UpdateFetchError("HTTP 503")),
    ):
        outcome = await mgr.refresh_source_detailed(src.source_id, force=True)
    assert not outcome.success and outcome.error_code == "fetch"
    assert store.data[f"dns:source_domains:{src.source_id}"] == ["kept.example"]
    assert "503" in (_row(store, src.source_id).last_error or "")
