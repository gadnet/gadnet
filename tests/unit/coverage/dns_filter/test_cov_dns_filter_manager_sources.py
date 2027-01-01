import asyncio
import hashlib
import importlib
import json
import socket
from types import SimpleNamespace
from unittest.mock import AsyncMock

import aiohttp
import pytest
from _cov_dns_filter_helpers import FakeAudit, fake_db  # noqa: F401

from api.core.config import SYSTEM_CONFIG
from api.core.database_keys import DatabaseKeys
from api.core.exceptions import NetworkError, ValidationError
from api.network.dns_filter.models import (
    DNSFilterSettings,
    DNSFilterSettingsUpdate,
    DNSListSource,
    DNSListSourceCreate,
    DNSListSourceUpdate,
    ListFormat,
    ListType,
    SourceStatus,
)

mm = importlib.import_module("api.network.dns_filter.manager")


class FakeContent:
    def __init__(self, body: bytes, chunk: int = 4):
        self.body = body
        self.chunk = chunk

    async def iter_chunked(self, size):
        for i in range(0, len(self.body), self.chunk):
            yield self.body[i : i + self.chunk]


class FakeResponse:
    def __init__(self, status=200, body=b"", headers=None, payload=None):
        self.status = status
        self.reason = "R"
        self.headers = headers or {}
        self.content = FakeContent(body)
        self._body = body
        self._payload = payload

    async def text(self):
        return self._body.decode()

    async def json(self):
        return self._payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class FakeSession:
    def __init__(self, responses=None):
        self.responses = list(responses or [])
        self.calls: list = []
        self.closed = False

    def _next(self, method, url, kwargs):
        self.calls.append((method, url, kwargs))
        item = self.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def get(self, url, **kwargs):
        return self._next("GET", url, kwargs)

    def post(self, url, **kwargs):
        return self._next("POST", url, kwargs)

    async def close(self):
        self.closed = True


@pytest.fixture
def mgr(fake_db, monkeypatch):  # noqa: F811
    m = mm.DNSFilterManager()
    audit = FakeAudit()
    monkeypatch.setattr(mm, "audit_logger", audit)
    monkeypatch.setattr(m, "FETCH_RETRY_BACKOFF_SEC", 0)
    monkeypatch.setattr(mm.DNSFilterManager, "KNOWN_CHECKSUMS", {})
    dirty: list = []
    monkeypatch.setattr(mm, "_browser_policy_dirty", dirty.append)
    m.audit = audit
    m.dirty = dirty
    m.db = fake_db
    return m


def _source(**kw):
    base = {"name": "List", "url": "https://lists.example.com/hosts.txt"}
    base.update(kw)
    return DNSListSource(**base)


async def _save(m, source):
    await m._save_source(source)
    return source


async def test_settings_load_default_invalid_and_update(mgr, monkeypatch):
    settings = await mgr.get_settings()
    assert isinstance(settings, DNSFilterSettings)
    assert DatabaseKeys.dns_settings_key() in mgr.db.store
    mgr.db.store[DatabaseKeys.dns_settings_key()] = {"rpz_ttl": "not-a-number"}
    assert (await mgr._load_settings()).rpz_ttl == DNSFilterSettings().rpz_ttl
    assert mgr.db.store[DatabaseKeys.dns_settings_key()] == {"rpz_ttl": "not-a-number"}

    c2 = importlib.import_module("api.network.dns_filter.c2_beacon_detector")
    calls = []
    monkeypatch.setattr(
        c2.c2_beacon_detector, "configure", lambda **kw: calls.append(kw)
    )
    upd = await mgr.update_settings(
        DNSFilterSettingsUpdate(rpz_ttl=600, c2_enabled=True)
    )
    assert upd.rpz_ttl == 600
    assert mgr.db.store[DatabaseKeys.dns_settings_key()]["rpz_ttl"] == 600
    assert calls and calls[0]["enabled"] is True


async def test_policy_settings_are_fresh_and_invalid_settings_raise(mgr):
    assert not (await mgr.get_settings()).safe_search_router_wide
    key = DatabaseKeys.dns_settings_key()
    mgr.db.store[key] = {"safe_search_router_wide": True}
    assert (await mgr.get_settings(for_policy_apply=True)).safe_search_router_wide
    mgr.db.store[key] = {"safe_search_router_wide": "invalid"}
    with pytest.raises(RuntimeError, match="Stored DNS filter settings are invalid"):
        await mgr.get_settings(for_policy_apply=True)


async def test_update_settings_content_blocking_schedules_refresh(mgr, monkeypatch):
    fl = importlib.import_module("api.browser.filter_lists")
    refreshed = asyncio.Event()

    async def _refresh():
        refreshed.set()

    monkeypatch.setattr(fl, "refresh_filter_lists", _refresh)
    from api.network.dns_filter.models import ContentBlockingDefaults

    await mgr.update_settings(
        DNSFilterSettingsUpdate(content_blocking=ContentBlockingDefaults())
    )
    await asyncio.wait_for(refreshed.wait(), 1)
    assert mgr.dirty == ["content_blocking_settings"]


async def test_checksum_paths(mgr):
    content = "a.example\n"
    digest = hashlib.sha256(content.encode()).hexdigest()
    assert await mgr._verify_checksum("u", content, digest.upper()) == (True, digest)
    assert await mgr._verify_checksum("u", content, "0" * 64) == (False, digest)
    await mgr.set_known_checksum("k", "F" * 64)
    assert await mgr._verify_checksum("k", content) == (True, digest)
    mgr.KNOWN_CHECKSUMS["k2"] = digest
    assert await mgr._verify_checksum("k2", content) == (True, digest)
    mgr._http_session = FakeSession(
        [
            FakeResponse(200, f"{digest}  file".encode()),
            FakeResponse(200, b"deadbeef"),
            FakeResponse(404),
            RuntimeError("down"),
        ]
    )
    assert await mgr._verify_checksum("s1", content) == (True, digest)
    assert await mgr._verify_checksum("s2", content) == (False, digest)
    assert await mgr._verify_checksum("s3", content) == (True, digest)
    assert await mgr._verify_checksum("s4", content) == (True, digest)
    assert mgr._http_session.calls[0][1] == "s1.sha256"


async def test_validate_url_not_private(mgr, monkeypatch):
    with pytest.raises(ValidationError, match="no hostname"):
        await mgr._validate_url_not_private("not a url")
    monkeypatch.setitem(
        SYSTEM_CONFIG, "DNS_FILTER_TRUSTED_SOURCE_HOSTS", "Mirror.lan, "
    )
    assert mgr.trusted_source_hosts() == {"mirror.lan"}
    await mgr._validate_url_not_private("http://mirror.lan/x")

    def _gai(host, *a):
        if host == "bad.example":
            raise socket.gaierror
        if host == "priv.example":
            return [(socket.AF_INET, 0, 0, "", ("10.1.2.3", 0))]
        return [
            (socket.AF_INET6, 0, 0, "", ("weird%x", 0)),
            (socket.AF_INET, 0, 0, "", ("93.184.216.34", 0)),
        ]

    monkeypatch.setattr(mm.socket, "getaddrinfo", _gai)
    with pytest.raises(ValidationError, match="Cannot resolve"):
        await mgr._validate_url_not_private("https://bad.example/")
    with pytest.raises(ValidationError, match="private"):
        await mgr._validate_url_not_private("https://priv.example/")
    await mgr._validate_url_not_private("https://ok.example/")


async def test_safe_resolver_blocks_private(monkeypatch):
    async def _resolve(self, host, port=0, family=0):
        return [{"host": "10.0.0.1"}, {"host": ""}, {"host": "zz"}]

    monkeypatch.setattr(aiohttp.DefaultResolver, "resolve", _resolve)
    resolver = mm._SafeResolver()
    with pytest.raises(ValidationError):
        await resolver.resolve("evil.example")
    monkeypatch.setitem(
        SYSTEM_CONFIG, "DNS_FILTER_TRUSTED_SOURCE_HOSTS", "evil.example"
    )
    assert len(await resolver.resolve("evil.example")) == 3
    await resolver.close()


async def test_read_response_bounded(mgr):
    resp = FakeResponse(body=b"abcdefgh")
    assert await mgr._read_response_bounded(resp, 100) == "abcdefgh"
    with pytest.raises(ValidationError, match="exceeds"):
        await mgr._read_response_bounded(FakeResponse(body=b"abcdefgh"), 5)


async def test_resolve_source_secret_without_reference(mgr):
    assert await mgr._resolve_source_secret(_source()) is None
    no_auth = _source(auth_scheme="none", api_key_secret_ref="ref1")
    assert await mgr._resolve_source_secret(no_auth) is None


async def test_gsb_source_with_secret_reference_is_fetched(mgr):
    from api.core.db_utils.constants import SYSTEM_USER_CONTEXT
    from api.infrastructure.security.secrets_manager import secrets_manager

    assert await secrets_manager.set_secret(
        "gsb-key", "synthetic-gsb-token", user_context=SYSTEM_USER_CONTEXT
    )
    src = _source(
        url="https://safebrowsing.googleapis.com/v4/threatMatches:find",
        format=ListFormat.GSB_API_V4,
        auth_scheme="query",
        api_key_secret_ref="gsb-key",
    )
    payload = {"matches": [{"threat": {"url": "http://bad.example/"}}]}
    mgr._http_session = FakeSession([FakeResponse(200, payload=payload)])
    assert await mgr._fetch_gsb_api_v4(src) == "bad.example\n"


async def test_fetch_plain_feed_statuses(mgr, monkeypatch):
    src = _source(etag='"e1"', last_modified="Mon")
    mgr._http_session = FakeSession(
        [
            FakeResponse(
                200, b"0.0.0.0 a.example\n", {"ETag": '"e2"', "Last-Modified": "Tue"}
            ),
            FakeResponse(304),
            FakeResponse(302, headers={"Location": "http://10.0.0.1/"}),
            FakeResponse(503),
            FakeResponse(404),
            FakeResponse(200, b"x", {"Content-Length": str(10**9)}),
        ]
    )
    body, val = await mgr._fetch_plain_feed(src, conditional=True)
    assert body == "0.0.0.0 a.example\n"
    assert val == {"etag": '"e2"', "last_modified": "Tue"}
    headers = mgr._http_session.calls[0][2]["headers"]
    assert headers == {"If-None-Match": '"e1"', "If-Modified-Since": "Mon"}
    assert await mgr._fetch_plain_feed(src, conditional=True) == (None, {})
    with pytest.raises(NetworkError, match="redirects disabled"):
        await mgr._fetch_plain_feed(src)
    with pytest.raises(mm._TransientFetchError):
        await mgr._fetch_plain_feed(src)
    with pytest.raises(NetworkError, match="HTTP 404"):
        await mgr._fetch_plain_feed(src)
    with pytest.raises(ValidationError, match="too large"):
        await mgr._fetch_plain_feed(src)


async def test_fetch_plain_feed_auth_injection(mgr, monkeypatch):
    monkeypatch.setattr(
        mm.DNSFilterManager, "_resolve_source_secret", AsyncMock(return_value="k")
    )
    mgr._http_session = FakeSession([FakeResponse(200, b"x"), FakeResponse(200, b"y")])
    await mgr._fetch_plain_feed(_source(auth_scheme="header", api_key_secret_ref="r"))
    assert mgr._http_session.calls[0][2]["headers"] == {"Authorization": "Bearer k"}
    await mgr._fetch_plain_feed(
        _source(
            url="https://x.example/f?a=1", auth_scheme="query", api_key_secret_ref="r"
        )
    )
    assert mgr._http_session.calls[1][1] == "https://x.example/f?a=1&key=k"


async def test_fetch_with_retry(mgr, monkeypatch):
    monkeypatch.setattr(mgr, "FETCH_RETRIES", 1)
    mgr._http_session = FakeSession([FakeResponse(500), FakeResponse(200, b"ok")])
    body, _ = await mgr._fetch_with_retry(_source(), False)
    assert body == "ok"
    mgr._http_session = FakeSession([FakeResponse(500), TimeoutError()])
    with pytest.raises(NetworkError, match="after 2 attempts"):
        await mgr._fetch_with_retry(_source(), False)


async def test_fetch_gsb(mgr, monkeypatch):
    src = _source(
        url="https://safebrowsing.googleapis.com/v4/threatMatches:find",
        format=ListFormat.GSB_API_V4,
        description=json.dumps([{"url": "http://bad.example/x"}, {"nope": 1}, 3]),
    )
    with pytest.raises(NetworkError, match="no api_key"):
        await mgr._fetch_gsb_api_v4(src)
    monkeypatch.setattr(
        mm.DNSFilterManager, "_resolve_source_secret", AsyncMock(return_value="k")
    )
    payload = {"matches": [{"threat": {"url": "http://bad.example/x"}}, {"threat": {}}]}
    mgr._http_session = FakeSession(
        [
            FakeResponse(200, payload=payload),
            FakeResponse(200, payload={}),
            FakeResponse(429),
            FakeResponse(500),
        ]
    )
    assert await mgr._fetch_gsb_api_v4(src) == "bad.example\n"
    sent = mgr._http_session.calls[0][2]["json"]["threatInfo"]["threatEntries"]
    assert sent == [{"url": "http://bad.example/x"}]
    assert await mgr._fetch_gsb_api_v4(src) == ""
    with pytest.raises(NetworkError, match="quota"):
        await mgr._fetch_gsb_api_v4(src)
    assert mgr.audit.types() == ["dns_phishing_source_quota_exhausted"]
    with pytest.raises(NetworkError, match="GSB v4 HTTP 500"):
        await mgr._fetch_gsb_api_v4(src)
    assert mm.DNSFilterManager._parse_gsb_seed(None) == []
    assert mm.DNSFilterManager._parse_gsb_seed("{not json") == []


async def test_source_crud(mgr, monkeypatch):
    monkeypatch.setattr(mgr, "_validate_url_not_private", AsyncMock())
    zm = importlib.import_module("api.network.zones.manager")
    monkeypatch.setattr(
        zm,
        "zone_manager",
        SimpleNamespace(
            list_zones=AsyncMock(return_value=[SimpleNamespace(zone_id="z1")])
        ),
    )
    applied = AsyncMock(return_value=mm.SourceRefreshOutcome(True, "ok"))
    monkeypatch.setattr(mgr, "refresh_source_and_apply", applied)
    src = await mgr.create_source(
        DNSListSourceCreate(name="B", url="https://lists.example.com/b")
    )
    await asyncio.sleep(0)
    applied.assert_awaited_with(src.source_id)
    za = await mgr.get_zone_assignment("z1")
    assert za.enabled_sources == [src.source_id]
    await mgr.create_source(
        DNSListSourceCreate(name="A", url="https://lists.example.com/a", enabled=False)
    )
    assert [s.name for s in await mgr.list_sources()] == ["A", "B"]
    assert await mgr.update_source("missing", DNSListSourceUpdate()) is None
    upd = await mgr.update_source(
        src.source_id, DNSListSourceUpdate(url="https://lists.example.com/c")
    )
    assert upd.url == "https://lists.example.com/c"
    assert upd.content_sha256 is None
    await asyncio.sleep(0)
    assert applied.await_count == 2
    assert await mgr.delete_source("missing") is False
    assert await mgr.delete_source(src.source_id) is True
    assert await mgr.get_source(src.source_id) is None


async def test_refresh_success_and_shrink(mgr, monkeypatch):
    monkeypatch.setattr(mgr, "_validate_url_not_private", AsyncMock())
    src = await _save(mgr, _source())
    body = "0.0.0.0 a.example\n0.0.0.0 b.example\n"
    mgr._http_session = FakeSession(
        [FakeResponse(404), FakeResponse(200, body.encode(), {"ETag": '"v1"'})]
    )
    monkeypatch.setattr(mgr, "_verify_checksum", AsyncMock(return_value=(True, "h1")))
    out = await mgr.refresh_source_detailed(src.source_id)
    assert out.success is False and out.error_code == "fetch"
    out = await mgr.refresh_source_detailed(src.source_id)
    assert out.success and out.changed
    assert sorted(await mgr.get_source_domains(src.source_id)) == [
        "a.example",
        "b.example",
    ]
    stored = await mgr.get_source(src.source_id)
    assert stored.domain_count == 2 and stored.etag == '"v1"'
    assert "dns_blocklist_refreshed" in mgr.audit.types()

    monkeypatch.setattr(mgr, "SOURCE_SHRINK_MIN_BASELINE", 1)
    mgr._http_session = FakeSession([FakeResponse(200, b"0.0.0.0 a.example\n")])
    stored.etag = None
    await _save(mgr, stored)
    monkeypatch.setattr(mgr, "SOURCE_MAX_SHRINK_PERCENT", 10)
    out = await mgr.refresh_source_detailed(src.source_id)
    assert out.error_code == "shrink"
    stored = await mgr.get_source(src.source_id)
    stored.etag = '"v1"'
    await _save(mgr, stored)
    mgr._http_session = FakeSession([FakeResponse(304)])
    out = await mgr.refresh_source(src.source_id)
    assert out == (True, "Unchanged: 2 domains")


async def test_refresh_error_codes(mgr, monkeypatch):
    monkeypatch.setattr(mgr, "_validate_url_not_private", AsyncMock())
    assert (await mgr.refresh_source_detailed("nope")).error_code == "not_found"
    off = await _save(mgr, _source(enabled=False))
    assert (await mgr.refresh_source_detailed(off.source_id)).error_code == "disabled"
    src = await _save(mgr, _source())
    out = await mgr.refresh_source_detailed(src.source_id)
    assert "not initialized" in out.message
    mgr._http_session = FakeSession([FakeResponse(200, b"# nothing\n")])
    monkeypatch.setattr(mgr, "_verify_checksum", AsyncMock(return_value=(True, "h")))
    out = await mgr.refresh_source_detailed(src.source_id)
    assert out.error_code == "empty"
    mgr._http_session = FakeSession([FakeResponse(200, b"0.0.0.0 a.example\n")])
    monkeypatch.setattr(mgr, "_verify_checksum", AsyncMock(return_value=(False, "h")))
    out = await mgr.refresh_source_detailed(src.source_id)
    assert out.error_code == "checksum"
    row = await mgr.get_source(src.source_id)
    assert row.status == SourceStatus.ERROR and row.last_error_code == "checksum"
    lock = mgr._refresh_locks.setdefault(src.source_id, asyncio.Lock())
    await lock.acquire()
    try:
        assert (await mgr.refresh_source_detailed(src.source_id)).error_code == "busy"
    finally:
        lock.release()


async def test_refresh_whitelist_gsb_and_cancel(mgr, monkeypatch):
    monkeypatch.setattr(mgr, "_validate_url_not_private", AsyncMock())
    mgr._http_session = FakeSession([])
    wl = await _save(mgr, _source(list_type=ListType.WHITELIST, format=ListFormat.TXT))
    monkeypatch.setattr(
        mgr, "_fetch_with_retry", AsyncMock(return_value=("a.example\n", {}))
    )
    out = await mgr.refresh_source_detailed(wl.source_id)
    assert out.success and "1 allowed" in out.message
    assert await mgr.get_source_allow_domains(wl.source_id) == ["a.example"]

    gsb = await _save(mgr, _source(format=ListFormat.GSB_API_V4))
    monkeypatch.setattr(mgr, "_fetch_gsb_api_v4", AsyncMock(return_value="g.example\n"))
    out = await mgr.refresh_source_detailed(gsb.source_id)
    assert out.success

    cancel = await _save(mgr, _source(name="C"))
    monkeypatch.setattr(
        mgr, "_fetch_with_retry", AsyncMock(side_effect=asyncio.CancelledError)
    )
    with pytest.raises(asyncio.CancelledError):
        await mgr.refresh_source_detailed(cancel.source_id)
    assert (await mgr.get_source(cancel.source_id)).last_error_code == "interrupted"


async def test_refresh_catalog_mirror(mgr, monkeypatch):
    pc = importlib.import_module("api.updates.policy_catalog")
    monkeypatch.setattr(pc, "freshen_for_scheduled_refresh", AsyncMock())
    monkeypatch.setattr(pc, "download_mirror", AsyncMock(return_value=b"m.example\n"))
    mgr._http_session = FakeSession([])
    no_mirror = await _save(mgr, _source(origin="gadnet", format=ListFormat.TXT))
    out = await mgr.refresh_source_detailed(no_mirror.source_id)
    assert out.success is False and "without a published snapshot" in out.message
    digest = hashlib.sha256(b"m.example\n").hexdigest()
    src = await _save(
        mgr,
        _source(
            origin="gadnet",
            format=ListFormat.TXT,
            mirror_path="lists/x/a.txt",
            expected_sha256=digest,
        ),
    )
    out = await mgr.refresh_source_detailed(src.source_id)
    assert out.success and out.changed
    out = await mgr.refresh_source_detailed(src.source_id)
    assert out.message.startswith("Unchanged")


async def test_refresh_and_apply(mgr, monkeypatch):
    monkeypatch.setattr(
        mgr,
        "refresh_source_detailed",
        AsyncMock(return_value=mm.SourceRefreshOutcome(True, "ok", changed=True)),
    )
    monkeypatch.setattr(mgr, "apply_all_zones", AsyncMock(return_value=False))
    out = await mgr.refresh_source_and_apply("s")
    assert out.message == "ok (resolver re-apply failed, will retry)"


async def test_get_source_allow_domains_legacy(mgr):
    wl = await _save(mgr, _source(list_type=ListType.WHITELIST))
    await mgr.db.set(DatabaseKeys.dns_source_domains_key(wl.source_id), ["w.example"])
    assert await mgr.get_source_allow_domains(wl.source_id) == ["w.example"]
    bl = await _save(mgr, _source())
    assert await mgr.get_source_allow_domains(bl.source_id) == []


async def test_initialize_and_shutdown(mgr, monkeypatch):
    monkeypatch.setattr(mm, "rpz_generator", SimpleNamespace(initialize=AsyncMock()))
    monkeypatch.setattr(
        mm, "unbound_config_generator", SimpleNamespace(initialize=AsyncMock())
    )
    assert await mgr.initialize() is True
    assert mgr._initialized
    assert await mgr.initialize() is True
    session = mgr._http_session
    await mgr.shutdown()
    assert session.closed and mgr._http_session is None
    other = mm.DNSFilterManager()
    monkeypatch.setattr(
        mm, "rpz_generator", SimpleNamespace(initialize=AsyncMock(side_effect=OSError))
    )
    assert await other.initialize() is False


def test_log_task_exception_and_whitelists(monkeypatch):
    loop = asyncio.new_event_loop()
    try:
        fut = loop.create_future()
        fut.set_exception(RuntimeError("x"))
        mm.DNSFilterManager._log_task_exception(fut)
        fut2 = loop.create_future()
        fut2.cancel()
        mm.DNSFilterManager._log_task_exception(fut2)
        assert fut.exception() is not None
    finally:
        loop.close()
    from api.core import config as cfg

    net = SimpleNamespace(
        PUSH_EGRESS_ALLOWLIST_ENABLED=True,
        push_service_domains_list=["FCM.googleapis.com", "!!"],
        PKI_REVOCATION_ALLOWLIST_ENABLED=False,
        pki_revocation_domains_list=["ocsp.example"],
    )
    monkeypatch.setattr(cfg, "get_config", lambda: SimpleNamespace(network=net))
    assert mm._push_service_whitelist_domains() == {"fcm.googleapis.com"}
    assert mm._pki_revocation_whitelist_domains() == set()
    net.PKI_REVOCATION_ALLOWLIST_ENABLED = True
    net.PUSH_EGRESS_ALLOWLIST_ENABLED = False
    assert mm._pki_revocation_whitelist_domains() == {"ocsp.example"}
    assert mm._push_service_whitelist_domains() == set()


async def test_feed_metadata_changes_do_not_rewrite_rules_or_reload(mgr, monkeypatch):
    monkeypatch.setattr(mgr, "_validate_url_not_private", AsyncMock())
    source = await _save(mgr, _source())
    monkeypatch.setattr(
        mgr,
        "_verify_checksum",
        AsyncMock(side_effect=[(True, "hash-1"), (True, "hash-2"), (True, "hash-2")]),
    )
    mgr._http_session = FakeSession(
        [
            FakeResponse(200, b"0.0.0.0 a.example\n0.0.0.0 b.example\n"),
            FakeResponse(
                200, b"# updated today\n0.0.0.0 b.example\n0.0.0.0 a.example\n"
            ),
            FakeResponse(200, b"0.0.0.0 a.example\n0.0.0.0 b.example\n"),
        ]
    )
    assert (await mgr.refresh_source_detailed(source.source_id)).changed
    apply = AsyncMock(return_value=True)
    monkeypatch.setattr(mgr, "apply_all_zones", apply)
    outcome = await mgr.refresh_source_and_apply(source.source_id)
    assert outcome.success and not outcome.changed
    assert (await mgr.get_source(source.source_id)).content_sha256 == "hash-2"
    apply.assert_not_awaited()
    await mm.db.delete(DatabaseKeys.dns_source_domains_key(source.source_id))
    assert (await mgr.refresh_source_detailed(source.source_id)).changed
