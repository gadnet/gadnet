import asyncio
import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.dns_filter import manager as m
from api.network.dns_filter.models import (
    DeviceDNSOverride,
    DeviceDNSOverrideUpdate,
    DNSFilterSettings,
    DNSListSource,
    DNSListSourceCreate,
    DNSListSourceUpdate,
    DomainFilterPolicyCreate,
    ListFormat,
    ListType,
    SourceAuthScheme,
)
from api.network.dns_filter.parsers import (
    detect_format,
    normalize_domain,
    parse_list_detailed,
    safe_rpz_value,
)
from api.network.dns_filter.unbound_config_generator import (
    SCOPE_ORDER,
    ScopedDomainList,
    UnboundConfigGenerator,
)

def test_adblock_rules_block_and_exceptions_allow():
    body = (
        "[Adblock Plus 2.0]\n"
        "! Title: sample\n"
        "||ads.example.com^\n"
        "||tracker.net^$important\n"
        "@@||good.example.com^\n"
        "||thirdparty.example^$third-party\n"
        "example.org##.banner\n"
        "||zip^\n"
        "||cdn.example.com/path^\n"
    )
    assert detect_format(body) == ListFormat.ADBLOCK
    res = parse_list_detailed(body, ListFormat.ADBLOCK)
    assert set(res.listed) == {"ads.example.com", "tracker.net", "zip"}
    assert res.exceptions == ["good.example.com"]
    assert res.lines == 7 and res.rejected == 3


def test_adblock_detected_without_header():
    body = "||a.example^\n||b.example^\n||c.example^\n"
    assert detect_format(body) == ListFormat.ADBLOCK


def test_txt_accepts_wildcards_inline_comments_dnsmasq_and_underscores():
    body = (
        "*.tracker.net\n"
        "ads.example.com # tracker\n"
        "address=/dnsmasq.example/0.0.0.0\n"
        "server=/local-only.example/\n"
        "ad_server.example.com\n"
        "https://phish.example.com/login\n"
        "0.0.0.0 hosts-style.example\n"
    )
    res = parse_list_detailed(body, ListFormat.TXT)
    assert set(res.listed) == {
        "tracker.net",
        "ads.example.com",
        "dnsmasq.example",
        "local-only.example",
        "ad_server.example.com",
        "hosts-style.example",
    }
    assert res.rejected == 1


def test_rpz_with_ttl_class_origin_wildcards_and_passthru():
    body = (
        "$TTL 300\n"
        "$ORIGIN rpz.example.\n"
        "@ IN SOA ns. admin. (1 3600\n"
        "    600 86400 300)\n"
        "@ IN NS ns.\n"
        "ads.example.com 300 IN CNAME .\n"
        "*.wild.example CNAME .\n"
        "abs.example.rpz.example. CNAME .\n"
        "nodata.example CNAME *.\n"
        "sink.example A 0.0.0.0\n"
        "ok.example CNAME rpz-passthru.\n"
        "32.1.0.0.10.rpz-client-ip CNAME .\n"
        "redirect.example CNAME elsewhere.example.\n"
    )
    res = parse_list_detailed(body, ListFormat.RPZ)
    assert set(res.listed) == {
        "ads.example.com",
        "wild.example",
        "abs.example",
        "nodata.example",
        "sink.example",
    }
    assert res.exceptions == ["ok.example"]
    assert res.rejected == 2


def test_json_allow_key_is_never_the_block_list():
    res = parse_list_detailed(
        '{"blocklist": ["bad.example"], "whitelist": ["good.example"]}',
        ListFormat.JSON,
    )
    assert res.listed == ["bad.example"] and res.exceptions == ["good.example"]
    only_allow = parse_list_detailed('{"whitelist": ["good.example"]}', ListFormat.JSON)
    assert only_allow.listed == [] and only_allow.exceptions == ["good.example"]


def test_truncation_is_reported():
    body = "\n".join(f"d{i}.example" for i in range(50))
    res = parse_list_detailed(body, ListFormat.TXT, max_domains=10)
    assert len(res.listed) == 10 and res.truncated is True


def test_single_labels_only_as_explicit_targets_and_never_lan_ones():
    assert normalize_domain("zip") is None
    assert normalize_domain("*.zip") == "zip"
    assert normalize_domain("*.lan") is None
    assert normalize_domain("*.local") is None


def test_safe_rpz_value_is_an_allow_list():
    assert safe_rpz_value("Example.COM.") == "example.com"
    assert safe_rpz_value("*.x.example") == "x.example"
    assert safe_rpz_value(".x.example") == "x.example"
    for bad in (
        "a.com b.com",
        "https://x.example/p",
        "a*b.example",
        "x.example\n$INCLUDE /etc/passwd",
        "(x).example",
        "@",
    ):
        assert safe_rpz_value(bad) is None, bad


def test_device_override_and_policy_domain_lists_are_validated():
    ok = DeviceDNSOverrideUpdate(custom_blacklist=["*.Ads.Example.com", " ", "x.org"])
    assert ok.custom_blacklist == ["ads.example.com", "x.org"]
    with pytest.raises(ValueError, match=re.escape("a.com b.com")):
        DeviceDNSOverrideUpdate(custom_whitelist=["a.com b.com"])
    with pytest.raises(ValueError, match=re.escape("https://x.example/p")):
        DomainFilterPolicyCreate(name="p", custom_blacklist=["https://x.example/p"])


def test_custom_domain_accepts_idn_and_stored_rows_stay_loadable():
    from api.network.dns_filter.models import CustomDomain, CustomDomainCreate

    assert CustomDomainCreate(
        domain="bücher.example", list_type="blacklist"
    ).domain == ("xn--bcher-kva.example")
    assert CustomDomain(domain="1.2.3.4", list_type="blacklist").domain == "1.2.3.4"


class _FakeDB:
    def __init__(self):
        self.data: dict = {}
        self.expires: dict = {}

    async def get(self, key):
        return self.data.get(key)

    async def set(self, key, value, expire=None):
        self.data[key] = value
        self.expires[key] = expire
        return True

    async def delete(self, key):
        self.data.pop(key, None)
        return True

    async def exists(self, key):
        return key in self.data


@pytest.fixture
def fake_db(monkeypatch):
    fake = _FakeDB()
    monkeypatch.setattr(m, "db", fake)
    monkeypatch.setattr(
        m.audit_logger, "log_security_event", AsyncMock(return_value=None)
    )
    return fake


def _manager(fake_db, source: DNSListSource, body: str | None):
    mgr = m.DNSFilterManager.__new__(m.DNSFilterManager)
    mgr._refresh_locks = {}
    mgr._http_session = MagicMock(closed=False)
    mgr._validate_url_not_private = AsyncMock()
    mgr.get_settings = AsyncMock(return_value=DNSFilterSettings())
    mgr._fetch_plain_feed = AsyncMock(
        return_value=(body, {"etag": '"v1"', "last_modified": None})
    )
    fake_db.data[f"dns:list_source:{source.source_id}"] = source.model_dump(mode="json")
    return mgr


async def test_feed_parser_does_not_block_enforcement_event_loop(fake_db, monkeypatch):
    import threading

    source = DNSListSource(
        name="test", url="https://example.com/list", format=ListFormat.TXT
    )
    mgr = _manager(fake_db, source, "blocked.example\n")
    entered = threading.Event()
    release = threading.Event()
    actual = m.parse_list_detailed
    loop_thread = threading.get_ident()

    def waiting_parser(*args):
        assert threading.get_ident() != loop_thread
        entered.set()
        assert release.wait(5), "Event loop did not release parser"
        return actual(*args)

    monkeypatch.setattr(m, "parse_list_detailed", waiting_parser)
    refresh = asyncio.create_task(mgr.refresh_source_detailed(source.source_id))
    try:
        for _ in range(200):
            if entered.is_set():
                break
            await asyncio.sleep(0.01)
        assert entered.is_set()
        assert not refresh.done()
    finally:
        release.set()
        outcome = await asyncio.wait_for(refresh, timeout=10)
    assert outcome.success
    assert await mgr.get_source_domains(source.source_id) == ["blocked.example"]


def _stored(fake_db, source_id) -> DNSListSource:
    return DNSListSource(**fake_db.data[f"dns:list_source:{source_id}"])


def _src(**kw) -> DNSListSource:
    base: dict = {
        "name": "S",
        "url": "https://lists.example/x.txt",
        "format": ListFormat.ADBLOCK,
    }
    base.update(kw)
    return DNSListSource(**base)


@pytest.mark.asyncio
async def test_rpz_render_reads_blocks_and_exceptions_from_one_record(
    fake_db, monkeypatch
):
    source = _src()
    mgr = _manager(fake_db, source, None)
    read = AsyncMock(
        side_effect=[
            {"blocked": ["first.example"], "allowed": ["exception.example"]},
            {"blocked": ["next.example"], "allowed": ["next-exception.example"]},
        ]
    )
    monkeypatch.setattr(fake_db, "get", read)

    lists = await mgr._render_source_lists(
        source,
        m._scoped_tag,
        {"zones": ["guest"], "devices": [], "users": [], "roles": []},
        None,
        [],
    )

    read.assert_awaited_once_with(
        m.DatabaseKeys.dns_source_domains_key(source.source_id)
    )
    assert lists[0].blacklist == {"first.example"}
    assert lists[1].whitelist == {"exception.example"}


@pytest.mark.asyncio
async def test_accepted_refresh_stores_blocks_and_exceptions_without_ttl(fake_db):
    src = _src()
    mgr = _manager(fake_db, src, "||ads.example^\n@@||ok.example^\nnot a rule\n")
    outcome = await mgr.refresh_source_detailed(src.source_id)
    assert outcome.success and outcome.changed
    assert fake_db.data[f"dns:source_domains:{src.source_id}"] == {
        "blocked": ["ads.example"],
        "allowed": ["ok.example"],
    }
    assert await mgr.get_source_domains(src.source_id) == ["ads.example"]
    assert await mgr.get_source_allow_domains(src.source_id) == ["ok.example"]
    assert fake_db.expires[f"dns:source_domains:{src.source_id}"] is None
    row = _stored(fake_db, src.source_id)
    assert (row.domain_count, row.allow_count, row.rejected_lines) == (1, 1, 1)
    assert row.status.value == "active" and row.etag == '"v1"'


@pytest.mark.asyncio
async def test_refused_rules_write_preserves_previous_blocks_and_exceptions(
    fake_db, monkeypatch
):
    src = _src(etag='"old"', domain_count=1, allow_count=1)
    mgr = _manager(fake_db, src, "||new.example^\n@@||new-exception.example^\n")
    key = f"dns:source_domains:{src.source_id}"
    previous = {"blocked": ["old.example"], "allowed": ["old-exception.example"]}
    await fake_db.set(key, previous)
    save = fake_db.set

    async def refuse_rules(target, value, **kwargs):
        if target == key:
            return False
        return await save(target, value, **kwargs)

    monkeypatch.setattr(fake_db, "set", refuse_rules)
    outcome = await mgr.refresh_source_detailed(src.source_id)

    assert not outcome.success and outcome.error_code == "storage"
    assert fake_db.data[key] == previous
    assert await mgr.get_source_domains(src.source_id) == previous["blocked"]
    assert await mgr.get_source_allow_domains(src.source_id) == previous["allowed"]
    assert _stored(fake_db, src.source_id).etag == '"old"'


@pytest.mark.asyncio
async def test_zero_domains_is_refused_and_keeps_the_last_good_copy(fake_db):
    src = _src(domain_count=3)
    fake_db.data[f"dns:source_domains:{src.source_id}"] = ["a.x", "b.x", "c.x"]
    mgr = _manager(fake_db, src, "<html>Service unavailable</html>\n")
    outcome = await mgr.refresh_source_detailed(src.source_id)
    assert not outcome.success and outcome.error_code == "empty"
    assert fake_db.data[f"dns:source_domains:{src.source_id}"] == ["a.x", "b.x", "c.x"]
    row = _stored(fake_db, src.source_id)
    assert row.last_error_code == "empty" and "last good copy" in row.last_error


@pytest.mark.asyncio
async def test_shrink_guard_refuses_until_forced(fake_db):
    src = _src(format=ListFormat.TXT, domain_count=2000)
    mgr = _manager(fake_db, src, "\n".join(f"d{i}.example" for i in range(100)))
    refused = await mgr.refresh_source_detailed(src.source_id)
    assert not refused.success and refused.error_code == "shrink"
    assert f"dns:source_domains:{src.source_id}" not in fake_db.data
    forced = await mgr.refresh_source_detailed(src.source_id, force=True)
    assert forced.success
    assert len(await mgr.get_source_domains(src.source_id)) == 100


@pytest.mark.asyncio
async def test_not_modified_keeps_copy_and_reports_unchanged(fake_db):
    src = _src(etag='"v1"', domain_count=1)
    fake_db.data[f"dns:source_domains:{src.source_id}"] = ["a.example"]
    mgr = _manager(fake_db, src, None)
    mgr._fetch_plain_feed = AsyncMock(return_value=(None, {}))
    outcome = await mgr.refresh_source_detailed(src.source_id)
    assert outcome.success and not outcome.changed
    mgr._fetch_plain_feed.assert_awaited_once_with(ANY_SOURCE, True)


class _AnySource:
    def __eq__(self, other):
        return isinstance(other, DNSListSource)

    __hash__ = object.__hash__


ANY_SOURCE = _AnySource()


@pytest.mark.asyncio
async def test_pinned_sha256_mismatch_is_a_hard_failure(fake_db):
    src = _src(expected_sha256="0" * 64)
    mgr = _manager(fake_db, src, "||ads.example^\n")
    outcome = await mgr.refresh_source_detailed(src.source_id)
    assert not outcome.success and outcome.error_code == "checksum"
    assert f"dns:source_domains:{src.source_id}" not in fake_db.data


@pytest.mark.asyncio
async def test_whitelist_source_entries_are_allowed_not_blocked(fake_db):
    src = _src(format=ListFormat.TXT, list_type=ListType.WHITELIST)
    mgr = _manager(fake_db, src, "good.example\nfine.example\n")
    assert (await mgr.refresh_source_detailed(src.source_id)).success
    assert await mgr.get_source_domains(src.source_id) == []
    assert await mgr.get_source_allow_domains(src.source_id) == [
        "fine.example",
        "good.example",
    ]


@pytest.mark.asyncio
async def test_concurrent_refresh_of_one_source_is_refused(fake_db):
    src = _src()
    mgr = _manager(fake_db, src, "||a.example^\n")
    gate = asyncio.Event()

    async def _slow(*_a, **_k):
        await gate.wait()
        return ("||a.example^\n", {})

    mgr._fetch_plain_feed = AsyncMock(side_effect=_slow)
    first = asyncio.create_task(mgr.refresh_source_detailed(src.source_id))
    await asyncio.sleep(0)
    second = await mgr.refresh_source_detailed(src.source_id)
    assert second.error_code == "busy"
    gate.set()
    assert (await first).success


@pytest.mark.asyncio
async def test_transient_failures_are_retried_and_4xx_is_not(monkeypatch):
    mgr = m.DNSFilterManager.__new__(m.DNSFilterManager)
    monkeypatch.setattr(mgr, "FETCH_RETRIES", 2)
    monkeypatch.setattr(mgr, "FETCH_RETRY_BACKOFF_SEC", 0)
    src = _src()
    mgr._fetch_plain_feed = AsyncMock(
        side_effect=[m._TransientFetchError("HTTP 503"), ("body", {})]
    )
    assert await mgr._fetch_with_retry(src, False) == ("body", {})
    assert mgr._fetch_plain_feed.await_count == 2

    mgr._fetch_plain_feed = AsyncMock(side_effect=m.NetworkError("HTTP 404"))
    with pytest.raises(m.NetworkError, match="404"):
        await mgr._fetch_with_retry(src, False)
    assert mgr._fetch_plain_feed.await_count == 1


@pytest.mark.asyncio
async def test_create_source_checks_the_url_and_keeps_auth_fields(fake_db):
    mgr = m.DNSFilterManager.__new__(m.DNSFilterManager)
    mgr._validate_url_not_private = AsyncMock()
    mgr._auto_assign_source_to_zones = AsyncMock()
    mgr.refresh_source_and_apply = AsyncMock()
    req = DNSListSourceCreate(
        name="GSB",
        url="https://feed.example/x",
        enabled=False,
        auth_scheme=SourceAuthScheme.HEADER,
        api_key_secret_ref="feed-key",
    )
    src = await mgr.create_source(req)
    mgr._validate_url_not_private.assert_awaited_once_with("https://feed.example/x")
    assert src.auth_scheme == SourceAuthScheme.HEADER
    assert src.api_key_secret_ref == "feed-key"


@pytest.mark.asyncio
async def test_format_change_resets_state_and_refetches(fake_db):
    src = _src(
        format=ListFormat.TXT, etag='"v1"', content_sha256="a" * 64, domain_count=5000
    )
    mgr = _manager(fake_db, src, None)
    mgr._log_task_exception = MagicMock()
    mgr.refresh_source_and_apply = AsyncMock()
    updated = await mgr.update_source(
        src.source_id, DNSListSourceUpdate(format=ListFormat.ADBLOCK)
    )
    await asyncio.sleep(0)
    assert updated.etag is None and updated.content_sha256 is None
    assert updated.domain_count == 0
    mgr.refresh_source_and_apply.assert_awaited_once_with(src.source_id)


@pytest.mark.asyncio
async def test_refresh_and_apply_renders_only_new_content():
    mgr = m.DNSFilterManager.__new__(m.DNSFilterManager)
    mgr.apply_all_zones = AsyncMock(return_value=True)
    mgr.refresh_source_detailed = AsyncMock(
        return_value=m.SourceRefreshOutcome(True, "Unchanged", changed=False)
    )
    await mgr.refresh_source_and_apply("s")
    mgr.apply_all_zones.assert_not_awaited()
    mgr.refresh_source_detailed = AsyncMock(
        return_value=m.SourceRefreshOutcome(True, "Refreshed", changed=True)
    )
    await mgr.refresh_source_and_apply("s")
    mgr.apply_all_zones.assert_awaited_once()


@pytest.mark.asyncio
async def test_safe_resolver_exempts_only_trusted_hosts(monkeypatch):
    monkeypatch.setattr(
        m, "_get_system_value", lambda key, default, typ=str: "mirror.lan"
    )

    async def _resolve(self, host, port=0, family=0):
        return [{"host": "192.168.1.5", "port": port}]

    monkeypatch.setattr(m.aiohttp.DefaultResolver, "resolve", _resolve)
    resolver = m._SafeResolver()
    assert await resolver.resolve("mirror.lan", 443) == [
        {"host": "192.168.1.5", "port": 443}
    ]
    with pytest.raises(m.ValidationError, match="private IP"):
        await resolver.resolve("evil.example", 443)


class _FakeScheduler:
    def __init__(self):
        self.jobs: dict = {}
        self.added: list = []

    def get_job(self, job_id):
        return self.jobs.get(job_id)

    def add_job(self, func, trigger, id, **kw):
        self.added.append((id, kw.get("next_run_time")))
        self.jobs[id] = SimpleNamespace(trigger=trigger, id=id)


def test_job_clock_survives_the_periodic_sync():
    from api.network.dns_filter import scheduler_tasks as st

    sched = _FakeScheduler()
    last = datetime.now(UTC) - timedelta(hours=2)
    assert st._ensure_interval_job(
        sched, "j", print, [], timedelta(days=1), last, 0, "n", 60
    )
    first_run = sched.added[0][1]
    assert abs((first_run - (last + timedelta(days=1))).total_seconds()) < 1
    for _ in range(3):
        assert not st._ensure_interval_job(
            sched, "j", print, [], timedelta(days=1), last, 0, "n", 60
        )
    assert len(sched.added) == 1
    assert st._ensure_interval_job(
        sched, "j", print, [], timedelta(hours=6), last, 0, "n", 60
    )


def test_overdue_and_never_fetched_sources_run_soon_and_staggered():
    from api.network.dns_filter import scheduler_tasks as st

    sched = _FakeScheduler()
    now = datetime.now(UTC)
    st._ensure_interval_job(sched, "a", print, [], timedelta(hours=1), None, 0, "n", 60)
    st._ensure_interval_job(
        sched, "b", print, [], timedelta(hours=1), now - timedelta(days=3), 2, "n", 60
    )
    (_, run_a), (_, run_b) = sched.added
    assert (run_a - now).total_seconds() < 5
    assert 55 <= (run_b - now).total_seconds() <= 65


def test_real_interval_trigger_exposes_the_interval_compared_on():
    from apscheduler.triggers.interval import IntervalTrigger

    assert IntervalTrigger(seconds=86400).interval == timedelta(days=1)


@pytest.mark.asyncio
async def test_category_sources_are_synced_with_list_sources(monkeypatch):
    from api.network.dns_filter import scheduler_tasks as st

    monkeypatch.setattr(st, "sync_scheduler_jobs", AsyncMock(return_value=2))
    monkeypatch.setattr(st, "sync_category_scheduler_jobs", AsyncMock(return_value=3))
    from api.network.dns_filter.category_manager import category_manager

    monkeypatch.setattr(category_manager, "_initialized", True)
    assert await st.sync_all_source_jobs() == 5


@pytest.mark.asyncio
async def test_each_source_is_one_list_targeting_every_enabling_zone():
    mgr = m.DNSFilterManager.__new__(m.DNSFilterManager)
    feed = DNSListSource(
        source_id="feed-aaaaaaaaaaaa", name="F", url="https://f.example/l"
    )
    allow = DNSListSource(
        source_id="allow-bbbbbbbbbbb",
        name="A",
        url="https://a.example/l",
        list_type=ListType.WHITELIST,
    )
    zones = [
        SimpleNamespace(
            zone_id=z,
            enabled_sources=[feed.source_id, allow.source_id],
            blacklist_enabled=True,
            whitelist_enabled=True,
        )
        for z in ("guest", "iot")
    ]
    mgr.list_zone_assignments = AsyncMock(return_value=zones)
    mgr.get_effective_domains_for_zone = AsyncMock(return_value=(set(), set()))
    mgr.list_assignments = AsyncMock(return_value=[])
    mgr.list_sources = AsyncMock(return_value=[feed, allow])
    mgr.list_device_overrides = AsyncMock(
        return_value=[
            DeviceDNSOverride(device_uuid="dev-x", blocked_sources=[feed.source_id]),
        ]
    )
    store = {feed.source_id: ["ads.example"], allow.source_id: []}
    allowed = {feed.source_id: ["ok.example"], allow.source_id: ["good.example"]}
    mgr._read_source_rules = AsyncMock(
        side_effect=lambda source: (store[source.source_id], allowed[source.source_id])
    )

    lists = await mgr.collect_scoped_domain_lists()
    by_name = {sl.name: sl for sl in lists}
    feed_list = by_name[f"src-{feed.source_id}"]
    assert feed_list.scope == "source" and feed_list.targets == ["guest", "iot"]
    assert feed_list.blacklist == {"ads.example"}
    assert feed_list.excluded_devices == ["dev-x"]
    assert by_name[f"src-{feed.source_id}-allow"].whitelist == {"ok.example"}
    assert by_name[f"src-{allow.source_id}-allow"].scope == "source_allow"
    mgr.get_effective_domains_for_zone.assert_awaited_with(
        "iot", include_sources=False, create=False
    )


def test_scope_order_puts_source_allows_before_policies_and_blocks_after():
    assert SCOPE_ORDER == (
        "device",
        "user",
        "role",
        "zone",
        "source_allow",
        "policy",
        "source",
    )


def test_an_allowed_domain_covers_blocked_subdomains_in_the_same_list(tmp_path):
    gen = UnboundConfigGenerator(
        rpz_directory=str(tmp_path), conf_directory=str(tmp_path), ttl=300
    )
    text = gen._generate_list_rpz_entries(
        blacklist={"ads.example.com", "example.com", "other.example"},
        whitelist={"example.com"},
    )
    assert "ads.example.com CNAME .\n" not in text
    assert "example.com CNAME .\n" not in text.replace("rpz-passthru.", "")
    assert "other.example CNAME ." in text


@pytest.mark.asyncio
async def test_source_lists_are_tagged_per_zone_device_and_always_defined(tmp_path):
    rpz_dir = tmp_path / "rpz"
    conf_dir = tmp_path / "conf.d"
    rpz_dir.mkdir()
    conf_dir.mkdir()
    gen = UnboundConfigGenerator(
        rpz_directory=str(rpz_dir), conf_directory=str(conf_dir), ttl=300
    )
    tags_conf = conf_dir / "rpz-tags.conf"
    zones_conf = conf_dir / "rpz-zones.conf"
    scoped = [
        ScopedDomainList(
            name="src-feed",
            tag="gs_feed",
            scope="source",
            targets=["guest", "nosubnet"],
            blacklist={"ads.example"},
            device_targets=["dev-iot"],
            excluded_devices=["dev-guest"],
        ),
        ScopedDomainList(
            name="src-orphan",
            tag="gs_orphan",
            scope="source",
            targets=["nosubnet"],
            blacklist={"orphan.example"},
        ),
        ScopedDomainList(
            name="src-feed-allow",
            tag="gsa_feed",
            scope="source_allow",
            targets=["guest"],
            whitelist={"ok.example"},
        ),
        ScopedDomainList(
            name="zone-guest",
            tag="gz_guest",
            scope="zone",
            targets=["guest"],
            whitelist={"ads.example"},
        ),
    ]
    with patch(
        "api.network.dns_filter.unbound_config_generator.UNBOUND_TAGS_CONF",
        str(tags_conf),
    ), patch(
        "api.network.dns_filter.unbound_config_generator.UNBOUND_RPZ_CONF",
        str(zones_conf),
    ), patch(
        "api.network.dns_filter.unbound_config_generator.LEGACY_RPZ_CONF",
        str(conf_dir / "legacy.conf"),
    ), patch(
        "api.network.dns_filter.unbound_config_generator.UNBOUND_SAFE_SEARCH_CONF",
        str(conf_dir / "ss.conf"),
    ), patch.object(
        gen, "generate_all_category_rpz", AsyncMock()
    ):
        ok = await gen.generate_full_config(
            policies=[],
            assignments=[],
            zone_subnets={"guest": ["10.0.0.0/24"], "iot": ["10.0.1.0/24"]},
            device_ips={"dev-guest": "10.0.0.9", "dev-iot": "10.0.1.9"},
            category_domains={},
            user_device_ips={},
            scoped_lists=scoped,
        )
    assert ok
    zones_text = zones_conf.read_text()
    order = [
        ln.split('"')[1]
        for ln in zones_text.splitlines()
        if ln.strip().startswith("name:")
    ]
    assert order == [
        "zone-guest.rpz",
        "src-feed-allow.rpz",
        "src-feed.rpz",
        "src-orphan.rpz",
    ]
    tags_text = tags_conf.read_text()
    define_line = next(
        ln for ln in tags_text.splitlines() if ln.strip().startswith("define-tag:")
    )
    assert "gs_orphan" in define_line and "gs_feed" in define_line
    lines = {
        ln.split(":", 1)[1].strip().split(" ", 1)[0]: ln
        for ln in tags_text.splitlines()
        if ln.strip().startswith("access-control-tag:")
    }
    assert "gs_feed" in lines["10.0.0.0/24"]
    assert "gs_feed" in lines["10.0.1.9"]
    assert "gs_feed" not in lines["10.0.0.9"]
    assert "gz_guest" in lines["10.0.0.9"]


@pytest.mark.asyncio
async def test_rollback_restores_conf_files_and_skips_lbu(tmp_path, monkeypatch):
    import importlib

    ucg = importlib.import_module("api.network.dns_filter.unbound_config_generator")

    writes: list[tuple[str, bool]] = []

    async def _write(path, content, commit=True, **_kw):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        writes.append((path.name, commit))

    lbu = MagicMock()
    monkeypatch.setattr(ucg, "_atomic_write", _write)
    monkeypatch.setattr(ucg, "schedule_lbu_commit_debounced", lbu)
    conf = tmp_path / "conf.d"
    conf.mkdir()
    (conf / "rpz-tags.conf").write_text("OLD\n", encoding="utf-8")
    gen = UnboundConfigGenerator(
        rpz_directory=str(tmp_path / "rpz"), conf_directory=str(conf)
    )

    gen.begin_transaction()
    await gen._atomic_write(conf / "rpz-tags.conf", "NEW\n")
    await gen._atomic_write(conf / "rpz-new.conf", "X\n")
    await gen._atomic_write(tmp_path / "rpz" / "zone.rpz", "Z\n")
    assert all(commit is False for _n, commit in writes)
    assert await gen.rollback_transaction() == 3
    assert (conf / "rpz-tags.conf").read_text() == "OLD\n"
    assert (conf / "rpz-new.conf").read_text().startswith("#")
    assert not (tmp_path / "rpz" / "zone.rpz").exists()
    lbu.assert_not_called()

    gen.begin_transaction()
    await gen._atomic_write(conf / "rpz-tags.conf", "NEW\n")
    await gen.commit_transaction()
    lbu.assert_called_once()
    assert (conf / "rpz-tags.conf").read_text() == "NEW\n"


@pytest.mark.asyncio
async def test_lookup_walks_lists_in_resolver_order_with_suffix_match(monkeypatch):
    from api.network.dns_filter import domain_lookup as dl
    from api.network.dns_filter.category_manager import category_manager
    from api.network.dns_filter.manager import dns_filter_manager

    lists = [
        ScopedDomainList(
            name="src-feed",
            tag="gs",
            scope="source",
            targets=["guest", "iot"],
            blacklist={"example.com"},
        ),
        ScopedDomainList(
            name="zone-guest",
            tag="gz",
            scope="zone",
            targets=["guest"],
            whitelist={"cdn.example.com"},
        ),
    ]
    monkeypatch.setattr(
        dns_filter_manager, "collect_scoped_domain_lists", AsyncMock(return_value=lists)
    )
    monkeypatch.setattr(
        dns_filter_manager,
        "list_zone_assignments",
        AsyncMock(
            return_value=[
                SimpleNamespace(zone_id="guest"),
                SimpleNamespace(zone_id="iot"),
            ]
        ),
    )
    monkeypatch.setattr(category_manager, "list_policies", AsyncMock(return_value=[]))
    monkeypatch.setattr(
        category_manager, "list_policy_assignments", AsyncMock(return_value=[])
    )

    guest = await dl.explain_domain("img.cdn.example.com", zone_id="guest")
    assert guest.whitelisted and guest.source == "zone:zone-guest"
    assert guest.matched_entry == "cdn.example.com"

    iot = await dl.explain_domain("img.cdn.example.com", zone_id="iot")
    assert iot.blocked and iot.source == "source:src-feed"
    assert iot.matched_entry == "example.com"

    anywhere = await dl.explain_domain("img.cdn.example.com")
    assert anywhere.blocked and anywhere.zone_id == "iot"
    assert {z["zone_id"]: z["blocked"] for z in anywhere.per_zone} == {
        "guest": False,
        "iot": True,
    }


@pytest.mark.asyncio
async def test_conditional_trigger_window_opens_once(monkeypatch):
    from api.network.dns_filter import conditional_manager as cm

    seen: set = set()

    class _Client:
        async def set(self, key, value, ex=None, nx=False):
            assert nx and ex
            if key in seen:
                return None
            seen.add(key)
            return True

    monkeypatch.setattr(
        cm, "db", SimpleNamespace(redis_backend=SimpleNamespace(client=_Client()))
    )
    assert await cm._acquire_trigger_window("k") is True
    assert await cm._acquire_trigger_window("k") is False
