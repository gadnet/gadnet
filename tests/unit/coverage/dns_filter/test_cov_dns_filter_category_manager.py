import asyncio
import importlib
import os
import sys
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_dns_filter_helpers import FakeAudit, fake_db  # noqa: F401

from api.core.database_keys import DatabaseKeys
from api.core.exceptions import (
    HTTPConflictError,
    NotFoundError,
    StorageError,
    ValidationError,
)
from api.network.dns_filter.models import (
    CategoryAction,
    CategoryRule,
    CategorySource,
    CategorySourceCreate,
    CategorySourceFormat,
    CategorySourceUpdate,
    DomainCategory,
    DomainFilterPolicyCreate,
    DomainFilterPolicyUpdate,
    OverrideDirection,
    PolicyAssignmentCreate,
    PolicyAssignmentScope,
)

cmod = importlib.import_module("api.network.dns_filter.category_manager")


@pytest.mark.parametrize("failure", [None, "scan", "missing", "malformed"])
async def test_dns_preview_topology_requires_complete_primary_redis(
    monkeypatch, failure
):
    storage = importlib.import_module("api.network.dns_filter._storage")
    conditional = importlib.import_module("api.network.dns_filter.conditional_manager")
    monkeypatch.setattr(
        conditional.conditional_block_manager, "_is_flat_mode", lambda: False
    )
    zone_key = "network_zone:guest"
    device_key = "zone_assignment:example"
    zones = {
        zone_key: {
            "zone_id": "guest",
            "zone_name": "Guest",
            "zone_type": "guest",
            "vlan_id": 25,
            "subnet": "192.0.2.0/28",
            "interface_name": "eth1.25",
            "bridge_name": "br-guest",
            "created_at": "2026-01-01T00:00:00Z",
            "last_modified": "2026-01-01T00:00:00Z",
        }
    }
    assignment = {
        "assignment_id": "example",
        "device_mac": "02:00:00:00:00:09",
        "device_name": "Test device",
        "zone_id": "guest",
        "assigned_by": "test",
        "assigned_at": "2026-01-01T00:00:00Z",
    }
    rows = {
        **zones,
        device_key: {"is_active": True} if failure == "malformed" else assignment,
        "zone_assignment:inactive": {
            **assignment,
            "assignment_id": "inactive",
            "is_active": False,
        },
    }
    if failure == "missing":
        rows.pop(device_key)

    async def scan(*, cursor, match, count):
        assert cursor == 0 and count == 1000
        if match == "network_zone:*":
            return 0, [zone_key]
        assert match == "zone_assignment:*"
        if failure == "scan":
            raise OSError("Unconfirmed assignment scan")
        return 0, [device_key, "zone_assignment:inactive"]

    db = SimpleNamespace(
        scan_primary=AsyncMock(side_effect=scan),
        mget_primary=AsyncMock(
            side_effect=lambda keys: [rows.get(key) for key in keys]
        ),
    )
    monkeypatch.setattr(storage, "db", db)
    manager = cmod.CategoryManager()
    if failure:
        with pytest.raises(ExceptionGroup):
            await manager._confirmed_zone_tag_inputs()
        return
    subnets, devices = await manager._confirmed_zone_tag_inputs()
    assert subnets == {"guest": ["192.0.2.0/28"]}
    assert [row.assignment_id for row in devices] == ["example"]
    assert db.scan_primary.await_count == 2
    assert db.mget_primary.await_count == 2


@pytest.mark.parametrize("browser_unavailable", [False, True])
async def test_dns_preview_reads_browser_sessions_concurrently(
    monkeypatch, browser_unavailable
):
    manager = cmod.CategoryManager()
    topology_started = asyncio.Event()
    browser_started = asyncio.Event()

    async def topology():
        topology_started.set()
        await asyncio.wait_for(browser_started.wait(), timeout=1)
        return {"guest": ["192.0.2.0/28"]}, []

    async def browser_addresses(*, require_complete):
        assert require_complete
        browser_started.set()
        await asyncio.wait_for(topology_started.wait(), timeout=1)
        if browser_unavailable:
            raise StorageError("Browser evidence unavailable")
        return [("kid", "192.0.2.2"), ("kid", "192.0.2.3"), ("guest", "192.0.2.4")]

    monkeypatch.setattr(manager, "_confirmed_zone_tag_inputs", topology)
    monkeypatch.setattr(
        manager,
        "_dns_device_owner_inputs",
        AsyncMock(return_value=([], {"kid": ["192.0.2.2"]}, {})),
    )
    monkeypatch.setattr(manager, "_certificate_devices_for_dns_tags", AsyncMock())
    monkeypatch.setattr(manager, "_add_session_ips", AsyncMock())
    monkeypatch.setattr("api.browser.store.live_browser_addresses", browser_addresses)

    if browser_unavailable:
        with pytest.RaisesGroup(StorageError):
            await manager._build_zone_inputs(confirm_topology=True)
    else:
        zones, devices, users = await manager._build_zone_inputs(confirm_topology=True)
        assert zones == {"guest": ["192.0.2.0/28"]}
        assert devices == {}
        assert users == {"kid": ["192.0.2.2", "192.0.2.3"], "guest": ["192.0.2.4"]}


@pytest.mark.parametrize("stored", [None, {}, ["example.com"]])
async def test_confirmed_category_read_distinguishes_missing_domains(
    monkeypatch, stored
):
    manager = cmod.CategoryManager()
    source = CategorySource(
        category=DomainCategory.MALWARE,
        name="Test",
        source_url="https://example.com/domains",
        domain_count=1,
    )
    sources = AsyncMock(return_value=[source])
    values = AsyncMock(return_value=[stored])
    monkeypatch.setattr(manager, "list_category_sources", sources)
    monkeypatch.setattr(cmod, "db", SimpleNamespace(mget_confirmed_records=values))

    if isinstance(stored, list):
        assert await manager.get_category_domains(
            DomainCategory.MALWARE, require_complete=True
        ) == {"example.com"}
    else:
        with pytest.raises(ValueError, match="domains are unavailable"):
            await manager.get_category_domains(
                DomainCategory.MALWARE, require_complete=True
            )
    sources.assert_awaited_once_with(
        category=DomainCategory.MALWARE, require_complete=True
    )
    values.assert_awaited_once_with(
        [DatabaseKeys.dns_category_domains_key("malware", source.source_id)]
    )


class FakeGenerator:
    def __init__(self):
        self.reload_pending = False
        self.changed_paths = set()
        self.calls: list = []
        self.full_ok = True
        self.check = (True, "ok")
        self.reload_ok = True
        self.cleared = False
        self.relay_changed = False

    def begin_transaction(self):
        self.calls.append("begin")

    async def commit_transaction(self):
        self.calls.append("commit")

    async def rollback_transaction(self):
        self.calls.append("rollback")

    async def generate_interfaces_config(self, listen, netblocks, zones):
        self.calls.append(("interfaces", list(listen), list(netblocks)))
        return True

    async def clear_safe_search_if_active(self):
        return self.cleared

    async def check_config(self, *, only_if_changed=False):
        self.calls.append("check")
        return self.check

    async def reload_unbound(self):
        self.calls.append("reload")
        return self.reload_ok

    async def sync_private_relay_config(self, enabled, doh_canary, doh_hostnames):
        self.calls.append(("relay", enabled))
        if isinstance(self.relay_changed, Exception):
            raise self.relay_changed
        return self.relay_changed

    async def generate_full_config(self, **kwargs):
        self.calls.append(("full", kwargs))
        self.reload_pending = True
        return self.full_ok


class FakeHttpResponse:
    def __init__(self, status=200, body=b"", headers=None):
        self.status = status
        self.reason = "R"
        self.headers = headers or {}
        self._body = body

    async def read(self):
        return self._body

    async def text(self):
        return self._body.decode()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class FakeHttpSession:
    def __init__(self, response):
        self.response = response
        self.closed = False

    def get(self, url, **kw):
        return self.response

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        self.closed = True
        return False

    async def close(self):
        self.closed = True


@pytest.fixture
def env(fake_db, monkeypatch):  # noqa: F811
    from api.updates import policy_catalog

    monkeypatch.setattr(
        policy_catalog, "category_snapshot", AsyncMock(return_value=None)
    )
    gen = FakeGenerator()
    monkeypatch.setattr(cmod, "unbound_config_generator", gen)
    events = importlib.import_module("api.browser.events")
    dirty: list = []
    monkeypatch.setattr(
        events, "notify_browser_policy_dirty", lambda reason: dirty.append(reason)
    )
    mm = importlib.import_module("api.network.dns_filter.manager")
    settings = SimpleNamespace(
        safe_search_zones=[],
        safe_search_device_uuids=[],
        safe_search_usernames=[],
        safe_search_roles=[],
        safe_search_router_wide=False,
        safe_search_youtube_strict=False,
    )
    fake_dfm = SimpleNamespace(
        _initialized=True,
        collect_scoped_domain_lists=AsyncMock(return_value=[]),
        get_settings=AsyncMock(return_value=settings),
        list_sources=AsyncMock(return_value=[]),
    )
    monkeypatch.setattr(mm, "dns_filter_manager", fake_dfm)
    cond = importlib.import_module("api.network.dns_filter.conditional_manager")
    monkeypatch.setattr(
        cond.conditional_block_manager,
        "get_tag_requirements",
        AsyncMock(return_value=({}, {})),
    )
    zm = importlib.import_module("api.network.zones.manager")
    zones = SimpleNamespace(
        list_zones=AsyncMock(return_value=[]),
        get_zone_devices=AsyncMock(return_value=[]),
    )
    monkeypatch.setattr(zm, "zone_manager", zones)
    plan = SimpleNamespace(
        listen_ips=["10.0.2.1", "192.168.1.1"], source_cidrs=["10.0.2.0/24"]
    )
    ez = importlib.import_module("api.network.dns_filter.encrypted_dns_zones")
    monkeypatch.setattr(ez, "build_listener_plan", lambda *a, **k: plan)
    monkeypatch.setattr(ez, "load_zone_net_info", AsyncMock(return_value={}))
    audit = FakeAudit()
    al = importlib.import_module("api.infrastructure.logging.audit_logger")
    monkeypatch.setattr(al, "audit_logger", audit)
    mgr = cmod.CategoryManager()
    return SimpleNamespace(
        mgr=mgr,
        db=fake_db,
        gen=gen,
        dirty=dirty,
        dfm=fake_dfm,
        zones=zones,
        audit=audit,
    )


async def _source(env, **kw):
    base = {
        "category": DomainCategory.ADULT,
        "name": "UT1 adult",
        "source_url": "https://lists.example.com/adult.txt",
        "source_format": CategorySourceFormat.TXT,
    }
    base.update(kw)
    src = CategorySource(**base)
    await env.mgr._save_category_source(src)
    return src


def _policy_create(**kw):
    base = {
        "name": "Kids",
        "category_rules": [
            CategoryRule(category=DomainCategory.ADULT, action=CategoryAction.BLOCK)
        ],
    }
    base.update(kw)
    return DomainFilterPolicyCreate(**base)


def test_parse_mf_register_and_safe_search_targets():
    xml = (
        "<r><AdresDomeny>WWW.Kasyno.Example</AdresDomeny>"
        "<AdresDomeny> m.bet.example. </AdresDomeny>"
        "<AdresDomeny>www.example</AdresDomeny><AdresDomeny>!!</AdresDomeny></r>"
    )
    assert cmod.parse_mf_register(xml) == [
        "bet.example",
        "kasyno.example",
        "www.example",
    ]
    pol = SimpleNamespace(policy_id="p", enabled=True, safe_search=True)
    off = SimpleNamespace(policy_id="q", enabled=True, safe_search=False)
    a = [
        SimpleNamespace(
            enabled=True,
            policy_id="p",
            zone_id="z",
            device_uuid=None,
            username=None,
            role=None,
        ),
        SimpleNamespace(
            enabled=True,
            policy_id="p",
            zone_id=None,
            device_uuid="d",
            username=None,
            role=None,
        ),
        SimpleNamespace(
            enabled=True,
            policy_id="p",
            zone_id=None,
            device_uuid=None,
            username="u",
            role="r",
        ),
        SimpleNamespace(
            enabled=False,
            policy_id="p",
            zone_id="x",
            device_uuid=None,
            username=None,
            role="x",
        ),
        SimpleNamespace(
            enabled=True,
            policy_id="q",
            zone_id="y",
            device_uuid=None,
            username=None,
            role="y",
        ),
    ]
    assert cmod.safe_search_targets([pol, off], a) == ({"z"}, {"d"}, {"u"})
    assert cmod.safe_search_role_targets([pol, off], a) == {"r"}


@pytest.mark.skipif(os.name != "posix", reason="requires flock")
async def test_cross_process_apply_lock(env, monkeypatch, tmp_path):
    record = AsyncMock()
    monkeypatch.setattr(cmod, "record_policy_apply", record)
    monkeypatch.setattr(cmod, "_APPLY_LOCK_DIR", tmp_path)
    monkeypatch.setattr(cmod, "_APPLY_LOCK_WAIT_SECONDS", 0)
    holder = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "import fcntl, os, sys; "
        "fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY); "
        "fcntl.flock(fd, fcntl.LOCK_EX); print('locked', flush=True); "
        "sys.stdin.read()",
        str(tmp_path),
        stdout=asyncio.subprocess.PIPE,
        stdin=asyncio.subprocess.PIPE,
    )
    try:
        assert holder.stdout is not None
        assert await asyncio.wait_for(holder.stdout.readline(), 5) == b"locked\n"
        ok, message = await env.mgr.apply_category_config({}, {}, {})
        assert not ok and "busy" in message
        assert env.gen.calls == [] and env.dirty == []
        record.assert_not_awaited()
    finally:
        if holder.returncode is None:
            holder.terminate()
            await holder.wait()

    assert (await env.mgr.apply_category_config({}, {}, {}))[0]


@pytest.mark.skipif(os.name != "posix", reason="requires flock")
async def test_apply_refuses_a_symlink_lock_directory(env, monkeypatch, tmp_path):
    alias = tmp_path / "alias"
    alias.symlink_to(tmp_path, target_is_directory=True)
    monkeypatch.setattr(cmod, "_APPLY_LOCK_DIR", alias)

    ok, message = await env.mgr.apply_category_config({}, {}, {})

    assert not ok and "Cannot lock Unbound configuration" in message
    assert env.gen.calls == []


def test_log_task_exception():
    loop = asyncio.new_event_loop()
    try:
        fut = loop.create_future()
        fut.set_exception(ValueError("x"))
        cmod._log_task_exception(fut)
        done = loop.create_future()
        done.cancel()
        cmod._log_task_exception(done)
        assert fut.done() and done.cancelled()
    finally:
        loop.close()


async def test_initialize_creates_templates(env):
    assert await env.mgr.initialize() is True
    templates = await env.mgr.list_policy_templates()
    assert {t.policy_id for t in templates} == {
        "template_security_only",
        "template_child_safe",
        "template_productivity",
        "template_guest",
    }
    assert await env.mgr.initialize() is True
    await env.mgr.shutdown()
    assert env.mgr._http_session is None
    broken = cmod.CategoryManager()
    broken._create_default_templates = AsyncMock(side_effect=RuntimeError("x"))
    assert await broken.initialize() is False
    await broken.shutdown()


async def test_category_source_crud(env, monkeypatch):
    refresh = AsyncMock(return_value=(True, "ok"))
    monkeypatch.setattr(env.mgr, "refresh_category_source_and_apply", refresh)
    src = await env.mgr.create_category_source(
        CategorySourceCreate(
            category=DomainCategory.GAMBLING,
            name="MF",
            source_url="https://hazard.example/api/Register",
            source_format=CategorySourceFormat.MF_REGISTER,
        )
    )
    await asyncio.sleep(0)
    refresh.assert_awaited_once_with(src.source_id)
    other = await _source(env)
    assert [
        s.source_id for s in await env.mgr.list_category_sources(DomainCategory.ADULT)
    ] == [other.source_id]
    assert len(await env.mgr.list_category_sources()) == 2
    assert await env.mgr.update_category_source("x", CategorySourceUpdate()) is None
    upd = await env.mgr.update_category_source(
        src.source_id, CategorySourceUpdate(enabled=False)
    )
    assert upd.enabled is False
    assert await env.mgr.delete_category_source("x") is False
    assert await env.mgr.delete_category_source(src.source_id) is True
    assert await env.mgr.get_category_source(src.source_id) is None


async def test_refresh_category_source_paths(env, monkeypatch):
    monkeypatch.setattr(cmod, "validate_and_pin", lambda url: ("1.2.3.4",))
    monkeypatch.setattr(cmod, "make_pinned_aiohttp_connector", lambda pinned: None)
    responses: list = []
    fake_aiohttp = SimpleNamespace(
        ClientSession=lambda **kw: FakeHttpSession(responses.pop(0)),
        ClientTimeout=lambda **kw: None,
    )
    monkeypatch.setattr(cmod, "aiohttp", fake_aiohttp)
    assert await env.mgr.refresh_category_source("missing") == (
        False,
        "Source not found",
    )
    off = await _source(env, enabled=False)
    assert await env.mgr.refresh_category_source(off.source_id) == (
        False,
        "Source is disabled",
    )
    src = await _source(env)
    responses.append(FakeHttpResponse(200, b"a.example\nb.example\n"))
    ok, msg = await env.mgr.refresh_category_source(src.source_id)
    assert ok and msg == "Refreshed: 2 domains"
    assert await env.mgr.get_category_domains(DomainCategory.ADULT) == {
        "a.example",
        "b.example",
    }
    domain_key = cmod.DatabaseKeys.dns_category_domains_key(
        src.category.value, src.source_id
    )
    original_source = await env.mgr.get_category_source(src.source_id)
    set_value = env.db.set

    async def refuse_domain_write(key, value, **kwargs):
        if key == domain_key:
            return False
        return await set_value(key, value, **kwargs)

    responses.append(FakeHttpResponse(200, b"replacement.example\n"))
    with monkeypatch.context() as scoped:
        scoped.setattr(env.db, "set", refuse_domain_write)
        ok, msg = await env.mgr.refresh_category_source(src.source_id)
    assert not ok and "write was not confirmed" in msg
    failed_source = await env.mgr.get_category_source(src.source_id)
    assert failed_source.last_refresh == original_source.last_refresh
    assert failed_source.domain_count == 2

    responses.append(FakeHttpResponse(302, headers={"Location": "http://10.0.0.1"}))
    ok, msg = await env.mgr.refresh_category_source(src.source_id)
    assert not ok and "redirects disabled" in msg
    responses.append(FakeHttpResponse(500))
    assert (await env.mgr.refresh_category_source(src.source_id))[1] == "HTTP 500: R"
    responses.append(FakeHttpResponse(200, b"x", {"Content-Length": str(10**10)}))
    assert "too large" in (await env.mgr.refresh_category_source(src.source_id))[1]
    responses.append(FakeHttpResponse(200, b"# nothing\n"))
    assert "No domains" in (await env.mgr.refresh_category_source(src.source_id))[1]
    row = await env.mgr.get_category_source(src.source_id)
    assert row.domain_count == 2 and "No domains" in row.last_error
    monkeypatch.setattr(cmod, "validate_and_pin", lambda url: None)
    assert "SSRF" in (await env.mgr.refresh_category_source(src.source_id))[1]
    lock = env.mgr._refresh_locks[src.source_id]
    await lock.acquire()
    try:
        assert (
            "already running"
            in (await env.mgr.refresh_category_source(src.source_id))[1]
        )
    finally:
        lock.release()


async def test_refresh_ut1_hash_and_parse(env, monkeypatch):
    monkeypatch.setattr(cmod, "validate_and_pin", lambda url: ("1.2.3.4",))
    monkeypatch.setattr(cmod, "make_pinned_aiohttp_connector", lambda pinned: None)
    monkeypatch.setattr(
        cmod,
        "aiohttp",
        SimpleNamespace(
            ClientSession=lambda **kw: FakeHttpSession(FakeHttpResponse(200, b"tgz")),
            ClientTimeout=lambda **kw: None,
        ),
    )

    def _bad_hash(content, url):
        raise ValueError("sha256 mismatch")

    monkeypatch.setattr(cmod, "verify_ut1_archive_hash", _bad_hash)
    src = await _source(env, source_format=CategorySourceFormat.UT1)
    ok, msg = await env.mgr.refresh_category_source(src.source_id)
    assert not ok and msg.startswith("sha256 mismatch")

    monkeypatch.setattr(cmod, "verify_ut1_archive_hash", lambda c, u: True)
    monkeypatch.setattr(cmod, "detect_ut1_format", lambda c: True)
    monkeypatch.setattr(
        cmod, "parse_ut1_archive", lambda c, cats: {"adult": ["p.example"]}
    )
    ok, msg = await env.mgr.refresh_category_source(src.source_id)
    assert ok and msg == "Refreshed: 1 domains"


async def test_parse_category_content_formats(env, monkeypatch):
    monkeypatch.setattr(cmod, "detect_ut1_format", lambda c: True)
    monkeypatch.setattr(cmod, "parse_ut1_archive", lambda c, cats: {})
    monkeypatch.setattr(cmod, "parse_ut1_single_category", lambda c, n: ["s.example"])
    assert await env.mgr._parse_category_content(
        b"x", CategorySourceFormat.UT1, "adult"
    ) == ["s.example"]
    monkeypatch.setattr(cmod, "detect_ut1_format", lambda c: False)
    with pytest.raises(ValidationError):
        await env.mgr._parse_category_content(b"x", CategorySourceFormat.UT1, "adult")
    xml = "<AdresDomeny>bet.example</AdresDomeny>"
    assert await env.mgr._parse_category_content(
        xml, CategorySourceFormat.MF_REGISTER, "gambling"
    ) == ["bet.example"]
    assert await env.mgr._parse_category_content(
        "||ads.example^\n", CategorySourceFormat.ADBLOCK, "ads"
    ) == ["ads.example"]


async def test_refresh_and_apply(env, monkeypatch):
    monkeypatch.setattr(
        env.mgr, "refresh_category_source", AsyncMock(return_value=(True, "ok"))
    )
    monkeypatch.setattr(
        env.mgr, "_trigger_reapply", AsyncMock(return_value=(False, "bad"))
    )
    assert await env.mgr.refresh_category_source_and_apply("s") == (
        True,
        "ok (resolver re-apply failed: bad)",
    )


async def test_apply_without_policies(env, monkeypatch):
    ok, msg = await env.mgr.apply_category_config({"trusted": ["10.0.1.0/24"]}, {}, {})
    assert ok and msg == "No active policies to apply"
    iface = [c for c in env.gen.calls if c[0] == "interfaces"][0]
    assert iface[1] == ["10.0.2.1@5335"] or iface[1][0].startswith("10.0.2.1@")
    assert "10.0.1.0/24" in iface[2]
    assert env.dirty == ["dns_reapply"]

    env.gen.cleared = True
    ok, msg = await env.mgr.apply_category_config({}, {}, {})
    assert msg == "SafeSearch cleared; no active policies to apply"
    env.gen.cleared = False
    env.gen.relay_changed = True
    ok, msg = await env.mgr.apply_category_config({}, {}, {})
    assert msg == "Private Relay setting applied; no active policies"
    env.gen.relay_changed = False
    env.gen.reload_pending = True
    ok, msg = await env.mgr.apply_category_config({}, {}, {})
    assert msg == "Front listeners applied; no active policies"
    env.gen.reload_pending = True
    env.gen.reload_ok = False
    assert await env.mgr.apply_category_config({}, {}, {}) == (
        False,
        "Failed to reload Unbound",
    )
    env.gen.check = (False, "bad")
    ok, msg = await env.mgr.apply_category_config({}, {}, {})
    assert not ok and "validation failed" in msg


@pytest.mark.parametrize("state", ["unchanged", "reloaded", "failed"])
async def test_record_completed_apply_under_lock(env, monkeypatch, state):
    env.gen.reload_pending = state != "unchanged"
    env.gen.reload_ok = state != "failed"
    called = []

    async def record(observed, duration_ms):
        assert cmod._APPLY_LOCK.locked()
        assert duration_ms >= 0
        assert "commit" in env.gen.calls
        assert ("reload" in env.gen.calls) == (state != "unchanged")
        assert env.dirty == ([] if state == "failed" else ["dns_reapply"])
        called.append(observed)

    monkeypatch.setattr(cmod, "record_policy_apply", record)
    ok, _ = await env.mgr.apply_category_config({}, {}, {})

    assert ok == (state != "failed")
    assert called == [state]


async def test_apply_with_policies(env, monkeypatch):
    await _source(env)
    await env.db.set(
        DatabaseKeys.dns_category_domains_key(
            "adult", (await env.mgr.list_category_sources())[0].source_id
        ),
        ["porn.example"],
    )
    pol = await env.mgr.create_policy(_policy_create(safe_search=True))
    env.mgr._trigger_reapply = AsyncMock(return_value=(True, "ok"))
    await env.mgr.assign_policy(
        PolicyAssignmentCreate(policy_id=pol.policy_id, scope="role", role="child")
    )
    env.dfm.collect_scoped_domain_lists.return_value = [
        SimpleNamespace(blacklist={"a"}, whitelist=set(), targets=["*"])
    ]
    cond = importlib.import_module("api.network.dns_filter.conditional_manager")
    monkeypatch.setattr(
        cond.conditional_block_manager,
        "get_tag_requirements",
        AsyncMock(return_value=({"r": "cond_r"}, {"10.0.0.5": ["cond_r"]})),
    )
    roles = importlib.import_module("api.auth.roles.store")
    monkeypatch.setattr(
        roles.role_store,
        "dns_members_by_role",
        AsyncMock(return_value={"child": {"kid"}}),
    )
    ok, msg = await env.mgr.apply_category_config(
        {"trusted": ["10.0.1.0/24"]}, {}, {"kid": ["10.0.1.5"]}
    )
    assert ok and "1 policies" in msg and "1 lists (1 for every client)" in msg
    full = [c for c in env.gen.calls if c[0] == "full"][0][1]
    assert full["role_ips"] == {"child": ["10.0.1.5"]}
    assert full["safe_search_roles"] == ["child"]
    assert full["conditional_tag_mapping"] == {"r": "cond_r"}
    assert env.mgr.last_apply_reloaded is True
    env.gen.full_ok = True
    env.gen.reload_pending = False

    async def _no_change(**kw):
        return True

    env.gen.generate_full_config = _no_change
    ok, _ = await env.mgr.apply_category_config({}, {}, {})
    assert ok and env.mgr.last_apply_reloaded is False


async def test_conditional_only_rules_use_full_config_transaction(env, monkeypatch):
    tags = {"rule": "conditional_rule"}
    scopes = {"192.0.2.0/24": ["conditional_rule"]}
    load_tags = AsyncMock(return_value=(tags, scopes))
    read_categories = AsyncMock()
    monkeypatch.setattr(env.mgr, "_get_all_category_domains", read_categories)

    ok, _ = await env.mgr.apply_category_config(
        {}, {}, {}, load_conditional_tags=load_tags
    )

    assert ok
    assert env.gen.calls[-3:] == ["check", "commit", "reload"]
    full = next(call[1] for call in env.gen.calls if call[0] == "full")
    assert full["conditional_tag_mapping"] == tags
    assert full["conditional_ip_tag_assignments"] == scopes
    read_categories.assert_not_awaited()


async def test_no_policy_listener_write_failure_rolls_back(env, monkeypatch):
    monkeypatch.setattr(
        env.gen, "generate_interfaces_config", AsyncMock(return_value=False)
    )

    assert await env.mgr.apply_category_config({}, {}, {}) == (
        False,
        "Failed to generate Unbound configuration",
    )
    assert env.gen.calls[-1] == "rollback"
    assert "commit" not in env.gen.calls and "reload" not in env.gen.calls


async def test_no_policy_validation_failure_keeps_transaction_uncommitted(env):
    env.gen.changed_paths = {"interfaces.conf"}
    env.gen.check = (False, "bad listener")

    assert await env.mgr.apply_category_config({}, {}, {}) == (
        False,
        "Configuration validation failed: bad listener",
    )
    assert env.gen.calls[-2:] == ["check", "rollback"]
    assert "commit" not in env.gen.calls


async def test_cancelled_config_apply_rolls_back(env, monkeypatch):
    started = asyncio.Event()

    async def write_interfaces(*args):
        started.set()
        await asyncio.Future()

    monkeypatch.setattr(env.gen, "generate_interfaces_config", write_interfaces)
    task = asyncio.create_task(env.mgr.apply_category_config({}, {}, {}))
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert env.gen.calls[-1] == "rollback"
    assert "commit" not in env.gen.calls and "reload" not in env.gen.calls


@pytest.mark.parametrize("method", ["get_settings", "collect_scoped_domain_lists"])
async def test_unavailable_policy_inputs_leave_unbound_untouched(env, method):
    getattr(env.dfm, method).side_effect = RuntimeError("policy input unavailable")
    env.gen.cleared = True

    assert await env.mgr.apply_category_config({}, {}, {}) == (
        False,
        "policy input unavailable",
    )
    assert env.gen.calls == [] and env.dirty == []


async def test_corrupt_stored_policy_refuses_publication(env):
    await env.db.set(DatabaseKeys.dns_policy_key("broken"), {"priority": "invalid"})

    ok, message = await env.mgr.apply_category_config({}, {}, {})

    assert not ok and "invalid value" in message
    assert env.gen.calls == [] and env.dirty == []


async def test_apply_failures_roll_back(env):
    await env.mgr.create_policy(_policy_create())
    env.gen.full_ok = False
    assert await env.mgr.apply_category_config({}, {}, {}) == (
        False,
        "Failed to generate Unbound configuration",
    )
    assert "rollback" in env.gen.calls
    env.gen.full_ok = True
    env.gen.check = (False, "syntax")
    ok, msg = await env.mgr.apply_category_config({}, {}, {})
    assert not ok and "syntax" in msg
    env.gen.check = (True, "")
    env.gen.reload_ok = False
    assert await env.mgr.apply_category_config({}, {}, {}) == (
        False,
        "Failed to reload Unbound",
    )
    env.gen.relay_changed = RuntimeError("relay")
    env.gen.reload_ok = True
    assert await env.mgr.apply_category_config({}, {}, {}) == (False, "relay")
    assert env.gen.calls[-1] == "rollback"
    env.gen.relay_changed = False

    async def _boom(**kw):
        raise RuntimeError("generator crashed")

    env.gen.generate_full_config = _boom
    assert await env.mgr.apply_category_config({}, {}, {}) == (
        False,
        "generator crashed",
    )


async def test_build_front_inputs_variants(env, monkeypatch):
    cfg = SimpleNamespace(
        network=SimpleNamespace(
            ROUTER_SUBNET="192.168.1.0/24",
            IPV6_ENABLED=True,
            IPV6_ULA_PREFIX="fd00::/48",
            ROUTER_IP="192.168.1.1",
        ),
        dns=SimpleNamespace(DNS_POLICY_FRONT_ENABLED=True, UNBOUND_FRONT_PORT=5335),
    )
    config = importlib.import_module("api.core.config")
    monkeypatch.setattr(config, "get_config", lambda: cfg)
    env.zones.list_zones.return_value = [SimpleNamespace(gateway_v6="fd00:1::1")]
    listen, nets = await cmod.CategoryManager._build_front_inputs(
        {"z": ["10.0.1.0/24", "0.0.0.0/0"]}
    )
    assert listen == ["10.0.2.1@5335", "fd00:1::1@5335"]
    assert nets == ["192.168.1.0/24", "10.0.1.0/24", "fd00::/48", "10.0.2.0/24"]
    ez = importlib.import_module("api.network.dns_filter.encrypted_dns_zones")

    def _boom(*a, **k):
        raise RuntimeError("no plan")

    monkeypatch.setattr(ez, "build_listener_plan", _boom)
    env.zones.list_zones.side_effect = RuntimeError("no zones")
    listen, _ = await cmod.CategoryManager._build_front_inputs({})
    assert listen == []
    cfg.dns.DNS_POLICY_FRONT_ENABLED = False
    assert (await cmod.CategoryManager._build_front_inputs({}))[0] == []


async def test_build_zone_inputs(env, monkeypatch):
    cond = importlib.import_module("api.network.dns_filter.conditional_manager")
    monkeypatch.setattr(cond.conditional_block_manager, "_is_flat_mode", lambda: False)
    dev = SimpleNamespace(
        current_ip="10.0.1.5",
        ip_address="10.0.1.5",
        device_mac="AA:BB:CC:DD:EE:01",
        certificate_serial="SER",
    )
    nodev = SimpleNamespace(
        current_ip=None, ip_address=None, device_mac=None, certificate_serial=None
    )
    env.zones.list_zones.return_value = [
        SimpleNamespace(
            zone_id="flat",
            flat_mode_ip_start="10.0.1.4",
            flat_mode_ip_end="10.0.1.7",
            subnet=None,
        ),
        SimpleNamespace(
            zone_id="vlan",
            flat_mode_ip_start=None,
            flat_mode_ip_end=None,
            subnet="10.0.9.0/24",
        ),
        SimpleNamespace(
            zone_id="bad", flat_mode_ip_start="x", flat_mode_ip_end="y", subnet=None
        ),
    ]

    async def _devices(zone_id):
        if zone_id == "bad":
            raise RuntimeError("x")
        return [dev] if zone_id == "flat" else [nodev]

    env.zones.get_zone_devices.side_effect = _devices
    leases = AsyncMock(return_value={})
    monkeypatch.setattr(cmod, "lease_addresses", leases)
    own = importlib.import_module("api.devices.ownership")
    owners = AsyncMock(return_value={dev.device_mac: "kid"})
    monkeypatch.setattr(
        own.device_ownership_manager, "get_device_owner_usernames", owners
    )
    ipb = importlib.import_module("api.certificates.network.ip_binding")
    monkeypatch.setattr(
        ipb.cert_ip_binding_manager,
        "get_device_uuids_for_certs",
        AsyncMock(side_effect=RuntimeError("nope")),
    )
    ua = importlib.import_module("api.auth.user_context.auth")
    monkeypatch.setattr(
        ua.user_context_authenticator,
        "get_active_session_records",
        AsyncMock(
            return_value=[
                {"username": "mum", "ip_address": "10.0.1.6"},
                {"username": "mum", "ip_address": "10.0.0.0/24"},
                {
                    "username": "x",
                    "ip_address": "10.0.1.5",
                    "device_mac": "ff:ff:ff:ff:ff:ff",
                },
                {"username": "y", "ip_address": "10.0.1.6", "is_active": False},
                "junk",
                {"username": "", "ip_address": "1.1.1.1"},
            ]
        ),
    )
    store = importlib.import_module("api.browser.store")
    monkeypatch.setattr(
        store,
        "live_browser_addresses",
        AsyncMock(return_value=[("kid", "10.0.1.9"), ("kid", "10.0.1.5")]),
    )
    zones, devices, users = await env.mgr._build_zone_inputs()
    leases.assert_awaited_once_with([dev, nodev], require_complete=False)
    owners.assert_awaited_once_with([dev.device_mac], require_complete=False)
    assert zones == {"flat": ["10.0.1.4/30"], "vlan": ["10.0.9.0/24"]}
    assert "10.0.1.5" in devices.values()
    assert users == {"kid": ["10.0.1.5", "10.0.1.9"], "mum": ["10.0.1.6"]}
    assert await env.mgr._build_user_device_ips() == users


@pytest.mark.parametrize("failed_index", ["ownership", "certificate"])
async def test_zone_inputs_reject_unconfirmed_device_metadata(
    env, monkeypatch, failed_index
):
    cond = importlib.import_module("api.network.dns_filter.conditional_manager")
    monkeypatch.setattr(cond.conditional_block_manager, "_is_flat_mode", lambda: False)
    device = SimpleNamespace(
        current_ip="192.0.2.5", device_mac="02:00:00:00:00:05", certificate_serial="5"
    )
    env.zones.list_zones.return_value = [
        SimpleNamespace(zone_id="trusted", subnet="192.0.2.0/24")
    ]
    env.zones.get_zone_devices.return_value = [device]
    monkeypatch.setattr(cmod, "lease_addresses", AsyncMock(return_value={}))
    owner = AsyncMock(return_value={})
    cert = AsyncMock(return_value={})
    monkeypatch.setattr(
        "api.devices.ownership.device_ownership_manager.get_device_owner_usernames",
        owner,
    )
    monkeypatch.setattr(
        "api.certificates.network.ip_binding.cert_ip_binding_manager.get_device_uuids_for_certs",
        cert,
    )
    failing = owner if failed_index == "ownership" else cert
    failing.side_effect = OSError("Storage unavailable")
    with pytest.raises(OSError, match="Storage unavailable"):
        await env.mgr._build_zone_inputs(require_zones=True)


async def test_build_zone_inputs_audits_missing_flat_range(env, monkeypatch):
    cond = importlib.import_module("api.network.dns_filter.conditional_manager")
    monkeypatch.setattr(cond.conditional_block_manager, "_is_flat_mode", lambda: True)
    env.zones.list_zones.return_value = [
        SimpleNamespace(zone_id="broken", subnet="192.0.2.0/24")
    ]
    portal = AsyncMock(return_value=[])
    browser = AsyncMock(return_value=[])
    monkeypatch.setattr(
        "api.auth.user_context.auth.user_context_authenticator.get_active_session_records",
        portal,
    )
    monkeypatch.setattr("api.browser.store.live_browser_addresses", browser)

    zones, _, _ = await env.mgr._build_zone_inputs(require_zones=True)

    assert zones == {}
    portal.assert_awaited_once_with(require_complete=True)
    browser.assert_awaited_once_with(require_complete=True)
    assert "dns_zone_tag_skipped_flat_mode_misconfig" in env.audit.types()


async def test_build_zone_inputs_registry_down(env, monkeypatch):
    env.zones.list_zones.side_effect = RuntimeError("not initialised")
    assert await env.mgr._build_zone_inputs() == ({}, {}, {})
    await env.mgr.create_policy(_policy_create())
    with pytest.raises(cmod.ZoneInputsUnavailableError):
        await env.mgr._build_zone_inputs()
    ok, msg = await env.mgr._trigger_reapply()
    assert not ok and "keeping the previous" in msg
    assert await env.mgr._build_user_device_ips() == {}


async def test_session_ip_current_and_role_ips(monkeypatch):
    leases = {"by_mac": {"aa": "10.0.0.2"}, "by_ip": {"10.0.0.1": "bb"}}
    f = cmod.CategoryManager._session_ip_is_current
    assert f("10.0.0.1", None, None) is True
    assert f("10.0.0.1", "AA", leases) is False
    assert f("10.0.0.3", "aa", leases) is False
    assert f("10.0.0.2", "aa", leases) is True
    assert await cmod.CategoryManager._build_role_ips({}) == {}
    roles = importlib.import_module("api.auth.roles.store")
    monkeypatch.setattr(
        roles.role_store, "dns_members_by_role", AsyncMock(side_effect=RuntimeError)
    )
    assert await cmod.CategoryManager._build_role_ips({"a": ["1"]}) == {}
    with pytest.raises(RuntimeError):
        await cmod.CategoryManager._build_role_ips({"a": ["1"]}, require_complete=True)
    monkeypatch.setattr(
        roles.role_store,
        "dns_members_by_role",
        AsyncMock(return_value={"r": {"a", "b"}, "empty": {"z"}}),
    )
    assert await cmod.CategoryManager._build_role_ips(
        {"a": ["1"], "b": ["1", "2"]}
    ) == {"r": ["1", "2"]}
    own = importlib.import_module("api.devices.ownership")
    monkeypatch.setattr(
        own.device_ownership_manager,
        "get_device_owner_usernames",
        AsyncMock(side_effect=OSError),
    )
    assert (
        await cmod.CategoryManager._device_owners_for_dns_tags(
            ["aa"], require_complete=False
        )
        == {}
    )


async def test_policy_crud_and_templates(env):
    pol = await env.mgr.create_policy(_policy_create(), created_by="admin")
    assert env.dirty == ["policy_created"]
    upd = await env.mgr.update_policy(
        pol.policy_id, DomainFilterPolicyUpdate(name="New")
    )
    assert upd.name == "New"
    assert await env.mgr.update_policy("x", DomainFilterPolicyUpdate()) is None
    await env.mgr._create_default_templates()
    copy = await env.mgr.create_policy_from_template("template_guest", name="G")
    assert copy.is_template is False and copy.allow_user_override is False
    with pytest.raises(NotFoundError):
        await env.mgr.create_policy_from_template("nope")
    with pytest.raises(ValidationError):
        await env.mgr.create_policy_from_template(pol.policy_id)
    stats = await env.mgr.get_policy_statistics()
    assert stats.total_policies == 6 and stats.template_policies == 4
    assert await env.mgr.delete_policy("x") is False


async def test_child_safe_template_can_be_copied_and_assigned_to_child_role(env):
    await env.mgr._create_default_templates()
    env.mgr._trigger_reapply = AsyncMock(return_value=(True, "ok"))
    template = await env.mgr.get_policy("template_child_safe")
    assert template is not None
    policy = await env.mgr.create_policy_from_template(template.policy_id)
    assert policy.policy_id != template.policy_id
    assert not policy.is_template
    assert policy.category_rules == template.category_rules

    assignment = await env.mgr.assign_policy(
        PolicyAssignmentCreate(policy_id=policy.policy_id, scope="role", role="child")
    )

    assert assignment.role == "child"
    assert assignment.policy_id == policy.policy_id
    assert await env.mgr.get_policy_assignment(assignment.assignment_id) == assignment
    env.mgr._trigger_reapply.assert_awaited_once()


async def test_assignments_and_reapply_failure(env):
    from api.core.exceptions import HTTPServiceUnavailableError

    pol = await env.mgr.create_policy(_policy_create())
    env.mgr._trigger_reapply = AsyncMock(return_value=(True, "ok"))
    with pytest.raises(NotFoundError):
        await env.mgr.assign_policy(PolicyAssignmentCreate(policy_id="x", scope="all"))
    await env.mgr._create_default_templates()
    with pytest.raises(ValidationError, match="template"):
        await env.mgr.assign_policy(
            PolicyAssignmentCreate(policy_id="template_guest", scope="all")
        )
    a1 = await env.mgr.assign_policy(
        PolicyAssignmentCreate(
            policy_id=pol.policy_id,
            scope="zone",
            zone_id="guest",
            allow_user_override=False,
            allow_device_override=False,
            override_direction="restrictive_only",
            excluded_device_uuids=["aa:bb:cc:dd:ee:ff"],
        )
    )
    a2 = await env.mgr.assign_policy(
        PolicyAssignmentCreate(
            policy_id=pol.policy_id,
            scope="zone",
            zone_id="guest",
            excluded_usernames=["mum"],
        )
    )
    assert a1.assignment_id == a2.assignment_id and a2.excluded_usernames == ["mum"]
    assert a2.excluded_device_uuids == ["aa:bb:cc:dd:ee:ff"]
    assert not a2.allow_user_override and not a2.allow_device_override
    assert a2.override_direction == "restrictive_only"
    cleared = await env.mgr.assign_policy(
        PolicyAssignmentCreate(
            policy_id=pol.policy_id,
            scope="zone",
            zone_id="guest",
            excluded_usernames=[],
            allow_user_override=True,
        )
    )
    assert cleared.excluded_usernames == [] and cleared.allow_user_override
    assert not cleared.allow_device_override
    for kw in (
        {"scope": "device", "device_uuid": "aa:bb:cc:dd:ee:ff"},
        {"scope": "user", "username": "kid"},
        {"scope": "all"},
    ):
        await env.mgr.assign_policy(
            PolicyAssignmentCreate(policy_id=pol.policy_id, **kw)
        )
    stats = await env.mgr.get_policy_statistics()
    assert (
        stats.zone_assignments,
        stats.device_assignments,
        stats.user_assignments,
    ) == (1, 1, 1)
    assert (
        len(await env.mgr.list_policy_assignments(scope=PolicyAssignmentScope.USER))
        == 1
    )
    env.mgr._trigger_reapply = AsyncMock(return_value=(False, "unbound down"))
    with pytest.raises(HTTPServiceUnavailableError):
        await env.mgr.delete_policy_assignment(a1.assignment_id)
    assert "dns_policy_apply_failed" in env.audit.types()
    assert await env.mgr.get_policy_assignment(a1.assignment_id) is None
    assert await env.mgr.delete_policy_assignment("x") is False
    env.mgr._trigger_reapply = AsyncMock(return_value=(True, "ok"))
    assert await env.mgr.delete_policy(pol.policy_id) is True
    assert await env.mgr.list_policy_assignments(policy_id=pol.policy_id) == []


async def test_dns_assignment_guards_and_restore_options(env, monkeypatch):
    policy = await env.mgr.create_policy(_policy_create())
    reload = AsyncMock(return_value=(True, "ok"))
    monkeypatch.setattr(env.mgr, "_trigger_reapply", reload)
    restore = PolicyAssignmentCreate(
        policy_id=policy.policy_id,
        scope="zone",
        zone_id="guest",
        excluded_usernames=["member"],
        excluded_device_uuids=["02:00:00:00:00:01"],
        allow_device_override=False,
        allow_user_override=False,
        override_direction="restrictive_only",
    )
    restore._expected_revision = ""
    restore._restored_enabled = False
    before = await env.mgr.assign_policy(restore)
    assert before.enabled is False
    assert before.excluded_usernames == ["member"]
    stale = before.model_dump_json()

    changed = await env.mgr.assign_policy(
        PolicyAssignmentCreate(
            policy_id=policy.policy_id,
            scope="zone",
            zone_id="guest",
            excluded_usernames=["other"],
        )
    )
    assert changed.enabled is False and changed.excluded_usernames == ["other"]
    assert not changed.allow_device_override and not changed.allow_user_override
    with pytest.raises(HTTPConflictError):
        await env.mgr.delete_policy_assignment(
            changed.assignment_id, expected_revision=stale
        )
    with pytest.raises(HTTPConflictError):
        await env.mgr.assign_policy(restore)
    assert (await env.mgr.get_policy_assignment(changed.assignment_id)) == changed
    assert reload.await_count == 2
    assert await env.mgr.delete_policy_assignment(
        changed.assignment_id, expected_revision=changed.model_dump_json()
    )
    restored = await env.mgr.assign_policy(restore)
    assert restored.enabled is False and restored.excluded_usernames == ["member"]
    assert restored.excluded_device_uuids == ["02:00:00:00:00:01"]
    assert str(restored.override_direction.value) == "restrictive_only"


@pytest.mark.parametrize("mutation", ["edit", "delete"])
async def test_dns_assignment_rejects_policy_mutation_at_write_time(
    env, fake_db, monkeypatch, mutation
):
    policy = await env.mgr.create_policy(_policy_create())
    key = cmod.DatabaseKeys.dns_policy_key(policy.policy_id)
    record = await fake_db.get(key)
    request = PolicyAssignmentCreate(policy_id=policy.policy_id, scope="all")
    request._expected_policy_digest = cmod.dns_policy_definition_digest(record)
    reload = AsyncMock(return_value=(True, "ok"))
    monkeypatch.setattr(env.mgr, "_trigger_reapply", reload)
    existing = await env.mgr.assign_policy(request)
    assert existing.policy_id == policy.policy_id

    entered, release = asyncio.Event(), asyncio.Event()
    if mutation == "edit":
        save_policy = env.mgr._save_policy

        async def edit_after_release(value):
            entered.set()
            await release.wait()
            await save_policy(value)

        monkeypatch.setattr(env.mgr, "_save_policy", edit_after_release)
        change = env.mgr.update_policy(
            policy.policy_id,
            DomainFilterPolicyUpdate(custom_blacklist=["example.test"]),
        )
    else:
        delete_assignment = env.mgr._delete_assignment

        async def delete_after_release(assignment_id):
            entered.set()
            await release.wait()
            return await delete_assignment(assignment_id)

        monkeypatch.setattr(env.mgr, "_delete_assignment", delete_after_release)
        change = env.mgr.delete_policy(policy.policy_id)

    request._expected_revision = existing.model_dump_json()
    try:
        async with asyncio.timeout(5):
            change_task = asyncio.create_task(change)
            await entered.wait()
            assignment_task = asyncio.create_task(env.mgr.assign_policy(request))
            await asyncio.sleep(0)
            assert not assignment_task.done()
    finally:
        release.set()
    await change_task
    with pytest.raises(HTTPConflictError, match="DNS policy changed"):
        await assignment_task
    if mutation == "edit":
        assert await env.mgr.get_policy_assignment(existing.assignment_id) == existing
        reload.assert_awaited_once()
    else:
        assert await env.mgr.list_policy_assignments(policy_id=policy.policy_id) == []
        assert reload.await_count == 2


async def test_dns_assignment_delete_requires_confirmed_absence(env, monkeypatch):
    policy = await env.mgr.create_policy(_policy_create())
    assignment = await env.mgr.assign_policy(
        PolicyAssignmentCreate(
            policy_id=policy.policy_id, scope="zone", zone_id="guest"
        )
    )
    reload = AsyncMock()
    monkeypatch.setattr(env.mgr, "_trigger_reapply", reload)
    monkeypatch.setattr(cmod.db, "delete", AsyncMock(return_value=False))

    with pytest.raises(StorageError):
        await env.mgr.delete_policy_assignment(assignment.assignment_id)
    assert await env.mgr.get_policy_assignment(assignment.assignment_id) == assignment
    reload.assert_not_awaited()


async def test_kids_preset(env):
    env.mgr._trigger_reapply = AsyncMock(return_value=(True, "ok"))
    policy, hints = await env.mgr.create_policy_from_kids_preset(
        zone_id="guest", role="child", created_by="admin"
    )
    assert policy.safe_search is True
    assert len(hints) == 1 and "NRD" in hints[0]
    assigned = await env.mgr.list_policy_assignments(policy_id=policy.policy_id)
    assert {a.scope for a in assigned} == {
        PolicyAssignmentScope.ZONE,
        PolicyAssignmentScope.ROLE,
    }
    assert "dns_kids_preset_applied" in env.audit.types()
    env.dfm.list_sources.return_value = [
        SimpleNamespace(
            url="https://raw.githubusercontent.com/xRuffKez/NRD/main/lists/14-day_phishing/x"
        )
    ]
    env.mgr.assign_policy = AsyncMock(side_effect=RuntimeError("no zone"))
    _, hints = await env.mgr.create_policy_from_kids_preset(zone_id="z", role="r")
    assert hints == []
    env.dfm.list_sources.side_effect = RuntimeError("down")
    _, hints = await env.mgr.create_policy_from_kids_preset()
    assert hints == []


DEV1 = "11111111-1111-4111-8111-111111111111"
DEV2 = "22222222-2222-4222-8222-222222222222"


async def test_resolve_effective_policy(env, monkeypatch):
    env.mgr._trigger_reapply = AsyncMock(return_value=(True, "ok"))
    zone_pol = await env.mgr.create_policy(
        _policy_create(
            name="Zone",
            category_rules=[
                CategoryRule(
                    category=DomainCategory.GAMES, action=CategoryAction.BLOCK
                ),
                CategoryRule(
                    category=DomainCategory.ADULT, action=CategoryAction.INHERIT
                ),
            ],
            custom_whitelist=["zw.example"],
        )
    )
    dev_pol = await env.mgr.create_policy(
        _policy_create(
            name="Dev",
            category_rules=[
                CategoryRule(
                    category=DomainCategory.GAMES, action=CategoryAction.ALLOW
                ),
                CategoryRule(
                    category=DomainCategory.ADULT, action=CategoryAction.INHERIT
                ),
            ],
            custom_whitelist=["dw.example"],
            custom_blacklist=["db.example"],
        )
    )
    role_pol = await env.mgr.create_policy(
        _policy_create(
            name="Role",
            category_rules=[
                CategoryRule(
                    category=DomainCategory.STREAMING, action=CategoryAction.BLOCK
                )
            ],
        )
    )
    user_pol = await env.mgr.create_policy(_policy_create(name="User"))
    all_pol = await env.mgr.create_policy(
        _policy_create(
            name="All",
            category_rules=[
                CategoryRule(
                    category=DomainCategory.GAMBLING, action=CategoryAction.BLOCK
                ),
                CategoryRule(
                    category=DomainCategory.STREAMING, action=CategoryAction.BLOCK
                ),
                CategoryRule(
                    category=DomainCategory.SHOPPING, action=CategoryAction.ALLOW
                ),
            ],
        )
    )
    await env.mgr.assign_policy(
        PolicyAssignmentCreate(
            policy_id=zone_pol.policy_id,
            scope="zone",
            zone_id="guest",
            allow_device_override=False,
            override_direction=OverrideDirection.BOTH,
        )
    )
    await env.mgr.assign_policy(
        PolicyAssignmentCreate(
            policy_id=dev_pol.policy_id, scope="device", device_uuid=DEV1
        )
    )
    await env.mgr.assign_policy(
        PolicyAssignmentCreate(policy_id=role_pol.policy_id, scope="role", role="child")
    )
    await env.mgr.assign_policy(
        PolicyAssignmentCreate(
            policy_id=role_pol.policy_id,
            scope="role",
            role="exempt",
            excluded_usernames=["kid"],
        )
    )
    await env.mgr.assign_policy(
        PolicyAssignmentCreate(
            policy_id=user_pol.policy_id, scope="user", username="kid"
        )
    )
    await env.mgr.assign_policy(
        PolicyAssignmentCreate(policy_id=all_pol.policy_id, scope="all")
    )
    env.db.users["kid"] = {"policy_roles": ["child", "exempt"]}
    eff = await env.mgr.resolve_effective_policy(
        zone_id="guest", device_uuid=DEV1, username="kid"
    )
    assert eff.roles == ["child", "exempt"]
    assert eff.category_rules["games"].action == CategoryAction.BLOCK
    assert "dw.example" not in eff.whitelist_domains
    assert "db.example" in eff.blacklist_domains
    assert eff.category_rules["streaming"].source_policy_id == role_pol.policy_id
    assert eff.category_rules["gambling"].source_policy_id == all_pol.policy_id
    assert "shopping" not in eff.category_rules
    assert eff.category_rules["malware"].source_policy_id == "system"
    assert role_pol.policy_id in eff.exempted_from

    await env.mgr.assign_policy(
        PolicyAssignmentCreate(
            policy_id=zone_pol.policy_id,
            scope="zone",
            zone_id="guest",
            excluded_device_uuids=[DEV2],
        )
    )
    await env.mgr.assign_policy(
        PolicyAssignmentCreate(
            policy_id=user_pol.policy_id,
            scope="user",
            username="kid",
            excluded_device_uuids=[DEV2],
        )
    )
    await env.mgr.assign_policy(
        PolicyAssignmentCreate(
            policy_id=all_pol.policy_id, scope="all", excluded_device_uuids=[DEV2]
        )
    )
    eff = await env.mgr.resolve_effective_policy(
        zone_id="guest", device_uuid=DEV2, username="kid", roles=[]
    )
    assert set(eff.exempted_from) == {
        zone_pol.policy_id,
        user_pol.policy_id,
        all_pol.policy_id,
    }
    assert eff.policy_names[zone_pol.policy_id] == "Zone"
    assert await cmod.CategoryManager._policy_roles_of("ghost") == []


async def test_merge_directions(env):
    from api.network.dns_filter.models import EffectivePolicy

    pol = await env.mgr.create_policy(
        _policy_create(
            category_rules=[
                CategoryRule(
                    category=DomainCategory.GAMES, action=CategoryAction.ALLOW
                ),
                CategoryRule(
                    category=DomainCategory.ADULT, action=CategoryAction.BLOCK
                ),
            ]
        )
    )
    base = await env.mgr.create_policy(
        _policy_create(
            category_rules=[
                CategoryRule(
                    category=DomainCategory.GAMES, action=CategoryAction.BLOCK
                ),
                CategoryRule(
                    category=DomainCategory.ADULT, action=CategoryAction.ALLOW
                ),
            ]
        )
    )
    eff = EffectivePolicy()
    await env.mgr._apply_policy_to_effective(eff, base, PolicyAssignmentScope.ZONE)
    await env.mgr._merge_policy_to_effective(
        eff, pol, PolicyAssignmentScope.USER, OverrideDirection.PERMISSIVE_ONLY
    )
    assert eff.category_rules["games"].action == CategoryAction.ALLOW
    assert eff.category_rules["adult"].action == CategoryAction.ALLOW


async def test_category_statistics(env):
    await _source(env, domain_count=5, last_refresh=datetime(2026, 1, 1, tzinfo=UTC))
    await _source(
        env, name="b", domain_count=3, last_refresh=datetime(2026, 2, 1, tzinfo=UTC)
    )
    await _source(env, name="c", domain_count=9, enabled=False)
    stats = await env.mgr.get_category_statistics()
    adult = [c for c in stats.categories if c.category == DomainCategory.ADULT][0]
    assert (
        adult.domain_count == 8
        and adult.source_count == 3
        and adult.enabled_sources == 2
    )
    assert adult.last_refresh == datetime(2026, 2, 1, tzinfo=UTC)
    assert stats.total_domains == 8


async def test_apply_reads_category_sources_once_and_refreshes_next_apply(
    env, monkeypatch
):
    await env.mgr.create_policy(_policy_create())
    adult = await _source(env)
    malware = await _source(env, category=DomainCategory.MALWARE)
    disabled = await _source(env, enabled=False)
    custom = await _source(env, category=DomainCategory.CUSTOM)
    for source, domains in [
        (adult, ["a.example", "shared.example", "a.example"]),
        (malware, ["bad.example"]),
        (disabled, ["disabled.example"]),
        (custom, ["custom.example"]),
    ]:
        await env.db.set(
            DatabaseKeys.dns_category_domains_key(
                source.category.value, source.source_id
            ),
            domains,
        )
    scan = AsyncMock(wraps=env.mgr.list_category_sources)
    monkeypatch.setattr(env.mgr, "list_category_sources", scan)
    assert (await env.mgr._apply_category_config_unlocked({}, {}, {}))[0]
    full = [call[1] for call in env.gen.calls if call[0] == "full"][-1]
    assert full["category_domains"] == {
        DomainCategory.ADULT: {"a.example", "shared.example"},
        DomainCategory.MALWARE: {"bad.example"},
    }
    scan.assert_awaited_once_with(require_complete=True)
    malware.enabled = False
    await env.mgr._save_category_source(malware)
    await env.db.delete(DatabaseKeys.dns_category_source_key(adult.source_id))
    fresh = await _source(env, category=DomainCategory.GAMES)
    await env.db.set(
        DatabaseKeys.dns_category_domains_key("games", fresh.source_id), ["new.example"]
    )
    env.gen.calls.clear()
    assert (await env.mgr._apply_category_config_unlocked({}, {}, {}))[0]
    full = [call[1] for call in env.gen.calls if call[0] == "full"][-1]
    assert full["category_domains"] == {DomainCategory.GAMES: {"new.example"}}
    assert scan.await_count == 2


async def test_signed_category_snapshot_bypasses_untrusted_upstream(env, monkeypatch):
    from api.updates import policy_catalog

    monkeypatch.setattr(
        policy_catalog, "category_snapshot", AsyncMock(return_value=b"signed.example\n")
    )
    monkeypatch.setattr(
        cmod, "validate_and_pin", lambda _: pytest.fail("must not fetch upstream")
    )
    src = await _source(env, source_format=CategorySourceFormat.UT1)
    ok, _ = await env.mgr.refresh_category_source(src.source_id)
    assert ok
    assert await env.mgr.get_category_domains(DomainCategory.ADULT) == {
        "signed.example"
    }


async def test_invalid_snapshot_preserves_last_good_domains(env, monkeypatch):
    from api.updates import policy_catalog
    from api.updates.manifest import UpdateVerificationError

    src = await _source(env, source_format=CategorySourceFormat.UT1)
    fetch = AsyncMock(return_value=b"signed.example\n")
    monkeypatch.setattr(policy_catalog, "category_snapshot", fetch)
    assert (await env.mgr.refresh_category_source(src.source_id))[0]
    fetch.side_effect = UpdateVerificationError("bad signature or hash")
    assert not (await env.mgr.refresh_category_source(src.source_id))[0]
    assert await env.mgr.get_category_domains(DomainCategory.ADULT) == {
        "signed.example"
    }
