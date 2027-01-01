from __future__ import annotations

import fnmatch
import json
from datetime import UTC, datetime
from unittest.mock import AsyncMock, patch

import pytest

from api.network.ai_access import catalog as cat
from api.network.ai_access import planner, usage
from api.network.ai_access import service as svc
from api.network.ai_access.models import AIAccessPolicy, AIAccessRule

NOW = datetime(2026, 10, 7, 12, 0, tzinfo=UTC)
DEVICE = "0f0e0d0c-0b0a-4908-8706-050403020100"
PHONE_MAC = "a2:b4:c6:d8:e0:f2"


def _rule(scope, mode, target=None, services=None, **kw) -> AIAccessRule:
    return AIAccessRule(
        scope=scope, target=target, mode=mode, services=services or [], **kw
    )


@pytest.fixture(scope="module")
def catalog():
    return cat.parse_catalog(
        json.loads(cat.BUNDLED_CATALOG_PATH.read_text(encoding="utf-8"))
    )


def test_bundled_catalogue_is_valid_and_classifies(catalog):
    assert len(catalog.services) >= 20
    assert catalog.classify("chatgpt.com") == "chatgpt"
    assert catalog.classify("ab.chatgpt.com.") == "chatgpt"
    assert catalog.classify("api.openai.com") == "openai-api"
    assert catalog.classify("API.Anthropic.com") == "anthropic-api"
    assert catalog.classify("example.com") is None
    for shared in ("google.com", "bing.com", "microsoft.com", "openai.com", "x.com"):
        assert shared not in catalog.all_domains()


def test_overlapping_services_are_refused():
    raw = {
        "services": [
            {"id": "a", "domains": ["openai.com"]},
            {"id": "b", "domains": ["api.openai.com"]},
        ]
    }
    with pytest.raises(cat.CatalogError, match="overlaps"):
        cat.parse_catalog(raw)


def test_operator_catalogue_replaces_bundled_and_bad_one_falls_back(tmp_path):
    good = tmp_path / "ai.json"
    good.write_text(
        json.dumps({"version": "op", "services": [{"id": "x", "domains": ["x.ai"]}]})
    )
    with patch.object(cat, "_configured_path", return_value=str(good)):
        assert cat.load_catalog().version == "op"
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with patch.object(cat, "_configured_path", return_value=str(bad)):
        assert cat.load_catalog().source == "bundled"


def test_rule_validation():
    with pytest.raises(ValueError):
        _rule("all", "block_all", target="trusted")
    with pytest.raises(ValueError):
        _rule("zone", "block_all")
    with pytest.raises(ValueError):
        _rule("device", "block_all", target="not-a-uuid")
    assert _rule("device", "block_all", "A2-B4-C6-D8-E0-F2").target == PHONE_MAC
    assert _rule("device", "block_all", DEVICE.upper()).target == DEVICE
    assert _rule("zone", "block_all", "guest", ["chatgpt"]).services == []
    with pytest.raises(ValueError, match="More than one rule"):
        AIAccessPolicy(
            rules=[
                _rule("zone", "block_all", "guest"),
                _rule("zone", "allow_all", "guest"),
            ]
        )


def test_no_rule_means_unrestricted(catalog):
    plan = planner.build_plan(AIAccessPolicy(), catalog, NOW)
    assert plan.lists == {} and plan.assignments == []


def test_everyone_block_is_one_all_clients_assignment(catalog):
    policy = AIAccessPolicy(rules=[_rule("all", "block_all")])
    plan = planner.build_plan(policy, catalog, NOW)
    assert [(a.scope, a.target, a.action) for a in plan.assignments] == [
        ("all", None, "block")
    ]
    (only,) = plan.lists.values()
    assert set(only.domains) == catalog.all_domains()


def test_zone_rule_keeps_the_everyone_rule_for_all_clients(catalog):
    policy = AIAccessPolicy(
        rules=[
            _rule("all", "block_all"),
            _rule("zone", "allow_selected", "trusted", ["claude"]),
        ]
    )
    plan = planner.build_plan(policy, catalog, NOW)
    everyone = [
        a for a in plan.assignments if a.list_key.startswith(policy.rules[0].rule_id)
    ]
    assert [(a.scope, a.target) for a in everyone] == [("all", None)]
    d = planner.decide
    assert d(plan, catalog, "chatgpt")[0] is False
    assert d(plan, catalog, "claude", zone_id="trusted")[0] is True
    zone_rule = policy.rules[1]
    allow = plan.lists[f"{zone_rule.rule_id}:allow"]
    block = plan.lists[f"{zone_rule.rule_id}:block"]
    assert set(allow.domains) == set(catalog.get("claude").domains)
    assert not set(allow.domains) & set(block.domains)


def test_allow_half_only_when_something_broader_restricts(catalog):
    open_policy = AIAccessPolicy(rules=[_rule("user", "allow_all", "anna")])
    assert planner.build_plan(open_policy, catalog, NOW).lists == {}
    closed = AIAccessPolicy(
        rules=[_rule("all", "block_all"), _rule("user", "allow_all", "anna")]
    )
    plan = planner.build_plan(closed, catalog, NOW)
    assert any(a.scope == "user" and a.action == "allow" for a in plan.assignments)


def test_scheduled_rule_outside_its_window_is_inactive(catalog):
    weekend_only = {"saturday": ["10:00-12:00"], "timezone": "UTC"}
    policy = AIAccessPolicy(
        rules=[
            _rule("all", "block_all"),
            _rule("user", "allow_all", "anna", schedule=weekend_only),
        ]
    )
    plan = planner.build_plan(policy, catalog, NOW)
    assert not any(a.scope == "user" for a in plan.assignments)
    saturday = datetime(2026, 10, 10, 11, 0, tzinfo=UTC)
    plan = planner.build_plan(policy, catalog, saturday)
    assert any(a.scope == "user" for a in plan.assignments)


def test_roles_sharing_a_member_add_up(catalog):
    policy = AIAccessPolicy(
        rules=[
            _rule("all", "block_all"),
            _rule("role", "allow_all", "assisted"),
            _rule("role", "block_all", "child"),
        ]
    )
    shared = planner.build_plan(
        policy,
        catalog,
        NOW,
        role_members={"assisted": {"kid"}, "child": {"kid"}},
    )
    assisted = policy.rules[1]
    assert f"{assisted.rule_id}:allow" not in shared.lists
    apart = planner.build_plan(
        policy,
        catalog,
        NOW,
        role_members={"assisted": {"gran"}, "child": {"kid"}},
    )
    assert f"{assisted.rule_id}:allow" in apart.lists


def test_decide_walks_the_resolver_order(catalog):
    policy = AIAccessPolicy(
        rules=[
            _rule("all", "block_all"),
            _rule("zone", "allow_selected", "trusted", ["chatgpt"]),
            _rule("user", "allow_selected", "anna", ["claude"]),
            _rule("device", "allow_all", DEVICE),
        ]
    )
    plan = planner.build_plan(policy, catalog, NOW)
    d = planner.decide
    assert d(plan, catalog, "chatgpt", zone_id="guest")[0] is False
    assert d(plan, catalog, "chatgpt", zone_id="trusted")[0] is True
    assert d(plan, catalog, "claude", zone_id="trusted", username="anna")[0] is True
    assert d(plan, catalog, "chatgpt", zone_id="trusted", username="anna")[0] is False
    assert d(plan, catalog, "grok", zone_id="guest", device_uuid=DEVICE)[0] is True


class _FakeDB:
    def __init__(self):
        self.kv: dict = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, expire=None, durable=True):
        self.kv[key] = value
        return True

    async def set_nx(self, key, value, expire=None):
        if key in self.kv:
            return False
        self.kv[key] = value
        return True

    async def delete(self, key):
        return self.kv.pop(key, None) is not None

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in self.kv if fnmatch.fnmatch(k, match)]

    async def mget(self, keys):
        return [self.kv.get(k) for k in keys]


@pytest.fixture
def world(catalog):
    from api.network.dns_filter import _storage
    from api.network.dns_filter import manager as m

    db = _FakeDB()
    with patch.object(m, "db", db), patch.object(_storage, "db", db), patch.object(
        svc, "db", db
    ), patch.object(
        m.dns_filter_manager, "_initialized", True, create=True
    ), patch.object(
        svc, "_role_members", AsyncMock(return_value={})
    ), patch.object(
        svc, "load_catalog", return_value=catalog
    ):
        yield m.dns_filter_manager, db


async def _resolve(manager, domain, *, zone, user=None, device=None, roles=()):
    from api.network.dns_filter import domain_lookup as dl

    with patch.object(
        manager, "list_device_overrides", AsyncMock(return_value=[])
    ), patch.object(
        manager, "_collect_source_lists", AsyncMock(return_value=[])
    ), patch(
        "api.auth.guardian.active_grants", AsyncMock(return_value={})
    ):
        lists = await manager.collect_scoped_domain_lists()
    client = dl._Client({zone}, device, {user} if user else set(), set(roles))
    verdict = await dl._decide(domain, client, lists, [], [])
    return verdict["blocked"]


@pytest.mark.asyncio
async def test_policy_reaches_the_resolver_per_zone_person_and_device(world):
    manager, db = world
    await svc.save_policy(
        AIAccessPolicy(
            rules=[
                _rule("all", "block_all"),
                _rule("zone", "allow_selected", "trusted", ["chatgpt"]),
                _rule("user", "allow_selected", "anna", ["claude", "anthropic-api"]),
                _rule("device", "allow_all", DEVICE),
            ]
        ),
        "admin",
    )
    assert await svc.reconcile(force=True, now=NOW)

    assert await _resolve(manager, "chatgpt.com", zone="guest")
    assert not await _resolve(manager, "chatgpt.com", zone="trusted")
    assert await _resolve(manager, "api.anthropic.com", zone="trusted")
    assert not await _resolve(manager, "api.anthropic.com", zone="trusted", user="anna")
    assert not await _resolve(manager, "grok.com", zone="guest", device=DEVICE)
    assert not await _resolve(manager, "example.com", zone="guest")

    managed = [
        a for a in await manager.list_assignments() if a.created_by == "ai-access"
    ]
    assert sum(a.scope.value == "all" for a in managed) == 1
    assert await _resolve(manager, "chatgpt.com", zone="no-such-zone")


@pytest.mark.asyncio
async def test_a_device_rule_by_mac_reaches_the_resolver(world):
    manager, db = world
    await svc.save_policy(
        AIAccessPolicy(
            rules=[_rule("all", "block_all"), _rule("device", "allow_all", PHONE_MAC)]
        ),
        "admin",
    )
    await svc.reconcile(force=True, now=NOW)
    assert not await _resolve(manager, "grok.com", zone="guest", device=PHONE_MAC)
    assert await _resolve(manager, "grok.com", zone="guest")


@pytest.mark.asyncio
async def test_reconcile_is_idempotent_and_cleans_up(world):
    manager, db = world
    await svc.save_policy(AIAccessPolicy(rules=[_rule("all", "block_all")]), "admin")
    digest = await svc.reconcile(force=True, now=NOW)
    first = sorted(a.assignment_id for a in await manager.list_assignments())
    assert await svc.reconcile(now=NOW) == digest
    assert sorted(a.assignment_id for a in await manager.list_assignments()) == first

    (list_id,) = (await svc._state())["lists"].values()
    await manager.delete_custom_list(list_id)
    await svc.reconcile(now=NOW)
    assert await _resolve(manager, "claude.ai", zone="trusted")

    before = await svc.reconcile(now=NOW)
    (managed,) = [
        a for a in await manager.list_assignments() if a.created_by == "ai-access"
    ]
    await manager.delete_assignment(managed.assignment_id)
    assert not await _resolve(manager, "claude.ai", zone="trusted")
    after = await svc.reconcile(now=NOW)
    assert after != before
    assert await _resolve(manager, "claude.ai", zone="trusted")

    from api.network.dns_filter.models import CustomDomainListUpdate

    (list_id,) = (await svc._state())["lists"].values()
    await manager.update_custom_list(
        list_id, CustomDomainListUpdate(domains=["example.org"])
    )
    assert not await _resolve(manager, "claude.ai", zone="trusted")
    assert await svc.reconcile(now=NOW) != after
    assert await _resolve(manager, "claude.ai", zone="trusted")
    assert await svc.reconcile(now=NOW) == await svc.reconcile(now=NOW)

    await svc.save_policy(AIAccessPolicy(), "admin")
    await svc.reconcile(now=NOW)
    assert [
        dl for dl in await manager.list_custom_lists() if dl.created_by == "ai-access"
    ] == []
    assert await manager.list_assignments() == []
    assert not await _resolve(manager, "claude.ai", zone="trusted")


@pytest.mark.asyncio
async def test_upsert_replaces_the_rule_of_the_same_target(world):
    await svc.upsert_rule(_rule("zone", "block_all", "guest"), "admin")
    first = (await svc.load_policy()).rules[0].rule_id
    await svc.upsert_rule(_rule("zone", "allow_all", "guest"), "admin")
    rules = (await svc.load_policy()).rules
    assert (
        len(rules) == 1 and rules[0].rule_id == first and rules[0].mode == "allow_all"
    )
    assert (await svc.delete_rule(first, "admin")).scope == "zone"
    assert (await svc.load_policy()).rules == []


@pytest.mark.asyncio
async def test_usage_counts_per_address_and_service(catalog):
    db = _FakeDB()
    rec = usage.AIUsageRecorder()
    with patch("api.core.database.db", db), patch.object(
        usage, "usage_enabled", return_value=True
    ), patch.object(cat, "load_catalog", return_value=catalog):
        rec.record("192.168.1.20", "chatgpt.com", blocked=False)
        rec.record("192.168.1.20", "ab.chatgpt.com", blocked=False)
        rec.record("192.168.1.20", "chatgpt.com", blocked=True)
        rec.record("192.168.1.21", "example.com", blocked=False)
        rec.record("", "chatgpt.com", blocked=False)
        await rec.flush()
        rec.record("192.168.1.20", "chatgpt.com", blocked=False)
        await rec.flush()
        rows = await usage.read_usage(7)
    assert rows == [
        {
            "ip": "192.168.1.20",
            "service": "chatgpt",
            "queries": 3,
            "blocked": 1,
            "last_seen": rows[0]["last_seen"],
            "sources": {"dns": [3, 1]},
        }
    ]
    assert "ab.chatgpt.com" not in json.dumps(db.kv)
    assert all(k.startswith("ai_access:usage:dns:") for k in db.kv)


@pytest.mark.asyncio
async def test_query_monitor_feeds_the_usage_recorder():
    from api.network.dns_filter.dns_query_monitor import DNSQueryMonitor

    monitor = DNSQueryMonitor(log_path="/nonexistent")
    with patch.object(usage.ai_usage_recorder, "record") as record:
        await monitor._process_line(
            "[1790540406] unbound[3633:0] info: 192.168.1.10 api.openai.com. A IN"
        )
        await monitor._process_line(
            "[1790540406] unbound[3633:0] info: rpz: applied [gadnet-everyone] "
            "api.openai.com. nxdomain 192.168.1.10@53321 api.openai.com. A IN"
        )
    calls = [(c.args[0], c.args[1], c.kwargs["blocked"]) for c in record.call_args_list]
    assert ("192.168.1.10", "api.openai.com", False) in calls
    assert ("192.168.1.10", "api.openai.com", True) in calls


def _row(ip, service, queries, blocked=0, device=None):
    return {
        "ip": ip,
        "service": service,
        "queries": queries,
        "blocked": blocked,
        "last_seen": None,
        "device": device,
    }


def test_summarise_usage_counts_a_known_device_once_across_addresses():
    phone = {"device_uuid": "u-1", "name": "Phone", "owner": "anna"}
    rows = [
        _row("192.168.1.20", "chatgpt", 10, 1, phone),
        _row("192.168.1.21", "chatgpt", 5, 0, phone),
        _row("192.168.1.30", "gemini", 3, 3),
    ]
    out = usage.summarise_usage(rows)
    assert out["queries"] == 18
    assert out["blocked"] == 4
    assert out["services_used"] == 2
    assert out["devices"] == 2
    assert [s["service"] for s in out["top_services"]] == ["chatgpt", "gemini"]
    assert out["top_devices"][0]["key"] == "u-1"
    assert out["top_devices"][0]["queries"] == 15


def test_summarise_usage_top_limits_the_lists():
    rows = [_row("192.168.1.2", f"svc{i}", 10 - i) for i in range(6)]
    out = usage.summarise_usage(rows, top=3)
    assert [s["service"] for s in out["top_services"]] == ["svc0", "svc1", "svc2"]
    assert len(out["top_devices"]) == 1
    assert out["services_used"] == 6


def test_summarise_usage_of_nothing_is_zeros():
    assert usage.summarise_usage([]) == {
        "queries": 0,
        "blocked": 0,
        "services_used": 0,
        "devices": 0,
        "top_services": [],
        "top_devices": [],
    }


@pytest.mark.asyncio
async def test_attach_devices_names_the_address_owner():
    devices = [{"ip_address": "192.168.1.20", "uuid": "u-1", "hostname": "phone"}]
    rows = [_row("192.168.1.20", "chatgpt", 1), _row("192.168.1.99", "chatgpt", 1)]
    with patch(
        "api.devices.manager.device_manager.get_all_devices",
        AsyncMock(return_value=devices),
    ):
        await usage.attach_devices(rows)
    assert rows[0]["device"] == {"device_uuid": "u-1", "name": "phone", "owner": None}
    assert rows[1]["device"] is None


def test_everyone_list_is_read_after_zone_lists():
    from api.network.dns_filter.unbound_config_generator import (
        EVERYONE_TARGET,
        ScopedDomainList,
        scoped_list_precedence,
    )

    def sl(name, scope, targets):
        return ScopedDomainList(name=name, tag=name, scope=scope, targets=targets)

    lists = [
        sl("everyone", "zone", [EVERYONE_TARGET]),
        sl("zone-trusted", "zone", ["trusted"]),
        sl("user-anna", "user", ["anna"]),
        sl("zone-guest", "zone", ["guest"]),
    ]
    assert [x.name for x in sorted(lists, key=scoped_list_precedence)] == [
        "user-anna",
        "zone-guest",
        "zone-trusted",
        "everyone",
    ]


def test_every_zone_device_is_keyed_by_mac():
    from types import SimpleNamespace

    from api.network.dns_filter.device_keys import (
        add_device_ips,
        device_list_slug,
        normalize_device_key,
    )

    ips: dict[str, str] = {}
    add_device_ips(
        ips, SimpleNamespace(device_mac="A2:B4:C6:D8:E0:F2"), "10.0.0.5", None
    )
    add_device_ips(ips, SimpleNamespace(device_mac=None), "10.0.0.6", DEVICE)
    assert ips == {PHONE_MAC: "10.0.0.5", DEVICE: "10.0.0.6"}
    assert normalize_device_key("undefined") is None
    assert device_list_slug(PHONE_MAC) == "a2b4c6d8e0f2"


def _page_catalog_doc(**control):
    base = {"host_pattern": r"^(www\.)?search\.example$", "set_params": {"udm": "14"}}
    base.update(control)
    return {
        "services": [
            {"id": "chatgpt", "domains": ["chatgpt.com"]},
            {"id": "search-ai", "domains": [], "page_controls": [base]},
        ]
    }


def test_bundled_catalogue_has_search_ai_without_domains(catalog):
    google = catalog.get("google-search-ai")
    assert google is not None and google.in_page and google.domains == ()
    control = google.page_controls[0].to_json()
    assert control["set_params"] == {"udm": "14"}
    assert control["block_params"] == {"udm": ["50"]}
    assert "google-search-ai" in catalog.page_service_ids()
    assert "chatgpt" not in catalog.page_service_ids()
    assert catalog.classify("www.google.com") is None
    assert not any(d == "google.com" for d in catalog.all_domains())


def test_page_controls_are_validated():
    parsed = cat.parse_catalog(_page_catalog_doc())
    assert parsed.get("search-ai").in_page
    for bad in (
        {"host_pattern": "(unclosed"},
        {"set_params": {"udm": "14; drop"}},
        {"block_paths": ["no-leading-slash"]},
        {"block_params": {"udm": []}},
    ):
        with pytest.raises(cat.CatalogError):
            cat.parse_catalog(_page_catalog_doc(**bad))
    with pytest.raises(cat.CatalogError):
        cat.parse_catalog({"services": [{"id": "nothing", "domains": []}]})
    with pytest.raises(cat.CatalogError):
        cat.parse_catalog(
            {
                "services": [
                    {
                        "id": "noop",
                        "domains": [],
                        "page_controls": [{"host_pattern": "^x$"}],
                    }
                ]
            }
        )


def test_page_services_follow_the_rule_modes_and_scope_order(catalog):
    policy = AIAccessPolicy(
        rules=[
            _rule("all", "block_all"),
            _rule("zone", "allow_selected", "trusted", ["google-search-ai"]),
            _rule("user", "allow_selected", "anna", ["chatgpt"]),
        ]
    )
    plan = planner.build_plan(policy, catalog, NOW)
    for pl in plan.lists.values():
        assert not any(d.startswith("google") for d in pl.domains)
    d = planner.decide
    assert d(plan, catalog, "google-search-ai", zone_id="guest")[0] is False
    assert d(plan, catalog, "google-search-ai", zone_id="trusted")[0] is True
    assert (
        d(plan, catalog, "google-search-ai", zone_id="trusted", username="anna")[0]
        is False
    )
    blocked = planner.blocked_page_services(plan, catalog, zone_ids=["trusted"])
    assert "google-search-ai" not in blocked
    assert "bing-copilot-search" in blocked
    assert (
        planner.blocked_page_services(
            planner.build_plan(AIAccessPolicy(), catalog, NOW), catalog
        )
        == []
    )


def test_page_rules_change_the_digest(catalog):
    a = planner.build_plan(
        AIAccessPolicy(rules=[_rule("all", "allow_selected", None, ["chatgpt"])]),
        catalog,
        NOW,
    )
    b = planner.build_plan(
        AIAccessPolicy(
            rules=[
                _rule("all", "allow_selected", None, ["chatgpt", "google-search-ai"])
            ]
        ),
        catalog,
        NOW,
    )
    assert a.page_digest() != b.page_digest()
    assert a.digest() != b.digest()


def test_roles_sharing_a_member_add_up_for_page_services(catalog):
    policy = AIAccessPolicy(
        rules=[
            _rule("all", "block_all"),
            _rule("role", "allow_all", "aaa"),
            _rule("role", "block_all", "zzz"),
        ]
    )
    plan = planner.build_plan(
        policy, catalog, NOW, role_members={"aaa": {"kid"}, "zzz": {"kid"}}
    )
    assert "google-search-ai" in planner.blocked_page_services(
        plan, catalog, roles=["aaa", "zzz"], username="kid"
    )


@pytest.mark.asyncio
async def test_browser_page_controls_for_a_blocked_person(world):
    await svc.upsert_rule(
        _rule("all", "allow_selected", None, ["bing-copilot-search"]), "admin"
    )
    controls = await svc.browser_page_controls(username="kid", roles=[])
    services = {c["service"] for c in controls}
    assert services == {"google-search-ai"}
    assert controls[0]["set_params"] == {"udm": "14"}
    await svc.upsert_rule(_rule("all", "allow_all"), "admin")
    assert await svc.browser_page_controls(username="kid", roles=[]) == []


@pytest.mark.asyncio
async def test_usage_sums_the_sources_and_the_legacy_key(catalog):
    db = _FakeDB()
    gateway = usage.AIUsageRecorder("gateway")
    browser = usage.AIUsageRecorder("browser")
    with patch("api.core.database.db", db), patch.object(
        usage, "usage_enabled", return_value=True
    ), patch.object(cat, "load_catalog", return_value=catalog):
        assert gateway.record("192.168.1.20", "chatgpt.com", blocked=True)
        assert browser.record(
            "192.168.1.20", None, blocked=True, service_id="google-search-ai", count=2
        )
        assert not browser.record(
            "192.168.1.20", None, blocked=True, service_id="no-such-service"
        )
        assert not browser.record("192.168.1.20", "example.com", blocked=True)
        await gateway.flush()
        await browser.flush()
        day = usage._day(__import__("time").time())
        db.kv[f"{usage.USAGE_KEY_PREFIX}{day}"] = {"192.168.1.20|chatgpt": [4, 0, 1.0]}
        rows = await usage.read_usage(1)
        with patch.object(db, "mget_confirmed_records", db.mget, create=True):
            selected, daily = await usage.read_usage_with_daily(
                1, confirmed=True, service_id="chatgpt"
            )
    by_service = {r["service"]: r for r in rows}
    assert by_service["chatgpt"]["queries"] == 5
    assert by_service["chatgpt"]["blocked"] == 1
    assert by_service["chatgpt"]["sources"] == {"gateway": [1, 1], "dns": [4, 0]}
    assert by_service["google-search-ai"]["sources"] == {"browser": [2, 2]}
    assert selected == [by_service["chatgpt"]]
    assert daily == [{"day": day, "queries": 5, "blocked": 1}]


@pytest.mark.asyncio
async def test_usage_flush_failure_warns_once(catalog, caplog):
    class _Broken(_FakeDB):
        async def set(self, key, value, expire=None, durable=True):
            raise RuntimeError("redis down")

    rec = usage.AIUsageRecorder("dns")
    with patch("api.core.database.db", _Broken()), patch.object(
        usage, "usage_enabled", return_value=True
    ), patch.object(cat, "load_catalog", return_value=catalog), patch.object(
        usage._logger, "warning"
    ) as warning:
        for _ in range(3):
            rec.record("192.168.1.20", "chatgpt.com", blocked=False)
            await rec.flush()
    assert warning.call_count == 1


@pytest.mark.asyncio
async def test_query_monitor_stop_flushes_ai_usage():
    from api.network.dns_filter.dns_query_monitor import DNSQueryMonitor

    monitor = DNSQueryMonitor(log_path="/nonexistent")
    with patch.object(usage.ai_usage_recorder, "flush", AsyncMock()) as flush, patch(
        "api.core.database.db", _FakeDB()
    ):
        await monitor.stop()
    flush.assert_awaited_once()


@pytest.mark.asyncio
async def test_unknown_rule_keeps_the_others_and_survives_an_edit(world):
    _manager, db = world
    await svc.save_policy(AIAccessPolicy(rules=[_rule("all", "block_all")]), "admin")
    raw = await db.get(svc.POLICY_KEY)
    future = {**_rule("user", "block_all", "kid").model_dump(mode="json")}
    future["mode"] = "future_mode"
    await db.set(svc.POLICY_KEY, {**raw, "rules": [*raw["rules"], future]})

    policy = await svc.load_policy()
    assert [r.scope for r in policy.rules] == ["all"]
    await svc.upsert_rule(_rule("zone", "block_all", "iot"), "admin")
    stored = (await db.get(svc.POLICY_KEY))["rules"]
    assert {r["mode"] for r in stored} == {"block_all", "future_mode"}
    assert len(stored) == 3


@pytest.mark.asyncio
async def test_unreadable_policy_keeps_the_managed_lists(world):
    manager, db = world
    await svc.save_policy(AIAccessPolicy(rules=[_rule("all", "block_all")]), "admin")
    applied = await svc.reconcile()
    before = len(await manager.list_assignments())
    await db.set(svc.POLICY_KEY, ["garbage"])
    with patch.object(svc, "warn_unknown_entries", AsyncMock()) as warn:
        assert await svc.reconcile() == applied
    assert warn.await_count == 1
    assert before and len(await manager.list_assignments()) == before
