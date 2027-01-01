import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.auth.models import WeeklySchedule
from api.network.dns_filter.models import (
    CategoryAction,
    CategoryRule,
    DomainCategory,
    DomainFilterPolicy,
    PolicyAssignment,
    PolicyAssignmentScope,
)
from api.network.dns_filter.unbound_config_generator import ScopedDomainList

dl = importlib.import_module("api.network.dns_filter.domain_lookup")

MAC = "aa:bb:cc:dd:ee:ff"


def _sl(name, scope, **kw):
    return ScopedDomainList(name=name, tag=name.replace("-", "_"), scope=scope, **kw)


def test_client_routes():
    c = dl._Client({"trusted"}, MAC, {"kid"}, {"child"})
    assert c.list_route(_sl("d", "source", device_targets=[MAC]), set()) == "device"
    assert c.list_route(_sl("r", "source", role_targets=["child"]), set()) == "person"
    assert (
        c.list_route(
            _sl("x", "source", targets=["trusted"], excluded_devices=[MAC]), set()
        )
        is None
    )
    assert c.list_route(_sl("e", "zone", targets=["*"]), set()) == "zone"
    assert c.list_route(_sl("z", "zone", targets=["guest"]), set()) is None
    assert c.list_route(_sl("dv", "device", targets=[MAC]), set()) == "device"
    assert c.list_route(_sl("dv2", "device", targets=["other"]), set()) is None
    assert c.list_route(_sl("u", "user", targets=["kid"]), set()) == "person"
    assert c.list_route(_sl("ro", "role", targets=["child"]), set()) == "person"
    assert c.list_route(_sl("p", "policy", targets=["pol"]), {"pol"}) == "policy"
    assert c.list_route(_sl("q", "weird"), set()) is None
    assert c.list_applies(_sl("u", "user", targets=["kid"]), set())
    assert c.signature() == "trusted|aa:bb:cc:dd:ee:ff|kid|child"
    assert not c.shared and dl._Client(set(), None, {"a", "b"}).shared


def test_policy_routes_and_reaching_person():
    c = dl._Client({"trusted"}, MAC, {"kid"}, {"child"})
    a = [
        PolicyAssignment(policy_id="all", scope=PolicyAssignmentScope.ALL),
        PolicyAssignment(
            policy_id="allx",
            scope=PolicyAssignmentScope.ALL,
            excluded_usernames=["kid"],
        ),
        PolicyAssignment(
            policy_id="z", scope=PolicyAssignmentScope.ZONE, zone_id="trusted"
        ),
        PolicyAssignment(
            policy_id="d", scope=PolicyAssignmentScope.DEVICE, device_uuid=MAC.upper()
        ),
        PolicyAssignment(
            policy_id="u", scope=PolicyAssignmentScope.USER, username="kid"
        ),
        PolicyAssignment(policy_id="r", scope=PolicyAssignmentScope.ROLE, role="child"),
        PolicyAssignment(
            policy_id="off", scope=PolicyAssignmentScope.ALL, enabled=False
        ),
    ]
    routes = dl._policy_routes(a, c)
    assert routes == {
        "all": {"zone"},
        "z": {"zone"},
        "d": {"device"},
        "u": {"person"},
        "r": {"person"},
    }
    lists = [
        _sl("user-kid", "user", targets=["kid"]),
        _sl("zone-t", "zone", targets=["trusted"]),
    ]
    assert [x.name for x in dl.lists_reaching_person(lists, a, "kid", ["child"])] == [
        "user-kid"
    ]


def _policy(pid, rules):
    return DomainFilterPolicy(
        policy_id=pid,
        name=pid,
        category_rules=[
            CategoryRule(category=c, action=act, **kw) for c, act, kw in rules
        ],
    )


@pytest.fixture
def cat(monkeypatch):
    cm = importlib.import_module("api.network.dns_filter.category_manager")
    fake = SimpleNamespace(
        get_category_domains=AsyncMock(return_value={"casino.example"}),
        _build_zone_inputs=AsyncMock(
            return_value=(
                {"trusted": ["10.0.1.0/24", "bogus"]},
                {MAC: "10.0.1.5"},
                {"kid": ["10.0.1.5"]},
            )
        ),
        list_category_sources=AsyncMock(return_value=[]),
        list_policies=AsyncMock(return_value=[]),
        list_policy_assignments=AsyncMock(return_value=[]),
    )
    monkeypatch.setattr(cm, "category_manager", fake)
    roles = importlib.import_module("api.auth.roles.store")
    monkeypatch.setattr(
        roles.role_store, "members_by_role", AsyncMock(return_value={"child": {"kid"}})
    )
    return fake


async def test_decide_categories_and_schedule(cat):
    pol = _policy(
        "p",
        [
            (DomainCategory.GAMBLING, CategoryAction.BLOCK, {}),
            (
                DomainCategory.GAMES,
                CategoryAction.BLOCK,
                {"schedule": WeeklySchedule()},
            ),
            (DomainCategory.NEWS, CategoryAction.ALLOW, {}),
        ],
    )
    tmpl = DomainFilterPolicy(policy_id="t", name="t", is_template=True)
    a = [PolicyAssignment(policy_id="p", scope=PolicyAssignmentScope.ZONE, zone_id="z")]
    client = dl._Client({"z"}, None, set())
    out = await dl._decide("www.casino.example", client, [], [pol, tmpl], a)
    assert (
        out["source"] == "category:gambling"
        and out["matched_entry"] == "casino.example"
    )
    out = await dl._decide(
        "www.casino.example", client, [], [pol], a, {"gambling": frozenset()}
    )
    assert out["blocked"] is False


async def test_explain_paths(cat, monkeypatch):
    mm = importlib.import_module("api.network.dns_filter.manager")
    lists = [
        _sl("dev", "device", targets=[MAC], blacklist={"dev.example"}),
        _sl(
            "user-kid",
            "user",
            targets=["kid"],
            whitelist={"ok.example"},
            blacklist={"kid.example"},
        ),
        _sl("zone-g", "zone", targets=["guest"], blacklist={"guest.example"}),
    ]
    fake_dfm = SimpleNamespace(
        get_device_override=AsyncMock(return_value=SimpleNamespace(enabled=True)),
        list_zone_assignments=AsyncMock(
            return_value=[SimpleNamespace(zone_id="guest")]
        ),
    )
    monkeypatch.setattr(mm, "dns_filter_manager", fake_dfm)
    monkeypatch.setattr(
        dl,
        "load_scoped_inputs",
        AsyncMock(
            return_value=(
                lists,
                [],
                [
                    PolicyAssignment(
                        policy_id="p",
                        scope=PolicyAssignmentScope.ZONE,
                        zone_id="trusted",
                    )
                ],
            )
        ),
    )
    bad = await dl.explain_domain("not a domain!")
    assert bad.blocked is False and bad.domain == "not a domain!"
    res = await dl.explain_domain("a.dev.example", device_uuid=MAC.upper())
    assert res.blocked and res.device_override and res.zone_id == "trusted"
    res = await dl.explain_domain("kid.example", device_uuid=MAC)
    assert res.blocked and res.source == "user:user-kid"
    res = await dl.explain_domain("ok.example", username="kid")
    assert res.whitelisted
    res = await dl.explain_domain("guest.example", zone_id="guest")
    assert res.blocked
    res = await dl.explain_domain("guest.example")
    assert res.blocked and res.zone_id == "guest"
    assert {z["zone_id"] for z in res.per_zone} == {"guest", "trusted"}
    cat._build_zone_inputs.side_effect = RuntimeError("zones down")
    client = await dl._client_for_device(MAC, "x")
    assert client.zone_ids == {"x"} and client.usernames == set()


async def test_roles_of_and_host_key(cat, monkeypatch):
    assert await dl._roles_of(set()) == set()
    assert await dl._roles_of({"kid"}) == {"child"}
    roles = importlib.import_module("api.auth.roles.store")
    monkeypatch.setattr(
        roles.role_store, "members_by_role", AsyncMock(side_effect=RuntimeError)
    )
    assert await dl._roles_of({"kid"}) == set()
    assert dl._host_key(None) is None
    assert dl._host_key("garbage") is None
    assert dl._host_key("::ffff:10.0.0.1") == "10.0.0.1"
    assert dl._host_key("fe80::1%br-lan") == "fe80::1"


async def test_category_cache(cat):
    cache = dl.CategoryDomainCache()
    assert await cache.get_many(set()) == ({}, ())
    src = SimpleNamespace(
        source_id="s1",
        category=DomainCategory.GAMBLING,
        enabled=True,
        last_refresh=None,
        domain_count=1,
        updated_at=None,
    )
    cat.list_category_sources.return_value = [src]
    out, rev = await cache.get_many({DomainCategory.GAMBLING, DomainCategory.ADULT})
    assert out["gambling"] == frozenset({"casino.example"})
    assert len(rev) == 2
    await cache.get_many({DomainCategory.GAMBLING})
    assert cat.get_category_domains.await_count == 2
    assert set(cache._entries) == {"gambling"}
    cat.get_category_domains.side_effect = RuntimeError("redis")
    src.domain_count = 2
    out, _ = await cache.get_many({DomainCategory.GAMBLING})
    assert out == {}


async def test_lookup_inputs_load_and_decide(cat, monkeypatch):
    pol = _policy("p", [(DomainCategory.GAMBLING, CategoryAction.BLOCK, {})])
    lists = [_sl("user-kid", "user", targets=["kid"], whitelist={"ok.example"})]
    assignments = [
        PolicyAssignment(policy_id="p", scope=PolicyAssignmentScope.ROLE, role="child")
    ]
    inputs = await dl.LookupInputs.load(scoped=(lists, [pol], assignments))
    assert inputs.zones_for_ip("10.0.1.5") == {"trusted"}
    assert inputs.zones_for_ip(None) == set()
    assert inputs.device_keys_for_ip("10.0.1.5") == {MAC}
    assert inputs.people_for_ip("10.0.1.5") == {"kid"}
    assert inputs.roles_of("kid") == {"child"}
    res = await dl.decide_for_person("www.casino.example", "kid", "10.0.1.5", inputs)
    assert res.blocked and res.zone_id == "trusted"
    res = await dl.decide_for_person("ok.example", "kid", "10.0.1.5", inputs)
    assert res.whitelisted
    res = await dl.decide_for_person("!!", "kid", None, inputs)
    assert res.blocked is False
    cat._build_zone_inputs.side_effect = RuntimeError("zones")
    roles = importlib.import_module("api.auth.roles.store")
    monkeypatch.setattr(
        roles.role_store, "members_by_role", AsyncMock(side_effect=RuntimeError)
    )
    monkeypatch.setattr(
        dl.category_domain_cache, "get_many", AsyncMock(side_effect=RuntimeError)
    )
    degraded = await dl.LookupInputs.load(scoped=([], [], []))
    assert degraded.zone_subnets == {} and degraded.members_by_role == {}
    assert degraded.revision != inputs.revision
    direct = dl.LookupInputs(lists, [pol], assignments, {"z": ["bogus"]}, {})
    assert direct.zones_for_ip("10.0.0.1") == set()
