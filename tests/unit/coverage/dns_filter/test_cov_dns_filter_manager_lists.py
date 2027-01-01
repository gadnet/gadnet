import importlib
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_dns_filter_helpers import FakeAudit, fake_db  # noqa: F401

from api.core.database_keys import DatabaseKeys
from api.core.exceptions import ValidationError
from api.network.dns_filter.models import (
    CustomDomainCreate,
    CustomDomainListCreate,
    CustomDomainListUpdate,
    CustomListAction,
    CustomListAssignmentCreate,
    CustomListAssignmentScope,
    DeviceDNSOverrideUpdate,
    DNSListSource,
    ListType,
    SourceStatus,
    ZoneDNSAssignmentUpdate,
)

mm = importlib.import_module("api.network.dns_filter.manager")
EVERYONE = "*"
MAC = "aa:bb:cc:dd:ee:ff"


@pytest.fixture
def mgr(fake_db, monkeypatch):  # noqa: F811
    m = mm.DNSFilterManager()
    audit = FakeAudit()
    monkeypatch.setattr(mm, "audit_logger", audit)
    dirty: list = []
    monkeypatch.setattr(mm, "_browser_policy_dirty", dirty.append)
    monkeypatch.setattr(mm, "_push_service_whitelist_domains", lambda: {"push.example"})
    monkeypatch.setattr(
        mm, "_pki_revocation_whitelist_domains", lambda: {"ocsp.example"}
    )
    zm = importlib.import_module("api.network.zones.manager")
    zones = [SimpleNamespace(zone_id="trusted"), SimpleNamespace(zone_id="guest")]
    monkeypatch.setattr(
        zm, "zone_manager", SimpleNamespace(list_zones=AsyncMock(return_value=zones))
    )
    guardian = importlib.import_module("api.auth.guardian")
    monkeypatch.setattr(
        guardian,
        "active_grants",
        AsyncMock(return_value={"kid": {"granted.example"}, "empty": set()}),
    )
    m.audit = audit
    m.dirty = dirty
    m.db = fake_db
    return m


async def _source(m, **kw):
    base = {"name": "Feed", "url": "https://lists.example.com/f.txt"}
    base.update(kw)
    src = DNSListSource(**base)
    await m._save_source(src)
    return src


async def _named_list(m, domains, list_type=ListType.BLACKLIST, **kw):
    return await m.create_custom_list(
        CustomDomainListCreate(
            name=kw.pop("name", "L"), list_type=list_type, domains=domains, **kw
        )
    )


async def test_keyword_mode_and_forms_survive_save_and_reload(mgr):
    named = await _named_list(
        mgr, ["zamek"], entry_type="keyword", keyword_matching="inflections"
    )
    loaded = await mgr.get_custom_list(named.list_id)
    assert loaded.keyword_matching == "inflections"
    assert "zamku" in loaded.keyword_variants["zamek"]
    await mgr.update_custom_list(
        named.list_id, CustomDomainListUpdate(keyword_matching="exact")
    )
    loaded = await mgr.get_custom_list(named.list_id)
    assert loaded.keyword_variants == {"zamek": ["zamek"]}
    await mgr.update_custom_list(
        named.list_id,
        CustomDomainListUpdate(domains=["hazard"], keyword_matching="fuzzy"),
    )
    loaded = await mgr.get_custom_list(named.list_id)
    assert loaded.keyword_matching == "fuzzy"
    assert "zamek" not in loaded.keyword_variants
    assert "hazardu" in loaded.keyword_variants["hazard"]


async def test_custom_domains_crud_and_filters(mgr):
    with pytest.raises(ValidationError):
        await mgr.add_custom_domain(
            CustomDomainCreate.model_construct(
                domain="!!", list_type=ListType.BLACKLIST, zone_id=None
            )
        )
    g = await mgr.add_custom_domain(
        CustomDomainCreate(domain="Ads.Example.com", list_type=ListType.BLACKLIST),
        created_by="admin",
    )
    assert g.domain == "ads.example.com" and g.created_by == "admin"
    z = await mgr.add_custom_domain(
        CustomDomainCreate(
            domain="ok.example", list_type=ListType.WHITELIST, zone_id="guest"
        )
    )
    expired = await mgr.add_custom_domain(
        CustomDomainCreate(
            domain="old.example",
            list_type=ListType.BLACKLIST,
            expires_at=datetime.now(UTC) - timedelta(days=1),
        )
    )
    mgr.db.store["dns:custom_domain:broken"] = {"domain": None}
    all_domains = await mgr.list_custom_domains()
    assert [d.domain for d in all_domains] == ["ads.example.com", "ok.example"]
    assert await mgr.get_custom_domain(expired.domain_id) is None
    assert [d.domain for d in await mgr.list_custom_domains(global_only=True)] == [
        "ads.example.com"
    ]
    assert [
        d.domain for d in await mgr.list_custom_domains(list_type=ListType.WHITELIST)
    ] == ["ok.example"]
    assert [d.domain for d in await mgr.list_custom_domains(zone_id="guest")] == [
        "ok.example"
    ]
    assert await mgr.delete_custom_domain(z.domain_id) is True
    assert await mgr.delete_custom_domain(z.domain_id) is False
    assert (await mgr.get_custom_domain(g.domain_id)).domain == "ads.example.com"


async def test_bulk_add(mgr, monkeypatch):
    ok, err, rejected = await mgr.add_custom_domains_bulk(
        ["a.example", "!!", "b.example"], ListType.BLACKLIST, comment="c"
    )
    assert (ok, err, rejected) == (2, 1, ["!!"])
    monkeypatch.setattr(mgr, "MAX_CUSTOM_DOMAINS_PER_ZONE", 2)
    with pytest.raises(ValueError, match="exceed"):
        await mgr.add_custom_domains_bulk(["c.example"], ListType.BLACKLIST)


async def test_zone_assignment_and_overrides(mgr):
    za = await mgr.update_zone_assignment(
        "guest", ZoneDNSAssignmentUpdate(whitelist_enabled=False)
    )
    assert za.whitelist_enabled is False
    assert (await mgr.get_zone_assignment("guest")).whitelist_enabled is False
    assert [a.zone_id for a in await mgr.list_zone_assignments()] == ["guest"]
    assert await mgr.delete_zone_assignment("guest") is True
    assert await mgr.get_zone_assignment("guest") is None

    ov = await mgr.set_device_override(
        MAC, DeviceDNSOverrideUpdate(custom_blacklist=["x.example"])
    )
    assert ov.custom_blacklist == ["x.example"]
    ov = await mgr.set_device_override(MAC, DeviceDNSOverrideUpdate(enabled=False))
    assert ov.enabled is False and ov.custom_blacklist == ["x.example"]
    assert len(await mgr.list_device_overrides()) == 1
    assert await mgr.delete_device_override(MAC) is True
    assert await mgr.delete_device_override(MAC) is False


async def test_custom_list_crud(mgr):
    lst = await _named_list(mgr, ["a.example", "!!bad"])
    assert lst.domains == ["a.example"] and lst.rejected_domains == ["!!bad"]
    got = await mgr.get_custom_list(lst.list_id)
    assert got.domains == ["a.example"]
    await _named_list(mgr, ["w.example"], ListType.WHITELIST, name="A")
    names = [x.name for x in await mgr.list_custom_lists()]
    assert names == ["A", "L"]
    assert [x.name for x in await mgr.list_custom_lists(ListType.WHITELIST)] == ["A"]
    assert await mgr.update_custom_list("missing", CustomDomainListUpdate()) is None
    upd = await mgr.update_custom_list(
        lst.list_id, CustomDomainListUpdate(domains=["b.example", "%%"], name="N")
    )
    assert upd.domains == ["b.example"] and upd.rejected_domains == ["%%"]
    assert await mgr.get_custom_list_domains(lst.list_id) == ["b.example"]
    assert mgr.dirty == ["list_updated"]
    a = await mgr.create_assignment(
        CustomListAssignmentCreate(
            list_id=lst.list_id,
            scope=CustomListAssignmentScope.ZONE,
            action=CustomListAction.BLOCK,
            zone_id="guest",
        )
    )
    assert await mgr.delete_custom_list(lst.list_id) is True
    assert await mgr.get_assignment(a.assignment_id) is None
    assert await mgr.delete_custom_list(lst.list_id) is False
    assert await mgr._list_entry_type(lst.list_id) == "missing"


async def test_assignment_validation_and_indexes(mgr):
    lst = await _named_list(mgr, ["a.example"])
    with pytest.raises(ValidationError, match="List not found"):
        await mgr.create_assignment(
            CustomListAssignmentCreate(
                list_id=str(uuid.uuid4()),
                scope=CustomListAssignmentScope.ALL,
                action=CustomListAction.BLOCK,
            )
        )
    with pytest.raises(ValidationError, match="List source not found"):
        await mgr.create_assignment(
            CustomListAssignmentCreate(
                source_id=str(uuid.uuid4()),
                scope=CustomListAssignmentScope.ALL,
                action=CustomListAction.BLOCK,
            )
        )
    for scope, msg in [
        (CustomListAssignmentScope.ZONE, "zone_id"),
        (CustomListAssignmentScope.DEVICE, "device_uuid"),
        (CustomListAssignmentScope.USER, "username"),
        (CustomListAssignmentScope.ROLE, "role"),
    ]:
        with pytest.raises(ValidationError, match=msg):
            await mgr.create_assignment(
                CustomListAssignmentCreate(
                    list_id=lst.list_id, scope=scope, action=CustomListAction.BLOCK
                )
            )
    with pytest.raises(ValidationError, match="names no target"):
        await mgr.create_assignment(
            CustomListAssignmentCreate(
                list_id=lst.list_id,
                scope=CustomListAssignmentScope.ALL,
                action=CustomListAction.BLOCK,
                zone_id="guest",
            )
        )
    created = {}
    for scope, kw in [
        (CustomListAssignmentScope.ZONE, {"zone_id": "guest"}),
        (CustomListAssignmentScope.DEVICE, {"device_uuid": MAC}),
        (CustomListAssignmentScope.USER, {"username": "kid"}),
        (CustomListAssignmentScope.ROLE, {"role": "child"}),
        (CustomListAssignmentScope.ALL, {}),
    ]:
        created[scope] = await mgr.create_assignment(
            CustomListAssignmentCreate(
                list_id=lst.list_id, scope=scope, action=CustomListAction.BLOCK, **kw
            )
        )
    assert [a.assignment_id for a in await mgr.get_assignments_for_zone("guest")] == [
        created[CustomListAssignmentScope.ZONE].assignment_id
    ]
    assert len(await mgr.get_assignments_for_device(MAC)) == 1
    assert len(await mgr.get_assignments_for_user("kid")) == 1
    assert len(await mgr.get_assignments_for_role("child")) == 1
    assert len(await mgr.list_assignments()) == 5
    assert len(await mgr.list_assignments(scope=CustomListAssignmentScope.ALL)) == 1
    assert (
        len(
            await mgr.list_assignments(
                scope=CustomListAssignmentScope.ALL, target_id="x"
            )
        )
        == 1
    )
    for a in created.values():
        assert await mgr.delete_assignment(a.assignment_id) is True
    assert await mgr.delete_assignment("missing") is False
    key = DatabaseKeys.dns_list_assignments_by_zone_key("guest")
    assert key not in mgr.db.store
    await mgr._add_to_set("k", "a")
    await mgr._add_to_set("k", "b")
    await mgr._add_to_set("k", "b")
    await mgr._remove_from_set("k", "a")
    assert mgr.db.store["k"] == ["b"]


async def test_domains_from_assignments_precedence(mgr):
    block = await _named_list(mgr, ["a.example", "b.example"], name="B")
    allow = await _named_list(mgr, ["b.example"], ListType.WHITELIST, name="A")
    words = await _named_list(mgr, ["casino"], name="W", entry_type="keyword")

    async def _assign(list_id, action, priority, enabled=True):
        return await mgr.create_assignment(
            CustomListAssignmentCreate(
                list_id=list_id,
                scope=CustomListAssignmentScope.ZONE,
                action=action,
                zone_id="guest",
                priority=priority,
                enabled=enabled,
            )
        )

    a1 = await _assign(block.list_id, CustomListAction.BLOCK, 10)
    a2 = await _assign(allow.list_id, CustomListAction.ALLOW, 5)
    a3 = await _assign(words.list_id, CustomListAction.BLOCK, 1)
    a4 = await _assign(block.list_id, CustomListAction.BLOCK, 1, enabled=False)
    bl, wl = await mgr.get_domains_from_assignments([a1, a2, a3, a4])
    assert bl == {"a.example"} and wl == {"b.example"}
    a2.priority = 50
    bl, wl = await mgr.get_domains_from_assignments([a1, a2])
    assert bl == {"a.example"} and wl == {"b.example"}


async def test_effective_domains_for_zone(mgr):
    bl_src = await _source(mgr, name="BL")
    wl_src = await _source(mgr, name="WL", list_type=ListType.WHITELIST)
    off = await _source(mgr, name="Off", enabled=False)
    await mgr.db.set(
        DatabaseKeys.dns_source_domains_key(bl_src.source_id), ["s.example"]
    )
    await mgr.db.set(
        DatabaseKeys.dns_source_allow_key(bl_src.source_id), ["ex.example"]
    )
    await mgr.db.set(
        DatabaseKeys.dns_source_allow_key(wl_src.source_id), ["wl.example"]
    )
    await mgr.update_zone_assignment(
        "guest",
        ZoneDNSAssignmentUpdate(
            enabled_sources=[bl_src.source_id, wl_src.source_id, off.source_id, "gone"]
        ),
    )
    await mgr.add_custom_domain(
        CustomDomainCreate(domain="g.example", list_type=ListType.BLACKLIST)
    )
    await mgr.add_custom_domain(
        CustomDomainCreate(domain="gw.example", list_type=ListType.WHITELIST)
    )
    await mgr.add_custom_domain(
        CustomDomainCreate(
            domain="z.example", list_type=ListType.BLACKLIST, zone_id="guest"
        )
    )
    await mgr.add_custom_domain(
        CustomDomainCreate(
            domain="zw.example", list_type=ListType.WHITELIST, zone_id="guest"
        )
    )
    lst = await _named_list(mgr, ["l.example", "push.example"])
    await mgr.create_assignment(
        CustomListAssignmentCreate(
            list_id=lst.list_id,
            scope=CustomListAssignmentScope.ZONE,
            action=CustomListAction.BLOCK,
            zone_id="guest",
        )
    )
    await mgr.create_assignment(
        CustomListAssignmentCreate(
            source_id=wl_src.source_id,
            scope=CustomListAssignmentScope.ZONE,
            action=CustomListAction.ALLOW,
            zone_id="guest",
        )
    )
    await mgr.create_assignment(
        CustomListAssignmentCreate(
            source_id=bl_src.source_id,
            scope=CustomListAssignmentScope.ZONE,
            action=CustomListAction.BLOCK,
            zone_id="guest",
        )
    )
    bl, wl = await mgr.get_effective_domains_for_zone("guest")
    assert bl == {"s.example", "g.example", "z.example", "l.example"}
    assert wl == {
        "ex.example",
        "wl.example",
        "gw.example",
        "zw.example",
        "push.example",
        "ocsp.example",
    }
    bl2, _ = await mgr.get_effective_domains_for_zone("guest", include_sources=False)
    assert "s.example" not in bl2

    rpz = SimpleNamespace(generate_zone_rpz=AsyncMock(return_value="/x.rpz"))
    mm.rpz_generator, saved = rpz, mm.rpz_generator
    try:
        assert await mgr.generate_zone_rpz("guest") == "/x.rpz"
        assert rpz.generate_zone_rpz.await_args.kwargs["blacklist_domains"] == bl
        mgr.RPZ_ENABLED = False
        assert await mgr.generate_zone_rpz("guest") is None
    finally:
        mm.rpz_generator = saved


async def test_lookup_domain_delegates(mgr, monkeypatch):
    dl = importlib.import_module("api.network.dns_filter.domain_lookup")
    explain = AsyncMock(return_value="verdict")
    monkeypatch.setattr(dl, "explain_domain", explain)
    assert await mgr.lookup_domain("a.example", zone_id="z") == "verdict"
    explain.assert_awaited_once_with("a.example", zone_id="z", device_uuid=None)


async def test_collect_scoped_domain_lists(mgr):
    blk = await _named_list(mgr, ["blk.example", "both.example"], name="B")
    alw = await _named_list(mgr, ["both.example"], ListType.WHITELIST, name="A")
    bl_src = await _source(mgr, name="BL")
    wl_src = await _source(mgr, name="WL", list_type=ListType.WHITELIST)
    await mgr.db.set(
        DatabaseKeys.dns_source_domains_key(bl_src.source_id), ["s.example"]
    )
    await mgr.db.set(DatabaseKeys.dns_source_allow_key(bl_src.source_id), ["x.example"])
    await mgr.db.set(DatabaseKeys.dns_source_allow_key(wl_src.source_id), ["w.example"])
    await mgr.update_zone_assignment(
        "trusted",
        ZoneDNSAssignmentUpdate(enabled_sources=[bl_src.source_id, wl_src.source_id]),
    )
    await mgr.update_zone_assignment(
        "guest", ZoneDNSAssignmentUpdate(enabled_sources=[bl_src.source_id])
    )
    await mgr.set_device_override(
        MAC,
        DeviceDNSOverrideUpdate(
            custom_blacklist=["dev.example"],
            custom_sources=[wl_src.source_id],
            blocked_sources=[bl_src.source_id],
        ),
    )
    await mgr.set_device_override(
        "11:22:33:44:55:66", DeviceDNSOverrideUpdate(enabled=False)
    )

    async def _assign(**kw):
        await mgr.create_assignment(CustomListAssignmentCreate(**kw))

    for list_id, action in [(blk.list_id, "block"), (alw.list_id, "allow")]:
        await _assign(list_id=list_id, scope="zone", action=action, zone_id="guest")
        await _assign(list_id=list_id, scope="device", action=action, device_uuid=MAC)
        await _assign(list_id=list_id, scope="user", action=action, username="kid")
        await _assign(list_id=list_id, scope="role", action=action, role="child")
        await _assign(list_id=list_id, scope="all", action=action)
    await _assign(
        source_id=bl_src.source_id, scope="user", action="allow", username="kid"
    )
    await _assign(
        source_id=wl_src.source_id, scope="role", action="block", role="child"
    )
    await _assign(source_id=wl_src.source_id, scope="all", action="allow")
    await _assign(
        source_id=bl_src.source_id, scope="device", action="block", device_uuid=MAC
    )
    await _assign(
        source_id=bl_src.source_id, scope="zone", action="block", zone_id="iot"
    )

    lists = {sl.name: sl for sl in await mgr.collect_scoped_domain_lists()}
    assert "zone-iot" not in lists
    zone_iot = lists["zone-guest"]
    assert (
        zone_iot.blacklist == {"blk.example"} and "both.example" in zone_iot.whitelist
    )
    dev = [sl for sl in lists.values() if sl.scope == "device"][0]
    assert {"dev.example", "blk.example"} <= dev.blacklist
    assert dev.whitelist == {"both.example"}
    assert lists["user-kid"].whitelist == {"both.example"}
    assert "blk.example" in lists["role-child"].blacklist
    assert lists["role-child"].whitelist == {"both.example"}
    assert lists["everyone"].targets == [EVERYONE]
    assert lists["grant-kid"].whitelist == {"granted.example"}
    assert "grant-empty" not in lists
    src = [
        sl
        for sl in lists.values()
        if sl.scope == "source" and sl.blacklist == {"s.example"}
    ][0]
    assert src.targets == [EVERYONE]
    assert src.excluded_devices == [MAC]
    assert src.device_targets == [MAC]
    srcs_allow = [sl for sl in lists.values() if sl.name.endswith("-as-allow")]
    assert srcs_allow[0].whitelist == {"s.example", "x.example"}
    assert srcs_allow[0].user_targets == ["kid"]
    as_block = [sl for sl in lists.values() if sl.name.endswith("-as-block")][0]
    assert as_block.blacklist == {"w.example"} and as_block.role_targets == ["child"]


async def test_collect_scoped_lists_tolerates_failures(mgr, monkeypatch):
    monkeypatch.setattr(mgr, "list_assignments", AsyncMock(side_effect=RuntimeError))
    monkeypatch.setattr(
        mgr, "list_zone_assignments", AsyncMock(side_effect=RuntimeError)
    )
    monkeypatch.setattr(
        mgr, "list_device_overrides", AsyncMock(side_effect=RuntimeError)
    )
    guardian = importlib.import_module("api.auth.guardian")
    monkeypatch.setattr(guardian, "active_grants", AsyncMock(side_effect=RuntimeError))
    assert await mgr.collect_scoped_domain_lists() == []


async def test_scoped_lists_for_publication_reject_partial_results(mgr, monkeypatch):
    monkeypatch.setattr(
        mgr, "list_device_overrides", AsyncMock(side_effect=RuntimeError("storage"))
    )

    with pytest.raises(RuntimeError, match="Unable to collect device overrides"):
        await mgr.collect_scoped_domain_lists(require_complete=True)
    mgr.list_device_overrides.assert_awaited_once_with(require_complete=True)


async def test_tag_long_names_are_disambiguated(mgr):
    lst = await _named_list(mgr, ["a.example"])
    long_a = "u" * 30 + "a"
    long_b = "u" * 30 + "b"
    for name in (long_a, long_b):
        await mgr.create_assignment(
            CustomListAssignmentCreate(
                list_id=lst.list_id, scope="user", action="block", username=name
            )
        )
    tags = {
        sl.tag
        for sl in await mgr.collect_scoped_domain_lists()
        if sl.name.startswith("user")
    }
    assert len(tags) == 2
    assert all(t.startswith("gu__" + "u" * 8 + "_") for t in tags)


@pytest.mark.parametrize(
    ("scope", "field", "targets"),
    [
        ("user", "username", ("team-a", "team_a")),
        ("user", "username", ("team", "team_a")),
        (
            "device",
            "device_uuid",
            (
                "11111111-2222-3333-4444-555555555551",
                "11111111-2222-3333-4444-555555555552",
            ),
        ),
    ],
)
async def test_scoped_lists_keep_distinct_principals(mgr, scope, field, targets):
    for index, target in enumerate(targets):
        named = await _named_list(mgr, [f"list{index}.example"])
        await mgr.create_assignment(
            CustomListAssignmentCreate(
                list_id=named.list_id, scope=scope, action="block", **{field: target}
            )
        )
    lists = {
        item.targets[0]: item
        for item in await mgr.collect_scoped_domain_lists(require_complete=True)
        if item.scope == scope and item.targets[0] in targets
    }
    assert set(lists) == set(targets)
    assert len({item.name for item in lists.values()}) == 2
    assert len({item.tag for item in lists.values()}) == 2
    assert f"{lists[targets[0]].tag}_a" != lists[targets[1]].tag
    for index, target in enumerate(targets):
        assert lists[target].blacklist == {f"list{index}.example"}


async def test_all_zone_ids_without_registry(mgr, monkeypatch):
    zm = importlib.import_module("api.network.zones.manager")
    monkeypatch.setattr(
        zm, "zone_manager", SimpleNamespace(list_zones=AsyncMock(side_effect=OSError))
    )
    assert await mm.DNSFilterManager._all_zone_ids([]) == set()


@pytest.fixture
def pipeline(monkeypatch):
    lbu = importlib.import_module("api.infrastructure.system.lbu_debounce")
    commits: list = []
    monkeypatch.setattr(lbu, "schedule_lbu_commit_debounced", commits.append)
    cat = importlib.import_module("api.network.dns_filter.category_manager")
    fake = SimpleNamespace(
        _trigger_reapply=AsyncMock(return_value=(True, "ok")),
        last_apply_reloaded=True,
    )
    monkeypatch.setattr(cat, "category_manager", fake)
    return SimpleNamespace(commits=commits, cat=fake)


async def test_reapply_and_apply_paths(mgr, pipeline):
    assert await mgr.apply_zone_configuration("guest") is True
    assert pipeline.commits == ["dns filter: apply_zone_configuration:guest"]
    assert mgr.audit.types() == ["dns_unbound_reloaded"]
    assert await mgr.apply_all_zones(persist_state=False) is True
    assert len(pipeline.commits) == 1
    pipeline.cat._trigger_reapply.return_value = (False, "bad")
    assert await mgr.apply_all_zones() is False
    pipeline.cat._trigger_reapply.side_effect = RuntimeError("x")
    assert await mgr.apply_all_zones() is False
    mgr.RPZ_ENABLED = False
    assert await mgr.apply_zone_configuration("g") is True
    assert await mgr.apply_all_zones() is True
    assert await mgr.regenerate_all_zones_if_changed() is True


async def test_regenerate_if_changed(mgr, pipeline):
    lst = await _named_list(mgr, ["a.example"])
    await mgr.create_assignment(
        CustomListAssignmentCreate(list_id=lst.list_id, scope="all", action="block")
    )
    assert await mgr.regenerate_all_zones_if_changed() is True
    assert pipeline.cat._trigger_reapply.await_count == 1
    assert await mgr.regenerate_all_zones_if_changed() is True
    assert pipeline.cat._trigger_reapply.await_count == 1
    await mgr.update_custom_list(
        lst.list_id, CustomDomainListUpdate(domains=["b.example"])
    )
    pipeline.cat._trigger_reapply.return_value = (False, "x")
    assert await mgr.regenerate_all_zones_if_changed() is False
    assert mgr._last_rpz_apply_hash is not None


async def test_zone_lifecycle(mgr, pipeline, tmp_path, monkeypatch):
    src = await _source(mgr)
    await _source(mgr, name="Off", enabled=False)
    await mgr.initialize_zone("new")
    za = await mgr.get_zone_assignment("new")
    assert za.enabled_sources == [src.source_id]
    await mgr.add_custom_domain(
        CustomDomainCreate(
            domain="z.example", list_type=ListType.BLACKLIST, zone_id="new"
        )
    )
    rpz_file = tmp_path / "zone-new.rpz"
    rpz_file.write_text("x")
    fake_rpz = SimpleNamespace(
        remove_zone_rpz=AsyncMock(), rpz_directory=Path(tmp_path)
    )
    monkeypatch.setattr(mm, "rpz_generator", fake_rpz)
    await mgr.cleanup_zone("new")
    assert await mgr.get_zone_assignment("new") is None
    assert await mgr.list_custom_domains(zone_id="new") == []
    assert not rpz_file.exists()
    fake_rpz.remove_zone_rpz.assert_awaited_once_with("new")

    mgr.db.store[DatabaseKeys.dns_zone_assignment_key("broken")] = {"bad": 1}
    await mgr.sync_zones(["broken", "fresh"])
    assert await mgr.get_zone_assignment("fresh") is not None
    assert mgr.db.store[DatabaseKeys.dns_zone_assignment_key("broken")] == {"bad": 1}


async def test_statistics(mgr):
    a = await _source(
        mgr, domain_count=3, last_refresh=datetime(2026, 1, 1, tzinfo=UTC)
    )
    await _source(
        mgr,
        name="W",
        list_type=ListType.WHITELIST,
        domain_count=2,
        last_refresh=datetime(2026, 2, 1, tzinfo=UTC),
        status=SourceStatus.ERROR,
    )
    await mgr.add_custom_domain(
        CustomDomainCreate(domain="c.example", list_type=ListType.BLACKLIST)
    )
    stats = await mgr.get_statistics()
    assert stats.total_sources == 2 and stats.active_sources == 1
    assert stats.total_blocked_domains == 3 and stats.total_allowed_domains == 2
    assert stats.custom_rules == 1
    assert stats.last_refresh == datetime(2026, 2, 1, tzinfo=UTC)
    assert a.source_id
