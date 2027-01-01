from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic import ValidationError

from api.network.dns_filter.domain_lookup import _Client
from api.network.dns_filter.manager import DNSFilterManager, _scoped_tag
from api.network.dns_filter.models import (
    CustomListAction,
    CustomListAssignment,
    CustomListAssignmentCreate,
    CustomListAssignmentScope,
    DNSListSource,
    ListType,
)
from api.network.dns_filter.unbound_config_generator import (
    ScopedDomainList,
    UnboundConfigGenerator,
)

SRC = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
ALLOW_SRC = "11111111-bbbb-cccc-dddd-eeeeeeeeeeee"
DEV = "22222222-3333-4444-5555-666666666666"


def _tag(prefix: str, raw: str) -> str:
    return f"{prefix}_{raw.replace('-', '_')}"


def _manager(sources, zone_assignments=(), overrides=()):
    mgr = DNSFilterManager.__new__(DNSFilterManager)
    mgr.list_sources = AsyncMock(return_value=list(sources))
    domains = {SRC: ["ads.example", "track.example"], ALLOW_SRC: []}
    allows = {SRC: ["cdn.example"], ALLOW_SRC: ["school.example"]}
    mgr._read_source_rules = AsyncMock(
        side_effect=lambda source: (domains[source.source_id], allows[source.source_id])
    )
    return mgr


def _block_source(**kw):
    return DNSListSource(
        source_id=SRC, name="Ads", url="https://example.org/ads.txt", **kw
    )


def _allow_source():
    return DNSListSource(
        source_id=ALLOW_SRC,
        name="School",
        url="https://example.org/school.txt",
        list_type=ListType.WHITELIST,
    )


def _assign(source_id, scope, action, **target):
    return CustomListAssignment(
        source_id=source_id, scope=scope, action=action, **target
    )


def test_assignment_needs_exactly_one_list_reference():
    with pytest.raises(ValidationError):
        CustomListAssignmentCreate(
            scope="zone", action="block", zone_id="guest"
        )
    with pytest.raises(ValidationError):
        CustomListAssignmentCreate(
            list_id=SRC, source_id=SRC, scope="zone", action="block", zone_id="g"
        )
    ok = CustomListAssignmentCreate(
        source_id=SRC, scope="user", action="allow", username="alice"
    )
    assert ok.list_id is None and ok.source_id == SRC
    legacy = CustomListAssignment(
        list_id="L1", scope="zone", action="block", zone_id="guest"
    )
    assert legacy.source_id is None


@pytest.mark.asyncio
async def test_block_source_assigned_to_user_and_device_joins_its_own_rpz_zone():
    mgr = _manager([_block_source()])
    zone = MagicMock(
        zone_id="guest",
        enabled_sources=[SRC],
        blacklist_enabled=True,
        whitelist_enabled=True,
    )
    lists = await mgr._collect_source_lists(
        [zone],
        _tag,
        [],
        [
            _assign(SRC, "user", "block", username="alice"),
            _assign(SRC, "device", "block", device_uuid=DEV),
        ],
    )
    by_name = {sl.name: sl for sl in lists}
    block = by_name[f"src-{SRC}"]
    assert block.blacklist == {"ads.example", "track.example"}
    assert block.targets == ["guest"]
    assert block.user_targets == ["alice"]
    assert block.device_targets == [DEV]
    allow = by_name[f"src-{SRC}-allow"]
    assert allow.whitelist == {"cdn.example"}
    assert allow.user_targets == ["alice"]
    assert len(lists) == 2


@pytest.mark.asyncio
async def test_block_source_assigned_as_allow_whitelists_it_for_that_target_only():
    mgr = _manager([_block_source()])
    lists = await mgr._collect_source_lists(
        [], _tag, [], [_assign(SRC, "user", "allow", username="bob")]
    )
    (only,) = lists
    assert only.name == f"src-{SRC}-as-allow"
    assert only.scope == "source_allow"
    assert only.whitelist == {"ads.example", "track.example", "cdn.example"}
    assert only.blacklist == set()
    assert only.user_targets == ["bob"] and only.targets == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("left", "right"),
    [(SRC, "aaaaaaaa-bbbb-cccc-dddd-ffffffffffff"), ("feed", "feed-allow")],
)
async def test_distinct_sources_keep_separate_names_tags_and_targets(left, right):
    sources = [
        DNSListSource(source_id=key, name=key, url="https://example.org/list.txt")
        for key in (left, right)
    ]
    mgr = _manager(sources)
    mgr._read_source_rules = AsyncMock(
        side_effect=lambda source: (
            (["first.example"], ["exception.example"])
            if source.source_id == left
            else (["second.example"], [])
        )
    )
    lists = await mgr._collect_source_lists(
        [],
        _scoped_tag,
        source_assignments=[
            _assign(left, "user", "block", username="alice"),
            _assign(right, "user", "block", username="bob"),
        ],
    )

    assert (
        len(lists)
        == len({item.name for item in lists})
        == len({item.tag for item in lists})
        == 3
    )
    by_domains = {
        frozenset(item.blacklist or item.whitelist): item.user_targets for item in lists
    }
    assert by_domains == {
        frozenset({"first.example"}): ["alice"],
        frozenset({"exception.example"}): ["alice"],
        frozenset({"second.example"}): ["bob"],
    }


@pytest.mark.asyncio
async def test_allow_source_assigned_as_block_to_a_zone():
    mgr = _manager([_allow_source()])
    lists = await mgr._collect_source_lists(
        [], _tag, [], [_assign(ALLOW_SRC, "zone", "block", zone_id="kids")]
    )
    (only,) = lists
    assert only.scope == "source"
    assert only.blacklist == {"school.example"}
    assert only.targets == ["kids"]


@pytest.mark.asyncio
async def test_disabled_source_or_assignment_renders_nothing():
    mgr = _manager([_block_source(enabled=False)])
    assert (
        await mgr._collect_source_lists(
            [], _tag, [], [_assign(SRC, "user", "block", username="alice")]
        )
        == []
    )
    mgr = _manager([_block_source()])
    off = _assign(SRC, "user", "block", username="alice")
    off.enabled = False
    assert await mgr._collect_source_lists([], _tag, [], [off]) == []


@pytest.mark.asyncio
async def test_named_list_resolution_skips_source_assignments():
    mgr = DNSFilterManager.__new__(DNSFilterManager)
    mgr.get_custom_list_domains = AsyncMock(return_value=["named.example"])
    mgr._list_entry_type = AsyncMock(return_value="domain")
    bl, wl = await mgr.get_domains_from_assignments(
        [
            _assign(SRC, "zone", "block", zone_id="guest"),
            CustomListAssignment(
                list_id="L1", scope="zone", action="block", zone_id="guest"
            ),
        ]
    )
    assert bl == {"named.example"} and wl == set()
    mgr.get_custom_list_domains.assert_awaited_once_with("L1")


@pytest.mark.asyncio
async def test_generator_tags_every_device_of_an_assigned_user(tmp_path):
    rpz_dir = tmp_path / "rpz"
    conf_dir = tmp_path / "conf.d"
    rpz_dir.mkdir()
    conf_dir.mkdir()
    gen = UnboundConfigGenerator(
        rpz_directory=str(rpz_dir), conf_directory=str(conf_dir), ttl=300
    )
    tags_conf = conf_dir / "rpz-tags.conf"
    scoped = [
        ScopedDomainList(
            name="src-aaaa",
            tag="gs_aaaa",
            scope="source",
            blacklist={"ads.example"},
            user_targets=["alice"],
        )
    ]
    mod = "api.network.dns_filter.unbound_config_generator"
    with patch(f"{mod}.UNBOUND_TAGS_CONF", str(tags_conf)), patch(
        f"{mod}.UNBOUND_RPZ_CONF", str(conf_dir / "rpz-zones.conf")
    ), patch(f"{mod}.LEGACY_RPZ_CONF", str(conf_dir / "legacy.conf")), patch(
        f"{mod}.UNBOUND_SAFE_SEARCH_CONF", str(conf_dir / "ss.conf")
    ), patch.object(
        gen, "generate_all_category_rpz", AsyncMock()
    ):
        ok = await gen.generate_full_config(
            policies=[],
            assignments=[],
            zone_subnets={"guest": ["10.0.0.0/24"]},
            device_ips={},
            category_domains={},
            user_device_ips={"alice": ["10.0.0.7", "10.0.0.8"], "bob": ["10.0.0.9"]},
            scoped_lists=scoped,
        )
    assert ok is True
    text = tags_conf.read_text()
    tagged = {
        ln.split(":", 1)[1].split()[0]
        for ln in text.splitlines()
        if ln.strip().startswith("access-control-tag:") and "gs_aaaa" in ln
    }
    assert tagged == {"10.0.0.7", "10.0.0.8"}
    assert "ads.example CNAME ." in (rpz_dir / "src-aaaa.rpz").read_text()


def test_lookup_applies_a_user_targeted_source_list_to_that_users_device():
    sl = ScopedDomainList(
        name="src-x", tag="gs_x", scope="source", user_targets=["alice"]
    )
    assert _Client(set(), DEV, {"alice"}).list_applies(sl, set())
    assert not _Client({"guest"}, DEV, {"bob"}).list_applies(sl, set())


@pytest.mark.asyncio
async def test_delete_source_removes_its_assignments():
    mgr = DNSFilterManager.__new__(DNSFilterManager)
    mgr._refresh_locks = {}
    mgr.get_source = AsyncMock(return_value=_block_source())
    mine = _assign(SRC, "user", "block", username="alice")
    other = CustomListAssignment(
        list_id="L1", scope="zone", action="block", zone_id="guest"
    )
    mgr.list_assignments = AsyncMock(return_value=[mine, other])
    mgr.delete_assignment = AsyncMock(return_value=True)
    with patch("api.network.dns_filter.manager.db") as db:
        db.delete = AsyncMock()
        assert await mgr.delete_source(SRC) is True
    mgr.delete_assignment.assert_awaited_once_with(mine.assignment_id)


@pytest.mark.asyncio
async def test_sync_zones_never_overwrites_a_row_that_failed_to_load():
    mgr = DNSFilterManager.__new__(DNSFilterManager)
    mgr.list_zone_assignments = AsyncMock(return_value=[])
    mgr.initialize_zone = AsyncMock()
    with patch("api.network.dns_filter.manager.db") as db:
        db.exists = AsyncMock(side_effect=lambda key: key.endswith("guest"))
        await mgr.sync_zones(["guest", "iot"])
    mgr.initialize_zone.assert_awaited_once_with("iot")


@pytest.mark.asyncio
async def test_invalid_settings_row_is_not_overwritten_with_defaults():
    mgr = DNSFilterManager.__new__(DNSFilterManager)
    with patch("api.network.dns_filter.manager.db") as db:
        db.get = AsyncMock(return_value={"idn_homograph_action": "nonsense"})
        db.set = AsyncMock()
        settings = await mgr._load_settings()
    assert settings.idn_homograph_action == "block"
    db.set.assert_not_awaited()


@pytest.mark.asyncio
async def test_every_rule_change_schedules_an_overlay_commit_even_when_rate_limited():
    from api.admin.routes import dns_filter as routes

    with patch(
        "api.infrastructure.system.lbu_debounce.schedule_lbu_commit_debounced"
    ) as commit, patch.object(
        routes, "check_apply_rate_limit", AsyncMock(return_value=(False, 5))
    ), patch.object(
        routes, "_schedule_deferred_apply"
    ):
        await routes._auto_apply_zone(None)
    commit.assert_called_once()
