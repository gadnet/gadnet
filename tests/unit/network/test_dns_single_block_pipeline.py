from unittest.mock import AsyncMock, patch

import pytest

from api.network.dns_filter.models import (
    CategoryAction,
    CategoryRule,
    DomainCategory,
    DomainFilterPolicy,
    PolicyAssignment,
    PolicyAssignmentScope,
)
from api.network.dns_filter.unbound_config_generator import (
    SCOPE_ORDER,
    ScopedDomainList,
    UnboundConfigGenerator,
)


@pytest.fixture
def gen(tmp_path):
    rpz_dir = tmp_path / "rpz"
    conf_dir = tmp_path / "conf.d"
    rpz_dir.mkdir()
    conf_dir.mkdir()
    return UnboundConfigGenerator(
        rpz_directory=str(rpz_dir), conf_directory=str(conf_dir), ttl=300
    )


def _tags_by_block(text: str) -> dict[str, set[str]]:
    out = {}
    for ln in text.splitlines():
        ln = ln.strip()
        if ln.startswith("access-control-tag:"):
            block, tags = ln.split(":", 1)[1].strip().split(" ", 1)
            out[block] = set(tags.strip().strip('"').split())
    return out


def _rpz_blocks(text: str) -> list[tuple[str, str | None]]:
    blocks: list[tuple[str, str | None]] = []
    name = None
    tags = None
    for ln in text.splitlines():
        ln = ln.strip()
        if ln == "rpz:":
            if name:
                blocks.append((name, tags))
            name, tags = None, None
        elif ln.startswith("name:"):
            name = ln.split('"')[1]
        elif ln.startswith("tags:"):
            tags = ln.split('"')[1]
    if name:
        blocks.append((name, tags))
    return blocks


def test_list_rpz_entries_whitelist_is_passthru_and_wins_over_own_blacklist(gen):
    text = gen._generate_list_rpz_entries(
        blacklist={"bad.example", "both.example"}, whitelist={"both.example"}
    )
    assert "both.example CNAME rpz-passthru." in text
    assert "*.both.example CNAME rpz-passthru." in text
    assert "bad.example CNAME ." in text
    assert "both.example CNAME .\n" not in text
    assert (
        gen._generate_list_rpz_entries(
            {"evil.example\n$INCLUDE /etc/passwd"}, set()
        ).count("CNAME")
        == 0
    )


def test_scope_order_is_most_specific_first():
    assert SCOPE_ORDER == (
        "device",
        "user",
        "role",
        "zone",
        "source_allow",
        "policy",
        "source",
    )


@pytest.mark.asyncio
async def test_full_config_renders_every_scope_tagged_and_retires_legacy(gen, tmp_path):
    tags_conf = tmp_path / "conf.d" / "rpz-tags.conf"
    zones_conf = tmp_path / "conf.d" / "rpz-zones.conf"
    legacy_conf = tmp_path / "conf.d" / "rpz-zones-legacy.conf"
    legacy_conf.write_text('rpz:\n    name: "guest.rpz"\n', encoding="utf-8")

    policy = DomainFilterPolicy(
        policy_id="fam",
        name="Family",
        category_rules=[
            CategoryRule(category=DomainCategory.GAMES, action=CategoryAction.BLOCK)
        ],
        custom_blacklist=["polblocked.example"],
        custom_whitelist=["polallowed.example"],
    )
    assignments = [
        PolicyAssignment(
            policy_id="fam", scope=PolicyAssignmentScope.ZONE, zone_id="guest"
        )
    ]
    scoped = [
        ScopedDomainList(
            name="zone-guest",
            tag="gz_guest",
            scope="zone",
            targets=["guest"],
            blacklist={"zoneblocked.example"},
            whitelist=set(),
        ),
        ScopedDomainList(
            name="device-dev1",
            tag="gd_dev1",
            scope="device",
            targets=["dev-1"],
            blacklist=set(),
            whitelist={"zoneblocked.example"},
        ),
        ScopedDomainList(
            name="user-alice",
            tag="gu_alice",
            scope="user",
            targets=["alice"],
            blacklist={"userblocked.example"},
            whitelist=set(),
        ),
        ScopedDomainList(
            name="zone-empty",
            tag="gz_empty",
            scope="zone",
            targets=["iot"],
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
        str(legacy_conf),
    ), patch(
        "api.network.dns_filter.unbound_config_generator.UNBOUND_SAFE_SEARCH_CONF",
        str(tmp_path / "conf.d" / "gadnet-safe-search.conf"),
    ), patch.object(
        gen,
        "generate_all_category_rpz",
        AsyncMock(return_value={"games": str(tmp_path / "rpz" / "games.rpz")}),
    ):
        (tmp_path / "rpz" / "games.rpz").write_text("; stub\n", encoding="utf-8")
        ok = await gen.generate_full_config(
            policies=[policy],
            assignments=assignments,
            zone_subnets={"guest": ["10.0.0.0/24"], "iot": ["10.0.1.0/24"]},
            device_ips={"dev-1": "10.0.0.5"},
            category_domains={DomainCategory.GAMES: {"game.example"}},
            user_device_ips={"alice": ["10.0.0.7"]},
            scoped_lists=scoped,
        )
    assert ok is True

    rpz = tmp_path / "rpz"
    assert "zoneblocked.example CNAME ." in (rpz / "zone-guest.rpz").read_text()
    assert (
        "zoneblocked.example CNAME rpz-passthru."
        in (rpz / "device-dev1.rpz").read_text()
    )
    assert "userblocked.example CNAME ." in (rpz / "user-alice.rpz").read_text()
    policy_tag = gen._sanitize_tag("fam")
    pol_rpz = (rpz / f"policy-{policy_tag}.rpz").read_text()
    assert "polblocked.example CNAME ." in pol_rpz
    assert "polallowed.example CNAME rpz-passthru." in pol_rpz
    assert not (rpz / "zone-empty.rpz").exists()

    blocks = _rpz_blocks(zones_conf.read_text())
    names = [b[0] for b in blocks]
    assert names == [
        "device-dev1.rpz",
        "user-alice.rpz",
        "zone-guest.rpz",
        f"policy-{policy_tag}.rpz",
        "games.rpz",
    ]
    assert all(t for _n, t in blocks), blocks
    assert dict(blocks)["zone-guest.rpz"] == "gz_guest"
    assert dict(blocks)[f"policy-{policy_tag}.rpz"] == policy_tag

    tags = _tags_by_block(tags_conf.read_text())
    assert tags["10.0.0.0/24"] == {"gz_guest", policy_tag}
    assert tags["10.0.0.5"] == {"gd_dev1", "gz_guest", policy_tag}
    assert tags["10.0.0.7"] == {"gu_alice", "gz_guest", policy_tag}
    assert "10.0.1.0/24" not in tags

    legacy = legacy_conf.read_text()
    active = [ln for ln in legacy.splitlines() if ln.strip() and not ln.startswith("#")]
    assert active == [] and "Superseded" in legacy


@pytest.mark.asyncio
async def test_policy_custom_lists_helper_skips_policies_without_domains():
    pol = DomainFilterPolicy(policy_id="p", name="P", category_rules=[])
    assert UnboundConfigGenerator.policy_custom_lists([pol], {"p": "p"}) == []
    pol2 = DomainFilterPolicy(
        policy_id="q", name="Q", category_rules=[], custom_blacklist=["x.example"]
    )
    (only,) = UnboundConfigGenerator.policy_custom_lists([pol2], {"q": "tq"})
    assert only.scope == "policy" and only.tag == "tq" and only.targets == ["q"]


@pytest.mark.asyncio
async def test_manager_collects_zone_device_and_user_lists():
    from unittest.mock import MagicMock

    from api.network.dns_filter.manager import DNSFilterManager
    from api.network.dns_filter.models import (
        CustomListAction,
        CustomListAssignment,
        CustomListAssignmentScope,
        DeviceDNSOverride,
    )

    mgr = DNSFilterManager.__new__(DNSFilterManager)
    mgr.list_zone_assignments = AsyncMock(
        return_value=[MagicMock(zone_id="guest"), MagicMock(zone_id="iot")]
    )

    async def _eff(zone_id, include_sources=True, create=True):
        return ({"z.example"} if zone_id == "guest" else set(), set())

    mgr.get_effective_domains_for_zone = AsyncMock(side_effect=_eff)
    mgr.list_sources = AsyncMock(return_value=[])
    mgr.list_device_overrides = AsyncMock(
        return_value=[
            DeviceDNSOverride(
                device_uuid="11111111-2222-3333-4444-555555555555",
                custom_whitelist=["ok.example"],
                custom_blacklist=["bad.example"],
            ),
            DeviceDNSOverride(
                device_uuid="disabled-device",
                enabled=False,
                custom_blacklist=["x.example"],
            ),
        ]
    )
    dev_a = CustomListAssignment(
        list_id="L1",
        scope=CustomListAssignmentScope.DEVICE,
        action=CustomListAction.BLOCK,
        device_uuid="11111111-2222-3333-4444-555555555555",
    )
    user_a = CustomListAssignment(
        list_id="L2",
        scope=CustomListAssignmentScope.USER,
        action=CustomListAction.BLOCK,
        username="alice",
    )

    async def _list_assignments(scope=None, target_id=None, *, require_complete=False):
        return {
            None: [dev_a, user_a],
            CustomListAssignmentScope.DEVICE: [dev_a],
            CustomListAssignmentScope.USER: [user_a],
        }.get(scope, [])

    mgr.list_assignments = AsyncMock(side_effect=_list_assignments)

    async def _domains(assignments):
        a = assignments[0]
        if a.list_id == "L1":
            return ({"fromlist.example"}, set())
        return ({"u.example"}, set())

    mgr.get_domains_from_assignments = AsyncMock(side_effect=_domains)

    lists = {sl.name: sl for sl in await mgr.collect_scoped_domain_lists()}

    assert set(lists) == {
        "zone-guest",
        "device-11111111-2222-3333-4444-555555555555",
        "user-alice",
    }
    assert lists["zone-guest"].scope == "zone"
    assert lists["zone-guest"].blacklist == {"z.example"}
    dev = lists["device-11111111-2222-3333-4444-555555555555"]
    assert dev.scope == "device"
    assert dev.targets == ["11111111-2222-3333-4444-555555555555"]
    assert dev.blacklist == {"bad.example", "fromlist.example"}
    assert dev.whitelist == {"ok.example"}
    assert lists["user-alice"].targets == ["alice"]
    assert lists["user-alice"].blacklist == {"u.example"}
    assert all("disabled" not in n and "iot" not in n for n in lists)
