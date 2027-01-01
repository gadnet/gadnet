import pytest
from tests.unit.network.test_dns_role_scope import _patches, _tag_lines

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
    split_person_lists,
)

SHARED = "10.0.0.77"
PARENT_OWN = "10.0.0.31"


@pytest.fixture
def config_gen(tmp_path):
    (tmp_path / "rpz").mkdir()
    (tmp_path / "conf.d").mkdir()
    return UnboundConfigGenerator(
        rpz_directory=str(tmp_path / "rpz"),
        conf_directory=str(tmp_path / "conf.d"),
        ttl=300,
    )


async def _render(config_gen, tmp_path, **kwargs) -> dict[str, set[str]]:
    kwargs.setdefault("policies", [])
    kwargs.setdefault("assignments", [])
    kwargs.setdefault("zone_subnets", {"kids": ["10.0.0.0/24"]})
    kwargs.setdefault("device_ips", {})
    kwargs.setdefault("category_domains", {})
    p1, p2, p3, p4 = _patches(config_gen, tmp_path)
    with p1, p2, p3, p4:
        assert await config_gen.generate_full_config(**kwargs) is True
    return _tag_lines((tmp_path / "conf.d" / "rpz-tags.conf").read_text())


def _zones_order(tmp_path) -> list[str]:
    text = (tmp_path / "conf.d" / "rpz-zones.conf").read_text()
    return [
        ln.split('"')[1] for ln in text.splitlines() if ln.strip().startswith("name:")
    ]


@pytest.mark.asyncio
async def test_mixed_role_list_keeps_its_blocks_on_a_shared_address(
    config_gen, tmp_path
):
    lists = [
        ScopedDomainList(
            name="role-child",
            tag="gr_child",
            scope="role",
            targets=["child"],
            blacklist={"tiktok.com"},
            whitelist={"khanacademy.org"},
        )
    ]
    tags = await _render(
        config_gen,
        tmp_path,
        user_device_ips={"kid": [SHARED], "parent": [SHARED, PARENT_OWN]},
        role_ips={"child": [SHARED]},
        scoped_lists=lists,
    )
    assert "gr_child" in tags[SHARED]
    assert "gr_child_a" not in tags[SHARED]
    order = _zones_order(tmp_path)
    assert order.index("role-child-allow.rpz") < order.index("role-child.rpz")
    assert "khanacademy.org" in (tmp_path / "rpz" / "role-child-allow.rpz").read_text()
    assert "tiktok.com" in (tmp_path / "rpz" / "role-child.rpz").read_text()
    assert "khanacademy.org" not in (tmp_path / "rpz" / "role-child.rpz").read_text()


@pytest.mark.asyncio
async def test_mixed_list_on_a_single_principal_is_not_split(config_gen, tmp_path):
    lists = [
        ScopedDomainList(
            name="role-child",
            tag="gr_child",
            scope="role",
            targets=["child"],
            blacklist={"tiktok.com"},
            whitelist={"khanacademy.org"},
        )
    ]
    tags = await _render(
        config_gen,
        tmp_path,
        user_device_ips={"kid": [SHARED]},
        role_ips={"child": [SHARED]},
        scoped_lists=lists,
    )
    assert tags[SHARED] >= {"gr_child"}
    assert "role-child-allow.rpz" not in _zones_order(tmp_path)


@pytest.mark.asyncio
async def test_an_exemption_does_not_reach_a_shared_address(config_gen, tmp_path):
    pol = DomainFilterPolicy(
        policy_id="kids-pol",
        name="kids",
        category_rules=[
            CategoryRule(category=DomainCategory.ADULT, action=CategoryAction.BLOCK)
        ],
    )
    assignment = PolicyAssignment(
        assignment_id="a1",
        policy_id="kids-pol",
        scope=PolicyAssignmentScope.ZONE,
        zone_id="kids",
        excluded_usernames=["parent"],
    )
    lists = [
        ScopedDomainList(
            name="user-kid",
            tag="gu_kid",
            scope="user",
            targets=["kid"],
            blacklist={"bad.example"},
        )
    ]
    tags = await _render(
        config_gen,
        tmp_path,
        policies=[pol],
        assignments=[assignment],
        user_device_ips={"kid": [SHARED], "parent": [SHARED, PARENT_OWN]},
        role_ips={},
        scoped_lists=lists,
    )
    pol_tag = config_gen._sanitize_tag("kids-pol")
    assert pol_tag in tags[SHARED]
    assert pol_tag not in tags.get(PARENT_OWN, set())


@pytest.mark.asyncio
async def test_a_policy_allow_list_does_not_ride_a_person_onto_a_shared_address(
    config_gen, tmp_path
):
    pol = DomainFilterPolicy(
        policy_id="parent-pol",
        name="parent",
        category_rules=[
            CategoryRule(category=DomainCategory.MALWARE, action=CategoryAction.BLOCK)
        ],
        custom_whitelist=["youtube.com"],
    )
    assignment = PolicyAssignment(
        assignment_id="a2",
        policy_id="parent-pol",
        scope=PolicyAssignmentScope.USER,
        username="parent",
    )
    tags = await _render(
        config_gen,
        tmp_path,
        policies=[pol],
        assignments=[assignment],
        user_device_ips={"kid": [SHARED], "parent": [SHARED, PARENT_OWN]},
        role_ips={},
    )
    pol_tag = config_gen._sanitize_tag("parent-pol")
    assert pol_tag in tags[SHARED]
    assert f"{pol_tag}_a" not in tags[SHARED]
    assert {pol_tag, f"{pol_tag}_a"} <= tags[PARENT_OWN]


def test_split_leaves_single_kind_lists_alone():
    block = ScopedDomainList(name="u", tag="gu_u", scope="user", blacklist={"a"})
    allow = ScopedDomainList(name="v", tag="gu_v", scope="user", whitelist={"b"})
    zone = ScopedDomainList(
        name="z", tag="gz", scope="zone", blacklist={"a"}, whitelist={"b"}
    )
    out, allow_tags = split_person_lists([block, allow, zone])
    assert out == [block, allow, zone]
    assert allow_tags == {}
    assert "policy" in SCOPE_ORDER
