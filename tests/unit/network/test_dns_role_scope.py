from unittest.mock import AsyncMock, patch

import pytest

from api.network.dns_filter.models import (
    CategoryAction,
    CategoryRule,
    CustomListAssignment,
    CustomListAssignmentScope,
    DomainCategory,
    DomainFilterPolicy,
    PolicyAssignment,
    PolicyAssignmentCreate,
    PolicyAssignmentScope,
)
from api.network.dns_filter.unbound_config_generator import (
    SAFE_SEARCH_TAG,
    SCOPE_ORDER,
    ScopedDomainList,
    UnboundConfigGenerator,
)


def _policy(pid: str, category: DomainCategory) -> DomainFilterPolicy:
    return DomainFilterPolicy(
        policy_id=pid,
        name=pid,
        category_rules=[CategoryRule(category=category, action=CategoryAction.BLOCK)],
    )


@pytest.fixture
def config_gen(tmp_path):
    rpz_dir = tmp_path / "rpz"
    conf_dir = tmp_path / "conf.d"
    rpz_dir.mkdir()
    conf_dir.mkdir()
    return UnboundConfigGenerator(
        rpz_directory=str(rpz_dir), conf_directory=str(conf_dir), ttl=300
    )


def _tag_lines(text: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for ln in text.splitlines():
        ln = ln.strip()
        if not ln.startswith("access-control-tag:"):
            continue
        _kw, rest = ln.split(":", 1)
        block, tags = rest.strip().split(" ", 1)
        out[block] = set(tags.strip().strip('"').split())
    return out


def _patches(config_gen, tmp_path):
    return (
        patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_TAGS_CONF",
            str(tmp_path / "conf.d" / "rpz-tags.conf"),
        ),
        patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_RPZ_CONF",
            str(tmp_path / "conf.d" / "rpz-zones.conf"),
        ),
        patch(
            "api.network.dns_filter.unbound_config_generator.UNBOUND_SAFE_SEARCH_CONF",
            str(tmp_path / "conf.d" / "gadnet-safe-search.conf"),
        ),
        patch.object(config_gen, "generate_all_category_rpz", AsyncMock()),
    )


def test_role_scope_needs_a_role_and_nothing_else():
    a = PolicyAssignmentCreate(
        policy_id="p", scope=PolicyAssignmentScope.ROLE, role="child"
    )
    assert a.role == "child"
    with pytest.raises(ValueError):
        PolicyAssignmentCreate(policy_id="p", scope=PolicyAssignmentScope.ROLE)
    with pytest.raises(ValueError):
        PolicyAssignmentCreate(
            policy_id="p",
            scope=PolicyAssignmentScope.ROLE,
            role="child",
            username="bob",
        )
    with pytest.raises(ValueError):
        PolicyAssignmentCreate(
            policy_id="p", scope=PolicyAssignmentScope.USER, role="child"
        )


def test_role_scope_may_exempt_devices_and_users():
    a = PolicyAssignment(
        policy_id="p",
        scope=PolicyAssignmentScope.ROLE,
        role="child",
        excluded_device_uuids=["dev-1"],
        excluded_usernames=["carol"],
    )
    assert a.exempts("dev-1", None)
    assert a.exempts(None, "carol")
    assert not a.exempts("dev-2", "alice")


def test_list_assignment_role_target():
    a = CustomListAssignment(
        list_id="11111111-1111-1111-1111-111111111111",
        scope=CustomListAssignmentScope.ROLE,
        action="block",
        role="child",
    )
    assert a.target == "child"


def test_scope_order_puts_role_between_user_and_zone():
    assert (
        SCOPE_ORDER.index("user")
        < SCOPE_ORDER.index("role")
        < SCOPE_ORDER.index("zone")
    )


@pytest.mark.asyncio
async def test_role_policy_tags_every_member_ip_minus_exceptions(config_gen, tmp_path):
    role_pol = _policy("role-pol", DomainCategory.GAMES)
    assignments = [
        PolicyAssignment(
            policy_id="role-pol",
            scope=PolicyAssignmentScope.ROLE,
            role="child",
            excluded_usernames=["carol"],
        ),
    ]
    user_device_ips = {
        "alice": ["10.0.0.31"],
        "bob": ["10.0.0.41"],
        "carol": ["10.0.0.51"],
    }
    role_ips = {"child": ["10.0.0.31", "10.0.0.41", "10.0.0.51"]}

    p1, p2, p3, p4 = _patches(config_gen, tmp_path)
    with p1, p2, p3, p4:
        ok = await config_gen.generate_full_config(
            policies=[role_pol],
            assignments=assignments,
            zone_subnets={"guest": ["10.0.0.0/24"]},
            device_ips={},
            category_domains={},
            user_device_ips=user_device_ips,
            role_ips=role_ips,
            safe_search_roles=["child"],
        )
    assert ok is True

    tags = _tag_lines((tmp_path / "conf.d" / "rpz-tags.conf").read_text())
    role_tag = config_gen._sanitize_tag("role-pol")
    assert role_tag in tags["10.0.0.31"]
    assert role_tag in tags["10.0.0.41"]
    assert role_tag not in tags.get("10.0.0.51", set())
    assert SAFE_SEARCH_TAG in tags["10.0.0.31"]


@pytest.mark.asyncio
async def test_shared_ip_unions_blocks_and_withholds_allow_lists(config_gen, tmp_path):
    lists = [
        ScopedDomainList(
            name="user-alice",
            tag="gu_alice",
            scope="user",
            targets=["alice"],
            whitelist={"fun.example"},
        ),
        ScopedDomainList(
            name="user-bob",
            tag="gu_bob",
            scope="user",
            targets=["bob"],
            blacklist={"bad.example"},
        ),
        ScopedDomainList(
            name="role-child",
            tag="gr_child",
            scope="role",
            targets=["child"],
            blacklist={"worse.example"},
        ),
    ]
    user_device_ips = {"alice": ["10.0.0.31", "10.0.0.77"], "bob": ["10.0.0.77"]}
    role_ips = {"child": ["10.0.0.77"]}

    p1, p2, p3, p4 = _patches(config_gen, tmp_path)
    with p1, p2, p3, p4:
        ok = await config_gen.generate_full_config(
            policies=[],
            assignments=[],
            zone_subnets={"guest": ["10.0.0.0/24"]},
            device_ips={},
            category_domains={},
            user_device_ips=user_device_ips,
            role_ips=role_ips,
            scoped_lists=lists,
        )
    assert ok is True

    tags = _tag_lines((tmp_path / "conf.d" / "rpz-tags.conf").read_text())
    shared = tags["10.0.0.77"]
    assert "gu_bob" in shared and "gr_child" in shared
    assert "gu_alice" not in shared
    assert "gu_alice" in tags["10.0.0.31"]
