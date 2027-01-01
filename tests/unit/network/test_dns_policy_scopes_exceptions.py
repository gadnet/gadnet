from unittest.mock import AsyncMock, patch

import pytest

from api.network.dns_filter.models import (
    CategoryAction,
    CategoryRule,
    DomainCategory,
    DomainFilterPolicy,
    PolicyAssignment,
    PolicyAssignmentCreate,
    PolicyAssignmentScope,
)
from api.network.dns_filter.unbound_config_generator import (
    EXEMPT_TAG,
    UnboundConfigGenerator,
)

DEV_A = "0f1e2d3c-4b5a-4968-8776-655443322110"


def test_zone_assignment_accepts_device_and_user_exceptions():
    a = PolicyAssignmentCreate(
        policy_id="p1",
        scope=PolicyAssignmentScope.ZONE,
        zone_id="guest",
        excluded_device_uuids=[DEV_A, f" {DEV_A.upper()} ", "", "AA-BB-CC-DD-EE-FF"],
        excluded_usernames=["alice"],
    )
    assert a.excluded_device_uuids == [DEV_A, "aa:bb:cc:dd:ee:ff"]
    assert a.excluded_usernames == ["alice"]


def test_user_assignment_accepts_only_device_exceptions():
    ok = PolicyAssignmentCreate(
        policy_id="p1",
        scope=PolicyAssignmentScope.USER,
        username="alice",
        excluded_device_uuids=[DEV_A],
    )
    assert ok.excluded_device_uuids == [DEV_A]
    with pytest.raises(ValueError, match="only exempt devices"):
        PolicyAssignmentCreate(
            policy_id="p1",
            scope=PolicyAssignmentScope.USER,
            username="alice",
            excluded_usernames=["bob"],
        )


def test_device_assignment_rejects_exceptions():
    with pytest.raises(ValueError, match="cannot carry exceptions"):
        PolicyAssignment(
            policy_id="p1",
            scope=PolicyAssignmentScope.DEVICE,
            device_uuid="dev-A",
            excluded_device_uuids=["dev-B"],
        )


def test_exempts_helper():
    a = PolicyAssignment(
        policy_id="p1",
        scope=PolicyAssignmentScope.ZONE,
        zone_id="guest",
        excluded_device_uuids=["dev-A"],
        excluded_usernames=["alice"],
    )
    assert a.exempts("dev-A", None)
    assert a.exempts(None, "alice")
    assert a.exempts("dev-B", "alice")
    assert not a.exempts("dev-B", "bob")


def _policy(pid: str, category: DomainCategory) -> DomainFilterPolicy:
    return DomainFilterPolicy(
        policy_id=pid,
        name=pid,
        category_rules=[CategoryRule(category=category, action=CategoryAction.BLOCK)],
    )


@pytest.mark.asyncio
async def test_effective_policy_skips_zone_policy_for_exempted_device():
    from api.network.dns_filter.category_manager import CategoryManager

    mgr = CategoryManager()
    zone_a = PolicyAssignment(
        policy_id="zone-pol",
        scope=PolicyAssignmentScope.ZONE,
        zone_id="guest",
        excluded_device_uuids=["dev-A"],
    )
    dev_a = PolicyAssignment(
        policy_id="dev-pol", scope=PolicyAssignmentScope.DEVICE, device_uuid="dev-A"
    )
    policies = {
        "zone-pol": _policy("zone-pol", DomainCategory.SOCIAL_NETWORKS),
        "dev-pol": _policy("dev-pol", DomainCategory.GAMES),
    }

    async def _find(scope, zone_id, device_uuid, username):
        if scope == PolicyAssignmentScope.ZONE:
            return zone_a
        if scope == PolicyAssignmentScope.DEVICE and device_uuid == "dev-A":
            return dev_a
        return None

    with patch.object(
        mgr, "_find_assignment_for_target", side_effect=_find
    ), patch.object(mgr, "get_policy", side_effect=lambda pid: policies.get(pid)):
        exempted = await mgr.resolve_effective_policy(
            zone_id="guest", device_uuid="dev-A"
        )
        other = await mgr.resolve_effective_policy(zone_id="guest", device_uuid="dev-B")

    assert "zone-pol" not in exempted.policies_applied
    assert "dev-pol" in exempted.policies_applied
    assert exempted.exempted_from == ["zone-pol"]
    assert DomainCategory.SOCIAL_NETWORKS.value not in exempted.category_rules
    assert DomainCategory.MALWARE.value in exempted.category_rules

    assert "zone-pol" in other.policies_applied
    assert other.exempted_from == []


def test_inherit_subnet_tags_gives_hosts_their_zone_tags_minus_withheld():
    entries = {
        "10.0.0.0/24": ["zone_tag", "other_zone_tag"],
        "10.0.0.5/32": ["dev_tag"],
        "10.0.0.6": [],
        "10.0.1.0/24": ["far_tag"],
    }
    withheld = {"10.0.0.6": {"zone_tag"}, "10.0.0.7": {"zone_tag"}}
    touched = UnboundConfigGenerator._inherit_subnet_tags(entries, withheld)

    assert touched == 3
    assert sorted(entries["10.0.0.5/32"]) == ["dev_tag", "other_zone_tag", "zone_tag"]
    assert entries["10.0.0.6"] == ["other_zone_tag"]
    assert entries["10.0.0.7"] == ["other_zone_tag"]
    entries2 = {"10.0.0.0/24": ["zone_tag"]}
    UnboundConfigGenerator._inherit_subnet_tags(entries2, {"10.0.0.9": {"zone_tag"}})
    assert entries2["10.0.0.9"] == [EXEMPT_TAG]
    assert "far_tag" not in entries["10.0.0.5/32"]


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


@pytest.mark.asyncio
async def test_generator_user_scope_and_zone_exceptions(config_gen, tmp_path):
    tags_conf = tmp_path / "conf.d" / "rpz-tags.conf"
    zone_pol = _policy("zone-pol", DomainCategory.SOCIAL_NETWORKS)
    user_pol = _policy("user-pol", DomainCategory.GAMES)
    dev_pol = _policy("dev-pol", DomainCategory.STREAMING)
    assignments = [
        PolicyAssignment(
            policy_id="zone-pol",
            scope=PolicyAssignmentScope.ZONE,
            zone_id="guest",
            excluded_device_uuids=["dev-exempt"],
            excluded_usernames=["carol"],
        ),
        PolicyAssignment(
            policy_id="user-pol",
            scope=PolicyAssignmentScope.USER,
            username="alice",
            excluded_device_uuids=["dev-alice-2"],
        ),
        PolicyAssignment(
            policy_id="dev-pol", scope=PolicyAssignmentScope.DEVICE, device_uuid="dev-x"
        ),
    ]
    device_ips = {
        "dev-exempt": "10.0.0.20",
        "dev-alice-1": "10.0.0.31",
        "dev-alice-2": "10.0.0.32",
        "dev-x": "10.0.0.40",
        "dev-carol": "10.0.0.50",
    }
    user_device_ips = {
        "alice": ["10.0.0.31", "10.0.0.32"],
        "carol": ["10.0.0.50"],
    }

    with patch(
        "api.network.dns_filter.unbound_config_generator.UNBOUND_TAGS_CONF",
        str(tags_conf),
    ), patch(
        "api.network.dns_filter.unbound_config_generator.UNBOUND_RPZ_CONF",
        str(tmp_path / "conf.d" / "rpz-zones.conf"),
    ), patch(
        "api.network.dns_filter.unbound_config_generator.UNBOUND_SAFE_SEARCH_CONF",
        str(tmp_path / "conf.d" / "gadnet-safe-search.conf"),
    ), patch.object(
        config_gen, "generate_all_category_rpz", AsyncMock()
    ):
        ok = await config_gen.generate_full_config(
            policies=[zone_pol, user_pol, dev_pol],
            assignments=assignments,
            zone_subnets={"guest": ["10.0.0.0/24"]},
            device_ips=device_ips,
            category_domains={},
            user_device_ips=user_device_ips,
        )
    assert ok is True

    tags = _tag_lines(tags_conf.read_text())
    zone_tag = config_gen._sanitize_tag("zone-pol")
    user_tag = config_gen._sanitize_tag("user-pol")
    dev_tag = config_gen._sanitize_tag("dev-pol")

    assert tags["10.0.0.0/24"] == {zone_tag}
    assert tags["10.0.0.31"] == {user_tag, zone_tag}
    assert "10.0.0.32" not in tags
    assert tags["10.0.0.40"] == {dev_tag, zone_tag}
    assert tags["10.0.0.20"] == {EXEMPT_TAG}
    assert tags["10.0.0.50"] == {EXEMPT_TAG}
    assert EXEMPT_TAG in tags_conf.read_text().split("define-tag:")[1].splitlines()[0]
