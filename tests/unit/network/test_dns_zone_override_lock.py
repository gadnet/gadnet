from pathlib import Path
from unittest.mock import patch

import pytest
from tests.unit.network.test_dns_role_scope import _patches, _tag_lines

from api.network.dns_filter.domain_lookup import _Client, _decide
from api.network.dns_filter.models import (
    CategoryAction,
    CategoryRule,
    DomainCategory,
    DomainFilterPolicy,
    OverrideDirection,
    PolicyAssignment,
    PolicyAssignmentScope,
)
from api.network.dns_filter.unbound_config_generator import (
    ScopedDomainList,
    UnboundConfigGenerator,
    assignment_locks,
    override_locked_ips,
)

KID = "10.0.0.77"
PARENT_OWN = "10.0.0.31"
OUTSIDE = "10.9.0.5"
ZONES = {"kids": ["10.0.0.0/24"], "adults": ["10.9.0.0/24"]}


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
    kwargs.setdefault("zone_subnets", ZONES)
    kwargs.setdefault("device_ips", {})
    kwargs.setdefault("category_domains", {})
    kwargs.setdefault("role_ips", {})
    p1, p2, p3, p4 = _patches(config_gen, tmp_path)
    with p1, p2, p3, p4:
        assert await config_gen.generate_full_config(**kwargs) is True
    return _tag_lines((tmp_path / "conf.d" / "rpz-tags.conf").read_text())


def _allowed_on(tmp_path, tags: set[str], domain: str) -> bool:
    zonefile = None
    for ln in (tmp_path / "conf.d" / "rpz-zones.conf").read_text().splitlines():
        ln = ln.strip()
        if ln.startswith("zonefile:"):
            zonefile = ln.split('"')[1]
        elif ln.startswith("tags:") and zonefile:
            zone_tags = set(ln.split('"')[1].split())
            text = Path(zonefile).read_text()
            if zone_tags & tags and f"{domain} CNAME rpz-passthru." in text:
                return True
            zonefile = None
    return False


def _zone_policy() -> DomainFilterPolicy:
    return DomainFilterPolicy(
        policy_id="kids-pol",
        name="kids",
        category_rules=[
            CategoryRule(category=DomainCategory.ADULT, action=CategoryAction.BLOCK)
        ],
    )


def _zone_assignment(**kw) -> PolicyAssignment:
    kw.setdefault("allow_user_override", False)
    return PolicyAssignment(
        assignment_id="z1",
        policy_id="kids-pol",
        scope=PolicyAssignmentScope.ZONE,
        zone_id="kids",
        **kw,
    )


def _user_list(**kw) -> ScopedDomainList:
    kw.setdefault("blacklist", {"tiktok.com"})
    kw.setdefault("whitelist", {"youtube.com"})
    return ScopedDomainList(
        name="user-kid", tag="gu_kid", scope="user", targets=["kid"], **kw
    )


def test_lock_predicate():
    assert assignment_locks(_zone_assignment()) == (True, False)
    assert assignment_locks(
        _zone_assignment(allow_user_override=True, allow_device_override=False)
    ) == (False, True)
    assert assignment_locks(
        _zone_assignment(
            allow_user_override=True,
            override_direction=OverrideDirection.RESTRICTIVE_ONLY,
        )
    ) == (True, True)
    assert assignment_locks(
        _zone_assignment(
            allow_user_override=True,
            override_direction=OverrideDirection.PERMISSIVE_ONLY,
        )
    ) == (False, False)
    assert assignment_locks(_zone_assignment(enabled=False)) == (False, False)


def test_locked_ips_follow_the_zone_cidrs_and_skip_exempt_hosts():
    a = _zone_assignment()
    person, device = override_locked_ips(
        [a], ZONES, {KID, PARENT_OWN, OUTSIDE}, lambda _a: {PARENT_OWN}
    )
    assert person == {KID}
    assert device == set()


def test_locked_ips_work_for_ipv6():
    person, _ = override_locked_ips(
        [_zone_assignment()],
        {"kids": ["fd00:1::/64"]},
        {"fd00:1::77", "fd00:2::1", KID},
        lambda _a: set(),
    )
    assert person == {"fd00:1::77"}


@pytest.mark.asyncio
async def test_locked_zone_withholds_a_user_allow_but_keeps_its_block(
    config_gen, tmp_path
):
    tags = await _render(
        config_gen,
        tmp_path,
        policies=[_zone_policy()],
        assignments=[_zone_assignment()],
        user_device_ips={"kid": [KID]},
        scoped_lists=[_user_list()],
    )
    assert "gu_kid" in tags[KID]
    assert not _allowed_on(tmp_path, tags[KID], "youtube.com")
    assert config_gen._sanitize_tag("kids-pol") in tags[KID]


@pytest.mark.asyncio
async def test_unlocked_zone_keeps_the_single_list(config_gen, tmp_path):
    tags = await _render(
        config_gen,
        tmp_path,
        policies=[_zone_policy()],
        assignments=[_zone_assignment(allow_user_override=True)],
        user_device_ips={"kid": [KID]},
        scoped_lists=[_user_list()],
    )
    assert "gu_kid" in tags[KID]
    assert _allowed_on(tmp_path, tags[KID], "youtube.com")


@pytest.mark.asyncio
async def test_lock_is_per_zone(config_gen, tmp_path):
    tags = await _render(
        config_gen,
        tmp_path,
        policies=[_zone_policy()],
        assignments=[_zone_assignment()],
        user_device_ips={"kid": [KID, OUTSIDE]},
        scoped_lists=[_user_list()],
    )
    assert not _allowed_on(tmp_path, tags[KID], "youtube.com")
    assert _allowed_on(tmp_path, tags[OUTSIDE], "youtube.com")


@pytest.mark.asyncio
async def test_restrictive_only_is_a_lock(config_gen, tmp_path):
    tags = await _render(
        config_gen,
        tmp_path,
        policies=[_zone_policy()],
        assignments=[
            _zone_assignment(
                allow_user_override=True,
                override_direction=OverrideDirection.RESTRICTIVE_ONLY,
            )
        ],
        user_device_ips={"kid": [KID]},
        scoped_lists=[_user_list()],
    )
    assert not _allowed_on(tmp_path, tags[KID], "youtube.com")


@pytest.mark.asyncio
async def test_locked_zone_withholds_a_role_allow(config_gen, tmp_path):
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
        policies=[_zone_policy()],
        assignments=[_zone_assignment()],
        user_device_ips={"kid": [KID]},
        role_ips={"child": [KID]},
        scoped_lists=lists,
    )
    assert "gr_child" in tags[KID]
    assert not _allowed_on(tmp_path, tags[KID], "khanacademy.org")


@pytest.mark.asyncio
async def test_locked_zone_withholds_a_user_policy_allow_half(config_gen, tmp_path):
    user_pol = DomainFilterPolicy(
        policy_id="kid-pol",
        name="kid",
        category_rules=[
            CategoryRule(category=DomainCategory.GAMES, action=CategoryAction.BLOCK)
        ],
        custom_whitelist=["youtube.com"],
    )
    user_a = PolicyAssignment(
        assignment_id="u1",
        policy_id="kid-pol",
        scope=PolicyAssignmentScope.USER,
        username="kid",
    )
    tags = await _render(
        config_gen,
        tmp_path,
        policies=[_zone_policy(), user_pol],
        assignments=[_zone_assignment(), user_a],
        user_device_ips={"kid": [KID]},
    )
    tag = config_gen._sanitize_tag("kid-pol")
    assert tag in tags[KID]
    assert not _allowed_on(tmp_path, tags[KID], "youtube.com")


@pytest.mark.asyncio
async def test_exempt_user_is_not_locked(config_gen, tmp_path):
    tags = await _render(
        config_gen,
        tmp_path,
        policies=[_zone_policy()],
        assignments=[_zone_assignment(excluded_usernames=["kid"])],
        user_device_ips={"kid": [KID]},
        scoped_lists=[_user_list()],
    )
    assert "gu_kid" in tags[KID]
    assert _allowed_on(tmp_path, tags[KID], "youtube.com")


@pytest.mark.asyncio
async def test_guardian_grant_bypasses_the_lock_but_not_a_shared_address(
    config_gen, tmp_path
):
    grant = ScopedDomainList(
        name="grant-kid",
        tag="gg_kid",
        scope="user",
        targets=["kid"],
        whitelist={"wikipedia.org"},
        zone_lock_exempt=True,
    )
    tags = await _render(
        config_gen,
        tmp_path,
        policies=[_zone_policy()],
        assignments=[_zone_assignment()],
        user_device_ips={"kid": [KID]},
        scoped_lists=[grant],
    )
    assert "gg_kid" in tags[KID]

    tags = await _render(
        config_gen,
        tmp_path,
        policies=[_zone_policy()],
        assignments=[_zone_assignment()],
        user_device_ips={"kid": [KID], "parent": [KID, PARENT_OWN]},
        scoped_lists=[grant],
    )
    assert "gg_kid" not in tags.get(KID, set())


@pytest.mark.asyncio
async def test_device_lock_withholds_a_device_allow_list(config_gen, tmp_path):
    dev_list = ScopedDomainList(
        name="device-tv",
        tag="gd_tv",
        scope="device",
        targets=["tv"],
        blacklist={"ads.example"},
        whitelist={"netflix.com"},
    )
    assignments = [
        _zone_assignment(allow_user_override=True, allow_device_override=False)
    ]
    tags = await _render(
        config_gen,
        tmp_path,
        policies=[_zone_policy()],
        assignments=assignments,
        device_ips={"tv": KID},
        scoped_lists=[dev_list],
    )
    assert "gd_tv" in tags[KID]
    assert not _allowed_on(tmp_path, tags[KID], "netflix.com")


@pytest.mark.asyncio
async def test_device_lock_withholds_a_device_policy_allow_half(config_gen, tmp_path):
    dev_pol = DomainFilterPolicy(
        policy_id="tv-pol",
        name="tv",
        category_rules=[
            CategoryRule(category=DomainCategory.GAMES, action=CategoryAction.BLOCK)
        ],
        custom_whitelist=["netflix.com"],
    )
    dev_a = PolicyAssignment(
        assignment_id="d1",
        policy_id="tv-pol",
        scope=PolicyAssignmentScope.DEVICE,
        device_uuid="tv",
    )
    tags = await _render(
        config_gen,
        tmp_path,
        policies=[_zone_policy(), dev_pol],
        assignments=[
            _zone_assignment(allow_user_override=True, allow_device_override=False),
            dev_a,
        ],
        device_ips={"tv": KID},
    )
    tag = config_gen._sanitize_tag("tv-pol")
    assert tag in tags[KID]
    assert not _allowed_on(tmp_path, tags[KID], "netflix.com")


@pytest.mark.asyncio
async def test_resolver_keeps_user_blocks_and_drops_user_allows_on_a_locked_zone():
    from api.network.dns_filter.category_manager import CategoryManager

    mgr = CategoryManager()
    zone_a = _zone_assignment()
    user_a = PolicyAssignment(
        policy_id="kid-pol", scope=PolicyAssignmentScope.USER, username="kid"
    )
    policies = {
        "kids-pol": _zone_policy(),
        "kid-pol": DomainFilterPolicy(
            policy_id="kid-pol",
            name="kid",
            category_rules=[
                CategoryRule(
                    category=DomainCategory.GAMES, action=CategoryAction.BLOCK
                ),
                CategoryRule(
                    category=DomainCategory.ADULT, action=CategoryAction.ALLOW
                ),
            ],
            custom_whitelist=["youtube.com"],
            custom_blacklist=["tiktok.com"],
        ),
    }

    async def _find(scope, zone_id, device_uuid, username, role=None):
        if scope == PolicyAssignmentScope.ZONE:
            return zone_a
        if scope == PolicyAssignmentScope.USER and username == "kid":
            return user_a
        return None

    with patch.object(
        mgr, "_find_assignment_for_target", side_effect=_find
    ), patch.object(mgr, "get_policy", side_effect=lambda pid: policies.get(pid)):
        eff = await mgr.resolve_effective_policy(
            zone_id="kids", username="kid", roles=[]
        )

    assert eff.category_rules[DomainCategory.GAMES.value].action == (
        CategoryAction.BLOCK
    )
    assert eff.category_rules[DomainCategory.ADULT.value].action == (
        CategoryAction.BLOCK
    )
    assert "tiktok.com" in eff.blacklist_domains
    assert "youtube.com" not in eff.whitelist_domains


@pytest.mark.asyncio
async def test_lookup_withholds_a_locked_person_allow():
    client = _Client({"kids"}, None, {"kid"})
    lists = [_user_list(blacklist={"youtube.com"}, whitelist={"music.youtube.com"})]
    locked = await _decide("music.youtube.com", client, lists, [], [_zone_assignment()])
    assert locked["blocked"] is True

    open_zone = await _decide(
        "music.youtube.com",
        client,
        lists,
        [],
        [_zone_assignment(allow_user_override=True)],
    )
    assert open_zone["whitelisted"] is True


@pytest.mark.asyncio
async def test_lookup_models_the_shared_address_and_the_grant():
    grant = ScopedDomainList(
        name="grant-kid",
        tag="gg_kid",
        scope="user",
        targets=["kid"],
        whitelist={"wikipedia.org"},
        zone_lock_exempt=True,
    )
    alone = await _decide(
        "wikipedia.org",
        _Client({"kids"}, None, {"kid"}),
        [grant],
        [],
        [_zone_assignment()],
    )
    assert alone["whitelisted"] is True
    shared = await _decide(
        "wikipedia.org",
        _Client({"kids"}, None, {"kid", "parent"}),
        [grant],
        [],
        [_zone_assignment()],
    )
    assert shared["whitelisted"] is False
