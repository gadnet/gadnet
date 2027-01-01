from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

sys.path.insert(0, str(Path(__file__).parents[1] / "coverage" / "dns_filter"))
from _cov_dns_filter_helpers import cond_env, fake_db  # noqa: E402, F401

from api.network.dns_filter.conditional_subject import (  # noqa: E402
    AddressMap,
    SubjectResolver,
    still_in_scope,
)
from api.network.dns_filter.models import (  # noqa: E402
    ConditionalRule,
    ConditionalRuleCreate,
    ConditionalRuleUpdate,
)

ANNA_PHONE, ANNA_LAPTOP = "192.168.10.5", "192.168.10.6"
ANNA_PHONE_V6 = "fd00::5"
JAN, TV, SHARED = "192.168.10.7", "192.168.10.8", "192.168.10.9"
MAC = {
    ANNA_PHONE: "aa:bb:cc:dd:ee:05",
    ANNA_LAPTOP: "aa:bb:cc:dd:ee:06",
    JAN: "aa:bb:cc:dd:ee:07",
    TV: "aa:bb:cc:dd:ee:08",
    SHARED: "aa:bb:cc:dd:ee:09",
}


def _home() -> AddressMap:
    by_mac = {mac: frozenset({ip}) for ip, mac in MAC.items()}
    by_mac[MAC[ANNA_PHONE]] = frozenset({ANNA_PHONE, ANNA_PHONE_V6})
    return AddressMap(
        by_person={
            "anna": frozenset({ANNA_PHONE, ANNA_LAPTOP, SHARED}),
            "jan": frozenset({JAN, SHARED}),
        },
        by_mac=by_mac,
    )


def _rule(**kw) -> ConditionalRule:
    return ConditionalRule(
        name="Bank",
        trigger_domains=["bank.example.com"],
        blocked_domains=["anydesk.com"],
        **kw,
    )


@pytest.fixture
def resolver():
    r = SubjectResolver()
    r.address_map = AsyncMock(return_value=_home())
    return r


async def test_a_person_is_covered_on_their_own_devices_only(resolver):
    subject = await resolver.for_rule(_rule(), ANNA_PHONE)
    assert subject.username == "anna"
    assert set(subject.addresses) == {ANNA_PHONE, ANNA_PHONE_V6, ANNA_LAPTOP}
    assert (await resolver.for_rule(_rule(), ANNA_PHONE_V6)).key == subject.key
    assert (await resolver.for_rule(_rule(), JAN)).key != subject.key


@pytest.mark.parametrize("address", [TV, SHARED, "192.168.10.200"])
async def test_without_one_known_person_only_that_device_is_covered(resolver, address):
    subject = await resolver.for_rule(_rule(), address)
    assert subject.username is None
    assert subject.addresses == (address,)


async def test_rule_scope_decides_who_is_watched(resolver):
    for_anna = _rule(usernames=["anna"])
    assert (await resolver.for_rule(for_anna, ANNA_LAPTOP)).username == "anna"
    assert await resolver.for_rule(for_anna, JAN) is None
    assert await resolver.for_rule(for_anna, TV) is None

    one_device = _rule(device_ids=[MAC[ANNA_LAPTOP].upper()])
    subject = await resolver.for_rule(one_device, ANNA_LAPTOP)
    assert subject.addresses == (ANNA_LAPTOP,)
    assert await resolver.for_rule(one_device, ANNA_PHONE) is None

    by_assignment = _rule(device_ids=["dev-tv"])
    assert (await resolver.for_rule(by_assignment, TV, "dev-tv")).addresses == (TV,)


async def test_unreadable_map_narrows_to_the_device():
    resolver = SubjectResolver()
    resolver._build = AsyncMock(side_effect=RuntimeError("redis down"))
    assert (await resolver.for_rule(_rule(), JAN)).addresses == (JAN,)
    assert await resolver.for_rule(_rule(usernames=["jan"]), JAN) is None


@pytest.fixture
def home(cond_env):  # noqa: F811
    cond_env.mgr._subjects.address_map = AsyncMock(return_value=_home())
    cond_env.mgr._sync_tags_config_locked = AsyncMock(return_value=True)
    return cond_env


def _create(name="Bank", **kw) -> ConditionalRuleCreate:
    return ConditionalRuleCreate(
        name=name,
        trigger_domains=["bank.example.com"],
        blocked_domains=["anydesk.com"],
        blocked_ports_tcp=["3389"],
        **kw,
    )


async def test_one_persons_bank_leaves_the_other_persons_call_alone(home):
    mgr = home.mgr
    rule = await mgr.create_rule(_create())
    await mgr.check_trigger("bank.example.com", ANNA_PHONE)

    _id, _prefix, v4, v6, *_ = home.l3.install_block_chain.await_args.args
    assert v4 == [f"{ANNA_PHONE}/32", f"{ANNA_LAPTOP}/32"]
    assert v6 == [f"{ANNA_PHONE_V6}/128"]
    assert JAN not in home.l3.install_port_block.await_args.args[2]
    tags, addresses = await mgr.get_tag_requirements()
    assert f'tags: "{tags[rule.rule_id]}"' in home.conf.read_text()
    assert set(addresses) == {ANNA_PHONE, ANNA_PHONE_V6, ANNA_LAPTOP}


async def test_two_people_get_two_independent_blocks(home):
    mgr = home.mgr
    rule = await mgr.create_rule(_create())
    await mgr.check_trigger("bank.example.com", ANNA_PHONE)
    await mgr.check_trigger("bank.example.com", JAN)
    await mgr.check_trigger("bank.example.com", ANNA_LAPTOP)
    active = {a.username: a for a in await mgr.get_active_activations()}
    assert set(active) == {"anna", "jan"}

    assert await mgr.deactivate(active["anna"].activation_id)
    _tags, addresses = await mgr.get_tag_requirements()
    assert set(addresses) == {JAN}
    assert home.conf.read_text().count(rule.rule_id) > 0


async def test_switching_one_person_off_lifts_only_their_block(home):
    mgr = home.mgr
    rule = await mgr.create_rule(_create(usernames=["anna", "jan"]))
    await mgr.check_trigger("bank.example.com", ANNA_PHONE)
    await mgr.check_trigger("bank.example.com", JAN)
    await mgr.update_rule(rule.rule_id, ConditionalRuleUpdate(usernames=["jan"]))
    assert [a.username for a in await mgr.get_active_activations()] == ["jan"]
    await mgr.check_trigger("bank.example.com", ANNA_LAPTOP)
    assert [a.username for a in await mgr.get_active_activations()] == ["jan"]
    await mgr.update_rule(rule.rule_id, ConditionalRuleUpdate(enabled=False))
    assert await mgr.get_active_activations() == []


async def test_a_device_the_person_adds_later_joins_the_block(home):
    mgr = home.mgr
    await mgr.create_rule(_create())
    await mgr.check_trigger("bank.example.com", JAN)
    first = (await mgr.get_active_activations())[0]
    assert first.source_addresses == [JAN]
    grown = _home()
    new = "192.168.10.30"
    grown.by_person["jan"] = frozenset({JAN, new})
    mgr._subjects.address_map = AsyncMock(return_value=grown)
    await mgr.check_trigger("bank.example.com", JAN)
    (now,) = await mgr.get_active_activations()
    assert now.source_addresses == [JAN, new]


async def test_router_and_loopback_lookups_trigger_nothing(home):
    await home.mgr.create_rule(_create())
    await home.mgr.check_trigger("bank.example.com", "127.0.0.1")
    assert await home.mgr.get_activations() == []


async def test_manual_activation_covers_the_named_people_not_everyone(home):
    mgr = home.mgr
    everyone = await mgr.create_rule(_create())
    assert await mgr.activate_rule(everyone.rule_id, "default", "manual", "m") is None
    named = await mgr.create_rule(_create(name="Jan", usernames=["jan"]))
    act = await mgr.activate_rule(named.rule_id, "default", "manual", "m")
    assert JAN in act.source_addresses and ANNA_PHONE not in act.source_addresses


async def test_preset_for_one_person(home):
    rule = await home.mgr.create_from_preset("banking_protection", usernames=["anna"])
    assert rule.usernames == ["anna"]


def test_usernames_are_validated():
    assert _rule(usernames=["anna", "anna"]).usernames == ["anna"]
    with pytest.raises(ValueError):
        ConditionalRuleUpdate(usernames=["a\nb"])


async def test_still_in_scope_keeps_zone_gate(home):
    mgr = home.mgr
    rule = await mgr.create_rule(_create())
    await mgr.check_trigger("bank.example.com", JAN)
    (act,) = await mgr.get_active_activations()
    assert still_in_scope(rule, act)
    assert not still_in_scope(rule.model_copy(update={"zone_ids": ["guest"]}), act)
