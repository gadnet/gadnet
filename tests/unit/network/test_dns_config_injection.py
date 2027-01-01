from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from pydantic import ValidationError

from api.network.dns_filter.models import (
    ConditionalRuleCreate,
    ConditionalRuleMode,
    ConditionalRuleUpdate,
    CustomListAssignmentCreate,
)
from api.network.dns_filter.unbound_config_generator import (
    ScopedDomainList,
    UnboundConfigGenerator,
    is_safe_list_name,
    scoped_list_name,
)

LIST_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
PAYLOAD = "x\nserver:\n access-control: 0.0.0.0/0 allow\n interface: 0.0.0.0\n#"


def _assignment(**target):
    return CustomListAssignmentCreate(list_id=LIST_ID, action="block", **target)


@pytest.mark.parametrize(
    "target",
    [
        {"scope": "user", "username": PAYLOAD},
        {"scope": "user", "username": 'bob"'},
        {"scope": "user", "username": "bob\\x"},
        {"scope": "user", "username": "bob smith"},
        {"scope": "role", "role": PAYLOAD},
        {"scope": "role", "role": "Child"},
        {"scope": "zone", "zone_id": PAYLOAD},
        {"scope": "zone", "zone_id": 'guest"'},
        {"scope": "device", "device_uuid": PAYLOAD},
    ],
)
def test_assignment_targets_refuse_config_metacharacters(target):
    with pytest.raises(ValidationError):
        _assignment(**target)


@pytest.mark.parametrize(
    "target",
    [
        {"scope": "user", "username": "alice"},
        {"scope": "user", "username": "Legacy.User@home"},
        {"scope": "role", "role": "child"},
        {"scope": "zone", "zone_id": "trusted"},
        {"scope": "zone", "zone_id": "iot_cams-2"},
        {"scope": "device", "device_uuid": "aa:bb:cc:dd:ee:ff"},
        {"scope": "device", "device_uuid": "22222222-3333-4444-5555-666666666666"},
    ],
)
def test_assignment_targets_accept_real_ids(target):
    assert _assignment(**target).scope.value == target["scope"]


def test_assignment_role_rule_matches_the_role_registry():
    from api.auth.constants import POLICY_ROLE_SLUG_PATTERN
    from api.network.dns_filter import models

    assert models._ASSIGNMENT_ROLE_RE == POLICY_ROLE_SLUG_PATTERN


def test_conditional_rule_name_refuses_control_characters():
    with pytest.raises(ValidationError):
        ConditionalRuleCreate(name="Banking\nserver:")
    with pytest.raises(ValidationError):
        ConditionalRuleCreate(name="Banking\x7f")
    with pytest.raises(ValidationError):
        ConditionalRuleUpdate(name="a\rb")
    with pytest.raises(ValidationError):
        ConditionalRuleCreate(name="Banking\n")
    assert ConditionalRuleCreate(name="Banking - zdalny pulpit").name
    assert ConditionalRuleUpdate(name="Ochrona przed oszustwami").name


def test_scoped_list_name_keeps_slugs_readable_and_hashes_the_rest():
    assert scoped_list_name("user", "alice") == "user-alice"
    assert scoped_list_name("zone", "iot_cams") == "zone-iot_cams"
    assert scoped_list_name("device", "aabbccddeeff") == "device-aabbccddeeff"

    hashed = scoped_list_name("user", PAYLOAD)
    assert hashed.startswith("user--")
    assert is_safe_list_name(hashed)
    assert scoped_list_name("user", "Bob.Smith").startswith("user--")
    assert scoped_list_name("user", "Bob") != scoped_list_name("user", "BOB")


async def _render_rpz_zones(tmp_path: Path, lists: list[ScopedDomainList]) -> str:
    rpz_dir = tmp_path / "rpz"
    rpz_dir.mkdir()
    conf = tmp_path / "rpz-zones.conf"
    gen = UnboundConfigGenerator(
        rpz_directory=str(rpz_dir), conf_directory=str(tmp_path), ttl=300
    )
    mod = "api.network.dns_filter.unbound_config_generator"
    with patch(f"{mod}.UNBOUND_RPZ_CONF", str(conf)), patch(
        f"{mod}.priv_chown_async", AsyncMock()
    ):
        for sl in lists:
            await gen.generate_list_rpz(sl)
        assert await gen.generate_rpz_zones_config({}, lists) is True
    return conf.read_text()


def _no_injection(text: str) -> None:
    lines = [ln.strip() for ln in text.splitlines()]
    assert "server:" not in lines
    assert not any(ln.startswith("access-control:") for ln in lines)
    assert not any(ln.startswith("interface:") for ln in lines)


@pytest.mark.asyncio
async def test_generator_skips_a_raw_unsafe_name(tmp_path):
    raw = ScopedDomainList(
        name=f"user-{PAYLOAD}", tag="gu_x", scope="user", blacklist={"a.example"}
    )
    good = ScopedDomainList(
        name="user-alice", tag="gu_alice", scope="user", blacklist={"b.example"}
    )
    text = await _render_rpz_zones(tmp_path, [raw, good])

    _no_injection(text)
    assert 'name: "user-alice.rpz"' in text
    assert text.count("rpz:") == 1
    assert [p.name for p in (tmp_path / "rpz").iterdir()] == ["user-alice.rpz"]


@pytest.mark.asyncio
async def test_generator_skips_an_unsafe_tag(tmp_path):
    bad_tag = ScopedDomainList(
        name="user-bob", tag='gu_bob"\nserver:', scope="user", blacklist={"x.example"}
    )
    text = await _render_rpz_zones(tmp_path, [bad_tag])
    _no_injection(text)
    assert "rpz:" not in text


@pytest.mark.asyncio
async def test_malicious_stored_username_renders_as_a_digest(tmp_path):
    from api.network.dns_filter.manager import DNSFilterManager
    from api.network.dns_filter.models import (
        CustomListAction,
        CustomListAssignment,
        CustomListAssignmentScope,
    )

    mgr = DNSFilterManager.__new__(DNSFilterManager)
    row = CustomListAssignment(
        list_id=LIST_ID,
        scope=CustomListAssignmentScope.USER,
        action=CustomListAction.BLOCK,
        username=PAYLOAD,
    )
    with patch.object(
        mgr, "list_assignments", AsyncMock(return_value=[row])
    ), patch.object(
        mgr, "list_zone_assignments", AsyncMock(return_value=[])
    ), patch.object(
        mgr, "list_device_overrides", AsyncMock(return_value=[])
    ), patch.object(
        mgr,
        "get_domains_from_assignments",
        AsyncMock(return_value=(["evil.example"], [])),
    ), patch.object(
        mgr, "_collect_source_lists", AsyncMock(return_value=[])
    ), patch(
        "api.auth.guardian.active_grants", AsyncMock(return_value={})
    ):
        lists = await mgr.collect_scoped_domain_lists()

    user_lists = [sl for sl in lists if sl.scope == "user"]
    assert len(user_lists) == 1
    assert user_lists[0].name.startswith("user--")
    assert user_lists[0].targets == [PAYLOAD]

    text = await _render_rpz_zones(tmp_path, user_lists)
    _no_injection(text)
    assert f'name: "{user_lists[0].name}.rpz"' in text


@pytest.mark.asyncio
async def test_conditional_config_strips_control_characters_from_names(tmp_path):
    from api.network.dns_filter import conditional_manager as cm

    rpz_dir = tmp_path / "rpz"
    rpz_dir.mkdir()
    rule_id = "33333333-4444-5555-6666-777777777777"
    (rpz_dir / f"conditional_always_{rule_id}.rpz").write_text("")
    (rpz_dir / f"conditional_{rule_id}_guest.rpz").write_text("")
    bad_zone = "guest #x"
    (rpz_dir / f"conditional_{rule_id}_{bad_zone}.rpz").write_text("")

    legacy = SimpleNamespace(
        rule_id=rule_id,
        name=PAYLOAD,
        mode=ConditionalRuleMode.ALWAYS,
        enabled=True,
        zone_ids=[],
        device_ids=[],
        usernames=[],
    )
    activations = [
        SimpleNamespace(
            activation_id="a1",
            rule_id=rule_id,
            rule_name=PAYLOAD,
            zone_id="guest",
            subject="",
        ),
        SimpleNamespace(
            activation_id="a2",
            rule_id=rule_id,
            rule_name="ok",
            zone_id=bad_zone,
            subject="",
        ),
    ]
    written: dict[str, str] = {}

    async def _capture(path, content):
        written[str(path)] = content

    mgr = cm.ConditionalBlockManager()
    with patch.object(cm, "DEFAULT_RPZ_DIR", str(rpz_dir)), patch.object(
        cm, "CONDITIONAL_RPZ_CONF", str(tmp_path / "rpz-conditional.conf")
    ), patch.object(cm, "_atomic_write", _capture), patch.object(
        cm, "sync_dnsmasq_ipsets", AsyncMock(return_value=False)
    ), patch.object(
        mgr, "_enforcement_deferred", return_value=False
    ), patch.object(
        mgr, "get_rules", AsyncMock(return_value=[legacy])
    ), patch.object(
        mgr, "get_active_activations", AsyncMock(return_value=activations)
    ), patch.object(
        mgr, "get_rule", AsyncMock(return_value=legacy)
    ), patch(
        "api.network.dns_filter.unbound_utils.validate_unbound_config",
        AsyncMock(return_value=(True, "")),
    ):
        await mgr._regenerate_conditional_config()

    text = written[str(tmp_path / "rpz-conditional.conf")]
    _no_injection(text)
    assert text.count("rpz:") == 2
    assert f'name: "conditional_{rule_id}_guest.rpz"' in text
    for line in text.splitlines():
        if line.startswith("# Always-active:") or line.startswith("# Triggered:"):
            assert "access-control" in line
