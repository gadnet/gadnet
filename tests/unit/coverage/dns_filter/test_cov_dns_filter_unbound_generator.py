import importlib
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from api.auth.models import WeeklySchedule
from api.network.dns_filter.models import (
    CategoryAction,
    CategoryRule,
    DomainCategory,
    DomainFilterPolicy,
    OverrideDirection,
    PolicyAssignment,
    PolicyAssignmentScope,
)

ucg = importlib.import_module("api.network.dns_filter.unbound_config_generator")


@pytest.fixture
def gen(tmp_path, monkeypatch):
    conf = tmp_path / "conf.d"
    rpz = tmp_path / "rpz"
    conf.mkdir()
    rpz.mkdir()
    for name, base in (
        ("UNBOUND_RPZ_CONF", "rpz-zones.conf"),
        ("UNBOUND_TAGS_CONF", "rpz-tags.conf"),
        ("UNBOUND_INTERFACES_CONF", "interfaces.conf"),
        ("UNBOUND_SAFE_SEARCH_CONF", "gadnet-safe-search.conf"),
        ("UNBOUND_PRIVATE_RELAY_CONF", "gadnet-private-relay.conf"),
        ("LEGACY_RPZ_CONF", "rpz-zones-legacy.conf"),
    ):
        monkeypatch.setattr(ucg, name, str(conf / base))

    async def _write(path, content, commit=True, skip_if_unchanged=True):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(content, newline="\n")
        return True

    monkeypatch.setattr(ucg, "_atomic_write", _write)
    chown = AsyncMock()
    monkeypatch.setattr(ucg, "priv_chown_async", chown)
    commits: list = []
    monkeypatch.setattr(ucg, "schedule_lbu_commit_debounced", commits.append)
    g = ucg.UnboundConfigGenerator(rpz_directory=str(rpz), conf_directory=str(conf))
    g.chown = chown
    g.commits = commits
    g.conf = conf
    g.rpz = rpz
    return g


def _policy(pid, rules=(), **kw):
    return DomainFilterPolicy(
        policy_id=pid,
        name=pid,
        category_rules=[CategoryRule(category=c, action=a, **x) for c, a, x in rules],
        **kw,
    )


async def test_initialize_and_chown_failure(gen, tmp_path):
    gen.chown.side_effect = PermissionError("doas")
    assert await gen.initialize() is True
    bad = ucg.UnboundConfigGenerator(
        rpz_directory=str(tmp_path / "file.txt" / "x"), conf_directory=str(tmp_path)
    )
    (tmp_path / "file.txt").write_text("not a dir")
    assert await bad.initialize() is False


def test_rpz_entries_injection_guard(gen):
    out = gen._generate_rpz_entries({"good.example", "bad name", "$INCLUDE /etc"})
    assert "good.example CNAME ." in out and "*.good.example CNAME ." in out
    assert "; Rejected (D-COND-02 injection guard): 2" in out
    ss = gen._generate_safe_search_rpz_entries((("www.google.com", "bad target"),))
    assert "CNAME" not in ss
    lists = gen._generate_list_rpz_entries(
        {"blk.example", "sub.ok.example", "bad entry"}, {"ok.example", "!!"}
    )
    assert "ok.example CNAME rpz-passthru." in lists
    assert "blk.example CNAME ." in lists and "sub.ok.example CNAME ." not in lists
    assert ucg.UnboundConfigGenerator._covered_by("a.b.ok.example", {"ok.example"})


async def test_category_and_list_rpz(gen, monkeypatch):
    gen.chown.side_effect = PermissionError("doas")
    path = await gen.generate_category_rpz(DomainCategory.ADULT, {"p.example"})
    assert Path(path).read_text().splitlines().count("p.example CNAME .") == 1
    assert gen.rpz_exists(DomainCategory.ADULT)
    res = await gen.generate_all_category_rpz(
        {DomainCategory.GAMES: {"g.example"}, DomainCategory.NEWS: set()}
    )
    assert set(res) == {"games"}
    sl = ucg.ScopedDomainList(
        name="zone-guest", tag="gz_guest", scope="zone", blacklist={"x.example"}
    )
    assert (await gen.generate_list_rpz(sl)).endswith("zone-guest.rpz")

    async def _fail(path, content):
        raise OSError("disk")

    monkeypatch.setattr(gen, "_atomic_write", _fail)
    assert await gen.generate_category_rpz(DomainCategory.ADULT, {"a.example"}) is None
    assert await gen.generate_list_rpz(sl) is None
    assert await gen.generate_tags_config({}, {}) is True
    assert await gen.generate_tags_config({"p": "tag_p"}, {}) is False
    assert await gen.generate_rpz_zones_config({}) is False
    assert await gen.generate_safe_search_config(["10.0.0.0/24"]) is False
    assert await gen.generate_interfaces_config([], [], {}) is False
    await gen._retire_legacy_rpz_conf()


async def test_safe_search_forms(gen):
    assert await gen.generate_safe_search_config(router_wide=True, youtube_strict=True)
    text = Path(ucg.UNBOUND_SAFE_SEARCH_CONF).read_text()
    assert "local-zone:" in text and "restrict.youtube.com" in text
    assert await gen.clear_safe_search_if_active() is True
    assert "disabled everywhere" in Path(ucg.UNBOUND_SAFE_SEARCH_CONF).read_text()
    assert await gen.clear_safe_search_if_active() is False
    assert await gen.generate_safe_search_config(["10.0.0.0/24"])
    assert (gen.rpz / ucg.SAFE_SEARCH_RPZ_BASENAME).exists()
    Path(ucg.UNBOUND_SAFE_SEARCH_CONF).unlink()
    assert await gen.clear_safe_search_if_active() is False


async def test_private_relay_sync(gen, monkeypatch):
    text = gen.render_private_relay_config(
        True, doh_canary=True, doh_hostnames=["DNS.Google.", "not a host", "dns.google"]
    )
    assert text.count("always_nxdomain") == 4
    assert "# disabled" in gen.render_private_relay_config(False)
    assert await gen.sync_private_relay_config(False) is False
    assert await gen.sync_private_relay_config(True) is True
    assert await gen.sync_private_relay_config(True) is False
    assert await gen.sync_private_relay_config(False) is True

    async def _fail(path, content):
        raise OSError("ro")

    monkeypatch.setattr(gen, "_atomic_write", _fail)
    assert await gen.sync_private_relay_config(True) is False


async def test_transactions_and_rollback(gen, monkeypatch):
    target = gen.conf / "a.conf"
    target.write_text("old")
    gen.begin_transaction()
    await gen._atomic_write(target, "new")
    await gen._atomic_write(gen.conf / "fresh.conf", "x")
    await gen._atomic_write(target, "new")
    assert gen.changed_paths == {target, gen.conf / "fresh.conf"}
    assert await gen.rollback_transaction() == 2
    assert target.read_text() == "old"
    assert "rolled back" in (gen.conf / "fresh.conf").read_text()
    assert await gen.rollback_transaction() == 0
    gen.begin_transaction()
    await gen._atomic_write(target, "accepted")
    await gen.commit_transaction()
    assert gen.reload_pending is True and gen.commits == ["DNS config write"]
    gen.begin_transaction()
    await gen.commit_transaction()
    assert gen.commits == ["DNS config write"]
    await gen.commit_transaction()
    await gen._atomic_write(gen.rpz / "z.rpz", "zone")
    assert (gen.rpz / "z.rpz").read_text() == "zone"


async def test_check_config_and_reload(gen, monkeypatch):
    run = AsyncMock(return_value=(0, b"", b""))
    monkeypatch.setattr(ucg, "run_command_with_timeout", run)
    assert await gen.check_config() == (True, "Configuration valid")
    run.return_value = (1, b"", b"bad")
    assert await gen.check_config() == (False, "bad")
    run.return_value = (1, b"", b"")
    assert await gen.check_config() == (False, "Configuration error")
    run.side_effect = OSError("x")
    assert await gen.check_config() == (False, "x")
    monkeypatch.setattr(ucg, "_reload_unbound", AsyncMock(return_value=True))
    assert await gen.reload_unbound() is True


async def test_rejected_config_restores_existing_zone_and_removes_new_zone(
    gen, tmp_path, monkeypatch
):
    from api.network.dns_filter import unbound_utils
    from api.network.dns_filter.category_manager import CategoryManager

    category = importlib.import_module("api.network.dns_filter.category_manager")
    spool = tmp_path / "spool"
    spool.mkdir()
    monkeypatch.setattr(unbound_utils, "_ATOMIC_WRITE_SPOOL_DIR", str(spool))
    monkeypatch.setattr(category, "unbound_config_generator", gen)
    manager = CategoryManager()
    monkeypatch.setattr(
        manager, "_sync_category_private_relay", AsyncMock(return_value=False)
    )
    monkeypatch.setattr(
        gen, "check_config", AsyncMock(return_value=(False, "bad include"))
    )
    monkeypatch.setattr(gen, "reload_unbound", AsyncMock())
    existing = gen.rpz / "malware.rpz"
    fresh = gen.rpz / "new.rpz"
    include = gen.conf / "rpz-zones.conf"
    previous = b"; previous bytes\r\n" * 80000
    existing.write_bytes(previous)
    old_mtime = existing.stat().st_mtime_ns
    include.write_text("# old include\n")

    async def write_config():
        await gen._atomic_write(existing, "; first draft\n")
        await gen._atomic_write(existing, "; second draft\n")
        await gen._atomic_write(fresh, "; new zone\n")
        await gen._atomic_write(include, "# bad include\n")
        assert len(list(spool.iterdir())) == 1
        return True

    result = await manager._apply_category_transaction(
        write_config, without_policies=False
    )

    assert result == (False, "Configuration validation failed: bad include")
    assert (
        existing.read_bytes() == previous and existing.stat().st_mtime_ns == old_mtime
    )
    assert not fresh.exists()
    assert include.read_text() == "# old include\n"
    assert list(spool.iterdir()) == []
    assert not gen.commits
    gen.reload_unbound.assert_not_awaited()


async def test_accepted_zone_change_discards_snapshot(gen, tmp_path, monkeypatch):
    from api.network.dns_filter import unbound_utils

    spool = tmp_path / "spool"
    spool.mkdir()
    monkeypatch.setattr(unbound_utils, "_ATOMIC_WRITE_SPOOL_DIR", str(spool))
    zone = gen.rpz / "malware.rpz"
    zone.write_text("; first version\n")
    gen.begin_transaction()
    await gen._atomic_write(zone, "; accepted version\n")
    assert len(list(spool.iterdir())) == 1

    await gen.commit_transaction()

    assert zone.read_text() == "; accepted version\n"
    assert list(spool.iterdir()) == []
    assert gen.reload_pending and gen.commits == ["DNS config write"]


def test_helpers():
    assert ucg.scoped_list_name("zone", "guest") == "zone-guest"
    assert ucg.scoped_list_name("user", "Bad Name").startswith("user--")
    assert ucg.is_safe_list_name("ok-name") and not ucg.is_safe_list_name('x"y')
    assert ucg.build_safe_search_redirects(False) == ucg.SAFE_SEARCH_REDIRECTS
    sl = ucg.ScopedDomainList(
        name="n", tag="t", scope="user", blacklist={"b"}, whitelist={"w"}
    )
    out, allow = ucg.split_person_lists([sl])
    assert [x.name for x in out] == ["n-allow", "n"] and allow == {}
    pol = ucg.ScopedDomainList(name="p", tag="pt", scope="policy", whitelist={"w"})
    out, allow = ucg.split_person_lists([pol])
    assert allow == {"pt": "pt_a"} and len(out) == 1
    a = PolicyAssignment(
        policy_id="p",
        scope=PolicyAssignmentScope.ZONE,
        zone_id="z",
        override_direction=OverrideDirection.RESTRICTIVE_ONLY,
        excluded_usernames=["mum"],
    )
    assert ucg.assignment_locks(a) == (True, True)
    assert ucg.zone_locks_for({"z"}, [a], None, {"kid"}) == (True, True)
    assert ucg.zone_locks_for({"z"}, [a], None, {"mum"}) == (False, False)
    person, device = ucg.override_locked_ips(
        [a],
        {"z": ["10.0.0.0/24", "bogus"]},
        {"10.0.0.5", "zz", "10.1.0.1", "10.0.0.6"},
        lambda x: {"10.0.0.6"},
    )
    assert person == {"10.0.0.5"} and device == {"10.0.0.5"}
    assert ucg.override_locked_ips([a], {}, {"10.0.0.5"}, lambda x: set()) == (
        set(),
        set(),
    )


async def test_full_config_end_to_end(gen, monkeypatch):
    closed = WeeklySchedule()
    pol = _policy(
        "pol_zone",
        [
            (DomainCategory.ADULT, CategoryAction.BLOCK, {}),
            (DomainCategory.GAMES, CategoryAction.BLOCK, {"schedule": closed}),
            (DomainCategory.NEWS, CategoryAction.ALLOW, {}),
        ],
        custom_whitelist=["ok.example"],
        custom_blacklist=["bad.example"],
    )
    tmpl = _policy("tmpl", is_template=True)
    pol2 = _policy("pol_people", [(DomainCategory.GAMBLING, CategoryAction.BLOCK, {})])
    assignments = [
        PolicyAssignment(
            policy_id="pol_zone",
            scope=PolicyAssignmentScope.ZONE,
            zone_id="trusted",
            excluded_device_uuids=["dev-x"],
            excluded_usernames=["mum"],
            allow_user_override=False,
        ),
        PolicyAssignment(policy_id="pol_zone", scope=PolicyAssignmentScope.ALL),
        PolicyAssignment(
            policy_id="pol_people",
            scope=PolicyAssignmentScope.DEVICE,
            device_uuid="dev-1",
        ),
        PolicyAssignment(
            policy_id="pol_people", scope=PolicyAssignmentScope.USER, username="kid"
        ),
        PolicyAssignment(
            policy_id="pol_people", scope=PolicyAssignmentScope.USER, username="ghost"
        ),
        PolicyAssignment(
            policy_id="pol_people", scope=PolicyAssignmentScope.ROLE, role="child"
        ),
        PolicyAssignment(
            policy_id="pol_people", scope=PolicyAssignmentScope.ROLE, role="empty"
        ),
        PolicyAssignment(policy_id="missing", scope=PolicyAssignmentScope.ALL),
        PolicyAssignment(
            policy_id="pol_people", scope=PolicyAssignmentScope.ALL, enabled=False
        ),
    ]
    scoped = [
        ucg.ScopedDomainList(
            name="user-kid",
            tag="gu_kid",
            scope="user",
            targets=["kid"],
            blacklist={"u.example"},
            whitelist={"uw.example"},
        ),
        ucg.ScopedDomainList(
            name="src-1",
            tag="gs_1",
            scope="source",
            targets=["trusted"],
            blacklist={"feed.example"},
            device_targets=["dev-1"],
            user_targets=["kid"],
            role_targets=["child"],
            excluded_devices=["dev-x"],
        ),
        ucg.ScopedDomainList(name='bad"name', tag="x", scope="zone", blacklist={"a.b"}),
    ]
    ok = await gen.generate_full_config(
        policies=[pol, tmpl, pol2],
        assignments=assignments,
        zone_subnets={"trusted": ["10.0.1.0/24"], "guest": []},
        device_ips={"dev-1": "10.0.1.7", "dev-x": "10.0.1.8"},
        category_domains={
            DomainCategory.ADULT: {"p.example"},
            DomainCategory.GAMBLING: {"bet.example"},
        },
        user_device_ips={"kid": ["10.0.1.5"], "mum": ["10.0.1.5", "10.0.1.6"]},
        front_listen=["10.0.2.1@5335"],
        client_netblocks=["192.168.1.0/24", "10.0.1.0/24"],
        conditional_tag_mapping={"r1": "cond_r1"},
        conditional_ip_tag_assignments={"10.0.1.9": ["cond_r1"]},
        safe_search_zones=["trusted", "guest"],
        safe_search_device_uuids=["dev-1", "dev-offline"],
        safe_search_usernames=["kid", "nobody"],
        safe_search_roles=["child", "empty"],
        scoped_lists=scoped,
        role_ips={"child": ["10.0.1.10"]},
    )
    assert ok is True
    tags = Path(ucg.UNBOUND_TAGS_CONF).read_text()
    zones = Path(ucg.UNBOUND_RPZ_CONF).read_text()
    iface = Path(ucg.UNBOUND_INTERFACES_CONF).read_text()
    assert "10.0.2.1@5335" in iface and "192.168.1.0/24 allow" in iface
    assert "pol_zone" in tags and "pol_people" in tags and "cond_r1" in tags
    assert ucg.SAFE_SEARCH_TAG in tags
    assert "user-kid" in zones and 'bad"name' not in zones
    assert '"gaming' not in zones
    assert "games.rpz" not in zones
    assert "gambling" in zones and "adult" in zones


async def test_full_config_router_wide_and_failure(gen, monkeypatch):
    ok = await gen.generate_full_config(
        policies=[],
        assignments=[],
        zone_subnets={},
        device_ips={},
        category_domains={},
        safe_search_router_wide=True,
    )
    assert ok is True
    assert "router-wide" in Path(ucg.UNBOUND_SAFE_SEARCH_CONF).read_text()

    async def _boom(*a, **k):
        raise RuntimeError("tags")

    monkeypatch.setattr(gen, "generate_all_category_rpz", _boom)
    assert (
        await gen.generate_full_config(
            policies=[],
            assignments=[],
            zone_subnets={},
            device_ips={},
            category_domains={},
        )
        is False
    )


async def test_failed_scoped_rpz_write_refuses_configuration(gen, monkeypatch):
    scoped = ucg.ScopedDomainList(
        name="zone-guest", tag="zone_guest", scope="zone", blacklist={"blocked.example"}
    )
    monkeypatch.setattr(gen, "generate_list_rpz", AsyncMock(return_value=None))

    assert not await gen.generate_full_config(
        policies=[],
        assignments=[],
        zone_subnets={},
        device_ips={},
        category_domains={},
        scoped_lists=[scoped],
    )
    assert not Path(ucg.UNBOUND_RPZ_CONF).exists()


async def test_interfaces_config_without_netblocks(gen):
    assert await gen.generate_interfaces_config([], [], {}) is True
    assert "No client netblocks" in Path(ucg.UNBOUND_INTERFACES_CONF).read_text()


async def test_tags_inherit_and_withheld(gen):
    tags = {"10.0.0.0/24": ["zone_t"], "10.0.0.5": ["own"], "bogus": ["x"]}
    touched = ucg.UnboundConfigGenerator._inherit_subnet_tags(
        tags, {"10.0.0.5": {"zone_t"}, "10.0.0.9": {"zone_t"}}
    )
    assert touched >= 1
    assert "zone_t" not in tags["10.0.0.5"] and "own" in tags["10.0.0.5"]
    assert "zone_t" not in tags["10.0.0.9"]
    ok = await gen.generate_tags_config(
        {"p": "tag_p"},
        {"10.0.0.0/24": ["tag_p"]},
        extra_tag_mapping={"r": "cond_r"},
        extra_ip_tag_assignments={
            "10.0.0.0/24": ["cond_r", "tag_p"],
            "10.0.0.7": ["cond_r"],
        },
    )
    assert ok
    text = Path(ucg.UNBOUND_TAGS_CONF).read_text()
    assert "cond_r" in text and "10.0.0.7" in text
