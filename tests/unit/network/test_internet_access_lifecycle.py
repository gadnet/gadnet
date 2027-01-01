from __future__ import annotations

import asyncio
from contextlib import contextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.core import config as cfg
from api.infrastructure.logging.audit_logger import audit_logger
from api.network.internet_access import service, sets
from api.network.internet_access.models import (
    InternetPolicy,
    InternetProfile,
    InternetRule,
)
from api.network.internet_access.planner import Plan, build_plan
from api.network.netfilter import nft

MAC = "aa:bb:cc:dd:ee:01"
NEW_MAC = "aa:bb:cc:dd:ee:02"
P1 = "0123456789abcdef"


class _MemDb:
    def __init__(self):
        self.rows: dict[str, object] = {}

    async def get(self, key, *a, **kw):
        return self.rows.get(key)

    async def set(self, key, value, *a, **kw):
        self.rows[key] = value
        return True

    async def delete(self, key, *a, **kw):
        self.rows.pop(key, None)
        return True


def _policy(*rules) -> InternetPolicy:
    prof = InternetProfile(profile_id=P1, name="Vendor", domains=["vendor.com"])
    return InternetPolicy(profiles=[prof], rules=list(rules))


def _plan(*rules, now=None) -> Plan:
    return build_plan(_policy(*rules), now or datetime.now(UTC))


def _zone(zid, **kw):
    data = {"zone_id": zid, "subnet": "10.1.30.0/24", "internet_access": True}
    data.update(kw)
    return SimpleNamespace(**data)


@pytest.fixture
def nft_backend(monkeypatch):
    monkeypatch.setitem(cfg.SYSTEM_CONFIG, "FIREWALL_BACKEND", "nftables")


@pytest.fixture(autouse=True)
def _fresh_state():
    service._last_plan = None
    service._vlan_any = None
    yield
    service._last_plan = None
    service._vlan_any = None


@contextmanager
def _env(db, zones, admin=True):
    async def _admin():
        return admin

    with (
        patch("api.core.admin_state.is_admin_configured", _admin),
        patch.object(service, "db", db),
        patch.object(service, "_zones", AsyncMock(return_value=zones)),
        patch.object(service, "_refresh_vlan_wan_accepts", AsyncMock()),
        patch.object(sets, "sync_dnsmasq", AsyncMock(return_value=False)),
        patch.object(sets, "warm_seed", AsyncMock(return_value=0)),
        patch(
            "api.network.internet_access.learning.InternetLearning.refresh_targets",
            AsyncMock(),
        ),
        nft.capture() as rec,
    ):
        yield rec


async def test_games_vod_releases_browser_only_after_firewall_and_retries(nft_backend):
    db = _MemDb()
    game = InternetRule(scope="device", target=MAC, mode="games_vod", profiles=[P1])
    db.rows[service.POLICY_KEY] = _policy(game).model_dump(mode="json")
    zones = {"trusted": _zone("trusted")}
    sync_calls = []
    with _env(db, zones) as rec:

        async def sync(current, previous, _zones):
            assert rec.scripts and "reject with tcp reset" in rec.scripts[-1]
            sync_calls.append((current, previous))
            return len(sync_calls) > 1

        with patch.object(service, "_sync_games_vod_browser_mode", side_effect=sync):
            assert await service.reconcile(force=True) is None
            assert not db.rows[service.STATE_KEY].get("digest")
            assert db.rows[service.STATE_KEY]["games_vod_pending"] == [MAC]
            assert await service.reconcile() is not None
            assert db.rows[service.STATE_KEY]["games_vod"] == [MAC]
            db.rows[service.POLICY_KEY] = _policy().model_dump(mode="json")
            service._last_plan = None
            with patch.object(
                service, "_sync_games_vod_browser_mode", AsyncMock(return_value=True)
            ) as restore:
                await service.reconcile(force=True)
                restore.assert_awaited_once_with(set(), {MAC}, zones)
    assert sync_calls == [({MAC}, set()), ({MAC}, {MAC})]


def test_digest_covers_the_zone_inputs():
    plan = Plan()
    assert plan.digest([["iot"]]) != plan.digest([["iot"], ["cams"]])
    assert plan.digest([["iot", True]]) != plan.digest([["iot", False]])


async def test_forced_rule_save_does_not_resolve_unchanged_profiles_again(nft_backend):
    db = _MemDb()
    rule = InternetRule(scope="device", target=MAC, mode="allowlist", profiles=[P1])
    db.rows[service.POLICY_KEY] = _policy(rule).model_dump(mode="json")
    with _env(db, {"trusted": _zone("trusted")}):
        with patch.object(sets, "warm_seed", AsyncMock(return_value=0)) as seed:
            await service.reconcile(force=True)
            await service.reconcile(force=True)
            assert seed.await_count == 1
            service._last_plan = None
            await service.reconcile(force=True)
            assert seed.await_count == 2


async def test_profile_warmup_has_bounded_parallelism(nft_backend):
    db = _MemDb()
    profiles = [
        InternetProfile(
            profile_id=f"{i:016x}", name=f"Service {i}", domains=[f"cdn{i}.example.com"]
        )
        for i in range(1, 9)
    ]
    rule = InternetRule(
        scope="device",
        target=MAC,
        mode="allowlist",
        profiles=[p.profile_id for p in profiles],
    )
    db.rows[service.POLICY_KEY] = InternetPolicy(
        profiles=profiles, rules=[rule]
    ).model_dump(mode="json")
    active = maximum = 0

    async def seed(_profile):
        nonlocal active, maximum
        active += 1
        maximum = max(maximum, active)
        await asyncio.sleep(0)
        active -= 1
        return 0

    with _env(db, {"trusted": _zone("trusted")}):
        with patch.object(sets, "warm_seed", side_effect=seed) as warm:
            await service.reconcile(force=True)
            assert warm.await_count == 8
    assert 1 < maximum <= 4


async def test_new_or_changed_zone_re_renders_without_a_policy_change(nft_backend):
    db = _MemDb()
    rule = InternetRule(scope="zone", target="iot", mode="block_all")
    db.rows[service.POLICY_KEY] = _policy(rule).model_dump(mode="json")
    zones = {"iot": _zone("iot")}
    with _env(db, zones) as rec:
        await service.reconcile(force=True)
        zones["cams"] = _zone("cams", subnet="10.1.40.0/24")
        await service.reconcile()
        assert len(rec.scripts) == 2
        assert "flush chain inet gadnet GADNET_INET_Z_CAMS" in rec.scripts[1]
        zones["cams"] = _zone("cams", subnet="10.1.40.0/24", internet_access=False)
        await service.reconcile()
        assert len(rec.scripts) == 3


async def test_deleted_zone_chain_is_emptied_nft(nft_backend):
    db = _MemDb()
    db.rows[service.STATE_KEY] = {"digest": "old", "zone_ids": ["iot", "gone"]}
    with _env(db, {"iot": _zone("iot")}) as rec:
        await service.reconcile(force=True)
    main = rec.scripts[0]
    assert "flush chain inet gadnet GADNET_INET_Z_GONE" in main
    assert "add rule inet gadnet GADNET_INET_Z_GONE" not in main
    assert "destroy chain inet gadnet GADNET_INET_Z_GONE" in rec.scripts[1]
    assert db.rows[service.STATE_KEY]["zone_ids"] == ["iot"]


async def test_stage1_tears_down_what_stage2_rendered(nft_backend):
    db = _MemDb()
    rule = InternetRule(scope="zone", target="iot", mode="block_all")
    db.rows[service.POLICY_KEY] = _policy(rule).model_dump(mode="json")
    zones = {"iot": _zone("iot")}
    with _env(db, zones) as rec:
        await service.reconcile(force=True)
    assert "reject" in rec.scripts[0]
    with _env(db, zones, admin=False) as rec:
        assert await service.reconcile() is None
        assert await service.reconcile() is None
    assert len(rec.scripts) == 1
    assert "reject" not in rec.scripts[0]
    assert "flush chain inet gadnet GADNET_INET_Z_IOT" in rec.scripts[0]
    assert service.STATE_KEY not in db.rows
    assert service.last_plan() is None


def test_tightened_follows_the_effective_rule():
    zone_block = InternetRule(scope="zone", target="iot", mode="block_all")
    dev_allow = InternetRule(scope="device", target=MAC, mode="allow_all")
    where = {MAC: "iot"}
    before = _plan(zone_block, dev_allow)

    assert service.tightened(before, _plan(zone_block), where) == [("device", MAC)]
    off = dev_allow.model_copy(update={"enabled": False})
    assert service.tightened(before, _plan(zone_block, off), where) == [("device", MAC)]
    closed = {
        d: []
        for d in (
            "monday",
            "tuesday",
            "wednesday",
            "thursday",
            "friday",
            "saturday",
            "sunday",
        )
    }
    asleep = InternetRule(
        scope="device",
        target=MAC,
        mode="allow_all",
        schedule={**closed, "timezone": "UTC"},
    )
    assert service.tightened(before, _plan(zone_block, asleep), where) == [
        ("device", MAC)
    ]
    assert service.tightened(_plan(dev_allow), _plan(), where) == []
    assert service.tightened(before, _plan(zone_block)) == []
    assert service.tightened(_plan(dev_allow), before, where) == [("zone", "iot")]


async def test_flow_cut_runs_off_the_request_path(nft_backend):
    db = _MemDb()
    allow = InternetRule(scope="zone", target="iot", mode="allow_all")
    block = InternetRule(scope="zone", target="iot", mode="block_all")
    db.rows[service.POLICY_KEY] = _policy(allow).model_dump(mode="json")
    gate, started = asyncio.Event(), asyncio.Event()
    seen = []

    async def _slow_cut(addresses):
        seen.append(list(addresses))
        started.set()
        await gate.wait()
        return 1

    with (
        _env(db, {"iot": _zone("iot")}),
        patch.object(
            service, "_tightened_addresses", AsyncMock(return_value=["10.1.30.7"])
        ),
        patch("api.network.internet_access.flows.cut_internet_flows", _slow_cut),
    ):
        await service.reconcile(force=True)
        db.rows[service.POLICY_KEY] = _policy(block).model_dump(mode="json")
        await asyncio.wait_for(service.reconcile(force=True), 2)
        await asyncio.wait_for(started.wait(), 2)
        assert service._cut_tasks
        gate.set()
        await asyncio.gather(*list(service._cut_tasks))
    assert seen == [["10.1.30.7"]]
    assert not service._cut_tasks


async def test_failed_flow_cut_is_logged_not_raised():
    async def _boom(addresses):
        raise RuntimeError("conntrack gone")

    with patch("api.network.internet_access.flows.cut_internet_flows", _boom):
        task = service.schedule_flow_cut(["10.1.30.7"])
        assert task is not None
        await asyncio.gather(task, return_exceptions=True)
        await asyncio.sleep(0)
    assert task not in service._cut_tasks
    assert service.schedule_flow_cut([]) is None


async def test_games_vod_window_close_applies_block_and_requests_flow_cleanup(
    nft_backend,
):
    db = _MemDb()
    rule = InternetRule(
        scope="device",
        target=MAC,
        mode="games_vod",
        profiles=[P1],
        schedule={"timezone": "Europe/Warsaw", "monday": ["16:00-18:00"]},
    )
    db.rows[service.POLICY_KEY] = _policy(rule).model_dump(mode="json")
    with (
        _env(db, {"iot": _zone("iot")}),
        patch.object(
            service, "_apply_games_vod_transition", AsyncMock(return_value=True)
        ),
        patch.object(
            service, "_tightened_addresses", AsyncMock(return_value=["10.1.30.7"])
        ),
        patch.object(service, "schedule_flow_cut") as cut,
    ):
        await service.reconcile(now=datetime.fromisoformat("2026-10-19T15:59:00+00:00"))
        cut.assert_not_called()
        await service.reconcile(now=datetime.fromisoformat("2026-10-19T16:00:00+00:00"))
        assert service.last_plan().devices[MAC].mode == "block_all"
        assert service.last_plan().games_vod == {MAC}
        assert db.rows[service.STATE_KEY]["scheduled_blocks"] == [rule.rule_id]
        cut.assert_called_once_with(["10.1.30.7"])


@contextmanager
def _store(db):
    with (
        patch.object(service, "db", db),
        patch.object(service, "reconcile", AsyncMock(return_value=None)) as rec,
        patch("api.network.internet_access.learning.forget", AsyncMock()),
        patch.object(audit_logger, "log_security_event", AsyncMock()) as audit,
    ):
        yield rec, audit


async def test_forget_zone_and_device_drop_their_rules():
    db = _MemDb()
    rules = [
        InternetRule(scope="zone", target="iot", mode="block_all"),
        InternetRule(scope="zone", target="trusted", mode="block_all"),
        InternetRule(scope="device", target=MAC, mode="block_all"),
    ]
    db.rows[service.POLICY_KEY] = _policy(*rules).model_dump(mode="json")
    with _store(db) as (rec, audit):
        assert await service.forget_zone("iot", "admin") == 1
        assert await service.forget_device(MAC.upper()) == 1
        assert await service.forget_device(MAC) == 0
        assert await service.forget_zone("iot") == 0
        left = await service.load_policy()
    assert [r.key for r in left.rules] == [("zone", "trusted")]
    reasons = [c.kwargs["details"]["reason"] for c in audit.await_args_list]
    assert reasons == ["zone_deleted", "device_removed"]
    assert audit.await_args_list[0].kwargs["details"]["zone_id"] == "iot"
    assert rec.await_count == 3


async def test_forget_never_raises():
    with patch.object(service, "load_policy", AsyncMock(side_effect=OSError("x"))):
        with patch.object(service, "reconcile", AsyncMock(side_effect=OSError("y"))):
            assert await service.forget_zone("iot") == 0
            assert await service.forget_device(MAC) == 0
            assert await service.move_device_rule(MAC, NEW_MAC) is False


async def test_move_device_rule_re_keys_or_yields_to_the_new_one():
    db = _MemDb()
    old = InternetRule(scope="device", target=MAC, mode="block_all")
    db.rows[service.POLICY_KEY] = _policy(old).model_dump(mode="json")
    with _store(db):
        assert await service.move_device_rule(MAC, NEW_MAC, "admin") is True
        moved = (await service.load_policy()).rule_for("device", NEW_MAC)
        assert moved is not None and moved.rule_id == old.rule_id
        assert (await service.load_policy()).rule_for("device", MAC) is None
        assert await service.move_device_rule(MAC, NEW_MAC) is False

        mine = InternetRule(scope="device", target=MAC, mode="allow_all")
        db.rows[service.POLICY_KEY] = _policy(mine, moved).model_dump(mode="json")
        assert await service.move_device_rule(MAC, NEW_MAC) is False
        policy = await service.load_policy()
    assert [r.key for r in policy.rules] == [("device", NEW_MAC)]
    assert policy.rules[0].mode == "block_all"


async def test_device_zone_change_cuts_when_the_new_rule_restricts():
    service._last_plan = _plan(
        InternetRule(scope="zone", target="iot", mode="block_all")
    )
    where = AsyncMock(return_value="iot")
    with (
        patch.object(service, "reconcile", AsyncMock()),
        patch("api.network.zones.manager.zone_manager.get_device_zone", where),
        patch.object(service, "schedule_flow_cut") as cut,
    ):
        await service.device_zone_changed(MAC, "10.1.30.7")
        cut.assert_called_once_with(["10.1.30.7"])
        cut.reset_mock()
        where.return_value = "trusted"
        await service.device_zone_changed(MAC, "10.1.30.7")
        await service.device_zone_changed(MAC, None)
        cut.assert_not_called()


async def test_zone_manager_follows_create_and_delete():
    from api.network.zones.manager import ZoneManager

    mgr = ZoneManager.__new__(ZoneManager)
    forget_zone = AsyncMock(return_value=1)
    reconcile = AsyncMock()
    forget_target = AsyncMock(return_value=0)
    with (
        patch.object(service, "forget_zone", forget_zone),
        patch.object(service, "reconcile", reconcile),
        patch("api.network.ai_access.service.forget_target", forget_target),
    ):
        task = mgr._schedule_policy_followers(
            "zone-deleted:cams", deleted_zone="cams", username="admin"
        )
        assert task is not None
        await task
        forget_zone.assert_awaited_once_with("cams", "admin")
        forget_target.assert_awaited_once_with("zone", "cams", "admin")
        reconcile.assert_not_awaited()

        assert mgr._schedule_policy_followers("zone-created:cams") is None
        mgr._zone_set_live = True
        task = mgr._schedule_policy_followers("zone-created:cams")
        assert task is not None
        await task
        reconcile.assert_awaited_once_with(force=True)


async def test_zone_manager_follower_survives_failures():
    from api.network.zones.manager import ZoneManager

    mgr = ZoneManager.__new__(ZoneManager)
    with (
        patch.object(service, "forget_zone", AsyncMock(side_effect=OSError("x"))),
        patch(
            "api.network.ai_access.service.forget_target",
            AsyncMock(side_effect=OSError("y")),
        ),
    ):
        task = mgr._schedule_policy_followers("zone-deleted:x", deleted_zone="x")
        assert task is not None
        await task


def _with_future_rule(*rules) -> dict:
    raw = _policy(*rules).model_dump(mode="json")
    future = InternetRule(scope="user", target="kid", mode="block_all")
    raw["rules"].append({**future.model_dump(mode="json"), "mode": "future_mode"})
    return raw


async def test_unknown_rule_leaves_the_others_in_force_and_survives_an_edit(
    nft_backend,
):
    db = _MemDb()
    zone_rule = InternetRule(scope="zone", target="iot", mode="block_all")
    raw = _with_future_rule(zone_rule)
    db.rows[service.POLICY_KEY] = raw
    warn = AsyncMock()
    with (
        _env(db, {"iot": _zone("iot")}) as rec,
        patch.object(service, "warn_unknown_entries", warn),
    ):
        assert await service.reconcile(force=True) is not None
        assert "GADNET_INET_Z_IOT" in rec.scripts[-1]
        assert "reject" in rec.scripts[-1]
        await service.upsert_rule(
            InternetRule(scope="device", target=MAC, mode="block_all"), "admin"
        )
    assert warn.await_args.args[2] == 1
    stored = db.rows[service.POLICY_KEY]["rules"]
    assert [r["mode"] for r in stored] == ["block_all", "block_all", "future_mode"]
    assert stored[0] == raw["rules"][0]
    assert stored[2] == raw["rules"][1]


async def test_rule_keeps_an_unknown_profile_when_another_rule_is_edited():
    db = _MemDb()
    rule = InternetRule(scope="zone", target="iot", mode="allowlist", profiles=[P1])
    raw = _policy(rule).model_dump(mode="json")
    raw["profiles"][0]["name"] = {"from": "a newer version"}
    db.rows[service.POLICY_KEY] = raw
    with patch.object(service, "db", db):
        policy = await service.load_policy()
        assert policy.rules[0].mode == "allowlist" and policy.rules[0].profiles == []
        await service.upsert_rule(
            InternetRule(scope="device", target=MAC, mode="block_all"), "admin"
        )
    stored = db.rows[service.POLICY_KEY]
    assert stored["profiles"] == raw["profiles"]
    assert stored["rules"][0]["profiles"] == [P1]


async def test_replacing_an_unknown_rule_drops_the_old_entry():
    db = _MemDb()
    db.rows[service.POLICY_KEY] = _with_future_rule()
    with patch.object(service, "db", db):
        await service.upsert_rule(
            InternetRule(scope="user", target="kid", mode="block_all"), "admin"
        )
    assert [r["mode"] for r in db.rows[service.POLICY_KEY]["rules"]] == ["block_all"]


async def test_unreadable_policy_keeps_the_chains_and_refuses_edits(nft_backend):
    db = _MemDb()
    db.rows[service.POLICY_KEY] = ["garbage"]
    with (
        _env(db, {"iot": _zone("iot")}) as rec,
        patch.object(service, "warn_unknown_entries", AsyncMock()),
    ):
        assert await service.reconcile(force=True) is None
        assert rec.scripts == []
        with pytest.raises(service.PolicyUnreadableError):
            await service.upsert_rule(
                InternetRule(scope="device", target=MAC, mode="block_all"), "admin"
            )
    assert db.rows[service.POLICY_KEY] == ["garbage"]


async def test_failed_owner_read_does_not_lift_a_persons_block(
    nft_backend, monkeypatch
):
    from api.devices import ownership

    monkeypatch.setattr(service, "_known_macs", {})
    owners = SimpleNamespace(
        get_user_safe=AsyncMock(return_value={"uuid": "u1"}),
        get=AsyncMock(side_effect=RuntimeError("storage")),
    )
    monkeypatch.setattr(ownership, "db", owners)
    db = _MemDb()
    db.rows[service.POLICY_KEY] = _policy(
        InternetRule(scope="user", target="kid", mode="block_all")
    ).model_dump(mode="json")
    with _env(db, {"trusted": _zone("trusted")}) as rec:
        assert await service.reconcile(force=True) is None
        assert rec.scripts == []
        owners.get.side_effect = None
        owners.get.return_value = [MAC]
        assert await service.reconcile(force=True) is not None
        assert MAC in rec.scripts[-1]
        owners.get.side_effect = RuntimeError("storage")
        assert await service.reconcile(force=True) is not None
        assert MAC in rec.scripts[-1]
