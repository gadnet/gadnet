from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_admin_routes_a_helpers import FakeDb, audit_mock, event_types, make_user

from api.admin.routes import dns_filter as df
from api.core.database_keys import DatabaseKeys
from api.core.exceptions import (
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
    ValidationError,
)
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus
from api.network.dns_filter import ListType

ADMIN = make_user("admin1")
SID = "11111111-2222-4333-8444-555555555555"


def obj(**data):
    m = MagicMock()
    for k, v in data.items():
        setattr(m, k, v)
    m.model_dump.return_value = dict(data)
    return m


@pytest.fixture
def env():
    mgr = AsyncMock()
    db = FakeDb(users={"alice": {"username": "alice"}})
    limiter = MagicMock()
    limiter.check_rate_limit = AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))
    audit = audit_mock()
    cache = MagicMock()

    async def _get_or_compute(key, compute_fn, ttl, tags):
        return await compute_fn()

    cache.get_or_compute = _get_or_compute
    with (
        patch.object(df, "dns_filter_manager", mgr),
        patch.object(df, "db", db),
        patch.object(df, "redis_rate_limiter", limiter),
        patch.object(df, "schedule_source_refresh", AsyncMock()) as sched,
        patch.object(df, "unschedule_source_refresh", AsyncMock()) as unsched,
        patch.object(df, "_auto_apply_zone", AsyncMock()) as auto_apply,
        patch("api.infrastructure.logging.audit_logger.audit_logger", audit),
        patch("api.cache.advanced_cache.advanced_cache", cache),
    ):
        yield SimpleNamespace(
            mgr=mgr,
            db=db,
            limiter=limiter,
            audit=audit,
            sched=sched,
            unsched=unsched,
            auto_apply=auto_apply,
        )


async def test_rate_limit_helpers_report_remaining():
    limiter = MagicMock()
    limiter.check_rate_limit = AsyncMock(
        side_effect=[
            (RateLimitStatus.ALLOWED, {}),
            (RateLimitStatus.LIMITED, {"reset_at": 0}),
            (RateLimitStatus.ALLOWED, {}),
            (RateLimitStatus.LIMITED, {}),
        ]
    )
    with patch.object(df, "redis_rate_limiter", limiter):
        assert await df.check_apply_rate_limit("guest") == (True, 0)
        assert await df.check_apply_rate_limit("guest") == (False, 1)
        assert await df.check_bulk_rate_limit("admin1") == (True, 0)
        assert await df.check_bulk_rate_limit("admin1") == (False, 1)
    idents = [c.kwargs["identifier"] for c in limiter.check_rate_limit.call_args_list]
    assert idents[0] == "admin:dns_apply:guest"
    assert idents[2] == "admin:dns_bulk:admin1"


@pytest.fixture
def auto_env():
    mgr = AsyncMock()
    with (
        patch.object(df, "dns_filter_manager", mgr),
        patch(
            "api.infrastructure.system.lbu_debounce.schedule_lbu_commit_debounced"
        ) as lbu,
        patch.object(df, "check_apply_rate_limit", AsyncMock(return_value=(True, 0))),
        patch.object(df, "_schedule_deferred_apply") as deferred,
    ):
        yield SimpleNamespace(mgr=mgr, lbu=lbu, deferred=deferred)


@pytest.mark.parametrize("success", [True, False])
async def test_auto_apply_zone_all_and_single(auto_env, success):
    auto_env.mgr.apply_all_zones.return_value = success
    auto_env.mgr.apply_zone_configuration.return_value = success
    await df._auto_apply_zone(None)
    await df._auto_apply_zone("guest")
    auto_env.mgr.apply_all_zones.assert_awaited_once()
    auto_env.mgr.apply_zone_configuration.assert_awaited_once_with("guest")
    assert auto_env.lbu.call_count == 2


async def test_auto_apply_zone_error_is_swallowed(auto_env):
    auto_env.mgr.apply_zone_configuration.side_effect = RuntimeError("unbound")
    await df._auto_apply_zone("iot")
    auto_env.deferred.assert_not_called()


async def test_auto_apply_zone_rate_limited_defers(auto_env):
    with patch.object(
        df, "check_apply_rate_limit", AsyncMock(return_value=(False, 30))
    ):
        await df._auto_apply_zone("guest")
    auto_env.deferred.assert_called_once_with("guest", 30)
    auto_env.mgr.apply_zone_configuration.assert_not_awaited()


async def test_schedule_deferred_apply_runs_once_and_cleans_up():
    captured = []

    def _spawn(coro, name, registry, module_name):
        captured.append((name, coro))
        task = MagicMock()
        task.done.return_value = False
        return task

    with (
        patch.dict(df._pending_apply_tasks, clear=True),
        patch.object(df, "spawn_bg", _spawn),
        patch.object(df, "_auto_apply_zone", AsyncMock()) as auto_apply,
        patch("asyncio.sleep", AsyncMock()) as sleep,
    ):
        df._schedule_deferred_apply(None, 5)
        df._schedule_deferred_apply(None, 5)
        assert [n for n, _ in captured] == ["dns_filter.deferred_apply:_all_"]
        assert "_all_" in df._pending_apply_tasks
        await captured[0][1]
        sleep.assert_awaited_once_with(6)
        auto_apply.assert_awaited_once_with(None)
        assert "_all_" not in df._pending_apply_tasks


async def test_list_sources_paginates(env):
    env.mgr.list_sources.return_value = [obj(name=f"s{i}") for i in range(5)]
    result = await df.list_sources(page=2, per_page=2, current_user=ADMIN)
    assert result["sources"] == [{"name": "s2"}, {"name": "s3"}]
    assert result["total"] == 5
    assert result["pages"] == 3


async def test_list_sources_error(env):
    env.mgr.list_sources.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.list_sources(page=1, per_page=50, current_user=ADMIN)


async def test_create_source_schedules_refresh(env):
    env.mgr.create_source.return_value = obj(
        source_id=SID, name="ads", refresh_interval_minutes=60
    )
    result = await df.create_source(SimpleNamespace(), current_user=ADMIN)
    assert result["source"]["name"] == "ads"
    env.sched.assert_awaited_once_with(SID, 60)


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (ValueError("private address"), HTTPValidationError),
        (ValidationError("bad"), HTTPValidationError),
        (RuntimeError("x"), HTTPInternalError),
    ],
)
async def test_create_source_errors(env, exc, expected):
    env.mgr.create_source.side_effect = exc
    with pytest.raises(expected):
        await df.create_source(SimpleNamespace(), current_user=ADMIN)


async def test_get_source(env):
    env.mgr.get_source.return_value = obj(name="ads")
    assert (await df.get_source(SID, current_user=ADMIN))["source"] == {"name": "ads"}
    env.mgr.get_source.return_value = None
    with pytest.raises(HTTPNotFoundError):
        await df.get_source(SID, current_user=ADMIN)
    env.mgr.get_source.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.get_source(SID, current_user=ADMIN)


async def test_update_source_enabled_reschedules_and_applies(env):
    env.mgr.update_source.return_value = obj(
        source_id=SID,
        name="ads",
        enabled=True,
        refresh_interval_minutes=30,
        last_refresh=None,
    )
    req = SimpleNamespace(refresh_interval_minutes=30, enabled=True)
    result = await df.update_source(req, source_id=SID, current_user=ADMIN)
    assert result["success"] is True
    env.sched.assert_awaited_once_with(SID, 30, last_refresh=None)
    env.auto_apply.assert_awaited_once_with(None)


async def test_update_source_disabled_unschedules(env):
    env.mgr.update_source.return_value = obj(source_id=SID, name="ads", enabled=False)
    req = SimpleNamespace(refresh_interval_minutes=None, enabled=False)
    await df.update_source(req, source_id=SID, current_user=ADMIN)
    env.unsched.assert_awaited_once_with(SID)


async def test_update_source_errors(env):
    req = SimpleNamespace(refresh_interval_minutes=None, enabled=None)
    env.mgr.update_source.return_value = None
    with pytest.raises(HTTPNotFoundError):
        await df.update_source(req, source_id=SID, current_user=ADMIN)
    env.mgr.update_source.side_effect = ValueError("bad")
    with pytest.raises(HTTPValidationError):
        await df.update_source(req, source_id=SID, current_user=ADMIN)
    env.mgr.update_source.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.update_source(req, source_id=SID, current_user=ADMIN)


async def test_delete_source(env):
    env.mgr.get_source.return_value = obj(name="ads")
    resp = await df.delete_source(source_id=SID, current_user=ADMIN)
    assert resp.status_code == 204
    env.unsched.assert_awaited_once_with(SID)
    env.mgr.delete_source.assert_awaited_once_with(SID)
    env.mgr.get_source.return_value = None
    with pytest.raises(HTTPNotFoundError):
        await df.delete_source(source_id=SID, current_user=ADMIN)
    env.mgr.get_source.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.delete_source(source_id=SID, current_user=ADMIN)


async def test_refresh_source(env):
    env.mgr.get_source.return_value = obj(name="ads")
    env.mgr.refresh_source_and_apply.return_value = SimpleNamespace(
        success=False, message="shrank too much", error_code="shrink"
    )
    result = await df.refresh_source(source_id=SID, force=True, current_user=ADMIN)
    assert result == {
        "success": False,
        "message": "shrank too much",
        "error_code": "shrink",
    }
    env.mgr.refresh_source_and_apply.assert_awaited_once_with(SID, force=True)
    env.mgr.get_source.return_value = None
    with pytest.raises(HTTPNotFoundError):
        await df.refresh_source(source_id=SID, force=False, current_user=ADMIN)
    env.mgr.get_source.side_effect = ValueError("bad")
    with pytest.raises(HTTPValidationError):
        await df.refresh_source(source_id=SID, force=False, current_user=ADMIN)
    env.mgr.get_source.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.refresh_source(source_id=SID, force=False, current_user=ADMIN)


@pytest.mark.parametrize(
    ("zone_id", "expected_kwargs"),
    [
        ("global", {"list_type": None, "global_only": True}),
        ("guest", {"list_type": None, "zone_id": "guest"}),
        (None, {"list_type": None}),
    ],
)
async def test_list_custom_domains_filters(env, zone_id, expected_kwargs):
    env.mgr.list_custom_domains.return_value = [obj(domain="a.com")]
    result = await df.list_custom_domains(
        list_type=None, zone_id=zone_id, page=1, per_page=50, current_user=ADMIN
    )
    assert result["domains"] == [{"domain": "a.com"}]
    env.mgr.list_custom_domains.assert_awaited_once_with(**expected_kwargs)


async def test_list_custom_domains_error(env):
    env.mgr.list_custom_domains.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.list_custom_domains(
            list_type=None, zone_id=None, page=1, per_page=50, current_user=ADMIN
        )


async def test_add_custom_domain_applies_zone(env):
    env.mgr.add_custom_domain.return_value = obj(
        domain="ads.example", list_type=ListType.BLACKLIST
    )
    result = await df.add_custom_domain(
        SimpleNamespace(zone_id="guest"), current_user=ADMIN
    )
    assert result["domain"]["domain"] == "ads.example"
    env.auto_apply.assert_awaited_once_with("guest")
    env.mgr.add_custom_domain.side_effect = ValueError("bad")
    with pytest.raises(HTTPValidationError):
        await df.add_custom_domain(SimpleNamespace(zone_id=None), current_user=ADMIN)
    env.mgr.add_custom_domain.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.add_custom_domain(SimpleNamespace(zone_id=None), current_user=ADMIN)


def _bulk_req():
    return SimpleNamespace(
        domains=["a.com", "b.com"],
        list_type=ListType.BLACKLIST,
        zone_id="iot",
        comment=None,
    )


async def test_add_domains_bulk(env):
    env.mgr.add_custom_domains_bulk.return_value = (2, 1, ["bad..com"])
    result = await df.add_domains_bulk(_bulk_req(), current_user=ADMIN)
    assert result["added"] == 2
    assert result["rejected"] == ["bad..com"]
    env.auto_apply.assert_awaited_once_with("iot")


async def test_add_domains_bulk_nothing_added_skips_apply(env):
    env.mgr.add_custom_domains_bulk.return_value = (0, 2, [])
    await df.add_domains_bulk(_bulk_req(), current_user=ADMIN)
    env.auto_apply.assert_not_awaited()


async def test_add_domains_bulk_errors(env):
    env.mgr.add_custom_domains_bulk.side_effect = ValueError("bad")
    with pytest.raises(HTTPValidationError):
        await df.add_domains_bulk(_bulk_req(), current_user=ADMIN)
    env.mgr.add_custom_domains_bulk.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.add_domains_bulk(_bulk_req(), current_user=ADMIN)
    env.limiter.check_rate_limit.return_value = (RateLimitStatus.LIMITED, {})
    with pytest.raises(HTTPRateLimitError):
        await df.add_domains_bulk(_bulk_req(), current_user=ADMIN)


async def test_delete_custom_domain(env):
    env.mgr.get_custom_domain.return_value = obj(domain="a.com", zone_id="guest")
    resp = await df.delete_custom_domain(domain_id=SID, current_user=ADMIN)
    assert resp.status_code == 204
    env.mgr.delete_custom_domain.assert_awaited_once_with(SID)
    env.auto_apply.assert_awaited_once_with("guest")
    env.mgr.get_custom_domain.return_value = None
    with pytest.raises(HTTPNotFoundError):
        await df.delete_custom_domain(domain_id=SID, current_user=ADMIN)
    env.mgr.get_custom_domain.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.delete_custom_domain(domain_id=SID, current_user=ADMIN)


async def test_list_domain_lists(env):
    env.mgr.list_custom_lists.return_value = [obj(name="kids")]
    result = await df.list_domain_lists(
        list_type=None, page=1, per_page=50, current_user=ADMIN
    )
    assert result["lists"] == [{"name": "kids"}]
    env.mgr.list_custom_lists.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.list_domain_lists(
            list_type=None, page=1, per_page=50, current_user=ADMIN
        )


async def test_create_domain_list_mentions_refused_entries(env):
    env.mgr.create_custom_list.return_value = obj(
        name="kids", domain_count=3, rejected_domains=["x", "y"]
    )
    result = await df.create_domain_list(SimpleNamespace(), current_user=ADMIN)
    assert result["message"] == "List 'kids' created with 3 domains, 2 entries refused"
    env.mgr.create_custom_list.side_effect = ValidationError("dup")
    with pytest.raises(HTTPValidationError):
        await df.create_domain_list(SimpleNamespace(), current_user=ADMIN)
    env.mgr.create_custom_list.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.create_domain_list(SimpleNamespace(), current_user=ADMIN)


async def test_get_domain_list(env):
    env.mgr.get_custom_list.return_value = obj(name="kids")
    assert (await df.get_domain_list(list_id=SID, current_user=ADMIN))["list"] == {
        "name": "kids"
    }
    env.mgr.get_custom_list.return_value = None
    with pytest.raises(HTTPNotFoundError):
        await df.get_domain_list(list_id=SID, current_user=ADMIN)
    env.mgr.get_custom_list.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.get_domain_list(list_id=SID, current_user=ADMIN)


async def test_update_domain_list(env):
    env.mgr.update_custom_list.return_value = obj(name="kids", rejected_domains=["z"])
    result = await df.update_domain_list(
        SimpleNamespace(), list_id=SID, current_user=ADMIN
    )
    assert result["message"] == "List 'kids' updated, 1 entries refused"
    env.auto_apply.assert_awaited_once_with(None)
    env.mgr.update_custom_list.return_value = None
    with pytest.raises(HTTPNotFoundError):
        await df.update_domain_list(SimpleNamespace(), list_id=SID, current_user=ADMIN)
    env.mgr.update_custom_list.side_effect = ValueError("bad")
    with pytest.raises(HTTPValidationError):
        await df.update_domain_list(SimpleNamespace(), list_id=SID, current_user=ADMIN)
    env.mgr.update_custom_list.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.update_domain_list(SimpleNamespace(), list_id=SID, current_user=ADMIN)


async def test_delete_domain_list(env):
    env.mgr.get_custom_list.return_value = obj(name="kids")
    resp = await df.delete_domain_list(list_id=SID, current_user=ADMIN)
    assert resp.status_code == 204
    env.mgr.delete_custom_list.assert_awaited_once_with(SID)
    env.mgr.get_custom_list.return_value = None
    with pytest.raises(HTTPNotFoundError):
        await df.delete_domain_list(list_id=SID, current_user=ADMIN)
    env.mgr.get_custom_list.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.delete_domain_list(list_id=SID, current_user=ADMIN)


async def test_list_and_create_and_delete_assignments(env):
    env.mgr.list_assignments.return_value = [obj(assignment_id="a1")]
    listed = await df.list_assignments(scope=None, current_user=ADMIN)
    assert listed["total"] == 1
    env.mgr.create_assignment.return_value = obj(assignment_id="a2")
    req = SimpleNamespace(
        zone_id="guest",
        device_uuid=None,
        username=None,
        list_id=SID,
        source_id=None,
        scope=SimpleNamespace(value="zone"),
    )
    created = await df.create_assignment(req, current_user=ADMIN)
    assert created["assignment"] == {"assignment_id": "a2"}
    env.mgr.delete_assignment.return_value = True
    resp = await df.delete_assignment(assignment_id=SID, current_user=ADMIN)
    assert resp.status_code == 204
    assert env.auto_apply.await_count == 2


async def test_assignment_errors(env):
    env.mgr.list_assignments.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.list_assignments(scope=None, current_user=ADMIN)
    req = SimpleNamespace(
        zone_id=None,
        device_uuid=None,
        username="alice",
        list_id=None,
        source_id=SID,
        scope=SimpleNamespace(value="user"),
    )
    env.mgr.create_assignment.side_effect = ValidationError("missing list")
    with pytest.raises(HTTPValidationError):
        await df.create_assignment(req, current_user=ADMIN)
    env.mgr.create_assignment.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.create_assignment(req, current_user=ADMIN)
    env.mgr.delete_assignment.return_value = False
    with pytest.raises(HTTPNotFoundError):
        await df.delete_assignment(assignment_id=SID, current_user=ADMIN)
    env.mgr.delete_assignment.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.delete_assignment(assignment_id=SID, current_user=ADMIN)


def _assignments():
    named = obj(assignment_id="a1", list_id="L1", source_id=None)
    source = obj(assignment_id="a2", list_id=None, source_id="S1")
    dangling = obj(assignment_id="a3", list_id="gone", source_id=None)
    return [named, source, dangling]


async def _lists_and_sources(env):
    env.mgr.get_custom_list.side_effect = lambda i: (
        obj(
            name="kids",
            list_type=ListType.BLACKLIST,
            domain_count=4,
            entry_type="domain",
        )
        if i == "L1"
        else None
    )
    env.mgr.get_source.side_effect = lambda i: obj(
        name="oisd",
        list_type=ListType.BLACKLIST,
        domain_count=100,
        origin="catalog",
    )


async def test_enrich_assignments_for_zone_user_role_device(env):
    await _lists_and_sources(env)
    env.mgr.get_custom_list = AsyncMock(side_effect=env.mgr.get_custom_list.side_effect)
    env.mgr.get_source = AsyncMock(side_effect=env.mgr.get_source.side_effect)
    for getter in (
        "get_assignments_for_zone",
        "get_assignments_for_user",
        "get_assignments_for_role",
        "get_assignments_for_device",
    ):
        getattr(env.mgr, getter).return_value = _assignments()
    zone = await df.get_zone_list_assignments(zone_id="guest", current_user=ADMIN)
    by_id = {a["assignment_id"]: a for a in zone["assignments"]}
    assert by_id["a1"]["list_kind"] == "named"
    assert by_id["a1"]["list_name"] == "kids"
    assert by_id["a1"]["entry_type"] == "domain"
    assert by_id["a2"]["list_kind"] == "source"
    assert by_id["a2"]["origin"] == "catalog"
    assert "list_kind" not in by_id["a3"]
    user = await df.get_user_list_assignments(username="alice", current_user=ADMIN)
    assert user["total"] == 3
    role = await df.get_role_list_assignments(slug="child", current_user=ADMIN)
    assert role["role"] == "child"
    device = await df.get_device_list_assignments(device_uuid=SID, current_user=ADMIN)
    assert device["device_uuid"] == SID
    assert event_types(env.audit) == ["dns_device_config_accessed"]


@pytest.mark.parametrize(
    ("getter", "handler", "kwargs"),
    [
        ("get_assignments_for_zone", "get_zone_list_assignments", {"zone_id": "g"}),
        ("get_assignments_for_user", "get_user_list_assignments", {"username": "a"}),
        ("get_assignments_for_role", "get_role_list_assignments", {"slug": "child"}),
        (
            "get_assignments_for_device",
            "get_device_list_assignments",
            {"device_uuid": SID},
        ),
    ],
)
async def test_scoped_assignment_errors(env, getter, handler, kwargs):
    getattr(env.mgr, getter).side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await getattr(df, handler)(current_user=ADMIN, **kwargs)


async def test_zone_config_get_update_apply(env):
    env.mgr.get_or_create_zone_assignment.return_value = obj(zone_id="guest")
    got = await df.get_zone_dns_config(zone_id="guest", current_user=ADMIN)
    assert got["config"] == {"zone_id": "guest"}
    env.mgr.update_zone_assignment.return_value = obj(enabled=True)
    with patch.object(
        df.zone_manager, "get_zone_info", AsyncMock(return_value=object())
    ):
        updated = await df.update_zone_dns_config(
            SimpleNamespace(), zone_id="guest", current_user=ADMIN
        )
    assert updated["zone_id"] == "guest"
    env.mgr.apply_zone_configuration.return_value = True
    applied = await df.apply_zone_dns_config(zone_id="guest", current_user=ADMIN)
    assert applied["success"] is True


async def test_zone_config_errors(env):
    env.mgr.get_or_create_zone_assignment.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.get_zone_dns_config(zone_id="guest", current_user=ADMIN)
    with patch.object(df.zone_manager, "get_zone_info", AsyncMock(return_value=None)):
        with pytest.raises(HTTPNotFoundError):
            await df.update_zone_dns_config(
                SimpleNamespace(), zone_id="nozone", current_user=ADMIN
            )
    env.mgr.update_zone_assignment.side_effect = RuntimeError("x")
    with patch.object(
        df.zone_manager, "get_zone_info", AsyncMock(return_value=object())
    ):
        with pytest.raises(HTTPInternalError):
            await df.update_zone_dns_config(
                SimpleNamespace(), zone_id="guest", current_user=ADMIN
            )
    env.mgr.apply_zone_configuration.return_value = False
    with pytest.raises(HTTPInternalError):
        await df.apply_zone_dns_config(zone_id="guest", current_user=ADMIN)
    env.mgr.apply_zone_configuration.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.apply_zone_dns_config(zone_id="guest", current_user=ADMIN)
    env.limiter.check_rate_limit.return_value = (
        RateLimitStatus.LIMITED,
        {"reset_at": 0},
    )
    with pytest.raises(HTTPRateLimitError) as exc:
        await df.apply_zone_dns_config(zone_id="guest", current_user=ADMIN)
    assert exc.value.headers["Retry-After"] == "1"


async def test_device_overrides_list_get(env):
    env.mgr.list_device_overrides.return_value = [obj(device_uuid=SID)]
    assert (await df.list_device_overrides(current_user=ADMIN))["total"] == 1
    env.mgr.get_device_override.return_value = None
    missing = await df.get_device_override(device_uuid=SID, current_user=ADMIN)
    assert missing["exists"] is False
    env.mgr.get_device_override.return_value = obj(device_uuid=SID)
    present = await df.get_device_override(device_uuid=SID, current_user=ADMIN)
    assert present["exists"] is True
    details = env.audit.log_security_event.call_args.kwargs["details"]
    assert details["override_exists"] is True


async def test_device_overrides_errors(env):
    env.mgr.list_device_overrides.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.list_device_overrides(current_user=ADMIN)
    env.mgr.get_device_override.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.get_device_override(device_uuid=SID, current_user=ADMIN)


async def test_set_device_override_requires_known_device(env):
    with pytest.raises(HTTPNotFoundError):
        await df.set_device_override(
            SimpleNamespace(), device_uuid=SID, current_user=ADMIN
        )
    env.db.store[DatabaseKeys.device_uuid_key(SID)] = {"mac_address": "aa"}
    env.mgr.set_device_override.return_value = obj(device_uuid=SID)
    result = await df.set_device_override(
        SimpleNamespace(), device_uuid=SID, current_user=ADMIN
    )
    assert result["override"] == {"device_uuid": SID}
    env.auto_apply.assert_awaited_once_with(None)
    env.mgr.set_device_override.side_effect = ValueError("bad")
    with pytest.raises(HTTPValidationError):
        await df.set_device_override(
            SimpleNamespace(), device_uuid=SID, current_user=ADMIN
        )
    env.mgr.set_device_override.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.set_device_override(
            SimpleNamespace(), device_uuid=SID, current_user=ADMIN
        )


async def test_block_domain_for_device_appends_then_is_idempotent(env):
    from api.network.dns_filter import BlockDomainRequest

    with pytest.raises(HTTPNotFoundError):
        await df.block_domain_for_device(
            BlockDomainRequest(domain="ads.example.com"),
            device_uuid=SID,
            current_user=ADMIN,
        )
    env.db.store[DatabaseKeys.device_uuid_key(SID)] = {"mac_address": "aa"}
    env.mgr.get_device_override.return_value = obj(custom_blacklist=["old.example"])
    env.mgr.set_device_override.return_value = obj(
        custom_blacklist=["old.example", "ads.example.com"]
    )
    first = await df.block_domain_for_device(
        BlockDomainRequest(domain="ads.example.com"),
        device_uuid=SID,
        current_user=ADMIN,
    )
    assert first["already_blocked"] is False
    update = env.mgr.set_device_override.call_args.args[1]
    assert update.custom_blacklist == ["old.example", "ads.example.com"]
    env.mgr.get_device_override.return_value = obj(custom_blacklist=["ads.example.com"])
    second = await df.block_domain_for_device(
        BlockDomainRequest(domain="ads.example.com"),
        device_uuid=SID,
        current_user=ADMIN,
    )
    assert second["already_blocked"] is True
    assert env.mgr.set_device_override.await_count == 1
    env.mgr.get_device_override.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.block_domain_for_device(
            BlockDomainRequest(domain="ads.example.com"),
            device_uuid=SID,
            current_user=ADMIN,
        )


async def test_delete_device_override(env):
    env.mgr.delete_device_override.return_value = True
    resp = await df.delete_device_override(device_uuid=SID, current_user=ADMIN)
    assert resp.status_code == 204
    env.mgr.delete_device_override.return_value = False
    with pytest.raises(HTTPNotFoundError):
        await df.delete_device_override(device_uuid=SID, current_user=ADMIN)
    env.mgr.delete_device_override.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.delete_device_override(device_uuid=SID, current_user=ADMIN)


async def test_lookup_domain(env):
    env.mgr.lookup_domain.return_value = obj(blocked=True)
    result = await df.lookup_domain(
        domain="ads.example", zone_id="guest", device_uuid=None, current_user=ADMIN
    )
    assert result["result"] == {"blocked": True}
    env.mgr.lookup_domain.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.lookup_domain(
            domain="a.com", zone_id=None, device_uuid=None, current_user=ADMIN
        )
    env.limiter.check_rate_limit.return_value = (RateLimitStatus.LIMITED, {})
    with pytest.raises(HTTPRateLimitError):
        await df.lookup_domain(
            domain="a.com", zone_id=None, device_uuid=None, current_user=ADMIN
        )


async def test_statistics_and_settings(env):
    env.mgr.get_statistics.return_value = obj(total_blocked=7)
    assert (await df.get_statistics(current_user=ADMIN))["statistics"] == {
        "total_blocked": 7
    }
    env.mgr.get_settings.return_value = obj(enabled=True)
    assert (await df.get_settings(current_user=ADMIN))["settings"] == {"enabled": True}
    env.mgr.update_settings.return_value = obj(enabled=False)
    updated = await df.update_settings(SimpleNamespace(), current_user=ADMIN)
    assert updated["settings"] == {"enabled": False}
    for name, handler in (
        ("get_statistics", df.get_statistics),
        ("get_settings", df.get_settings),
    ):
        getattr(env.mgr, name).side_effect = RuntimeError("x")
        with pytest.raises(HTTPInternalError):
            await handler(current_user=ADMIN)
    env.mgr.update_settings.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.update_settings(SimpleNamespace(), current_user=ADMIN)


async def test_content_blocking_catalog_marks_downloaded_lists(env):
    from api.browser import filter_lists

    first = next(i for i in filter_lists.CATALOG if i != filter_lists.RESOURCES_ID)
    index = {first: {"sha256": "ab", "size": "12", "updated_at": "2026-10-01"}}
    with patch.object(filter_lists, "read_index", return_value=index):
        result = await df.get_content_blocking_catalog(current_user=ADMIN)
    rows = {r["id"]: r for r in result["lists"]}
    assert filter_lists.RESOURCES_ID not in rows
    assert rows[first]["downloaded"] is True
    assert rows[first]["size"] == 12
    others = [r for i, r in rows.items() if i != first]
    assert all(r["downloaded"] is False for r in others)


async def test_scheduler_jobs_and_sync(env):
    with (
        patch.object(
            df, "get_scheduled_jobs", AsyncMock(return_value={"j": {"id": "j"}})
        ),
        patch.object(df, "sync_scheduler_jobs", AsyncMock(return_value=4)),
    ):
        assert (await df.get_scheduler_jobs(current_user=ADMIN))["total"] == 1
        assert (await df.sync_scheduler(current_user=ADMIN))["job_count"] == 4
    with (
        patch.object(df, "get_scheduled_jobs", AsyncMock(side_effect=RuntimeError)),
        patch.object(df, "sync_scheduler_jobs", AsyncMock(side_effect=RuntimeError)),
    ):
        with pytest.raises(HTTPInternalError):
            await df.get_scheduler_jobs(current_user=ADMIN)
        with pytest.raises(HTTPInternalError):
            await df.sync_scheduler(current_user=ADMIN)


async def test_apply_all_zones(env):
    env.mgr.apply_all_zones.return_value = True
    assert (await df.apply_all_zones(current_user=ADMIN))["success"] is True
    env.mgr.apply_all_zones.return_value = False
    with pytest.raises(HTTPInternalError):
        await df.apply_all_zones(current_user=ADMIN)
    env.mgr.apply_all_zones.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await df.apply_all_zones(current_user=ADMIN)
    env.limiter.check_rate_limit.return_value = (RateLimitStatus.LIMITED, {})
    with pytest.raises(HTTPRateLimitError):
        await df.apply_all_zones(current_user=ADMIN)


async def test_ech_and_c2_observability(env):
    ech = MagicMock()
    ech.list_recent.return_value = [{"source_ip": "x"}]
    ech.get_stats.return_value = {"seen": 1}
    c2 = MagicMock()
    c2.list_recent.return_value = []
    c2.is_enabled.return_value = True
    c2.get_stats.return_value = {"flagged": 0}
    with (
        patch("api.network.dns_filter.ech_observer.ech_observer", ech),
        patch("api.network.dns_filter.c2_beacon_detector.c2_beacon_detector", c2),
    ):
        e = await df.list_ech_observations(limit=5, current_user=ADMIN)
        c = await df.list_c2_suspects(limit=5, current_user=ADMIN)
    assert e["observations"] == [{"source_ip": "x"}]
    ech.list_recent.assert_called_once_with(5)
    assert c["enabled"] is True
    ech.list_recent.side_effect = RuntimeError("x")
    c2.list_recent.side_effect = RuntimeError("x")
    with (
        patch("api.network.dns_filter.ech_observer.ech_observer", ech),
        patch("api.network.dns_filter.c2_beacon_detector.c2_beacon_detector", c2),
    ):
        with pytest.raises(HTTPInternalError):
            await df.list_ech_observations(limit=5, current_user=ADMIN)
        with pytest.raises(HTTPInternalError):
            await df.list_c2_suspects(limit=5, current_user=ADMIN)


async def test_parse_list_entries_real_parser_and_short_link(env):
    with (
        patch(
            "api.network.dns_filter.social_resolve.is_short_link",
            side_effect=lambda t: "vm.tiktok.com" in t,
        ),
        patch(
            "api.network.dns_filter.social_resolve.expand_short_link",
            AsyncMock(return_value=None),
        ) as expand,
    ):
        result = await df.parse_list_entries(
            df.EntryParseRequest(
                lines=["example.com", "   ", "https://vm.tiktok.com/abc"]
            ),
            current_user=ADMIN,
        )
    entries = result["entries"]
    assert len(entries) == 2
    assert entries[0]["input"] == "example.com"
    assert entries[0]["value"] is not None
    assert entries[1] == {
        "input": "https://vm.tiktok.com/abc",
        "entry_type": None,
        "value": None,
    }
    expand.assert_awaited_once_with("https://vm.tiktok.com/abc")


async def test_resolve_channel_found_and_not(env):
    with patch(
        "api.network.dns_filter.social_resolve.resolve_youtube_channel",
        AsyncMock(side_effect=[None, {"channel_id": "UC1", "handle": "@h"}]),
    ):
        miss = await df.resolve_channel(
            df.ChannelResolveRequest(value="@h"), current_user=ADMIN
        )
        hit = await df.resolve_channel(
            df.ChannelResolveRequest(value="@h"), current_user=ADMIN
        )
    assert miss == {"success": True, "found": False}
    assert hit == {"success": True, "found": True, "channel_id": "UC1", "handle": "@h"}


async def test_creator_lists_get_and_put(env):
    store = MagicMock()
    store.exists = AsyncMock(side_effect=[True, False])
    with (
        patch("api.auth.roles.store.role_store", store),
        patch(
            "api.network.dns_filter.creator_lists.get_creators",
            AsyncMock(return_value={"block": [], "allow": [], "other_lists": []}),
        ),
        patch(
            "api.network.dns_filter.creator_lists.set_creators",
            AsyncMock(
                return_value={
                    "saved": [{"entry_type": "x", "value": "y"}],
                    "rejected": ["z"],
                }
            ),
        ) as setter,
    ):
        got = await df.get_creator_lists("role", target="child", current_user=ADMIN)
        assert got["scope"] == "role"
        with pytest.raises(HTTPNotFoundError):
            await df.get_creator_lists("role", target="nope", current_user=ADMIN)
        with pytest.raises(HTTPNotFoundError):
            await df.get_creator_lists("user", target="ghost", current_user=ADMIN)
        body = df.CreatorListsUpdate(
            mode="block",
            lines=["https://youtube.com/@x"],
            entries=[df.CreatorEntry(entry_type="youtube_video", value="abc")],
        )
        saved = await df.put_creator_lists(
            body, "user", target="alice", current_user=ADMIN
        )
    assert saved["rejected"] == ["z"]
    setter.assert_awaited_once_with(
        "user",
        "alice",
        "block",
        ["https://youtube.com/@x"],
        [("youtube_video", "abc")],
    )
    assert event_types(env.audit) == ["creator_lists_updated"]
