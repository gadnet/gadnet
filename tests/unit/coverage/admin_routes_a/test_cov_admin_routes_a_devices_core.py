from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from _cov_admin_routes_a_helpers import (
    FakeDb,
    audit_mock,
    event_types,
    fake_request,
    make_user,
)

from api.admin.models.requests import (
    DeviceAuthorizationRequest,
    DeviceOwnerRequest,
    DeviceZoneAssignmentRequest,
)
from api.admin.routes import devices
from api.core.database_keys import DatabaseKeys
from api.core.exceptions import (
    HTTPAuthorizationError,
    HTTPConflictError,
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPValidationError,
)
from api.infrastructure.middleware.rate_limiting.types import RateLimitStatus

MAC = "aa:bb:cc:dd:ee:01"


ASSIGNMENT_STAMP = "2026-01-01T00:00:00+00:00"


def _seed_assignment_intent(database, mac, zone, actor, stamp):
    revision = f"unit-revision-{zone}-{stamp}"
    database.store[f"zone_application_current:{mac}"] = revision
    database.store[f"zone_application_pending:{mac}:{revision}"] = {
        "id": revision,
        "mac": mac,
        "zone_id": zone,
        "assigned_by": actor,
        "assigned_at": stamp,
        "assignment_key": f"zone_assignment:{mac.replace(':', '')}_{zone}",
    }


def _seed_zone_claim(env, device_id=MAC, *, assignment=False):
    owner = "unit-operation-owner"
    env.db.store[f"zone_change_inflight:{device_id}"] = {"operation_id": owner}
    if assignment:
        env.db.store[f"zone_assignment:{MAC.replace(':', '')}_iot"] = {
            "device_mac": MAC,
            "zone_id": "iot",
            "assigned_by": "admin1",
            "assigned_at": ASSIGNMENT_STAMP,
        }
    if assignment:
        _seed_assignment_intent(env.db, MAC, "iot", "admin1", ASSIGNMENT_STAMP)
    return owner


class Env(SimpleNamespace):
    pass


@pytest.fixture
def env():
    db = FakeDb(users={"alice": {"username": "alice"}})
    dm = MagicMock()
    for name in (
        "get_all_devices",
        "authorize_device",
        "revoke_device_access",
        "get_device_stats",
        "get_admin_device",
        "get_pending_devices",
    ):
        setattr(dm, name, AsyncMock())
    dm.get_all_devices.return_value = []
    own = MagicMock()
    own.get_device_owner = AsyncMock(return_value=(None, None))
    own.remove_ownership = AsyncMock(return_value=True)
    own.transfer_ownership = AsyncMock(return_value=True)
    own.assign_ownership = AsyncMock(return_value=True)
    own.owners_for = AsyncMock(return_value={})
    own.validate_device_access = AsyncMock(return_value=True)
    zm = MagicMock()
    zm.get_zone_info = AsyncMock(return_value=SimpleNamespace(zone_name="Trusted"))
    zm.get_zone_devices = AsyncMock(return_value=[])
    zm.begin_zone_change = AsyncMock()

    async def persist_begin(**kwargs):
        from datetime import datetime

        result = zm.begin_zone_change.return_value
        if isinstance(result, tuple):
            assignment = result[0]
            stamp = getattr(assignment, "assigned_at", None)
            if isinstance(stamp, datetime):
                compact = assignment.device_mac.replace(":", "")
                db.store[f"zone_assignment:{compact}_{assignment.zone_id}"] = {
                    "device_mac": assignment.device_mac,
                    "zone_id": assignment.zone_id,
                    "assigned_by": assignment.assigned_by,
                    "assigned_at": stamp.isoformat(),
                }
                _seed_assignment_intent(
                    db,
                    assignment.device_mac,
                    assignment.zone_id,
                    assignment.assigned_by,
                    stamp.isoformat(),
                )
        return result

    zm.begin_zone_change.side_effect = persist_begin
    zm.apply_zone_network_effects = AsyncMock()
    zm.assign_device_to_zone = AsyncMock()
    pm = MagicMock()
    pm.get_user_policies = AsyncMock(return_value=[])
    pm.create_device_policy = AsyncMock()
    limiter = MagicMock()
    limiter.check_rate_limit = AsyncMock(return_value=(RateLimitStatus.ALLOWED, {}))
    audit = audit_mock()
    spawned: list = []

    def _spawn(coro, name):
        spawned.append((name, coro))
        return MagicMock()

    notify = AsyncMock()
    with (
        patch.object(devices, "db", db),
        patch.object(devices, "device_manager", dm),
        patch.object(devices, "device_ownership_manager", own),
        patch.object(devices, "zone_manager", zm),
        patch.object(devices, "policy_manager", pm),
        patch.object(devices, "redis_rate_limiter", limiter),
        patch.object(devices, "audit_logger", audit),
        patch.object(devices, "notify_admin_alert", notify),
        patch.object(devices, "_spawn_bg", _spawn),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            AsyncMock(),
        ),
        patch("api.admin.routes.websocket.notify_device_change", AsyncMock()),
        patch("api.auth.roles.store.schedule_dns_reapply") as reapply,
        patch(
            "api.detection.enforcement_gate.note_admin_zone_decision",
            AsyncMock(return_value={"complete": True}),
        ) as ips_note,
        patch("api.network.utilities.get_mac_from_ip", AsyncMock(return_value=None)),
    ):
        yield Env(
            db=db,
            dm=dm,
            own=own,
            zm=zm,
            pm=pm,
            limiter=limiter,
            audit=audit,
            spawned=spawned,
            notify=notify,
            reapply=reapply,
            ips_note=ips_note,
        )
    for _name, coro in spawned:
        coro.close()


ADMIN = make_user("admin1")


async def test_list_devices_admin_filters_paginates_and_adds_owner(env):
    env.dm.get_all_devices.return_value = [
        {"mac_address": "m1", "zone": "trusted", "status": "connected"},
        {"mac_address": "m2", "zone": "trusted", "status": "discovered"},
        {"mac_address": "m3", "zone": "guest", "status": "connected"},
        {"mac_address": "m4", "zone": "trusted", "status": "connected"},
    ]
    env.own.owners_for.return_value = {"m1": "alice"}
    response = MagicMock()
    response.headers = {}
    payload = await devices.list_devices(
        fake_request(),
        response,
        zone="trusted",
        status="connected",
        limit=1,
        offset=0,
        current_user=ADMIN,
    )
    assert payload["total"] == 2
    assert payload["count"] == 1
    assert payload["has_more"] is True
    assert payload["devices"] == [
        {
            "mac_address": "m1",
            "zone": "trusted",
            "status": "connected",
            "owner": "alice",
        }
    ]


async def test_list_devices_owner_lookup_failure_leaves_owner_none(env):
    env.dm.get_all_devices.return_value = [{"mac_address": "m1"}]
    env.own.owners_for.side_effect = RuntimeError("redis down")
    response = MagicMock()
    response.headers = {}
    payload = await devices.list_devices(
        fake_request(),
        response,
        zone=None,
        status=None,
        limit=100,
        offset=0,
        current_user=ADMIN,
    )
    assert payload["devices"] == [{"mac_address": "m1", "owner": None}]


async def test_list_devices_non_admin_sees_policies(env):
    policy = MagicMock()
    policy.model_dump.return_value = {"device_mac": "m9"}
    env.pm.get_user_policies.return_value = [policy, policy]
    response = MagicMock()
    response.headers = {}
    user = make_user("bob", roles=["user"])
    payload = await devices.list_devices(
        fake_request(),
        response,
        zone=None,
        status=None,
        limit=1,
        offset=1,
        current_user=user,
    )
    assert payload["devices"] == [{"device_mac": "m9"}]
    assert payload["total"] == 2
    assert payload["has_more"] is False
    env.pm.get_user_policies.assert_awaited_once_with("bob", user)


async def test_list_devices_returns_304_on_matching_etag(env):
    env.dm.get_all_devices.return_value = [{"mac_address": "m1"}]
    response = MagicMock()
    response.headers = {}
    kwargs = {
        "zone": None,
        "status": None,
        "limit": 100,
        "offset": 0,
        "current_user": ADMIN,
    }
    await devices.list_devices(fake_request(), response, **kwargs)
    etag = response.headers.get("ETag")
    assert etag
    second = await devices.list_devices(
        fake_request(headers={"if-none-match": etag}), MagicMock(), **kwargs
    )
    assert second.status_code == 304


async def test_list_devices_failure_is_500(env):
    env.dm.get_all_devices.side_effect = RuntimeError("boom")
    with pytest.raises(HTTPInternalError):
        await devices.list_devices(
            fake_request(),
            MagicMock(),
            zone=None,
            status=None,
            limit=100,
            offset=0,
            current_user=ADMIN,
        )


async def test_rate_limit_rejection_raises_429(env):
    env.limiter.check_rate_limit.return_value = (
        RateLimitStatus.LIMITED,
        {"reset_at": 0},
    )
    with pytest.raises(HTTPRateLimitError) as exc:
        await devices._enforce_action_rate_limit("block", "admin1")
    assert exc.value.status_code == 429
    assert (
        env.limiter.check_rate_limit.call_args.kwargs["identifier"]
        == "admin:device_block:admin1"
    )


@pytest.mark.parametrize(
    ("previous", "target", "expected_call"),
    [
        ("alice", "alice", None),
        ("alice", None, "remove_ownership"),
        ("alice", "bob", "transfer_ownership"),
        (None, "bob", "assign_ownership"),
    ],
)
async def test_apply_device_owner_picks_the_right_operation(
    env, previous, target, expected_call
):
    env.own.get_device_owner.return_value = (previous, None)
    ok, changed, prev = await devices._apply_device_owner(MAC, target, "admin1")
    assert ok is True
    assert prev == previous
    assert changed is (expected_call is not None)
    for name in ("remove_ownership", "transfer_ownership", "assign_ownership"):
        assert getattr(env.own, name).await_count == (1 if name == expected_call else 0)


async def test_set_zone_change_status_persists_record_with_error(env):
    await devices._set_zone_change_status(
        "dev1",
        MAC,
        "guest",
        "failed",
        error="x",
        claim_owner=_seed_zone_claim(env, "dev1"),
    )
    record = env.db.store["zone_change_status:dev1"]
    assert record["stage"] == "failed"
    assert record["error"] == "x"
    assert env.db.expires["zone_change_status:dev1"] == devices.ZONE_CHANGE_STATUS_TTL


async def test_set_zone_change_status_survives_write_failure(env):
    env.db.set = AsyncMock(side_effect=RuntimeError("down"))
    with patch(
        "api.admin.routes.websocket.notify_device_change",
        AsyncMock(side_effect=RuntimeError("sse")),
    ) as sse:
        await devices._set_zone_change_status(
            "dev1", MAC, "guest", "queued", claim_owner=_seed_zone_claim(env, "dev1")
        )
    sse.assert_not_awaited()


async def test_zone_change_reporter_writes_stage(env):
    reporter = devices._make_zone_change_reporter(
        "dev2", MAC, "iot", claim_owner=_seed_zone_claim(env, "dev2")
    )
    await reporter("reloading_dns")
    assert env.db.store["zone_change_status:dev2"]["stage"] == "reloading_dns"


async def test_require_admin_zone_device_noop_for_other_zone(env):
    await devices._require_admin_zone_device(MAC, "trusted", "admin1")
    env.audit.log_security_event.assert_not_awaited()


async def test_require_admin_zone_device_own_binding_allows(env):
    env.db.store[f"mac_cert_binding:{MAC}"] = {"username": "admin1"}
    await devices._require_admin_zone_device(MAC, "admin", "admin1")
    assert env.audit.log_security_event.call_args.kwargs["details"]["via"] == (
        "own_binding"
    )


async def test_require_admin_zone_device_foreign_binding_denies(env):
    env.db.store[f"mac_cert_binding:{MAC}"] = {"username": "other"}
    with pytest.raises(HTTPAuthorizationError):
        await devices._require_admin_zone_device(MAC, "admin", "admin1")
    assert event_types(env.audit) == ["admin_device_zone_assigned_manual_denied"]


async def test_require_admin_zone_device_owned_device_allows(env):
    env.own.get_device_owner.return_value = ("admin1", None)
    await devices._require_admin_zone_device(MAC, "admin", "admin1")
    assert event_types(env.audit) == ["admin_device_zone_assigned_manual"]


async def test_require_admin_zone_device_empty_admin_zone_allows(env):
    env.own.get_device_owner.return_value = ("someone", None)
    env.zm.get_zone_devices.return_value = []
    await devices._require_admin_zone_device(MAC, "admin", "admin1")
    details = env.audit.log_security_event.call_args.kwargs["details"]
    assert details["via"] == "admin_zone_empty"


async def test_require_admin_zone_device_lookup_error_denies(env):
    env.own.get_device_owner.side_effect = RuntimeError("down")
    with pytest.raises(HTTPAuthorizationError):
        await devices._require_admin_zone_device(MAC, "admin", "admin1")


async def test_refuse_own_admin_device_caller_mac_lookup_error_allows(env):
    with patch(
        "api.network.utilities.get_mac_from_ip",
        AsyncMock(side_effect=RuntimeError("no arp")),
    ):
        await devices._refuse_own_admin_device(fake_request(), MAC, "guest", "a")
    env.audit.log_security_event.assert_not_awaited()


async def test_refuse_own_admin_device_logs_and_raises(env):
    with patch("api.network.utilities.get_mac_from_ip", AsyncMock(return_value=MAC)):
        with pytest.raises(HTTPConflictError):
            await devices._refuse_own_admin_device(fake_request(), MAC, "guest", "a")
    assert event_types(env.audit) == ["admin_self_lockout_prevented"]


async def test_note_admin_zone_decision_propagates_failure(env):
    env.ips_note.side_effect = RuntimeError("gate down")
    with pytest.raises(HTTPInternalError):
        await devices._note_admin_zone_decision(MAC, "trusted", "admin1")
    env.ips_note.assert_awaited_once_with(MAC, "trusted", "admin1")


async def test_resolve_identifier_mac_is_normalised(env):
    key, mac = await devices.resolve_device_identifier(" AA-BB-CC-DD-EE-01 ")
    assert mac == MAC
    assert key == DatabaseKeys.device_key(MAC)


async def test_resolve_identifier_uuid_found(env):
    env.db.store[DatabaseKeys.device_uuid_key("uuid-1")] = {"mac_address": MAC}
    key, mac = await devices.resolve_device_identifier("UUID-1")
    assert mac == MAC
    assert key == DatabaseKeys.device_key(MAC)


async def test_resolve_identifier_uuid_missing(env):
    with pytest.raises(HTTPNotFoundError):
        await devices.resolve_device_identifier("no-such-uuid")


async def test_resolve_identifier_uuid_without_mac(env):
    env.db.store[DatabaseKeys.device_uuid_key("uuid-2")] = {"other": 1}
    with pytest.raises(HTTPNotFoundError):
        await devices.resolve_device_identifier("uuid-2")


async def test_resolve_identifier_uuid_with_bad_mac(env):
    env.db.store[DatabaseKeys.device_uuid_key("uuid-3")] = {"mac_address": "zz"}
    with pytest.raises(HTTPValidationError):
        await devices.resolve_device_identifier("uuid-3")


async def test_authorize_device_queues_background_run(env):
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "laptop"}
    req = DeviceAuthorizationRequest(
        mac_address=MAC, zone="trusted", owner_username="alice"
    )
    result = await devices.authorize_device(req, fake_request(), current_user=ADMIN)
    assert result["status"] == "queued"
    assert result["owner"] == "alice"
    assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "queued"
    assert f"zone_change_inflight:{MAC}" in env.db.store
    assert [name for name, _ in env.spawned] == [f"zone-change:{MAC}"]


async def test_authorize_device_unknown_owner_is_404(env):
    req = DeviceAuthorizationRequest(
        mac_address=MAC, zone="trusted", owner_username="ghost"
    )
    with pytest.raises(HTTPNotFoundError):
        await devices.authorize_device(req, fake_request(), current_user=ADMIN)


async def test_authorize_device_coalesces_inflight(env):
    env.db.store[f"zone_change_inflight:{MAC}"] = {
        "operation_id": "existing",
        "zone_id": "guest",
    }
    env.db.store[f"zone_change_status:{MAC}"] = {
        "operation_id": "existing",
        "stage": "applying_firewall",
    }
    req = DeviceAuthorizationRequest(mac_address=MAC, zone="guest")
    result = await devices.authorize_device(req, fake_request(), current_user=ADMIN)
    assert result["status"] == "in_progress"
    assert result["stage"] == "applying_firewall"
    assert env.spawned == []


async def test_authorize_device_failure_releases_inflight(env):
    def _boom(coro, name):
        coro.close()
        raise RuntimeError("loop gone")

    req = DeviceAuthorizationRequest(mac_address=MAC, zone="guest")
    with patch.object(devices, "_spawn_bg", _boom):
        with pytest.raises(HTTPInternalError):
            await devices.authorize_device(req, fake_request(), current_user=ADMIN)
    assert f"zone_change_inflight:{MAC}" not in env.db.store


async def test_run_device_authorization_happy_path(env):
    env.dm.authorize_device.return_value = (True, "ok")
    env.own.get_device_owner.return_value = (None, None)
    env.zm.begin_zone_change.return_value = (MagicMock(), ["isolation"])
    env.db.store[f"zone_change_inflight:{MAC}"] = {}
    with patch.object(
        devices, "_apply_browser_only_owner_default", AsyncMock()
    ) as browser_default:
        await devices._run_device_authorization(
            device_id=MAC,
            mac=MAC,
            zone="trusted",
            username="admin1",
            duration_hours=8,
            certificate_serial=None,
            device_uuid=None,
            device_name="laptop",
            claim_owner=_seed_zone_claim(env),
        )
    env.own.assign_ownership.assert_awaited_once_with(MAC, "admin1", "admin1")
    browser_default.assert_awaited_once_with(MAC, "admin1")
    env.reapply.assert_called_once_with(f"device-owner:{MAC}")
    assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "done"
    assert f"zone_change_inflight:{MAC}" not in env.db.store
    assert "device_authorized" in event_types(env.audit)
    env.zm.apply_zone_network_effects.assert_awaited_once()
    assert env.zm.apply_zone_network_effects.call_args.kwargs["old_zone_ids"] == [
        "isolation"
    ]
    env.notify.assert_awaited_once()


async def test_run_device_authorization_reports_failure(env):
    env.dm.authorize_device.return_value = (False, "firewall said no")
    await devices._run_device_authorization(
        device_id=MAC,
        mac=MAC,
        zone="trusted",
        username="admin1",
        duration_hours=8,
        certificate_serial=None,
        device_uuid=None,
        device_name="laptop",
        claim_owner=_seed_zone_claim(env),
    )
    record = env.db.store[f"zone_change_status:{MAC}"]
    assert record["stage"] == "failed"
    assert record["error"] == "firewall said no"


async def test_run_device_authorization_explicit_owner_and_sync_failure(env):
    env.dm.authorize_device.return_value = (True, "ok")
    env.own.get_device_owner.return_value = ("bob", None)
    env.zm.begin_zone_change.side_effect = RuntimeError("zone sync failed")
    with patch.object(devices, "_apply_browser_only_owner_default", AsyncMock()):
        await devices._run_device_authorization(
            device_id=MAC,
            mac=MAC,
            zone="guest",
            username="admin1",
            duration_hours=8,
            certificate_serial=None,
            device_uuid=None,
            device_name="laptop",
            owner="alice",
            claim_owner=_seed_zone_claim(env),
        )
    env.own.transfer_ownership.assert_awaited_once_with(MAC, "alice", "admin1")
    assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "failed"
    assert env.db.store[f"zone_change_status:{MAC}"]["error"] == "zone sync failed"
    env.notify.assert_not_awaited()


async def test_run_device_authorization_unexpected_error_marks_failed(env):
    env.dm.authorize_device.side_effect = RuntimeError("explode")
    await devices._run_device_authorization(
        device_id=MAC,
        mac=MAC,
        zone="guest",
        username="admin1",
        duration_hours=8,
        certificate_serial=None,
        device_uuid=None,
        device_name="laptop",
        claim_owner=_seed_zone_claim(env),
    )
    record = env.db.store[f"zone_change_status:{MAC}"]
    assert record["stage"] == "failed"
    assert record["error"] == "explode"


async def test_run_zone_assignment_effects_done_and_failed(env):
    await devices._run_zone_assignment_effects(
        MAC,
        MAC,
        "n",
        "iot",
        "admin1",
        None,
        claim_owner=_seed_zone_claim(env, assignment=True),
        expected_assigned_at=ASSIGNMENT_STAMP,
    )
    assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "done"
    env.zm.apply_zone_network_effects.side_effect = RuntimeError("dnsmasq")
    await devices._run_zone_assignment_effects(
        MAC,
        MAC,
        "n",
        "iot",
        "admin1",
        None,
        claim_owner=_seed_zone_claim(env, assignment=True),
        expected_assigned_at=ASSIGNMENT_STAMP,
    )
    assert env.db.store[f"zone_change_status:{MAC}"]["error"] == "dnsmasq"


async def test_revoke_device_access_logs_on_success(env):
    env.dm.revoke_device_access.return_value = (True, "revoked")
    result = await devices.revoke_device_access(mac_address=MAC, current_user=ADMIN)
    assert result == {"success": True, "message": "revoked", "device_mac": MAC}
    assert any(k.startswith("device_revoke_log:") for k in env.db.store)
    assert event_types(env.audit) == ["device_revoked"]


async def test_revoke_device_access_failure_no_log(env):
    env.dm.revoke_device_access.return_value = (False, "not found")
    result = await devices.revoke_device_access(mac_address=MAC, current_user=ADMIN)
    assert result["success"] is False
    assert env.db.store == {}


async def test_revoke_device_access_exception_is_500(env):
    env.dm.revoke_device_access.side_effect = RuntimeError("x")
    with pytest.raises(HTTPInternalError):
        await devices.revoke_device_access(mac_address=MAC, current_user=ADMIN)


async def test_device_stats_prefers_panel_then_falls_back(env):
    with patch(
        "api.admin.pwa.get_device_stats_panel", AsyncMock(return_value={"total": 3})
    ):
        assert await devices.get_device_statistics(current_user=ADMIN) == {"total": 3}
    stats = MagicMock()
    stats.model_dump.return_value = {"total": 7}
    env.dm.get_device_stats.return_value = stats
    with patch("api.admin.pwa.get_device_stats_panel", AsyncMock(return_value=None)):
        assert await devices.get_device_statistics(current_user=ADMIN) == {"total": 7}
    with patch(
        "api.admin.pwa.get_device_stats_panel", AsyncMock(side_effect=RuntimeError)
    ):
        with pytest.raises(HTTPInternalError):
            await devices.get_device_statistics(current_user=ADMIN)


async def test_merge_proposals_list_accept_dismiss(env):
    with (
        patch(
            "api.devices.merge_proposals.list_proposals",
            AsyncMock(return_value=[{"new_mac": MAC}]),
        ),
        patch(
            "api.devices.merge_proposals.accept",
            AsyncMock(return_value={"moved": True}),
        ) as accept,
        patch("api.devices.merge_proposals.dismiss", AsyncMock()) as dismiss,
    ):
        assert await devices.list_device_merge_proposals() == {
            "proposals": [{"new_mac": MAC}]
        }
        result = await devices.accept_device_merge_proposal(
            "AA-BB-CC-DD-EE-01", current_user=ADMIN
        )
        assert result == {"success": True, "moved": True}
        accept.assert_awaited_once_with(MAC, "admin1")
        env.dm.invalidate_devices_cache.assert_called_once()
        assert await devices.dismiss_device_merge_proposal(MAC, current_user=ADMIN) == {
            "success": True
        }
        dismiss.assert_awaited_once_with(MAC, "admin1")


async def test_merge_proposal_errors(env):
    with pytest.raises(HTTPValidationError):
        await devices.accept_device_merge_proposal("not-a-mac", current_user=ADMIN)
    with (
        patch(
            "api.devices.merge_proposals.accept",
            AsyncMock(side_effect=LookupError("gone")),
        ),
        patch(
            "api.devices.merge_proposals.dismiss",
            AsyncMock(side_effect=LookupError("gone")),
        ),
    ):
        with pytest.raises(HTTPNotFoundError):
            await devices.accept_device_merge_proposal(MAC, current_user=ADMIN)
        with pytest.raises(HTTPNotFoundError):
            await devices.dismiss_device_merge_proposal(MAC, current_user=ADMIN)


async def test_update_device_name_stores_sanitised_name(env):
    result = await devices.update_device_name(
        device_id=MAC, name="Kid's tablet", current_user=ADMIN
    )
    stored = env.db.store[DatabaseKeys.device_key(MAC)]
    assert result["data"]["name"] == stored["name"]
    assert "'" not in stored["name"]
    assert stored["name_updated_by"] == "admin1"
    env.dm.invalidate_devices_cache.assert_called_once()


async def test_update_device_name_rejects_empty_after_sanitising(env):
    with pytest.raises(HTTPValidationError):
        await devices.update_device_name(device_id=MAC, name="<>", current_user=ADMIN)


async def test_update_device_name_store_failure_is_500(env):
    env.db.update_fields_atomic = AsyncMock(side_effect=RuntimeError("down"))
    with pytest.raises(HTTPInternalError):
        await devices.update_device_name(device_id=MAC, name="ok", current_user=ADMIN)


async def test_set_device_owner_unchanged(env):
    env.own.get_device_owner.return_value = ("alice", None)
    result = await devices.set_device_owner(
        device_id=MAC, body=DeviceOwnerRequest(username="alice"), current_user=ADMIN
    )
    assert result["message"] == "Device owner unchanged"
    env.reapply.assert_not_called()


async def test_set_device_owner_unknown_user(env):
    with pytest.raises(HTTPNotFoundError):
        await devices.set_device_owner(
            device_id=MAC, body=DeviceOwnerRequest(username="ghost"), current_user=ADMIN
        )


async def test_set_device_owner_assigns_and_reapplies(env):
    with patch.object(
        devices,
        "_apply_browser_only_owner_default",
        AsyncMock(side_effect=RuntimeError("ignored")),
    ):
        result = await devices.set_device_owner(
            device_id=MAC, body=DeviceOwnerRequest(username="alice"), current_user=ADMIN
        )
    assert result["owner"] == "alice"
    assert result["previous_owner"] is None
    env.own.assign_ownership.assert_awaited_once_with(MAC, "alice", "admin1")
    env.reapply.assert_called_once_with(f"device-owner:{MAC}")


async def test_set_device_owner_clear(env):
    env.own.get_device_owner.return_value = ("alice", None)
    result = await devices.set_device_owner(
        device_id=MAC, body=DeviceOwnerRequest(username=None), current_user=ADMIN
    )
    assert result["owner"] is None
    assert result["message"] == "Device no longer assigned to anyone"


async def test_set_device_owner_store_failure_is_500(env):
    env.own.assign_ownership.return_value = False
    with pytest.raises(HTTPInternalError):
        await devices.set_device_owner(
            device_id=MAC, body=DeviceOwnerRequest(username="alice"), current_user=ADMIN
        )


async def test_browser_only_owner_default_flags_matching_assignment(env):
    assignment = SimpleNamespace(device_mac=MAC.upper(), browser_only=False)
    other = SimpleNamespace(device_mac="11:22:33:44:55:66", browser_only=False)
    svc = MagicMock()
    svc.get_zone_devices = AsyncMock(return_value=[other, assignment])
    svc.save_zone_device = AsyncMock()
    zm = MagicMock()
    zm.device_service = svc
    zm.zones = {"trusted": object()}
    mgr = MagicMock()
    mgr.reapply = AsyncMock()
    with (
        patch(
            "api.network.browser.mode_manager.default_for_owner",
            AsyncMock(return_value=True),
        ),
        patch(
            "api.network.browser.mode_manager.get_browser_only_manager",
            return_value=mgr,
        ),
        patch("api.network.zones.manager.zone_manager", zm),
    ):
        await devices._apply_browser_only_owner_default(MAC, "alice")
    assert assignment.browser_only is True
    assert other.browser_only is False
    svc.save_zone_device.assert_awaited_once_with("trusted", assignment)
    mgr.reapply.assert_awaited_once()


async def test_browser_only_owner_default_skips_when_role_does_not_ask(env):
    svc = MagicMock()
    svc.get_zone_devices = AsyncMock()
    zm = MagicMock()
    zm.device_service = svc
    with (
        patch(
            "api.network.browser.mode_manager.default_for_owner",
            AsyncMock(return_value=False),
        ),
        patch("api.network.zones.manager.zone_manager", zm),
    ):
        await devices._apply_browser_only_owner_default(MAC, "alice")
    svc.get_zone_devices.assert_not_awaited()


async def test_browser_only_owner_default_already_flagged(env):
    assignment = SimpleNamespace(device_mac=MAC, browser_only=True)
    svc = MagicMock()
    svc.get_zone_devices = AsyncMock(return_value=[assignment])
    svc.save_zone_device = AsyncMock()
    zm = MagicMock()
    zm.device_service = svc
    zm.zones = {"child": object()}
    with (
        patch(
            "api.network.browser.mode_manager.default_for_owner",
            AsyncMock(return_value=True),
        ),
        patch("api.network.zones.manager.zone_manager", zm),
    ):
        await devices._apply_browser_only_owner_default(MAC, "alice")
    svc.save_zone_device.assert_not_awaited()


@pytest.fixture
def tag_store():
    store = MagicMock()
    store.get_device_tags = AsyncMock(
        return_value=[{"value": "camera"}, {"value": "printer"}]
    )
    with patch.object(devices, "get_config_store", return_value=store):
        yield store


async def test_tags_add_get_remove_round_trip(env, tag_store):
    added = await devices.add_tag_to_device(MAC, tag="camera", current_user=ADMIN)
    assert added["data"]["tags"] == ["camera"]
    got = await devices.get_device_tags_for_device(MAC, current_user=ADMIN)
    assert got == {"device_mac": MAC, "tags": ["camera"]}
    removed = await devices.remove_tag_from_device(MAC, "camera", current_user=ADMIN)
    assert removed["data"]["tags"] == []
    assert event_types(env.audit) == ["device_tag_added", "device_tag_removed"]


async def test_add_tag_not_in_predefined_list(env, tag_store):
    with pytest.raises(HTTPValidationError):
        await devices.add_tag_to_device(MAC, tag="nope", current_user=ADMIN)


async def test_add_duplicate_tag_is_conflict(env, tag_store):
    await devices.add_tag_to_device(MAC, tag="camera", current_user=ADMIN)
    with pytest.raises(HTTPConflictError):
        await devices.add_tag_to_device(MAC, tag="camera", current_user=ADMIN)


async def test_add_tag_config_store_failure_is_500(env, tag_store):
    tag_store.get_device_tags.side_effect = RuntimeError("store")
    with pytest.raises(HTTPInternalError):
        await devices.add_tag_to_device(MAC, tag="camera", current_user=ADMIN)


async def test_remove_missing_tag_is_404(env):
    with pytest.raises(HTTPNotFoundError):
        await devices.remove_tag_from_device(MAC, "camera", current_user=ADMIN)


async def test_remove_tag_lock_failure_is_500(env):
    with patch.object(
        devices,
        "_atomic_remove_tag",
        AsyncMock(return_value=(False, [], "lock timeout")),
    ):
        with pytest.raises(HTTPInternalError):
            await devices.remove_tag_from_device(MAC, "camera", current_user=ADMIN)


async def test_get_tags_non_admin_owner_check(env):
    user = make_user("bob", roles=["user"])
    env.db.store[DatabaseKeys.device_key(MAC)] = {"tags": ["printer"]}
    got = await devices.get_device_tags_for_device(MAC, current_user=user)
    assert got["tags"] == ["printer"]
    env.own.validate_device_access.side_effect = PermissionError("not yours")
    with pytest.raises(HTTPAuthorizationError):
        await devices.get_device_tags_for_device(MAC, current_user=user)


async def test_get_tags_storage_error_is_500(env):
    env.db.get = AsyncMock(side_effect=RuntimeError("down"))
    with pytest.raises(HTTPInternalError):
        await devices.get_device_tags_for_device(MAC, current_user=ADMIN)


def _zone_req(zone="iot"):
    return DeviceZoneAssignmentRequest(device_mac=MAC, device_name="cam", zone_id=zone)


async def test_assign_zone_full_fast_phase(env):
    from datetime import UTC, datetime

    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    env.db.store[DatabaseKeys.device_session_key(MAC)] = {"zone": "trusted"}
    env.zm.begin_zone_change.return_value = (
        SimpleNamespace(
            device_mac=MAC,
            device_name="cam",
            zone_id="isolation",
            assigned_by="admin1",
            assigned_at=datetime(2026, 1, 1, tzinfo=UTC),
        ),
        ["trusted"],
    )
    env.pm.create_device_policy.side_effect = RuntimeError("policy failure")
    result = await devices.assign_device_to_zone(
        MAC, _zone_req("isolation"), fake_request(), current_user=ADMIN
    )
    assert result["status"] == "queued"
    assert "warning" in result
    assert env.db.store[DatabaseKeys.device_info_key(MAC)]["zone"] == "isolation"
    assert env.db.store[DatabaseKeys.device_session_key(MAC)]["zone"] == "isolation"
    assert [name for name, _ in env.spawned] == [f"zone-change:{MAC}"]
    env.notify.assert_not_awaited()


async def test_assign_zone_unknown_zone_404(env):
    env.zm.get_zone_info.return_value = None
    with pytest.raises(HTTPNotFoundError):
        await devices.assign_device_to_zone(
            MAC, _zone_req(), fake_request(), current_user=ADMIN
        )


async def test_assign_zone_invalid_zone_format(env):
    with patch("api.devices.manager.DeviceUtils.validate_zone", return_value=False):
        with pytest.raises(HTTPValidationError):
            await devices.assign_device_to_zone(
                MAC, _zone_req(), fake_request(), current_user=ADMIN
            )


async def test_assign_zone_undiscovered_device_404(env):
    with pytest.raises(HTTPNotFoundError):
        await devices.assign_device_to_zone(
            MAC, _zone_req(), fake_request(), current_user=ADMIN
        )


async def test_assign_zone_coalesces_inflight(env):
    env.db.store[DatabaseKeys.device_key(MAC)] = {"name": "cam"}
    env.db.store[f"zone_change_inflight:{MAC}"] = {
        "operation_id": "existing",
        "zone_id": "iot",
    }
    env.db.store[f"zone_change_status:{MAC}"] = {
        "operation_id": "existing",
        "zone_id": "iot",
        "stage": "queued",
    }
    result = await devices.assign_device_to_zone(
        MAC, _zone_req(), fake_request(), current_user=ADMIN
    )
    assert result["status"] == "in_progress"
    assert result["stage"] == "queued"


async def test_assign_zone_conflicting_inflight_is_not_reported_as_success(env):
    env.db.store[DatabaseKeys.device_key(MAC)] = {"name": "printer"}
    env.db.store[f"zone_change_inflight:{MAC}"] = {
        "operation_id": "existing",
        "zone_id": "guest",
    }
    env.db.store[f"zone_change_status:{MAC}"] = {
        "operation_id": "existing",
        "zone_id": "guest",
        "stage": "queued",
    }
    with pytest.raises(HTTPConflictError):
        await devices.assign_device_to_zone(
            MAC, _zone_req(), fake_request(), current_user=ADMIN
        )
    env.zm.begin_zone_change.assert_not_awaited()


async def test_zone_failure_survives_expired_progress_notification(env):
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {
        "zone_application": {
            "state": "failed",
            "desired_zone": "iot",
            "error": "DHCP failed",
        }
    }
    result = await devices.get_zone_change_status(MAC, current_user=ADMIN)
    assert result["stage"] == "failed"
    assert result["error"] == "DHCP failed"


async def test_recovered_configuration_overrides_older_failure_notification(env):
    env.db.store[f"zone_change_status:{MAC}"] = {
        "stage": "failed",
        "zone_id": "iot",
        "updated_at": "2026-11-13T10:00:00+00:00",
    }
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {
        "zone_application": {
            "state": "configured",
            "desired_zone": "iot",
            "updated_at": "2026-11-13T10:01:00+00:00",
        }
    }
    result = await devices.get_zone_change_status(MAC, current_user=ADMIN)
    assert result["stage"] == "done"


async def test_assign_zone_begin_failure_releases_inflight(env):
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    env.zm.begin_zone_change.side_effect = RuntimeError("redis")
    with pytest.raises(HTTPInternalError):
        await devices.assign_device_to_zone(
            MAC, _zone_req(), fake_request(), current_user=ADMIN
        )
    assert f"zone_change_inflight:{MAC}" not in env.db.store


async def test_zone_change_status_idle_and_recorded(env, monkeypatch):
    idle = await devices.get_zone_change_status(MAC.upper(), current_user=ADMIN)
    assert idle["stage"] == "idle"
    assert idle["device_id"] == MAC
    env.db.store[f"zone_change_status:{MAC}"] = {
        "mac": MAC,
        "zone_id": "iot",
        "stage": "done",
        "updated_at": "t",
    }
    rec = await devices.get_zone_change_status(MAC, current_user=ADMIN)
    assert rec["stage"] == "done"
    assert rec["zone_id"] == "iot"
    unknown = await devices.get_zone_change_status("Unknown-Id", current_user=ADMIN)
    assert unknown["device_id"] == "unknown-id"
    monkeypatch.setattr(
        devices,
        "resolve_device_identifier",
        AsyncMock(return_value=("legacy-id", None)),
    )
    addressless = await devices.get_zone_change_status("Legacy-Id", current_user=ADMIN)
    assert addressless["device_id"] == "legacy-id"
    assert addressless["mac"] is None
    assert addressless["stage"] == "idle"


@pytest.mark.parametrize(
    "result",
    [{}, None, {"error": "lock unavailable"}, {"complete": False}, {"complete": "yes"}],
)
async def test_authorization_stops_before_mutation_when_ips_cleanup_unconfirmed(
    env, result
):
    env.ips_note.return_value = result
    await devices._run_device_authorization(
        MAC,
        MAC,
        "trusted",
        "admin1",
        8,
        None,
        None,
        "laptop",
        claim_owner=_seed_zone_claim(env),
    )
    env.dm.authorize_device.assert_not_awaited()
    env.zm.begin_zone_change.assert_not_awaited()
    env.notify.assert_not_awaited()
    assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "failed"


async def test_zone_effects_stop_when_ips_cleanup_unconfirmed(env):
    env.ips_note.return_value = {"remove_drop_rule": "unconfirmed"}
    await devices._run_zone_assignment_effects(
        MAC,
        MAC,
        "n",
        "iot",
        "admin1",
        None,
        claim_owner=_seed_zone_claim(env, assignment=True),
        expected_assigned_at=ASSIGNMENT_STAMP,
    )
    env.zm.apply_zone_network_effects.assert_not_awaited()
    assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "failed"


async def test_assign_zone_cleanup_failure_preserves_canonical_state(env):
    original = {"hostname": "cam", "zone": "isolation"}
    key = DatabaseKeys.device_info_key(MAC)
    env.db.store[key] = original.copy()
    env.ips_note.return_value = {"remove_drop_rule": "unconfirmed"}
    with pytest.raises(HTTPInternalError):
        await devices.assign_device_to_zone(
            MAC, _zone_req(), fake_request(), current_user=ADMIN
        )
    env.zm.begin_zone_change.assert_not_awaited()
    env.pm.create_device_policy.assert_not_awaited()
    assert env.db.store[key] == original
    assert f"zone_change_inflight:{MAC}" not in env.db.store
    assert not env.spawned
    env.notify.assert_not_awaited()


@pytest.mark.parametrize("phase", ["begin_zone_change", "apply_zone_network_effects"])
async def test_authorization_sync_failure_never_reports_approval(env, phase):
    env.dm.authorize_device.return_value = (True, "ok")
    env.own.get_device_owner.return_value = ("alice", None)
    env.zm.begin_zone_change.return_value = (MagicMock(), ["isolation"])
    getattr(env.zm, phase).side_effect = RuntimeError("zone apply failed")
    env.db.store[f"zone_change_inflight:{MAC}"] = {}
    with patch.object(devices, "_apply_browser_only_owner_default", AsyncMock()):
        await devices._run_device_authorization(
            MAC,
            MAC,
            "trusted",
            "admin1",
            8,
            None,
            None,
            "laptop",
            claim_owner=_seed_zone_claim(env),
        )
    assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "failed"
    assert env.db.store[f"zone_change_status:{MAC}"]["error"] == "zone apply failed"
    assert f"zone_change_inflight:{MAC}" not in env.db.store
    assert "device_authorized" not in event_types(env.audit)
    assert not any(key.startswith("device_auth_log:") for key in env.db.store)
    env.notify.assert_not_awaited()


async def test_authorization_partial_sync_failure_invalidates_device_cache(env):
    env.dm.authorize_device.return_value = (True, "ok")
    env.zm.begin_zone_change.return_value = (MagicMock(), ["isolation"])
    env.zm.apply_zone_network_effects.side_effect = RuntimeError(
        "network retry pending"
    )
    with patch.object(
        devices, "_apply_authorization_owner", AsyncMock(return_value=("alice", True))
    ):
        await devices._run_device_authorization(
            MAC,
            MAC,
            "trusted",
            "admin1",
            8,
            None,
            None,
            "laptop",
            claim_owner=_seed_zone_claim(env),
        )
    env.dm.invalidate_devices_cache.assert_called_once()
    assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "failed"


@pytest.mark.parametrize("phase", ["authorization", "network_effects"])
async def test_authorization_holds_ips_lock_until_zone_application_finishes(
    env, monkeypatch, phase
):
    from api.detection import enforcement_gate as gate

    entered = asyncio.Event()
    finish = asyncio.Event()
    waiting = asyncio.Event()
    original_lock = gate.security_lock
    sweep = None

    @asynccontextmanager
    async def observed_lock(key):
        if asyncio.current_task() is sweep:
            waiting.set()
        async with original_lock(key):
            yield

    async def authorize(**kwargs):
        if phase == "authorization":
            entered.set()
            await finish.wait()
        return True, "ok"

    async def apply_network(**kwargs):
        if phase == "network_effects":
            entered.set()
            await finish.wait()

    async def nested_cleanup(*args):
        async with gate.admin_zone_mutation_guard():
            return {"complete": True}

    env.ips_note.side_effect = nested_cleanup
    env.dm.authorize_device.side_effect = authorize
    env.zm.apply_zone_network_effects.side_effect = apply_network
    env.zm.begin_zone_change.return_value = (MagicMock(), ["isolation"])
    monkeypatch.setattr(gate, "security_lock", observed_lock)
    reconcile = AsyncMock(
        return_value={"expired": 0, "orphans_released": 0, "failures": 0}
    )
    monkeypatch.setattr(gate, "_reconcile_ips_enforcement_locked", reconcile)
    with patch.object(
        devices, "_apply_authorization_owner", AsyncMock(return_value=("alice", True))
    ):
        task = asyncio.create_task(
            devices._run_device_authorization(
                MAC,
                MAC,
                "trusted",
                "admin1",
                8,
                None,
                None,
                "laptop",
                claim_owner=_seed_zone_claim(env),
            )
        )
        try:
            await asyncio.wait_for(entered.wait(), 2)
            sweep = asyncio.create_task(gate.reconcile_ips_enforcement())
            await asyncio.wait_for(waiting.wait(), 2)
            reconcile.assert_not_awaited()
            finish.set()
            await asyncio.wait_for(asyncio.gather(task, sweep), 2)
        finally:
            finish.set()
            await asyncio.gather(
                task, *([sweep] if sweep else []), return_exceptions=True
            )
    reconcile.assert_awaited_once()
    assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "done"


@pytest.mark.parametrize("error", [PermissionError("denied"), TimeoutError("busy")])
async def test_authorization_denies_all_mutations_when_ips_lock_unavailable(
    env, monkeypatch, error
):
    from api.detection import enforcement_gate as gate

    @asynccontextmanager
    async def unavailable(key):
        raise error
        yield

    monkeypatch.setattr(gate, "security_lock", unavailable)
    await devices._run_device_authorization(
        MAC,
        MAC,
        "trusted",
        "admin1",
        8,
        None,
        None,
        "laptop",
        claim_owner=_seed_zone_claim(env),
    )
    env.ips_note.assert_not_awaited()
    env.dm.authorize_device.assert_not_awaited()
    env.zm.begin_zone_change.assert_not_awaited()
    env.notify.assert_not_awaited()
    assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "failed"


@pytest.mark.parametrize("status_unavailable", [False, True])
async def test_cancelling_authorization_releases_ips_lock_and_reports_failure(
    env, monkeypatch, status_unavailable
):
    from api.detection import enforcement_gate as gate

    original_status = devices._set_zone_change_status

    async def write_status(*args, **kwargs):
        if status_unavailable and args[3] == "failed":
            raise OSError("status storage unavailable")
        await original_status(*args, **kwargs)

    monkeypatch.setattr(devices, "_set_zone_change_status", write_status)
    entered = asyncio.Event()

    async def authorize(**kwargs):
        entered.set()
        await asyncio.Event().wait()

    env.dm.authorize_device.side_effect = authorize
    reconcile = AsyncMock(
        return_value={"expired": 0, "orphans_released": 0, "failures": 0}
    )
    monkeypatch.setattr(gate, "_reconcile_ips_enforcement_locked", reconcile)
    task = asyncio.create_task(
        devices._run_device_authorization(
            MAC,
            MAC,
            "trusted",
            "admin1",
            8,
            None,
            None,
            "laptop",
            claim_owner=_seed_zone_claim(env),
        )
    )
    try:
        await asyncio.wait_for(entered.wait(), 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.wait_for(gate.reconcile_ips_enforcement(), 2)
        reconcile.assert_awaited_once()
        if not status_unavailable:
            assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "failed"
        env.notify.assert_not_awaited()
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize("phase", ["request", "background"])
async def test_zone_assignment_phases_hold_shared_ips_lock(env, monkeypatch, phase):
    from datetime import UTC, datetime

    from api.detection import enforcement_gate as gate

    entered, finish, waiting = asyncio.Event(), asyncio.Event(), asyncio.Event()
    original_lock = gate.security_lock
    sweep = None
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    assignment = SimpleNamespace(
        device_mac=MAC,
        device_name="cam",
        zone_id="iot",
        assigned_by="admin1",
        assigned_at=datetime.now(UTC),
    )

    @asynccontextmanager
    async def observed_lock(key):
        if asyncio.current_task() is sweep:
            waiting.set()
        async with original_lock(key):
            yield

    async def begin(**kwargs):
        if phase == "request":
            entered.set()
            await finish.wait()
        return assignment, ["isolation"]

    async def apply(**kwargs):
        if phase == "background":
            entered.set()
            await finish.wait()

    env.zm.begin_zone_change.side_effect = begin
    env.zm.apply_zone_network_effects.side_effect = apply
    monkeypatch.setattr(gate, "security_lock", observed_lock)
    reconcile = AsyncMock(
        return_value={"expired": 0, "orphans_released": 0, "failures": 0}
    )
    monkeypatch.setattr(gate, "_reconcile_ips_enforcement_locked", reconcile)
    operation = (
        devices.assign_device_to_zone(
            MAC, _zone_req(), fake_request(), current_user=ADMIN
        )
        if phase == "request"
        else devices._run_zone_assignment_effects(
            MAC,
            MAC,
            "cam",
            "iot",
            "admin1",
            ["isolation"],
            claim_owner=_seed_zone_claim(env, assignment=True),
            expected_assigned_at=ASSIGNMENT_STAMP,
        )
    )
    task = asyncio.create_task(operation)
    try:
        await asyncio.wait_for(entered.wait(), 2)
        sweep = asyncio.create_task(gate.reconcile_ips_enforcement())
        await asyncio.wait_for(waiting.wait(), 2)
        reconcile.assert_not_awaited()
        finish.set()
        await asyncio.wait_for(asyncio.gather(task, sweep), 2)
    finally:
        finish.set()
        await asyncio.gather(task, *([sweep] if sweep else []), return_exceptions=True)
    reconcile.assert_awaited_once()


@pytest.mark.parametrize("phase", ["request", "background"])
@pytest.mark.parametrize("error", [PermissionError("denied"), TimeoutError("busy")])
async def test_zone_assignment_lock_denial_prevents_mutations(
    env, monkeypatch, phase, error
):
    from api.detection import enforcement_gate as gate

    @asynccontextmanager
    async def unavailable(key):
        raise error
        yield

    monkeypatch.setattr(gate, "security_lock", unavailable)
    info_key = DatabaseKeys.device_info_key(MAC)
    env.db.store[info_key] = {"hostname": "cam", "zone": "isolation"}
    if phase == "request":
        with pytest.raises(HTTPInternalError):
            await devices.assign_device_to_zone(
                MAC, _zone_req(), fake_request(), current_user=ADMIN
            )
    else:
        await devices._run_zone_assignment_effects(
            MAC,
            MAC,
            "cam",
            "iot",
            "admin1",
            ["isolation"],
            claim_owner=_seed_zone_claim(env, assignment=True),
            expected_assigned_at=ASSIGNMENT_STAMP,
        )
        assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "failed"
    env.ips_note.assert_not_awaited()
    env.zm.begin_zone_change.assert_not_awaited()
    env.zm.apply_zone_network_effects.assert_not_awaited()
    env.pm.create_device_policy.assert_not_awaited()
    env.notify.assert_not_awaited()
    assert env.db.store[info_key]["zone"] == "isolation"
    assert f"zone_change_inflight:{MAC}" not in env.db.store
    assert not env.spawned


@pytest.mark.parametrize("phase", ["request", "background"])
async def test_cancelling_zone_assignment_releases_claim_and_ips_lock(
    env, monkeypatch, phase
):
    from api.detection import enforcement_gate as gate

    entered = asyncio.Event()
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}

    async def pause(**kwargs):
        entered.set()
        await asyncio.Event().wait()

    if phase == "request":
        env.zm.begin_zone_change.side_effect = pause
        operation = devices.assign_device_to_zone(
            MAC, _zone_req(), fake_request(), current_user=ADMIN
        )
    else:
        env.db.store[f"zone_change_inflight:{MAC}"] = {}
        env.zm.apply_zone_network_effects.side_effect = pause
        operation = devices._run_zone_assignment_effects(
            MAC,
            MAC,
            "cam",
            "iot",
            "admin1",
            ["isolation"],
            claim_owner=_seed_zone_claim(env, assignment=True),
            expected_assigned_at=ASSIGNMENT_STAMP,
        )
    reconcile = AsyncMock(
        return_value={"expired": 0, "orphans_released": 0, "failures": 0}
    )
    monkeypatch.setattr(gate, "_reconcile_ips_enforcement_locked", reconcile)
    task = asyncio.create_task(operation)
    try:
        await asyncio.wait_for(entered.wait(), 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.wait_for(gate.reconcile_ips_enforcement(), 2)
        reconcile.assert_awaited_once()
        assert f"zone_change_inflight:{MAC}" not in env.db.store
        assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "failed"
        env.notify.assert_not_awaited()
        assert not env.spawned
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def test_completion_push_cancellation_keeps_done_and_releases_lock(
    env, monkeypatch
):
    from datetime import UTC, datetime

    from api.detection import enforcement_gate as gate

    entered = asyncio.Event()
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    env.zm.begin_zone_change.return_value = (
        SimpleNamespace(
            device_mac=MAC,
            device_name="cam",
            zone_id="iot",
            assigned_by="admin1",
            assigned_at=datetime.now(UTC),
        ),
        ["isolation"],
    )

    async def notify(*args, **kwargs):
        entered.set()
        await asyncio.Event().wait()

    env.notify.side_effect = notify
    reconcile = AsyncMock(
        return_value={"expired": 0, "orphans_released": 0, "failures": 0}
    )
    monkeypatch.setattr(gate, "_reconcile_ips_enforcement_locked", reconcile)
    await devices.assign_device_to_zone(
        MAC, _zone_req(), fake_request(), current_user=ADMIN
    )
    task = asyncio.create_task(env.spawned[0][1])
    try:
        await asyncio.wait_for(entered.wait(), 2)
        assert len(env.spawned) == 1
        await asyncio.wait_for(gate.reconcile_ips_enforcement(), 2)
        reconcile.assert_awaited_once()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "done"
        assert f"zone_change_inflight:{MAC}" not in env.db.store
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize(
    "change", ["removed", "revision", "actor", "zone", "mac", "inactive"]
)
async def test_queued_zone_assignment_rejects_superseded_assignment(env, change):
    from datetime import UTC, datetime

    stamp = datetime.now(UTC)
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    env.zm.begin_zone_change.return_value = (
        SimpleNamespace(
            device_mac=MAC,
            device_name="cam",
            zone_id="iot",
            assigned_by="admin1",
            assigned_at=stamp,
        ),
        ["isolation"],
    )
    await devices.assign_device_to_zone(
        MAC, _zone_req(), fake_request(), current_user=ADMIN
    )
    key = f"zone_assignment:{MAC.replace(':', '')}_iot"
    canonical: dict[str, object] = {
        "device_mac": MAC,
        "zone_id": "iot",
        "assigned_by": "admin1",
        "assigned_at": stamp.isoformat(),
    }
    if change == "revision":
        canonical["assigned_at"] = "2099-01-01T00:00:00+00:00"
    elif change == "actor":
        canonical["assigned_by"] = "ips_enforcer"
    elif change == "zone":
        canonical["zone_id"] = "isolation"
    elif change == "mac":
        canonical["device_mac"] = "aa:bb:cc:dd:ee:99"
    elif change == "inactive":
        canonical["is_active"] = False
    if change != "removed":
        env.db.store[key] = canonical
    else:
        env.db.store.pop(key, None)
    env.ips_note.reset_mock()
    await env.spawned[0][1]
    env.ips_note.assert_not_awaited()
    env.zm.apply_zone_network_effects.assert_not_awaited()


@pytest.mark.parametrize("kind", ["assignment", "authorization"])
async def test_queued_old_job_preserves_successor_claim_and_status(env, kind):
    from datetime import UTC, datetime

    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    env.zm.begin_zone_change.return_value = (
        SimpleNamespace(
            device_mac=MAC,
            device_name="cam",
            zone_id="iot",
            assigned_by="admin1",
            assigned_at=datetime.now(UTC),
        ),
        ["isolation"],
    )
    if kind == "assignment":
        await devices.assign_device_to_zone(
            MAC, _zone_req(), fake_request(), current_user=ADMIN
        )
    else:
        await devices.authorize_device(
            DeviceAuthorizationRequest(mac_address=MAC, zone="iot"),
            fake_request(),
            current_user=ADMIN,
        )
    successor = {"operation_id": "successor"}
    status = {"stage": "queued", "zone_id": "iot", "successor": True}
    env.db.store[f"zone_change_inflight:{MAC}"] = successor.copy()
    env.db.store[f"zone_change_status:{MAC}"] = status.copy()
    env.ips_note.reset_mock()
    with patch("api.admin.routes.websocket.notify_device_change", AsyncMock()) as push:
        await env.spawned[0][1]
    push.assert_not_awaited()
    env.ips_note.assert_not_awaited()
    env.dm.authorize_device.assert_not_awaited()
    env.zm.apply_zone_network_effects.assert_not_awaited()
    assert env.db.store[f"zone_change_inflight:{MAC}"] == successor
    assert env.db.store[f"zone_change_status:{MAC}"] == status


async def test_old_cleanup_cannot_delete_claim_replaced_at_atomic_boundary(env):
    from api.network.zones import operation_ownership as ownership

    owner = _seed_zone_claim(env)
    original = env.db.execute_lua
    successor = {"operation_id": "successor-at-cleanup"}

    async def execute(script, keys, args):
        env.db.store[keys[0]] = successor.copy()
        return await original(script, keys, args)

    env.db.execute_lua = execute
    assert not await ownership.owned_action(env.db, MAC, owner)
    assert env.db.store[f"zone_change_inflight:{MAC}"] == successor


@pytest.mark.parametrize("result", [None, False, "1", True, 2])
async def test_unconfirmed_atomic_cleanup_never_falls_back_to_delete(env, result):
    from api.network.zones import operation_ownership as ownership

    owner = _seed_zone_claim(env)
    env.db.execute_lua = AsyncMock(return_value=result)
    original = env.db.store[f"zone_change_inflight:{MAC}"].copy()
    assert not await ownership.owned_action(env.db, MAC, owner)
    assert env.db.store[f"zone_change_inflight:{MAC}"] == original


async def test_current_assignment_accepts_database_datetime_value(env):
    from datetime import datetime

    from api.network.zones import operation_ownership as ownership

    _seed_zone_claim(env, assignment=True)
    key = f"zone_assignment:{MAC.replace(':', '')}_iot"
    env.db.store[key]["assigned_at"] = datetime.fromisoformat(ASSIGNMENT_STAMP)
    await ownership.require_assignment(env.db, MAC, "iot", "admin1", ASSIGNMENT_STAMP)


@pytest.mark.parametrize("kind", ["assignment", "authorization"])
async def test_claim_lost_before_handoff_does_not_publish_job(env, monkeypatch, kind):
    from datetime import UTC, datetime

    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    env.zm.begin_zone_change.return_value = (
        SimpleNamespace(
            device_mac=MAC,
            device_name="cam",
            zone_id="iot",
            assigned_by="admin1",
            assigned_at=datetime.now(UTC),
        ),
        ["isolation"],
    )
    original = devices._set_zone_change_status
    successor = {"operation_id": "successor-before-handoff"}
    status = {"stage": "queued", "successor": True}

    async def replace_claim(*args, **kwargs):
        await original(*args, **kwargs)
        if args[3] == "queued":
            env.db.store[f"zone_change_inflight:{MAC}"] = successor.copy()
            env.db.store[f"zone_change_status:{MAC}"] = status.copy()

    monkeypatch.setattr(devices, "_set_zone_change_status", replace_claim)
    with pytest.raises(HTTPInternalError):
        if kind == "assignment":
            await devices.assign_device_to_zone(
                MAC, _zone_req(), fake_request(), current_user=ADMIN
            )
        else:
            await devices.authorize_device(
                DeviceAuthorizationRequest(mac_address=MAC, zone="iot"),
                fake_request(),
                current_user=ADMIN,
            )
    assert not env.spawned
    assert env.db.store[f"zone_change_inflight:{MAC}"] == successor
    assert env.db.store[f"zone_change_status:{MAC}"] == status


async def test_cancelling_authorize_request_before_handoff_releases_own_claim(
    env, monkeypatch
):
    original = devices._set_zone_change_status
    entered = asyncio.Event()

    async def pause(*args, **kwargs):
        await original(*args, **kwargs)
        if args[3] == "queued":
            entered.set()
            await asyncio.Event().wait()

    monkeypatch.setattr(devices, "_set_zone_change_status", pause)
    task = asyncio.create_task(
        devices.authorize_device(
            DeviceAuthorizationRequest(mac_address=MAC, zone="iot"),
            fake_request(),
            current_user=ADMIN,
        )
    )
    try:
        await asyncio.wait_for(entered.wait(), 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not env.spawned
        assert f"zone_change_inflight:{MAC}" not in env.db.store
        assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "failed"
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def test_newer_zone_intent_fences_job_even_if_old_assignment_row_survives(env):
    from datetime import UTC, datetime

    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    stamp = datetime.now(UTC)
    env.zm.begin_zone_change.return_value = (
        SimpleNamespace(
            device_mac=MAC,
            device_name="cam",
            zone_id="iot",
            assigned_by="admin1",
            assigned_at=stamp,
        ),
        ["isolation"],
    )
    await devices.assign_device_to_zone(
        MAC, _zone_req(), fake_request(), current_user=ADMIN
    )
    env.db.store[f"zone_application_current:{MAC}"] = "newer-ips-intent"
    env.db.store[f"zone_application_pending:{MAC}:newer-ips-intent"] = {
        "id": "newer-ips-intent",
        "mac": MAC,
        "zone_id": "isolation",
        "assigned_by": "ips_enforcer",
        "assigned_at": "2099-01-01T00:00:00+00:00",
    }
    env.ips_note.reset_mock()
    await env.spawned[0][1]
    env.ips_note.assert_not_awaited()
    env.zm.apply_zone_network_effects.assert_not_awaited()


@pytest.mark.parametrize("kind", ["assignment", "authorization"])
@pytest.mark.parametrize("result", [False, None, "claimed"])
async def test_unconfirmed_claim_without_existing_operation_is_not_success(
    env, kind, result
):
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    env.db.set_nx = AsyncMock(return_value=result)
    with pytest.raises(HTTPInternalError):
        if kind == "assignment":
            await devices.assign_device_to_zone(
                MAC, _zone_req(), fake_request(), current_user=ADMIN
            )
        else:
            await devices.authorize_device(
                DeviceAuthorizationRequest(mac_address=MAC, zone="iot"),
                fake_request(),
                current_user=ADMIN,
            )
    assert not env.spawned
    env.ips_note.assert_not_awaited()
    env.zm.begin_zone_change.assert_not_awaited()
    env.notify.assert_not_awaited()


@pytest.mark.parametrize("kind", ["assignment", "authorization"])
async def test_coalescing_uses_current_claim_target_instead_of_old_status(env, kind):
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    claim = {"operation_id": "current-operation", "zone_id": "guest"}
    env.db.store[f"zone_change_inflight:{MAC}"] = claim.copy()
    env.db.store[f"zone_change_status:{MAC}"] = {
        "operation_id": "old-operation",
        "zone_id": "iot",
        "stage": "done",
    }
    with pytest.raises(HTTPConflictError):
        if kind == "assignment":
            await devices.assign_device_to_zone(
                MAC, _zone_req(), fake_request(), current_user=ADMIN
            )
        else:
            await devices.authorize_device(
                DeviceAuthorizationRequest(mac_address=MAC, zone="iot"),
                fake_request(),
                current_user=ADMIN,
            )
    assert env.db.store[f"zone_change_inflight:{MAC}"] == claim
    assert not env.spawned


@pytest.mark.parametrize("kind", ["assignment", "authorization"])
async def test_coalescing_does_not_report_successor_with_old_done_stage(env, kind):
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    env.db.store[f"zone_change_inflight:{MAC}"] = {
        "operation_id": "current-operation",
        "zone_id": "iot",
    }
    env.db.store[f"zone_change_status:{MAC}"] = {
        "operation_id": "old-operation",
        "zone_id": "guest",
        "stage": "done",
    }
    if kind == "assignment":
        result = await devices.assign_device_to_zone(
            MAC, _zone_req(), fake_request(), current_user=ADMIN
        )
    else:
        result = await devices.authorize_device(
            DeviceAuthorizationRequest(mac_address=MAC, zone="iot"),
            fake_request(),
            current_user=ADMIN,
        )
    assert result["status"] == "in_progress"
    assert result["stage"] == "queued"
    assert not env.spawned


@pytest.mark.parametrize("stage", [None, False, {}, ""])
async def test_coalescing_ignores_malformed_stage_for_confirmed_operation(env, stage):
    env.db.store[f"zone_change_inflight:{MAC}"] = {
        "operation_id": "owner",
        "zone_id": "iot",
    }
    env.db.store[f"zone_change_status:{MAC}"] = {
        "operation_id": "owner",
        "stage": stage,
    }
    result = await devices.authorize_device(
        DeviceAuthorizationRequest(mac_address=MAC, zone="iot"),
        fake_request(),
        current_user=ADMIN,
    )
    assert result["stage"] == "queued"


@pytest.mark.parametrize(
    "raw",
    [
        None,
        ["null", "null"],
        ["not-json", "{}"],
        ["{}", "{}"],
        ["true", "{}"],
        ['{"operation_id":1}', "{}"],
    ],
)
async def test_coalescing_fails_when_redis_snapshot_cannot_confirm_owner(env, raw):
    env.db.set_nx = AsyncMock(return_value=False)
    env.db.execute_lua = AsyncMock(return_value=raw)
    with pytest.raises(HTTPInternalError):
        await devices.authorize_device(
            DeviceAuthorizationRequest(mac_address=MAC, zone="iot"),
            fake_request(),
            current_user=ADMIN,
        )
    assert not env.spawned
    env.ips_note.assert_not_awaited()


async def test_zone_status_owner_stays_internal_to_database(env):
    owner = _seed_zone_claim(env)
    with patch("api.admin.routes.websocket.notify_device_change", AsyncMock()) as push:
        await devices._set_zone_change_status(
            MAC, MAC, "iot", "queued", claim_owner=owner
        )
    assert env.db.store[f"zone_change_status:{MAC}"]["operation_id"] == owner
    assert "operation_id" not in push.await_args.args[2]
    public = await devices.get_zone_change_status(MAC, current_user=ADMIN)
    assert "operation_id" not in public


@pytest.mark.parametrize("matching_status", [True, False])
@pytest.mark.parametrize("old_zone", ["iot", "guest"])
async def test_status_poll_keeps_current_operation_over_later_old_outcome(
    env, matching_status, old_zone
):
    env.db.store[f"zone_change_inflight:{MAC}"] = {
        "operation_id": "current-operation",
        "zone_id": "iot",
    }
    env.db.store[f"zone_change_status:{MAC}"] = {
        "operation_id": "current-operation" if matching_status else "old-operation",
        "zone_id": "iot" if matching_status else "guest",
        "stage": "reloading_dns" if matching_status else "done",
        "updated_at": "2026-11-16T10:00:00+00:00",
    }
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {
        "zone_application": {
            "state": "configured",
            "desired_zone": old_zone,
            "updated_at": "2026-11-16T10:01:00+00:00",
        }
    }
    result = await devices.get_zone_change_status(MAC, current_user=ADMIN)
    assert result["stage"] == ("reloading_dns" if matching_status else "queued")
    assert result["zone_id"] == "iot"
    assert not result.get("application")
    assert "operation_id" not in result


@pytest.mark.parametrize("stage", [None, False, {}, ""])
async def test_status_poll_defaults_malformed_owned_stage_to_queued(env, stage):
    owner = _seed_zone_claim(env)
    env.db.store[f"zone_change_status:{MAC}"] = {
        "operation_id": owner,
        "stage": stage,
    }
    result = await devices.get_zone_change_status(MAC, current_user=ADMIN)
    assert result["stage"] == "queued"


@pytest.mark.parametrize("zone", ["iot", "isolation"])
async def test_zone_move_push_waits_for_network_completion(env, zone):
    from datetime import UTC, datetime

    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    env.zm.begin_zone_change.return_value = (
        SimpleNamespace(
            device_mac=MAC,
            device_name="cam",
            zone_id=zone,
            assigned_by="admin1",
            assigned_at=datetime.now(UTC),
        ),
        ["trusted"],
    )
    result = await devices.assign_device_to_zone(
        MAC, _zone_req(zone), fake_request(), current_user=ADMIN
    )
    assert result["status"] == "queued"
    env.notify.assert_not_awaited()

    async def effects(**kwargs):
        env.notify.assert_not_awaited()

    env.zm.apply_zone_network_effects.side_effect = effects
    await env.spawned[0][1]
    env.notify.assert_awaited_once()
    assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "done"
    assert f"zone_change_inflight:{MAC}" not in env.db.store


async def test_failed_zone_move_never_sends_success_push(env):
    from datetime import UTC, datetime

    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    env.zm.begin_zone_change.return_value = (
        SimpleNamespace(
            device_mac=MAC,
            device_name="cam",
            zone_id="iot",
            assigned_by="admin1",
            assigned_at=datetime.now(UTC),
        ),
        ["trusted"],
    )
    env.zm.apply_zone_network_effects.side_effect = RuntimeError("DHCP failed")
    await devices.assign_device_to_zone(
        MAC, _zone_req(), fake_request(), current_user=ADMIN
    )
    await env.spawned[0][1]
    env.notify.assert_not_awaited()
    assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "failed"


async def test_superseded_zone_move_never_sends_success_push(env):
    from datetime import UTC, datetime

    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"hostname": "cam"}
    env.zm.begin_zone_change.return_value = (
        SimpleNamespace(
            device_mac=MAC,
            device_name="cam",
            zone_id="iot",
            assigned_by="admin1",
            assigned_at=datetime.now(UTC),
        ),
        ["trusted"],
    )
    await devices.assign_device_to_zone(
        MAC, _zone_req(), fake_request(), current_user=ADMIN
    )

    async def effects(**kwargs):
        env.db.store[f"zone_change_inflight:{MAC}"] = {"operation_id": "successor"}
        env.db.store[f"zone_change_status:{MAC}"] = {
            "stage": "queued",
            "operation_id": "successor",
        }

    env.zm.apply_zone_network_effects.side_effect = effects
    await env.spawned[0][1]
    env.notify.assert_not_awaited()
    assert env.db.store[f"zone_change_status:{MAC}"]["stage"] == "queued"


@pytest.mark.parametrize(
    "state,stage",
    [("configured", "done"), ("failed", "failed"), ("pending", "pending")],
)
@pytest.mark.parametrize("old_revision", [None, "old-revision"])
async def test_expired_claim_status_uses_assignment_generation(
    env, state, stage, old_revision
):
    _seed_assignment_intent(env.db, MAC, "iot", "admin1", ASSIGNMENT_STAMP)
    revision = env.db.store[f"zone_application_current:{MAC}"]
    assignment_key = f"zone_assignment:{MAC.replace(':', '')}_iot"
    env.db.store[assignment_key] = {
        "device_mac": MAC,
        "zone_id": "iot",
        "assigned_by": "admin1",
        "assigned_at": ASSIGNMENT_STAMP,
        "is_active": True,
    }
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {
        "zone_application": {
            "operation_id": revision,
            "assignment_key": assignment_key,
            "assigned_by": "admin1",
            "assigned_at": ASSIGNMENT_STAMP,
            "desired_zone": "iot",
            "state": state,
            "updated_at": "2026-11-16T10:00:00+00:00",
        }
    }
    record = {
        "stage": "done",
        "zone_id": "guest",
        "updated_at": "2026-11-16T11:00:00+00:00",
    }
    if old_revision:
        record["assignment_revision"] = old_revision
    env.db.store[f"zone_change_status:{MAC}"] = record
    result = await devices.get_zone_change_status(MAC, current_user=ADMIN)
    assert result["stage"] == stage
    assert result["zone_id"] == "iot"


@pytest.mark.parametrize(
    "change", ["missing", "inactive", "actor", "stamp", "key", "revision", "expired"]
)
async def test_unconfirmed_versioned_outcome_does_not_report_done(env, change):
    revision = "current"
    key = f"zone_assignment:{MAC.replace(':', '')}_iot"
    canonical = {
        "device_mac": MAC,
        "zone_id": "iot",
        "assigned_by": "admin1",
        "assigned_at": ASSIGNMENT_STAMP,
    }
    env.db.store[key] = canonical
    env.db.store[f"zone_application_current:{MAC}"] = revision
    outcome = {
        "operation_id": revision,
        "assignment_key": key,
        "assigned_by": "admin1",
        "assigned_at": ASSIGNMENT_STAMP,
        "desired_zone": "iot",
        "state": "configured",
    }
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {"zone_application": outcome}
    if change == "missing":
        del env.db.store[key]
    elif change == "inactive":
        canonical["is_active"] = False
    elif change == "expired":
        canonical["expires_at"] = "2000-01-01T00:00:00+00:00"
    elif change == "actor":
        canonical["assigned_by"] = "other-admin"
    elif change == "stamp":
        canonical["assigned_at"] = "different"
    elif change == "key":
        outcome["assignment_key"] = "unrelated:key"
    else:
        env.db.store[f"zone_application_current:{MAC}"] = "unknown-successor"
    result = await devices.get_zone_change_status(MAC, current_user=ADMIN)
    assert result["stage"] == "pending"
    assert result.get("application") is None


@pytest.mark.parametrize("stage", ["queued", "failed"])
async def test_confirmed_progress_generation_overrides_unversioned_outcome(env, stage):
    _seed_assignment_intent(env.db, MAC, "iot", "admin1", ASSIGNMENT_STAMP)
    revision = env.db.store[f"zone_application_current:{MAC}"]
    env.db.store[f"zone_assignment:{MAC.replace(':', '')}_iot"] = {
        "device_mac": MAC,
        "zone_id": "iot",
        "assigned_by": "admin1",
        "assigned_at": ASSIGNMENT_STAMP,
    }
    env.db.store[f"zone_change_status:{MAC}"] = {
        "assignment_revision": revision,
        "zone_id": "iot",
        "stage": stage,
    }
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {
        "zone_application": {
            "state": "configured",
            "desired_zone": "guest",
            "updated_at": "future",
        }
    }
    result = await devices.get_zone_change_status(MAC, current_user=ADMIN)
    assert result["stage"] == stage
    assert result["zone_id"] == "iot"
    assert result.get("application") is None


async def test_legacy_success_without_known_generation_stays_pending(env):
    env.db.store[f"zone_application_current:{MAC}"] = "unknown-revision"
    env.db.store[f"zone_change_status:{MAC}"] = {"stage": "done", "zone_id": "iot"}
    result = await devices.get_zone_change_status(MAC, current_user=ADMIN)
    assert result["stage"] == "pending"


async def test_status_revision_is_persisted_but_not_sent_over_sse(env):
    owner = _seed_zone_claim(env)
    env.db.store[f"zone_application_current:{MAC}"] = "revision"
    with patch("api.admin.routes.websocket.notify_device_change", AsyncMock()) as push:
        await devices._set_zone_change_status(
            MAC, MAC, "iot", "queued", claim_owner=owner
        )
    assert (
        env.db.store[f"zone_change_status:{MAC}"]["assignment_revision"] == "revision"
    )
    assert "assignment_revision" not in push.await_args.args[2]


async def test_same_generation_progress_failure_remains_visible(env):
    revision = "current"
    key = f"zone_assignment:{MAC.replace(':', '')}_iot"
    env.db.store[f"zone_application_current:{MAC}"] = revision
    env.db.store[key] = {
        "device_mac": MAC,
        "zone_id": "iot",
        "assigned_by": "admin1",
        "assigned_at": ASSIGNMENT_STAMP,
    }
    env.db.store[DatabaseKeys.device_info_key(MAC)] = {
        "zone_application": {
            "operation_id": revision,
            "assignment_key": key,
            "assigned_by": "admin1",
            "assigned_at": ASSIGNMENT_STAMP,
            "desired_zone": "iot",
            "state": "configured",
            "updated_at": "2026-11-16T10:00:00+00:00",
        }
    }
    env.db.store[f"zone_change_status:{MAC}"] = {
        "assignment_revision": revision,
        "zone_id": "iot",
        "stage": "failed",
        "error": "policy failed",
        "updated_at": "2026-11-16T10:01:00+00:00",
    }
    result = await devices.get_zone_change_status(MAC, current_user=ADMIN)
    assert result["stage"] == "failed"
    assert result["error"] == "policy failed"
