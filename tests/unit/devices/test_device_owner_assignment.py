from __future__ import annotations

import fnmatch
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.admin.models.requests import DeviceOwnerRequest
from api.admin.routes import devices as routes
from api.core.exceptions import HTTPInternalError, HTTPNotFoundError, StorageError
from api.devices import ownership as ownership_mod
from api.devices.ownership import DeviceOwnershipManager

MAC = "aa:bb:cc:dd:ee:01"
OTHER = "aa:bb:cc:dd:ee:02"
ADMIN = SimpleNamespace(username="parent", roles=["user", "admin"])
USERS = {
    "kid": {"uuid": "u-kid"},
    "teen": {"uuid": "u-teen"},
    "parent": {"uuid": "u-p"},
}


class _FakeDB:
    def __init__(self):
        self.store: dict[str, object] = {}

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, expire=None):
        self.store[key] = value
        return True

    async def delete(self, key):
        self.store.pop(key, None)
        return True

    async def execute_lua(self, script, keys, args):
        from api.network.zones.operation_ownership import _OWNED_ACTION, _READ_OPERATION

        if script == _READ_OPERATION:
            return [json.dumps(self.store.get(key)) for key in keys]
        assert script == _OWNED_ACTION
        claim = self.store.get(keys[0])
        if not isinstance(claim, dict) or claim.get("operation_id") != args[0]:
            return 0
        if args[1] == "delete":
            return int(await self.delete(keys[0]))
        await self.set(keys[1], json.loads(args[2]), expire=int(args[3]))
        return 1

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def mget_confirmed_records(self, keys):
        return await self.mget(keys)

    async def scan_iter(self, match="*", count=100):
        for key in list(self.store):
            if fnmatch.fnmatch(key, match):
                yield key

    async def get_user_safe(self, identifier):
        return USERS.get(identifier)

    async def get_user_by_username(self, username):
        return USERS.get(username)

    async def set_nx(self, key, value, expire=None):
        if key in self.store:
            return False
        self.store[key] = value
        return True


@pytest.fixture
def world():
    fake = _FakeDB()
    mgr = DeviceOwnershipManager()
    reapply = MagicMock()
    browser_only = AsyncMock()
    with (
        patch.object(ownership_mod, "db", fake),
        patch.object(ownership_mod.audit_logger, "log_security_event", new=AsyncMock()),
        patch.object(routes, "db", fake),
        patch.object(routes, "device_ownership_manager", mgr),
        patch.object(routes.device_manager, "invalidate_devices_cache", MagicMock()),
        patch.object(routes, "_apply_browser_only_owner_default", browser_only),
        patch("api.auth.roles.store.schedule_dns_reapply", reapply),
        patch(
            "api.infrastructure.logging.audit_logger.audit_logger.log_security_event",
            new=AsyncMock(),
        ),
    ):
        fake.browser_only = browser_only
        yield fake, mgr, reapply


async def _put(username):
    return await routes.set_device_owner(
        device_id=MAC, body=DeviceOwnerRequest(username=username), current_user=ADMIN
    )


@pytest.mark.asyncio
async def test_assign_then_move_then_clear(world):
    fake, mgr, reapply = world

    resp = await _put("kid")
    assert resp["owner"] == "kid" and resp["previous_owner"] is None
    assert await mgr.get_device_owner(MAC) == ("kid", "u-kid")
    assert fake.store["user_devices:u-kid"] == [MAC]

    resp = await _put("teen")
    assert resp["owner"] == "teen" and resp["previous_owner"] == "kid"
    assert fake.store["user_devices:u-kid"] == []
    assert fake.store["user_devices:u-teen"] == [MAC]

    resp = await _put(None)
    assert resp["owner"] is None and resp["previous_owner"] == "teen"
    assert await mgr.get_device_owner(MAC) == (None, None)
    assert fake.store["user_devices:u-teen"] == []

    assert reapply.call_count == 3


@pytest.mark.asyncio
async def test_unknown_user_is_refused_and_nothing_is_written(world):
    fake, _mgr, reapply = world
    with pytest.raises(HTTPNotFoundError):
        await _put("ghost")
    assert not any(k.startswith("device_ownership:") for k in fake.store)
    reapply.assert_not_called()


@pytest.mark.asyncio
async def test_same_owner_is_a_no_op(world):
    _fake, _mgr, reapply = world
    await _put("kid")
    resp = await _put("kid")
    assert resp["owner"] == "kid" and resp["previous_owner"] == "kid"
    assert reapply.call_count == 1


async def test_unconfirmed_transfer_keeps_the_previous_owner_index(world, monkeypatch):
    fake, mgr, reapply = world
    await _put("kid")
    key = f"device_ownership:{MAC}"
    saved = fake.set

    async def reject_ownership(record_key, value, expire=None):
        if record_key == key:
            return False
        return await saved(record_key, value, expire)

    monkeypatch.setattr(fake, "set", reject_ownership)
    with pytest.raises(HTTPInternalError):
        await _put("teen")
    assert await mgr.get_device_owner(MAC) == ("kid", "u-kid")
    assert fake.store["user_devices:u-kid"] == [MAC]
    assert "user_devices:u-teen" not in fake.store
    assert reapply.call_count == 1


async def test_unconfirmed_clear_leaves_the_previous_owner_index(world, monkeypatch):
    fake, mgr, reapply = world
    await _put("kid")
    monkeypatch.setattr(fake, "delete", AsyncMock(return_value=False))

    with pytest.raises(HTTPInternalError):
        await _put(None)
    assert await mgr.get_device_owner(MAC) == ("kid", "u-kid")
    assert fake.store["user_devices:u-kid"] == [MAC]
    assert reapply.call_count == 1


async def test_owner_clear_refuses_to_treat_failed_read_as_unowned(world, monkeypatch):
    fake, _mgr, reapply = world
    monkeypatch.setattr(
        fake, "mget_confirmed_records", AsyncMock(side_effect=StorageError("outage"))
    )
    delete = AsyncMock()
    monkeypatch.setattr(fake, "delete", delete)

    with pytest.raises(HTTPInternalError):
        await _put(None)
    delete.assert_not_awaited()
    reapply.assert_not_called()


async def test_clear_removes_legacy_assignment_with_only_owner_uuid(world):
    fake, mgr, reapply = world
    fake.store[f"device_ownership:{MAC}"] = {"owner_uuid": "u-kid"}
    fake.store["user_devices:u-kid"] = [MAC]

    await _put(None)

    assert await mgr.get_device_owner(MAC) == (None, None)
    assert fake.store["user_devices:u-kid"] == []
    reapply.assert_called_once()


async def test_assigning_username_to_legacy_owner_keeps_its_device_index(world):
    fake, mgr, _reapply = world
    fake.store[f"device_ownership:{MAC}"] = {"owner_uuid": "u-kid"}
    fake.store["user_devices:u-kid"] = [MAC]

    await _put("kid")

    assert await mgr.get_device_owner(MAC) == ("kid", "u-kid")
    assert fake.store["user_devices:u-kid"] == [MAC]


@pytest.mark.asyncio
async def test_device_list_carries_owner_without_touching_cached_rows(world):
    _fake, mgr, _reapply = world
    await mgr.assign_ownership(MAC, "kid", "parent")
    cached = [{"mac_address": MAC}, {"mac_address": OTHER}, {"mac_address": "junk"}]
    rows = await routes._with_owners(cached)
    assert [r["owner"] for r in rows] == ["kid", None, None]
    assert "owner" not in cached[0]


@pytest.mark.asyncio
async def test_release_all_finds_rows_whose_index_expired(world):
    fake, mgr, _reapply = world
    await mgr.assign_ownership(MAC, "kid", "parent")
    await mgr.assign_ownership(OTHER, "kid", "parent")
    del fake.store["user_devices:u-kid"]

    assert await mgr.release_all_for_user("kid", "parent") == 2
    assert await mgr.owners_for([MAC, OTHER]) == {}


@pytest.mark.asyncio
async def test_assigning_a_person_applies_their_browser_only_default(world):
    fake, _mgr, _reapply = world
    await _put("kid")
    fake.browser_only.assert_awaited_once_with(MAC, "kid")
    fake.browser_only.reset_mock()
    await _put(None)
    fake.browser_only.assert_not_awaited()


@pytest.fixture
def authorize_env(world):
    with (
        patch.object(
            routes.device_manager,
            "authorize_device",
            new=AsyncMock(return_value=(True, "ok")),
        ),
        patch.object(routes, "_set_zone_change_status", new=AsyncMock()),
        patch.object(routes, "_note_admin_zone_decision", new=AsyncMock()),
        patch.object(routes.audit_logger, "log_security_event", new=AsyncMock()),
        patch.object(
            routes.zone_manager,
            "begin_zone_change",
            new=AsyncMock(return_value=(None, [])),
        ),
        patch.object(
            routes.zone_manager, "apply_zone_network_effects", new=AsyncMock()
        ),
    ):
        yield world


async def _run_authorize(**kwargs):
    await routes.db.set(
        f"zone_change_inflight:{MAC}", {"operation_id": "owner-test"}, expire=180
    )
    await routes._run_device_authorization(
        device_id=MAC,
        mac=MAC,
        zone="trusted",
        username=ADMIN.username,
        duration_hours=8,
        certificate_serial=None,
        device_uuid=None,
        device_name="phone",
        claim_owner="owner-test",
        **kwargs,
    )


@pytest.mark.asyncio
async def test_authorize_gives_the_device_to_the_chosen_person(authorize_env):
    fake, mgr, reapply = authorize_env
    await _run_authorize(owner="kid")
    assert await mgr.get_device_owner(MAC) == ("kid", "u-kid")
    fake.browser_only.assert_awaited_once_with(MAC, "kid")
    reapply.assert_called_once()


@pytest.mark.asyncio
async def test_zone_change_without_an_owner_keeps_the_current_one(authorize_env):
    fake, mgr, _reapply = authorize_env
    await mgr.assign_ownership(MAC, "kid", "parent")
    await _run_authorize()
    assert await mgr.get_device_owner(MAC) == ("kid", "u-kid")
    assert fake.store["user_devices:u-kid"] == [MAC]
    fake.browser_only.assert_awaited_once_with(MAC, "kid")


@pytest.mark.asyncio
async def test_unowned_device_without_an_owner_goes_to_the_caller(authorize_env):
    _fake, mgr, _reapply = authorize_env
    await _run_authorize()
    assert await mgr.get_device_owner(MAC) == ("parent", "u-p")


@pytest.mark.asyncio
async def test_choosing_nobody_leaves_the_device_unowned(authorize_env):
    fake, mgr, _reapply = authorize_env
    await mgr.assign_ownership(MAC, "kid", "parent")
    await _run_authorize(owner=None)
    assert await mgr.get_device_owner(MAC) == (None, None)
    fake.browser_only.assert_not_awaited()


@pytest.mark.asyncio
async def test_authorize_moves_ownership_off_the_previous_person(authorize_env):
    fake, mgr, _reapply = authorize_env
    await mgr.assign_ownership(MAC, "kid", "parent")
    await _run_authorize(owner="teen")
    assert fake.store["user_devices:u-kid"] == []
    assert fake.store["user_devices:u-teen"] == [MAC]


@pytest.mark.asyncio
async def test_authorize_refuses_an_unknown_person_before_starting(world):
    from api.admin.models.requests import DeviceAuthorizationRequest

    fake, _mgr, _reapply = world
    spawn = MagicMock()
    with (
        patch.object(routes, "_enforce_action_rate_limit", new=AsyncMock()),
        patch.object(routes, "_refuse_own_admin_device", new=AsyncMock()),
        patch.object(routes, "_spawn_bg", spawn),
    ):
        with pytest.raises(HTTPNotFoundError):
            await routes.authorize_device(
                request=DeviceAuthorizationRequest(
                    mac_address=MAC, zone="trusted", owner_username="ghost"
                ),
                http_request=MagicMock(),
                current_user=ADMIN,
            )
    spawn.assert_not_called()
    assert not any(k.startswith("zone_change_inflight:") for k in fake.store)


def test_authorize_request_tells_an_omitted_owner_from_nobody():
    from api.admin.models.requests import DeviceAuthorizationRequest

    omitted = DeviceAuthorizationRequest(mac_address=MAC, zone="trusted")
    nobody = DeviceAuthorizationRequest(
        mac_address=MAC, zone="trusted", owner_username=None
    )
    assert "owner_username" not in omitted.model_fields_set
    assert "owner_username" in nobody.model_fields_set


def test_route_is_registered_behind_the_admin_router_gates():
    from api.auth.dependencies import verify_csrf_token_state_changing

    route = next(
        r
        for r in routes.devices_router.routes
        if getattr(r, "path", "") == "/devices/{device_id}/owner"
    )
    assert route.methods == {"PUT"}
    gates = {d.dependency for d in routes.devices_router.dependencies}
    assert verify_csrf_token_state_changing in gates
