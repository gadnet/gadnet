from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from _cov_devices_helpers import FakeDb

from api.auth.models import User
from api.core.exceptions import DeviceError
from api.devices import policies
from api.devices.policies import (
    PolicyManager,
    UserDeviceBinding,
    _sanitize_redis_key_component,
)

MAC = "aa:bb:cc:dd:ee:01"
SAFE_MAC = "aa_bb_cc_dd_ee_01"


def _user(username="alice", roles=None, uuid="uuid-alice"):
    return {
        "uuid": uuid,
        "username": username,
        "full_name": "Alice Example",
        "email": f"{username}@example.com",
        "hashed_password": "x",
        "roles": roles or ["user"],
    }


@pytest.fixture
def fdb(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(policies, "db", db)
    return db


def _policy(username="alice", mac=MAC, modified=None):
    record = {
        "device_mac": mac,
        "device_name": "phone",
        "username": username,
        "allowed_zones": ["guest"],
        "created_by": "admin",
    }
    if modified:
        record["last_modified"] = modified
    return record


class TestSanitize:
    def test_replaces_delimiters(self):
        assert _sanitize_redis_key_component("alice:*") == "alice__"

    @pytest.mark.parametrize("value", ["", ":::"])
    def test_refuses_empty_results(self, value):
        with pytest.raises(ValueError):
            _sanitize_redis_key_component(value)


class TestCreatePolicy:
    async def test_user_role_policy_migrates_legacy_key(self, fdb):
        fdb.users["alice"] = _user()
        fdb.kv[f"device_policy:alice:{SAFE_MAC}"] = {"legacy": True}
        policy = await PolicyManager().create_device_policy(
            "alice", MAC, "phone", ["guest"], "admin", session_duration_hours=48
        )
        assert policy.session_duration_hours == 8
        assert policy.require_approval is True
        assert policy.auto_approve is False
        stored = fdb.kv[f"device_policy:uuid-alice:{SAFE_MAC}"]
        assert stored["allowed_zones"] == ["guest"]
        assert fdb.kv["device_policy_index:alice"] == "uuid-alice"
        assert f"device_policy:alice:{SAFE_MAC}" not in fdb.kv
        binding = fdb.kv[f"user_device_binding:uuid-alice:{SAFE_MAC}"]
        assert binding["session_limits"] == {"max_duration_hours": 48}

    async def test_admin_may_use_admin_zone(self, fdb):
        fdb.users["root"] = _user("root", roles=["admin"], uuid="")
        policy = await PolicyManager().create_device_policy(
            "root", MAC, "laptop", ["admin", "isolation"], "root", 30
        )
        assert policy.auto_approve is True
        assert policy.session_duration_hours == 24
        assert f"device_policy:root:{SAFE_MAC}" in fdb.kv

    async def test_zone_outside_role_is_refused(self, fdb):
        fdb.users["bob"] = _user("bob", roles=["viewer"])
        with pytest.raises(DeviceError, match="not allowed in zones"):
            await PolicyManager().create_device_policy(
                "bob", MAC, "tv", ["trusted"], "admin"
            )

    async def test_unknown_user_is_refused(self, fdb):
        with pytest.raises(DeviceError, match="not found"):
            await PolicyManager().create_device_policy(
                "ghost", MAC, "tv", ["guest"], "admin"
            )


class TestGetAndDelete:
    async def test_uuid_and_legacy_policies_are_merged(self, fdb):
        fdb.users["alice"] = _user()
        fdb.kv[f"device_policy:uuid-alice:{SAFE_MAC}"] = _policy()
        fdb.kv["device_policy:uuid-alice:broken"] = {"device_mac": MAC}
        fdb.kv[f"device_policy:alice:{SAFE_MAC}"] = _policy()
        fdb.kv["device_policy:alice:other"] = _policy(mac="aa:bb:cc:dd:ee:02")
        fdb.kv["device_policy:alice:bad"] = {"nope": 1}
        current = User(**_user("root", roles=["admin"]))
        found = await PolicyManager().get_user_policies("alice", current)
        assert sorted(p.device_mac for p in found) == [MAC, "aa:bb:cc:dd:ee:02"]

    async def test_lookup_error_returns_empty(self, fdb):
        current = User(**_user("root", roles=["admin"]))
        assert await PolicyManager().get_user_policies("", current) == []

    async def test_delete_removes_both_key_forms(self, fdb):
        fdb.users["alice"] = _user()
        for key in (
            f"device_policy:uuid-alice:{SAFE_MAC}",
            f"device_policy:alice:{SAFE_MAC}",
            f"user_device_binding:uuid-alice:{SAFE_MAC}",
            f"user_device_binding:alice:{SAFE_MAC}",
        ):
            fdb.kv[key] = {}
        assert await PolicyManager().delete_device_policy("alice", MAC) is True
        assert fdb.kv == {}

    async def test_delete_failure_returns_false(self, fdb):
        assert await PolicyManager().delete_device_policy("alice", "") is False


class TestCleanup:
    async def test_nothing_to_check(self, fdb):
        result = await PolicyManager().cleanup_expired_policies()
        assert result == {
            "success": True,
            "total_checked": 0,
            "cleaned": 0,
            "skipped": 0,
            "errors": [],
        }

    def _seed(self, fdb):
        old = (datetime.now(UTC) - timedelta(days=200)).isoformat()
        recent = datetime.now(UTC).isoformat()
        long_ago = datetime.now(UTC) - timedelta(days=150)
        fdb.kv.update(
            {
                "device_policy:alice:orphan": _policy(modified=old),
                "device_policy:alice:stale": _policy(modified=old),
                "device_policy:alice:never": _policy(modified=old),
                "device_policy:alice:busy": _policy(modified=old),
                "device_policy:alice:fresh": _policy(modified=recent),
                "device_policy:alice:badbind": _policy(modified=old),
                "device_policy:alice:empty": None,
                "device_policy:alice:unparsable": {"x": 1},
                "device_policy:short": _policy(modified=old),
                "user_device_binding:alice:stale": UserDeviceBinding(
                    binding_id="b",
                    username="alice",
                    device_mac=MAC,
                    device_name="d",
                    last_used=long_ago,
                ).model_dump(),
                "user_device_binding:alice:never": UserDeviceBinding(
                    binding_id="b",
                    username="alice",
                    device_mac=MAC,
                    device_name="d",
                    created_at=long_ago,
                ).model_dump(),
                "user_device_binding:alice:busy": UserDeviceBinding(
                    binding_id="b",
                    username="alice",
                    device_mac=MAC,
                    device_name="d",
                    last_used=datetime.now(UTC),
                ).model_dump(),
                "user_device_binding:alice:badbind": {"bad": True},
            }
        )

    async def test_dry_run_reports_without_deleting(self, fdb):
        self._seed(fdb)
        result = await PolicyManager().cleanup_expired_policies(dry_run=True)
        assert result["success"] is True
        assert result["total_checked"] == 9
        reasons = {p["device_mac"]: p["reason"] for p in result["cleaned_policies"]}
        assert reasons["orphan"] == "orphaned_policy"
        assert reasons["never"] == "never_used"
        assert reasons["stale"].startswith("inactive_since_")
        assert set(reasons) == {"orphan", "stale", "never"}
        assert result["skipped"] == 6
        assert "device_policy:alice:orphan" in fdb.kv
        assert any(k.startswith("policy_cleanup:stats:") for k in fdb.kv)

    async def test_real_run_deletes_and_records_failures(self, monkeypatch, fdb):
        self._seed(fdb)
        manager = PolicyManager()
        real_delete = manager.delete_device_policy

        async def _delete(username, mac):
            if mac == "never":
                return False
            return await real_delete(username, mac)

        monkeypatch.setattr(manager, "delete_device_policy", _delete)
        result = await manager.cleanup_expired_policies()
        assert result["cleaned"] == 2
        assert result["errors"] == ["Failed to delete policy: alice:never"]
        assert "device_policy:alice:orphan" not in fdb.kv
        assert "device_policy:alice:stale" not in fdb.kv
        assert "device_policy:alice:never" in fdb.kv

    async def test_per_policy_error_is_counted(self, monkeypatch, fdb):
        old = (datetime.now(UTC) - timedelta(days=200)).isoformat()
        fdb.kv["device_policy:al*ce:m"] = _policy(modified=old)
        fdb.kv["device_policy:::"] = _policy(modified=old)
        result = await PolicyManager().cleanup_expired_policies(dry_run=True)
        assert len(result["errors"]) == 1
        assert result["cleaned"] == 1

    async def test_store_failure_reports_error(self, fdb):
        fdb.fail_on.add("keys")
        result = await PolicyManager().cleanup_expired_policies()
        assert result["success"] is False
        assert "Policy cleanup failed" in result["error"]
