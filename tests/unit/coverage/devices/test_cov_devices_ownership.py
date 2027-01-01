from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from _cov_devices_helpers import FakeDb

from api.auth.models import User
from api.core.exceptions import HTTPAuthorizationError
from api.devices import ownership
from api.devices.ownership import DeviceOwnershipManager

MAC = "aa:bb:cc:dd:ee:01"
MAC_UP = "AA:BB:CC:DD:EE:01"
MAC2 = "aa:bb:cc:dd:ee:02"


def _user(username, uuid=None, roles=None):
    data = {
        "username": username,
        "full_name": "Some One",
        "email": f"{username}@example.com",
        "hashed_password": "x",
        "roles": roles or ["user"],
    }
    if uuid:
        data["uuid"] = uuid
    return data


@pytest.fixture
def fdb(monkeypatch):
    db = FakeDb()
    monkeypatch.setattr(ownership, "db", db)
    return db


@pytest.fixture
def audit(monkeypatch):
    fake = SimpleNamespace(log_security_event=AsyncMock())
    monkeypatch.setattr(ownership, "audit_logger", fake)
    return fake


class TestAssign:
    async def test_uuid_owner_merges_legacy_index(self, fdb, audit):
        fdb.users["alice"] = {"uuid": "u-a"}
        fdb.kv["user_devices:alice"] = [MAC2, MAC]
        assert await DeviceOwnershipManager().assign_ownership(MAC_UP, "alice", "root")
        assert fdb.kv[f"device_ownership:{MAC}"]["owner_uuid"] == "u-a"
        assert fdb.kv["user_devices:u-a"] == [MAC, MAC2]
        assert fdb.kv["user_devices_index:alice"] == "u-a"
        assert "user_devices:alice" not in fdb.kv

    async def test_legacy_owner_without_uuid(self, fdb, audit):
        mgr = DeviceOwnershipManager()
        assert await mgr.assign_ownership(MAC, "bob", "root")
        assert await mgr.assign_ownership(MAC, "bob", "root")
        assert fdb.kv["user_devices:bob"] == [MAC]

    async def test_bad_mac_returns_false(self, fdb, audit):
        assert (
            await DeviceOwnershipManager().assign_ownership("nope", "bob", "r") is False
        )


class TestLookups:
    async def test_owner_and_user_devices(self, fdb, audit):
        mgr = DeviceOwnershipManager()
        assert await mgr.get_device_owner(MAC) == (None, None)
        assert await mgr.get_device_owner("bad") == (None, None)
        fdb.kv[f"device_ownership:{MAC}"] = {"owner": "alice", "owner_uuid": "u-a"}
        assert await mgr.get_device_owner(MAC_UP) == ("alice", "u-a")

        fdb.users["alice"] = {"uuid": "u-a"}
        fdb.kv["user_devices:u-a"] = [MAC]
        assert await mgr.get_user_devices("alice") == [MAC]
        fdb.kv["user_devices:carol"] = [MAC2]
        assert await mgr.get_user_devices("carol") == [MAC2]
        assert await mgr.get_user_devices("nobody") == []
        fdb.fail_on.add("get")
        assert await mgr.get_user_devices("alice") == []

    async def test_owners_for_batches(self, fdb, audit):
        fdb.kv[f"device_ownership:{MAC}"] = {"owner": "alice"}
        fdb.kv[f"device_ownership:{MAC2}"] = {"owner": ""}
        mgr = DeviceOwnershipManager()
        assert await mgr.owners_for([MAC_UP, MAC2, "garbage", None]) == {
            MAC_UP: "alice"
        }
        assert await mgr.owners_for(["garbage"]) == {}


class TestValidateAccess:
    async def test_admin_is_allowed_and_audited(self, fdb, audit):
        admin = User(**_user("root", roles=["admin"]))
        assert await DeviceOwnershipManager().validate_device_access(MAC, admin, "view")
        kwargs = audit.log_security_event.await_args.kwargs
        assert kwargs["event_type"] == "device_access_granted"
        assert kwargs["details"]["match_method"] == "admin"

    async def test_unowned_device_is_denied(self, fdb, audit):
        user = User(**_user("alice"))
        with pytest.raises(HTTPAuthorizationError, match="no assigned owner"):
            await DeviceOwnershipManager().validate_device_access(MAC, user, "view")
        assert (
            audit.log_security_event.await_args.kwargs["event_type"]
            == "idor_attempt_blocked"
        )
        assert any(k.startswith("device_access_audit:") for k in fdb.kv)

    async def test_owner_by_username_and_by_uuid(self, fdb, audit):
        fdb.kv[f"device_ownership:{MAC}"] = {"owner": "alice", "owner_uuid": "u-a"}
        mgr = DeviceOwnershipManager()
        assert await mgr.validate_device_access(MAC, User(**_user("alice")), "view")
        renamed = User(**_user("alicia", uuid="u-a"))
        assert await mgr.validate_device_access(MAC, renamed, "modify")
        details = audit.log_security_event.await_args.kwargs["details"]
        assert details["match_method"] == "owner_uuid"

    async def test_other_user_is_denied(self, fdb, audit):
        fdb.kv[f"device_ownership:{MAC}"] = {"owner": "alice", "owner_uuid": "u-a"}
        with pytest.raises(HTTPAuthorizationError, match="owned by alice"):
            await DeviceOwnershipManager().validate_device_access(
                MAC, User(**_user("mallory", uuid="u-m")), "delete"
            )

    async def test_internal_error_fails_secure(self, monkeypatch, fdb, audit):
        mgr = DeviceOwnershipManager()
        monkeypatch.setattr(
            mgr, "get_device_owner", AsyncMock(side_effect=RuntimeError("x"))
        )
        with pytest.raises(HTTPAuthorizationError, match="validation error"):
            await mgr.validate_device_access(MAC, User(**_user("alice")), "view")

    async def test_access_log_survives_bad_mac_and_audit_failure(self, fdb, audit):
        audit.log_security_event.side_effect = RuntimeError("sink down")
        mgr = DeviceOwnershipManager()
        await mgr._log_device_access("not-a-mac", "alice", "view", "allowed_x")
        row = next(v for k, v in fdb.kv.items() if k.startswith("device_access_audit"))
        assert row["mac_address"] == "not-a-mac"


class TestTransferAndRemove:
    async def test_transfer_moves_device_between_indexes(self, fdb, audit):
        fdb.users["alice"] = {"uuid": "u-a"}
        fdb.kv[f"device_ownership:{MAC}"] = {"owner": "alice", "owner_uuid": None}
        fdb.kv["user_devices:u-a"] = [MAC, MAC2]
        assert await DeviceOwnershipManager().transfer_ownership(MAC, "bob", "root")
        assert fdb.kv["user_devices:u-a"] == [MAC2]
        assert fdb.kv[f"device_ownership:{MAC}"]["owner"] == "bob"
        log = next(v for k, v in fdb.kv.items() if k.startswith("device_transfer:"))
        assert log["old_owner"] == "alice"
        assert (
            audit.log_security_event.await_args.kwargs["event_type"]
            == "device_ownership_transferred"
        )

    async def test_transfer_from_legacy_owner_with_audit_failure(self, fdb, audit):
        audit.log_security_event.side_effect = RuntimeError("sink")
        fdb.kv[f"device_ownership:{MAC}"] = {"owner": "carol"}
        fdb.kv["user_devices:carol"] = [MAC]
        assert await DeviceOwnershipManager().transfer_ownership(MAC, "bob", "root")
        assert fdb.kv["user_devices:carol"] == []

    async def test_transfer_unowned_or_broken(self, monkeypatch, fdb, audit):
        mgr = DeviceOwnershipManager()
        assert await mgr.transfer_ownership(MAC, "bob", "root") is False
        assert await mgr.transfer_ownership("bad", "bob", "root") is False

    async def test_remove_owned_device(self, fdb, audit):
        fdb.users["alice"] = {"uuid": "u-a"}
        fdb.kv[f"device_ownership:{MAC}"] = {"owner": "alice"}
        fdb.kv["user_devices:u-a"] = [MAC]
        assert await DeviceOwnershipManager().remove_ownership(MAC_UP, "root")
        assert f"device_ownership:{MAC}" not in fdb.kv
        assert fdb.kv["user_devices:u-a"] == []
        log = next(
            v for k, v in fdb.kv.items() if k.startswith("device_ownership_removal:")
        )
        assert log["previous_owner_uuid"] == "u-a"

    async def test_remove_legacy_owner_and_audit_failure(self, fdb, audit):
        audit.log_security_event.side_effect = RuntimeError("sink")
        fdb.kv[f"device_ownership:{MAC}"] = {"owner": "carol"}
        fdb.kv["user_devices:carol"] = [MAC]
        assert await DeviceOwnershipManager().remove_ownership(MAC, "root")
        assert fdb.kv["user_devices:carol"] == []
        assert await DeviceOwnershipManager().remove_ownership("bad", "r") is False

    async def test_release_all_for_user(self, fdb, audit):
        fdb.kv[f"device_ownership:{MAC}"] = {"owner": "alice"}
        fdb.kv[f"device_ownership:{MAC2}"] = {"owner": "alice"}
        fdb.kv["device_ownership:aa:bb:cc:dd:ee:03"] = {"owner": "bob"}
        fdb.kv["user_devices:alice"] = [MAC]
        released = await DeviceOwnershipManager().release_all_for_user("alice", "root")
        assert released == 2
        assert "device_ownership:aa:bb:cc:dd:ee:03" in fdb.kv
        assert f"device_ownership:{MAC2}" not in fdb.kv
