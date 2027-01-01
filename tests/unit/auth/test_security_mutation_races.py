from __future__ import annotations

import asyncio
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from api.auth import security_lock as locks
from api.auth.models import (
    ActiveUserSession,
    UserContextHeartbeatRequest,
    UserContextLoginRequest,
    UserSessionPolicy,
)
from api.auth.roles.store import RoleStore
from api.auth.user_authenticator import UserAuthenticator
from api.auth.user_context import auth as module

MAC = "aa:bb:cc:dd:ee:01"
REAL_LOCK_DIRECTORY = locks._lock_directory


@pytest.fixture(autouse=True)
def isolated_locks(tmp_path, monkeypatch):
    monkeypatch.setattr(locks, "_lock_directory", lambda: tmp_path)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX directory permissions")
def test_unsafe_lock_directory_is_refused(tmp_path, monkeypatch):
    directory = tmp_path / ".security-locks"
    directory.mkdir()
    directory.chmod(0o777)
    monkeypatch.setattr(
        locks,
        "get_config",
        lambda: SimpleNamespace(database=SimpleNamespace(DATA_DIR=str(tmp_path))),
    )
    with pytest.raises(PermissionError):
        REAL_LOCK_DIRECTORY()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX O_NOFOLLOW")
@pytest.mark.asyncio
async def test_lock_file_symlink_is_refused(tmp_path):
    async with locks.security_lock("same"):
        pass
    lock_file = next(tmp_path.iterdir())
    target = tmp_path / "victim"
    target.write_text("unchanged")
    lock_file.unlink()
    lock_file.symlink_to(target)
    with pytest.raises(OSError):
        async with locks.security_lock("same"):
            pytest.fail("A symlink was accepted as a security lock")
    assert target.read_text() == "unchanged"


@pytest.mark.asyncio
async def test_child_task_does_not_inherit_ownership_and_cancellation_releases():
    acquired = asyncio.Event()

    async def child():
        async with locks.account_lock("kid"):
            acquired.set()

    async with locks.account_lock("kid"):
        async with locks.account_lock("kid"):
            waiter = asyncio.create_task(child())
            await asyncio.sleep(0.04)
            assert not acquired.is_set()
            waiter.cancel()
            with pytest.raises(asyncio.CancelledError):
                await waiter
    await asyncio.wait_for(child(), 1)
    assert acquired.is_set()


@pytest.mark.asyncio
async def test_lock_timeout_fails_closed():
    async with locks.security_lock("same"):

        async def wait():
            async with locks.security_lock("same", timeout=0.02):
                pytest.fail("A timed-out request acquired authority")

        with pytest.raises(TimeoutError):
            await asyncio.create_task(wait())


@pytest.mark.asyncio
async def test_lock_revision_is_shared_with_other_processes(tmp_path):
    key = "dhcp-hosts:admin"
    async with locks.security_lock(key):
        async with locks.security_lock_revision(key) as revision:
            assert revision.read() == b""
            revision.advance()
            initial = revision.read()

    script = """
import asyncio
import sys
from pathlib import Path
from api.auth import security_lock as locks

locks._lock_directory = lambda: Path(sys.argv[1])

async def main():
    async with locks.security_lock_revision(sys.argv[2]) as revision:
        assert revision.read().hex() == sys.argv[3]
        revision.advance()

asyncio.run(main())
"""
    await asyncio.to_thread(
        subprocess.run,
        [sys.executable, "-c", script, str(tmp_path), key, initial.hex()],
        check=True,
        timeout=15,
    )

    async with locks.security_lock_revision(key) as revision:
        current = revision.read()
    assert len(current) == 16
    assert current != initial


@pytest.mark.asyncio
async def test_username_aliases_use_the_same_lock():
    async with locks.account_lock("Kid"):

        async def alias():
            async with locks.account_lock("kid"):
                pytest.fail("A case alias bypassed the account lock")

        task = asyncio.create_task(alias())
        try:
            await asyncio.sleep(0.04)
            assert not task.done()
        finally:
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task


@pytest.mark.asyncio
async def test_role_cleanup_preserves_a_concurrent_demotion():
    row = {
        "username": "kid",
        "uuid": "kid-id",
        "roles": ["admin"],
        "policy_roles": ["teen"],
    }
    database = AsyncMock()
    database.get_user_by_username.side_effect = lambda username: dict(row)

    async def save(key, value):
        row.update(value)
        return True

    database.set.side_effect = save
    with patch("api.auth.roles.store.db", database):
        async with locks.account_lock("kid"):
            cleanup = asyncio.create_task(
                RoleStore._strip_role_from_user("kid", "teen")
            )
            await asyncio.sleep(0.04)
            database.get_user_by_username.assert_not_awaited()
            row["roles"] = ["user"]
        await asyncio.wait_for(cleanup, 2)
    assert row["roles"] == ["user"] and row["policy_roles"] == []


@pytest.mark.asyncio
async def test_password_login_cannot_overwrite_a_concurrent_disable():
    from api.core.exceptions import AuthenticationError

    user = {
        "username": "kid",
        "full_name": "Kid",
        "email": "kid@gadnet.local",
        "uuid": "kid-id",
        "hashed_password": "hash",
        "roles": ["user"],
        "is_active": True,
    }
    database = AsyncMock()
    database.get_user_safe.side_effect = lambda username: dict(user)
    authenticator = UserAuthenticator()
    authenticator._security_manager = AsyncMock()
    authenticator.security_manager.is_account_locked.return_value = (False, None)
    with patch("api.auth.user_authenticator.db", database):
        async with locks.account_lock("kid"):
            login = asyncio.create_task(
                authenticator.authenticate_user("kid", "password")
            )
            await asyncio.sleep(0.04)
            database.get_user_safe.assert_not_awaited()
            user["is_active"] = False
        with pytest.raises(AuthenticationError):
            await asyncio.wait_for(login, 2)
    database.set.assert_not_awaited()


@pytest.mark.asyncio
async def test_kernel_lock_serializes_a_separate_process(tmp_path):
    worker = """
import asyncio, sys
from pathlib import Path
from api.auth import security_lock as locks
locks._lock_directory = lambda: Path(sys.argv[1])
async def run():
    print('ready', flush=True)
    async with locks.account_lock('kid'):
        print('acquired', flush=True)
asyncio.run(run())
"""
    process = None
    try:
        async with locks.account_lock("kid"):
            process = await asyncio.create_subprocess_exec(
                sys.executable,
                "-c",
                worker,
                str(tmp_path),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            ready = await asyncio.wait_for(process.stdout.readline(), 90)
            assert ready.rstrip() == b"ready"
            acquired = asyncio.create_task(process.stdout.readline())
            await asyncio.sleep(0.1)
            assert not acquired.done()
        assert (await asyncio.wait_for(acquired, 5)).rstrip() == b"acquired"
        assert await asyncio.wait_for(process.wait(), 5) == 0
    finally:
        if process and process.returncode is None:
            process.kill()
            await process.wait()


def session(username="kid", session_id="old"):
    return ActiveUserSession(
        username=username,
        session_id=session_id,
        device_mac=MAC,
        ip_address="10.0.0.31",
        zone="guest",
        policy_id="policy",
    )


@pytest.fixture
def world():
    row = {"value": session().model_dump()}

    async def get(key):
        return dict(row["value"])

    async def set_row(key, value, **kwargs):
        row["value"] = dict(value)
        return True

    database = AsyncMock()
    database.get.side_effect = get
    database.set.side_effect = set_row
    database.get_user_by_username.return_value = {
        "username": "parent",
        "is_active": True,
    }
    authenticator = module.UserContextAuthenticator()
    with (
        patch.object(module, "db", database),
        patch.object(authenticator, "_schedule_dns_reapply"),
        patch.object(authenticator, "_remove_firewall_rules", AsyncMock()),
        patch.object(authenticator, "_apply_firewall_rules", AsyncMock()),
    ):
        yield authenticator, database, row


@pytest.mark.asyncio
async def test_stale_member_logout_never_touches_a_replacement(world):
    authenticator, database, row = world
    old = session()
    row["value"] = session("parent", "new").model_dump()
    assert await authenticator.terminate_session(old, "member logout") is False
    database.set.assert_not_awaited()
    database.srem.assert_not_awaited()
    authenticator._remove_firewall_rules.assert_not_awaited()
    assert row["value"]["username"] == "parent"


@pytest.mark.asyncio
async def test_disabled_account_cannot_recreate_a_network_session(world):
    authenticator, database, _row = world
    database.get_user_by_username.return_value = {"username": "kid", "is_active": False}
    policy = UserSessionPolicy(username="kid", device_name="Shared", created_by="admin")
    with pytest.raises(ValueError, match="Account unavailable"):
        await authenticator._create_user_session(
            UserContextLoginRequest(
                username="kid", device_mac=MAC, ip_address="10.0.0.31"
            ),
            policy,
        )
    database.set.assert_not_awaited()
    authenticator._apply_firewall_rules.assert_not_awaited()


@pytest.mark.asyncio
async def test_replacement_waits_until_old_firewall_cleanup_finishes(world):
    authenticator, database, row = world
    entered, release = asyncio.Event(), asyncio.Event()

    async def cleanup(mac):
        entered.set()
        await release.wait()

    authenticator._remove_firewall_rules.side_effect = cleanup
    old = session()
    end = asyncio.create_task(authenticator.terminate_session(old, "member logout"))
    await asyncio.wait_for(entered.wait(), 2)
    policy = UserSessionPolicy(
        username="parent", device_name="Shared", created_by="admin"
    )
    replacement = asyncio.create_task(
        authenticator._create_user_session(
            UserContextLoginRequest(
                username="parent", device_mac=MAC, ip_address="10.0.0.31"
            ),
            policy,
        )
    )
    try:
        await asyncio.sleep(0.04)
        assert row["value"]["username"] == "kid"
        authenticator._apply_firewall_rules.assert_not_awaited()
    finally:
        release.set()
    assert await asyncio.wait_for(end, 2) is True
    new = await asyncio.wait_for(replacement, 2)
    assert row["value"]["session_id"] == new.session_id
    assert row["value"]["username"] == "parent" and row["value"]["is_active"]
    authenticator._apply_firewall_rules.assert_awaited_once()
    assert not await authenticator.terminate_session(old, "late retry")
    assert authenticator._remove_firewall_rules.await_count == 1


@pytest.mark.asyncio
async def test_heartbeat_cannot_resurrect_a_session_after_termination(world):
    authenticator, database, row = world
    entered, release = asyncio.Event(), asyncio.Event()
    old = session()
    policy = UserSessionPolicy(username="kid", device_name="Shared", created_by="admin")

    async def lookup(*args):
        entered.set()
        await release.wait()
        return policy

    with patch.object(authenticator, "_get_user_session_policy", side_effect=lookup):
        heartbeat = asyncio.create_task(
            authenticator.process_heartbeat(
                UserContextHeartbeatRequest(device_mac=MAC, session_id=old.session_id)
            )
        )
        await asyncio.wait_for(entered.wait(), 2)
        end = asyncio.create_task(authenticator.terminate_session(old, "member logout"))
        try:
            await asyncio.sleep(0.04)
            assert not end.done()
        finally:
            release.set()
        assert (await asyncio.wait_for(heartbeat, 2))[0]
        assert await asyncio.wait_for(end, 2)
    assert row["value"]["is_active"] is False
