import asyncio
import json
import shutil
import subprocess
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from redis.asyncio import Redis
from redis.exceptions import ConnectionError as RedisConnectionError

from api.core import database as module
from api.core.database import RedisBackend
from api.core.db_utils.bytes_json import bytes_object_hook

pytestmark = pytest.mark.skipif(
    shutil.which("redis-server") is None, reason="needs private local Redis"
)


@pytest_asyncio.fixture
async def backend(tmp_path, monkeypatch):
    socket = str(tmp_path / "redis.sock")
    proc = subprocess.Popen(
        [
            "redis-server",
            "--port",
            "0",
            "--unixsocket",
            socket,
            "--save",
            "",
            "--appendonly",
            "no",
            "--dir",
            str(tmp_path),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    client = Redis(unix_socket_path=socket)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                pytest.fail(f"private Redis exited during startup: {proc.returncode}")
            try:
                await asyncio.wait_for(client.ping(), timeout=0.2)
                break
            except (TimeoutError, OSError):
                await asyncio.sleep(0.02)
            except RedisConnectionError:
                await asyncio.sleep(0.02)
        else:
            pytest.fail("private Redis did not start")
        obj = RedisBackend.__new__(RedisBackend)
        obj.client = client
        obj._connect = AsyncMock()
        monkeypatch.setattr(
            module,
            "get_config",
            lambda: SimpleNamespace(security=SimpleNamespace(ENCRYPT_REDIS_DATA=False)),
        )
        yield obj
    finally:
        await client.aclose()
        proc.terminate()
        proc.wait(timeout=5)


@pytest.mark.asyncio
async def test_atomic_string_keeps_nested_bytes_and_does_not_refresh_live_ttl(backend):
    payload = {"credential": b"\x00\xffbinary"}
    assert await backend.set_nx("users:probe", payload, 30)
    raw = await backend.client.get("users:probe")
    assert json.loads(raw, object_hook=bytes_object_hook) == payload
    before = await backend.client.pttl("users:probe")
    assert not await backend.set_nx("users:probe", "stale", 3600)
    assert await backend.client.get("users:probe") == raw
    assert 0 < await backend.client.pttl("users:probe") <= before


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["set", "string"])
async def test_set_restore_does_not_change_live_type_members_or_ttl(backend, kind):
    if kind == "set":
        await backend.client.sadd("roles:probe", "current")
    else:
        await backend.client.set("roles:probe", "current")
    await backend.client.expire("roles:probe", 30)
    before = await backend.client.pttl("roles:probe")
    assert not await backend.restore_set_if_absent("roles:probe", ["stale"], 3600)
    assert await backend.client.type("roles:probe") == kind.encode()
    if kind == "set":
        assert await backend.client.smembers("roles:probe") == {b"current"}
    else:
        assert await backend.client.get("roles:probe") == b"current"
    assert 0 < await backend.client.pttl("roles:probe") <= before


@pytest.mark.asyncio
@pytest.mark.parametrize("expire", [None, 30])
async def test_new_set_restores_all_members_and_expiry_atomically(backend, expire):
    members = [f"member:{i}" for i in range(1025)]
    assert await backend.restore_set_if_absent("roles:probe", members, expire)
    assert await backend.client.smembers("roles:probe") == {m.encode() for m in members}
    ttl = await backend.client.ttl("roles:probe")
    assert ttl == -1 if expire is None else 0 < ttl <= expire


@pytest.mark.asyncio
@pytest.mark.parametrize("expire", [0, -1])
async def test_invalid_set_expiry_refuses_before_any_write(backend, expire):
    with pytest.raises(ValueError):
        await backend.restore_set_if_absent("roles:probe", ["member"], expire)
    assert not await backend.client.exists("roles:probe")


@pytest.mark.asyncio
async def test_lua_failure_is_not_reported_as_success(backend, monkeypatch):
    monkeypatch.setattr(backend, "execute_lua", AsyncMock(return_value=None))
    with pytest.raises(module.StorageError):
        await backend.restore_set_if_absent("roles:probe", ["member"], 30)
    assert not await backend.client.exists("roles:probe")


@pytest.mark.asyncio
async def test_encryption_failure_cannot_store_plaintext(backend, monkeypatch):
    monkeypatch.setattr(
        module,
        "get_config",
        lambda: SimpleNamespace(
            security=SimpleNamespace(ENCRYPT_REDIS_DATA=True), is_production=True
        ),
    )
    monkeypatch.setattr(backend, "_is_sensitive_key", lambda _: True)
    monkeypatch.setattr(backend, "_log_encryption_failure", AsyncMock())

    def fail(_):
        raise ValueError("test encryption unavailable")

    monkeypatch.setattr(module.CryptoUtils, "encrypt_data", fail)
    with pytest.raises(module.SecurityError):
        await backend.set_nx("users:probe", {"secret": "synthetic"}, 30)
    assert not await backend.client.exists("users:probe")


@pytest.mark.asyncio
async def test_concurrent_set_restores_have_one_winner_without_mixed_members(backend):
    groups = [[f"group:{i}:member:{j}" for j in range(129)] for i in range(8)]
    results = await asyncio.gather(
        *(backend.restore_set_if_absent("roles:probe", group, 30) for group in groups)
    )
    assert sum(results) == 1
    winner = groups[results.index(True)]
    assert await backend.client.smembers("roles:probe") == {m.encode() for m in winner}
