from __future__ import annotations

import asyncio
import types
from unittest.mock import AsyncMock, Mock

import pytest
from _cov_core_helpers import FakeRedis

from api.core import database
from api.core.config import get_config
from api.core.database import RedisBackend


class _FakeAioredis:

    ResponseError = database.aioredis.ResponseError

    def __init__(self, ping_fail_hosts=(), version="8.0.0"):
        self.pools: list[dict] = []
        self.pool_objects: list = []
        self.sentinel_clients: list[FakeRedis] = []
        self.ping_fail_hosts = set(ping_fail_hosts)
        self.version = version
        self.sentinel_fail = False

    def ConnectionPool(self, **kw):  # noqa: N802
        self.pools.append(kw)
        pool = types.SimpleNamespace(**kw, aclose=AsyncMock())
        self.pool_objects.append(pool)
        return pool

    def Redis(self, connection_pool):  # noqa: N802
        client = FakeRedis()
        client.info_data["redis_version"] = self.version
        if connection_pool.host in self.ping_fail_hosts:
            client.fail_ops["ping"] = ConnectionError("refused")
        return client

    def Sentinel(self, hosts, **kw):  # noqa: N802
        outer = self

        class _S:
            def master_for(self, name, **kw2):
                client = FakeRedis()
                client.aclose = AsyncMock()
                outer.sentinel_clients.append(client)
                if outer.sentinel_fail:
                    client.fail_ops["ping"] = ConnectionError("no master")
                return client

        sentinel = _S()
        monitor = FakeRedis()
        monitor.aclose = AsyncMock()
        outer.sentinel_clients.append(monitor)
        sentinel.sentinels = [monitor]
        return sentinel


@pytest.fixture
def fake_aioredis(monkeypatch):
    fake = _FakeAioredis()
    monkeypatch.setattr(database, "aioredis", fake)
    return fake


@pytest.fixture
def db_cfg(monkeypatch):
    real = get_config()
    cfg = types.SimpleNamespace(
        REDIS_APP_PASSWORD="",
        REDIS_PASSWORD="",
        REDIS_MAX_CONNECTIONS=real.database.REDIS_MAX_CONNECTIONS,
        REDIS_HOST="127.0.0.1",
        REDIS_PORT=6379,
        REDIS_DB=0,
        REDIS_HEALTH_CHECK_INTERVAL=30,
        REDIS_SENTINELS=None,
        REDIS_HOSTS=None,
    )
    fake_config = types.SimpleNamespace(
        database=cfg, security=real.security, is_production=False
    )
    monkeypatch.setattr(database, "get_config", lambda: fake_config)
    return cfg


async def test_single_instance_connect(fake_aioredis, db_cfg, monkeypatch):
    monkeypatch.setattr(db_cfg, "REDIS_APP_PASSWORD", "apppw")
    backend = RedisBackend()
    await backend._connect()
    assert backend._initialized is True
    assert isinstance(backend.client, FakeRedis)
    pool = fake_aioredis.pools[-1]
    assert pool["username"] == "gadnet-app" and pool["password"] == "apppw"
    assert pool["protocol"] == 2 and pool["decode_responses"] is False
    assert backend.redis8_features is True
    await backend._connect()
    assert len(fake_aioredis.pools) == 1


async def test_pool_config_default_user_fallback(db_cfg, monkeypatch):
    monkeypatch.setattr(db_cfg, "REDIS_APP_PASSWORD", "")
    monkeypatch.setattr(db_cfg, "REDIS_PASSWORD", "defpw")
    monkeypatch.setattr(RedisBackend, "_app_user_fallback_logged", False, raising=False)
    pool = RedisBackend()._get_connection_pool_config("h", 1)
    assert "username" not in pool and pool["password"] == "defpw"
    assert pool["host"] == "h" and pool["port"] == 1


async def test_single_instance_failure_resets(fake_aioredis, db_cfg, monkeypatch):
    fake_aioredis.ping_fail_hosts.add(db_cfg.REDIS_HOST)
    backend = RedisBackend()
    with pytest.raises(ConnectionError):
        await backend._connect()
    assert backend.client is None and backend.pool is None
    assert backend._initialized is False
    fake_aioredis.pool_objects[0].aclose.assert_awaited_once()


async def test_single_instance_cancellation_during_persistence_closes_pool(
    fake_aioredis, db_cfg, monkeypatch
):
    backend = RedisBackend()
    started = asyncio.Event()

    async def blocked(client):
        started.set()
        await asyncio.Future()

    monkeypatch.setattr(backend, "_verify_persistence", blocked)
    connect = asyncio.create_task(backend._connect())
    try:
        await asyncio.wait_for(started.wait(), timeout=2)
        assert backend.client is None and backend.pool is None
    finally:
        connect.cancel()
        with pytest.raises(asyncio.CancelledError):
            await connect

    fake_aioredis.pool_objects[0].aclose.assert_awaited_once()
    assert backend._initialized is False
    monkeypatch.setattr(backend, "_verify_persistence", AsyncMock())
    await backend._connect()
    assert backend._initialized is True
    fake_aioredis.pool_objects[1].aclose.assert_not_awaited()


async def test_overlapping_connections_keep_the_first_ready_pool(
    fake_aioredis, db_cfg, monkeypatch
):
    backend = RedisBackend()
    started = asyncio.Event()
    release = asyncio.Event()

    async def inspect(client):
        if not started.is_set():
            started.set()
            await release.wait()
            return "6.0.0", 6
        return "8.0.0", 8

    monkeypatch.setattr(backend, "_inspect_redis_version", inspect)
    pending = asyncio.create_task(backend._connect())
    try:
        await asyncio.wait_for(started.wait(), timeout=2)
        await backend._connect()
    finally:
        release.set()
        await pending

    first, winner = fake_aioredis.pool_objects
    assert backend.pool is winner
    assert backend.redis_version == "8.0.0"
    assert backend.redis8_features is True and backend.redis6_features is False
    first.aclose.assert_awaited_once()
    winner.aclose.assert_not_awaited()


async def test_env_password_mismatch_still_connects(fake_aioredis, db_cfg, monkeypatch):
    monkeypatch.setenv("REDIS_PASSWORD", "aaaa-mid-zzzz")
    monkeypatch.setenv("ZT_DB_REDIS_PASSWORD", "bbbb-mid-yyyy")
    logger = Mock()
    monkeypatch.setattr(database, "get_module_logger", lambda name: logger)
    backend = RedisBackend()
    await backend._connect_single_instance()
    assert backend._initialized is True
    assert "REDIS PASSWORD ENV MISMATCH" in str(logger.critical.call_args)
    messages = str(logger.mock_calls)
    assert all(part not in messages for part in ("aaaa", "zzzz", "bbbb", "yyyy"))


async def test_sentinel_connect(fake_aioredis, db_cfg, monkeypatch):
    monkeypatch.setattr(db_cfg, "REDIS_SENTINELS", [("s", 26379)])
    backend = RedisBackend()
    await backend._connect()
    assert backend._initialized is True and backend.client is not None
    assert fake_aioredis.pools == []
    for client in fake_aioredis.sentinel_clients:
        client.aclose.assert_not_awaited()


async def test_sentinel_failure_falls_back_to_hosts(fake_aioredis, db_cfg, monkeypatch):
    fake_aioredis.sentinel_fail = True
    fake_aioredis.ping_fail_hosts.add("bad")
    monkeypatch.setattr(db_cfg, "REDIS_SENTINELS", [("s", 26379)])
    monkeypatch.setattr(db_cfg, "REDIS_HOSTS", [("bad", 1), ("good", 2)], raising=False)
    backend = RedisBackend()
    await backend._connect()
    assert backend._initialized is True
    assert [p["host"] for p in fake_aioredis.pools] == ["bad", "good"]
    for client in fake_aioredis.sentinel_clients:
        client.aclose.assert_awaited_once()
    failed, healthy = fake_aioredis.pool_objects
    failed.aclose.assert_awaited_once()
    healthy.aclose.assert_not_awaited()


async def test_all_hosts_fail_then_single(fake_aioredis, db_cfg, monkeypatch):
    fake_aioredis.ping_fail_hosts.update({"bad1", "bad2"})
    monkeypatch.setattr(
        db_cfg, "REDIS_HOSTS", [("bad1", 1), ("bad2", 2)], raising=False
    )
    backend = RedisBackend()
    assert await backend._connect_via_multiple_instances() is False
    await backend._connect()
    assert backend._initialized is True
    assert fake_aioredis.pools[-1]["host"] == db_cfg.REDIS_HOST


async def test_multiple_instances_bad_config(fake_aioredis, db_cfg, monkeypatch):
    monkeypatch.setattr(db_cfg, "REDIS_HOSTS", 5)
    assert await RedisBackend()._connect_via_multiple_instances() is False


@pytest.mark.parametrize(
    "version,flag",
    [
        ("8.0.1", "redis8_features"),
        ("7.2.0", "redis7_features"),
        ("6.2.0", "redis6_features"),
        ("5.0.0", None),
    ],
)
async def test_version_feature_detection(version, flag):
    backend = RedisBackend()
    client = FakeRedis()
    client.info_data["redis_version"] = version
    await backend._activate_redis_candidate(client)
    assert backend.redis_version == version
    flags = {
        f: getattr(backend, f)
        for f in ("redis8_features", "redis7_features", "redis6_features")
    }
    assert [f for f, v in flags.items() if v] == ([flag] if flag else [])


async def test_version_detection_failures():
    backend = RedisBackend()
    client = FakeRedis()
    client.fail_ops["info"] = ConnectionError("x")
    assert await backend._inspect_redis_version(client) == ("0.0.0", 0)
    client.fail_ops.clear()
    client.fail_ops["module_list"] = RuntimeError("no modules")
    client.info_data["redis_version"] = "8.0.0"
    await backend._activate_redis_candidate(client)
    assert backend.redis8_features is True


async def test_verify_persistence_paths():
    backend = RedisBackend()
    await backend._verify_persistence()
    backend.client = FakeRedis()
    backend.client.persistence = [{"aof_enabled": 0, "rdb_last_save_time": 0}]
    await backend._verify_persistence()
    assert backend.client.persistence == []
    backend.client.fail_ops["info"] = ConnectionError("x")
    assert await backend._verify_persistence() is None


async def test_sync_redis_password_to_config(tmp_path, monkeypatch):
    target = tmp_path / "config.env"
    target.write_text("A=1\nREDIS_PASSWORD=old\n", encoding="utf-8")
    real_path = database.Path

    def fake_path(p):
        if str(p) == "/etc/gadnet/config.env":
            return target
        return real_path(p)

    monkeypatch.setattr(database, "Path", fake_path)
    await database._sync_redis_password_to_config("newpw")
    assert target.read_text(encoding="utf-8") == "A=1\nREDIS_PASSWORD=newpw\n"
    await database._sync_redis_password_to_config("newpw")
    target.unlink()
    assert await database._sync_redis_password_to_config("x") is None


async def test_redis_conf_password_autofix(
    fake_aioredis, db_cfg, monkeypatch, tmp_path
):
    conf = tmp_path / "redis.conf"
    conf.write_text('# requirepass commented\nrequirepass "confpw"\n', "utf-8")
    monkeypatch.setattr(
        database, "open", lambda p, *a, **kw: conf.open(*a, **kw), raising=False
    )
    monkeypatch.setattr(db_cfg, "REDIS_PASSWORD", "envpw")
    monkeypatch.setattr(db_cfg, "REDIS_APP_PASSWORD", "")
    synced = []

    async def fake_sync(pw):
        synced.append(pw)

    monkeypatch.setattr(database, "_sync_redis_password_to_config", fake_sync)
    from api.infrastructure.logging import audit_logger as audit_mod

    audited = []

    async def fake_audit(**kw):
        audited.append(kw["event_type"])

    monkeypatch.setattr(audit_mod.audit_logger, "log_security_event", fake_audit)
    backend = RedisBackend()
    await backend._connect_single_instance()
    assert fake_aioredis.pools[-1]["password"] == "confpw"
    assert synced == ["confpw"]
    assert audited == ["redis_password_auto_resync"]
    assert db_cfg.REDIS_PASSWORD == "confpw"
    await RedisBackend()._connect_single_instance()
    assert synced == ["confpw"]


@pytest.mark.parametrize(
    ("host", "app_password", "expected_user", "expected_password"),
    [
        ("127.0.0.1", "apppw", "gadnet-app", "apppw"),
        ("redis.example", "", None, "configured-default"),
    ],
)
async def test_local_requirepass_is_ignored_for_acl_and_remote_redis(
    fake_aioredis,
    db_cfg,
    monkeypatch,
    host,
    app_password,
    expected_user,
    expected_password,
):
    monkeypatch.setattr(db_cfg, "REDIS_HOST", host)
    monkeypatch.setattr(db_cfg, "REDIS_PASSWORD", "configured-default")
    monkeypatch.setattr(db_cfg, "REDIS_APP_PASSWORD", app_password)
    read = Mock(return_value="local-default")
    monkeypatch.setattr(database, "_read_redis_requirepass", read)

    await RedisBackend()._connect_single_instance()

    read.assert_not_called()
    assert fake_aioredis.pools[-1].get("username") == expected_user
    assert fake_aioredis.pools[-1]["password"] == expected_password
    assert db_cfg.REDIS_PASSWORD == "configured-default"


async def test_redis_conf_unreadable(fake_aioredis, db_cfg, monkeypatch):
    monkeypatch.setattr(db_cfg, "REDIS_PASSWORD", "envpw")
    for exc in (PermissionError("denied"), OSError("io")):

        def fake_open(p, *a, _exc=exc, **kw):
            raise _exc

        monkeypatch.setattr(database, "open", fake_open, raising=False)
        backend = RedisBackend()
        await backend._connect_single_instance()
        assert backend._initialized is True
