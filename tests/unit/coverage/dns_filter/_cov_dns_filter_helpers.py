import fnmatch
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from api.network.dns_filter import conditional_manager as cm


class FakeRedisClient:

    def __init__(self) -> None:
        self.kv: dict = {}
        self.hashes: dict = {}
        self.ttls: dict = {}
        self.published: list = []
        self.fail = False

    async def set(self, key, value, ex=None, nx=False, px=None):
        if self.fail:
            raise RuntimeError("redis down")
        if nx and key in self.kv:
            return None
        self.kv[key] = value
        if ex is not None:
            self.ttls[key] = ex
        return True

    async def get(self, key):
        if self.fail:
            raise RuntimeError("redis down")
        return self.kv.get(key)

    async def delete(self, *keys):
        n = 0
        for key in keys:
            if self.kv.pop(key, None) is not None:
                n += 1
            self.hashes.pop(key, None)
        return n

    async def incr(self, key, amount=1):
        self.kv[key] = int(self.kv.get(key, 0)) + amount
        return self.kv[key]

    async def incrby(self, key, amount=1):
        return await self.incr(key, amount)

    async def expire(self, key, seconds):
        self.ttls[key] = seconds
        return True

    async def hset(self, key, field=None, value=None, mapping=None):
        if self.fail:
            raise RuntimeError("redis down")
        h = self.hashes.setdefault(key, {})
        if mapping:
            h.update(mapping)
        if field is not None:
            h[field] = value
        return 1

    async def hgetall(self, key):
        if self.fail:
            raise RuntimeError("redis down")
        return dict(self.hashes.get(key, {}))

    async def hincrby(self, key, field, amount=1):
        h = self.hashes.setdefault(key, {})
        h[field] = int(h.get(field, 0)) + amount
        return h[field]

    async def publish(self, channel, message):
        if self.fail:
            raise RuntimeError("redis down")
        self.published.append((channel, message))
        return 1


class FakeDb:

    def __init__(self) -> None:
        self.store: dict = {}
        self.expires: dict = {}
        self.client = FakeRedisClient()
        self.redis_backend = SimpleNamespace(client=self.client)
        self.redis_ok = True
        self.users: dict = {}

    async def get(self, key, default=None):
        return self.store.get(key, default)

    async def set(self, key, value, expire=None, *, durable=True):
        self.store[key] = value
        if expire is not None:
            self.expires[key] = expire
        return True

    async def set_durable(self, key, value, expire=None):
        if not self.redis_ok:
            return False
        return (
            await self.set(key, value, expire=expire) is True
            and self.store.get(key) == value
        )

    async def delete_durable(self, key):
        if not self.redis_ok:
            return False
        self.store.pop(key, None)
        return key not in self.store

    async def claim_durable(self, key, value):
        if self.store.get(key) not in (None, value):
            return False
        return await self.set_durable(key, value)

    async def replace_matching_durable(self, key, expected, value):
        return await self.confirm_durable_value(
            key, expected
        ) and await self.set_durable(key, value)

    async def delete_matching_durable(self, key, expected):
        if self.store.get(key) not in (None, expected):
            return False
        return await self.delete_durable(key)

    async def confirm_durable_value(self, key, value):
        if not self.redis_ok:
            return False
        return self.store.get(key) == value

    async def confirm_durable_keyset(self, pattern, keys, *, exclude_prefixes=()):
        if not self.redis_ok:
            return False
        actual = {
            k
            for k in self.store
            if fnmatch.fnmatch(k, pattern) and not k.startswith(exclude_prefixes)
        }
        return actual == set(keys)

    async def confirm_durable_candidates(self, key, candidates):
        if not self.redis_ok:
            return False
        return self.store.get(key) in candidates

    async def delete(self, *keys):
        n = 0
        for key in keys:
            if self.store.pop(key, None) is not None:
                n += 1
        return n

    async def exists(self, key):
        return key in self.store

    async def keys(self, pattern="*"):
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    async def scan(self, cursor=0, match="*", count=100):
        return 0, [k for k in list(self.store) if fnmatch.fnmatch(k, match)]

    async def scan_keys(self, pattern="*"):
        return await self.keys(pattern)

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def mget_confirmed_records(self, keys):
        return await self.mget_primary(keys)

    async def mget_primary(self, keys):
        if not self.redis_ok:
            raise RuntimeError("Redis batch read unavailable")
        return await self.mget(keys)

    async def delete_matching_primary(self, key, expected):
        if not self.redis_ok or self.store.get(key) != expected:
            return False
        return await self.delete(key)

    async def replace_matching_primary(self, key, expected, value, *, expire):
        if not self.redis_ok or self.store.get(key) != expected:
            return False
        return await self.set(key, value, expire=expire)

    async def delete_confirmed(self, key, *, file_first=False):
        if file_first and not self.redis_ok:
            return False
        await self.delete(key)
        return self.redis_ok

    async def scan_primary(self, cursor=0, match="*", count=100):
        if not self.redis_ok:
            raise RuntimeError("Redis scan unavailable")
        return await self.scan(cursor=cursor, match=match, count=count)

    async def _should_attempt_redis(self):
        return self.redis_ok

    async def get_user_by_username(self, username):
        return self.users.get(username)


@pytest.fixture
def fake_db(monkeypatch):
    from api.core import database as _database

    fake = FakeDb()
    monkeypatch.setattr(_database, "_db_instance", fake)
    return fake


class FakeAudit:

    def __init__(self) -> None:
        self.events: list = []

    async def log_security_event(self, **kwargs):
        self.events.append(kwargs)
        return True

    def types(self) -> list:
        return [e.get("event_type") for e in self.events]


class FakeRpz:

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.generated: list = []
        self.removed: list = []
        self.fail = False

    async def generate_zone_rpz(self, name, domains):
        if self.fail:
            raise RuntimeError("disk full")
        self.generated.append((name, set(domains)))
        content = f"; RPZ zone: {name}\n; Generated by GADNET DNS Filter\n"
        (self.directory / f"{name}.rpz").write_text(
            content + "\n".join(sorted(domains))
        )
        return str(self.directory / f"{name}.rpz")

    async def remove_zone_rpz(self, name):
        self.removed.append(name)
        p = self.directory / f"{name}.rpz"
        if p.exists():
            p.unlink()
        return True


class FakeZoneManager:
    def __init__(self, zones=None, devices=None, zone_for_ip=None):
        self.zones = zones or []
        self.devices = devices or {}
        self.zone_for_ip = zone_for_ip
        self._dhcp_svc = SimpleNamespace(restart_dnsmasq=AsyncMock(return_value=True))

    async def list_zones(self):
        return list(self.zones)

    async def get_zone_devices(self, zone_id):
        return list(self.devices.get(zone_id, []))

    async def get_zone_for_ip(self, ip):
        if isinstance(self.zone_for_ip, Exception):
            raise self.zone_for_ip
        return self.zone_for_ip

    async def get_zone_info(self, zone_id):
        for z in self.zones:
            if z.zone_id == zone_id:
                return z
        return None


def _zone(zone_id, subnet="192.168.10.0/24", start=None, end=None, v6=None):
    return SimpleNamespace(
        zone_id=zone_id,
        zone_name=zone_id,
        subnet=subnet,
        subnet_v6=v6,
        flat_mode_ip_start=start,
        flat_mode_ip_end=end,
    )


def _device(assignment_id, ip, serial=None, mac="aa:bb:cc:dd:ee:01"):
    return SimpleNamespace(
        assignment_id=assignment_id,
        current_ip=ip,
        ip_address=ip,
        certificate_serial=serial,
        mac_address=mac,
        device_mac=mac,
    )


@pytest.fixture
def cond_env(fake_db, tmp_path, monkeypatch):
    rpz_dir = tmp_path / "rpz"
    rpz_dir.mkdir()
    conf = tmp_path / "rpz-conditional.conf"
    conf_dir = tmp_path / "conf.d"
    conf_dir.mkdir()
    unbound_conf = tmp_path / "unbound.conf"
    unbound_conf.write_text(f'include: "{conf_dir / "*.conf"}"\n')
    monkeypatch.setattr(cm, "DEFAULT_RPZ_DIR", str(rpz_dir))
    monkeypatch.setattr(cm, "CONDITIONAL_RPZ_CONF", str(conf))

    async def _write(path, content):
        Path(path).write_text(content)

    monkeypatch.setattr(cm, "_atomic_write", _write)
    audit = FakeAudit()
    monkeypatch.setattr(cm, "audit_logger", audit)
    sync = AsyncMock(return_value=False)
    monkeypatch.setattr(cm, "sync_dnsmasq_ipsets", sync)
    from api.network.dns_filter import unbound_utils

    monkeypatch.setattr(
        unbound_utils,
        "_reload_watch_paths",
        lambda: ([unbound_conf], [conf_dir, rpz_dir]),
    )
    monkeypatch.setattr(
        unbound_utils, "validate_unbound_config", AsyncMock(return_value=(True, ""))
    )
    l3 = SimpleNamespace(
        install_block_chain=AsyncMock(return_value="GADNET_COND_BLOCK_x"),
        install_port_block=AsyncMock(return_value="GADNET_RD_BLOCK_x"),
        remove_block_chain=AsyncMock(return_value=True),
        remove_port_block=AsyncMock(return_value=True),
        list_installed_chains=AsyncMock(return_value=set()),
        get_ipset_members=AsyncMock(return_value=["203.0.113.5"]),
        flush_unbound_domains=AsyncMock(return_value=True),
        flush_conntrack=AsyncMock(return_value=True),
        has_recent_flow=AsyncMock(return_value=False),
    )
    for name in vars(l3):
        monkeypatch.setattr(cm, name, getattr(l3, name))
    zm = FakeZoneManager(zones=[_zone("trusted")], zone_for_ip="trusted")
    import api.network.zones.manager as zmod

    monkeypatch.setattr(zmod, "zone_manager", zm)
    monkeypatch.setattr(
        cm.ConditionalBlockManager, "_is_flat_mode", staticmethod(lambda: False)
    )
    monkeypatch.setattr(
        cm.ConditionalBlockManager,
        "_query_log_is_unbound",
        staticmethod(lambda: True),
    )
    monkeypatch.setattr(
        cm.ConditionalBlockManager,
        "_unbound_logs_queries",
        staticmethod(AsyncMock(return_value=True)),
    )

    mgr = cm.ConditionalBlockManager()
    mgr._initialized = True
    mgr._rpz_generator = FakeRpz(rpz_dir)
    mgr._safe_reload_unbound = AsyncMock(return_value=True)
    created_tasks: list = []
    real_schedule = mgr._schedule_timeout

    def _schedule(activation_id, seconds):
        real_schedule(activation_id, 3600)
        created_tasks.append(mgr._active_timers[activation_id])

    mgr._schedule_timeout = _schedule
    ns = SimpleNamespace(
        mgr=mgr,
        db=fake_db,
        audit=audit,
        l3=l3,
        zm=zm,
        conf=conf,
        conf_dir=conf_dir,
        rpz_dir=rpz_dir,
        sync=sync,
    )
    yield ns
    for t in created_tasks:
        t.cancel()
