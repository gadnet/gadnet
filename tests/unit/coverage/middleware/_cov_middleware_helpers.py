from __future__ import annotations

import asyncio
import fnmatch
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


class _FakePipe:
    def __init__(self, client: FakeRedisClient) -> None:
        self._client = client
        self._ops: list[tuple[str, tuple]] = []

    def __getattr__(self, name):
        def _queue(*args):
            self._ops.append((name, args))
            return self

        return _queue

    async def execute(self):
        results = []
        for name, args in self._ops:
            results.append(await getattr(self._client, name)(*args))
        self._ops.clear()
        return results


class FakeRedisClient:

    def __init__(self) -> None:
        self.zsets: dict[str, dict[str, float]] = {}
        self.values: dict[str, object] = {}
        self.ttls: dict[str, int] = {}

    async def zremrangebyscore(self, key, low, high):
        bucket = self.zsets.get(key, {})
        low_v = float("-inf") if low == "-inf" else float(low)
        high_v = float("inf") if high == "+inf" else float(high)
        doomed = [m for m, s in bucket.items() if low_v <= s <= high_v]
        for member in doomed:
            del bucket[member]
        return len(doomed)

    async def zcard(self, key):
        return len(self.zsets.get(key, {}))

    async def zrange(self, key, start, stop, withscores=False):
        items = sorted(self.zsets.get(key, {}).items(), key=lambda kv: kv[1])
        end = None if stop == -1 else stop + 1
        chosen = items[start:end]
        return chosen if withscores else [m for m, _ in chosen]

    async def zadd(self, key, mapping):
        self.zsets.setdefault(key, {}).update(mapping)
        return len(mapping)

    async def zcount(self, key, low, high):
        return sum(
            1 for s in self.zsets.get(key, {}).values() if float(low) <= s <= high
        )

    async def expire(self, key, seconds):
        self.ttls[key] = int(seconds)
        return True

    async def ttl(self, key):
        return self.ttls.get(key, -2)

    async def get(self, key):
        return self.values.get(key)

    async def incr(self, key):
        self.values[key] = int(self.values.get(key, 0)) + 1
        return self.values[key]

    def pipeline(self, transaction=True):
        return _FakePipe(self)


class FakeDb:

    def __init__(self, client: FakeRedisClient | None = None, redis_ok=True) -> None:
        self.store: dict[str, object] = {}
        self.expires: dict[str, int | None] = {}
        self.redis_backend = SimpleNamespace(client=client)
        self._redis_ok = redis_ok
        self._lock = asyncio.Lock()
        self.users: dict[str, dict] = {}

    async def _should_attempt_redis(self):
        return self._redis_ok

    def _get_operation_lock(self):
        return self._lock

    async def get(self, key, default=None):
        return self.store.get(key, default)

    async def set(self, key, value, expire=None, *, durable=True):
        self.store[key] = value
        self.expires[key] = expire
        return True

    async def set_nx(self, key, value, expire=None):
        if key in self.store:
            return False
        self.store[key] = value
        self.expires[key] = expire
        return True

    async def delete(self, key):
        return self.store.pop(key, None) is not None

    async def exists(self, key, *, include_fallback_on_miss=False):
        return key in self.store

    async def delete_many(self, keys):
        return [await self.delete(key) for key in keys]

    async def keys(self, pattern="*", *, include_ephemeral=False):
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    async def sadd(self, key, *members):
        bucket = self.store.setdefault(key, set())
        bucket.update(members)
        return len(members)

    async def expire(self, key, seconds):
        self.expires[key] = seconds
        return key in self.store

    async def get_user_safe(self, username):
        return self.users.get(username)


class RaisingDb(FakeDb):

    async def get(self, key, default=None):
        raise ConnectionError("redis down")

    async def set(self, key, value, expire=None, *, durable=True):
        raise ConnectionError("redis down")

    async def delete(self, key):
        raise ConnectionError("redis down")

    async def keys(self, pattern="*", *, include_ephemeral=False):
        raise ConnectionError("redis down")


def make_cert(
    *,
    common_name: str = "admin",
    days_valid: int = 1,
    not_before_offset: timedelta = timedelta(minutes=-1),
    serial: int | None = None,
    san_uri: str | None = None,
) -> tuple[str, str, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(now + not_before_offset)
        .not_valid_after(now + timedelta(days=days_valid))
    )
    if san_uri:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(san_uri)]),
            critical=False,
        )
    cert = builder.sign(key, hashes.SHA256())
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    return pem, str(cert.serial_number), cert
