from __future__ import annotations

import datetime as _dt
import fnmatch
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class FakeDb:

    def __init__(self) -> None:
        self.store: dict[str, Any] = {}
        self.sets: dict[str, set] = {}
        self.expires: dict[str, Any] = {}
        self.durable: dict[str, Any] = {}
        self.lua_result: Any = 1
        self.lua_calls: list[dict] = []
        self.fail_get = False

    async def get(self, key, default=None, **_kw):
        if self.fail_get:
            raise RuntimeError("db down")
        return self.store.get(key, default)

    async def mget(self, keys):
        return [await self.get(key) for key in keys]

    async def set(self, key, value, expire=None, durable=True, **_kw):
        self.store[key] = value
        self.expires[key] = expire
        self.durable[key] = durable
        return True

    async def setex(self, key, ttl, value):
        self.store[key] = value
        self.expires[key] = ttl
        return True

    async def delete(self, *keys):
        removed = 0
        for key in keys:
            if self.store.pop(key, None) is not None:
                removed += 1
        return removed

    async def confirm_durable_keyset(self, pattern, keys):
        return set(keys) == {key for key in self.store if fnmatch.fnmatch(key, pattern)}

    async def confirm_durable_value(self, key, value):
        return key not in self.store if value is None else self.store.get(key) == value

    async def read_durable_records(self, key):
        row = await self.get(key)
        if (
            not isinstance(row, dict)
            or await self.confirm_durable_value(key, row) is not True
        ):
            return None
        return dict(row), dict(row)

    async def claim_durable(self, key, value):
        if not isinstance(value, dict):
            raise ValueError("Durable claims require a structured record")
        if key in self.store:
            return self.store[key] == value and self.expires.get(key) is None
        self.store[key] = dict(value)
        self.expires[key] = None
        self.durable[key] = True
        return True

    async def set_durable(self, key, value, expire=None):
        if await self.set(key, value, expire=expire) is not True:
            return False
        return await self.confirm_durable_value(key, value) is True

    async def delete_durable(self, key):
        await self.delete(key)
        return key not in self.store

    async def delete_matching_durable(self, key, expected):
        if key in self.store and self.store[key] != expected:
            return False
        return await self.delete_durable(key)

    async def exists(self, key):
        return key in self.store

    async def keys(self, pattern="*", **_kw):
        return [k for k in list(self.store) if fnmatch.fnmatch(k, pattern)]

    async def scan(self, cursor=0, match="*", count=100):
        keys = sorted(k for k in self.store if fnmatch.fnmatch(k, match))
        return 0, keys

    async def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)
        return len(members)

    async def srem(self, key, *members):
        self.sets.get(key, set()).difference_update(members)
        return len(members)

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def zrem(self, key, *members):
        return 0

    async def incr(self, key, amount=1):
        self.store[key] = int(self.store.get(key, 0)) + amount
        return self.store[key]

    async def expire(self, key, ttl):
        self.expires[key] = ttl
        return key in self.store

    async def execute_lua(self, script, keys=None, args=None):
        self.lua_calls.append({"keys": keys, "args": args})
        if self.lua_result == 1:
            import json

            self.store[keys[0]] = json.loads(args[1])
            self.store[keys[1]] = json.loads(args[2])
        return self.lua_result


def now() -> _dt.datetime:
    return _dt.datetime.now(_dt.UTC)


def make_ec_key():
    return ec.generate_private_key(ec.SECP256R1())


def make_ca(cn: str = "Test Root CA", key=None, days: int = 365):
    key = key or make_ec_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now() - _dt.timedelta(days=1))
        .not_valid_after(now() + _dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False
        )
        .sign(key, hashes.SHA256())
    )
    return cert, key


def make_leaf(
    issuer_cert,
    issuer_key,
    cn: str = "device.test",
    days: int = 30,
    not_before_days: int = -1,
    san: list[str] | None = None,
    client: bool = True,
    key=None,
    serial: int | None = None,
):
    key = key or make_ec_key()
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(now() + _dt.timedelta(days=not_before_days))
        .not_valid_after(now() + _dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(
            x509.ExtendedKeyUsage(
                [
                    (
                        ExtendedKeyUsageOID.CLIENT_AUTH
                        if client
                        else ExtendedKeyUsageOID.SERVER_AUTH
                    )
                ]
            ),
            False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            False,
        )
    )
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in san]), False
        )
    cert = builder.sign(issuer_key, hashes.SHA256())
    return cert, key


def pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def key_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def write(path: Path, data: bytes | str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        data = data.encode()
    path.write_bytes(data)
    return path


class CmdResult:

    def __init__(self, return_code=0, stdout="", stderr="", success=None):
        self.return_code = return_code
        self.returncode = return_code
        self.stdout = stdout
        self.stderr = stderr
        self.success = (return_code == 0) if success is None else success


import pytest  # noqa: E402


@pytest.fixture
def cov_audit(monkeypatch):
    from unittest.mock import AsyncMock

    from api.infrastructure.logging import audit_logger as al

    mock = AsyncMock()
    monkeypatch.setattr(al.audit_logger, "log_security_event", mock)
    return mock


@pytest.fixture
def cov_ca(tmp_path, monkeypatch, cov_audit):
    from unittest.mock import AsyncMock

    from api.certificates import device_identity
    from api.certificates import internal_ca as ic

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        device_identity,
        "ensure_device_identity",
        AsyncMock(return_value={"action": "skipped", "warnings": []}),
    )
    mgr = ic.InternalCAManager()
    monkeypatch.setattr(mgr, "_ensure_pq_ca_chain", AsyncMock())
    monkeypatch.setattr(ic, "_internal_ca_manager_instance", mgr)
    return mgr


@pytest.fixture
async def cov_ready_ca(cov_ca):
    result = await cov_ca.ensure_ca_infrastructure()
    assert result["success"] is True
    return cov_ca


def csr_pem(cn="nas.lan", sans=None, key=None) -> str:
    key = key or make_ec_key()
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn else [])
    )
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), False
        )
    return (
        builder.sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.PEM)
        .decode()
    )
