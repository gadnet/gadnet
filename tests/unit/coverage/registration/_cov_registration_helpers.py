from __future__ import annotations

import base64
import fnmatch
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID
from starlette.requests import Request


class FakeDb:

    use_redis = False
    redis_backend = None

    def __init__(self, users: dict[str, Any] | None = None) -> None:
        self.store: dict[str, Any] = {}
        self.sets: dict[str, set] = {}
        self.expires: dict[str, Any] = {}
        self.users: dict[str, Any] = dict(users or {})
        self.deleted_users: list[str] = []
        self.fail_get: set[str] = set()

    async def get(self, key, default=None, **_kwargs):
        if key in self.fail_get:
            raise RuntimeError(f"forced get failure: {key}")
        return self.store.get(key, default)

    async def set(self, key, value, expire=None, *, durable=True, **_kwargs):
        self.store[key] = value
        self.expires[key] = expire
        return True

    async def set_durable(self, key, value, expire=None):
        if await self.set(key, value, expire=expire) is not True:
            return False
        return await self.get(key) == value

    async def set_nx(self, key, value, expire=None):
        if key in self.store:
            return False
        self.store[key] = value
        self.expires[key] = expire
        return True

    async def delete_matching_primary(self, key, expected):
        if self.store.get(key) != expected:
            return self.store.get(key) is None
        await self.delete(key)
        return True

    async def mget_primary(self, keys):
        return await self.mget(keys)

    async def delete(self, key, *more):
        removed = 0
        for k in (key, *more):
            if self.store.pop(k, None) is not None:
                removed += 1
        return removed

    async def exists(self, key):
        return key in self.store

    async def mget(self, keys):
        return [self.store.get(k) for k in keys]

    async def keys(self, pattern="*", **_kwargs):
        return [k for k in self.store if fnmatch.fnmatch(k, pattern)]

    async def scan_keys(self, pattern="*", **_kwargs):
        return await self.keys(pattern)

    async def incr(self, key, amount=1):
        self.store[key] = int(self.store.get(key, 0) or 0) + amount
        return self.store[key]

    async def expire(self, key, ttl):
        self.expires[key] = ttl
        return key in self.store

    async def ttl(self, key):
        return int(self.expires.get(key) or -1) if key in self.store else -2

    async def smembers(self, key):
        return set(self.sets.get(key, set()))

    async def sadd(self, key, *members):
        self.sets.setdefault(key, set()).update(members)
        return len(members)

    async def get_user_safe(self, username):
        user = self.users.get(username)
        if user is not None:
            return user
        for row in self.users.values():
            if isinstance(row, dict) and row.get("uuid") == username:
                return row
        return None

    async def get_user_by_username(self, username):
        return await self.get_user_safe(username)

    async def delete_user_with_indexes(self, user_uuid):
        self.deleted_users.append(user_uuid)
        for name, row in list(self.users.items()):
            if row.get("uuid") == user_uuid:
                del self.users[name]
        return True


def install_db(monkeypatch, fake: FakeDb | None = None) -> FakeDb:
    from api.core import database as _database

    fake = fake or FakeDb()
    monkeypatch.setattr(_database, "_db_instance", fake)
    return fake


def make_request(
    path: str = "/registration/certificate/generate",
    *,
    method: str = "POST",
    ip: str = "192.168.5.20",
    host: str = "setup.gadnet.lan:8443",
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    query: str = "",
    scheme: str = "https",
    state: dict[str, Any] | None = None,
) -> Request:
    raw_headers = [(b"host", host.encode())]
    for name, value in (headers or {}).items():
        raw_headers.append((name.lower().encode(), value.encode()))
    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        raw_headers.append((b"cookie", cookie_str.encode()))
    authority = urlsplit(f"//{host}")
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "scheme": scheme,
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": query.encode(),
        "headers": raw_headers,
        "client": (ip, 50000),
        "server": (
            authority.hostname,
            authority.port or (443 if scheme == "https" else 80),
        ),
        "state": dict(state or {}),
    }
    return Request(scope)


def audit_mock() -> AsyncMock:
    mock = AsyncMock()
    mock.log_security_event = AsyncMock(return_value=None)
    mock.log_event = AsyncMock(return_value=None)
    return mock


def json_body(response) -> Any:
    return json.loads(bytes(response.body).decode())


_NOW = datetime.now(UTC)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca_cert(cn, issuer, key, issuer_key, path_len) -> x509.Certificate:
    return (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - timedelta(days=1))
        .not_valid_after(_NOW + timedelta(days=3650))
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=path_len), critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                key_encipherment=False,
                content_commitment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
        .sign(issuer_key, hashes.SHA256())
    )


def make_chain():
    root_key = ec.generate_private_key(ec.SECP384R1())
    inter_key = ec.generate_private_key(ec.SECP384R1())
    root = _ca_cert(
        "GADNET Test Root", _name("GADNET Test Root"), root_key, root_key, 1
    )
    inter = _ca_cert("GADNET Test Intermediate", root.subject, inter_key, root_key, 0)
    return root, root_key, inter, inter_key


def build_ca(tmp_path: Path):
    from api.certificates.internal_ca import InternalCAManager

    root, _root_key, inter, inter_key = make_chain()
    ca_dir = tmp_path / "ca"
    ca_dir.mkdir(parents=True, exist_ok=True)
    (ca_dir / "root_ca.crt").write_bytes(root.public_bytes(serialization.Encoding.PEM))
    (ca_dir / "intermediate_ca.crt").write_bytes(
        inter.public_bytes(serialization.Encoding.PEM)
    )
    (ca_dir / "intermediate_ca.key").write_bytes(
        inter_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    recorded: list[tuple[int, dict]] = []
    ca_manager = InternalCAManager()
    ca_manager.ca_dir = ca_dir
    ca_manager.intermediate_ca_cert = ca_dir / "intermediate_ca.crt"
    ca_manager.intermediate_ca_key = ca_dir / "intermediate_ca.key"
    ca_manager.root_ca_cert = ca_dir / "root_ca.crt"
    ca_manager.cert_db = ca_dir / "certificates.json"
    ca_manager._load_private_key_with_migration = (
        lambda path: serialization.load_pem_private_key(
            Path(path).read_bytes(), password=None
        )
    )
    ca_manager._record_issued_certificate = lambda serial, info: recorded.append(
        (serial, info)
    )
    return ca_manager, root, inter, recorded


def make_custom_csr(
    key: rsa.RSAPrivateKey | None = None,
    subject: str = "adminuser",
    challenge: str = "challenge-0123456789abcdef",
    *,
    pem: bool = False,
    bad_signature: bool = False,
) -> tuple[str, rsa.RSAPrivateKey]:
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    spki = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    signed = challenge + ("x" if bad_signature else "")
    signature = key.sign(signed.encode(), padding.PKCS1v15(), hashes.SHA256())
    data = json.dumps(
        {
            "publicKey": base64.b64encode(spki).decode(),
            "subject": subject,
            "challenge": challenge,
            "signature": base64.b64encode(signature).decode(),
        }
    )
    if pem:
        b64 = base64.b64encode(data.encode()).decode()
        data = (
            "-----BEGIN CERTIFICATE REQUEST-----\n"
            + b64
            + "\n-----END CERTIFICATE REQUEST-----"
        )
    return data, key


_RSA_KEY_CACHE: list[rsa.RSAPrivateKey] = []


def shared_rsa_key() -> rsa.RSAPrivateKey:
    if not _RSA_KEY_CACHE:
        _RSA_KEY_CACHE.append(
            rsa.generate_private_key(public_exponent=65537, key_size=2048)
        )
    return _RSA_KEY_CACHE[0]


def self_signed_cert(cn: str = "device", key=None, days: int = 30):
    key = key or ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - timedelta(days=1))
        .not_valid_after(_NOW + timedelta(days=days))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode(), cert, key


class _SslObject:
    def __init__(self, der):
        self._der = der

    def getpeercert(self, binary_form=False):
        return self._der


class _Transport:
    def __init__(self, der):
        self._der = der

    def get_extra_info(self, name):
        if name == "peercert":
            return {"subject": ()}
        if name == "ssl_object":
            return _SslObject(self._der)
        return None


def with_peer_cert(request, cert):
    request.scope["transport"] = _Transport(
        cert.public_bytes(serialization.Encoding.DER)
    )
    return request


def make_none_attestation(cred_id: bytes = b"tpm-credential-01") -> tuple[str, Any]:
    import hashlib
    import struct

    import cbor2

    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    cose = {
        1: 2,
        3: -7,
        -1: 1,
        -2: numbers.x.to_bytes(32, "big"),
        -3: numbers.y.to_bytes(32, "big"),
    }
    auth_data = (
        hashlib.sha256(b"gadnet.lan").digest()
        + bytes([0x45])
        + struct.pack(">I", 1)
        + b"\x00" * 16
        + struct.pack(">H", len(cred_id))
        + cred_id
        + cbor2.dumps(cose)
    )
    raw = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
    return base64.urlsafe_b64encode(raw).decode().rstrip("="), numbers
