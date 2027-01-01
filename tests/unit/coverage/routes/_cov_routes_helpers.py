from __future__ import annotations

import fnmatch
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


class FakeDB:

    def __init__(self) -> None:
        self.data: dict[str, Any] = {}
        self.expiry: dict[str, int | None] = {}
        self.users: dict[str, dict] = {}
        self.fail_on: set[str] = set()

    def _maybe_fail(self, op: str) -> None:
        if op in self.fail_on:
            raise RuntimeError(f"db {op} down")

    async def get(self, key: str) -> Any:
        self._maybe_fail("get")
        return self.data.get(key)

    async def mget(self, keys: list[str]) -> list[Any]:
        self._maybe_fail("mget")
        return [self.data.get(k) for k in keys]

    async def set(self, key: str, value: Any, expire: int | None = None, **_: Any):
        self._maybe_fail("set")
        self.data[key] = value
        self.expiry[key] = expire
        return True

    async def delete(self, key: str) -> int:
        self._maybe_fail("delete")
        return 1 if self.data.pop(key, None) is not None else 0

    async def exists(self, key: str) -> bool:
        self._maybe_fail("exists")
        return key in self.data

    async def scan(self, cursor: int = 0, match: str = "*", count: int = 100):
        self._maybe_fail("scan")
        keys = [k for k in self.data if fnmatch.fnmatchcase(k, match)]
        return 0, keys

    async def get_user_safe(self, username: str) -> dict | None:
        return self.users.get(username)


class PagedScanDB(FakeDB):

    async def scan(self, cursor: int = 0, match: str = "*", count: int = 100):
        keys = sorted(k for k in self.data if fnmatch.fnmatchcase(k, match))
        if not keys:
            return 0, []
        idx = int(cursor)
        nxt = idx + 1 if idx + 1 < len(keys) else 0
        return nxt, [keys[idx]]


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _key_usage(ca: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=True,
        key_cert_sign=ca,
        crl_sign=ca,
        key_encipherment=False,
        content_commitment=False,
        data_encipherment=False,
        key_agreement=False,
        encipher_only=False,
        decipher_only=False,
    )


class TestPKI:

    __test__ = False

    def __init__(
        self,
        ca_dir: Path,
        *,
        root_days: int = 3650,
        intermediate_days: int = 1825,
        name_constraints: bool = True,
    ) -> None:
        self.ca_dir = ca_dir
        now = datetime.now(UTC)
        self.root_key = ec.generate_private_key(ec.SECP256R1())
        self.root_cert = (
            x509.CertificateBuilder()
            .subject_name(_name("GADNET Test Root CA"))
            .issuer_name(_name("GADNET Test Root CA"))
            .public_key(self.root_key.public_key())
            .serial_number(1)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=root_days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=1), True)
            .add_extension(_key_usage(True), True)
            .sign(self.root_key, hashes.SHA256())
        )
        self.int_key = ec.generate_private_key(ec.SECP256R1())
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name("GADNET Test Intermediate CA"))
            .issuer_name(self.root_cert.subject)
            .public_key(self.int_key.public_key())
            .serial_number(2)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=intermediate_days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(_key_usage(True), True)
        )
        if name_constraints:
            import ipaddress

            builder = builder.add_extension(
                x509.NameConstraints(
                    permitted_subtrees=[
                        x509.DNSName("gadnet.lan"),
                        x509.IPAddress(ipaddress.ip_network("192.168.0.0/16")),
                    ],
                    excluded_subtrees=None,
                ),
                critical=True,
            )
        self.int_cert = builder.sign(self.root_key, hashes.SHA256())
        self.leaf_key = ec.generate_private_key(ec.SECP256R1())
        import ipaddress

        self.leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(_name("admin.gadnet.lan"))
            .issuer_name(self.int_cert.subject)
            .public_key(self.leaf_key.public_key())
            .serial_number(0x1234)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=90))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(
                x509.SubjectAlternativeName(
                    [
                        x509.DNSName("admin.gadnet.lan"),
                        x509.IPAddress(ipaddress.ip_address("192.168.1.1")),
                    ]
                ),
                critical=False,
            )
            .sign(self.int_key, hashes.SHA256())
        )

    @staticmethod
    def pem(cert: x509.Certificate) -> bytes:
        return cert.public_bytes(serialization.Encoding.PEM)

    def write(self, *, root=True, intermediate=True, intermediate_key=True) -> None:
        self.ca_dir.mkdir(parents=True, exist_ok=True)
        if root:
            (self.ca_dir / "root_ca.crt").write_bytes(self.pem(self.root_cert))
        if intermediate:
            (self.ca_dir / "intermediate_ca.crt").write_bytes(self.pem(self.int_cert))
        if intermediate_key:
            (self.ca_dir / "intermediate_ca.key").write_bytes(
                self.int_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )

    def write_server_chain(self, path: Path, *, with_intermediate=True) -> Path:
        data = self.pem(self.leaf_cert)
        if with_intermediate:
            data += self.pem(self.int_cert)
        path.write_bytes(data)
        return path

    def crl(self, issuer: str = "root", *, next_update_hours: float | None = 48):
        key = self.root_key if issuer == "root" else self.int_key
        cert = self.root_cert if issuer == "root" else self.int_cert
        now = datetime.now(UTC)
        b = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(cert.subject)
            .last_update(now - timedelta(hours=6))
        )
        if next_update_hours is not None:
            b = b.next_update(now + timedelta(hours=next_update_hours))
        return b.sign(key, hashes.SHA256())

    def write_crl(self, name: str, issuer: str = "root", **kw) -> Path:
        path = self.ca_dir / name
        path.write_bytes(
            self.crl(issuer, **kw).public_bytes(serialization.Encoding.DER)
        )
        return path


class FakeCAManager:

    def __init__(self, pki: TestPKI) -> None:
        self.pki = pki
        self.ca_dir = pki.ca_dir
        self.recorded: list[tuple[int, dict]] = []
        self.ledger: dict[int, dict] = {}
        self.revoked: dict[str, list[dict]] = {"intermediate": [], "root": []}
        self.crl_calls: list[str] = []
        self.lookup_error: Exception | None = None
        self.load_calls = 0

    def _load_private_key_with_migration(self, path: Path):
        self.load_calls += 1
        return serialization.load_pem_private_key(Path(path).read_bytes(), None)

    def _record_issued_certificate(self, serial: int, row: dict) -> None:
        self.recorded.append((serial, row))

    def get_ca_certificate(self) -> str:
        return self.pki.pem(self.pki.root_cert).decode()

    async def get_certificate_by_serial(self, serial: int, *, strict: bool = False):
        if self.lookup_error is not None:
            raise self.lookup_error
        return self.ledger.get(serial)

    async def _get_revoked_certificates_for_crl(
        self, ca_type: str, *, strict: bool = False
    ):
        return list(self.revoked.get(ca_type, []))

    async def generate_crl(self, ca_type: str):
        self.crl_calls.append(ca_type)
        name = "root_ca.crl" if ca_type == "root" else "intermediate_ca.crl"
        self.pki.write_crl(name, issuer=ca_type)


class AuditRecorder:

    def __init__(self, fail: bool = False) -> None:
        self.events: list[dict] = []
        self.fail = fail

    async def _record(self, **kwargs):
        if self.fail:
            raise RuntimeError("audit store down")
        self.events.append(kwargs)

    async def log_event(self, **kwargs):
        await self._record(**kwargs)

    async def log_security_event(self, **kwargs):
        await self._record(**kwargs)

    async def log_authorization_failure(self, **kwargs):
        await self._record(event_type="authorization_failure", **kwargs)

    def types(self) -> list[str]:
        return [e.get("event_type") for e in self.events]
