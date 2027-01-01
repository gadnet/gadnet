from __future__ import annotations

import base64
import datetime as dt
import hashlib
import struct
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from api.admin.ssh import ca, keys


def _string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _ed25519_line(comment: str = "laptop") -> str:
    pub = ed25519.Ed25519PrivateKey.generate().public_key()
    line = pub.public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    return line.decode() + (f" {comment}" if comment else "")


def _sk_ed25519_line() -> str:
    raw = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    blob = _string(b"sk-ssh-ed25519@openssh.com") + _string(raw) + _string(b"ssh:")
    return "sk-ssh-ed25519@openssh.com " + base64.b64encode(blob).decode() + " yubikey"


def test_ed25519_line_parses_with_ssh_keygen_fingerprint() -> None:
    line = _ed25519_line("my laptop")
    parsed = keys.parse_public_key(line)
    blob = base64.b64decode(line.split()[1])
    expected = "SHA256:" + base64.b64encode(
        hashlib.sha256(blob).digest()
    ).decode().rstrip("=")
    assert parsed.algorithm == keys.ED25519
    assert parsed.fingerprint == expected
    assert parsed.comment == "my laptop"
    assert not parsed.security_key


def test_ecdsa_p256_and_security_keys_are_accepted() -> None:
    pub = ec.generate_private_key(ec.SECP256R1()).public_key()
    line = pub.public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    assert keys.parse_public_key(line.decode()).algorithm == keys.ECDSA_P256
    sk = keys.parse_public_key(_sk_ed25519_line())
    assert sk.algorithm == keys.SK_ED25519
    assert sk.security_key


@pytest.mark.parametrize(
    ("text", "code"),
    [
        ("", "empty"),
        ("ssh-ed25519", "malformed"),
        ("ssh-ed25519 !!!notbase64", "malformed"),
        ("ssh-dss AAAAB3NzaC1kc3M=", "algorithm_refused"),
        ("ecdsa-sha2-nistp384 AAAA", "algorithm_refused"),
        ('restrict,command="sh" ssh-ed25519 AAAA', "algorithm_refused"),
    ],
)
def test_refused_inputs_carry_a_stable_code(text: str, code: str) -> None:
    with pytest.raises(keys.SshKeyError) as err:
        keys.parse_public_key(text)
    assert err.value.code == code


def test_rsa_is_refused_whatever_its_size() -> None:
    pub = rsa.generate_private_key(public_exponent=65537, key_size=3072).public_key()
    line = pub.public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
    )
    with pytest.raises(keys.SshKeyError) as err:
        keys.parse_public_key(line.decode())
    assert err.value.code == "algorithm_refused"


def test_two_lines_and_mismatched_or_padded_blobs_are_refused() -> None:
    with pytest.raises(keys.SshKeyError) as err:
        keys.parse_public_key(_ed25519_line() + "\n" + _ed25519_line())
    assert err.value.code == "multiple_lines"
    blob = _ed25519_line().split()[1]
    with pytest.raises(keys.SshKeyError) as err:
        keys.parse_public_key("ecdsa-sha2-nistp256 " + blob)
    assert err.value.code == "type_mismatch"
    raw = base64.b64decode(blob) + b"\x00"
    with pytest.raises(keys.SshKeyError) as err:
        keys.parse_public_key("ssh-ed25519 " + base64.b64encode(raw).decode())
    assert err.value.code == "malformed"


def test_comment_keeps_only_safe_characters() -> None:
    assert keys.clean_comment('evil" from="0.0.0.0/0') == "evil from0.0.0.00"
    assert len(keys.clean_comment("x" * 200)) == keys.MAX_COMMENT


class FakeDB:
    def __init__(self) -> None:
        self.data: dict[str, Any] = {}

    async def get(self, key: str) -> Any:
        return self.data.get(key)

    async def set_nx(self, key: str, value: Any, expire: int | None = None) -> bool:
        if key in self.data:
            return False
        self.data[key] = value
        return True

    async def incr(self, key: str, amount: int = 1) -> int:
        self.data[key] = int(self.data.get(key, 0)) + amount
        return self.data[key]


@pytest.fixture
def ca_db(monkeypatch: pytest.MonkeyPatch) -> FakeDB:
    fake = FakeDB()
    monkeypatch.setattr(ca, "db", fake)
    return fake


@pytest.mark.asyncio
async def test_session_certificate_is_bound_and_minimal(ca_db: FakeDB) -> None:
    now = dt.datetime(2026, 10, 16, 12, 0, tzinfo=dt.UTC)
    issued = await ca.sign_session(
        _ed25519_line(""),
        principal="admin",
        source_address="192.168.5.20",
        minutes=60,
        issued_to="michal",
        now=now,
    )
    line = issued.certificate.rsplit(" ", 1)[0]
    cert = serialization.load_ssh_public_identity(line.encode())
    assert isinstance(cert, serialization.SSHCertificate)
    assert cert.type == serialization.SSHCertificateType.USER
    assert cert.valid_principals == [b"admin"]
    assert cert.critical_options == {b"source-address": b"192.168.5.20/32"}
    assert cert.extensions == {b"permit-pty": b""}
    assert cert.valid_before == int(now.timestamp()) + 3600
    assert cert.valid_after == int(now.timestamp()) - ca.VALID_AFTER_SKEW_SECONDS
    assert cert.key_id == f"gadnet:michal:{issued.serial}".encode()
    assert cert.serial == issued.serial
    cert.verify_cert_signature()
    authority = await ca.public_key()
    assert (
        cert.signature_key()
        .public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        )
        .decode()
        == authority
    )
    assert ca_db.data[ca.CA_KEY]["public"] == authority


@pytest.mark.asyncio
async def test_serials_never_repeat(ca_db: FakeDB) -> None:
    serials = {await ca.next_serial() for _ in range(50)}
    assert len(serials) == 50


@pytest.mark.asyncio
async def test_session_key_must_be_a_browser_key(ca_db: FakeDB) -> None:
    with pytest.raises(keys.SshKeyError):
        await ca.sign_session(
            _sk_ed25519_line(),
            principal="admin",
            source_address="192.168.5.20",
            minutes=15,
            issued_to="michal",
        )
