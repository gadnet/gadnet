from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import ssl
import struct
from typing import Literal

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from pydantic import BaseModel, ConfigDict, Field, model_validator

IDENTITY_KIND = {"https": "tls", "ssh": "ssh", "sftp": "ssh"}
IDENTITY_REQUIRED = frozenset({"ssh", "sftp"})

_CLIENT_VERSION = b"SSH-2.0-GADNET_identity_probe"
_KEX = ("curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256")
HOST_KEY_ALGORITHMS = (
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
)
_CIPHERS = "aes128-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com"
_MACS = "hmac-sha2-256-etm@openssh.com,hmac-sha2-256,hmac-sha2-512"
_MSG_KEXINIT, _MSG_KEX_ECDH_INIT, _MSG_KEX_ECDH_REPLY = 20, 30, 31


class ProbeFailed(Exception):
    pass


class IdentityPin(BaseModel):

    model_config = ConfigDict(extra="forbid")
    kind: Literal["tls", "ssh"]
    sha256: str = Field(pattern=r"^([0-9a-f]{64}|SHA256:[A-Za-z0-9+/]{43})$")
    algorithm: str | None = Field(default=None, max_length=40)
    subject: str | None = Field(default=None, max_length=256)
    not_after: str | None = Field(default=None, max_length=40)

    @model_validator(mode="after")
    def fingerprint_matches_kind(self) -> IdentityPin:
        if self.kind == "tls" and (
            self.sha256.startswith("SHA256:") or self.algorithm is not None
        ):
            raise ValueError("TLS identity is a hex SHA-256 of the leaf")
        if self.kind == "ssh" and (
            not self.sha256.startswith("SHA256:")
            or self.algorithm not in HOST_KEY_ALGORITHMS
        ):
            raise ValueError("SSH identity needs an OpenSSH fingerprint and algorithm")
        return self


def probe_timeout_seconds() -> int:
    from .remote_config import probe_timeout_seconds as configured

    return configured()


def ssh_fingerprint(blob: bytes) -> str:
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return "SHA256:" + digest


def _tls_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def describe_leaf(der: bytes) -> IdentityPin:
    certificate = x509.load_der_x509_certificate(der)
    return IdentityPin(
        kind="tls",
        sha256=hashlib.sha256(der).hexdigest(),
        subject=certificate.subject.rfc4514_string()[:256] or None,
        not_after=certificate.not_valid_after_utc.isoformat(),
    )


async def probe_tls(address: str, port: int) -> IdentityPin:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(address, port, ssl=_tls_context()),
        probe_timeout_seconds(),
    )
    try:
        der = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        if not der:
            raise ProbeFailed("no_certificate")
        return describe_leaf(der)
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 2)
        except (OSError, TimeoutError, ssl.SSLError):
            pass


def _string(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def _mpint(value: bytes) -> bytes:
    value = value.lstrip(b"\x00")
    if value and value[0] & 0x80:
        value = b"\x00" + value
    return _string(value)


def _name_list(names) -> bytes:
    return _string(
        ",".join(names).encode() if not isinstance(names, str) else names.encode()
    )


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.offset = data, 0

    def take(self, count: int) -> bytes:
        if count < 0 or self.offset + count > len(self.data):
            raise ProbeFailed("malformed_ssh_packet")
        chunk = self.data[self.offset : self.offset + count]
        self.offset += count
        return chunk

    def uint32(self) -> int:
        return int(struct.unpack(">I", self.take(4))[0])

    def string(self) -> bytes:
        return self.take(self.uint32())

    def names(self) -> list[str]:
        return self.string().decode("ascii", "replace").split(",")


def _packet(payload: bytes) -> bytes:
    padding_length = 8 - (len(payload) + 5) % 8
    if padding_length < 4:
        padding_length += 8
    body = bytes([padding_length]) + payload + os.urandom(padding_length)
    return struct.pack(">I", len(body)) + body


async def _read_packet(reader: asyncio.StreamReader) -> bytes:
    length = struct.unpack(">I", await reader.readexactly(4))[0]
    if not 5 <= length <= 65536:
        raise ProbeFailed("malformed_ssh_packet")
    body = await reader.readexactly(length)
    padding_length = body[0]
    if padding_length + 1 > length:
        raise ProbeFailed("malformed_ssh_packet")
    return body[1 : length - padding_length]


async def _read_version(reader: asyncio.StreamReader) -> bytes:
    for _ in range(20):
        line = await reader.readline()
        if not line.endswith(b"\n") or len(line) > 255:
            raise ProbeFailed("not_ssh")
        line = line.rstrip(b"\r\n")
        if line.startswith(b"SSH-"):
            if not (line.startswith(b"SSH-2.0-") or line.startswith(b"SSH-1.99-")):
                raise ProbeFailed("ssh_version_unsupported")
            return line
    raise ProbeFailed("not_ssh")


def _choose(client: tuple[str, ...], server: list[str], reason: str) -> str:
    for name in client:
        if name in server:
            return name
    raise ProbeFailed(reason)


def _verify_host_signature(
    algorithm: str, blob: bytes, signature: bytes, h: bytes
) -> None:
    key = _Reader(blob)
    key_type = key.string().decode()
    sig = _Reader(signature)
    sig_type = sig.string().decode()
    sig_body = sig.string()
    if sig_type != algorithm:
        raise ProbeFailed("ssh_signature_invalid")
    try:
        if key_type == "ssh-ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(key.string()).verify(sig_body, h)
        elif key_type.startswith("ecdsa-sha2-"):
            curve_name = key.string().decode()
            curve, digest = {
                "nistp256": (ec.SECP256R1(), hashes.SHA256()),
                "nistp384": (ec.SECP384R1(), hashes.SHA384()),
                "nistp521": (ec.SECP521R1(), hashes.SHA512()),
            }[curve_name]
            public = ec.EllipticCurvePublicKey.from_encoded_point(curve, key.string())
            parts = _Reader(sig_body)
            r = int.from_bytes(parts.string(), "big")
            s = int.from_bytes(parts.string(), "big")
            from cryptography.hazmat.primitives.asymmetric.utils import (
                encode_dss_signature,
            )

            public.verify(encode_dss_signature(r, s), h, ec.ECDSA(digest))
        elif key_type == "ssh-rsa":
            e = int.from_bytes(key.string(), "big")
            n = int.from_bytes(key.string(), "big")
            digest = hashes.SHA512() if algorithm == "rsa-sha2-512" else hashes.SHA256()
            rsa.RSAPublicNumbers(e, n).public_key().verify(
                sig_body, h, padding.PKCS1v15(), digest
            )
        else:
            raise ProbeFailed("ssh_host_key_unsupported")
    except (InvalidSignature, KeyError, ValueError) as exc:
        raise ProbeFailed("ssh_signature_invalid") from exc


def _client_kexinit() -> bytes:
    return (
        bytes([_MSG_KEXINIT])
        + os.urandom(16)
        + _name_list(_KEX)
        + _name_list(HOST_KEY_ALGORITHMS)
        + _name_list(_CIPHERS)
        + _name_list(_CIPHERS)
        + _name_list(_MACS)
        + _name_list(_MACS)
        + _name_list("none")
        + _name_list("none")
        + _name_list("")
        + _name_list("")
        + b"\x00"
        + struct.pack(">I", 0)
    )


async def probe_ssh(address: str, port: int) -> IdentityPin:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(address, port), probe_timeout_seconds()
    )
    try:
        return await asyncio.wait_for(
            _ssh_exchange(reader, writer), probe_timeout_seconds()
        )
    except (asyncio.IncompleteReadError, ConnectionError) as exc:
        raise ProbeFailed("ssh_closed") from exc
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 2)
        except (OSError, TimeoutError):
            pass


async def _ssh_exchange(reader, writer) -> IdentityPin:
    writer.write(_CLIENT_VERSION + b"\r\n")
    client_kexinit = _client_kexinit()
    writer.write(_packet(client_kexinit))
    await writer.drain()
    server_version = await _read_version(reader)
    server_kexinit = await _read_packet(reader)
    if not server_kexinit or server_kexinit[0] != _MSG_KEXINIT:
        raise ProbeFailed("ssh_unexpected_message")
    lists = _Reader(server_kexinit[17:])
    server_kex, server_host_keys = lists.names(), lists.names()
    kex = _choose(_KEX, server_kex, "ssh_kex_unsupported")
    algorithm = _choose(
        HOST_KEY_ALGORITHMS, server_host_keys, "ssh_host_key_unsupported"
    )

    if kex.startswith("curve25519"):
        private = x25519.X25519PrivateKey.generate()
        q_c = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
    else:
        private_ec = ec.generate_private_key(ec.SECP256R1())
        q_c = private_ec.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
    writer.write(_packet(bytes([_MSG_KEX_ECDH_INIT]) + _string(q_c)))
    await writer.drain()

    for _ in range(8):
        payload = await _read_packet(reader)
        if payload and payload[0] == _MSG_KEX_ECDH_REPLY:
            break
        if not payload or payload[0] not in (2, 4):
            raise ProbeFailed("ssh_unexpected_message")
    else:
        raise ProbeFailed("ssh_unexpected_message")
    reply = _Reader(payload[1:])
    blob, q_s, signature = reply.string(), reply.string(), reply.string()
    try:
        if kex.startswith("curve25519"):
            shared = private.exchange(x25519.X25519PublicKey.from_public_bytes(q_s))
        else:
            peer = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), q_s)
            shared = private_ec.exchange(ec.ECDH(), peer)
    except ValueError as exc:
        raise ProbeFailed("ssh_kex_invalid") from exc
    exchange_hash = hashlib.sha256(
        _string(_CLIENT_VERSION)
        + _string(server_version)
        + _string(client_kexinit)
        + _string(server_kexinit)
        + _string(blob)
        + _string(q_c)
        + _string(q_s)
        + _mpint(shared)
    ).digest()
    _verify_host_signature(algorithm, blob, signature, exchange_hash)
    return IdentityPin(kind="ssh", sha256=ssh_fingerprint(blob), algorithm=algorithm)


async def probe(service: str, address: str, port: int) -> IdentityPin:
    kind = IDENTITY_KIND.get(service)
    if kind is None:
        raise ProbeFailed("identity_not_applicable")
    try:
        if kind == "tls":
            return await probe_tls(address, port)
        return await probe_ssh(address, port)
    except ProbeFailed:
        raise
    except (UnicodeError, ValueError) as exc:
        raise ProbeFailed("malformed_response") from exc
    except TimeoutError as exc:
        raise ProbeFailed("device_timeout") from exc
    except ssl.SSLError as exc:
        raise ProbeFailed("tls_failed") from exc
    except OSError as exc:
        raise ProbeFailed("device_unreachable") from exc
