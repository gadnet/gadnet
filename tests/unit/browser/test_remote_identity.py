from __future__ import annotations

import asyncio
import hashlib
import ssl
import struct
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.x509.oid import NameOID
from fastapi import HTTPException
from pydantic import ValidationError
from tests.unit.browser.conftest import FakeDb

from api.admin.routes import browser_remote
from api.browser import remote_identity as ri
from api.browser.remote_admission import AdmissionSnapshot
from api.browser.remote_config import IdentityProbeInput, ResourceInput


def _string(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def _host_key(kind):
    if kind == "ssh-ed25519":
        key = ed25519.Ed25519PrivateKey.generate()
        raw = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return key, _string(b"ssh-ed25519") + _string(raw)
    if kind == "ecdsa-sha2-nistp256":
        key = ec.generate_private_key(ec.SECP256R1())
        point = key.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
        )
        return key, _string(b"ecdsa-sha2-nistp256") + _string(b"nistp256") + _string(
            point
        )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()
    return key, (
        _string(b"ssh-rsa")
        + ri._mpint(numbers.e.to_bytes(4, "big"))
        + ri._mpint(numbers.n.to_bytes(256, "big"))
    )


def _sign(kind, key, h):
    if kind == "ssh-ed25519":
        return _string(b"ssh-ed25519") + _string(key.sign(h))
    if kind == "ecdsa-sha2-nistp256":
        r, s = decode_dss_signature(key.sign(h, ec.ECDSA(hashes.SHA256())))
        body = ri._mpint(r.to_bytes(33, "big")) + ri._mpint(s.to_bytes(33, "big"))
        return _string(b"ecdsa-sha2-nistp256") + _string(body)
    return _string(kind.encode()) + _string(
        key.sign(h, padding.PKCS1v15(), hashes.SHA512())
    )


async def _ssh_server(kind, *, forge=False, offer=None, banner_lines=0):
    key, blob = _host_key(kind)
    version = b"SSH-2.0-OpenSSH_9.9"

    async def handle(reader, writer):
        try:
            for i in range(banner_lines):
                writer.write(b"welcome line %d\r\n" % i)
            writer.write(version + b"\r\n")
            server_kexinit = (
                bytes([20])
                + b"\x00" * 16
                + ri._name_list(offer or ["curve25519-sha256"])
                + ri._name_list([kind])
                + b"".join(ri._name_list("aes128-ctr") for _ in range(2))
                + b"".join(ri._name_list("hmac-sha2-256") for _ in range(2))
                + ri._name_list("none") * 2
                + ri._name_list("") * 2
                + b"\x00"
                + struct.pack(">I", 0)
            )
            writer.write(ri._packet(server_kexinit))
            client_version = (await reader.readline()).rstrip(b"\r\n")
            client_kexinit = await ri._read_packet(reader)
            init = await ri._read_packet(reader)
            q_c = ri._Reader(init[1:]).string()
            private = x25519.X25519PrivateKey.generate()
            q_s = private.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            shared = private.exchange(x25519.X25519PublicKey.from_public_bytes(q_c))
            h = hashlib.sha256(
                _string(client_version)
                + _string(version)
                + _string(client_kexinit)
                + _string(server_kexinit)
                + _string(blob)
                + _string(q_c)
                + _string(q_s)
                + ri._mpint(shared)
            ).digest()
            signature = _sign(kind, key, b"forged" + h if forge else h)
            writer.write(
                ri._packet(
                    bytes([31]) + _string(blob) + _string(q_s) + _string(signature)
                )
            )
            await writer.drain()
            await reader.read()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1], blob


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"])
async def test_ssh_host_key_is_read_and_its_signature_verified(kind):
    server, port, blob = await _ssh_server(kind, banner_lines=2)
    async with server:
        pin = await ri.probe("ssh", "127.0.0.1", port)
    assert pin.kind == "ssh" and pin.algorithm == kind
    assert pin.sha256 == ri.ssh_fingerprint(blob)
    assert pin.sha256.startswith("SHA256:") and len(pin.sha256) == 50


@pytest.mark.asyncio
async def test_a_forged_host_signature_is_refused():
    server, port, _ = await _ssh_server("ssh-ed25519", forge=True)
    async with server:
        with pytest.raises(ri.ProbeFailed, match="ssh_signature_invalid"):
            await ri.probe("sftp", "127.0.0.1", port)


@pytest.mark.asyncio
async def test_a_server_without_a_shared_kex_is_refused():
    server, port, _ = await _ssh_server(
        "ssh-ed25519", offer=["diffie-hellman-group1-sha1"]
    )
    async with server:
        with pytest.raises(ri.ProbeFailed, match="ssh_kex_unsupported"):
            await ri.probe("ssh", "127.0.0.1", port)


@pytest.mark.asyncio
async def test_a_closed_port_is_unreachable():
    server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    server.close()
    await server.wait_closed()
    with pytest.raises(ri.ProbeFailed, match="device_unreachable"):
        await ri.probe("https", "127.0.0.1", port)


def _self_signed(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "nas.local")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "c.pem", tmp_path / "k.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert, cert_path, key_path


@pytest.mark.asyncio
async def test_tls_leaf_of_a_self_signed_device_is_read(tmp_path):
    cert, cert_path, key_path = _self_signed(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)

    async def handle(reader, writer):
        try:
            await reader.read()
        except (ConnectionError, ssl.SSLError):
            pass
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=context)
    async with server:
        pin = await ri.probe("https", "127.0.0.1", server.sockets[0].getsockname()[1])
    der = cert.public_bytes(serialization.Encoding.DER)
    assert pin.kind == "tls" and pin.sha256 == hashlib.sha256(der).hexdigest()
    assert pin.subject == "CN=nas.local" and pin.algorithm is None


@pytest.mark.asyncio
async def test_services_without_an_identity_are_not_probed():
    for service in ("http", "vnc", "smb", "rdp", "tcp"):
        with pytest.raises(ri.ProbeFailed, match="identity_not_applicable"):
            await ri.probe(service, "127.0.0.1", 1)


@pytest.mark.parametrize(
    "fields",
    [
        {"kind": "tls", "sha256": "SHA256:" + "A" * 43},
        {"kind": "tls", "sha256": "a" * 64, "algorithm": "ssh-ed25519"},
        {"kind": "ssh", "sha256": "a" * 64, "algorithm": "ssh-ed25519"},
        {"kind": "ssh", "sha256": "SHA256:" + "A" * 43},
        {"kind": "ssh", "sha256": "SHA256:" + "A" * 43, "algorithm": "ssh-dss"},
        {"kind": "tls", "sha256": "A" * 64},
    ],
)
def test_malformed_pins_are_rejected(fields):
    with pytest.raises(ValidationError):
        ri.IdentityPin(**fields)


MAC = "aa:bb:cc:dd:ee:ff"
SSH_PIN = {"kind": "ssh", "sha256": "SHA256:" + "A" * 43, "algorithm": "ssh-ed25519"}
TLS_PIN = {"kind": "tls", "sha256": "a" * 64}


def _resource(**changes):
    base = {
        "label": "NAS",
        "device_mac": MAC,
        "service": "ssh",
        "port": 22,
        "users": ["anna"],
    }
    return {**base, **changes}


def test_ssh_and_sftp_resources_need_a_pinned_host_key():
    for service in ("ssh", "sftp"):
        with pytest.raises(ValidationError):
            ResourceInput(**_resource(service=service))
        assert ResourceInput(**_resource(service=service, identity=SSH_PIN)).identity


def test_identity_must_fit_the_service():
    with pytest.raises(ValidationError):
        ResourceInput(**_resource(service="https", port=443, identity=SSH_PIN))
    with pytest.raises(ValidationError):
        ResourceInput(**_resource(service="vnc", port=5900, identity=TLS_PIN))
    assert ResourceInput(**_resource(service="https", port=443, identity=TLS_PIN))
    assert ResourceInput(**_resource(service="https", port=443)).identity is None
    for service in ("rdp", "vnc", "smb", "http", "tcp"):
        assert ResourceInput(**_resource(service=service, port=1)).identity is None


def _snapshot(zone="trusted", lease="192.168.20.10"):
    return AdmissionSnapshot(
        candidates=(
            [
                {
                    "device_mac": MAC,
                    "label": "nas",
                    "zone_id": zone,
                    "assignment_id": "a",
                    "assigned_at": "2026-10-01T10:00:00+00:00",
                    "current_ip": "192.168.20.10",
                }
            ]
            if zone != "isolation"
            else []
        ),
        leases={MAC: lease},
        router_addresses={"192.168.20.1"},
    )


@pytest.mark.asyncio
async def test_admin_reads_the_identity_at_the_current_lease_only():
    probed = AsyncMock(return_value=ri.IdentityPin(**SSH_PIN))
    admin = SimpleNamespace(username="root")
    with (
        patch.object(browser_remote, "db", FakeDb()),
        patch(
            "api.browser.remote_admission.snapshot", AsyncMock(return_value=_snapshot())
        ),
        patch("api.browser.remote_identity.probe", probed),
        patch.object(browser_remote, "audit", AsyncMock()),
    ):
        result = await browser_remote.read_identity(
            IdentityProbeInput(device_mac=MAC.upper(), service="ssh", port=22), admin
        )
    assert result == {
        "success": True,
        "identity": {**SSH_PIN, "subject": None, "not_after": None},
    }
    probed.assert_awaited_once_with("ssh", "192.168.20.10", 22)


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["isolation", "moved_lease", "router_ip"])
async def test_admin_probe_refuses_what_a_stream_would_refuse(state):
    snap = {
        "isolation": _snapshot(zone="isolation"),
        "moved_lease": _snapshot(lease="192.168.20.99"),
        "router_ip": AdmissionSnapshot(
            candidates=[{**_snapshot().candidates[0], "current_ip": "192.168.20.1"}],
            leases={MAC: "192.168.20.1"},
            router_addresses={"192.168.20.1"},
        ),
    }[state]
    probed = AsyncMock()
    with (
        patch.object(browser_remote, "db", FakeDb()),
        patch("api.browser.remote_admission.snapshot", AsyncMock(return_value=snap)),
        patch("api.browser.remote_identity.probe", probed),
    ):
        with pytest.raises(HTTPException) as refused:
            await browser_remote.read_identity(
                IdentityProbeInput(device_mac=MAC, service="https", port=443),
                SimpleNamespace(username="root"),
            )
    assert refused.value.status_code == 422
    probed.assert_not_awaited()


@pytest.mark.asyncio
async def test_a_failed_probe_answers_its_reason_code():
    with (
        patch.object(browser_remote, "db", FakeDb()),
        patch(
            "api.browser.remote_admission.snapshot", AsyncMock(return_value=_snapshot())
        ),
        patch(
            "api.browser.remote_identity.probe",
            AsyncMock(side_effect=ri.ProbeFailed("device_timeout")),
        ),
        patch.object(browser_remote, "audit", AsyncMock()),
    ):
        result = await browser_remote.read_identity(
            IdentityProbeInput(device_mac=MAC, service="https", port=443),
            SimpleNamespace(username="root"),
        )
    assert result == {"success": False, "error": "device_timeout"}


@pytest.mark.asyncio
async def test_a_pin_is_saved_only_after_the_router_read_it_there():
    fake = FakeDb()
    admin = SimpleNamespace(username="root")
    audit = AsyncMock()
    read = AsyncMock(return_value=ri.IdentityPin(**SSH_PIN))
    with (
        patch.object(browser_remote, "db", fake),
        patch(
            "api.browser.remote_admission.snapshot",
            AsyncMock(return_value=_snapshot()),
        ),
        patch("api.browser.remote_identity.probe", read),
        patch.object(browser_remote, "audit", audit),
    ):
        unread = ResourceInput(**_resource(identity=SSH_PIN))
        with pytest.raises(HTTPException) as refused:
            await browser_remote._identity_was_read(unread, None)
        assert refused.value.status_code == 422
        await browser_remote.read_identity(
            IdentityProbeInput(device_mac=MAC, service="ssh", port=22), admin
        )
        await browser_remote._identity_was_read(unread, None)
        moved = ResourceInput(**_resource(port=2222, identity=SSH_PIN))
        with pytest.raises(HTTPException):
            await browser_remote._identity_was_read(moved, None)
        saved = unread.model_dump(mode="json")
        await browser_remote._identity_was_read(unread, saved)
        details = audit.await_args.kwargs
        assert details["device_mac"] == MAC and details["port"] == 22
        assert details["fingerprint"] == SSH_PIN["sha256"]
        for _ in range(browser_remote.PROBE_RATE_LIMIT - 1):
            await browser_remote.read_identity(
                IdentityProbeInput(device_mac=MAC, service="ssh", port=22), admin
            )
        with pytest.raises(HTTPException) as limited:
            await browser_remote.read_identity(
                IdentityProbeInput(device_mac=MAC, service="ssh", port=22), admin
            )
        assert limited.value.status_code == 429


@pytest.mark.asyncio
async def test_a_device_answering_garbage_is_a_refusal_not_a_crash():
    async def handle(reader, writer):
        writer.write(b"SSH-2.0-x" + b"A" * 70000 + bytes([13, 10]))
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    async with server:
        with pytest.raises(ri.ProbeFailed):
            await ri.probe("ssh", "127.0.0.1", server.sockets[0].getsockname()[1])


@pytest.mark.asyncio
async def test_saved_ssh_fingerprint_reaches_redis_only_as_authenticated_ciphertext():
    import json

    from api.browser.remote_config import resource_key
    from api.core.database import RedisBackend
    from api.infrastructure.security.crypto_utils import CryptoUtils

    backend = RedisBackend()
    backend.client = AsyncMock()
    record = {
        "identity": {
            "kind": "ssh",
            "sha256": "SHA256:" + "A" * 43,
            "algorithm": "ssh-ed25519",
        }
    }
    key = resource_key("12345678-1234-4123-8123-123456789012")
    with patch.object(backend, "_connect", AsyncMock()):
        assert await backend.set(key, record)
    raw = backend.client.set.await_args.args[1]
    assert record["identity"]["sha256"] not in raw
    assert json.loads(CryptoUtils.decrypt_data(raw)) == record
