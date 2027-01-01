from __future__ import annotations

import datetime
import os
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from api.certificates.client_ca_names import advertise_client_ca_names


@pytest.fixture
def server_pem(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Household CA")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "c.pem"
    key_path = tmp_path / "k.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


def _server_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.verify_mode = ssl.CERT_OPTIONAL
    ctx.load_verify_locations(cert)
    return ctx


def test_never_raises_and_leaves_the_context_alone_without_a_ca_file(server_pem):
    ctx = _server_context(*server_pem)
    assert advertise_client_ca_names(ctx, "/no/such/bundle.pem") is False
    assert ctx.verify_mode == ssl.CERT_OPTIONAL


@pytest.mark.skipif(os.name != "posix", reason="libssl is reached on POSIX only")
def test_the_handshake_still_completes_after_the_names_are_set(server_pem):
    cert, key = server_pem
    ctx = _server_context(cert, key)
    assert advertise_client_ca_names(ctx, cert) is True

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    errors: list[Exception] = []

    def serve() -> None:
        conn, _ = listener.accept()
        try:
            with ctx.wrap_socket(conn, server_side=True) as tls:
                assert tls.getpeercert() is None
                tls.sendall(b"ok")
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    thread = threading.Thread(target=serve)
    thread.start()
    client = ssl.create_default_context(cafile=cert)
    client.check_hostname = False
    with client.wrap_socket(socket.create_connection(listener.getsockname())) as tls:
        assert tls.recv(2) == b"ok"
    thread.join(5)
    listener.close()
    assert not errors


def test_the_household_listener_advertises_its_ca():
    from pathlib import Path

    source = Path("router/api/browser/listener.py").read_text(encoding="utf-8")
    assert "advertise_client_ca_names(" in source
