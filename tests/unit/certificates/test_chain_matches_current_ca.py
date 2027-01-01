from __future__ import annotations

import asyncio
import ssl
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.x509.oid import NameOID

from api.certificates import manager as mod

ROOT_DN = x509.Name(
    [
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "gadnet.pl Zero Trust Network"),
        x509.NameAttribute(NameOID.COMMON_NAME, "gadnet.pl Root CA"),
    ]
)
INT_DN = x509.Name(
    [
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "gadnet.pl Zero Trust Network"),
        x509.NameAttribute(NameOID.COMMON_NAME, "gadnet.pl Intermediate CA"),
    ]
)
LEAF_DN = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "gadnet.local")])


def _sign(
    subject, issuer, key, issuer_key, *, ca: bool, path_length=None, leaf_sans=None
):
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(
            x509.BasicConstraints(ca=ca, path_length=path_length), critical=True
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            False,
        )
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    else:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                leaf_sans or [x509.DNSName("admin.gadnet.lan")]
            ),
            critical=False,
        )
    algorithm = (
        None if isinstance(issuer_key, mldsa.MLDSA65PrivateKey) else hashes.SHA256()
    )
    return builder.sign(issuer_key, algorithm)


class _Pki:

    def __init__(self, *, leaf_sans=None, post_quantum=False) -> None:
        if post_quantum:
            self.root_key, self.int_key, self.leaf_key = (
                mldsa.MLDSA65PrivateKey.generate() for _ in range(3)
            )
        else:
            self.root_key = ec.generate_private_key(ec.SECP384R1())
            self.int_key = ec.generate_private_key(ec.SECP384R1())
            self.leaf_key = ec.generate_private_key(ec.SECP256R1())
        self.root = _sign(
            ROOT_DN, ROOT_DN, self.root_key, self.root_key, ca=True, path_length=1
        )
        self.intermediate = _sign(
            INT_DN, ROOT_DN, self.int_key, self.root_key, ca=True, path_length=0
        )
        self.leaf = _sign(
            LEAF_DN, INT_DN, self.leaf_key, self.int_key, ca=False, leaf_sans=leaf_sans
        )

    @staticmethod
    def pem(cert: x509.Certificate) -> bytes:
        from cryptography.hazmat.primitives import serialization

        return cert.public_bytes(serialization.Encoding.PEM)


def _install(tmp_path: Path, pki: _Pki, monkeypatch) -> Path:
    ca_dir = tmp_path / "ca"
    ca_dir.mkdir(exist_ok=True)
    root_path = ca_dir / "root_ca.crt"
    int_path = ca_dir / "intermediate_ca.crt"
    root_path.write_bytes(_Pki.pem(pki.root))
    int_path.write_bytes(_Pki.pem(pki.intermediate))
    monkeypatch.setattr(
        mod,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(root_ca_cert=root_path, intermediate_ca_cert=int_path),
    )
    return ca_dir


def _serve(tmp_path: Path, *certs: x509.Certificate) -> Path:
    path = tmp_path / "server.pem"
    path.write_bytes(b"".join(_Pki.pem(c) for c in certs))
    return path


def _server_context(tmp_path: Path, pki: _Pki) -> ssl.SSLContext:
    tmp_path.mkdir(exist_ok=True)
    certificate = _serve(tmp_path, pki.leaf, pki.intermediate)
    key = tmp_path / "server.key"
    key.write_bytes(
        pki.leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(certificate, key)
    return server_tls


def test_fullchain_from_the_installed_ca_is_accepted(tmp_path, monkeypatch):
    pki = _Pki()
    _install(tmp_path, pki, monkeypatch)
    served = _serve(tmp_path, pki.leaf, pki.intermediate)

    ok, reason = mod.chain_matches_current_ca(served)

    assert ok is True
    assert reason == ""


def test_leaf_from_a_previous_ca_generation_is_refused(tmp_path, monkeypatch):
    current, previous = _Pki(), _Pki()
    _install(tmp_path, current, monkeypatch)
    served = _serve(tmp_path, previous.leaf, previous.intermediate)

    ok, reason = mod.chain_matches_current_ca(served)

    assert ok is False
    assert "Intermediate CA currently on disk" in reason


def test_bundled_intermediate_from_another_generation_is_refused(tmp_path, monkeypatch):
    current, previous = _Pki(), _Pki()
    _install(tmp_path, current, monkeypatch)
    served = _serve(tmp_path, current.leaf, previous.intermediate)

    ok, reason = mod.chain_matches_current_ca(served)

    assert ok is False
    assert "different" in reason


def test_leaf_only_file_still_validates(tmp_path, monkeypatch):
    pki = _Pki()
    _install(tmp_path, pki, monkeypatch)
    served = _serve(tmp_path, pki.leaf)

    ok, _reason = mod.chain_matches_current_ca(served)

    assert ok is True


def test_missing_file_is_refused_with_a_reason(tmp_path, monkeypatch):
    pki = _Pki()
    _install(tmp_path, pki, monkeypatch)

    ok, reason = mod.chain_matches_current_ca(tmp_path / "absent.pem")

    assert ok is False
    assert "cannot read" in reason


def test_self_signed_certificate_is_refused(tmp_path, monkeypatch):
    pki = _Pki()
    _install(tmp_path, pki, monkeypatch)
    orphan = _Pki()
    served = _serve(tmp_path, orphan.root)

    ok, reason = mod.chain_matches_current_ca(served)

    assert ok is False
    assert reason


@pytest.mark.parametrize(
    ("files", "matches", "bundled"),
    [
        ("complete", True, True),
        ("leaf_only", True, False),
        ("replaced_ca", False, None),
        ("absent_ca", None, None),
        ("broken_pem", None, None),
    ],
)
async def test_assistant_reports_current_admin_certificate_signatures(
    tmp_path, monkeypatch, files, matches, bundled
):
    from api.admin.voice.status_reads import read_status

    pki = _Pki()
    ca_dir = _install(tmp_path, _Pki() if files == "replaced_ca" else pki, monkeypatch)
    if files == "absent_ca":
        (ca_dir / "intermediate_ca.crt").unlink()
    certs = (pki.leaf,) if files == "leaf_only" else (pki.leaf, pki.intermediate)
    saved = _serve(tmp_path, *certs)
    if files == "broken_pem":
        saved.write_bytes(b"private malformed file")
    monkeypatch.setattr(mod, "certificate_manager", SimpleNamespace(cert_path=saved))

    result = await read_status("get_admin_certificate_chain", "en")

    assert result.success is (matches is not None)
    assert result.details == {
        "matches_current_ca": matches,
        "includes_intermediate": bundled,
    }
    assert ("omits the intermediate" in result.message) is (bundled is False)
    assert ("could not be checked" in result.message) is (matches is None)
    assert str(tmp_path) not in result.model_dump_json()


@pytest.mark.parametrize(
    ("household", "hostname", "replace_root", "ip_san", "expected"),
    [
        (False, "admin.gadnet.lan", False, False, "verified"),
        (False, "admin.different.lan", False, False, "verification_failed"),
        (False, "admin.gadnet.lan", True, False, "verification_failed"),
        (True, "join.gadnet.lan", False, False, "verified"),
        (True, "join.gadnet.lan", False, True, "verified"),
        (True, "join.different.lan", False, False, "verification_failed"),
    ],
)
async def test_assistant_verifies_the_certificate_presented_by_a_live_tls_listener(
    tmp_path, monkeypatch, household, hostname, replace_root, ip_san, expected
):
    from api.admin.voice.status_reads import read_status
    from api.browser import listener
    from api.certificates import live_probe
    from api.onboarding import hosting

    leaf_sans = [x509.DNSName("join.gadnet.lan" if household else "admin.gadnet.lan")]
    if ip_san:
        leaf_sans.append(x509.IPAddress(ip_address("192.0.2.1")))
    pki = _Pki(leaf_sans=leaf_sans)
    ca_dir = _install(tmp_path, _Pki() if replace_root else pki, monkeypatch)
    server_tls = _server_context(tmp_path, pki)
    if household:
        server_tls.verify_mode = ssl.CERT_OPTIONAL
    server = await asyncio.start_server(
        lambda _reader, writer: writer.close(), "127.0.0.1", 0, ssl=server_tls
    )
    async with server:
        port = server.sockets[0].getsockname()[1]
        if household:
            monkeypatch.setattr(listener, "browser_api_port", lambda: port)
            monkeypatch.setattr(hosting, "onboarding_host", lambda: hostname)
        else:
            monkeypatch.setattr(live_probe, "MAIN_HTTPS_PORT", port)
            monkeypatch.setattr(
                live_probe, "router_hostname", lambda: hostname.removeprefix("admin.")
            )
        monkeypatch.setattr(
            live_probe,
            "get_internal_ca_manager",
            lambda: SimpleNamespace(root_ca_cert=ca_dir / "root_ca.crt"),
        )
        portal = "get_household_tls_status" if household else "get_admin_tls_status"
        result = await read_status(portal, "pl")
    assert result.success
    assert result.details["status"] == expected
    assert result.details["basis"] == "router_loopback"
    assert ("portalu domowników" in result.message) is household
    if expected == "verified":
        assert result.details["expires_at"] == pki.leaf.not_valid_after_utc.isoformat()
        fingerprint = pki.leaf.fingerprint(hashes.SHA256()).hex()
        assert result.details["fingerprint_sha256"] == fingerprint
        assert fingerprint in result.message and fingerprint not in result.speech_text
        if household:
            assert result.details["certificate_has_ip_sans"] is ip_san
            assert ("adres IP w polu SAN" in result.message) is ip_san
    else:
        assert "fingerprint_sha256" not in result.details


@pytest.mark.parametrize(
    ("mode", "expected", "configured", "language"),
    [
        ("pq", "verified", True, "en"),
        ("pq", "verified", False, "en"),
        ("wrong_root", "verification_failed", True, "en"),
        ("classical", "unexpected_certificate", False, "pl"),
        ("classical_without_pq_root", "unexpected_certificate", True, "en"),
    ],
)
async def test_live_pq_probe_checks_the_certificate_selected_by_sni(
    tmp_path, monkeypatch, mode, expected, configured, language
):
    from cryptography.exceptions import UnsupportedAlgorithm

    from api.admin.voice import protection_status
    from api.admin.voice.status_reads import read_status
    from api.certificates import live_probe, ssl_manager

    monkeypatch.setattr(
        protection_status, "_resolve_pq_listener_enabled", lambda: configured
    )
    hostname = "admin-pq.gadnet.lan"
    classical = _server_context(tmp_path / "classical", _Pki())
    pq_root = tmp_path / "pq-root.pem"
    if mode == "classical":
        pq_root.write_bytes(_Pki.pem(_Pki().root))
    elif mode in {"pq", "wrong_root"}:
        try:
            pki = _Pki(leaf_sans=[x509.DNSName(hostname)], post_quantum=True)
        except UnsupportedAlgorithm:
            pytest.skip("This cryptography build does not support ML-DSA")
        if ssl.OPENSSL_VERSION_INFO < (3, 5):
            pytest.skip("This SSL runtime does not support ML-DSA")
        pq_context = _server_context(tmp_path / "pq", pki)
        root = pki.root if mode == "pq" else _Pki().root
        pq_root.write_bytes(_Pki.pem(root))
        monkeypatch.setattr(ssl_manager, "_PQ_CONTEXT_REGISTRY", {})
        ssl_manager.install_pq_sni_callback(
            classical, pq_context, frozenset({hostname})
        )
    server = await asyncio.start_server(
        lambda _reader, writer: writer.close(), "127.0.0.1", 0, ssl=classical
    )
    async with server:
        monkeypatch.setattr(
            live_probe, "MAIN_HTTPS_PORT", server.sockets[0].getsockname()[1]
        )
        monkeypatch.setattr(
            live_probe,
            "get_config",
            lambda: SimpleNamespace(
                security=SimpleNamespace(CA_PQ_SERVER_HOSTNAME=hostname)
            ),
        )
        monkeypatch.setattr(
            live_probe,
            "get_internal_ca_manager",
            lambda: SimpleNamespace(pq_root_ca_cert=pq_root),
        )
        result = await read_status("get_pq_tls_status", language)
    assert result.success
    assert result.details["status"] == expected
    assert result.details["pq_listener_configured"] is configured
    if not configured:
        assert ("disabled" if language == "en" else "wyłączone") in result.message
    assert ("fingerprint_sha256" in result.details) is (expected == "verified")
    if expected == "verified":
        assert result.details["signature"] == "ML-DSA-65"


@pytest.mark.parametrize("group", ["X25519", "X25519MLKEM768"])
async def test_group_capture_observes_the_group_in_a_real_tls13_handshake(
    tmp_path, group
):
    import shutil

    from api.certificates.tls_groups import (
        install_negotiated_group_capture,
        negotiated_group,
    )

    openssl = shutil.which("openssl")
    if not openssl or (group == "X25519MLKEM768" and ssl.OPENSSL_VERSION_INFO < (3, 5)):
        pytest.skip("This test requires an OpenSSL CLI supporting the selected group")
    pki = _Pki()
    server_tls = _server_context(tmp_path, pki)
    install_negotiated_group_capture(server_tls)
    observed = asyncio.get_running_loop().create_future()

    def observe(_reader, writer):
        observed.set_result(negotiated_group(writer.get_extra_info("ssl_object")))
        writer.close()

    async with await asyncio.start_server(
        observe, "127.0.0.1", 0, ssl=server_tls
    ) as server:
        port = server.sockets[0].getsockname()[1]
        command = await asyncio.create_subprocess_exec(
            openssl,
            "s_client",
            "-connect",
            f"127.0.0.1:{port}",
            "-tls1_3",
            "-groups",
            group,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            _, stderr = await asyncio.wait_for(command.communicate(), timeout=6)
            assert command.returncode == 0, stderr.decode()
            assert await asyncio.wait_for(observed, timeout=1) == group
        finally:
            if command.returncode is None:
                command.kill()
                await command.wait()
