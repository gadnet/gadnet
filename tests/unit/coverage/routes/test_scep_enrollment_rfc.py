import asyncio
import hashlib
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.algorithms import AES128
from cryptography.hazmat.primitives.serialization import pkcs7
from test_cov_routes_scep import scep_env  # noqa: F401

from api.certificates import scep_cms as cms
from api.certificates import scep_enrollment as enrollment
from api.routes import scep


@pytest.fixture
def device(scep_env, monkeypatch):
    env = scep_env
    key = rsa.generate_private_key(65537, 2048)
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "device")])
        )
        .issuer_name(env.pki.int_cert.subject)
        .public_key(key.public_key())
        .serial_number(40)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=10))
        .sign(env.pki.int_key, hashes.SHA256())
    )
    issued = []

    async def sign_csr(pem, **kwargs):
        csr = x509.load_pem_x509_csr(pem.encode())
        assert kwargs["client_only"] and kwargs["override_common_name"] == "alice"
        leaf = (
            x509.CertificateBuilder()
            .subject_name(
                x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "alice")])
            )
            .issuer_name(env.pki.int_cert.subject)
            .public_key(csr.public_key())
            .serial_number(100 + len(issued))
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=10))
            .sign(env.pki.int_key, hashes.SHA256())
        )
        issued.append(leaf)
        return {
            "success": True,
            "certificate": leaf.public_bytes(serialization.Encoding.PEM).decode(),
        }

    monkeypatch.setattr(
        enrollment,
        "get_internal_ca_manager",
        lambda: SimpleNamespace(sign_csr=sign_csr),
    )
    return SimpleNamespace(env=env, key=key, cert=cert, issued=issued)


def request_for(
    device, challenge, *, nonce=b"s" * 16, ec_key=False, message_type=b"19"
):
    key = ec.generate_private_key(ec.SECP256R1()) if ec_key else device.key
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "untrusted-cn")])
        )
        .add_attribute(x509.oid.AttributeOID.CHALLENGE_PASSWORD, challenge.encode())
        .sign(key, hashes.SHA256())
    )
    envelope = (
        pkcs7.PKCS7EnvelopeBuilder()
        .set_data(csr.public_bytes(serialization.Encoding.DER))
        .add_recipient(device.env.ra)
        .set_content_encryption_algorithm(AES128)
        .encrypt(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary])
    )
    attrs = b"".join(
        sorted(
            [
                cms.attr(cms.CONTENT_TYPE, cms.oid(cms.DATA)),
                cms.attr(cms.DIGEST, cms.der(4, hashlib.sha256(envelope).digest())),
                cms.attr(cms.SCEP + "2", cms.der(0x13, message_type)),
                cms.attr(cms.SCEP + "7", cms.der(0x13, b"transaction")),
                cms.attr(cms.SCEP + "5", cms.der(4, nonce)),
            ]
        )
    )
    digest = cms.seq(cms.oid(cms.SHA256), cms.der(5, b""))
    signature = device.key.sign(
        cms.der(0x31, attrs), padding.PKCS1v15(), hashes.SHA256()
    )
    signer = cms.seq(
        cms.integer(1),
        cms.seq(
            device.cert.issuer.public_bytes(), cms.integer(device.cert.serial_number)
        ),
        digest,
        cms.der(0xA0, attrs),
        cms.seq(cms.oid(cms.RSA), cms.der(5, b"")),
        cms.der(4, signature),
    )
    raw = cms.seq(
        cms.oid(cms.SIGNED),
        cms.der(
            0xA0,
            cms.seq(
                cms.integer(1),
                cms.der(0x31, digest),
                cms.seq(cms.oid(cms.DATA), cms.der(0xA0, cms.der(4, envelope))),
                cms.der(0xA0, device.cert.public_bytes(serialization.Encoding.DER)),
                cms.der(0x31, signer),
            ),
        ),
    )
    return raw, csr


def verify_with_openssl(raw, tmp_path, detached=False):
    if not shutil.which("openssl"):
        pytest.skip("OpenSSL required for independent CMS verification")
    path = tmp_path / "message.der"
    path.write_bytes(raw)
    args = [
        "openssl",
        "cms",
        "-verify",
        "-inform",
        "DER",
        "-in",
        str(path),
        "-noverify",
        "-binary",
    ]
    if detached:
        empty = tmp_path / "empty"
        empty.write_bytes(b"")
        args += ["-content", str(empty)]
    result = subprocess.run(args, capture_output=True)
    assert result.returncode == 0, result.stderr.decode()
    return result.stdout


@pytest.mark.parametrize("ec_key", [False, True])
async def test_verified_cms_roundtrip_and_identical_request_retry(
    device, tmp_path, ec_key
):
    challenge = await scep.create_scep_challenge("alice")
    raw, csr = request_for(device, challenge.challenge_password, ec_key=ec_key)
    assert verify_with_openssl(raw, tmp_path) == cms.parse_request(raw).envelope
    replies = await asyncio.gather(enrollment.enroll(raw), enrollment.enroll(raw))
    assert replies[0] == replies[1] and len(device.issued) == 1
    content = verify_with_openssl(replies[0], tmp_path)
    bag = pkcs7.pkcs7_decrypt_der(content, device.cert, device.key, [])
    cert = pkcs7.load_der_pkcs7_certificates(bag)[0]
    assert cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) == csr.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert cms.attr(cms.SCEP + "6", cms.der(4, b"s" * 16)) in replies[0]
    different, _ = request_for(device, challenge.challenge_password, nonce=b"t" * 16)
    with pytest.raises(ValueError, match="consumed"):
        await enrollment.enroll(different)


async def test_invalid_signature_never_issues_or_consumes(device):
    challenge = await scep.create_scep_challenge("alice")
    raw, _ = request_for(device, challenge.challenge_password)
    with pytest.raises(InvalidSignature):
        await enrollment.enroll(raw[:-1] + bytes([raw[-1] ^ 1]))
    assert not device.issued
    assert (
        enrollment.challenge_key(challenge.challenge_password) + ":consumed"
        not in device.env.db.data
    )


def test_authenticated_failure_and_bounded_input(device, tmp_path):
    raw, _ = request_for(device, "unknown-password-123456789")
    reply = device.env.client.post("/scep?operation=PKIOperation", content=raw)
    assert reply.status_code == 200
    assert cms.attr(cms.SCEP + "3", cms.der(0x13, b"2")) in reply.content
    assert verify_with_openssl(reply.content, tmp_path, detached=True) == b""
    assert (
        device.env.client.post(
            "/scep?operation=PKIOperation", content=b"x" * 131073
        ).status_code
        == 422
    )
    assert not device.issued


def test_renewal_request_is_enabled_only_by_family_dns(device):
    raw, _ = request_for(device, "unused-on-renewal", message_type=b"17")
    with pytest.raises(ValueError, match="Unsupported SCEP request type"):
        cms.parse_request(raw)
    request = cms.parse_request(raw, allow_renewal=True)
    assert request.renewal
    assert request.signer == device.cert


@pytest.mark.parametrize(
    "data", [b"", b"\x30\x80", b"\x30\x81\x01x", b"\x30\x82\x01", b"x" * 262145]
)
def test_malformed_der_is_rejected(data):
    with pytest.raises(ValueError):
        cms.parse_request(data)
