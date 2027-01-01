from __future__ import annotations

import base64
import binascii
import hmac
from collections.abc import Sequence
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7


def encode_pkcs7_certs_only_b64(certs: Sequence[x509.Certificate]) -> bytes:
    cert_list = list(certs)
    if not cert_list:
        raise ValueError("At least one certificate is required")
    der = pkcs7.serialize_certificates(cert_list, serialization.Encoding.DER)
    return base64.encodebytes(der)


def decode_pkcs10_b64(
    raw: bytes, *, max_bytes: int = 16384
) -> x509.CertificateSigningRequest:
    if not raw or len(raw) > max_bytes:
        raise ValueError("CSR payload empty or exceeds size limit")

    compact = b"".join(raw.split())
    if not compact or b"-----BEGIN" in compact:
        raise ValueError("Expected base64-encoded DER PKCS#10 CSR")

    try:
        der = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid base64 CSR payload") from exc

    if not der or len(der) > max_bytes:
        raise ValueError("Invalid decoded CSR length")

    try:
        csr = x509.load_der_x509_csr(der)
    except (ValueError, TypeError) as exc:
        raise ValueError(f"Malformed PKCS#10 CSR: {exc}") from exc

    if not csr.is_signature_valid:
        raise ValueError("CSR proof-of-possession signature verification failed")
    sig_hash = csr.signature_hash_algorithm
    if isinstance(sig_hash, (hashes.MD5, hashes.SHA1)):
        raise ValueError(
            "CSR uses an insecure signature hash algorithm (MD5/SHA-1 not permitted)"
        )
    return csr


def verify_tls_channel_binding_if_present(
    csr: x509.CertificateSigningRequest, ssl_object: Any
) -> None:
    try:
        attr = csr.attributes.get_attribute_for_oid(
            x509.oid.AttributeOID.CHALLENGE_PASSWORD
        )
    except x509.AttributeNotFound:
        return

    if ssl_object is None:
        return

    tls_version = None
    ver_fn = getattr(ssl_object, "version", None)
    if callable(ver_fn):
        tls_version = ver_fn()

    if tls_version == "TLSv1.3":
        return

    get_cb = getattr(ssl_object, "get_channel_binding", None)
    if not callable(get_cb):
        return
    try:
        tls_unique = get_cb("tls-unique")
    except Exception:
        tls_unique = None
    if not isinstance(tls_unique, (bytes, bytearray)) or not tls_unique:
        return

    expected_b64 = base64.b64encode(bytes(tls_unique))
    presented = bytes(attr.value).strip()
    if not hmac.compare_digest(presented, expected_b64):
        raise ValueError("TLS channel binding (tls-unique) mismatch")


def _der_len(length: int) -> bytes:
    if length < 128:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(value)) + value


def _oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        if part == 0:
            out.append(0)
            continue
        groups: list[int] = []
        while part:
            groups.append(part & 0x7F)
            part >>= 7
        for idx, g in enumerate(reversed(groups)):
            out.append(g | (0x80 if idx < len(groups) - 1 else 0))
    return _der(0x06, bytes(out))


def build_csrattrs_b64(*, pq: bool = False) -> bytes:
    if pq:
        items = [_oid("2.16.840.1.101.3.4.3.18")]
    else:
        items = [
            _oid("1.2.840.10045.3.1.7"),
            _oid("1.3.132.0.34"),
            _oid("1.2.840.10045.4.3.2"),
        ]
    seq = _der(0x30, b"".join(items))
    return base64.encodebytes(seq)


__all__ = [
    "build_csrattrs_b64",
    "decode_pkcs10_b64",
    "encode_pkcs7_certs_only_b64",
    "verify_tls_channel_binding_if_present",
]
