from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.algorithms import AES128
from cryptography.hazmat.primitives.serialization import pkcs7

DATA = "1.2.840.113549.1.7.1"
SIGNED = "1.2.840.113549.1.7.2"
SHA256 = "2.16.840.1.101.3.4.2.1"
RSA = "1.2.840.113549.1.1.1"
CONTENT_TYPE = "1.2.840.113549.1.9.3"
DIGEST = "1.2.840.113549.1.9.4"
SCEP = "2.16.840.1.113733.1.9."


def der(tag: int, value: bytes) -> bytes:
    n = len(value)
    size = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    return (
        bytes([tag])
        + (bytes([n]) if n < 128 else bytes([128 + len(size)]) + size)
        + value
    )


def seq(*values: bytes) -> bytes:
    return der(0x30, b"".join(values))


def integer(n: int) -> bytes:
    raw = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    return der(2, (b"\0" if raw[0] & 128 else b"") + raw)


def oid(value: str) -> bytes:
    parts = list(map(int, value.split(".")))
    result = bytearray()
    for part in [40 * parts[0] + parts[1], *parts[2:]]:
        group = [part & 127]
        while part := part >> 7:
            group.insert(0, (part & 127) | 128)
        result.extend(group)
    return der(6, bytes(result))


@dataclass(frozen=True)
class Node:
    tag: int
    value: bytes

    @property
    def encoded(self) -> bytes:
        return der(self.tag, self.value)

    def children(self) -> list[Node]:
        return read(self.value)


def read(data: bytes) -> list[Node]:
    if len(data) > 262144:
        raise ValueError("CMS size limit")
    result = []
    offset = 0
    while offset < len(data):
        if len(result) >= 128 or offset + 2 > len(data):
            raise ValueError("Invalid DER sequence")
        tag, size = data[offset : offset + 2]
        offset += 2
        if tag & 31 == 31:
            raise ValueError("Unsupported DER tag")
        if size & 128:
            count = size & 127
            if (
                count == 0
                or count > 3
                or offset + count > len(data)
                or data[offset] == 0
            ):
                raise ValueError("Invalid DER length")
            size = int.from_bytes(data[offset : offset + count], "big")
            offset += count
            if size < 128:
                raise ValueError("Nonminimal DER length")
        if offset + size > len(data):
            raise ValueError("Truncated DER value")
        result.append(Node(tag, data[offset : offset + size]))
        offset += size
    return result


def one(data: bytes, tag: int) -> Node:
    nodes = read(data)
    if len(nodes) != 1 or nodes[0].tag != tag:
        raise ValueError("Unexpected CMS structure")
    return nodes[0]


def attr(name: str, value: bytes) -> bytes:
    return seq(oid(name), der(0x31, value))


def certs_only(certs: list[x509.Certificate]) -> bytes:
    bag = b"".join(sorted(c.public_bytes(serialization.Encoding.DER) for c in certs))
    return seq(
        oid(SIGNED),
        der(
            0xA0,
            seq(
                integer(1),
                der(0x31, b""),
                seq(oid(DATA)),
                der(0xA0, bag),
                der(0x31, b""),
            ),
        ),
    )


@dataclass(frozen=True)
class Enrollment:
    transaction: bytes
    nonce: bytes
    signer: x509.Certificate
    envelope: bytes
    renewal: bool = False


def parse_request(data: bytes, *, allow_renewal: bool = False) -> Enrollment:
    ci = one(data, 0x30).children()
    if len(ci) != 2 or ci[0].encoded != oid(SIGNED) or ci[1].tag != 0xA0:
        raise ValueError("Expected CMS SignedData")
    sd = one(ci[1].value, 0x30).children()
    if len(sd) != 5 or sd[3].tag != 0xA0 or sd[4].tag != 0x31:
        raise ValueError("Invalid SignedData profile")
    if sd[1].encoded != der(0x31, seq(oid(SHA256), der(5, b""))) and sd[
        1
    ].encoded != der(0x31, seq(oid(SHA256))):
        raise ValueError("SHA-256 required")
    encap = sd[2].children()
    if len(encap) != 2 or encap[0].encoded != oid(DATA) or encap[1].tag != 0xA0:
        raise ValueError("Missing encapsulated data")
    content = one(encap[1].value, 4).value
    si = one(sd[4].value, 0x30).children()
    if len(si) != 6 or si[1].tag != 0x30 or si[3].tag != 0xA0 or si[5].tag != 4:
        raise ValueError("Invalid SignerInfo")
    if si[2].encoded not in (seq(oid(SHA256)), seq(oid(SHA256), der(5, b""))):
        raise ValueError("Invalid signer digest")
    certs = [x509.load_der_x509_certificate(n.encoded) for n in sd[3].children()]
    candidates = [
        c
        for c in certs
        if seq(c.issuer.public_bytes(), integer(c.serial_number)) == si[1].encoded
    ]
    if len(candidates) != 1:
        raise ValueError("Signer certificate not unique")
    cert = candidates[0]
    attributes: dict[bytes, Node] = {}
    nodes = si[3].children()
    if [n.encoded for n in nodes] != sorted(n.encoded for n in nodes):
        raise ValueError("Unsorted signed attributes")
    for item in nodes:
        pair = item.children()
        if len(pair) != 2 or pair[0].tag != 6 or pair[1].tag != 0x31:
            raise ValueError("Invalid signed attribute")
        values = pair[1].children()
        if len(values) != 1 or pair[0].encoded in attributes:
            raise ValueError("Ambiguous signed attribute")
        attributes[pair[0].encoded] = values[0]

    def required(name: str, tag: int) -> bytes:
        node = attributes.get(oid(name))
        if node is None or node.tag != tag:
            raise ValueError("Missing signed attribute")
        return node.value

    if (
        required(CONTENT_TYPE, 6) != one(oid(DATA), 6).value
        or required(DIGEST, 4) != hashlib.sha256(content).digest()
    ):
        raise ValueError("CMS content binding failed")
    message_type = required(SCEP + "2", 0x13)
    renewal = message_type == b"17"
    if message_type != b"19" and not (renewal and allow_renewal):
        raise ValueError("Unsupported SCEP request type")
    transaction = required(SCEP + "7", 0x13)
    nonce = required(SCEP + "5", 4)
    if (
        not 1 <= len(transaction) <= 128
        or not all(
            c
            in b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=.-_: "
            for c in transaction
        )
        or len(nonce) != 16
    ):
        raise ValueError("Invalid transaction or nonce")
    key = cert.public_key()
    if not isinstance(key, rsa.RSAPublicKey) or not 2048 <= key.key_size <= 8192:
        raise ValueError("RSA transport key of 2048 through 8192 bits required")
    if si[4].encoded not in (
        seq(oid(RSA), der(5, b"")),
        seq(oid("1.2.840.113549.1.1.11"), der(5, b"")),
        seq(oid(RSA)),
        seq(oid("1.2.840.113549.1.1.11")),
    ):
        raise ValueError("Unsupported CMS signature")
    key.verify(si[5].value, der(0x31, si[3].value), padding.PKCS1v15(), hashes.SHA256())
    return Enrollment(transaction, nonce, cert, content, renewal)


def decrypt_csr(
    request: Enrollment, cert: x509.Certificate, key: rsa.RSAPrivateKey
) -> x509.CertificateSigningRequest:
    raw = pkcs7.pkcs7_decrypt_der(request.envelope, cert, key, [])
    csr = x509.load_der_x509_csr(raw)
    if not csr.is_signature_valid:
        raise ValueError("Invalid CSR proof of possession")
    return csr


def response(
    request: Enrollment,
    cert: x509.Certificate,
    key: rsa.RSAPrivateKey,
    issued: list[x509.Certificate],
    nonce: bytes,
    fail_info: str | None = None,
) -> bytes:
    envelope = (
        (
            pkcs7.PKCS7EnvelopeBuilder()
            .set_data(certs_only(issued))
            .add_recipient(request.signer)
            .set_content_encryption_algorithm(AES128)
            .encrypt(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary])
        )
        if fail_info is None
        else b""
    )
    attrs = sorted(
        [
            attr(CONTENT_TYPE, oid(DATA)),
            attr(DIGEST, der(4, hashlib.sha256(envelope).digest())),
            attr(SCEP + "2", der(0x13, b"3")),
            attr(SCEP + "3", der(0x13, b"0" if fail_info is None else b"2")),
            attr(SCEP + "7", der(0x13, request.transaction)),
            attr(SCEP + "5", der(4, nonce)),
            attr(SCEP + "6", der(4, request.nonce)),
        ]
    )
    if fail_info is not None:
        attrs.append(attr(SCEP + "4", der(0x13, fail_info.encode("ascii"))))
        attrs.sort()
    signed = b"".join(attrs)
    digest = seq(oid(SHA256), der(5, b""))
    signature = key.sign(der(0x31, signed), padding.PKCS1v15(), hashes.SHA256())
    signer = seq(
        integer(1),
        seq(cert.issuer.public_bytes(), integer(cert.serial_number)),
        digest,
        der(0xA0, signed),
        seq(oid(RSA), der(5, b"")),
        der(4, signature),
    )
    return seq(
        oid(SIGNED),
        der(
            0xA0,
            seq(
                integer(1),
                der(0x31, digest),
                (
                    seq(oid(DATA), der(0xA0, der(4, envelope)))
                    if fail_info is None
                    else seq(oid(DATA))
                ),
                der(0xA0, cert.public_bytes(serialization.Encoding.DER)),
                der(0x31, signer),
            ),
        ),
    )
