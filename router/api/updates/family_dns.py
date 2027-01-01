"""Export an image-bound router proof and publish a policy over mTLS."""

import argparse
import base64
import gzip
import hashlib
import json
import re
import ssl
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pydantic import BaseModel, PositiveInt

from .distribution import headers_for

PURPOSE = "gadnet-family-dns-router-binding-v1"
MAX_PROOF_AGE = 600
DEVICE_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
FINGERPRINT = re.compile(r"[0-9a-f]{64}")
DISTRIBUTION_ID = re.compile(r"[0-9a-f]{32}")
MAX_ORDERED_DOMAINS = 500_000
MAX_POLICY_BYTES = 16 * 1024 * 1024
MAX_COMPRESSED_POLICY_BYTES = 8 * 1024 * 1024
MIN_POLICY_LEASE_SECONDS = 3600
DEFAULT_POLICY_LEASE_SECONDS = 7 * 86400
MAX_POLICY_LEASE_SECONDS = 30 * 86400


class RouterRegistrationStatus(BaseModel):
    state: Literal["not_enrolled", "invited", "enrolled"]
    last_dns_answer: PositiveInt | None = None


def key_fingerprint(key: ec.EllipticCurvePublicKey) -> str:
    spki = key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(spki).hexdigest()


def router_certificate(pem: str) -> tuple[x509.Certificate, ec.EllipticCurvePublicKey]:
    certificate = x509.load_pem_x509_certificate(pem.encode("ascii"))
    key = certificate.public_key()
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        raise ValueError("The router key must be P-256")
    now = datetime.now(UTC)
    if not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc:
        raise ValueError("The router certificate is outside its validity period")
    for oid, pattern in (
        (NameOID.ORGANIZATION_NAME, "GADNET"),
        (NameOID.ORGANIZATIONAL_UNIT_NAME, "GADNET Router"),
        (NameOID.COMMON_NAME, r"gadnet-router-[A-Za-z0-9._:-]{1,96}"),
    ):
        values = certificate.subject.get_attributes_for_oid(oid)
        if len(values) != 1 or re.fullmatch(pattern, str(values[0].value)) is None:
            raise ValueError("Invalid router certificate subject")
    if certificate.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value.ca or list(
        certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    ) != [
        ExtendedKeyUsageOID.CLIENT_AUTH
    ]:
        raise ValueError("The certificate must be a router client certificate")
    return certificate, key


def build_binding_proof(
    certificate_pem: str, private_key_pem: bytes, marker: Path
) -> dict[str, str]:
    _, public_key = router_certificate(certificate_pem)
    private_key = serialization.load_pem_private_key(private_key_pem, password=None)
    if (
        not isinstance(private_key, ec.EllipticCurvePrivateKey)
        or private_key.public_key().public_numbers() != public_key.public_numbers()
    ):
        raise ValueError("The router certificate and private key do not match")
    marker_proof = headers_for("https://updates.gadnet.pl", marker).get(
        "X-Gadnet-Distribution"
    )
    if marker_proof is None:
        raise ValueError("A valid image distribution marker is required")
    document = json.dumps(
        {
            "purpose": PURPOSE,
            "issued": int(time.time()),
            "distribution_id": marker_proof.split(".", 1)[0],
            "distribution_proof_sha256": hashlib.sha256(
                marker_proof.encode("ascii")
            ).hexdigest(),
            "key_sha256": key_fingerprint(public_key),
        },
        separators=(",", ":"),
        sort_keys=True,
    )
    signature = private_key.sign(document.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
    return {
        "document": document,
        "certificate_pem": certificate_pem,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def push_policy(
    origin: str,
    device_id: str,
    revision: int,
    domains: list[str],
    certificate: Path,
    key: Path,
) -> None:
    router_request(
        origin,
        device_id,
        "PUT",
        "policy",
        certificate,
        key,
        {"revision": revision, "block": domains},
        204,
    )


def router_request(
    origin: str,
    device_id: str,
    method: str,
    resource: str,
    certificate: Path,
    key: Path,
    payload: dict | None,
    expected_status: int,
    *,
    timeout: float = 10,
) -> bytes:
    endpoint = urlsplit(origin)
    if (
        endpoint.scheme != "https"
        or not endpoint.hostname
        or endpoint.netloc != endpoint.hostname
        or endpoint.path
        or endpoint.query
        or endpoint.fragment
        or not DEVICE_ID.fullmatch(device_id)
        or resource not in {"policy", "invite", "registration"}
    ):
        raise ValueError("Invalid DNS service origin, device ID or resource")
    if payload is not None and not 1 <= payload["revision"] < 2**63:
        raise ValueError("A positive policy revision is required")
    context = ssl.create_default_context()
    context.load_cert_chain(certificate, key)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context),
        NoRedirect(),
    )
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    data = (
        json.dumps(payload, separators=(",", ":")).encode()
        if payload is not None
        else None
    )
    if data is not None and payload is not None and "ordered" in payload:
        if len(data) > MAX_POLICY_BYTES:
            raise ValueError("Family DNS policy exceeds its uncompressed size limit")
        data = gzip.compress(data, compresslevel=3, mtime=0)
        if len(data) > MAX_COMPRESSED_POLICY_BYTES:
            raise ValueError("Family DNS policy exceeds its compressed size limit")
        headers["Content-Encoding"] = "gzip"
    request = urllib.request.Request(
        f"{origin}/router/devices/{device_id}/{resource}",
        data=data,
        headers=headers,
        method=method,
    )
    with opener.open(request, timeout=timeout) as response:
        if response.status != expected_status:
            raise ValueError("The DNS service refused the router policy")
        return response.read(4096) if expected_status != 204 else b""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("proof")
    policy = commands.add_parser("policy")
    policy.add_argument("device_id")
    policy.add_argument("revision", type=int)
    policy.add_argument("--origin", default="https://dns.gadnet.pl")
    policy.add_argument("--block", action="append", default=[])
    args = parser.parse_args()

    from api.core.config import _get_system_value, get_config

    updates = get_config().updates
    cert_path = Path(updates.DEVICE_CERT_PATH)
    key_path = Path(updates.DEVICE_KEY_PATH)
    if args.action == "proof":
        marker = (
            Path(str(_get_system_value("BOOT_MEDIA_PATH", "/media/mmcblk0p1")))
            / "GADNETID.JSN"
        )
        print(
            json.dumps(
                build_binding_proof(
                    cert_path.read_text(), key_path.read_bytes(), marker
                )
            )
        )
    else:
        push_policy(
            args.origin, args.device_id, args.revision, args.block, cert_path, key_path
        )


if __name__ == "__main__":
    main()
