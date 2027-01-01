from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from ..core.config import IS_DEVELOPMENT, IS_WINDOWS, get_config
from ..infrastructure.logging.logger_factory import get_module_logger
from .utils import _fix_cert_permissions, _write_file_privileged

logger = get_module_logger(__name__)

ATTESTATION_VERSION = 1

ATTESTATION_LABEL = b"gadnet-device-attestation/v1"

GADNET_DEVICE_ATTESTATION_OID = x509.ObjectIdentifier("1.3.6.1.4.1.57264.1.2")

DEVICE_SUBJECT_ORGANIZATION = "GADNET"
DEVICE_SUBJECT_ORG_UNIT = "GADNET Router"
DEVICE_CN_PREFIX = "gadnet-router-"

RENEW_BEFORE_DAYS = 30


def attestation_message(
    *,
    fleet_id: str,
    product: str,
    hw_serial: str,
    spki_sha256: bytes,
    issued_at: str,
) -> bytes:
    parts = (
        fleet_id.encode("utf-8"),
        product.encode("utf-8"),
        hw_serial.encode("utf-8"),
        spki_sha256,
        issued_at.encode("utf-8"),
    )
    out = bytearray(ATTESTATION_LABEL)
    for part in parts:
        out += len(part).to_bytes(4, "big")
        out += part
    return bytes(out)


def spki_digest(public_key: Any) -> bytes:
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).digest()


def read_hardware_serial() -> str:
    device_tree = Path("/proc/device-tree/serial-number")
    try:
        raw = device_tree.read_bytes()
        value = raw.rstrip(b"\x00").decode("ascii", "ignore").strip()
        if value:
            return value
    except OSError:
        pass

    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.lower().startswith("serial"):
                _, _, candidate = line.partition(":")
                value = candidate.strip()
                if value:
                    return value
    except OSError:
        pass

    return "unknown"


def _config_paths() -> tuple[Path, Path, Path]:
    updates = get_config().updates
    return (
        Path(updates.DEVICE_CERT_PATH),
        Path(updates.DEVICE_KEY_PATH),
        Path(updates.FLEET_KEY_PATH),
    )


def load_attestation(cert: x509.Certificate) -> dict[str, Any] | None:
    try:
        extension = cert.extensions.get_extension_for_oid(GADNET_DEVICE_ATTESTATION_OID)
    except x509.ExtensionNotFound:
        return None
    raw = extension.value
    payload = raw.value if isinstance(raw, x509.UnrecognizedExtension) else None
    if payload is None:
        return None
    try:
        decoded = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return decoded if isinstance(decoded, dict) else None


def _public_key_matches(cert: x509.Certificate, key_path: Path) -> bool:
    try:
        raw = key_path.read_bytes()
    except OSError as exc:
        logger.warning(
            "Device identity private key %s is unreadable (%s); re-issuing",
            key_path,
            exc,
        )
        return False

    try:
        private_key = serialization.load_pem_private_key(raw, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        logger.warning(
            "Device identity private key %s could not be parsed (%s); re-issuing",
            key_path,
            exc,
        )
        return False

    spki = serialization.PublicFormat.SubjectPublicKeyInfo
    der = serialization.Encoding.DER
    try:
        key_spki = private_key.public_key().public_bytes(der, spki)
    except (ValueError, UnsupportedAlgorithm) as exc:
        logger.warning(
            "Device identity private key %s has no usable public half (%s); "
            "re-issuing",
            key_path,
            exc,
        )
        return False

    if key_spki != cert.public_key().public_bytes(der, spki):
        logger.warning(
            "Device identity private key %s does not match the certificate; "
            "re-issuing",
            key_path,
        )
        return False

    return True


def _needs_reissue(cert_path: Path, key_path: Path) -> bool:
    if not cert_path.exists():
        return True
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    except (OSError, ValueError):
        logger.warning(
            "Device identity certificate at %s is unreadable; re-issuing",
            cert_path,
        )
        return True

    if not _public_key_matches(cert, key_path):
        return True

    if load_attestation(cert) is None:
        logger.info("Device identity certificate carries no attestation; re-issuing")
        return True

    deadline = cert.not_valid_after_utc - timedelta(days=RENEW_BEFORE_DAYS)
    if datetime.now(UTC) >= deadline:
        logger.info("Device identity certificate is within the renewal window")
        return True

    return False


def _load_fleet_key(fleet_key_path: Path) -> ed25519.Ed25519PrivateKey | None:
    try:
        raw = fleet_key_path.read_bytes()
    except OSError as exc:
        logger.warning(
            "Fleet attestation key %s could not be read (%s); no device "
            "identity certificate will be issued and update checks stay "
            "anonymous (a server with REQUIRE_DEVICE_IDENTITY redirects "
            "them). Expected mode: root:gadnet 640 - re-run "
            "`rc-service gadnet restart` after fixing the file",
            fleet_key_path,
            exc,
        )
        return None

    try:
        key = serialization.load_pem_private_key(raw, password=None)
    except (ValueError, TypeError) as exc:
        logger.error("Fleet attestation key %s is malformed: %s", fleet_key_path, exc)
        return None

    if not isinstance(key, ed25519.Ed25519PrivateKey):
        logger.error(
            "Fleet attestation key %s is %s, expected Ed25519",
            fleet_key_path,
            type(key).__name__,
        )
        return None
    return key


def build_attestation(
    *,
    fleet_key: ed25519.Ed25519PrivateKey,
    device_public_key: Any,
    fleet_id: str,
    product: str,
    hw_serial: str,
    issued_at: str,
) -> bytes:
    import base64

    message = attestation_message(
        fleet_id=fleet_id,
        product=product,
        hw_serial=hw_serial,
        spki_sha256=spki_digest(device_public_key),
        issued_at=issued_at,
    )
    signature = fleet_key.sign(message)
    document = {
        "v": ATTESTATION_VERSION,
        "fleet": fleet_id,
        "product": product,
        "serial": hw_serial,
        "issued": issued_at,
        "sig": base64.urlsafe_b64encode(signature).decode("ascii").rstrip("="),
    }
    return json.dumps(document, separators=(",", ":"), sort_keys=True).encode("utf-8")


async def ensure_device_identity(
    ca_manager: Any, *, force: bool = False, server_enrollment: bool = False
) -> dict:
    result: dict[str, Any] = {"success": False, "action": "none", "warnings": []}

    cert_path, key_path, fleet_key_path = _config_paths()

    if not force and not _needs_reissue(cert_path, key_path):
        result.update(success=True, action="unchanged")
        return result

    updates = get_config().updates
    if getattr(updates, "ENROLLMENT_ENABLED", False) and not server_enrollment:
        result.update(success=False, action="deferred")
        return result

    fleet_id = updates.FLEET_ID
    product = updates.PRODUCT_CODE
    validity_days = updates.DEVICE_CERT_VALIDITY_DAYS

    fleet_key = None if server_enrollment else _load_fleet_key(fleet_key_path)
    if fleet_key is None and not server_enrollment:
        result["warnings"].append(f"fleet attestation key {fleet_key_path} unavailable")
        result.update(success=False, action="skipped")
        return result

    try:
        intermediate_cert = x509.load_pem_x509_certificate(
            ca_manager.intermediate_ca_cert.read_bytes()
        )
    except (OSError, ValueError) as exc:
        result["warnings"].append(f"intermediate CA unreadable: {exc}")
        return result

    import asyncio

    intermediate_key = await asyncio.to_thread(
        ca_manager._load_private_key_with_migration, ca_manager.intermediate_ca_key
    )

    device_key = await asyncio.to_thread(
        _device_identity_key, key_path, server_enrollment
    )
    public_key = device_key.public_key()
    hw_serial = read_hardware_serial()
    issued_at = datetime.now(UTC).replace(microsecond=0).isoformat()

    if server_enrollment:
        attestation = b'{"v":2,"mode":"server-enrollment"}'
    else:
        assert fleet_key is not None
        attestation = build_attestation(
            fleet_key=fleet_key,
            device_public_key=public_key,
            fleet_id=fleet_id,
            product=product,
            hw_serial=hw_serial,
            issued_at=issued_at,
        )

    not_before = datetime.now(UTC) - timedelta(minutes=5)
    not_after = not_before + timedelta(days=validity_days)
    certificate = await asyncio.to_thread(
        _sign_device_identity,
        intermediate_cert,
        intermediate_key,
        public_key,
        hw_serial,
        attestation,
        not_before,
        not_after,
    )
    try:
        _store_device_identity(cert_path, key_path, certificate, device_key)
    except (OSError, ValueError) as exc:
        result["warnings"].append(f"could not persist device identity: {exc}")
        return result

    logger.info(
        "Device identity issued: fleet=%s serial=%s valid_until=%s",
        fleet_id,
        hw_serial,
        not_after.date().isoformat(),
    )
    result.update(
        success=True,
        action="issued",
        fleet_id=fleet_id,
        hw_serial=hw_serial,
        not_after=not_after.isoformat(),
    )
    return result


def _device_identity_key(
    key_path: Path, server_enrollment: bool
) -> ec.EllipticCurvePrivateKey:
    if not server_enrollment or not key_path.exists():
        return ec.generate_private_key(ec.SECP256R1())
    existing_key = serialization.load_pem_private_key(
        key_path.read_bytes(), password=None
    )
    if not isinstance(existing_key, ec.EllipticCurvePrivateKey) or not isinstance(
        existing_key.curve, ec.SECP256R1
    ):
        raise ValueError("Existing device key must be P-256")
    return existing_key


def _sign_device_identity(
    intermediate_cert: x509.Certificate,
    intermediate_key: Any,
    public_key: ec.EllipticCurvePublicKey,
    hw_serial: str,
    attestation: bytes,
    not_before: datetime,
    not_after: datetime,
) -> x509.Certificate:
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, DEVICE_SUBJECT_ORGANIZATION),
            x509.NameAttribute(
                NameOID.ORGANIZATIONAL_UNIT_NAME, DEVICE_SUBJECT_ORG_UNIT
            ),
            x509.NameAttribute(NameOID.COMMON_NAME, f"{DEVICE_CN_PREFIX}{hw_serial}"),
        ]
    )

    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(intermediate_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                content_commitment=False,
                data_encipherment=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                intermediate_cert.public_key()
            ),
            critical=False,
        )
        .add_extension(
            x509.UnrecognizedExtension(GADNET_DEVICE_ATTESTATION_OID, attestation),
            critical=False,
        )
        .sign(intermediate_key, hashes.SHA256())
    )


def _store_device_identity(
    cert_path: Path,
    key_path: Path,
    certificate: x509.Certificate,
    device_key: ec.EllipticCurvePrivateKey,
) -> None:
    cert_pem = certificate.public_bytes(serialization.Encoding.PEM)
    key_pem = device_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    _write_file_privileged(str(cert_path), cert_pem, "644")
    _write_file_privileged(str(key_path), key_pem, "640")
    if not (IS_WINDOWS or IS_DEVELOPMENT):
        _fix_cert_permissions(str(key_path), str(cert_path))


__all__ = [
    "ATTESTATION_LABEL",
    "ATTESTATION_VERSION",
    "DEVICE_CN_PREFIX",
    "DEVICE_SUBJECT_ORGANIZATION",
    "DEVICE_SUBJECT_ORG_UNIT",
    "GADNET_DEVICE_ATTESTATION_OID",
    "attestation_message",
    "build_attestation",
    "ensure_device_identity",
    "load_attestation",
    "read_hardware_serial",
    "spki_digest",
]
