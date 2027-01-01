#!/usr/bin/env python3

import os
import plistlib
import uuid
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12

from ..infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)

MDM_SIGNING_CERT_PATH = os.environ.get(
    "GADNET_MDM_SIGNING_CERT", "/etc/gadnet/mdm/signing_certificate.p12"
)
MDM_SIGNING_CERT_PASSWORD = os.environ.get("GADNET_MDM_SIGNING_PASSWORD", "")


def is_mdm_signing_available() -> bool:
    if not MDM_SIGNING_CERT_PATH:
        return False

    path = Path(MDM_SIGNING_CERT_PATH)
    return path.exists() and path.is_file()


def _load_mdm_signing_credentials() -> tuple[Any | None, x509.Certificate | None]:
    if not is_mdm_signing_available():
        logger.warning("MDM signing certificate not available")
        return None, None

    try:
        with open(MDM_SIGNING_CERT_PATH, "rb") as f:
            p12_data = f.read()

        password = (
            MDM_SIGNING_CERT_PASSWORD.encode() if MDM_SIGNING_CERT_PASSWORD else None
        )

        private_key, certificate, additional_certs = pkcs12.load_key_and_certificates(
            p12_data, password, default_backend()
        )

        logger.info("Loaded MDM signing certificate successfully")
        return private_key, certificate

    except Exception as e:
        logger.error(f"Failed to load MDM signing certificate: {e}")
        return None, None


def _sign_profile_with_mdm(profile_data: bytes) -> bytes | None:
    private_key, certificate = _load_mdm_signing_credentials()

    if not private_key or not certificate:
        return None

    try:
        builder = (
            pkcs7.PKCS7SignatureBuilder()
            .set_data(profile_data)
            .add_signer(certificate, private_key, hashes.SHA256())
        )

        signed_data = builder.sign(
            serialization.Encoding.DER, options=[pkcs7.PKCS7Options.Binary]
        )

        logger.info("Successfully signed profile with MDM certificate")
        return signed_data

    except Exception as e:
        logger.error(f"Failed to sign profile with MDM certificate: {e}")
        return None


def get_mdm_signing_status() -> dict:
    status = {
        "available": is_mdm_signing_available(),
        "path": MDM_SIGNING_CERT_PATH,
        "certificate_info": None,
    }

    if status["available"]:
        _, cert = _load_mdm_signing_credentials()
        if cert:
            status["certificate_info"] = {
                "subject": str(cert.subject),
                "issuer": str(cert.issuer),
                "not_valid_after": cert.not_valid_after_utc.isoformat(),
                "serial_number": str(cert.serial_number),
            }

    return status


def _pem_to_der(pem_data: str) -> bytes:
    cert = x509.load_pem_x509_certificate(pem_data.encode())
    return cert.public_bytes(serialization.Encoding.DER)


def _root_ca_generation(root_ca_pem: str) -> str:
    try:
        cert = x509.load_pem_x509_certificate(root_ca_pem.encode())
        return x509.SubjectKeyIdentifier.from_public_key(
            cert.public_key()
        ).digest.hex()[:8]
    except (ValueError, TypeError) as exc:
        logger.debug(f"Could not derive CA generation for the iOS profile: {exc}")
        return ""


def generate_root_ca_profile(
    root_ca_pem: str,
    organization: str = "gadnet.pl",
    display_name: str = "GADNET Root CA",
) -> bytes:
    der_data = _pem_to_der(root_ca_pem)

    generation = _root_ca_generation(root_ca_pem)
    if generation:
        display_name = f"{display_name} ({generation})"

    profile_uuid = str(uuid.uuid4()).upper()
    cert_payload_uuid = str(uuid.uuid4()).upper()

    profile = {
        "PayloadDisplayName": f"{organization} Zero Trust Router - Root CA",
        "PayloadDescription": (
            f"This profile installs the {organization} Root CA certificate "
            "so your device can verify your network router. "
            "One more step after installing: open Settings > General > "
            "About > Certificate Trust Settings and turn this certificate "
            "on. Without that switch the router still shows a security "
            "warning."
        ),
        "PayloadIdentifier": "pl.gadnet.rootca.profile",
        "PayloadOrganization": organization,
        "PayloadType": "Configuration",
        "PayloadUUID": profile_uuid,
        "PayloadVersion": 1,
        "PayloadRemovalDisallowed": False,
        "PayloadContent": [
            {
                "PayloadType": "com.apple.security.root",
                "PayloadUUID": cert_payload_uuid,
                "PayloadIdentifier": "pl.gadnet.rootca.cert",
                "PayloadDisplayName": display_name,
                "PayloadDescription": (
                    "Root Certificate Authority for secure network "
                    "connections. Enable it under Settings > General > About "
                    "> Certificate Trust Settings to finish."
                ),
                "PayloadVersion": 1,
                "PayloadContent": der_data,
            }
        ],
    }

    plist_data = plistlib.dumps(profile, fmt=plistlib.FMT_XML)

    logger.info(f"Generated iOS Root CA profile for organization: {organization}")

    return plist_data


def scep_payload(
    username: str,
    scep_url: str,
    challenge_password: str,
    ca_thumbprint: str,
    organization: str = "gadnet.pl",
    key_type: str = "RSA",
    key_size: int = 2048,
    *,
    identifier: str | None = None,
    display_name: str = "GADNET Admin Certificate (SCEP)",
) -> dict:
    if key_type != "RSA" or key_size not in (2048, 3072, 4096):
        raise ValueError("Apple SCEP requires an RSA key of at least 2048 bits")
    payload: dict = {
        "PayloadType": "com.apple.security.scep",
        "PayloadUUID": str(uuid.uuid4()).upper(),
        "PayloadIdentifier": identifier or f"pl.gadnet.scep.{username}",
        "PayloadDisplayName": display_name,
        "PayloadDescription": (
            "This profile enrolls a certificate with a key generated "
            "on your device without exporting the private key."
        ),
        "PayloadVersion": 1,
        "URL": scep_url,
        "Challenge": challenge_password,
        "Keysize": key_size,
        "Key Type": key_type,
        "Key Usage": 5,
        "KeyIsExtractable": False,
        "Subject": [
            [["CN", username]],
            [["O", organization]],
            [["OU", "Zero Trust Admin"]],
        ],
        "Retries": 3,
        "RetryDelay": 10,
        "AllowAllAppsAccess": False,
    }
    if ca_thumbprint:
        payload["CAFingerprint"] = bytes.fromhex(ca_thumbprint)
    return payload


def generate_scep_mobileconfig(
    username: str,
    scep_url: str,
    challenge_password: str,
    ca_thumbprint: str,
    organization: str = "gadnet.pl",
    key_type: str = "RSA",
    key_size: int = 2048,
    signed: bool = False,
) -> tuple[bytes, bool, str]:
    profile_uuid = str(uuid.uuid4()).upper()
    payload = scep_payload(
        username,
        scep_url,
        challenge_password,
        ca_thumbprint,
        organization,
        key_type,
        key_size,
    )

    profile = {
        "PayloadDisplayName": "GADNET Admin Certificate (Device Key)",
        "PayloadDescription": (
            f"This profile generates a certificate for {username} with the private key "
            "stored on your device. The private key is not sent to the router."
        ),
        "PayloadIdentifier": f"pl.gadnet.scep.profile.{username}",
        "PayloadOrganization": organization,
        "PayloadType": "Configuration",
        "PayloadUUID": profile_uuid,
        "PayloadVersion": 1,
        "PayloadRemovalDisallowed": False,
        "PayloadContent": [payload],
    }

    plist_data = plistlib.dumps(profile, fmt=plistlib.FMT_XML)

    if signed:
        signed_data = _sign_profile_with_mdm(plist_data)
        if signed_data:
            logger.info(f"Generated SIGNED SCEP profile for user: {username}")
            return signed_data, True, "application/x-apple-aspen-config"
        logger.warning(f"MDM signing failed for SCEP profile user: {username}")

    logger.info(f"Generated SCEP profile for user: {username}")
    return plist_data, False, "application/x-apple-aspen-config"


def get_scep_install_instructions() -> dict:
    return {
        "title": "Install Certificate via SCEP (Device Key)",
        "steps": [
            "Tap 'Download SCEP Profile'",
            "When prompted, tap 'Allow' to download",
            "Open Settings > General > VPN & Device Management",
            "Tap the downloaded profile",
            "Tap 'Install' and enter your device passcode",
            "Your device will generate a secure key and request a certificate",
            "The certificate will be installed automatically",
        ],
        "security_info": [
            "Your private key is generated on your device",
            "The key never leaves your device",
            "Even if the certificate is compromised, the key remains protected",
            "Hardware backing depends on the SCEP client and key provider",
        ],
        "notes": [
            "Certificate enrollment may take a few seconds",
            "You need network connectivity to the GADNET router",
            "If enrollment fails, try removing and re-downloading the profile",
        ],
    }
