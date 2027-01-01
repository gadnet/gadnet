#!/usr/bin/env python3

import argparse
import asyncio
import inspect
import os
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from ...core.clock_floor import certificate_validity_window
from ...infrastructure.validation.validators.unified import validate_username
from ..internal_ca import (
    _build_internal_cert_policies,
    _build_subject_dn_base,
    load_client_signing_material,
)

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from api.core.config import get_config
from api.infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)


class AdminCertTool:

    def __init__(self):
        self.cert_dir = Path(get_config().security.CA_CERT_PATH).parent

    def _get_ca_manager(self):
        from api.certificates.internal_ca import get_internal_ca_manager

        return get_internal_ca_manager()

    def generate_ca_certificate(self):
        ca_manager = self._get_ca_manager()

        if ca_manager.intermediate_ca_cert.exists():
            get_module_logger(__name__).info(
                "Main PKI Intermediate CA already exists. "
                "Admin certificates will be signed by Intermediate CA."
            )
            return

        get_module_logger(__name__).info("Initializing main PKI infrastructure...")

        try:
            result = asyncio.run(ca_manager.ensure_ca_infrastructure())
            if result["success"]:
                get_module_logger(__name__).info(
                    "Main PKI infrastructure initialized. "
                    "Admin certificates will be signed by Intermediate CA."
                )
            else:
                get_module_logger(__name__).error(
                    f"Failed to initialize PKI: {result.get('errors', [])}"
                )
        except Exception as e:
            get_module_logger(__name__).error(f"PKI initialization failed: {e}")

    def generate_admin_certificate(
        self, username: str, output_dir: str | None = None, user_uuid: str | None = None
    ) -> bool:
        username = validate_username(username)
        if username is None:
            _audit_silent_logger.error("Invalid username for admin certificate")
            return False

        user_uuid = user_uuid or str(uuid.uuid4())
        output = Path(output_dir) if output_dir else Path.cwd()
        paths = (
            output / f"{username}_admin.crt",
            output / f"{username}_admin_instructions.txt",
            output / f"{username}_admin.key",
        )
        try:
            if any(path.exists() or path.is_symlink() for path in paths):
                raise FileExistsError("Admin certificate output already exists")
            ca_manager = self._get_ca_manager()
            issuer, issuer_key, _ = load_client_signing_material(ca_manager)
            private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            leaf = self._build_admin_leaf(
                ca_manager,
                issuer,
                issuer_key,
                private_key.public_key(),
                username,
                user_uuid,
            )
            pem = leaf.public_bytes(serialization.Encoding.PEM)
            output.mkdir(parents=True, exist_ok=True)
            with TemporaryDirectory(prefix=".admin-cert-", dir=output) as stage:
                staging = Path(stage)
                self._stage_admin_files(
                    staging, paths, private_key, leaf, pem, username, user_uuid
                )
                ca_manager._record_issued_certificate(
                    leaf.serial_number,
                    {
                        "common_name": username,
                        "certificate_type": "admin",
                        "status": "active",
                        "user_uuid": user_uuid,
                        "issued_date": leaf.not_valid_before_utc.isoformat(),
                        "expiry_date": leaf.not_valid_after_utc.isoformat(),
                        "certificate_pem": pem.decode("ascii"),
                        "issuer": "intermediate",
                    },
                )
                self._publish_admin_files(staging, paths)
        except Exception as exc:  # noqa: BLE001
            _audit_silent_logger.error("Admin certificate generation failed: %s", exc)
            return False

        _audit_silent_logger.info("Admin certificate generated: %s", paths[0])
        return True

    @staticmethod
    def _next_admin_serial(ca_manager) -> int:
        try:
            serial = ca_manager._get_next_serial_number()
            if not inspect.iscoroutine(serial):
                return serial
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                return asyncio.run(serial)
            serial.close()
        except Exception:  # noqa: BLE001
            pass
        return x509.random_serial_number()

    def _build_admin_leaf(
        self,
        ca_manager,
        issuer: x509.Certificate,
        issuer_key,
        public_key: rsa.RSAPublicKey,
        username: str,
        user_uuid: str,
    ) -> x509.Certificate:
        subject = x509.Name(
            [
                *_build_subject_dn_base(),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Admin"),
                x509.NameAttribute(NameOID.COMMON_NAME, username),
            ]
        )
        not_before, not_after = certificate_validity_window(365)
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer.subject)
            .public_key(public_key)
            .serial_number(self._next_admin_serial(ca_manager))
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=True,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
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
                x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    issuer_key.public_key()
                ),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName(
                    [x509.UniformResourceIdentifier(f"urn:gadnet:user:{user_uuid}")]
                ),
                critical=False,
            )
            .add_extension(
                ca_manager._get_cdp_extension("intermediate_ca.crl"), critical=False
            )
            .add_extension(
                ca_manager._get_aia_extension("intermediate_ca.crt", include_ocsp=True),
                critical=False,
            )
            .add_extension(_build_internal_cert_policies(), critical=False)
            .sign(issuer_key, hashes.SHA256())
        )

    def _stage_admin_files(
        self,
        staging: Path,
        paths: tuple[Path, Path, Path],
        private_key: rsa.RSAPrivateKey,
        leaf: x509.Certificate,
        pem: bytes,
        username: str,
        user_uuid: str,
    ) -> None:
        instructions = self._admin_instructions(leaf, username, user_uuid).encode(
            "utf-8"
        )
        key = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        for path, content, mode in zip(
            paths, (pem, instructions + pem, key), (0o644, 0o644, 0o600), strict=True
        ):
            staged_path = staging / path.name
            fd = os.open(staged_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode)
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())

    @staticmethod
    def _publish_admin_files(staging: Path, paths: tuple[Path, Path, Path]) -> None:
        published: list[Path] = []
        try:
            for path in paths:
                os.link(staging / path.name, path)
                published.append(path)
        except BaseException:
            for path in reversed(published):
                try:
                    if os.path.samestat(path.lstat(), (staging / path.name).stat()):
                        path.unlink()
                except FileNotFoundError:
                    pass
                except OSError:
                    _audit_silent_logger.warning(
                        "Could not clean up certificate output: %s", path
                    )
            raise

    @staticmethod
    def _admin_instructions(
        leaf: x509.Certificate, username: str, user_uuid: str
    ) -> str:
        issuer_info = leaf.issuer.rfc4514_string()
        return f"""
gadnet.pl Admin Certificate - Emergency Access Instructions
===========================================================

Username: {username}
User UUID: {user_uuid}
Certificate: {username}_admin.crt
Private Key: {username}_admin.key
Serial Number: {leaf.serial_number}
Signed By: {issuer_info}
Generated: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}

TRUST CHAIN:
  Root CA -> Intermediate CA -> This Admin Certificate

EMERGENCY ACCESS PROCEDURE:
1. Copy the certificate content from {username}_admin.crt
2. In the gadnet.pl login screen, click "Emergency Certificate Access"
3. Enter your username: {username}
4. Paste the certificate content (including BEGIN/END lines)
5. Click "Authenticate with Certificate"

SECURITY NOTES:
- Keep the private key ({username}_admin.key) secure and never share it
- This certificate is valid for 1 year from generation date
- Use only for emergency admin access when passkeys are unavailable
- Certificate access is logged and audited
- This certificate is part of the main PKI trust chain

CERTIFICATE CONTENT (for emergency access):
-------------------------------------------
"""

    def list_certificates(self):
        get_module_logger(__name__).info("Admin Certificates:")

        try:
            ca_manager = self._get_ca_manager()
            if ca_manager.root_ca_cert.exists():
                with open(ca_manager.root_ca_cert, "rb") as f:
                    root_cert = x509.load_pem_x509_certificate(f.read())
                get_module_logger(__name__).info(
                    f"  Root CA: {root_cert.subject.rfc4514_string()}"
                )
                get_module_logger(__name__).info(
                    f"    Expires: {root_cert.not_valid_after_utc}"
                )
                get_module_logger(__name__).info("")

            if ca_manager.intermediate_ca_cert.exists():
                with open(ca_manager.intermediate_ca_cert, "rb") as f:
                    inter_cert = x509.load_pem_x509_certificate(f.read())
                get_module_logger(__name__).info(
                    f"  Intermediate CA: {inter_cert.subject.rfc4514_string()}"
                )
                get_module_logger(__name__).info(
                    f"    Expires: {inter_cert.not_valid_after_utc}"
                )
                get_module_logger(__name__).info("")
        except Exception as e:
            get_module_logger(__name__).warning(f"  Could not read main PKI CAs: {e}")

        cert_files = list(Path.cwd().glob("*_admin.crt"))
        for cert_file in cert_files:
            try:
                with open(cert_file, "rb") as f:
                    cert = x509.load_pem_x509_certificate(f.read())

                username = None
                for attr in cert.subject:
                    if attr.oid == NameOID.COMMON_NAME:
                        username = attr.value
                        break

                user_uuid = None
                try:
                    san = cert.extensions.get_extension_for_class(
                        x509.SubjectAlternativeName
                    )
                    for name in san.value:
                        if isinstance(name, x509.UniformResourceIdentifier):
                            uri_value = name.value
                            if uri_value.startswith("urn:gadnet:user:"):
                                user_uuid = uri_value.replace("urn:gadnet:user:", "")
                                break
                except x509.ExtensionNotFound as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )

                get_module_logger(__name__).info(f"  Admin: {username}")
                if user_uuid:
                    get_module_logger(__name__).info(f"    User UUID: {user_uuid}")
                get_module_logger(__name__).info(
                    f"    Issuer: {cert.issuer.rfc4514_string()}"
                )
                get_module_logger(__name__).info(f"    Serial: {cert.serial_number}")
                get_module_logger(__name__).info(f"    Certificate: {cert_file}")
                get_module_logger(__name__).info(
                    f"    Expires: {cert.not_valid_after_utc}"
                )
                get_module_logger(__name__).info("")
            except Exception as e:
                get_module_logger(__name__).error(f"  Error reading {cert_file}: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="gadnet.pl Admin Certificate Management Tool"
    )

    parser.add_argument(
        "--generate-ca",
        action="store_true",
        help="Initialize main PKI infrastructure (Root CA + Intermediate CA)",
    )

    parser.add_argument(
        "--generate-admin",
        type=str,
        metavar="USERNAME",
        help="Generate admin certificate for specified username",
    )

    parser.add_argument(
        "--output-dir",
        type=str,
        metavar="DIR",
        help="Output directory for generated certificates (default: current directory)",
    )

    parser.add_argument(
        "--uuid",
        type=str,
        metavar="UUID",
        help="User UUID to embed in certificate (auto-generated if not provided)",
    )

    parser.add_argument(
        "--list", action="store_true", help="List all admin certificates"
    )

    args = parser.parse_args()

    if len(sys.argv) == 1:
        parser.print_help()
        return

    tool = AdminCertTool()

    if args.generate_ca:
        tool.generate_ca_certificate()

    if args.generate_admin:
        if not tool.generate_admin_certificate(
            args.generate_admin, args.output_dir, args.uuid
        ):
            sys.exit(1)

    if args.list:
        tool.list_certificates()


if __name__ == "__main__":
    main()
