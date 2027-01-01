#!/usr/bin/env python3

import asyncio
import os
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtensionOID, NameOID
from cryptography.x509.verification import (
    Criticality,
    ExtensionPolicy,
    PolicyBuilder,
    Store,
    VerificationError,
)

from ..core.config import IS_DEVELOPMENT, IS_WINDOWS, _get_system_value, get_config
from ..core.database import db

from ..infrastructure.logging.logger_factory import get_module_logger
from .internal_ca import (
    InternalCAManager,
    get_internal_ca_manager,
)
from .internal_ca import (
    internal_ca_manager as _internal_ca_manager_import,
)
from .revocation import RevocationChecker
from .utils import (
    CertificateValidator,
    _fix_cert_dir_permissions,
    _fix_cert_permissions,
    _read_file_privileged,
    _validate_key_permissions,
    _write_file_privileged,
)

logger = get_module_logger(__name__)


def _require_client_auth(
    policy: Any, cert: x509.Certificate, ext: x509.ExtendedKeyUsage
) -> None:
    if x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH not in ext:
        raise ValueError("clientAuth missing from EKU")


def client_chain_policy(store: Store) -> PolicyBuilder:
    ee_policy = ExtensionPolicy.webpki_defaults_ee().require_present(
        x509.ExtendedKeyUsage, Criticality.AGNOSTIC, _require_client_auth
    )
    return (
        PolicyBuilder()
        .store(store)
        .extension_policies(
            ca_policy=ExtensionPolicy.webpki_defaults_ca(), ee_policy=ee_policy
        )
    )


class CertificateChainInspection(NamedTuple):
    matches_current_ca: bool | None
    reason: str
    includes_intermediate: bool | None = None


def inspect_current_ca_chain(cert_path: Path | str) -> CertificateChainInspection:
    try:
        certs = x509.load_pem_x509_certificates(Path(cert_path).read_bytes())
    except (OSError, ValueError) as exc:
        return CertificateChainInspection(None, f"cannot read {cert_path}: {exc}")
    if not certs:
        return CertificateChainInspection(None, f"{cert_path} holds no certificate")

    ca_manager = get_internal_ca_manager()
    try:
        intermediate = x509.load_pem_x509_certificate(
            ca_manager.intermediate_ca_cert.read_bytes()
        )
        root = x509.load_pem_x509_certificate(ca_manager.root_ca_cert.read_bytes())
    except (OSError, ValueError) as exc:
        return CertificateChainInspection(None, f"cannot read the CA on disk: {exc}")

    leaf = certs[0]
    if leaf.issuer != intermediate.subject or not _verify_cert_signature(
        leaf, intermediate
    ):
        return CertificateChainInspection(
            False,
            "leaf was not signed by the Intermediate CA currently on disk - "
            "stale certificate after a re-flash, rotation or restore",
        )
    if intermediate.issuer != root.subject or not _verify_cert_signature(
        intermediate, root
    ):
        return CertificateChainInspection(
            False,
            "the Intermediate CA on disk does not verify under the current Root CA",
        )
    for bundled in certs[1:]:
        if bundled != intermediate:
            return CertificateChainInspection(
                False,
                "the chain bundled in the served file carries a different "
                "Intermediate CA than the one on disk",
            )
    return CertificateChainInspection(True, "", len(certs) > 1)


def chain_matches_current_ca(cert_path: Path | str) -> tuple[bool, str]:
    inspection = inspect_current_ca_chain(cert_path)
    return inspection.matches_current_ca is True, inspection.reason


def _verify_cert_signature(cert: x509.Certificate, ca_cert: x509.Certificate) -> bool:
    try:
        ca_pub = ca_cert.public_key()
        sig_hash = cert.signature_hash_algorithm
        if sig_hash is None:
            logger.warning("Certificate has no signature hash algorithm")
            return False
        if isinstance(ca_pub, rsa.RSAPublicKey):
            ca_pub.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                sig_hash,
            )
        elif isinstance(ca_pub, ec.EllipticCurvePublicKey):
            ca_pub.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                ec.ECDSA(sig_hash),
            )
        else:
            logger.warning(f"Unsupported CA public-key type: {type(ca_pub).__name__}")
            return False
        return True
    except InvalidSignature:
        return False
    except (ValueError, TypeError) as e:
        logger.warning(f"Signature verification raised: {e}")
        return False


def required_server_sans() -> list[str]:
    from api.core.config import router_hostname

    hostname = router_hostname()
    label = str(_get_system_value("ONBOARDING_HOST_LABEL", "onboarding")).strip()
    names = [hostname, f"admin.{hostname}", f"setup.{hostname}"]
    if label:
        names.append(f"{label}.{hostname}")
    return [*names, *_plugin_san_names()]


def _plugin_san_names() -> list[str]:
    from api.wp_agent.plugin_host import plugin_san_names

    return plugin_san_names()


def router_server_san_domains() -> list[str]:
    from api.core.config import router_host_names, router_hostname

    names = [*router_host_names()]
    base = router_hostname().split(".")[0]
    for extra in (f"{base}.local", f"admin.{base}.local", f"setup.{base}.local"):
        if extra not in names:
            names.append(extra)
    return [*names, *_plugin_san_names()]


def missing_required_sans(cert: x509.Certificate) -> list[str]:
    try:
        san = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
        names = {n.lower() for n in san.get_values_for_type(x509.DNSName)}
    except x509.ExtensionNotFound:
        names = set()
    return [n for n in required_server_sans() if n.lower() not in names]


class CertificateManager:

    def __init__(self):
        _ = get_config()

        if IS_WINDOWS or IS_DEVELOPMENT:
            self.cert_path = "./config/certs/server.pem"
            self.key_path = "./config/certs/server.key"
            self.ca_cert_path = "./config/ca/root_ca.crt"
            self.intermediate_ca_cert_path: str | None = (
                "./config/ca/intermediate_ca.crt"
            )
        else:
            self.cert_path = get_config().security.SERVER_CERT_PATH
            self.key_path = get_config().security.SERVER_KEY_PATH
            self.ca_cert_path = getattr(get_config().security, "CA_CERT_PATH", None)
            if self.ca_cert_path:
                self.intermediate_ca_cert_path = str(
                    Path(self.ca_cert_path).parent / "intermediate_ca.crt"
                )
            else:
                self.intermediate_ca_cert_path = None

        self.crl_url = getattr(get_config().security, "CRL_URL", None)
        self.ocsp_url = getattr(get_config().security, "OCSP_URL", None)
        self.ocsp_timeout = getattr(get_config().security, "OCSP_TIMEOUT", 10)
        self.allow_revocation_check_failure = getattr(
            get_config().security, "ALLOW_REVOCATION_CHECK_FAILURE", False
        )
        if IS_WINDOWS or IS_DEVELOPMENT:
            self.revocation_list_file = "./config/revoked_certs.txt"
        else:
            self.revocation_list_file = getattr(
                get_config().security,
                "REVOCATION_LIST_FILE",
                _get_system_value("CERT_DIR", "/etc/gadnet/certs") + "/revoked.txt",
            )

        self._revocation_checker = RevocationChecker(
            crl_url=self.crl_url,
            ocsp_url=self.ocsp_url,
            ocsp_timeout=self.ocsp_timeout,
            revocation_list_file=self.revocation_list_file,
            allow_revocation_check_failure=self.allow_revocation_check_failure,
            issuer_status_lookup=self._issuer_revocation_status,
        )

        self._ca_cert_cache: dict[str, tuple[float, x509.Certificate]] = {}

        if not self.crl_url and not self.ocsp_url:
            logger.info(
                "PKI-AUD-MED-01: no CRL_URL/OCSP_URL configured; client "
                "certificate revocation is enforced from the internal CA ledger, "
                "the cert_revoked:{serial} deny marker and the local list at %s. "
                "Set ZT_CRL_URL/ZT_OCSP_URL only for certificates issued outside "
                "this router.",
                self.revocation_list_file,
            )

        logger.debug("Initialized UnifiedCertificateManager")

    async def handle_certificate_fallback(self) -> bool:
        try:
            if os.path.exists(self.cert_path) and os.path.exists(self.key_path):
                validation_result = await self._validate_existing_certificate()
                if not validation_result["valid"]:
                    logger.warning(
                        f"Certificate validation failed: {validation_result['error']}"
                    )
                    return await self._handle_certificate_renewal()
                return True
            logger.warning("SSL certificates not found")
            return await self._generate_ca_signed_server_certificate()

        except (OSError, ValueError, TypeError) as e:
            logger.error(f"Certificate fallback handler error: {e}")
            return False

    async def _generate_ca_signed_server_certificate(self) -> bool:
        try:
            logger.info("Generating CA-signed server certificate...")

            ca_manager = get_internal_ca_manager()

            _config = get_config()
            router_ip = getattr(_config.network, "ROUTER_IP", "192.168.1.1")
            setup_ap_ip = getattr(_config.network, "SETUP_AP_IP", "192.168.100.1")

            gadnet_hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
            result = await ca_manager.generate_server_certificate(
                common_name=gadnet_hostname,
                san_domains=router_server_san_domains(),
                san_ips=[router_ip, setup_ap_ip, "127.0.0.1"],
                validity_days=100,
            )

            if not result.get("success"):
                errors = result.get("errors", ["Unknown error"])
                logger.error(f"Failed to generate CA-signed certificate: {errors}")
                return False

            cert_dir = os.path.dirname(self.cert_path)
            os.makedirs(cert_dir, exist_ok=True)
            _fix_cert_dir_permissions(cert_dir)

            _write_file_privileged(
                self.cert_path, result["certificate"].encode("utf-8"), mode="644"
            )

            _write_file_privileged(
                self.key_path, result["private_key"].encode("utf-8"), mode="640"
            )

            _fix_cert_permissions(self.key_path, self.cert_path)

            logger.info("CA-signed server certificate generated successfully")
            logger.info(f"  Serial: {result.get('serial_number')}")
            logger.info(f"  Expires: {result.get('expiry_date')}")
            logger.info("  Issuer: gadnet.pl Intermediate CA")

            return True

        except (ValueError, TypeError, OSError) as e:
            logger.error(f"Failed to generate CA-signed certificate: {e}")
            logger.critical("=" * 60)
            logger.critical(
                "CRITICAL: CA infrastructure failed - cannot generate certificate!"
            )
            logger.critical(
                "Self-signed certificates are NOT allowed - fix CA infrastructure first"
            )
            logger.critical(
                "Root cause: Check /etc/gadnet/ca/ directory and permissions"
            )
            logger.critical("=" * 60)
            ca_manager = get_internal_ca_manager()
            logger.critical(f"CA dir: {ca_manager.ca_dir}")
            logger.critical(f"Root CA exists: {ca_manager.root_ca_cert.exists()}")
            logger.critical(f"Root CA key exists: {ca_manager.root_ca_key.exists()}")
            logger.critical(
                f"Intermediate CA exists: {ca_manager.intermediate_ca_cert.exists()}"
            )
            logger.critical(
                f"Intermediate CA key exists: {ca_manager.intermediate_ca_key.exists()}"
            )
            return False

    def _check_certificate_security(self, cert: x509.Certificate) -> list[str]:
        errors = []
        now = datetime.now(UTC)

        if cert.not_valid_before_utc > now:
            errors.append("Certificate is not yet valid")
        if cert.not_valid_after_utc < now:
            errors.append("Certificate has expired")

        try:
            public_key = cert.public_key()
            if isinstance(public_key, rsa.RSAPublicKey):
                if public_key.key_size < 2048:
                    errors.append(
                        f"Certificate uses weak RSA key ({public_key.key_size} bits, minimum 2048)"
                    )
            elif isinstance(public_key, ec.EllipticCurvePublicKey):
                if public_key.curve.key_size < 256:
                    errors.append(
                        f"Certificate uses weak EC curve ({public_key.curve.name}, minimum 256-bit)"
                    )
            else:
                errors.append(
                    f"Unsupported public-key type: {type(public_key).__name__}"
                )
        except (ValueError, TypeError) as e:
            logger.debug(
                f"Could not analyze public key for certificate validation: {e}"
            )
            errors.append("Could not verify public key strength")

        sig_algo = (
            cert.signature_hash_algorithm.name
            if cert.signature_hash_algorithm
            else "unknown"
        )
        weak_algorithms = ["md5", "sha1"]
        if any(weak_algo in sig_algo.lower() for weak_algo in weak_algorithms):
            errors.append(f"Certificate uses weak signature algorithm: {sig_algo}")

        return errors

    def _handle_self_signed_certificate(
        self, cert: x509.Certificate, validation_errors: list[str] | None = None
    ) -> dict[str, Any] | None:
        if cert.issuer != cert.subject:
            return None

        logger.warning("=" * 60)
        logger.warning("Server certificate is SELF-SIGNED - needs CA signature")
        logger.warning(f"  Subject: {cert.subject.rfc4514_string()}")
        logger.warning(f"  Issuer:  {cert.issuer.rfc4514_string()}")
        logger.warning("=" * 60)
        logger.info(
            "Triggering CA-signed certificate generation (self-signed not allowed)"
        )
        error = "Self-signed certificate requires CA signature"
        if validation_errors:
            error = f"{error}; {'; '.join(validation_errors)}"
        return {
            "valid": False,
            "error": error,
            "needs_ca_signing": True,
        }

    async def _handle_expiring_certificate(
        self, cert: x509.Certificate
    ) -> dict[str, Any] | None:
        now = datetime.now(UTC)
        expires_soon_renewal = now + timedelta(days=7)
        expires_soon_warning = now + timedelta(days=30)

        if cert.not_valid_after_utc < expires_soon_renewal:
            logger.warning(
                f"Certificate expires soon, auto-renewal triggered: {cert.not_valid_after_utc}"
            )
            await self._log_certificate_event(
                "certificate_auto_renewal_triggered",
                {
                    "current_expiry": cert.not_valid_after_utc.isoformat(),
                    "days_until_expiry": (cert.not_valid_after_utc - now).days,
                },
            )
            renewal_success = await self._generate_ca_signed_server_certificate()
            if renewal_success:
                logger.info(
                    "Certificate renewed successfully with CA-signed certificate"
                )
                return {"valid": True, "renewed": True}
            logger.error("Failed to renew expiring certificate")
            return {"valid": False, "error": "Certificate renewal failed"}

        if cert.not_valid_after_utc < expires_soon_warning:
            logger.warning(
                f"Certificate expires in {(cert.not_valid_after_utc - now).days} days"
            )
            await self._schedule_certificate_monitoring(cert.not_valid_after_utc)

        return None

    async def _validate_existing_certificate(self) -> dict[str, Any]:
        try:
            with open(self.cert_path, "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read())

            validation_errors = self._check_certificate_security(cert)

            self_signed_result = self._handle_self_signed_certificate(
                cert, validation_errors
            )
            if self_signed_result is not None:
                return self_signed_result

            chain_ok, chain_reason = chain_matches_current_ca(self.cert_path)
            if not chain_ok:
                logger.error("=" * 60)
                logger.error("Server certificate does not chain to the current CA")
                logger.error(f"  {chain_reason}")
                logger.error(f"  Subject: {cert.subject.rfc4514_string()}")
                logger.error(f"  Issuer:  {cert.issuer.rfc4514_string()}")
                logger.error("  Clients see ERR_CERT_AUTHORITY_INVALID until reissued")
                logger.error("=" * 60)
                return {
                    "valid": False,
                    "error": f"Certificate does not chain to the current CA: {chain_reason}",
                    "needs_ca_signing": True,
                }

            if validation_errors:
                logger.error(
                    f"Certificate validation failed: {', '.join(validation_errors)}"
                )
                return {"valid": False, "error": "; ".join(validation_errors)}

            missing = missing_required_sans(cert)
            if missing:
                logger.warning(f"Server certificate lacks SAN(s) {missing} - reissuing")
                return {
                    "valid": False,
                    "error": f"Certificate lacks SAN(s): {', '.join(missing)}",
                    "needs_ca_signing": True,
                }

            expiry_result = await self._handle_expiring_certificate(cert)
            if expiry_result is not None:
                return expiry_result

            logger.info("Valid SSL certificates found")
            return {"valid": True, "error": None}

        except (ValueError, TypeError, OSError) as cert_error:
            logger.error(f"Certificate validation failed: {cert_error}")
            return {"valid": False, "error": str(cert_error)}

    async def _handle_certificate_renewal(self) -> bool:
        return await self._generate_ca_signed_server_certificate()

    async def _backup_existing_certificates(self) -> bool:
        try:
            if os.path.exists(self.cert_path):
                timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
                backup_cert = f"{self.cert_path}.backup_{timestamp}"
                backup_key = f"{self.key_path}.backup_{timestamp}"

                shutil.copy2(self.cert_path, backup_cert)
                shutil.copy2(self.key_path, backup_key)

                logger.info(f"Certificates backed up with timestamp: {timestamp}")
            return True

        except OSError as e:
            logger.warning(f"Failed to backup existing certificates: {e}")
            return False

    async def _schedule_certificate_monitoring(self, expiry_date: datetime) -> bool:
        try:
            monitoring_data = {
                "certificate_path": self.cert_path,
                "expiry_date": expiry_date.isoformat(),
                "next_check": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
                "alerts_sent": [],
                "monitoring_enabled": True,
            }

            await db.set("certificate_monitoring", monitoring_data, expire=86400 * 60)
            logger.info(f"Certificate monitoring scheduled for: {expiry_date}")
            return True

        except (ConnectionError, OSError) as e:
            logger.error(f"Failed to schedule certificate monitoring: {e}")
            return False

    async def get_certificate_info(self) -> dict[str, Any] | None:
        try:
            if not os.path.exists(self.cert_path):
                return None

            with open(self.cert_path, "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read())

            return {
                "subject": str(cert.subject),
                "issuer": str(cert.issuer),
                "serial_number": str(cert.serial_number),
                "not_valid_before": cert.not_valid_before_utc.isoformat(),
                "not_valid_after": cert.not_valid_after_utc.isoformat(),
                "days_until_expiry": (
                    cert.not_valid_after_utc - datetime.now(UTC)
                ).days,
                "signature_algorithm": (
                    cert.signature_hash_algorithm.name
                    if cert.signature_hash_algorithm
                    else "unknown"
                ),
                "key_size": (
                    cert.public_key().key_size
                    if hasattr(cert.public_key(), "key_size")
                    else "Unknown"
                ),
                "is_self_signed": cert.issuer == cert.subject,
                "chains_to_current_ca": chain_matches_current_ca(self.cert_path)[0],
            }

        except (ValueError, TypeError, OSError) as e:
            logger.error(f"Failed to get certificate info: {e}")
            return None

    async def get_admin_certificates(self, admin_id: str) -> list[str]:
        try:
            cert_key = f"admin_certificates:{admin_id}"
            cert_data = await db.get(cert_key)
            return cert_data.get("fingerprints", []) if cert_data else []
        except (ConnectionError, OSError) as e:
            logger.error(f"Failed to get admin certificates: {e}")
            return []

    async def validate_certificate_by_fingerprint(self, fingerprint: str) -> bool:
        try:
            trusted_certs = await db.get("trusted_certificate_fingerprints")
            if trusted_certs and fingerprint in trusted_certs.get("fingerprints", []):
                return True

            all_admins = await db.keys("admin_certificates:*", user_context=None)
            for admin_key in all_admins:
                admin_certs = await db.get(admin_key)
                if admin_certs and fingerprint in admin_certs.get("fingerprints", []):
                    return True

            return False

        except (ConnectionError, OSError) as e:
            logger.error(f"Failed to validate certificate fingerprint: {e}")
            return False

    def _load_pem_cert_cached(self, path_str: str | None) -> x509.Certificate | None:
        if not path_str:
            return None
        try:
            stat = Path(path_str).stat()
        except OSError as e:
            logger.debug(f"CA certificate not available at {path_str}: {e}")
            return None

        cache = getattr(self, "_ca_cert_cache", None)
        if cache is not None:
            cached = cache.get(path_str)
            if cached is not None and cached[0] == stat.st_mtime:
                return cached[1]

        try:
            with open(path_str, "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read())
        except (ValueError, TypeError, OSError) as e:
            logger.error(f"Failed to load CA certificate {path_str}: {e}")
            return None

        if cache is not None:
            cache[path_str] = (stat.st_mtime, cert)
        return cert

    def load_ca_certificate(self) -> x509.Certificate | None:
        return self._load_pem_cert_cached(self.ca_cert_path)

    def load_intermediate_ca_certificate(self) -> x509.Certificate | None:
        return self._load_pem_cert_cached(self.intermediate_ca_cert_path)

    def _parse_and_validate_cert_basics(
        self, cert_pem: str, expected_username: str
    ) -> tuple[x509.Certificate | None, str | None]:
        if not cert_pem:
            logger.warning("No certificate provided for verification")
            return None, None

        cert = x509.load_pem_x509_certificate(cert_pem.encode())
        now = datetime.now(UTC)

        if cert.not_valid_before_utc > now:
            logger.warning(f"Certificate not yet valid: {cert.not_valid_before_utc}")
            return None, None

        if cert.not_valid_after_utc < now:
            logger.warning(f"Certificate has expired: {cert.not_valid_after_utc}")
            return None, None

        cn = None
        for attribute in cert.subject:
            if attribute.oid == NameOID.COMMON_NAME:
                if isinstance(attribute.value, str):
                    cn = attribute.value
                break

        if not cn:
            logger.warning("Certificate has no Common Name")
            return None, None

        if cn != expected_username:
            logger.warning(
                f"Certificate CN '{cn}' does not match expected username '{expected_username}'"
            )
            return None, None

        if CertificateValidator.is_ca_certificate(cert):
            logger.warning(
                f"Certificate for {cn} is a CA certificate - rejected for client auth"
            )
            return None, None

        if not CertificateValidator.validate_key_usage(cert):
            logger.warning(f"Certificate for {cn} has invalid key usage")
            return None, None

        if not CertificateValidator.validate_extended_key_usage(cert):
            logger.warning(f"Certificate for {cn} has invalid extended key usage")
            return None, None

        if not CertificateValidator.validate_certificate_policies(cert):
            logger.warning(f"Certificate for {cn} has invalid certificate policies")
            return None, None

        return cert, cn

    def _verify_cert_chain_sync(
        self, cert_pem: str, expected_username: str
    ) -> tuple[x509.Certificate, x509.Certificate] | None:
        cert, cn = self._parse_and_validate_cert_basics(cert_pem, expected_username)
        if cert is None or cn is None:
            return None

        root = self.load_ca_certificate()
        if root is None:
            logger.warning(
                "Client certificate verification requires the configured Root CA"
            )
            return None
        issuer = self._verified_client_issuer(
            cert, root, self.load_intermediate_ca_certificate(), cn
        )
        return (cert, issuer) if issuer is not None else None

    async def verify_certificate(self, cert_pem: str, expected_username: str) -> bool:
        try:
            verified = await asyncio.to_thread(
                self._verify_cert_chain_sync, cert_pem, expected_username
            )
            if verified is None:
                return False
            cert, issuer = verified
            if not await self._revocation_checker.check_certificate_revocation(
                cert, issuer=issuer
            ):
                logger.warning(
                    "Certificate revocation check failed for %s", expected_username
                )
                return False
            return True
        except (
            ValueError,
            TypeError,
            UnsupportedAlgorithm,
            x509.DuplicateExtension,
        ) as exc:
            logger.warning("Certificate verification error: %s", exc)
            return False

    def _verify_chain_with_policybuilder(
        self,
        leaf_cert: x509.Certificate,
        root_cert: x509.Certificate,
        intermediate_cert: x509.Certificate | None,
        cn: str,
    ) -> bool:
        return (
            self._verified_client_issuer(leaf_cert, root_cert, intermediate_cert, cn)
            is not None
        )

    @staticmethod
    def _verified_client_issuer(
        leaf_cert: x509.Certificate,
        root_cert: x509.Certificate,
        intermediate_cert: x509.Certificate | None,
        cn: str,
    ) -> x509.Certificate | None:
        try:
            verifier = client_chain_policy(Store([root_cert])).build_client_verifier()
            intermediates = [intermediate_cert] if intermediate_cert else []
            verified = verifier.verify(leaf_cert, intermediates)
            if len(verified.chain) > 1:
                return verified.chain[1]
        except (VerificationError, ValueError, TypeError) as exc:
            logger.warning("Certificate chain validation failed for %s: %s", cn, exc)
        return None

    async def _issuer_revocation_status(self, serial: str) -> bool | None:
        try:
            if await db.get(f"cert_revoked:{serial}"):
                return False
        except Exception as e:
            logger.warning(f"cert_revoked marker lookup failed for {serial}: {e}")
        try:
            row = await get_internal_ca_manager().get_certificate_by_serial(int(serial))
        except (ValueError, OSError) as e:
            logger.error(f"Issuer ledger lookup failed for serial {serial}: {e}")
            return None
        if not row:
            return None
        return str(row.get("status", "")).lower() != "revoked"

    def get_certificate_info_from_pem(self, cert_pem: str) -> dict | None:
        if not cert_pem or not isinstance(cert_pem, str):
            return None

        try:
            cert = x509.load_pem_x509_certificate(cert_pem.encode())

            return {
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "serial_number": str(cert.serial_number),
                "not_valid_before": cert.not_valid_before_utc.isoformat(),
                "not_valid_after": cert.not_valid_after_utc.isoformat(),
                "signature_algorithm": (
                    cert.signature_hash_algorithm.name
                    if cert.signature_hash_algorithm
                    else "unknown"
                ),
                "version": cert.version.name,
            }

        except (ValueError, TypeError) as e:
            logger.error(f"Failed to parse certificate PEM: {e}")
            return None

    def extract_user_uuid_from_cert(self, cert_pem: str) -> str | None:
        if not cert_pem or not isinstance(cert_pem, str):
            return None

        try:
            cert = x509.load_pem_x509_certificate(cert_pem.encode())

            try:
                san = cert.extensions.get_extension_for_class(
                    x509.SubjectAlternativeName
                )
                for name in san.value:
                    if isinstance(name, x509.UniformResourceIdentifier):
                        uri_value = name.value
                        if uri_value.startswith("urn:gadnet:user:"):
                            uuid_str = uri_value.replace("urn:gadnet:user:", "")
                            logger.debug(
                                f"Extracted user UUID from certificate: {uuid_str[:8]}..."
                            )
                            return uuid_str
            except x509.ExtensionNotFound:
                logger.debug("Certificate has no SAN extension - no UUID embedded")

            return None

        except (ValueError, TypeError) as e:
            logger.error(f"Failed to extract UUID from certificate: {e}")
            return None

    async def _log_certificate_event(self, event_type: str, details: dict[str, Any]):
        try:
            from api.infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type=event_type, details=details, severity="low"
            )
        except ImportError:
            logger.debug(f"Audit logger not available, logging locally: {event_type}")
        except Exception as e:
            logger.error(f"Failed to log certificate event: {e}")

    async def is_signed_by_internal_ca(self, cert_path: Path | None = None) -> bool:
        try:
            check_path = cert_path or Path(self.cert_path)

            if not check_path.exists():
                logger.debug(f"Certificate file does not exist: {check_path}")
                return False

            with open(check_path, "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read())

            if cert.issuer == cert.subject:
                logger.debug(f"Certificate is self-signed: {check_path}")
                return False

            ca_manager = get_internal_ca_manager()
            if not ca_manager.intermediate_ca_cert.exists():
                logger.debug("Intermediate CA certificate not found")
                return False

            with open(ca_manager.intermediate_ca_cert, "rb") as f:
                intermediate_cert = x509.load_pem_x509_certificate(f.read())

            if cert.issuer != intermediate_cert.subject:
                logger.debug(
                    f"Certificate issuer does not match internal CA: {check_path}"
                )
                return False
            if not _verify_cert_signature(cert, intermediate_cert):
                logger.warning(
                    f"Certificate issuer matches Intermediate CA name but signature does not verify: {check_path}"
                )
                return False
            logger.debug(
                f"Certificate is signed by internal Intermediate CA: {check_path}"
            )
            return True

        except (ValueError, TypeError, OSError) as e:
            logger.error(f"Error checking certificate signature: {e}")
            return False


_certificate_manager_instance = None


def get_certificate_manager():
    global _certificate_manager_instance
    if _certificate_manager_instance is None:
        _certificate_manager_instance = CertificateManager()
    return _certificate_manager_instance


class _CertificateManagerProxy:

    _instance = None

    def __getattr__(self, name):
        if _CertificateManagerProxy._instance is None:
            _CertificateManagerProxy._instance = CertificateManager()
        return getattr(_CertificateManagerProxy._instance, name)

    def __repr__(self):
        return f"<CertificateManagerProxy -> {self._instance}>"


certificate_manager = _CertificateManagerProxy()

internal_ca_manager = _internal_ca_manager_import


__all__ = [
    "CertificateManager",
    "InternalCAManager",
    "certificate_manager",
    "internal_ca_manager",
    "get_certificate_manager",
    "get_internal_ca_manager",
    "_validate_key_permissions",
    "_fix_cert_permissions",
    "_fix_cert_dir_permissions",
    "_write_file_privileged",
    "_read_file_privileged",
    "CertificateValidator",
]
