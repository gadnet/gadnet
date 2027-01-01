import hashlib
import socket
import ssl
from dataclasses import dataclass
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.x509.oid import SignatureAlgorithmOID

from ..core.config import MAIN_HTTPS_PORT, get_config, router_hostname
from .internal_ca import get_internal_ca_manager


@dataclass(frozen=True)
class TlsObservation:
    status: Literal[
        "verified", "verification_failed", "unexpected_certificate", "unavailable"
    ]
    version: str | None = None
    expires_at: str | None = None
    fingerprint_sha256: str | None = None
    has_ip_sans: bool | None = None


def probe_admin_tls() -> TlsObservation:
    return _probe_tls(f"admin.{router_hostname()}", MAIN_HTTPS_PORT)


def probe_household_tls() -> TlsObservation:
    from ..browser.listener import browser_api_port
    from ..onboarding.hosting import onboarding_host

    return _probe_tls(onboarding_host(), browser_api_port())


def probe_pq_tls() -> TlsObservation:
    hostname = get_config().security.CA_PQ_SERVER_HOSTNAME
    try:
        root = get_internal_ca_manager().pq_root_ca_cert
        try:
            context = ssl.create_default_context(cafile=str(root))
        except OSError:
            return _diagnose_pq_verification_failure(hostname, default="unavailable")
        context.hostname_checks_common_name = False
        certificate, version, fingerprint = _read_live_certificate(
            context, hostname, MAIN_HTTPS_PORT
        )
        if not _is_mldsa65_certificate(certificate):
            return TlsObservation("unexpected_certificate")
        return TlsObservation(
            status="verified",
            version=version,
            expires_at=certificate.not_valid_after_utc.isoformat(),
            fingerprint_sha256=fingerprint,
        )
    except ssl.SSLCertVerificationError:
        return _diagnose_pq_verification_failure(hostname)
    except (OSError, ValueError):
        return TlsObservation("unavailable")


def _is_mldsa65_certificate(certificate: x509.Certificate) -> bool:
    return (
        certificate.signature_algorithm_oid == SignatureAlgorithmOID.ML_DSA_65
        and isinstance(certificate.public_key(), MLDSA65PublicKey)
    )


def _diagnose_pq_verification_failure(
    hostname: str,
    *,
    default: Literal["verification_failed", "unavailable"] = "verification_failed",
) -> TlsObservation:
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        certificate, _, _ = _read_live_certificate(context, hostname, MAIN_HTTPS_PORT)
        if not _is_mldsa65_certificate(certificate):
            return TlsObservation("unexpected_certificate")
    except (OSError, ValueError):
        pass
    return TlsObservation(default)


def _read_live_certificate(
    context: ssl.SSLContext, hostname: str, port: int
) -> tuple[x509.Certificate, str | None, str]:
    with (
        socket.create_connection(("127.0.0.1", port), timeout=1.0) as tcp,
        context.wrap_socket(tcp, server_hostname=hostname) as tls,
    ):
        cert = tls.getpeercert(binary_form=True)
        if not cert:
            raise ValueError("The TLS peer did not present a certificate")
        return (
            x509.load_der_x509_certificate(cert),
            tls.version(),
            hashlib.sha256(cert).hexdigest(),
        )


def _probe_tls(hostname: str, port: int) -> TlsObservation:
    try:
        context = ssl.create_default_context()
        context.hostname_checks_common_name = False
        root = get_internal_ca_manager().root_ca_cert
        try:
            context.load_verify_locations(cafile=str(root))
        except FileNotFoundError:
            pass
        certificate, version, fingerprint = _read_live_certificate(
            context, hostname, port
        )
        sans = certificate.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
        return TlsObservation(
            status="verified",
            version=version,
            expires_at=certificate.not_valid_after_utc.isoformat(),
            fingerprint_sha256=fingerprint,
            has_ip_sans=bool(sans.value.get_values_for_type(x509.IPAddress)),
        )
    except ssl.SSLCertVerificationError:
        return TlsObservation("verification_failed")
    except (OSError, ValueError, x509.ExtensionNotFound):
        return TlsObservation("unavailable")
