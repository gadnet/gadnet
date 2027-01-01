from __future__ import annotations

import ssl
from datetime import UTC, datetime
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)


def request_tls_connection(request: Any) -> Any:
    scope = getattr(request, "scope", None)
    transport = scope.get("transport") if scope else None
    describe_transport = getattr(transport, "get_extra_info", None)
    return describe_transport("ssl_object") if callable(describe_transport) else None


def request_client_certificate_mode(request: Any) -> ssl.VerifyMode | None:
    context = getattr(request_tls_connection(request), "context", None)
    return context.verify_mode if isinstance(context, ssl.SSLContext) else None


def get_tls_peer_cert_pem(request: Any) -> str | None:
    try:
        scope = getattr(request, "scope", None)
        transport = scope.get("transport") if scope else None
        if not transport or not hasattr(transport, "get_extra_info"):
            return None
        if not transport.get_extra_info("peercert"):
            return None
        ssl_object = transport.get_extra_info("ssl_object")
        if not ssl_object:
            return None
        peer_cert_der = ssl_object.getpeercert(binary_form=True)
        if not peer_cert_der:
            return None
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        cert = x509.load_der_x509_certificate(peer_cert_der)
        return cert.public_bytes(serialization.Encoding.PEM).decode()
    except Exception as e:
        _logger.debug(f"TLS-PEER: could not read the peer certificate: {e}")
        return None


async def verify_peer_cert_for(
    pem: str, expected_serial: str, username: str | None
) -> tuple[bool, str | None]:
    try:
        from cryptography import x509

        cert = x509.load_pem_x509_certificate(pem.encode())
    except Exception:
        return False, "certificate_unparsable"

    if str(cert.serial_number) != str(expected_serial):
        return False, "certificate_serial_mismatch"

    now = datetime.now(UTC)
    if cert.not_valid_after_utc < now:
        return False, "certificate_expired"
    if cert.not_valid_before_utc > now:
        return False, "certificate_not_yet_valid"

    if not username:
        return False, "certificate_identity_missing"
    try:
        from api.certificates import certificate_manager

        if not await certificate_manager.verify_certificate(pem, username):
            return False, "certificate_chain_verification_failed"
    except Exception as e:
        _logger.warning(f"TLS-PEER: chain verification error: {e}")
        return False, "certificate_verification_error"

    return True, None
