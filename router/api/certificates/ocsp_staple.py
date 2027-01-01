from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp

from ..infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)

CA_DIR = Path("/etc/gadnet/ca")


def build_self_ocsp_response(server_cert_path: Path | str) -> bytes:
    server_cert_path = Path(server_cert_path)

    intermediate_cert_path = CA_DIR / "intermediate_ca.crt"
    intermediate_key_path = CA_DIR / "intermediate_ca.key"

    if not intermediate_cert_path.exists() or not intermediate_key_path.exists():
        logger.debug("OCSP staple skipped: intermediate CA missing at %s", CA_DIR)
        return b""
    if not server_cert_path.exists():
        logger.debug("OCSP staple skipped: server cert missing at %s", server_cert_path)
        return b""

    try:
        with open(server_cert_path, "rb") as f:
            server_cert = x509.load_pem_x509_certificate(f.read())
        with open(intermediate_cert_path, "rb") as f:
            intermediate_cert = x509.load_pem_x509_certificate(f.read())
    except Exception as exc:
        logger.debug("OCSP staple cert load failed: %s", exc)
        return b""

    try:
        from .internal_ca import InternalCAManager
    except Exception as exc:  # pragma: no cover
        logger.debug("InternalCAManager unavailable for OCSP staple: %s", exc)
        return b""

    try:
        ca_manager = InternalCAManager()
        intermediate_key = ca_manager._load_private_key_with_migration(
            intermediate_key_path
        )
    except Exception as exc:
        logger.debug("OCSP staple intermediate key load failed: %s", exc)
        return b""

    now = datetime.now(UTC)

    builder = ocsp.OCSPResponseBuilder()
    builder = builder.add_response(
        cert=server_cert,
        issuer=intermediate_cert,
        algorithm=hashes.SHA256(),
        cert_status=ocsp.OCSPCertStatus.GOOD,
        this_update=now,
        next_update=now + timedelta(hours=1),
        revocation_time=None,
        revocation_reason=None,
    )
    builder = builder.responder_id(ocsp.OCSPResponderEncoding.HASH, intermediate_cert)

    try:
        response = builder.sign(intermediate_key, hashes.SHA256())
        return response.public_bytes(serialization.Encoding.DER)
    except Exception as exc:
        logger.debug("OCSP staple sign failed: %s", exc)
        return b""
