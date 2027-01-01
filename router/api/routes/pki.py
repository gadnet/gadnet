import asyncio
import hashlib
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp
from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field

from api.i18n import _

from ..auth.dependencies import require_admin
from ..certificates import InternalCAManager
from ..certificates.internal_ca import map_revocation_reason
from ..core.config import get_config
from ..core.exceptions import (
    HTTPInternalError,
    HTTPNotFoundError,
    HTTPRateLimitError,
    HTTPServiceUnavailableError,
    HTTPValidationError,
)
from ..infrastructure.errors import ADMIN_RESPONSES, PUBLIC_RESPONSES
from ..infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
from ..infrastructure.middleware.rate_limiting.redis_limiter import (
    redis_rate_limiter,
)
from ..infrastructure.middleware.rate_limiting.types import RateLimitStatus
from ..network.utilities import get_client_ip

pki_router = APIRouter(tags=["PKI"])


class PkiSelftestResponse(BaseModel):

    valid: bool
    reason: str
    served_certificate_path: str
    distributed_root_path: str
    served_certificates_in_file: int
    distributed_root_matches_signing_root: bool
    root: dict[str, Any] | None = None
    intermediate: dict[str, Any] | None = None
    served_leaf: dict[str, Any] | None = None
    served_includes_intermediate: bool | None = None
    hint: str | None = None


def _ca_dir() -> Path:
    from ..certificates.internal_ca import get_internal_ca_manager

    return get_internal_ca_manager().ca_dir


_INTERMEDIATE_KEY_CACHE: tuple[float, object] | None = None
_OCSP_RATE_LIMIT_PER_MIN = 120

_OCSP_NEXT_UPDATE_BY_TYPE: dict[str, timedelta] = {
    "admin": timedelta(minutes=5),
    "admin_client": timedelta(minutes=5),
    "server": timedelta(minutes=5),
    "server_custom": timedelta(hours=1),
    "csr_signed": timedelta(hours=1),
    "local_server": timedelta(hours=1),
    "local_imported": timedelta(hours=1),
    "archived": timedelta(hours=24),
    "revoked": timedelta(hours=24),
}
_OCSP_NEXT_UPDATE_DEFAULT = timedelta(hours=1)


def _ocsp_next_update_for(cert_info: dict | None, now: datetime) -> datetime:
    if cert_info is None:
        return now + _OCSP_NEXT_UPDATE_BY_TYPE["admin"]
    cert_type = (cert_info.get("certificate_type") or "").strip().lower()
    if (cert_info.get("status") or "").strip().lower() == "revoked":
        return now + _OCSP_NEXT_UPDATE_BY_TYPE["revoked"]
    return now + _OCSP_NEXT_UPDATE_BY_TYPE.get(cert_type, _OCSP_NEXT_UPDATE_DEFAULT)


def _decode_ocsp_get_request(encoded: str) -> bytes:
    import base64
    from urllib.parse import unquote

    text = "".join(unquote(encoded).split())
    text = text.replace("-", "+").replace("_", "/").rstrip("=")
    text += "=" * (-len(text) % 4)
    return base64.b64decode(text, validate=True)


def clear_intermediate_key_cache() -> None:
    global _INTERMEDIATE_KEY_CACHE
    _INTERMEDIATE_KEY_CACHE = None


def compute_root_ca_fingerprint(root_ca_path: Path | None = None) -> str:
    path = root_ca_path or (_ca_dir() / "root_ca.crt")
    try:
        with open(path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        digest = cert.fingerprint(hashes.SHA256()).hex().upper()
        return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))
    except FileNotFoundError:
        return ""
    except Exception as e:
        get_module_logger(__name__).warning(
            f"Failed to compute Root CA fingerprint: {e}"
        )
        return ""


def _ca_fingerprint_header_value() -> str | None:
    fp = compute_root_ca_fingerprint()
    if not fp:
        return None
    return "sha256:" + fp.replace(":", "").lower()


def _crl_cache_control_for(crl_path: Path) -> str:
    try:
        with open(crl_path, "rb") as f:
            crl = x509.load_der_x509_crl(f.read())
        next_update = crl.next_update_utc
        if next_update is None:
            return "public, max-age=300, must-revalidate"
        remaining = int((next_update - datetime.now(UTC)).total_seconds())
        max_age = max(0, min(3600, remaining))
        return f"public, max-age={max_age}, must-revalidate"
    except Exception:
        return "public, max-age=300, must-revalidate"


def _get_intermediate_key_cached(ca_manager: "InternalCAManager", key_path: Path):
    global _INTERMEDIATE_KEY_CACHE
    try:
        mtime = key_path.stat().st_mtime
    except OSError:
        return ca_manager._load_private_key_with_migration(key_path)

    cached = _INTERMEDIATE_KEY_CACHE
    if cached is not None and cached[0] == mtime:
        return cached[1]

    key = ca_manager._load_private_key_with_migration(key_path)
    _INTERMEDIATE_KEY_CACHE = (mtime, key)
    return key


def _root_ca_response_headers(filename: str, *, inline: bool = False) -> dict[str, str]:
    disposition = "inline" if inline else "attachment"
    headers = {
        "Content-Disposition": f"{disposition}; filename={filename}",
        "Cache-Control": "public, max-age=86400",
        "X-Content-Type-Options": "nosniff",
    }
    fp_header = _ca_fingerprint_header_value()
    if fp_header is not None:
        headers["X-CA-Fingerprint"] = fp_header
    return headers


@pki_router.get(
    "/root_ca.crt",
    response_class=FileResponse,
    responses=PUBLIC_RESPONSES | {404: {"description": "CA certificate not found"}},
    status_code=status.HTTP_200_OK,
    summary="Download Root CA certificate in PEM format",
)
async def get_root_ca_certificate():
    root_ca_path = _ca_dir() / "root_ca.crt"

    if not root_ca_path.exists():
        get_module_logger(__name__).warning("Root CA certificate not found")
        raise HTTPNotFoundError(detail=_("Root CA certificate not found"))

    get_module_logger(__name__).debug("Root CA certificate downloaded")
    return FileResponse(
        path=root_ca_path,
        media_type="application/x-pem-file",
        filename="gadnet-root-ca.crt",
        headers=_root_ca_response_headers("gadnet-root-ca.crt", inline=True),
    )


@pki_router.get(
    "/ca.pem",
    response_class=FileResponse,
    responses=PUBLIC_RESPONSES | {404: {"description": "CA certificate not found"}},
    status_code=status.HTTP_200_OK,
    summary="Download Root CA certificate in PEM format",
)
async def get_ca_pem():
    root_ca_path = _ca_dir() / "root_ca.crt"

    if not root_ca_path.exists():
        get_module_logger(__name__).warning("Root CA certificate not found")
        raise HTTPNotFoundError(detail=_("Root CA certificate not found"))

    get_module_logger(__name__).debug("Root CA certificate downloaded (PEM format)")
    return FileResponse(
        path=root_ca_path,
        media_type="application/x-pem-file",
        filename="gadnet-root-ca.pem",
        headers=_root_ca_response_headers("gadnet-root-ca.pem"),
    )


@pki_router.get(
    "/ca.crt",
    response_class=FileResponse,
    responses=PUBLIC_RESPONSES | {404: {"description": "CA certificate not found"}},
    status_code=status.HTTP_200_OK,
    summary="Download Root CA certificate in CRT format",
)
async def get_ca_crt():
    root_ca_path = _ca_dir() / "root_ca.crt"

    if not root_ca_path.exists():
        get_module_logger(__name__).warning("Root CA certificate not found")
        raise HTTPNotFoundError(detail=_("Root CA certificate not found"))

    get_module_logger(__name__).debug("Root CA certificate downloaded (CRT format)")
    return FileResponse(
        path=root_ca_path,
        media_type="application/x-x509-ca-cert",
        filename="gadnet-root-ca.crt",
        headers=_root_ca_response_headers("gadnet-root-ca.crt"),
    )


@pki_router.get(
    "/ca.der",
    response_class=Response,
    responses=PUBLIC_RESPONSES | {404: {"description": "CA certificate not found"}},
    status_code=status.HTTP_200_OK,
    summary="Download Root CA certificate in DER format",
)
async def get_ca_der(request: Request):
    root_ca_path = _ca_dir() / "root_ca.crt"

    if not root_ca_path.exists():
        get_module_logger(__name__).warning("Root CA certificate not found")
        raise HTTPNotFoundError(detail=_("Root CA certificate not found"))

    try:
        with open(root_ca_path, "rb") as f:
            pem_data = f.read()

        cert = x509.load_pem_x509_certificate(pem_data)

        is_self_signed = cert.subject == cert.issuer
        if not is_self_signed:
            get_module_logger(__name__).error(
                "SECURITY WARNING: /ca.der is serving a non-Root CA certificate!"
            )
            get_module_logger(__name__).error(
                f"   Subject: {cert.subject.rfc4514_string()}"
            )
            get_module_logger(__name__).error(
                f"   Issuer:  {cert.issuer.rfc4514_string()}"
            )
            get_module_logger(__name__).error(
                "   This will cause trust chain failures on Android!"
            )

        der_data = cert.public_bytes(serialization.Encoding.DER)

        client_ip = get_client_ip(request)
        get_module_logger(__name__).info(
            f"Root CA certificate downloaded (DER format) from {client_ip}"
        )
        get_module_logger(__name__).info(f"   Subject: {cert.subject.rfc4514_string()}")
        get_module_logger(__name__).info(f"   Issuer:  {cert.issuer.rfc4514_string()}")
        get_module_logger(__name__).info(f"   Self-signed: {is_self_signed}")
        get_module_logger(__name__).info(f"   Serial: {cert.serial_number}")
        get_module_logger(__name__).info(
            f"   Fingerprint (SHA256): {cert.fingerprint(hashes.SHA256()).hex()[:32]}..."
        )

        return Response(
            content=der_data,
            media_type="application/pkix-cert",
            headers=_root_ca_response_headers("gadnet-root-ca.der"),
        )
    except Exception as e:
        get_module_logger(__name__).error(f"Failed to convert certificate to DER: {e}")
        raise HTTPInternalError(detail=_("Failed to generate DER certificate")) from e


@pki_router.get(
    "/intermediate_ca.crt",
    response_class=FileResponse,
    responses=PUBLIC_RESPONSES
    | {404: {"description": "Intermediate CA certificate not found"}},
    status_code=status.HTTP_200_OK,
    summary="Download Intermediate CA certificate in PEM format",
)
async def get_intermediate_ca_certificate():
    intermediate_ca_path = _ca_dir() / "intermediate_ca.crt"

    if not intermediate_ca_path.exists():
        get_module_logger(__name__).warning("Intermediate CA certificate not found")
        raise HTTPNotFoundError(detail=_("Intermediate CA certificate not found"))

    get_module_logger(__name__).debug("Intermediate CA certificate downloaded")
    return FileResponse(
        path=intermediate_ca_path,
        media_type="application/x-pem-file",
        filename="gadnet-intermediate-ca.crt",
        headers={
            "Content-Disposition": "inline; filename=gadnet-intermediate-ca.crt",
            "Cache-Control": "public, max-age=86400",
            "X-Content-Type-Options": "nosniff",
        },
    )


def _cert_summary(cert: x509.Certificate) -> dict:
    der = cert.public_bytes(serialization.Encoding.DER)
    digest = hashlib.sha256(der).hexdigest().upper()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san_dns = san.get_values_for_type(x509.DNSName)
        san_ip = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        san_dns, san_ip = [], []
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "fingerprint_sha256": ":".join(
            digest[i : i + 2] for i in range(0, len(digest), 2)
        ),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "san_dns": san_dns,
        "san_ip": san_ip,
    }


def _name_constraint_summary(cert: x509.Certificate) -> dict:
    try:
        nc = cert.extensions.get_extension_for_class(x509.NameConstraints).value
    except x509.ExtensionNotFound:
        return {"present": False}
    permitted = list(nc.permitted_subtrees or [])
    return {
        "present": True,
        "permitted_dns": [g.value for g in permitted if isinstance(g, x509.DNSName)],
        "permitted_ip": [
            str(g.value) for g in permitted if isinstance(g, x509.IPAddress)
        ],
    }


@pki_router.get(
    "/selftest",
    responses=PUBLIC_RESPONSES | {200: {"model": PkiSelftestResponse}},
    status_code=status.HTTP_200_OK,
    summary="Check that the served certificate chains to the distributed Root CA",
)
async def pki_selftest():
    from ..certificates.manager import chain_matches_current_ca

    ca_dir = _ca_dir()
    served_path = Path(get_config().security.SERVER_CERT_PATH)
    distributed_path = Path(get_config().security.CA_CERT_PATH)

    report: dict = {
        "valid": False,
        "reason": "",
        "served_certificate_path": str(served_path),
        "distributed_root_path": str(distributed_path),
    }

    chain_ok, chain_reason = chain_matches_current_ca(served_path)
    report["valid"] = chain_ok
    report["reason"] = chain_reason or "served chain validates against the CA on disk"

    def _load(path: Path) -> x509.Certificate | None:
        try:
            return x509.load_pem_x509_certificate(path.read_bytes())
        except (OSError, ValueError):
            return None

    root = _load(ca_dir / "root_ca.crt")
    intermediate = _load(ca_dir / "intermediate_ca.crt")
    distributed = _load(distributed_path)

    if root is not None:
        report["root"] = _cert_summary(root)
    if intermediate is not None:
        report["intermediate"] = _cert_summary(intermediate)
        report["intermediate"]["name_constraints"] = _name_constraint_summary(
            intermediate
        )

    try:
        served = x509.load_pem_x509_certificates(served_path.read_bytes())
    except (OSError, ValueError):
        served = []
    report["served_certificates_in_file"] = len(served)
    if served:
        report["served_leaf"] = _cert_summary(served[0])
        report["served_includes_intermediate"] = len(served) > 1

    report["distributed_root_matches_signing_root"] = bool(
        root is not None and distributed is not None and root == distributed
    )

    if not report["valid"]:
        report["hint"] = (
            "Reissue the server certificate (restart gadnet: the boot path now "
            "regenerates a leaf that does not chain to the CA on disk), then "
            "reinstall the Root CA and remove any older certificate of the "
            "same name from the client trust store."
        )

    get_module_logger(__name__).info(
        "PKI self-test: valid=%s (%s)", report["valid"], report["reason"]
    )
    return report


@pki_router.get(
    "/ca-chain.pem",
    response_class=Response,
    responses=PUBLIC_RESPONSES | {404: {"description": "CA chain not available"}},
    status_code=status.HTTP_200_OK,
    summary="Download full CA chain (Intermediate + Root) in PEM format",
)
async def get_ca_chain():
    root_ca_path = _ca_dir() / "root_ca.crt"
    intermediate_ca_path = _ca_dir() / "intermediate_ca.crt"

    if not root_ca_path.exists() or not intermediate_ca_path.exists():
        get_module_logger(__name__).warning("CA chain incomplete")
        raise HTTPNotFoundError(detail=_("CA chain not available"))

    chain = ""
    with open(intermediate_ca_path) as f:
        chain += f.read()
    with open(root_ca_path) as f:
        chain += f.read()

    get_module_logger(__name__).debug("CA chain downloaded")
    return Response(
        content=chain,
        media_type="application/x-pem-file",
        headers={
            "Content-Disposition": "inline; filename=gadnet-ca-chain.pem",
            "Cache-Control": "public, max-age=86400",
            "X-Content-Type-Options": "nosniff",
        },
    )


@pki_router.get(
    "/ca.mobileconfig",
    response_class=Response,
    responses=PUBLIC_RESPONSES | {404: {"description": "CA certificate not found"}},
    status_code=status.HTTP_200_OK,
    summary="Download Root CA as iOS Configuration Profile (.mobileconfig)",
)
async def get_root_ca_mobileconfig():
    from ..registration.mdm_profile import generate_root_ca_profile

    root_ca_path = _ca_dir() / "root_ca.crt"

    if not root_ca_path.exists():
        get_module_logger(__name__).warning(
            "Root CA certificate not found for mobileconfig generation"
        )
        raise HTTPNotFoundError(detail=_("Root CA certificate not found"))

    try:
        with open(root_ca_path) as f:
            root_ca_pem = f.read()

        profile_data = generate_root_ca_profile(
            root_ca_pem=root_ca_pem,
            organization="gadnet.pl",
            display_name="GADNET Root CA",
        )

        get_module_logger(__name__).info(
            "iOS Root CA configuration profile generated and downloaded"
        )

        return Response(
            content=profile_data,
            media_type="application/x-apple-aspen-config",
            headers={
                "Content-Disposition": "attachment; filename=gadnet-root-ca.mobileconfig",
                "Cache-Control": "no-cache",
                "X-Content-Type-Options": "nosniff",
            },
        )

    except Exception as e:
        get_module_logger(__name__).error(
            f"Failed to generate iOS configuration profile: {e}"
        )
        raise HTTPInternalError(
            detail=_("Failed to generate iOS configuration profile")
        ) from e


@pki_router.get(
    "/root_ca.crl",
    response_class=FileResponse,
    responses=PUBLIC_RESPONSES
    | {
        404: {"description": "CRL not found"},
        503: {"description": "CRL temporarily unavailable"},
    },
    status_code=status.HTTP_200_OK,
    summary="Download Root CA CRL in DER format",
)
async def get_root_ca_crl():
    crl_path = _ca_dir() / "root_ca.crl"

    if not crl_path.exists():
        get_module_logger(__name__).info("Root CA CRL not found, generating...")
        try:
            ca_manager = InternalCAManager()
            await ca_manager.generate_crl("root")
        except Exception as e:
            get_module_logger(__name__).error(f"Failed to generate Root CA CRL: {e}")
            raise HTTPServiceUnavailableError(detail=_("CRL not available")) from e

    if not crl_path.exists():
        raise HTTPNotFoundError(detail=_("Root CA CRL not found"))

    get_module_logger(__name__).debug("Root CA CRL downloaded")
    return FileResponse(
        path=crl_path,
        media_type="application/pkix-crl",
        filename="root_ca.crl",
        headers={
            "Content-Disposition": "inline; filename=root_ca.crl",
            "Cache-Control": _crl_cache_control_for(crl_path),
            "X-Content-Type-Options": "nosniff",
        },
    )


@pki_router.get(
    "/intermediate_ca.crl",
    response_class=FileResponse,
    responses=PUBLIC_RESPONSES
    | {
        404: {"description": "CRL not found"},
        503: {"description": "CRL temporarily unavailable"},
    },
    status_code=status.HTTP_200_OK,
    summary="Download Intermediate CA CRL in DER format",
)
async def get_intermediate_ca_crl():
    crl_path = _ca_dir() / "intermediate_ca.crl"

    if not crl_path.exists():
        get_module_logger(__name__).info("Intermediate CA CRL not found, generating...")
        try:
            ca_manager = InternalCAManager()
            await ca_manager.generate_crl("intermediate")
        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to generate Intermediate CA CRL: {e}"
            )
            raise HTTPServiceUnavailableError(detail=_("CRL not available")) from e

    if not crl_path.exists():
        raise HTTPNotFoundError(detail=_("Intermediate CA CRL not found"))

    get_module_logger(__name__).debug("Intermediate CA CRL downloaded")
    return FileResponse(
        path=crl_path,
        media_type="application/pkix-crl",
        filename="intermediate_ca.crl",
        headers={
            "Content-Disposition": "inline; filename=intermediate_ca.crl",
            "Cache-Control": _crl_cache_control_for(crl_path),
            "X-Content-Type-Options": "nosniff",
        },
    )


@pki_router.get(
    "/crl/intermediate-pq.crl",
    response_class=FileResponse,
    responses=PUBLIC_RESPONSES
    | {
        404: {"description": "PQ CRL not found"},
    },
    status_code=status.HTTP_200_OK,
    summary="Download PQ Intermediate CA CRL (ML-DSA-65)",
)
async def get_pq_intermediate_ca_crl():
    sec = get_config().security
    crl_path = Path(sec.CA_PQ_INTERMEDIATE_CRL_PATH)
    if not crl_path.exists():
        raise HTTPNotFoundError(detail=_("PQ Intermediate CRL not found"))
    return FileResponse(
        path=crl_path,
        media_type="application/pkix-crl",
        filename="intermediate-pq.crl",
        headers={
            "Content-Disposition": "inline; filename=intermediate-pq.crl",
            "Cache-Control": _crl_cache_control_for(crl_path),
            "X-Content-Type-Options": "nosniff",
        },
    )


@pki_router.get(
    "/crl/root-pq.crl",
    response_class=FileResponse,
    responses=PUBLIC_RESPONSES | {404: {"description": "PQ Root CRL not found"}},
    status_code=status.HTTP_200_OK,
    summary="Download PQ Root CA CRL (ML-DSA-65)",
)
async def get_pq_root_ca_crl():
    sec = get_config().security
    crl_path = Path(getattr(sec, "CA_PQ_ROOT_CRL_PATH", ""))
    if not crl_path or not crl_path.exists():
        raise HTTPNotFoundError(detail=_("PQ Root CRL not found"))
    return FileResponse(
        path=crl_path,
        media_type="application/pkix-crl",
        filename="root-pq.crl",
        headers={
            "Content-Disposition": "inline; filename=root-pq.crl",
            "Cache-Control": _crl_cache_control_for(crl_path),
            "X-Content-Type-Options": "nosniff",
        },
    )


@pki_router.get(
    "/pq/root_ca.crt",
    response_class=FileResponse,
    responses=PUBLIC_RESPONSES
    | {404: {"description": "PQ Root CA certificate not found"}},
    status_code=status.HTTP_200_OK,
    summary="Download PQ Root CA certificate in PEM format",
)
async def get_pq_root_ca_certificate():
    sec = get_config().security
    pq_root_path = Path(sec.CA_PQ_ROOT_CERT_PATH)
    if not pq_root_path.exists():
        raise HTTPNotFoundError(detail=_("PQ Root CA certificate not found"))
    return FileResponse(
        path=pq_root_path,
        media_type="application/x-pem-file",
        filename="gadnet-pq-root-ca.crt",
        headers={
            "Content-Disposition": "inline; filename=gadnet-pq-root-ca.crt",
            "Cache-Control": "public, max-age=86400",
            "X-Content-Type-Options": "nosniff",
        },
    )


@pki_router.get(
    "/pq/intermediate_ca.crt",
    response_class=FileResponse,
    responses=PUBLIC_RESPONSES
    | {404: {"description": "PQ Intermediate CA certificate not found"}},
    status_code=status.HTTP_200_OK,
    summary="Download PQ Intermediate CA certificate in PEM format",
)
async def get_pq_intermediate_ca_certificate():
    sec = get_config().security
    pq_int_path = Path(sec.CA_PQ_INTERMEDIATE_CERT_PATH)
    if not pq_int_path.exists():
        raise HTTPNotFoundError(detail=_("PQ Intermediate CA certificate not found"))
    return FileResponse(
        path=pq_int_path,
        media_type="application/x-pem-file",
        filename="gadnet-pq-intermediate-ca.crt",
        headers={
            "Content-Disposition": "inline; filename=gadnet-pq-intermediate-ca.crt",
            "Cache-Control": "public, max-age=86400",
            "X-Content-Type-Options": "nosniff",
        },
    )


_OCSP_RESPONSES: dict[int | str, dict] = PUBLIC_RESPONSES | {
    200: {
        "description": (
            "OCSP response per RFC 6960. Body is DER-encoded and content type "
            "is ``application/ocsp-response``. Successful responses carry "
            "``OCSPResponseStatus.SUCCESSFUL`` with one ``SingleResponse`` "
            "whose ``CertID`` echoes the request's CertID; failure-status "
            "responses (``malformedRequest``, ``unauthorized``, ``tryLater``, "
            "``internalError``) are also returned with HTTP 200 per §2.3."
        ),
        "content": {"application/ocsp-response": {}},
    },
}


async def _parse_classical_ocsp_request(
    request: Request, encoded_request: str | None
) -> ocsp.OCSPRequest | None:
    if request.method == "POST":
        ocsp_request_bytes = await request.body()
    else:
        if encoded_request is None or len(request.url.path) > 255:
            return None
        try:
            ocsp_request_bytes = _decode_ocsp_get_request(encoded_request)
        except ValueError:
            return None
    if not ocsp_request_bytes:
        return None
    try:
        return ocsp.load_der_ocsp_request(ocsp_request_bytes)
    except Exception as parse_err:
        get_module_logger(__name__).warning(
            f"Failed to parse OCSP request: {parse_err}"
        )
        return None


def _classical_ocsp_status(
    serial_number: int, cert_info: dict | None, is_revoked: bool
) -> tuple[ocsp.OCSPCertStatus, datetime, datetime]:
    if cert_info and cert_info.get("certificate_pem"):
        cert = x509.load_pem_x509_certificate(cert_info["certificate_pem"].encode())
    else:
        cert = None

    now = datetime.now(UTC)
    next_update = _ocsp_next_update_for(cert_info, now)

    if cert_info is None:
        cert_status = ocsp.OCSPCertStatus.UNKNOWN
        get_module_logger(__name__).info(
            f"OCSP: Certificate {serial_number} is UNKNOWN to this CA"
        )
    elif is_revoked:
        cert_status = ocsp.OCSPCertStatus.REVOKED
        get_module_logger(__name__).info(
            f"OCSP: Certificate {serial_number} is REVOKED"
        )
        if cert is not None:
            archive_cutoff = cert.not_valid_after_utc + timedelta(days=180)
            revoked_next_update = min(archive_cutoff, now + timedelta(days=30))
            next_update = max(next_update, revoked_next_update)
    else:
        cert_status = ocsp.OCSPCertStatus.GOOD
        get_module_logger(__name__).debug(f"OCSP: Certificate {serial_number} is GOOD")
    return cert_status, now, next_update


async def _sign_classical_ocsp_response(
    ocsp_req: ocsp.OCSPRequest,
    intermediate_cert: x509.Certificate,
    intermediate_key,
    cert_status: ocsp.OCSPCertStatus,
    now: datetime,
    next_update: datetime,
    revocation_time: datetime | None,
    revocation_reason: x509.ReasonFlags | None,
) -> tuple[bytes, bool]:
    builder = ocsp.OCSPResponseBuilder().add_response_by_hash(
        issuer_name_hash=ocsp_req.issuer_name_hash,
        issuer_key_hash=ocsp_req.issuer_key_hash,
        serial_number=ocsp_req.serial_number,
        algorithm=ocsp_req.hash_algorithm,
        cert_status=cert_status,
        this_update=now,
        next_update=next_update,
        revocation_time=(
            revocation_time if cert_status == ocsp.OCSPCertStatus.REVOKED else None
        ),
        revocation_reason=(
            revocation_reason if cert_status == ocsp.OCSPCertStatus.REVOKED else None
        ),
    )

    builder = builder.responder_id(ocsp.OCSPResponderEncoding.HASH, intermediate_cert)

    nonce_echoed = False
    try:
        nonce_ext = ocsp_req.extensions.get_extension_for_class(x509.OCSPNonce)
        builder = builder.add_extension(nonce_ext.value, critical=False)
        nonce_echoed = True
    except x509.ExtensionNotFound as _silent_err:
        _audit_silent_logger.debug(
            f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
        )

    response = await asyncio.to_thread(builder.sign, intermediate_key, hashes.SHA256())
    return response.public_bytes(serialization.Encoding.DER), nonce_echoed


def _classical_ocsp_http_response(
    response_bytes: bytes,
    cert_status: ocsp.OCSPCertStatus,
    nonce_echoed: bool,
    now: datetime,
    next_update: datetime,
) -> Response:
    cache_ttl = max(0, int((next_update - now).total_seconds()))
    max_age = min(3600, cache_ttl) if cache_ttl else 0
    etag = '"' + hashlib.sha256(response_bytes).hexdigest()[:16] + '"'
    if cert_status == ocsp.OCSPCertStatus.UNKNOWN or nonce_echoed:
        cache_control = "no-store"
    else:
        cache_control = f"public, max-age={max_age}"

    return Response(
        content=response_bytes,
        media_type="application/ocsp-response",
        headers={
            "Cache-Control": cache_control,
            "Last-Modified": format_datetime(now, usegmt=True),
            "Expires": format_datetime(next_update, usegmt=True),
            "ETag": etag,
            "X-Content-Type-Options": "nosniff",
        },
    )


@pki_router.post(
    "/ocsp",
    response_class=Response,
    status_code=200,
    summary="OCSP responder (RFC 6960) — POST DER",
    responses=_OCSP_RESPONSES,
)
@pki_router.get(
    "/ocsp/{encoded_request:path}",
    operation_id="PKI-ocsp_responder_get",
    response_class=Response,
    status_code=200,
    summary="OCSP responder (RFC 6960) — GET base64",
    responses=_OCSP_RESPONSES,
)
async def ocsp_responder(request: Request, encoded_request: str | None = None):
    client_ip = get_client_ip(request)
    rate_status, _rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"ocsp:{client_ip}",
        max_requests=_OCSP_RATE_LIMIT_PER_MIN,
        window_seconds=60,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        raise HTTPRateLimitError(
            detail=_("OCSP rate limit exceeded. Try again later."),
        )

    ocsp_req = await _parse_classical_ocsp_request(request, encoded_request)
    if ocsp_req is None:
        return _build_ocsp_error_response(ocsp.OCSPResponseStatus.MALFORMED_REQUEST)

    try:
        serial_number = ocsp_req.serial_number
        get_module_logger(__name__).debug(
            f"OCSP request for serial number: {serial_number}"
        )

        ca_dir = _ca_dir()
        intermediate_cert_path = ca_dir / "intermediate_ca.crt"
        intermediate_key_path = ca_dir / "intermediate_ca.key"

        if not intermediate_cert_path.exists() or not intermediate_key_path.exists():
            get_module_logger(__name__).error("Intermediate CA not available for OCSP")
            return _build_ocsp_error_response(ocsp.OCSPResponseStatus.INTERNAL_ERROR)

        ca_manager = InternalCAManager()

        with open(intermediate_cert_path, "rb") as f:
            intermediate_cert = x509.load_pem_x509_certificate(f.read())

        if not _ocsp_names_issuer(ocsp_req, intermediate_cert):
            get_module_logger(__name__).info(
                f"OCSP: request for serial {serial_number} names another issuer"
            )
            return _build_ocsp_error_response(ocsp.OCSPResponseStatus.UNAUTHORIZED)

        intermediate_key = _get_intermediate_key_cached(
            ca_manager, intermediate_key_path
        )

        try:
            cert_info = await ca_manager.get_certificate_by_serial(
                serial_number, strict=True
            )
            if cert_info is not None and not _ledger_row_from_intermediate(
                cert_info, intermediate_cert
            ):
                cert_info = None
            if cert_info is None:
                is_revoked, revocation_time, revocation_reason = False, None, None
            else:
                is_revoked, revocation_time, revocation_reason = (
                    await _check_certificate_revocation_status(
                        ca_manager, serial_number, cert_info=cert_info
                    )
                )
        except Exception as lookup_exc:
            get_module_logger(__name__).error(
                f"OCSP: revocation status of serial {serial_number} unavailable: "
                f"{lookup_exc}"
            )
            return _build_ocsp_error_response(ocsp.OCSPResponseStatus.TRY_LATER)

        status, now, next_update = _classical_ocsp_status(
            serial_number, cert_info, is_revoked
        )
        response_bytes, nonce_echoed = await _sign_classical_ocsp_response(
            ocsp_req,
            intermediate_cert,
            intermediate_key,
            status,
            now,
            next_update,
            revocation_time,
            revocation_reason,
        )
        return _classical_ocsp_http_response(
            response_bytes, status, nonce_echoed, now, next_update
        )

    except Exception as e:
        get_module_logger(__name__).error(f"OCSP responder error: {e}", exc_info=True)
        return _build_ocsp_error_response(ocsp.OCSPResponseStatus.INTERNAL_ERROR)


def _ocsp_names_issuer(ocsp_req: ocsp.OCSPRequest, issuer: x509.Certificate) -> bool:
    try:
        algorithm = ocsp_req.hash_algorithm
        probe = (
            ocsp.OCSPRequestBuilder().add_certificate(issuer, issuer, algorithm).build()
        )
        name_digest = hashes.Hash(algorithm)
        name_digest.update(issuer.subject.public_bytes())
        name_hash = name_digest.finalize()
    except Exception as exc:
        get_module_logger(__name__).info(f"OCSP: unsupported CertID hash: {exc}")
        return False
    return (
        name_hash == ocsp_req.issuer_name_hash
        and probe.issuer_key_hash == ocsp_req.issuer_key_hash
    )


def _ledger_row_from_intermediate(
    cert_info: dict, intermediate_cert: x509.Certificate
) -> bool:
    if (cert_info.get("issuer") or "intermediate") != "intermediate":
        return False
    pem = cert_info.get("certificate_pem")
    if not pem:
        return True
    cert = x509.load_pem_x509_certificate(pem.encode())
    return cert.issuer == intermediate_cert.subject


def _parse_revocation_time(value: object) -> datetime:
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return datetime.now(UTC)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return datetime.now(UTC)


async def _check_certificate_revocation_status(
    ca_manager: InternalCAManager,
    serial_number: int,
    cert_info: dict | None = None,
) -> tuple[bool, datetime | None, x509.ReasonFlags | None]:
    if cert_info and (cert_info.get("status") or "").lower() == "revoked":
        return (
            True,
            _parse_revocation_time(cert_info.get("revocation_date")),
            map_revocation_reason(cert_info.get("revocation_reason") or "unspecified"),
        )

    revoked_certs: list[dict] = []
    for revocation_ca_type in ("intermediate", "root"):
        revoked_certs.extend(
            await ca_manager._get_revoked_certificates_for_crl(
                ca_type=revocation_ca_type, strict=True
            )
        )

    for revoked in revoked_certs:
        if revoked.get("serial_number") == serial_number:
            reason_str = revoked.get("revocation_reason", "unspecified")
            return (
                True,
                _parse_revocation_time(revoked.get("revocation_date")),
                map_revocation_reason(reason_str),
            )

    revocation_list_file = Path(get_config().security.REVOCATION_LIST_FILE)
    if revocation_list_file.exists():
        with open(revocation_list_file) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    try:
                        revoked_serial = int(line.split()[0])
                    except (ValueError, IndexError):
                        continue
                    if revoked_serial == serial_number:
                        get_module_logger(__name__).warning(
                            "PKI-AUD-MED-02: OCSP hit a REVOKED serial "
                            "from %s — migrate this revocation into the "
                            "cert DB via `revoke_certificate(serial=%s, "
                            "reason=...)` so it appears in the next CRL "
                            "regeneration. The file-based fallback is "
                            "scheduled for removal.",
                            revocation_list_file,
                            revoked_serial,
                        )
                        return (
                            True,
                            datetime.now(UTC),
                            x509.ReasonFlags.unspecified,
                        )

    return False, None, None


def _build_ocsp_error_response(status: ocsp.OCSPResponseStatus) -> Response:
    response = ocsp.OCSPResponseBuilder.build_unsuccessful(status)
    return Response(
        content=response.public_bytes(serialization.Encoding.DER),
        media_type="application/ocsp-response",
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


def _pq_ocsp_cacheable(pq_req: ocsp.OCSPRequest, leaf_path: Path) -> bool:
    try:
        pq_req.extensions.get_extension_for_class(x509.OCSPNonce)
        return False
    except x509.ExtensionNotFound:
        pass
    try:
        leaf = x509.load_pem_x509_certificate(leaf_path.read_bytes())
    except Exception:  # noqa: BLE001
        return False
    return pq_req.serial_number == leaf.serial_number


@pki_router.post(
    "/pq-ocsp",
    response_class=Response,
    status_code=200,
    summary="PQ OCSP responder (ML-DSA-65) — POST DER",
)
@pki_router.get(
    "/pq-ocsp/{encoded_request:path}",
    operation_id="PKI-pq_ocsp_responder_get",
    response_class=Response,
    status_code=200,
    summary="PQ OCSP responder (ML-DSA-65) — GET base64",
)
async def pq_ocsp_responder(
    request: Request,
    encoded_request: str | None = None,
):
    sec = get_config().security
    if not getattr(sec, "PQ_LISTENER_ENABLED", False):
        raise HTTPNotFoundError(detail=_("PQ OCSP responder disabled"))

    pq_intermediate_cert = Path(sec.CA_PQ_INTERMEDIATE_CERT_PATH)
    pq_intermediate_key = Path(sec.CA_PQ_INTERMEDIATE_KEY_PATH)
    pq_leaf_cert = Path(sec.CA_PQ_SERVER_CERT_PATH)
    if not (
        pq_intermediate_cert.exists()
        and pq_intermediate_key.exists()
        and pq_leaf_cert.exists()
    ):
        raise HTTPNotFoundError(detail=_("PQ chain incomplete on disk"))

    client_ip = get_client_ip(request)
    rate_status, _rate_info = await redis_rate_limiter.check_rate_limit(
        identifier=f"pq-ocsp:{client_ip}",
        max_requests=_OCSP_RATE_LIMIT_PER_MIN,
        window_seconds=60,
    )
    if rate_status != RateLimitStatus.ALLOWED:
        raise HTTPRateLimitError(
            detail=_("OCSP rate limit exceeded. Try again later."),
        )

    if request.method == "POST":
        req_der = await request.body()
    else:
        if encoded_request is None or len(request.url.path) > 255:
            return _build_ocsp_error_response(ocsp.OCSPResponseStatus.MALFORMED_REQUEST)
        try:
            req_der = _decode_ocsp_get_request(encoded_request)
        except ValueError:
            return _build_ocsp_error_response(ocsp.OCSPResponseStatus.MALFORMED_REQUEST)
    if not req_der:
        return _build_ocsp_error_response(ocsp.OCSPResponseStatus.MALFORMED_REQUEST)
    try:
        pq_req = ocsp.load_der_ocsp_request(req_der)
    except Exception:  # noqa: BLE001
        return _build_ocsp_error_response(ocsp.OCSPResponseStatus.MALFORMED_REQUEST)

    try:
        from ..certificates.internal_ca import InternalCAManager
        from ..certificates.openssl_cli import (
            OpenSSLCliError,
            ocsp_respond_with_pq_intermediate,
        )

        ca_mgr = InternalCAManager()
        passphrase = ca_mgr._get_or_create_key_passphrase()
        validity_days_cfg = getattr(sec, "CA_PQ_OCSP_VALIDITY_DAYS", None)
        if validity_days_cfg is None:
            legacy_hours = int(getattr(sec, "CA_PQ_OCSP_VALIDITY_HOURS", 24))
            validity_days_cfg = max(1, legacy_hours // 24)
            get_module_logger(__name__).warning(
                "CA_PQ_OCSP_VALIDITY_HOURS is deprecated; rename to "
                "CA_PQ_OCSP_VALIDITY_DAYS in system.conf"
            )
        try:
            resp_der = await ocsp_respond_with_pq_intermediate(
                req_der=req_der,
                ca_cert=pq_intermediate_cert,
                ca_key=pq_intermediate_key,
                passphrase=passphrase,
                leaf_cert=pq_leaf_cert,
                validity_days=max(1, int(validity_days_cfg)),
                revoked=ca_mgr._collect_pq_revocations(),
            )
        except OpenSSLCliError as exc:
            get_module_logger(__name__).warning("PQ OCSP subprocess failed: %s", exc)
            return _build_ocsp_error_response(ocsp.OCSPResponseStatus.INTERNAL_ERROR)

        return Response(
            content=resp_der,
            media_type="application/ocsp-response",
            headers={
                "Cache-Control": (
                    "public, max-age=3600"
                    if _pq_ocsp_cacheable(pq_req, pq_leaf_cert)
                    else "no-store"
                ),
                "X-Content-Type-Options": "nosniff",
            },
        )

    except (HTTPNotFoundError, HTTPValidationError, HTTPRateLimitError):
        raise
    except Exception as exc:
        get_module_logger(__name__).error(
            f"PQ OCSP responder error: {exc}", exc_info=True
        )
        return _build_ocsp_error_response(ocsp.OCSPResponseStatus.INTERNAL_ERROR)


def _log_health_error(component: str, exc: BaseException) -> None:
    get_module_logger(__name__).warning(
        "PKI diagnostic: %s unreadable: %s: %s", component, type(exc).__name__, exc
    )


@pki_router.get(
    "/health",
    response_model=dict,
    responses=PUBLIC_RESPONSES,
    status_code=status.HTTP_200_OK,
    summary="PKI infrastructure health check",
)
async def pki_health():
    health = {"status": "healthy", "components": {}}

    root_ca_path = _ca_dir() / "root_ca.crt"
    if root_ca_path.exists():
        try:
            with open(root_ca_path, "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read())
            days_until_expiry = (cert.not_valid_after_utc - datetime.now(UTC)).days
            health["components"]["root_ca"] = {
                "status": "healthy" if days_until_expiry > 30 else "warning",
                "expires_in_days": days_until_expiry,
            }
        except Exception as e:
            _log_health_error("root_ca", e)
            health["components"]["root_ca"] = {"status": "error"}
            health["status"] = "degraded"
    else:
        health["components"]["root_ca"] = {"status": "missing"}
        health["status"] = "unhealthy"

    intermediate_ca_path = _ca_dir() / "intermediate_ca.crt"
    if intermediate_ca_path.exists():
        try:
            with open(intermediate_ca_path, "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read())
            days_until_expiry = (cert.not_valid_after_utc - datetime.now(UTC)).days
            health["components"]["intermediate_ca"] = {
                "status": "healthy" if days_until_expiry > 30 else "warning",
                "expires_in_days": days_until_expiry,
            }
        except Exception as e:
            _log_health_error("intermediate_ca", e)
            health["components"]["intermediate_ca"] = {"status": "error"}
            health["status"] = "degraded"
    else:
        health["components"]["intermediate_ca"] = {"status": "missing"}
        health["status"] = "unhealthy"

    for crl_name in ["root_ca.crl", "intermediate_ca.crl"]:
        crl_path = _ca_dir() / crl_name
        if crl_path.exists():
            try:
                with open(crl_path, "rb") as f:
                    crl = x509.load_der_x509_crl(f.read())
                hours_until_expiry = (
                    crl.next_update_utc - datetime.now(UTC)
                ).total_seconds() / 3600
                health["components"][crl_name] = {
                    "status": "healthy" if hours_until_expiry > 24 else "warning",
                    "next_update_hours": round(hours_until_expiry, 1),
                }
            except Exception as e:
                _log_health_error(crl_name, e)
                health["components"][crl_name] = {"status": "error"}
        else:
            health["components"][crl_name] = {"status": "missing"}

    return health


_SETUP_AP_CHAIN_PATH = Path("/etc/gadnet/certs/setup-ap.pem")


def _debug_chain_summary(index: int, cert: x509.Certificate) -> dict[str, Any]:
    from cryptography.x509.oid import ExtensionOID

    try:
        is_ca = cert.extensions.get_extension_for_oid(
            ExtensionOID.BASIC_CONSTRAINTS
        ).value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    try:
        san = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        )
        sans = [str(name.value) for name in san.value]
    except x509.ExtensionNotFound:
        sans = []
    return {
        "index": index,
        "type": "CA Certificate" if is_ca else "End-Entity (Server) Certificate",
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_number": str(cert.serial_number),
        "not_valid_before": cert.not_valid_before_utc.isoformat(),
        "not_valid_after": cert.not_valid_after_utc.isoformat(),
        "is_ca": is_ca,
        "subject_alternative_names": sans[:10],
        "san_count": len(sans),
    }


def _read_debug_chain(
    data: bytes, warnings: list[str]
) -> tuple[list[dict[str, Any]], list[x509.Certificate], Exception | None]:
    summaries: list[dict[str, Any]] = []
    parsed: list[x509.Certificate] = []
    parse_error = None
    end = b"-----END CERTIFICATE-----"
    for index, block in enumerate(data.split(end)):
        if b"-----BEGIN CERTIFICATE-----" not in block:
            continue
        try:
            cert = x509.load_pem_x509_certificate(block + end)
        except Exception as exc:
            if parse_error is None and not isinstance(exc, (ValueError, TypeError)):
                parse_error = exc
            _log_health_error(f"chain block {index}", exc)
            warnings.append(f"Failed to parse certificate block {index}")
            continue
        parsed.append(cert)
        try:
            summaries.append(_debug_chain_summary(index, cert))
        except Exception as exc:
            _log_health_error(f"chain block {index}", exc)
            warnings.append(f"Failed to parse certificate block {index}")
    return summaries, parsed, parse_error


def _describe_debug_chain(result: dict[str, Any], certs: list[dict[str, Any]]) -> None:
    result["certificates"] = certs
    result["chain_length"] = len(certs)

    if len(certs) == 0:
        result["status"] = "error"
        result["errors"].append("No certificates found in chain file")

    elif len(certs) == 1:
        result["status"] = "warning"
        result["warnings"].append("CRITICAL: Only 1 certificate in chain!")
        result["warnings"].append("Intermediate CA is MISSING from the chain!")
        result["warnings"].append(
            "This WILL cause 'certificate not trusted' errors on Android!"
        )
        result["fix_required"] = {
            "issue": "Missing Intermediate CA in certificate chain",
            "expected_chain": [
                "Certificate 0: Server Certificate (CN=setup.gadnet)",
                "Certificate 1: Intermediate CA (CN=gadnet.pl Intermediate CA)",
            ],
            "solution": "Regenerate server certificate to include Intermediate CA in chain",
        }

    elif certs[0]["is_ca"]:
        result["status"] = "warning"
        result["warnings"].append("Chain order incorrect: CA certificate is first")
        result["warnings"].append(
            "Expected order: Server Certificate first, then Intermediate CA"
        )
    else:
        has_ca = any(c["is_ca"] for c in certs)
        if has_ca:
            result["status"] = "ok"
            result["message"] = "Certificate chain appears complete"
        else:
            result["status"] = "warning"
            result["warnings"].append("No CA certificate found in chain")

    result["quick_check"] = {
        "chain_complete": result["chain_length"] >= 2,
        "has_server_cert": any(not c["is_ca"] for c in certs),
        "has_intermediate_ca": any(c["is_ca"] for c in certs),
        "recommended_action": (
            "None - chain OK" if result["status"] == "ok" else "Check warnings above"
        ),
    }


def _debug_path_validation(parsed: list[x509.Certificate]) -> dict[str, Any]:
    from cryptography.x509 import NameOID

    def is_ca(cert: x509.Certificate) -> bool:
        try:
            constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints)
            return bool(constraints.value.ca)
        except x509.ExtensionNotFound:
            return False

    leaf = next((cert for cert in parsed if not is_ca(cert)), None)
    chain_intermediate = next((cert for cert in parsed if is_ca(cert)), None)
    ca_dir = _ca_dir()
    root_path = ca_dir / "root_ca.crt"
    intermediate_path = ca_dir / "intermediate_ca.crt"
    root = (
        x509.load_pem_x509_certificate(root_path.read_bytes())
        if root_path.exists()
        else None
    )
    on_disk_intermediate = (
        x509.load_pem_x509_certificate(intermediate_path.read_bytes())
        if intermediate_path.exists()
        else None
    )
    if leaf is None or root is None:
        return {"performed": False, "reason": "missing_root_or_leaf"}

    from ..certificates.manager import CertificateManager

    try:
        names = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        cn = names[0].value if names else ""
    except Exception:
        cn = ""
    ok = CertificateManager()._verify_chain_with_policybuilder(
        leaf_cert=leaf,
        root_cert=root,
        intermediate_cert=chain_intermediate or on_disk_intermediate,
        cn=cn or "(server)",
    )
    return {
        "performed": True,
        "valid": ok,
        "leaf_cn": cn,
        "intermediate_present_on_disk": on_disk_intermediate is not None,
        "intermediate_in_chain": chain_intermediate is not None,
        "anchor": "root_ca",
    }


def _collect_debug_chain() -> dict[str, Any]:
    result: dict[str, Any] = {
        "status": "unknown",
        "chain_length": 0,
        "certificates": [],
        "warnings": [],
        "errors": [],
        "android_troubleshooting": {
            "user_ca_trust": "Android 7.0+ does NOT trust user-installed CAs by default",
            "browser_only": "Only Chrome/Firefox trust user CAs, native apps do not",
            "required_chain": "Server must send: Server Certificate + Intermediate CA",
            "root_ca_install": "Only Root CA should be installed on device (not Intermediate)",
            "check_installed": "Settings > Security > Encryption & Credentials > Trusted Credentials > User",
        },
    }

    try:
        main_cert = Path(get_config().security.SERVER_CERT_PATH)

        if _SETUP_AP_CHAIN_PATH.exists():
            cert_path = _SETUP_AP_CHAIN_PATH
            result["active_certificate"] = "setup-ap (Setup AP mode)"
        elif main_cert.exists():
            cert_path = main_cert
            result["active_certificate"] = "server"
        else:
            result["status"] = "error"
            result["errors"].append("No certificate file found")
            return result

        with open(cert_path, "rb") as f:
            cert_data = f.read()

        result["file_size_bytes"] = len(cert_data)
        summaries, parsed, parse_error = _read_debug_chain(
            cert_data, result["warnings"]
        )
        _describe_debug_chain(result, summaries)
        try:
            if parse_error is not None:
                raise parse_error
            path_validation = _debug_path_validation(parsed)
            if path_validation.get("valid") is False:
                result["warnings"].append(
                    "Path validation FAILED — chain does not satisfy RFC 5280 §6.1"
                )
        except Exception as exc:
            _log_health_error("path validation", exc)
            path_validation = {"performed": False, "error": "path_validation_failed"}
            result["warnings"].append("Path validation could not run")
        result["path_validation"] = path_validation
        get_module_logger(__name__).info(
            "PKI debug chain endpoint called - chain_length=%s, status=%s, path_valid=%s",
            result["chain_length"],
            result["status"],
            path_validation.get("valid"),
        )
    except Exception as exc:
        result["status"] = "error"
        result["errors"].append("Chain validation error")
        get_module_logger(__name__).error("PKI debug chain error: %s", exc)
    return result


@pki_router.get(
    "/debug/chain",
    response_model=dict,
    responses=ADMIN_RESPONSES,
    dependencies=[Depends(require_admin)],
    status_code=status.HTTP_200_OK,
    summary="Debug endpoint to verify server certificate chain",
)
async def debug_certificate_chain() -> dict[str, Any]:
    return await asyncio.to_thread(_collect_debug_chain)


@pki_router.get(
    "/debug/installed-ca",
    response_model=dict,
    responses=ADMIN_RESPONSES,
    dependencies=[Depends(require_admin)],
    status_code=status.HTTP_200_OK,
    summary="Show information about the Root CA that should be installed on devices",
)
async def debug_installed_ca_info():
    root_ca_path = _ca_dir() / "root_ca.crt"

    if not root_ca_path.exists():
        raise HTTPNotFoundError(detail=_("Root CA certificate not found"))

    try:
        with open(root_ca_path, "rb") as f:
            cert_data = f.read()

        cert = x509.load_pem_x509_certificate(cert_data)

        return {
            "status": "ok",
            "root_ca": {
                "subject": cert.subject.rfc4514_string(),
                "issuer": cert.issuer.rfc4514_string(),
                "serial_number": str(cert.serial_number),
                "not_valid_before": cert.not_valid_before_utc.isoformat(),
                "not_valid_after": cert.not_valid_after_utc.isoformat(),
                "fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
            },
            "download_urls": {
                "pem": "/pki/ca.pem",
                "crt": "/pki/ca.crt",
                "der": "/pki/ca.der (recommended for Android)",
                "mobileconfig": "/pki/ca.mobileconfig (iOS only)",
            },
            "android_install_steps": [
                "1. Download /pki/ca.der on your Android device",
                "2. Open Settings > Security > Encryption & credentials",
                "3. Tap 'Install a certificate' or 'Install from storage'",
                "4. Select 'CA certificate'",
                "5. Choose the downloaded file",
                "6. Confirm installation",
                "7. Verify in Trusted Credentials > User tab",
            ],
            "troubleshooting": {
                "if_still_not_trusted": [
                    "1. Verify you installed the ROOT CA (not Intermediate)",
                    "2. Check that certificate appears in User credentials",
                    "3. Use Chrome browser (not other apps)",
                    "4. Clear Chrome cache and retry",
                    "5. Check /pki/debug/chain to verify server sends full chain",
                ]
            },
        }

    except Exception as e:
        raise HTTPInternalError(detail=_("Failed to read Root CA certificate")) from e


class LocalCertificateSyncRequest(BaseModel):
    csr: str = Field(min_length=1, max_length=32768)


class LocalCertificateNames(BaseModel):
    dns_names: list[str]
    ip_addresses: list[str]


class LocalCertificateChain(LocalCertificateNames):
    certificate: str


@pki_router.post(
    "/local-certificates/{domain}/sync",
    response_model=LocalCertificateChain,
)
async def sync_local_server_certificate(
    domain: str, enrollment: LocalCertificateSyncRequest, request: Request
) -> dict:
    from cryptography.exceptions import UnsupportedAlgorithm

    from ..certificates.local_issuer import (
        LocalCertIssuerError,
        LocalCertNotFoundError,
        get_local_cert_issuer,
    )

    rate, _info = await redis_rate_limiter.check_rate_limit(
        identifier=f"local-cert-sync:{get_client_ip(request)}",
        max_requests=30,
        window_seconds=60,
    )
    if rate != RateLimitStatus.ALLOWED:
        raise HTTPRateLimitError(detail="Certificate sync rate exceeded")
    try:
        return await get_local_cert_issuer().sync_server_certificate(
            domain, enrollment.csr
        )
    except LocalCertNotFoundError as exc:
        raise HTTPNotFoundError(detail="Server enrollment unavailable") from exc
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise HTTPValidationError(detail="Invalid certificate request") from exc
    except LocalCertIssuerError as exc:
        raise HTTPServiceUnavailableError(
            detail="Certificate retrieval unavailable"
        ) from exc
