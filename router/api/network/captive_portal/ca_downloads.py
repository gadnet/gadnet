import asyncio
import hashlib
from pathlib import Path

from fastapi import Request
from fastapi.responses import FileResponse, Response

from api.infrastructure.errors.responses import media_response

from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.utilities import get_client_ip
from ...routes.pki import _ca_fingerprint_header_value

logger = get_module_logger(__name__)

ROOT_CA_ALIAS_PATHS = (
    "/ca.pem",
    "/ca.der",
    "/ca.cer",
    "/ca.crt",
    "/ca.mobileconfig",
    "/ca-pq.pem",
    "/ca-pq.der",
    "/ca-pq.cer",
    "/ca-pq.crt",
)


def _root_ca_alias_headers(
    filename: str, *, fingerprint: str | None = None
) -> dict[str, str]:
    headers = {
        "Content-Disposition": f"attachment; filename={filename}",
        "Cache-Control": "public, max-age=86400",
        "X-Content-Type-Options": "nosniff",
    }
    if fingerprint is not None:
        headers["X-CA-Fingerprint"] = fingerprint
    else:
        fp_header = _ca_fingerprint_header_value()
        if fp_header is not None:
            headers["X-CA-Fingerprint"] = fp_header
    return headers


def _classical_ca_unavailable(ca_path: Path) -> Response | None:
    try:
        ca_path.stat()
    except FileNotFoundError:
        logger.warning(f"CA certificate not found at {ca_path}")
        return Response(
            status_code=404,
            content="CA certificate not found. Please complete initial setup first.",
            media_type="text/plain",
        )
    except PermissionError as exc:
        logger.warning(f"CA certificate unavailable at {ca_path}: {exc}")
        return Response(
            status_code=503,
            content="CA certificate temporarily unavailable.",
            media_type="text/plain",
        )
    return None


_CLASSICAL_CA_ERRORS = {
    404: media_response("CA certificate unavailable.", text=("text/plain",)),
    503: media_response(
        "CA certificate temporarily unavailable.", text=("text/plain",)
    ),
}


def _serve_ca_file(ca_path: Path, filename: str, media_type: str) -> Response:
    if unavailable := _classical_ca_unavailable(ca_path):
        return unavailable
    logger.info(f"CA certificate downloaded ({filename})")
    return FileResponse(
        path=ca_path,
        media_type=media_type,
        filename=filename,
        headers=_root_ca_alias_headers(filename),
    )


def _serve_ca_der(ca_path: Path) -> Response:
    if unavailable := _classical_ca_unavailable(ca_path):
        return unavailable

    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization

        pem_data = ca_path.read_bytes()

        cert = x509.load_pem_x509_certificate(pem_data)
        der_data = cert.public_bytes(serialization.Encoding.DER)

        logger.info("CA certificate downloaded (DER format)")
        return Response(
            content=der_data,
            media_type="application/pkix-cert",
            headers=_root_ca_alias_headers("gadnet-root-ca.der"),
        )
    except Exception as e:
        logger.error(f"Failed to convert CA to DER: {e}")
        return Response(
            status_code=500,
            content="Failed to convert CA certificate",
            media_type="text/plain",
        )


def _serve_ca_mobileconfig(ca_path: Path) -> Response:
    from ...registration.mdm_profile import generate_root_ca_profile

    if unavailable := _classical_ca_unavailable(ca_path):
        return unavailable

    try:
        with open(ca_path) as file:
            root_ca_pem = file.read()

        profile_data = generate_root_ca_profile(
            root_ca_pem=root_ca_pem,
            organization="gadnet.pl",
            display_name="GADNET Root CA",
        )

        logger.info("CA certificate downloaded (iOS mobileconfig profile)")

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
        logger.error(f"Failed to generate iOS configuration profile: {e}")
        return Response(
            status_code=500,
            content="Failed to generate iOS configuration profile",
            media_type="text/plain",
        )


async def _maybe_release_stage1_captive(request: Request, enabled: bool) -> None:
    if not enabled:
        return
    try:
        from ...core.admin_state import household_surface_active
        from .pin_storage import _mark_ip_captive_released
        from .setup_https_grant import grant_setup_https

        if household_surface_active():
            return
        client_ip = get_client_ip(request)
        if not client_ip:
            return
        _mark_ip_captive_released(client_ip, ca_downloaded=True)
        await grant_setup_https(client_ip)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Stage-1 captive release after CA download failed: %s", exc)


def _register_ca_file_downloads(
    app, ca_path: Path, *, release_stage1_captive: bool = False
) -> None:
    @app.get(
        "/ca.pem",
        response_class=Response,
        responses={
            200: media_response(
                "Root CA certificate in PEM format.", binary=("application/x-pem-file",)
            ),
            **_CLASSICAL_CA_ERRORS,
        },
        openapi_extra={"tags": ["PKI"]},
    )
    async def download_ca_pem(request: Request) -> Response:
        response = await asyncio.to_thread(
            _serve_ca_file, ca_path, "gadnet-root-ca.pem", "application/x-pem-file"
        )
        if response.status_code == 200:
            await _maybe_release_stage1_captive(request, release_stage1_captive)
        return response

    @app.get(
        "/ca.der",
        response_class=Response,
        responses={
            200: media_response(
                "Root CA certificate in DER format.", binary=("application/pkix-cert",)
            ),
            **_CLASSICAL_CA_ERRORS,
        },
        openapi_extra={"tags": ["PKI"]},
    )
    async def download_ca_der(request: Request) -> Response:
        response = await asyncio.to_thread(_serve_ca_der, ca_path)
        if response.status_code == 200:
            await _maybe_release_stage1_captive(request, release_stage1_captive)
        return response

    @app.get(
        "/ca.cer",
        response_class=Response,
        responses={
            200: media_response(
                "Root CA certificate in DER format.", binary=("application/pkix-cert",)
            ),
            **_CLASSICAL_CA_ERRORS,
        },
        openapi_extra={"tags": ["PKI"]},
    )
    async def download_ca_cer(request: Request):
        return await download_ca_der(request)

    @app.get(
        "/ca.crt",
        response_class=Response,
        responses={
            200: media_response(
                "Root CA certificate for certificate installation.",
                binary=("application/x-x509-ca-cert",),
            ),
            **_CLASSICAL_CA_ERRORS,
        },
        openapi_extra={"tags": ["PKI"]},
    )
    async def download_ca_crt(request: Request) -> Response:
        response = await asyncio.to_thread(
            _serve_ca_file, ca_path, "gadnet-root-ca.crt", "application/x-x509-ca-cert"
        )
        if response.status_code == 200:
            await _maybe_release_stage1_captive(request, release_stage1_captive)
        return response


def _register_ca_mobileconfig_download(
    app, ca_path: Path, *, release_stage1_captive: bool = False
) -> None:
    @app.get(
        "/ca.mobileconfig",
        response_class=Response,
        responses={
            200: media_response(
                "Apple configuration profile containing the root CA.",
                binary=("application/x-apple-aspen-config",),
            ),
            **_CLASSICAL_CA_ERRORS,
        },
        openapi_extra={"tags": ["PKI"]},
    )
    async def download_ca_mobileconfig(request: Request) -> Response:
        response = await asyncio.to_thread(_serve_ca_mobileconfig, ca_path)
        if response.status_code == 200:
            await _maybe_release_stage1_captive(request, release_stage1_captive)
        return response


def register_ca_download_routes(
    app, ca_path: Path, *, release_stage1_captive: bool = False
) -> None:
    _register_ca_file_downloads(
        app, ca_path, release_stage1_captive=release_stage1_captive
    )
    _register_ca_mobileconfig_download(
        app, ca_path, release_stage1_captive=release_stage1_captive
    )


def _pq_root_ca_fingerprint(pq_ca_path: Path) -> str | None:
    if not pq_ca_path.exists():
        return None
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes

        pem = pq_ca_path.read_bytes()
        cert = x509.load_pem_x509_certificate(pem)
        digest = cert.fingerprint(hashes.SHA256())
        return digest.hex().upper()
    except Exception as exc:  # noqa: BLE001
        logger.debug("PQ CA fingerprint computation failed: %s", exc)
        return None


def _load_pq_ca_der_and_fingerprint(pq_ca_path: Path) -> tuple[bytes, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    cert = x509.load_pem_x509_certificate(pq_ca_path.read_bytes())
    der = cert.public_bytes(serialization.Encoding.DER)
    return der, hashlib.sha256(der).hexdigest().upper()


def register_pq_ca_download_routes(app, pq_ca_path: Path) -> None:

    def _missing() -> Response:
        return Response(
            status_code=404,
            content=(
                "PQ Root CA not present. Either OpenSSL <3.5 was linked "
                "at build time or CA_PQ_ENABLED is false."
            ),
            media_type="text/plain",
        )

    async def _pem_file(filename: str, media_type: str) -> Response:
        if not pq_ca_path.exists():
            return _missing()
        logger.info("PQ CA certificate downloaded (%s)", filename)
        fingerprint = await asyncio.to_thread(_pq_root_ca_fingerprint, pq_ca_path)
        return FileResponse(
            path=pq_ca_path,
            media_type=media_type,
            filename=filename,
            headers=_root_ca_alias_headers(filename, fingerprint=fingerprint),
        )

    @app.get(
        "/ca-pq.pem",
        response_class=Response,
        responses={
            200: media_response(
                "Post-quantum root CA certificate in PEM format.",
                binary=("application/x-pem-file",),
            ),
            404: media_response("CA certificate unavailable.", text=("text/plain",)),
        },
        openapi_extra={"tags": ["PKI"]},
    )
    async def download_ca_pq_pem():
        return await _pem_file("gadnet-root-ca-pq.pem", "application/x-pem-file")

    @app.get(
        "/ca-pq.der",
        response_class=Response,
        responses={
            200: media_response(
                "Post-quantum root CA certificate in DER format.",
                binary=("application/pkix-cert",),
            ),
            404: media_response("CA certificate unavailable.", text=("text/plain",)),
        },
        openapi_extra={"tags": ["PKI"]},
    )
    async def download_ca_pq_der():
        if not pq_ca_path.exists():
            return _missing()
        try:
            der_data, fingerprint = await asyncio.to_thread(
                _load_pq_ca_der_and_fingerprint, pq_ca_path
            )
            logger.info("PQ CA certificate downloaded (DER format)")
            return Response(
                content=der_data,
                media_type="application/pkix-cert",
                headers=_root_ca_alias_headers(
                    "gadnet-root-ca-pq.der",
                    fingerprint=fingerprint,
                ),
            )
        except Exception as e:
            logger.error(f"Failed to convert PQ CA to DER: {e}")
            return Response(
                status_code=500,
                content="Failed to convert PQ CA certificate",
                media_type="text/plain",
            )

    @app.get(
        "/ca-pq.cer",
        response_class=Response,
        responses={
            200: media_response(
                "Post-quantum root CA certificate in DER format.",
                binary=("application/pkix-cert",),
            ),
            404: media_response("CA certificate unavailable.", text=("text/plain",)),
        },
        openapi_extra={"tags": ["PKI"]},
    )
    async def download_ca_pq_cer():
        return await download_ca_pq_der()

    @app.get(
        "/ca-pq.crt",
        response_class=Response,
        responses={
            200: media_response(
                "Post-quantum root CA certificate for installation.",
                binary=("application/x-x509-ca-cert",),
            ),
            404: media_response("CA certificate unavailable.", text=("text/plain",)),
        },
        openapi_extra={"tags": ["PKI"]},
    )
    async def download_ca_pq_crt():
        return await _pem_file("gadnet-root-ca-pq.crt", "application/x-x509-ca-cert")
