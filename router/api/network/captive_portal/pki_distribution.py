from pathlib import Path

from fastapi.responses import FileResponse, Response

from api.infrastructure.errors.responses import media_response

from ...infrastructure.logging.logger_factory import get_module_logger
from ...routes.pki import _ca_fingerprint_header_value, _crl_cache_control_for

logger = get_module_logger(__name__)

PKI_DIR = Path("/etc/gadnet/ca")

PKI_ALLOWED_FILES = {
    "root_ca.crt": "application/x-pem-file",
    "root_ca.crl": "application/pkix-crl",
    "intermediate_ca.crt": "application/x-pem-file",
    "intermediate_ca.crl": "application/pkix-crl",
    "root_ca_pq.crt": "application/x-pem-file",
    "intermediate_ca_pq.crt": "application/x-pem-file",
    "intermediate_ca_pq.crl": "application/pkix-crl",
}


def _build_pki_headers(filename: str, file_path: Path) -> dict[str, str]:
    is_crl = filename.endswith(".crl")
    headers: dict[str, str] = {
        "Content-Disposition": f"inline; filename={filename}",
        "X-Content-Type-Options": "nosniff",
    }
    if is_crl:
        headers["Cache-Control"] = _crl_cache_control_for(file_path)
    else:
        headers["Cache-Control"] = "public, max-age=86400"
        if filename == "root_ca.crt":
            fp_header = _ca_fingerprint_header_value()
            if fp_header is not None:
                headers["X-CA-Fingerprint"] = fp_header
    return headers


def register_pki_routes(app) -> None:

    @app.get(
        "/pki/{filename}",
        response_class=Response,
        responses={
            200: media_response(
                "Signed PKI artifact.",
                binary=("application/x-pem-file", "application/pkix-crl"),
            ),
            404: media_response("File not found.", text=("text/plain",)),
        },
        tags=["PKI"],
    )
    async def serve_pki_file(filename: str):
        if filename not in PKI_ALLOWED_FILES:
            logger.warning(f"PKI file request denied: {filename}")
            return Response(
                status_code=404, content="File not found", media_type="text/plain"
            )

        file_path = PKI_DIR / filename
        if not file_path.exists():
            logger.warning(f"PKI file not found: {file_path}")
            return Response(
                status_code=404,
                content="File not found. CA infrastructure may not be initialized.",
                media_type="text/plain",
            )

        media_type = PKI_ALLOWED_FILES[filename]
        logger.info(f"Serving PKI file: {filename}")

        return FileResponse(
            path=file_path,
            media_type=media_type,
            filename=filename,
            headers=_build_pki_headers(filename, file_path),
        )

    @app.get(
        "/pki/pq/{filename}",
        response_class=Response,
        responses={
            200: media_response(
                "Signed PQ CA certificate.",
                binary=("application/x-pem-file",),
            ),
            404: media_response("File not found.", text=("text/plain",)),
        },
        tags=["PKI"],
    )
    async def serve_pq_pki_file(filename: str):
        from ...core.config import get_config

        sec = get_config().security
        pq_map = {
            "root_ca.crt": Path(sec.CA_PQ_ROOT_CERT_PATH),
            "intermediate_ca.crt": Path(sec.CA_PQ_INTERMEDIATE_CERT_PATH),
        }
        file_path = pq_map.get(filename)
        if file_path is None or not file_path.exists():
            return Response(
                status_code=404, content="File not found", media_type="text/plain"
            )
        return FileResponse(
            path=file_path,
            media_type="application/x-pem-file",
            filename=f"gadnet-pq-{filename}",
            headers=_build_pki_headers(filename, file_path),
        )

    @app.get(
        "/pki/crl/{filename}",
        response_class=Response,
        responses={
            200: media_response(
                "Signed PQ CRL.",
                binary=("application/pkix-crl",),
            ),
            404: media_response("File not found.", text=("text/plain",)),
        },
        tags=["PKI"],
    )
    async def serve_pq_crl_file(filename: str):
        from ...core.config import get_config

        sec = get_config().security
        crl_map = {
            "root-pq.crl": Path(sec.CA_PQ_ROOT_CRL_PATH),
            "intermediate-pq.crl": Path(sec.CA_PQ_INTERMEDIATE_CRL_PATH),
        }
        file_path = crl_map.get(filename)
        if file_path is None or not file_path.exists():
            return Response(
                status_code=404, content="File not found", media_type="text/plain"
            )
        return FileResponse(
            path=file_path,
            media_type="application/pkix-crl",
            filename=filename,
            headers=_build_pki_headers(filename, file_path),
        )
