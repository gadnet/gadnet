from __future__ import annotations

import hashlib
import hmac
import secrets
import ssl
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

from starlette.applications import Starlette
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

if TYPE_CHECKING:
    from starlette.requests import Request

from ...core.config import _get_system_value, get_config
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.captive_portal.server_manager import (
    HTTPServerManager,
    HTTPServerStatus,
)

_logger = get_module_logger(__name__)

PROBE_PATH = "/registration/certificate/tls-probe"

_PROBE_SECRET = secrets.token_bytes(32)

_MAX_TOKEN_LENGTH = 256


def probe_port() -> int:
    return int(_get_system_value("CERT_PROBE_PORT", "8444"))


def attest(token: str, cert_pem: str | None) -> str:
    message = token.encode("utf-8") + b"\n" + (cert_pem or "").encode("utf-8")
    return hmac.new(_PROBE_SECRET, message, hashlib.sha256).hexdigest()


def attestation_matches(token: str, cert_pem: str | None, attestation: str) -> bool:
    if not token or not isinstance(attestation, str):
        return False
    return hmac.compare_digest(attest(token, cert_pem), attestation)


def _same_host_https_origin(request: Request) -> str | None:
    origin = request.headers.get("origin")
    if not origin:
        return None
    parsed = urlparse(origin)
    own_host = request.url.hostname
    if (
        parsed.scheme == "https"
        and parsed.hostname
        and own_host
        and parsed.hostname.lower() == own_host.lower()
    ):
        return origin
    return None


def _cors_headers(request: Request) -> dict[str, str]:
    headers = {"Cache-Control": "no-store", "Vary": "Origin"}
    origin = _same_host_https_origin(request)
    if origin:
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Credentials"] = "true"
        headers["Access-Control-Allow-Methods"] = "GET, OPTIONS"
    return headers


def peer_cert_pem_from_scope(request: Request) -> str | None:
    from ...certificates.tls_peer import get_tls_peer_cert_pem

    return get_tls_peer_cert_pem(request)


async def tls_probe(request: Request) -> Response:
    token = request.query_params.get("token", "")
    if not token or len(token) > _MAX_TOKEN_LENGTH:
        return JSONResponse(
            {"error": "token_required"}, status_code=400, headers=_cors_headers(request)
        )
    pem = peer_cert_pem_from_scope(request)
    _logger.info(
        f"TLS-PROBE: certificate {'presented' if pem else 'NOT presented'} "
        f"by {request.client.host if request.client else 'unknown'}"
    )
    return JSONResponse(
        {
            "presented": pem is not None,
            "cert_pem": pem,
            "attestation": attest(token, pem),
        },
        headers=_cors_headers(request),
    )


async def tls_probe_preflight(request: Request) -> Response:
    return Response(status_code=204, headers=_cors_headers(request))


tls_probe_app = Starlette(
    routes=[
        Route(PROBE_PATH, tls_probe, methods=["GET"]),
        Route(PROBE_PATH, tls_probe_preflight, methods=["OPTIONS"]),
    ]
)


class TLSProbeServerManager(HTTPServerManager):

    def __init__(self) -> None:
        super().__init__()
        self._port = probe_port()

    def _build_config(self) -> Any:
        import uvicorn

        from ...certificates import certificate_manager
        from ...certificates.ssl_manager import STRICT_CIPHER_SUITES
        from ...infrastructure.middleware.http_protocol import BoundedHTTPProtocol

        _logger.info(f"TLS probe listener on {self._host}:{self._port} (CERT_OPTIONAL)")
        return uvicorn.Config(
            app=tls_probe_app,
            host=self._host,
            port=self._port,
            log_level="info",
            access_log=True,
            lifespan="off",
            http=BoundedHTTPProtocol,
            limit_concurrency=32,
            proxy_headers=False,
            ssl_keyfile=certificate_manager.key_path,
            ssl_certfile=certificate_manager.cert_path,
            ssl_cert_reqs=int(ssl.CERT_OPTIONAL),
            ssl_ca_certs=str(get_config().security.CA_BUNDLE_PATH),
            ssl_ciphers=STRICT_CIPHER_SUITES,
        )

    async def start(
        self, host: str | None = None, port: int | None = None, app: Any | None = None
    ) -> bool:
        bind_host = host or str(get_config().network.API_HOST)
        bind_port = port or probe_port()
        missing = self._missing_tls_files()
        if missing:
            _logger.warning(
                f"TLS certificate probe not started: missing {', '.join(missing)}"
            )
            return False
        _logger.info(
            f"Starting TLS certificate probe on {bind_host}:{bind_port} "
            "(CERT_OPTIONAL, setup only)"
        )
        return await super().start(host=bind_host, port=bind_port, app=app)

    @staticmethod
    def _missing_tls_files() -> list[str]:
        from ...certificates import certificate_manager
        from ...certificates.ca_bundle import ensure_ca_bundle_sync

        bundle = Path(str(get_config().security.CA_BUNDLE_PATH))
        if not bundle.is_file():
            ensure_ca_bundle_sync()
        paths = (certificate_manager.key_path, certificate_manager.cert_path, bundle)
        return [str(p) for p in paths if not Path(str(p)).is_file()]


tls_probe_server_manager = TLSProbeServerManager()


async def start_tls_probe_for_setup() -> bool:
    from ...core.admin_state import is_admin_configured
    from ...core.config import IS_DEVELOPMENT, IS_WINDOWS

    if IS_WINDOWS or IS_DEVELOPMENT:
        return False
    try:
        if await is_admin_configured() and not await keystore_pending_record():
            _logger.debug("TLS probe not started: admin already configured")
            return False
    except Exception as e:
        _logger.warning(f"TLS probe: admin state lookup failed, not starting: {e}")
        return False
    return await tls_probe_server_manager.start()


async def stop_tls_probe() -> bool:
    if tls_probe_server_manager.status == HTTPServerStatus.STOPPED:
        return True
    _logger.info("Stopping TLS certificate probe (setup finalized)")
    return await tls_probe_server_manager.stop()


KEYSTORE_VERIFIED_TTL_SECONDS = 24 * 3600


def keystore_verified_key(serial: str) -> str:
    return f"cert_keystore_verified:{serial}"


def keystore_proof_waived() -> bool:
    from ...core.config import IS_DEVELOPMENT, IS_WINDOWS

    return bool(IS_WINDOWS or IS_DEVELOPMENT)


async def mark_keystore_verified(serial: str, client_ip: str, user_agent: str) -> None:
    from datetime import UTC, datetime

    from ...core.database import db

    await db.set(
        keystore_verified_key(serial),
        {
            "verified_at": datetime.now(UTC).isoformat(),
            "client_ip": client_ip,
            "user_agent": (user_agent or "")[:200],
        },
        expire=KEYSTORE_VERIFIED_TTL_SECONDS,
    )
    await clear_keystore_pending(serial)


KEYSTORE_PENDING_KEY = "setup:cert_keystore_pending"


async def mark_keystore_pending(
    serial: str, username: str, device_uuid: str, user_uuid: str
) -> None:
    from datetime import UTC, datetime

    from ...core.database import db

    if keystore_proof_waived():
        return
    stored = await db.set(
        KEYSTORE_PENDING_KEY,
        {
            "serial": str(serial),
            "username": username,
            "device_uuid": device_uuid,
            "user_uuid": user_uuid,
            "issued_at": datetime.now(UTC).isoformat(),
        },
    )

    if not stored:
        raise RuntimeError("Required keystore pending storage was not confirmed")


async def keystore_pending_record() -> dict | None:
    from ...core.database import db

    if keystore_proof_waived():
        return None
    try:
        record = await db.get(KEYSTORE_PENDING_KEY)
    except Exception as e:
        _logger.warning(f"TLS-PROBE: pending-proof lookup failed: {e}")
        return {"serial": "", "username": "", "lookup_failed": True}
    return record if isinstance(record, dict) else None


async def keystore_pending_for_user(username: str) -> dict | None:
    record = await keystore_pending_record()
    if record is None:
        return None
    if record.get("lookup_failed") or record.get("username") == username:
        return record
    return None


async def clear_keystore_pending(serial: str) -> None:
    from ...core.database import db

    try:
        record = await db.get(KEYSTORE_PENDING_KEY)
        if isinstance(record, dict) and str(record.get("serial")) == str(serial):
            await db.delete(KEYSTORE_PENDING_KEY)
    except Exception as e:
        _logger.warning(
            f"TLS-PROBE: could not clear pending proof for {str(serial)[:16]}...: {e}"
        )


async def is_keystore_verified(serial: str) -> bool:
    from ...core.database import db

    try:
        return bool(await db.get(keystore_verified_key(serial)))
    except Exception as e:
        _logger.warning(
            f"TLS-PROBE: keystore verdict lookup failed for {serial[:16]}...: {e}"
        )
        return False
