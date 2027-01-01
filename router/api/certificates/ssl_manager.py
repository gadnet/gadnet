import hashlib
import os
import re
import ssl
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiofiles
from cryptography import x509

from ..core.config import IS_DEVELOPMENT, IS_WINDOWS, _get_system_value
from ..infrastructure.logging.logger_factory import get_module_logger
from .utils import _write_file_privileged

logger = get_module_logger(__name__)


STRICT_CIPHER_SUITES = (
    "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM"
    ":!aNULL:!MD5:!DSS:!SHA1:!3DES:!CBC3:!RC4:!EXPORT"
    ":@SECLEVEL=2"
)

STRICT_TLS13_CIPHERSUITES = (
    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"
)

def _probe_secp384r1_mlkem1024() -> bool:
    try:
        ctx = ssl.create_default_context()
        set_groups = getattr(ctx, "set_groups", None)
        if set_groups is None:
            return False
        set_groups("SecP384r1MLKEM1024")
        return True
    except (ssl.SSLError, OSError, ValueError):
        return False


HAS_SECP384R1_MLKEM1024: bool = _probe_secp384r1_mlkem1024()


def _compute_strict_tls_groups() -> str:
    groups = ["X25519MLKEM768", "SecP256r1MLKEM768"]
    if HAS_SECP384R1_MLKEM1024:
        groups.append("SecP384r1MLKEM1024")
    groups.extend(["X25519", "secp384r1", "secp256r1"])
    return ":".join(groups)


STRICT_TLS_GROUPS: str = _compute_strict_tls_groups()


HYBRID_PQC_GROUPS: frozenset[str] = frozenset(
    {
        "X25519MLKEM768",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
    }
)


def apply_strict_tls_options(ctx: ssl.SSLContext) -> ssl.SSLContext:
    ctx.options |= ssl.OP_NO_TICKET

    ctx.options |= ssl.OP_NO_COMPRESSION

    no_reneg = getattr(ssl, "OP_NO_RENEGOTIATION", None)
    if no_reneg is not None:
        ctx.options |= no_reneg

    set_ciphersuites = getattr(ctx, "set_ciphersuites", None)
    if set_ciphersuites is not None:
        try:
            set_ciphersuites(STRICT_TLS13_CIPHERSUITES)
        except (ssl.SSLError, OSError) as exc:
            logger.warning(
                "TLS 1.3 ciphersuites refused by OpenSSL (%s); falling back "
                "to build defaults. Declared posture in "
                "config/tls-security.conf is therefore unenforced for "
                "TLS 1.3 on this host.",
                exc,
            )
    else:
        logger.debug(
            "ssl.SSLContext.set_ciphersuites unavailable on this Python/"
            "OpenSSL build; TLS 1.3 cipher list falls back to build default."
        )

    set_groups = getattr(ctx, "set_groups", None)
    if set_groups is not None:
        try:
            set_groups(STRICT_TLS_GROUPS)
        except (ssl.SSLError, OSError) as exc:
            logger.warning(
                "TLS named groups refused by OpenSSL (%s); falling back "
                "to build defaults. Hybrid PQC posture from "
                "config/tls-security.conf:66-71 is therefore unenforced "
                "on this host. Common cause: OpenSSL <3.5 lacks native "
                "ML-KEM (X25519MLKEM768 unknown). Bump openssl to "
                ">=3.5.0 (vendor-exception openssl@edge-main).",
                exc,
            )
    else:
        logger.debug(
            "ssl.SSLContext.set_groups unavailable (Python <3.13); TLS "
            "named groups fall back to OpenSSL build default. Hybrid "
            "PQC X25519MLKEM768 not enforced — see "
            "docs/security/pqc-posture.md."
        )

    return ctx


HTTP_ALPN_PROTOCOLS: tuple[str, ...] = ("http/1.1",)


def _compute_strict_pqc_only_groups() -> str:
    groups = ["X25519MLKEM768", "SecP256r1MLKEM768"]
    if HAS_SECP384R1_MLKEM1024:
        groups.append("SecP384r1MLKEM1024")
    return ":".join(groups)


STRICT_PQC_ONLY_GROUPS: str = _compute_strict_pqc_only_groups()


def _set_ssl_groups_via_libssl(ctx: ssl.SSLContext, groups: str) -> bool:
    import ctypes
    import os

    if os.name != "posix":
        return False
    try:
        from .client_ca_names import _libssl, _ssl_ctx_pointer

        lib = _libssl()
        ptr = _ssl_ctx_pointer(ctx)
        if lib is None or not ptr:
            return False
        lib.SSL_CTX_get_verify_mode.argtypes = [ctypes.c_void_p]
        lib.SSL_CTX_get_verify_mode.restype = ctypes.c_int
        lib.SSL_CTX_get_options.argtypes = [ctypes.c_void_p]
        lib.SSL_CTX_get_options.restype = ctypes.c_uint64
        expected_vm = (
            3 if ctx.verify_mode == ssl.CERT_REQUIRED else int(ctx.verify_mode)
        )
        if lib.SSL_CTX_get_verify_mode(ptr) != expected_vm:
            return False
        if lib.SSL_CTX_get_options(ptr) != int(ctx.options):
            return False
        lib.SSL_CTX_ctrl.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_long,
            ctypes.c_void_p,
        ]
        lib.SSL_CTX_ctrl.restype = ctypes.c_long
        rc = lib.SSL_CTX_ctrl(ptr, 92, 0, ctypes.c_char_p(groups.encode("ascii")))
        return rc == 1
    except Exception:
        return False


def _apply_named_groups(ctx: ssl.SSLContext, groups: str) -> bool:
    set_groups = getattr(ctx, "set_groups", None)
    if set_groups is not None:
        try:
            set_groups(groups)
            return True
        except (ssl.SSLError, OSError, ValueError):
            return False
    return _set_ssl_groups_via_libssl(ctx, groups)


_PQC_KEM_AVAILABLE: bool | None = None


def probe_pqc_kem_available() -> bool:
    global _PQC_KEM_AVAILABLE
    if _PQC_KEM_AVAILABLE is not None:
        return _PQC_KEM_AVAILABLE
    try:
        ctx = ssl.create_default_context()
        if _apply_named_groups(ctx, STRICT_PQC_ONLY_GROUPS):
            _PQC_KEM_AVAILABLE = True
            return True
    except Exception:
        pass
    _PQC_KEM_AVAILABLE = tuple(ssl.OPENSSL_VERSION_INFO[:3]) >= (3, 5, 0)
    return _PQC_KEM_AVAILABLE


def apply_est_tls_options(
    ctx: ssl.SSLContext, pqc_mode: str = "hybrid"
) -> ssl.SSLContext:
    mode = (pqc_mode or "hybrid").strip().lower()
    if mode not in ("hybrid", "strict"):
        raise ValueError(f"Unsupported EST PQC transport mode: {pqc_mode!r}")

    from .tls_groups import install_negotiated_group_capture

    ctx.set_ciphers(STRICT_CIPHER_SUITES)
    apply_strict_tls_options(ctx)
    apply_http_alpn(ctx)
    install_negotiated_group_capture(ctx)

    if mode == "strict":
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if not _apply_named_groups(ctx, STRICT_PQC_ONLY_GROUPS):
            raise RuntimeError(
                "Strict EST PQC transport requires OpenSSL ML-KEM group enforcement"
            )
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        _apply_named_groups(ctx, STRICT_TLS_GROUPS)

    return ctx


def apply_http_alpn(ctx: ssl.SSLContext) -> ssl.SSLContext:
    try:
        ctx.set_alpn_protocols(list(HTTP_ALPN_PROTOCOLS))
    except NotImplementedError:
        logger.warning("ALPN unsupported by this OpenSSL build; not negotiated")
    return ctx


_DECLARED_TLS13_CIPHERS: tuple[str, ...] = (
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256",
)

_DECLARED_TLS_GROUPS: tuple[str, ...] = (
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "X25519",
    "secp384r1",
    "secp256r1",
)


_PQ_SSL_CONTEXT: ssl.SSLContext | None = None


def get_pq_ssl_context() -> ssl.SSLContext | None:
    return _PQ_SSL_CONTEXT


_PQ_SSL_BUILD_ERROR: str | None = None


def get_pq_ssl_build_error() -> str | None:
    return _PQ_SSL_BUILD_ERROR


class PQContextBuildError(RuntimeError):
    pass


def _migrate_pq_leaf_key(key_path: Path, passphrase: bytes) -> None:
    try:
        from .openssl_cli import migrate_pq_key_passphrase

        migrate_pq_key_passphrase(key_path, passphrase)
    except Exception as exc:
        logger.debug("PQ leaf key passphrase migration skipped: %s", exc)


def _build_pq_context_or_raise(
    cert_path: str, key_path: str, passphrase: bytes
) -> ssl.SSLContext:
    from .openssl_cli import pq_key_password_candidates

    cert = Path(cert_path)
    key = Path(key_path)
    if not cert.exists() or not key.exists():
        raise PQContextBuildError(
            f"ML-DSA-65 leaf certificate or key not found ({cert_path} / {key_path})"
        )

    _migrate_pq_leaf_key(key, passphrase)

    last_exc: Exception | None = None
    for password in pq_key_password_candidates(passphrase):
        try:
            ctx = ssl.create_default_context(purpose=ssl.Purpose.CLIENT_AUTH)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_ciphers(STRICT_CIPHER_SUITES)
            apply_strict_tls_options(ctx)
            apply_http_alpn(ctx)
            ctx.load_cert_chain(certfile=str(cert), keyfile=str(key), password=password)
            return ctx
        except (ssl.SSLError, OSError, ValueError) as exc:
            last_exc = exc
    raise PQContextBuildError(
        f"ML-DSA-65 leaf at {cert_path} could not be loaded: {last_exc}"
    )


def probe_pq_ssl_context(
    cert_path: str, key_path: str, passphrase: bytes
) -> str | None:
    try:
        _build_pq_context_or_raise(cert_path, key_path, passphrase)
    except PQContextBuildError as exc:
        return str(exc)
    except Exception as exc:  # pragma: no cover
        return f"unexpected error building the PQ SSLContext: {exc}"
    return None


def probe_configured_pq_listener() -> str | None:
    from ..core.config import get_config
    from .internal_ca import InternalCAManager

    sec = get_config().security
    try:
        passphrase = InternalCAManager()._get_or_create_key_passphrase()
    except Exception as exc:
        return f"CA key passphrase unavailable: {exc}"
    return probe_pq_ssl_context(
        sec.CA_PQ_SERVER_CERT_PATH, sec.CA_PQ_SERVER_KEY_PATH, passphrase
    )


def build_pq_ssl_context(
    cert_path: str,
    key_path: str,
    passphrase: bytes,
) -> ssl.SSLContext | None:
    global _PQ_SSL_CONTEXT, _PQ_SSL_BUILD_ERROR
    try:
        ctx = _build_pq_context_or_raise(cert_path, key_path, passphrase)
    except PQContextBuildError as exc:
        logger.warning(
            "PQ SSLContext build failed (%s); falling back to classical-only "
            "serving.",
            exc,
        )
        _PQ_SSL_CONTEXT = None
        _PQ_SSL_BUILD_ERROR = str(exc)
        return None

    _PQ_SSL_CONTEXT = ctx
    _PQ_SSL_BUILD_ERROR = None
    logger.info(
        "PQ SSLContext built (ML-DSA-65 leaf chain): %s — SNI-served on PQ hostname",
        cert_path,
    )
    return ctx


_PQ_CONTEXT_REGISTRY: dict[str, ssl.SSLContext] = {}


def register_pq_context_for_host(hostname: str, pq_ctx: ssl.SSLContext) -> None:
    if not hostname:
        return
    _PQ_CONTEXT_REGISTRY[hostname.lower()] = pq_ctx


def install_pq_sni_callback(
    classical_ctx: ssl.SSLContext,
    pq_ctx: ssl.SSLContext,
    pq_hostnames: frozenset[str],
) -> None:
    for host in pq_hostnames:
        register_pq_context_for_host(host, pq_ctx)

    def _sni_callback(
        sslobj: ssl.SSLObject,
        server_name: str | None,
        _orig_ctx: ssl.SSLContext,
    ) -> int | None:
        try:
            if server_name:
                ctx = _PQ_CONTEXT_REGISTRY.get(server_name.lower())
                if ctx is not None:
                    sslobj.context = ctx
        except Exception as exc:
            logger.warning(
                "PQ SNI callback failed for server_name=%r (%s); "
                "leaving connection on classical context",
                server_name,
                exc,
            )
        return None

    try:
        classical_ctx.sni_callback = _sni_callback
    except (NotImplementedError, AttributeError) as exc:
        logger.warning(
            "stdlib SSLContext.sni_callback unavailable (%s); PQ leaf will "
            "not be served. Requires Python 3.7+ (CPython only).",
            exc,
        )


def _parse_declared_tls13_ciphers(conf_path: Path) -> list[str] | None:
    try:
        if not conf_path.exists():
            return None
        text = conf_path.read_text(encoding="utf-8")
    except OSError as exc:
        logger.debug("tls-security.conf unreadable (%s); skipping drift check", exc)
        return None

    block_match = re.search(
        r"tls_1_3_ciphers\s*=\s*\[(?P<body>[^\]]*)\]",
        text,
    )
    if block_match is None:
        return None
    body = block_match.group("body")
    return re.findall(r'"([^"]+)"', body)


def _parse_declared_groups(conf_path: Path) -> list[str] | None:
    try:
        if not conf_path.exists():
            return None
        text = conf_path.read_text(encoding="utf-8")
    except OSError as exc:
        logger.debug("tls-security.conf unreadable (%s); skipping drift check", exc)
        return None

    block_match = re.search(
        r"ecdh_curves\s*=\s*\[(?P<body>[^\]]*)\]",
        text,
    )
    if block_match is None:
        return None
    body = block_match.group("body")
    return re.findall(r'"([^"]+)"', body)


def validate_tls_posture_against_declared(
    ctx: ssl.SSLContext,
    conf_path: Path | None = None,
) -> None:
    if conf_path is None:
        if IS_WINDOWS or IS_DEVELOPMENT:
            conf_path = Path("./config/tls-security.conf")
        else:
            conf_path = Path("/etc/gadnet/tls-security.conf")

    declared = _parse_declared_tls13_ciphers(conf_path)
    if declared is None:
        return

    declared_set = set(declared)
    runtime_set = set(STRICT_TLS13_CIPHERSUITES.split(":"))

    if declared_set != runtime_set:
        logger.warning(
            "TLS 1.3 cipher posture drift: tls-security.conf declares %s, "
            "runtime enforces %s. Update STRICT_TLS13_CIPHERSUITES in "
            "api/certificates/ssl_manager.py OR adjust tls_1_3_ciphers in "
            "config/tls-security.conf to converge (PKI-HIGH-06 / RFC-F-05).",
            sorted(declared_set),
            sorted(runtime_set),
        )
    else:
        logger.info(
            "TLS posture: runtime TLS 1.3 ciphersuites match declared "
            "config/tls-security.conf (%d suites)",
            len(runtime_set),
        )

    declared_groups = _parse_declared_groups(conf_path)
    if declared_groups is not None:
        declared_groups_set = set(declared_groups)
        runtime_groups_set = set(STRICT_TLS_GROUPS.split(":"))
        if declared_groups_set != runtime_groups_set:
            logger.warning(
                "TLS named-group posture drift: tls-security.conf declares "
                "%s, runtime enforces %s. Update STRICT_TLS_GROUPS in "
                "api/certificates/ssl_manager.py OR adjust ecdh_curves in "
                "config/tls-security.conf to converge (PQC-A-01).",
                sorted(declared_groups_set),
                sorted(runtime_groups_set),
            )
        else:
            logger.info(
                "TLS posture: runtime named groups match declared "
                "config/tls-security.conf (%d groups, hybrid PQC %s)",
                len(runtime_groups_set),
                "enabled" if "X25519MLKEM768" in runtime_groups_set else "disabled",
            )

    expected_flags = ssl.OP_NO_TICKET | ssl.OP_NO_COMPRESSION
    no_reneg = getattr(ssl, "OP_NO_RENEGOTIATION", None)
    if no_reneg is not None:
        expected_flags |= no_reneg
    if (ctx.options & expected_flags) != expected_flags:
        logger.warning(
            "TLS hardening drift: runtime SSLContext options missing one of "
            "OP_NO_TICKET / OP_NO_COMPRESSION / OP_NO_RENEGOTIATION. Caller "
            "should route through apply_strict_tls_options(ctx)."
        )


_OCSP_STAPLE_REFRESH_INTERVAL = 60 * 60
_OCSP_STAPLE_CACHE: dict[str, "_StapledOCSP"] = {}
_OCSP_STAPLE_UNAVAILABLE_LOGGED = False


class _StapledOCSP:

    __slots__ = ("cached_at", "response")

    def __init__(self, response: bytes, cached_at: float) -> None:
        self.response = response
        self.cached_at = cached_at


def apply_ocsp_stapling(
    ctx: ssl.SSLContext,
    server_cert_path: Path | str,
) -> bool:
    global _OCSP_STAPLE_UNAVAILABLE_LOGGED

    register = getattr(ctx, "set_ocsp_response_callback", None)
    if register is None:
        if not _OCSP_STAPLE_UNAVAILABLE_LOGGED:
            logger.info(
                "OCSP stapling not available: ssl.SSLContext."
                "set_ocsp_response_callback is missing on every CPython "
                "stdlib build (only pyOpenSSL exposes this hook). "
                "TLS handshakes will still succeed; clients fall back to "
                "direct OCSP fetches against /ocsp (RFC-F-03 / RFC-A-01 "
                "partial close — see docs/security/tls-posture.md)."
            )
            _OCSP_STAPLE_UNAVAILABLE_LOGGED = True
        return False

    cert_key = str(server_cert_path)

    def _staple_callback(_conn: object) -> bytes:
        cached = _OCSP_STAPLE_CACHE.get(cert_key)
        if cached is None:
            return b""
        return cached.response

    try:
        register(_staple_callback)
    except Exception as exc:  # pragma: no cover
        logger.warning(
            "OCSP stapling callback registration failed (%s); skipping. "
            "RFC-F-03 partial close stands.",
            exc,
        )
        return False

    logger.info(
        "OCSP stapling: callback registered for %s (refresh every %ds)",
        cert_key,
        _OCSP_STAPLE_REFRESH_INTERVAL,
    )
    return True


async def refresh_ocsp_staple(server_cert_path: Path | str) -> bool:
    try:
        from .ocsp_staple import build_self_ocsp_response
    except Exception as exc:  # pragma: no cover
        logger.debug("OCSP staple builder unavailable (%s); skipping", exc)
        return False

    cert_key = str(server_cert_path)
    try:
        import asyncio

        response_der = await asyncio.to_thread(
            build_self_ocsp_response, server_cert_path
        )
        if not response_der:
            return False
    except Exception as exc:
        logger.debug("OCSP staple refresh for %s failed: %s", cert_key, exc)
        return False

    import time

    _OCSP_STAPLE_CACHE[cert_key] = _StapledOCSP(
        response=response_der, cached_at=time.monotonic()
    )
    logger.debug("OCSP staple refreshed for %s (%d bytes)", cert_key, len(response_der))
    return True


class DynamicSSLManager:

    def __init__(self, cert_manager=None, ca_manager=None):
        self.cert_manager = cert_manager
        self.ca_manager = ca_manager
        self.current_cert_hash: str | None = None
        self.ssl_context: ssl.SSLContext | None = None

        if IS_WINDOWS or IS_DEVELOPMENT:
            self.cert_path = Path("./config/certs/server.pem")
            self.key_path = Path("./config/certs/server.key")
            self.ca_cert_path = Path("./config/ca/root_ca.crt")
            self.intermediate_ca_path = Path("./config/ca/intermediate_ca.crt")
        else:
            self.cert_path = Path("/etc/gadnet/certs/server.pem")
            self.key_path = Path("/etc/gadnet/certs/server.key")
            self.ca_cert_path = Path("/etc/gadnet/ca/root_ca.crt")
            self.intermediate_ca_path = Path("/etc/gadnet/ca/intermediate_ca.crt")

        logger.info("DynamicSSLManager initialized")

    async def get_active_certificate(self) -> dict[str, Any]:
        current = await self._check_current_cert()
        if current["valid"]:
            logger.debug(f"Current certificate is valid: {current.get('path')}")
            return current

        logger.warning(f"Current certificate invalid: {current.get('reason')}")
        return await self._generate_new_certificate()

    async def _check_current_cert(self) -> dict[str, Any]:
        try:
            if not self.cert_path.exists():
                return {"valid": False, "reason": "not_found"}

            if not self.key_path.exists():
                return {"valid": False, "reason": "key_not_found"}

            async with aiofiles.open(self.cert_path, "rb") as f:
                cert = x509.load_pem_x509_certificate(await f.read())

            now = datetime.now(UTC)

            if cert.not_valid_after_utc < now:
                return {"valid": False, "reason": "expired"}

            if cert.not_valid_before_utc > now:
                return {"valid": False, "reason": "not_yet_valid"}

            is_self_signed = cert.issuer == cert.subject
            if is_self_signed:
                logger.warning("=" * 60)
                logger.warning("Certificate is SELF-SIGNED - requires CA signature")
                logger.warning(f"  Subject: {cert.subject.rfc4514_string()}")
                logger.warning(f"  Issuer:  {cert.issuer.rfc4514_string()}")
                logger.warning("=" * 60)
                if self.ca_cert_path.exists() and self.intermediate_ca_path.exists():
                    logger.info(
                        "CA infrastructure available - will regenerate with CA signature"
                    )
                    return {"valid": False, "reason": "self_signed_needs_ca_signature"}
                logger.warning("CA infrastructure not available for regeneration")
                logger.warning(
                    f"  Root CA: {self.ca_cert_path} (exists: {self.ca_cert_path.exists()})"
                )
                logger.warning(
                    f"  Intermediate CA: {self.intermediate_ca_path} (exists: {self.intermediate_ca_path.exists()})"
                )

            if not await self.is_signed_by_internal_ca():
                logger.warning("Certificate not signed by Internal CA")
                return {"valid": False, "reason": "not_signed_by_ca"}

            from .manager import missing_required_sans

            missing = missing_required_sans(cert)
            if missing:
                logger.warning(f"Certificate lacks SAN(s) {missing}")
                return {"valid": False, "reason": "missing_san", "missing": missing}

            if self.ca_manager:
                cert_status = await self._check_revocation_status(cert)
                if cert_status.get("revoked"):
                    return {"valid": False, "reason": "revoked"}

            self.current_cert_hash = self._compute_cert_hash()

            return {
                "valid": True,
                "path": str(self.cert_path),
                "expires": cert.not_valid_after_utc.isoformat(),
                "subject": str(cert.subject),
            }

        except Exception as e:
            logger.error(f"Error checking certificate: {e}")
            return {"valid": False, "reason": f"error: {e!s}"}

    async def _generate_new_certificate(self) -> dict[str, Any]:
        if not self.ca_manager:
            logger.error("CA Manager not available - cannot generate certificate")
            return {"valid": False, "reason": "ca_manager_unavailable"}

        try:
            logger.info("Generating new server certificate signed by Internal CA...")

            from api.certificates.manager import router_server_san_domains

            gadnet_hostname = _get_system_value("GADNET_HOSTNAME", "gadnet.lan")
            router_ip = _get_system_value("ROUTER_IP", "192.168.1.1")
            setup_ip = _get_system_value("SETUP_AP_IP", "192.168.100.1")
            result = await self.ca_manager.generate_server_certificate(
                common_name=gadnet_hostname,
                san_domains=router_server_san_domains(),
                san_ips=[router_ip, setup_ip, "127.0.0.1"],
                validity_days=100,
            )

            if not result.get("success"):
                errors = result.get("errors", ["Unknown error"])
                logger.error(f"Failed to generate certificate: {errors}")
                return {"valid": False, "reason": "generation_failed", "errors": errors}

            self.cert_path.parent.mkdir(parents=True, exist_ok=True)

            _write_file_privileged(
                str(self.cert_path),
                result["certificate"].encode("utf-8"),
                mode="644",
            )
            _write_file_privileged(
                str(self.key_path),
                result["private_key"].encode("utf-8"),
                mode="640",
            )

            logger.info("New certificate generated successfully")
            logger.info(f"   Path: {self.cert_path}")
            logger.info(f"   Expires: {result.get('expiry_date')}")

            self.current_cert_hash = self._compute_cert_hash()

            return {
                "valid": True,
                "path": str(self.cert_path),
                "renewed": True,
                "expires": result.get("expiry_date"),
                "serial": result.get("serial_number"),
            }

        except Exception as e:
            logger.error(f"Error generating certificate: {e}")
            return {"valid": False, "reason": f"error: {e!s}"}

    async def is_signed_by_internal_ca(self) -> bool:
        try:
            if not self.cert_path.exists():
                return False

            with open(self.cert_path, "rb") as f:
                cert = x509.load_pem_x509_certificate(f.read())

            ca_certs = []

            if self.ca_cert_path.exists():
                with open(self.ca_cert_path, "rb") as f:
                    ca_certs.append(x509.load_pem_x509_certificate(f.read()))

            if self.intermediate_ca_path.exists():
                with open(self.intermediate_ca_path, "rb") as f:
                    ca_certs.append(x509.load_pem_x509_certificate(f.read()))

            for ca_cert in ca_certs:
                if cert.issuer == ca_cert.subject:
                    logger.debug(f"Certificate signed by: {ca_cert.subject}")
                    return True

            logger.warning("Certificate not signed by Internal CA")
            logger.warning(f"  Certificate issuer: {cert.issuer.rfc4514_string()}")
            logger.warning("  Expected issuers (CA subjects):")
            for ca_cert in ca_certs:
                logger.warning(f"    - {ca_cert.subject.rfc4514_string()}")
            return False

        except Exception as e:
            logger.error(f"Error verifying CA signature: {e}")
            return False

    async def _check_revocation_status(self, cert: x509.Certificate) -> dict[str, Any]:
        try:
            serial_number = cert.serial_number

            if hasattr(self.ca_manager, "get_certificate_by_serial"):
                cert_record = await self.ca_manager.get_certificate_by_serial(
                    serial_number
                )
                if cert_record and cert_record.get("status") == "revoked":
                    return {
                        "revoked": True,
                        "revocation_date": cert_record.get("revocation_date"),
                        "reason": cert_record.get("revocation_reason"),
                    }

            return {"revoked": False}

        except Exception as e:
            logger.error(f"Error checking revocation: {e}")
            return {"revoked": True, "error": str(e)}

    def _compute_cert_hash(self) -> str | None:
        try:
            if self.cert_path.exists():
                with open(self.cert_path, "rb") as f:
                    return hashlib.sha256(f.read()).hexdigest()
        except Exception as e:
            logger.error(f"Error computing cert hash: {e}")
        return None

    def get_ssl_context(self) -> ssl.SSLContext | None:
        try:
            cert_exists = self.cert_path.exists()
            key_exists = self.key_path.exists()
            if not (cert_exists and key_exists):
                logger.error(
                    f"SSL: Certificate or key not found - "
                    f"cert:{self.cert_path} (exists:{cert_exists}) "
                    f"key:{self.key_path} (exists:{key_exists})"
                )
                return None

            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(str(self.cert_path), str(self.key_path))

            ca_loaded = False
            ca_bundle_path = self.ca_cert_path.parent / "ca-bundle.crt"

            for ca_path, ca_name in [
                (ca_bundle_path, "CA bundle"),
                (self.ca_cert_path, "Root CA"),
            ]:
                if ca_path.exists():
                    try:
                        ca_size = ca_path.stat().st_size
                        if ca_size < 100:
                            logger.warning(
                                f"SSL: {ca_name} file too small ({ca_size} bytes), skipping: {ca_path}"
                            )
                            continue

                        context.load_verify_locations(str(ca_path))
                        ca_loaded = True
                        logger.info(
                            f"SSL: Loaded {ca_name} for client cert verification: {ca_path}"
                        )
                        break
                    except ssl.SSLError as ssl_err:
                        logger.warning(
                            f"SSL: Failed to load {ca_name} ({ca_path}): {ssl_err}. "
                            f"Client certificate verification will be disabled."
                        )
                    except Exception as ca_err:
                        logger.warning(
                            f"SSL: Error loading {ca_name} ({ca_path}): {ca_err}. "
                            f"Client certificate verification will be disabled."
                        )

            if ca_loaded:
                context.verify_mode = ssl.CERT_OPTIONAL
                logger.info(
                    "SSL: Client certificate verification enabled (CERT_OPTIONAL)"
                )
            else:
                from .mtls_mode import allow_missing_client_ca

                allow_no_mtls = allow_missing_client_ca()
                if not allow_no_mtls:
                    raise RuntimeError(
                        "SSL: No CA certificate available - refusing to disable "
                        "mTLS silently. Generate the CA bundle, or set "
                        "GADNET_ALLOW_NO_MTLS=1 to explicitly run passkey-only. "
                        f"Checked paths: {ca_bundle_path}, {self.ca_cert_path}"
                    )
                context.verify_mode = ssl.CERT_NONE
                logger.warning(
                    "SSL: No CA certificate available - mTLS DISABLED via "
                    "GADNET_ALLOW_NO_MTLS=1 opt-in. Admin access relies on "
                    "WebAuthn/JWT authentication only. "
                    f"Checked: {ca_bundle_path}, {self.ca_cert_path}"
                )

            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.set_ciphers(STRICT_CIPHER_SUITES)

            apply_strict_tls_options(context)
            validate_tls_posture_against_declared(context)
            apply_http_alpn(context)

            self.ssl_context = context
            logger.info("SSL context created successfully")
            return context

        except Exception as e:
            logger.error(f"Error creating SSL context: {e}", exc_info=True)
            return None


_ssl_manager: DynamicSSLManager | None = None


def get_ssl_manager() -> DynamicSSLManager:
    global _ssl_manager
    if _ssl_manager is None:
        _ssl_manager = DynamicSSLManager()
    return _ssl_manager


def init_ssl_manager(cert_manager=None, ca_manager=None) -> DynamicSSLManager:
    global _ssl_manager
    _ssl_manager = DynamicSSLManager(cert_manager, ca_manager)
    return _ssl_manager
