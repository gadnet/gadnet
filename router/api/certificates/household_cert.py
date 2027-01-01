from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtensionOID

from ..core.config import IS_DEVELOPMENT, IS_WINDOWS, _get_system_value
from ..infrastructure.logging.logger_factory import get_module_logger
from .internal_ca import get_internal_ca_manager
from .manager import (
    certificate_manager,
    chain_matches_current_ca,
    missing_required_sans,
    router_server_san_domains,
)
from .utils import (
    _fix_cert_dir_permissions,
    _fix_cert_permissions,
    _write_file_privileged,
)

logger = get_module_logger(__name__)

_RENEW_BEFORE = timedelta(days=7)
_VALIDITY_DAYS = 100


def household_cert_paths() -> tuple[str, str]:
    if IS_WINDOWS or IS_DEVELOPMENT:
        return (
            "./config/certs/household-server.pem",
            "./config/certs/household-server.key",
        )
    return (
        str(
            _get_system_value(
                "HOUSEHOLD_SERVER_CERT_PATH", "/etc/gadnet/certs/household-server.pem"
            )
        ),
        str(
            _get_system_value(
                "HOUSEHOLD_SERVER_KEY_PATH", "/etc/gadnet/certs/household-server.key"
            )
        ),
    )


def household_tls_files() -> tuple[str, str]:
    cert, key = household_cert_paths()
    if os.path.exists(cert) and os.path.exists(key):
        return cert, key
    logger.warning(
        "Household server certificate missing (%s) - serving %s, which the "
        "GADNET Browser for Windows rejects until the next start",
        cert,
        certificate_manager.cert_path,
    )
    return certificate_manager.cert_path, certificate_manager.key_path


def _ip_sans(cert: x509.Certificate) -> list[str]:
    try:
        san = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
    except x509.ExtensionNotFound:
        return []
    return [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]


def reissue_reason(cert_path: str, key_path: str) -> str | None:
    if not (os.path.exists(cert_path) and os.path.exists(key_path)):
        return "missing"
    try:
        certs = x509.load_pem_x509_certificates(Path(cert_path).read_bytes())
        key = serialization.load_pem_private_key(
            Path(key_path).read_bytes(), password=None
        )
    except (OSError, ValueError, TypeError) as exc:
        return f"unreadable: {exc}"
    leaf = certs[0]
    if leaf.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) != key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ):
        return "key does not match the certificate"
    ips = _ip_sans(leaf)
    if ips:
        return f"carries IP SAN(s) {ips}"
    chain_ok, chain_reason = chain_matches_current_ca(cert_path)
    if not chain_ok:
        return f"does not chain to the current CA: {chain_reason}"
    missing = missing_required_sans(leaf)
    if missing:
        return f"lacks SAN(s) {missing}"
    now = datetime.now(UTC)
    if leaf.not_valid_before_utc > now:
        return "not yet valid"
    if leaf.not_valid_after_utc < now + _RENEW_BEFORE:
        return f"expires {leaf.not_valid_after_utc.isoformat()}"
    return None


async def ensure_household_server_certificate() -> str:
    cert_path, key_path = household_cert_paths()
    reason = reissue_reason(cert_path, key_path)
    if reason is None:
        return "ok"
    logger.info("Issuing the household server certificate (%s)", reason)

    from ..core.config import router_hostname

    result = await get_internal_ca_manager().generate_server_certificate(
        common_name=router_hostname(),
        san_domains=router_server_san_domains(),
        validity_days=_VALIDITY_DAYS,
        include_default_sans=False,
        certificate_type="household_server",
    )
    if not result.get("success"):
        logger.error(
            "Household server certificate not issued: %s",
            "; ".join(map(str, result.get("errors") or ["?"])),
        )
        return "failed"

    cert_dir = os.path.dirname(cert_path)
    os.makedirs(cert_dir, exist_ok=True)
    _fix_cert_dir_permissions(cert_dir)
    _write_file_privileged(key_path, result["private_key"].encode("utf-8"), mode="640")
    _write_file_privileged(cert_path, result["certificate"].encode("utf-8"), mode="644")
    _fix_cert_permissions(key_path, cert_path)
    logger.info(
        "Household server certificate issued - serial %s, expires %s",
        result.get("serial_number"),
        result.get("expiry_date"),
    )
    return "issued"


_live_contexts: list[Any] = []
_loaded_mtime: list[float] = []


def _cert_mtime() -> float:
    cert_file, _key = household_tls_files()
    try:
        return os.path.getmtime(cert_file)
    except OSError:
        return 0.0


def register_household_context(ctx: Any) -> None:
    if ctx is None or ctx in _live_contexts:
        return
    _live_contexts.append(ctx)
    if not _loaded_mtime:
        _loaded_mtime.append(_cert_mtime())


def reload_household_tls_if_changed() -> int:
    mtime = _cert_mtime()
    if not _live_contexts or (_loaded_mtime and _loaded_mtime[0] == mtime):
        return 0
    cert_file, key_file = household_tls_files()
    reloaded = 0
    for ctx in _live_contexts:
        try:
            ctx.load_cert_chain(cert_file, key_file)
            reloaded += 1
        except Exception as exc:  # noqa: BLE001
            logger.error("Household certificate reload failed: %s", exc)
            return reloaded
    _loaded_mtime[:] = [mtime]
    logger.info("Household certificate reloaded on %d listener(s)", reloaded)
    return reloaded


async def renew_household_certificate_job() -> str:
    if IS_WINDOWS or IS_DEVELOPMENT:
        return "skipped"
    try:
        state = await ensure_household_server_certificate()
    except Exception as exc:  # noqa: BLE001
        logger.error("Household certificate renewal failed: %s", exc)
        return "failed"
    if state == "issued":
        from ..infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced

        schedule_lbu_commit_debounced("household certificate renewed")
    reload_household_tls_if_changed()
    return state
