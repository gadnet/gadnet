from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from ..infrastructure.logging.logger_factory import get_module_logger
from .algorithms import (
    ClassicalKeyAlgo,
    SignatureAlgorithm,
    parse_classical_key_algo,
    parse_signature_algorithm,
    pq_supported,
    pq_supported_reason,
)

if TYPE_CHECKING:
    from .internal_ca import InternalCAManager

from .owned_operation import OwnedOperationCancelled, drain_owned

logger = get_module_logger(__name__)


@dataclass(frozen=True)
class IssueLeafRequest:

    common_name: str
    san_domains: list[str] = field(default_factory=list)
    san_ips: list[str] = field(default_factory=list)
    validity_days: int = 100
    signature_algorithm: SignatureAlgorithm = SignatureAlgorithm.CLASSICAL
    classical_key_algo: ClassicalKeyAlgo | None = None
    certificate_type: str = "server"
    include_default_sans: bool = False
    issued_by: str = "system"


@dataclass(frozen=True)
class IssueLeafResult:

    success: bool
    signature_algorithm: SignatureAlgorithm
    errors: list[str] = field(default_factory=list)

    classical_cert_pem: str | None = None
    classical_key_pem: str | None = None
    classical_serial_number: str | None = None
    classical_common_name: str | None = None
    classical_expiry: str | None = None

    pq_cert_pem: str | None = None
    pq_key_pem: str | None = None
    pq_common_name: str | None = None
    pq_expiry: str | None = None


async def issue_leaf(req: IssueLeafRequest) -> IssueLeafResult:
    from .internal_ca import get_internal_ca_manager

    algo = req.signature_algorithm
    if not isinstance(algo, SignatureAlgorithm):
        algo = parse_signature_algorithm(str(algo))

    classical_key_algo = req.classical_key_algo
    if classical_key_algo is not None and not isinstance(
        classical_key_algo, ClassicalKeyAlgo
    ):
        classical_key_algo = parse_classical_key_algo(str(classical_key_algo))

    if algo in (SignatureAlgorithm.PQ, SignatureAlgorithm.DUAL) and not pq_supported():
        reason = pq_supported_reason() or "pq_unavailable"
        return IssueLeafResult(
            success=False,
            signature_algorithm=algo,
            errors=[
                f"PQ chain unavailable ({reason}). "
                f"Choose CLASSICAL or enable PQ first."
            ],
        )

    ca = get_internal_ca_manager()

    if not req.include_default_sans:
        from ..network.dns_filter.local_records_models import (  # noqa: PLC0415
            is_reserved_router_hostname,
        )

        reserved = {
            n.strip().lower().strip(".")
            for n in [req.common_name, *req.san_domains]
            if is_reserved_router_hostname(n)
        }
        if reserved:
            return IssueLeafResult(
                success=False,
                signature_algorithm=algo,
                errors=["Names reserved by the router: " + ", ".join(sorted(reserved))],
            )

    classical_payload: dict[str, Any] | None = None
    pq_payload: dict[str, Any] | None = None

    if algo in (SignatureAlgorithm.CLASSICAL, SignatureAlgorithm.DUAL):
        classical_payload = await ca.generate_server_certificate(
            common_name=req.common_name,
            san_domains=req.san_domains,
            san_ips=req.san_ips,
            validity_days=req.validity_days,
            include_default_sans=req.include_default_sans,
            certificate_type=req.certificate_type,
            classical_key_algo=classical_key_algo,
        )
        if not classical_payload.get("success"):
            return IssueLeafResult(
                success=False,
                signature_algorithm=algo,
                errors=list(
                    classical_payload.get("errors") or ["Classical issuance failed"]
                ),
            )

    if algo in (SignatureAlgorithm.PQ, SignatureAlgorithm.DUAL):
        pq_payload, rolled_back = await _mint_pq_with_rollback(
            ca, req, classical_payload
        )
        if pq_payload.get("success") is not True:
            errors = list(pq_payload.get("errors") or ["PQ issuance failed"])
            if algo is SignatureAlgorithm.DUAL:
                errors.insert(
                    0,
                    (
                        "Dual issuance rolled back: classical revocation confirmed."
                        if rolled_back is True
                        else "Dual issuance failed: classical rollback unconfirmed. Revoke the classical leaf from the Issued tab."
                    ),
                )
            return IssueLeafResult(
                success=False,
                signature_algorithm=algo,
                errors=errors,
                classical_serial_number=(
                    str(classical_payload["serial_number"])
                    if classical_payload
                    and classical_payload.get("serial_number") is not None
                    else None
                ),
            )

    return _successful_result(algo, classical_payload, pq_payload)


def _successful_result(
    algo: SignatureAlgorithm,
    classical_payload: dict[str, Any] | None,
    pq_payload: dict[str, Any] | None,
) -> IssueLeafResult:
    return IssueLeafResult(
        success=True,
        signature_algorithm=algo,
        classical_cert_pem=(classical_payload or {}).get("certificate"),
        classical_key_pem=(classical_payload or {}).get("private_key"),
        classical_serial_number=(
            str((classical_payload or {}).get("serial_number"))
            if classical_payload and classical_payload.get("serial_number") is not None
            else None
        ),
        classical_common_name=(classical_payload or {}).get("common_name"),
        classical_expiry=(classical_payload or {}).get("expiry_date"),
        pq_cert_pem=(pq_payload or {}).get("certificate"),
        pq_key_pem=(pq_payload or {}).get("private_key"),
        pq_common_name=(pq_payload or {}).get("common_name"),
        pq_expiry=(pq_payload or {}).get("expiry_date"),
    )


async def _mint_pq_with_rollback(
    ca: InternalCAManager, req: IssueLeafRequest, classical: dict[str, Any] | None
) -> tuple[dict[str, Any], bool | None]:
    try:
        payload = await ca.issue_pq_leaf_for_domain(
            common_name=req.common_name,
            san_domains=req.san_domains,
            san_ips=req.san_ips,
            validity_days=req.validity_days,
        )
    except (Exception, asyncio.CancelledError):
        if classical is not None:
            await _drain_classical_rollback(ca, classical, req.issued_by)
        raise
    rolled_back = None
    if payload.get("success") is not True and classical is not None:
        rolled_back = await _drain_classical_rollback(ca, classical, req.issued_by)
    return payload, rolled_back


async def _drain_classical_rollback(
    ca: InternalCAManager, classical: dict[str, Any], actor: str
) -> bool:
    try:
        return await drain_owned(
            _withdraw_partial_classical(ca, classical, actor), context="partial-dual"
        )
    except OwnedOperationCancelled as exc:
        raise asyncio.CancelledError() from exc


async def _withdraw_partial_classical(
    ca: InternalCAManager, classical: dict[str, Any], actor: str
) -> bool:
    raw_serial = classical.get("serial_number")
    if not isinstance(raw_serial, (int, str)) or isinstance(raw_serial, bool):
        logger.error("Partial dual rollback has no usable classical serial")
        return False
    try:
        serial = int(raw_serial)
        if serial <= 0:
            raise ValueError("Invalid classical serial")
    except ValueError:
        logger.error("Partial dual rollback has an invalid classical serial")
        return False
    revoked = False
    try:
        result = await ca.revoke_certificate(
            serial, reason="cessation_of_operation", actor=actor
        )
        row = await ca.get_certificate_by_serial(serial)
        revoked = (
            result.get("success") is True
            and result.get("enforcement_pending") is False
            and isinstance(row, dict)
            and row.get("status") == "revoked"
        )
    except Exception as exc:
        logger.error(
            "Partial dual revocation failed (serial=%s): %s", serial, type(exc).__name__
        )
    crl_ok = False
    try:
        crl = await ca.generate_crl("intermediate")
        crl_ok = crl.get("success") is True
    except Exception as exc:
        logger.error(
            "Partial dual CRL publication failed (serial=%s): %s",
            serial,
            type(exc).__name__,
        )
    if not (revoked and crl_ok):
        logger.error("Partial dual rollback unconfirmed (serial=%s)", serial)
    return revoked and crl_ok
