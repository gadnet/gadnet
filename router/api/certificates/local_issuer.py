#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Coroutine
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any, Literal, TypeVar

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)
from ..network.dns_filter.local_records import (
    LocalDnsManager,
    defer_local_dns_commit,
    get_local_dns_manager,
)
from ..network.dns_filter.local_records_models import (
    LocalDnsRecord,
    _validate_extra_san,
    _validate_local_domain,
    local_record_certificate_serial,
)
from ..utils.network import is_ip_in_any_zone
from .internal_ca import InternalCAManager, get_internal_ca_manager
from .owned_operation import OwnedOperationCancelled, drain_owned

_logger = get_module_logger(__name__)

LOCAL_CERT_DEFAULT_VALIDITY_DAYS = 47
LOCAL_CERT_MAX_VALIDITY_DAYS = 100
LOCAL_CERT_RENEW_THRESHOLD_DAYS = 14

_issue_lock = asyncio.Lock()
_OperationT = TypeVar("_OperationT")


class LocalCertIssuerError(Exception):
    pass


class LocalCertConflictError(LocalCertIssuerError):
    pass


class LocalCertIPOutOfRangeError(LocalCertIssuerError):
    pass


class LocalCertNotFoundError(LocalCertIssuerError):
    pass


class LocalCertValidationError(LocalCertIssuerError):
    pass


class LocalCertCRLPublishError(LocalCertIssuerError):
    pass


@dataclass(frozen=True)
class _CertificateWithdrawal:
    revocation_confirmed: bool
    crl_confirmed: bool


@dataclass
class IssuedLocalCert:

    record_id: str
    serial_number: int
    fingerprint_sha256: str
    expiry_date: datetime
    cert_pem: str
    key_pem: str
    common_name: str
    previous_serial: int | None = None
    previous_serial_revocation: Literal["not_requested", "confirmed", "pending"] = (
        "not_requested"
    )
    signature_algorithm: str = "classical"
    pq_cert_pem: str | None = None
    pq_key_pem: str | None = None
    pq_expiry_date: datetime | None = None


@dataclass
class ImportedLocalCert:

    record_id: str
    serial_number: int
    fingerprint_sha256: str
    expiry_date: datetime
    cert_pem: str
    common_name: str
    previous_serial: int | None = None


def _clamp_validity(validity_days: int | None) -> int:
    if validity_days is None:
        return LOCAL_CERT_DEFAULT_VALIDITY_DAYS
    if validity_days < 1:
        return 1
    if validity_days > LOCAL_CERT_MAX_VALIDITY_DAYS:
        return LOCAL_CERT_MAX_VALIDITY_DAYS
    return validity_days


def _fingerprint_sha256(cert_pem: str) -> str:
    leaf_pem = cert_pem
    second_begin = cert_pem.find(
        "-----BEGIN CERTIFICATE-----",
        cert_pem.find("-----BEGIN CERTIFICATE-----") + 1,
    )
    if second_begin > 0:
        leaf_pem = cert_pem[:second_begin]
    leaf = x509.load_pem_x509_certificate(leaf_pem.encode())
    der = leaf.public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest()


def _resignable_leaf(record: LocalDnsRecord) -> x509.Certificate | None:
    if (getattr(record, "signature_algorithm", None) or "classical") != "classical":
        return None
    if not record.cert_pem:
        return None
    try:
        return x509.load_pem_x509_certificates(record.cert_pem.encode())[0]
    except (ValueError, IndexError):
        return None


class LocalCertIssuer:

    def __init__(
        self,
        dns_manager: LocalDnsManager | None = None,
        ca_manager: InternalCAManager | None = None,
    ) -> None:
        self._dns = dns_manager or get_local_dns_manager()
        self._ca = ca_manager or get_internal_ca_manager()

    async def issue(
        self,
        *,
        domain: str,
        ip: IPv4Address | None,
        validity_days: int | None,
        extra_sans: list[str] | None,
        auto_renew: bool,
        actor: str,
        signature_algorithm: str = "classical",
        classical_key_algo: str | None = None,
    ) -> IssuedLocalCert:
        from .algorithms import (
            ClassicalKeyAlgo,
            SignatureAlgorithm,
            parse_classical_key_algo,
            parse_signature_algorithm,
            pq_supported,
        )

        validity = _clamp_validity(validity_days)
        extras = list(extra_sans or [])

        sig_algo = parse_signature_algorithm(signature_algorithm)
        key_algo: ClassicalKeyAlgo | None = (
            parse_classical_key_algo(classical_key_algo) if classical_key_algo else None
        )

        if (
            sig_algo in (SignatureAlgorithm.PQ, SignatureAlgorithm.DUAL)
            and not pq_supported()
        ):
            raise LocalCertIssuerError(
                "PQ chain unavailable — enable CA_PQ_ENABLED and provision the "
                "ML-DSA-65 Intermediate, then retry."
            )

        async with _issue_lock, defer_local_dns_commit():
            await self._reject_conflicts(domain=domain, ip=ip)
            if ip is not None:
                await self._reject_ip_out_of_range(ip)

            record = LocalDnsRecord(
                domain=domain,
                ip=ip,
                auto_renew=auto_renew,
                extra_sans=extras,
                created_by=actor,
            )

            classical_result, pq_result = await self._activate_issue(
                record, validity, sig_algo, key_algo
            )

            return await self._complete_issue(
                record, validity, sig_algo, key_algo, classical_result, pq_result
            )

    async def _complete_issue(
        self,
        record: LocalDnsRecord,
        validity: int,
        sig_algo,
        key_algo,
        classical_result: dict | None,
        pq_result: dict | None,
    ) -> IssuedLocalCert:
        issued_serial = (
            classical_result.get("serial_number") if classical_result else None
        )
        issued_pq_serial = pq_result.get("serial_number") if pq_result else None
        try:
            primary = self._primary_leg(sig_algo, classical_result, pq_result)
            self._apply_legs_to_record(record, sig_algo, primary, pq_result)
            record.signature_algorithm = sig_algo.value
            record.classical_key_algo = key_algo.value if key_algo else None
            result = self._issued_response(record, primary, pq_result)
            await self._dns.update_record(record)
        except (Exception, asyncio.CancelledError):
            await self._drain_local_dns_rollback(
                record, issued_serial=issued_serial, issued_pq_serial=issued_pq_serial
            )
            raise
        await self._audit_committed_issue(record, result, validity)
        return result

    @staticmethod
    def _issued_response(
        record: LocalDnsRecord, primary: dict, pq_result
    ) -> IssuedLocalCert:
        is_dual = record.signature_algorithm == "dual" and pq_result is not None
        return IssuedLocalCert(
            record_id=record.record_id,
            serial_number=record.cert_serial,
            fingerprint_sha256=primary["fingerprint"],
            expiry_date=record.cert_expiry,
            cert_pem=primary["cert_pem"],
            key_pem=primary["key_pem"],
            common_name=record.domain,
            signature_algorithm=record.signature_algorithm,
            pq_cert_pem=pq_result["certificate"] if is_dual else None,
            pq_key_pem=pq_result["private_key"] if is_dual else None,
            pq_expiry_date=(
                datetime.fromisoformat(pq_result["expiry_date"])
                if is_dual and pq_result.get("expiry_date")
                else None
            ),
        )

    async def _audit_committed_issue(
        self, record: LocalDnsRecord, result: IssuedLocalCert, validity: int
    ) -> None:
        try:
            await audit_logger.log_security_event(
                event_type="local_cert_issued",
                username=record.created_by,
                details={
                    "record_id": record.record_id,
                    "domain": record.domain,
                    "ip": str(record.ip) if record.ip is not None else None,
                    "serial_number": record.cert_serial,
                    "validity_days": validity,
                    "auto_renew": record.auto_renew,
                    "fingerprint_sha256": result.fingerprint_sha256,
                    "signature_algorithm": record.signature_algorithm,
                },
                severity="medium",
            )
        except Exception as exc:
            _logger.warning(
                "Committed issuance audit failed (record=%s, serial=%s): %s",
                record.record_id,
                record.cert_serial,
                type(exc).__name__,
            )

    async def _activate_issue(
        self, record: LocalDnsRecord, validity: int, sig_algo, key_algo
    ) -> tuple[dict | None, dict | None]:
        try:
            await self._dns.add_record(record)
            if record.ip is not None and await self._dns.reload() is not True:
                raise LocalCertIssuerError("Unbound rejected the regenerated config")
            return await self._mint_legs(
                domain=record.domain,
                extras=list(record.extra_sans),
                ip=record.ip,
                validity=validity,
                sig_algo=sig_algo,
                key_algo=key_algo,
                actor=record.created_by,
            )
        except (Exception, asyncio.CancelledError) as exc:
            restored = await self._drain_local_dns_rollback(record)
            if not restored and isinstance(exc, LocalCertIssuerError):
                raise type(exc)(
                    f"{exc}; DNS rollback incomplete (record={record.record_id})"
                ) from exc
            raise

    async def _mint_legs(
        self,
        *,
        domain: str,
        extras: list[str],
        ip: IPv4Address | None,
        validity: int,
        sig_algo,
        key_algo,
        actor: str,
        verb: str = "sign",
    ) -> tuple[dict | None, dict | None]:
        from .algorithms import SignatureAlgorithm  # noqa: PLC0415

        classical_result: dict | None = None
        pq_result: dict | None = None

        try:
            if sig_algo in (SignatureAlgorithm.CLASSICAL, SignatureAlgorithm.DUAL):
                ca_kwargs: dict = {
                    "common_name": domain,
                    "san_domains": extras,
                    "san_ips": [str(ip)] if ip is not None else [],
                    "validity_days": validity,
                    "include_default_sans": False,
                    "certificate_type": "local_server",
                }
                if key_algo is not None:
                    ca_kwargs["classical_key_algo"] = key_algo
                classical_result = await self._ca.generate_server_certificate(
                    **ca_kwargs
                )
                if classical_result.get("success") is not True:
                    errors = classical_result.get("errors") or [
                        classical_result.get("error", "?")
                    ]
                    if classical_result.get("error_kind") == "name_constraints":
                        raise LocalCertValidationError("; ".join(map(str, errors)))
                    raise LocalCertIssuerError(
                        f"CA failed to {verb} local cert: {'; '.join(map(str, errors))}"
                    )

            if sig_algo in (SignatureAlgorithm.PQ, SignatureAlgorithm.DUAL):
                pq_result = await self._ca.issue_pq_leaf_for_domain(
                    common_name=domain,
                    san_domains=extras,
                    san_ips=[str(ip)] if ip is not None else [],
                    validity_days=validity,
                )
                if pq_result.get("success") is not True:
                    errors = pq_result.get("errors") or ["PQ issuance failed"]
                    raise LocalCertIssuerError(
                        f"PQ CA failed to {verb} local cert: {'; '.join(map(str, errors))}"
                    )

            return classical_result, pq_result
        except (Exception, asyncio.CancelledError):
            if classical_result is not None or pq_result is not None:
                await self._drain_cleanup(
                    self._revoke_returned_legs(classical_result, pq_result, actor),
                    context=f"mint:{domain}",
                )
            raise

    async def _revoke_returned_legs(
        self, classical_result: dict | None, pq_result: dict | None, actor: str
    ) -> bool:
        restored = True
        for result, pq in ((classical_result, False), (pq_result, True)):
            if result is None:
                continue
            serial = result.get("serial_number")
            if serial is not None:
                revoked = await self._revoke_local_certificate(serial, actor, pq=pq)
                restored = revoked and restored
            elif result.get("success") is True:
                restored = False
                _logger.error("Mint rollback has no returned serial (pq=%s)", pq)
        return restored

    @staticmethod
    def _primary_leg(sig_algo, classical_result, pq_result) -> dict:
        from .algorithms import SignatureAlgorithm  # noqa: PLC0415

        if sig_algo is SignatureAlgorithm.PQ:
            assert pq_result is not None
            cert_pem = pq_result["certificate"]
            fingerprint = _fingerprint_sha256(cert_pem)
            return {
                "cert_pem": cert_pem,
                "key_pem": pq_result["private_key"],
                "expiry_iso": pq_result["expiry_date"],
                "serial": x509.load_pem_x509_certificate(
                    cert_pem.encode()
                ).serial_number,
                "fingerprint": fingerprint,
            }
        assert classical_result is not None
        cert_pem = classical_result["certificate"]
        return {
            "cert_pem": cert_pem,
            "key_pem": classical_result["private_key"],
            "expiry_iso": classical_result["expiry_date"],
            "serial": int(classical_result["serial_number"]),
            "fingerprint": _fingerprint_sha256(cert_pem),
        }

    @staticmethod
    def _apply_legs_to_record(record, sig_algo, primary: dict, pq_result) -> None:
        from .algorithms import SignatureAlgorithm  # noqa: PLC0415

        record.cert_serial = primary["serial"]
        record.cert_expiry = datetime.fromisoformat(primary["expiry_iso"])
        record.cert_pem = primary["cert_pem"]
        record.last_renewed_at = datetime.now(UTC)
        if sig_algo is SignatureAlgorithm.DUAL and pq_result is not None:
            record.pq_cert_pem = pq_result.get("certificate")
            pq_expiry_iso = pq_result.get("expiry_date")
            record.pq_cert_expiry = (
                datetime.fromisoformat(pq_expiry_iso) if pq_expiry_iso else None
            )

    async def renew(
        self,
        *,
        record_id: str,
        revoke_old: bool,
        actor: str,
        validity_days: int | None = None,
        expected_serial: int | None = None,
    ) -> IssuedLocalCert:
        validity = _clamp_validity(validity_days)

        async with _issue_lock, defer_local_dns_commit():
            record = await self._dns.get_record(record_id)
            if record is None:
                raise LocalCertNotFoundError(
                    f"Local record {record_id!r} not found for renewal"
                )

            record = record.model_copy(deep=True)
            try:
                current_serial = local_record_certificate_serial(record)
            except ValueError as exc:
                raise LocalCertIssuerError(
                    "Stored certificate identity is inconsistent"
                ) from exc
            if expected_serial is not None and expected_serial not in (
                record.cert_serial,
                current_serial,
            ):
                raise LocalCertNotFoundError(
                    "Local record is no longer paired with the requested certificate"
                )
            await self._validate_legacy_reference(record)

            from .algorithms import (  # noqa: PLC0415
                ClassicalKeyAlgo,
                parse_classical_key_algo,
                parse_signature_algorithm,
            )

            sig_algo = parse_signature_algorithm(
                getattr(record, "signature_algorithm", None) or "classical"
            )
            stored_key_algo = getattr(record, "classical_key_algo", None)
            key_algo: ClassicalKeyAlgo | None = (
                parse_classical_key_algo(stored_key_algo) if stored_key_algo else None
            )

            classical_result, pq_result = await self._mint_legs(
                domain=record.domain,
                extras=list(record.extra_sans),
                ip=record.ip,
                validity=validity,
                sig_algo=sig_algo,
                key_algo=key_algo,
                verb="renew",
                actor=actor,
            )
            previous_record = record
            record, result = await self._complete_renewal(
                record, sig_algo, classical_result, pq_result, actor
            )
            result.previous_serial_revocation = await self._revoke_previous(
                previous_record, revoke_old, actor=actor
            )
            await self._audit_committed_renewal(
                record, result, actor, validity, revoke_old
            )
            return result

    async def _validate_legacy_reference(
        self, record: LocalDnsRecord, *, allow_active: bool = False
    ) -> None:
        if record.cert_serial is not None or record.status != "revoked":
            return
        try:
            serial = local_record_certificate_serial(record)
            if serial is None:
                return
            row = await self._ca.get_certificate_by_serial(serial)
            expected_issuer = (
                "pq_intermediate"
                if record.signature_algorithm == "pq"
                else "intermediate"
            )
            if (
                not isinstance(row, dict)
                or row.get("status")
                not in (("active", "revoked") if allow_active else ("revoked",))
                or not isinstance(row.get("common_name"), str)
                or row["common_name"].strip().casefold().rstrip(".") != record.domain
                or row.get("issuer", "intermediate") != expected_issuer
            ):
                raise ValueError(
                    "CA ledger does not confirm the recovered certificate identity"
                )
            issuer_path = (
                self._ca.pq_intermediate_ca_cert
                if record.signature_algorithm == "pq"
                else self._ca.intermediate_ca_cert
            )
            await asyncio.to_thread(
                self._verify_legacy_certificate, record, serial, issuer_path
            )
        except (ValueError, OSError, InvalidSignature, UnsupportedAlgorithm) as exc:
            raise LocalCertIssuerError(
                "CA did not confirm the recovered certificate identity; record retained"
            ) from exc

    @staticmethod
    def _verify_legacy_certificate(
        record: LocalDnsRecord, serial: int, issuer_path: Path
    ) -> None:
        if not record.cert_pem:
            raise ValueError("Recovered certificate is missing")
        leaf = x509.load_pem_x509_certificate(record.cert_pem.encode())
        if leaf.serial_number != serial:
            raise ValueError("Recovered certificate serial changed")
        issuer = x509.load_pem_x509_certificate(issuer_path.read_bytes())
        leaf.verify_directly_issued_by(issuer)

    async def _complete_renewal(
        self,
        previous: LocalDnsRecord,
        sig_algo,
        classical_result: dict | None,
        pq_result: dict | None,
        actor: str,
    ) -> tuple[LocalDnsRecord, IssuedLocalCert]:
        candidate = previous.model_copy(deep=True)
        write_started = False
        try:
            primary = self._primary_leg(sig_algo, classical_result, pq_result)
            self._apply_legs_to_record(candidate, sig_algo, primary, pq_result)
            candidate.status = "active"
            candidate.retain_dns_on_revocation = False
            result = self._issued_response(candidate, primary, pq_result)
            result.previous_serial = local_record_certificate_serial(previous)
            write_started = True
            await self._dns.update_record(candidate)
            if previous.status == "revoked" and await self._dns.reload() is not True:
                raise LocalCertIssuerError(
                    "Unbound rejected reactivation after renewal"
                )
        except (Exception, asyncio.CancelledError):
            await self._drain_cleanup(
                self._rollback_renewal(
                    previous,
                    candidate,
                    classical_result,
                    pq_result,
                    actor,
                    restore_record=write_started,
                ),
                context=f"renew:{previous.record_id}",
            )
            raise
        return candidate, result

    async def _rollback_renewal(
        self,
        previous: LocalDnsRecord,
        attempted: LocalDnsRecord,
        classical_result: dict | None,
        pq_result: dict | None,
        actor: str,
        *,
        restore_record: bool,
    ) -> bool:
        restored = True
        if restore_record:
            try:
                await self._dns.restore_record(previous, attempted)
            except Exception as exc:
                restored = False
                _logger.error(
                    "Renewal record restoration failed (record=%s): %s",
                    previous.record_id,
                    type(exc).__name__,
                )
        if restore_record and previous.status == "revoked" and restored:
            try:
                if await self._dns.reload() is not True:
                    raise LocalCertIssuerError(
                        "Unbound did not confirm restored revoked state"
                    )
            except Exception as exc:
                restored = False
                _logger.error(
                    "Renewal DNS restoration failed (record=%s): %s",
                    previous.record_id,
                    type(exc).__name__,
                )
        revoked = await self._revoke_returned_legs(classical_result, pq_result, actor)
        return revoked and restored

    async def _revoke_previous(
        self, previous: LocalDnsRecord, revoke_old: bool, *, actor: str
    ) -> Literal["not_requested", "confirmed", "pending"]:
        if not revoke_old:
            return "not_requested"
        if (
            local_record_certificate_serial(previous) is None
            and previous.signature_algorithm != "dual"
        ):
            return "not_requested"
        confirmed = await self._drain_cleanup(
            self._withdraw_previous_pair(previous, actor),
            context=f"supersede:{previous.record_id}",
        )
        return "confirmed" if confirmed else "pending"

    async def _withdraw_previous_pair(
        self, previous: LocalDnsRecord, actor: str
    ) -> bool:
        serial = local_record_certificate_serial(previous)
        confirmed = serial is not None
        if serial is not None:
            confirmed = await self._revoke_local_certificate(
                serial,
                actor,
                pq=previous.signature_algorithm == "pq",
                reason="superseded",
            )
        if previous.signature_algorithm != "dual":
            return confirmed
        try:
            if not previous.pq_cert_pem:
                raise ValueError("Previous dual PQ certificate is missing")
            pq_leaf = x509.load_pem_x509_certificate(previous.pq_cert_pem.encode())
        except ValueError as exc:
            _logger.error(
                "Previous dual PQ certificate identity unavailable (record=%s): %s",
                previous.record_id,
                type(exc).__name__,
            )
            return False
        pq_confirmed = await self._revoke_local_certificate(
            pq_leaf.serial_number, actor, pq=True, reason="superseded"
        )
        return pq_confirmed and confirmed

    async def _audit_committed_renewal(
        self,
        record: LocalDnsRecord,
        result: IssuedLocalCert,
        actor: str,
        validity: int,
        revoke_old: bool,
    ) -> None:
        try:
            await audit_logger.log_security_event(
                event_type="local_cert_renewed",
                username=actor,
                details={
                    "record_id": record.record_id,
                    "domain": record.domain,
                    "ip": str(record.ip) if record.ip is not None else None,
                    "serial_number": record.cert_serial,
                    "previous_serial": result.previous_serial,
                    "previous_serial_revocation": result.previous_serial_revocation,
                    "validity_days": validity,
                    "revoke_old": revoke_old,
                    "fingerprint_sha256": result.fingerprint_sha256,
                    "signature_algorithm": record.signature_algorithm,
                },
                severity=(
                    "high"
                    if result.previous_serial_revocation == "pending"
                    else "medium"
                ),
            )
        except Exception as exc:
            _logger.warning(
                "Committed renewal audit failed (record=%s, serial=%s): %s",
                record.record_id,
                record.cert_serial,
                type(exc).__name__,
            )

    async def import_and_sign(
        self,
        *,
        cert_pem: str,
        ip: IPv4Address,
        validity_days: int | None,
        extra_sans: list[str] | None,
        actor: str,
    ) -> ImportedLocalCert:
        validity = _clamp_validity(validity_days)
        extras = list(extra_sans or [])

        normalised_cn, merged_extras = self._import_names(cert_pem, extras)

        async with _issue_lock, defer_local_dns_commit():
            await self._reject_conflicts(domain=normalised_cn, ip=ip)
            await self._reject_ip_out_of_range(ip)

            record = LocalDnsRecord(
                domain=normalised_cn,
                ip=ip,
                auto_renew=False,
                extra_sans=merged_extras,
                created_by=actor,
                imported=True,
            )

            cert_result = await self._activate_import(record, cert_pem, validity)

            return await self._complete_import(
                record, cert_result, validity, len(cert_pem.encode("utf-8"))
            )

    async def _complete_import(
        self,
        record: LocalDnsRecord,
        cert_result: dict[str, Any],
        validity: int,
        source_size: int,
    ) -> ImportedLocalCert:
        issued_serial = cert_result.get("serial_number")
        try:
            record.cert_serial = issued_serial
            record.cert_expiry = datetime.fromisoformat(cert_result["expiry_date"])
            record.cert_pem = cert_result["certificate"]
            record.last_renewed_at = datetime.now(UTC)
            result = ImportedLocalCert(
                record_id=record.record_id,
                serial_number=record.cert_serial,
                fingerprint_sha256=_fingerprint_sha256(record.cert_pem),
                expiry_date=record.cert_expiry,
                cert_pem=record.cert_pem,
                common_name=record.domain,
            )
            await self._dns.update_record(record)
        except (Exception, asyncio.CancelledError):
            await self._drain_local_dns_rollback(record, issued_serial=issued_serial)
            raise
        await self._audit_committed_import(record, result, validity, source_size)
        return result

    async def _audit_committed_import(
        self,
        record: LocalDnsRecord,
        result: ImportedLocalCert,
        validity: int,
        source_size: int,
    ) -> None:
        try:
            await audit_logger.log_security_event(
                event_type="local_cert_imported",
                username=record.created_by,
                details={
                    "record_id": record.record_id,
                    "domain": record.domain,
                    "ip": str(record.ip) if record.ip is not None else None,
                    "serial_number": record.cert_serial,
                    "validity_days": validity,
                    "fingerprint_sha256": result.fingerprint_sha256,
                    "source_size_bytes": source_size,
                    "extra_sans": record.extra_sans,
                },
                severity="medium",
            )
        except Exception as exc:
            _logger.warning(
                "Committed import audit failed (record=%s, serial=%s): %s",
                record.record_id,
                record.cert_serial,
                type(exc).__name__,
            )

    @staticmethod
    def _import_names(cert_pem: str, extras: list[str]) -> tuple[str, list[str]]:
        try:
            cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
        except (ValueError, TypeError) as e:
            raise LocalCertIssuerError(f"Malformed certificate: {e}") from e

        from cryptography.x509.oid import NameOID

        cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        common_name: str | None = cn_attrs[0].value if cn_attrs else None
        san_domains_in_cert: list[str] = []
        try:
            san_ext = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            )
            for entry in san_ext.value:
                if isinstance(entry, x509.DNSName):
                    san_domains_in_cert.append(entry.value)
        except x509.ExtensionNotFound as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )

        if not common_name:
            raise LocalCertIssuerError(
                "Imported certificate has no Common Name; the local-domains "
                "flow requires a CN-bearing cert"
            )

        try:
            normalised_cn = _validate_local_domain(common_name)
        except ValueError as e:
            raise LocalCertIssuerError(
                f"Imported cert subject is not on the local TLD whitelist: {e}"
            ) from e

        for san in san_domains_in_cert:
            if san == common_name:
                continue
            try:
                _validate_extra_san(san)
            except ValueError as e:
                raise LocalCertIssuerError(
                    f"Imported cert SAN {san!r} is not on the local TLD whitelist: {e}"
                ) from e

        merged_extras: list[str] = []
        seen: set[str] = {normalised_cn}
        for src in (san_domains_in_cert, extras):
            for d in src:
                norm = d.strip().lower().strip(".")
                if not norm or norm in seen:
                    continue
                seen.add(norm)
                merged_extras.append(norm)

        for d in merged_extras:
            try:
                _validate_extra_san(d)
            except ValueError as e:
                raise LocalCertIssuerError(
                    f"Extra SAN {d!r} is not on the local TLD whitelist: {e}"
                ) from e
        return normalised_cn, merged_extras

    async def _activate_import(
        self, record: LocalDnsRecord, cert_pem: str, validity: int
    ) -> dict[str, Any]:
        try:
            await self._dns.add_record(record)
            if await self._dns.reload() is not True:
                raise LocalCertIssuerError("Unbound rejected the regenerated config")
            result = await self._ca.sign_self_signed_cert(
                cert_pem=cert_pem,
                validity_days=validity,
                certificate_type="local_imported",
                extra_sans=record.extra_sans,
            )
            if result.get("success") is not True:
                errors = result.get("errors") or [result.get("error", "?")]
                if result.get("error_kind") == "name_constraints":
                    raise LocalCertValidationError("; ".join(map(str, errors)))
                raise LocalCertIssuerError(
                    f"CA rejected imported cert: {'; '.join(map(str, errors))}"
                )
            return result
        except (Exception, asyncio.CancelledError) as exc:
            restored = await self._drain_local_dns_rollback(record)
            if not restored and isinstance(exc, LocalCertIssuerError):
                raise type(exc)(
                    f"{exc}; DNS rollback incomplete (record={record.record_id})"
                ) from exc
            raise

    async def _rollback_local_dns(
        self,
        record: LocalDnsRecord,
        issued_serial: int | None = None,
        issued_pq_serial: int | None = None,
    ) -> bool:
        restored = True
        if issued_serial is not None:
            restored = await self._revoke_local_certificate(
                issued_serial, record.created_by
            )
        if issued_pq_serial is not None:
            pq_revoked = await self._revoke_local_certificate(
                issued_pq_serial, record.created_by, pq=True
            )
            restored = pq_revoked and restored
        operations = (
            ("delete", lambda: self._dns.delete_record(record.record_id)),
            ("regenerate", self._dns.regenerate_unbound_zone_file),
            ("reload", self._dns.reload),
        )
        for step, operation in operations:
            if record.ip is None and step != "delete":
                continue
            try:
                result = await operation()
                if (
                    step == "delete"
                    and await self._dns.get_record(record.record_id) is not None
                ):
                    raise LocalCertIssuerError("Provisional DNS record remains")
                if step == "reload" and result is not True:
                    raise LocalCertIssuerError(
                        "Unbound did not confirm rollback reload"
                    )
            except Exception as exc:
                restored = False
                _logger.error(
                    "Local certificate DNS rollback failed (record=%s, step=%s): %s",
                    record.record_id,
                    step,
                    type(exc).__name__,
                )
        return restored

    async def _revoke_local_certificate(
        self,
        serial: int,
        actor: str,
        *,
        pq: bool = False,
        reason: str = "cessation_of_operation",
    ) -> bool:
        result = await self._withdraw_certificate(serial, actor, pq=pq, reason=reason)
        return result.revocation_confirmed and result.crl_confirmed

    async def _withdraw_certificate(
        self,
        serial: int,
        actor: str,
        *,
        pq: bool = False,
        reason: str = "cessation_of_operation",
    ) -> _CertificateWithdrawal:
        revoked = False
        try:
            result = await self._ca.revoke_certificate(
                serial, reason=reason, actor=actor
            )
            if (
                result.get("success") is not True
                or result.get("enforcement_pending") is not False
            ):
                raise LocalCertIssuerError(
                    "Local certificate revocation was not fully confirmed"
                )
            row = await self._ca.get_certificate_by_serial(serial)
            if not row or row.get("status") != "revoked":
                raise LocalCertIssuerError(
                    "Local certificate revocation ledger is not confirmed"
                )
            revoked = True
        except Exception as exc:
            _logger.error(
                "Local certificate revocation failed (serial=%s): %s",
                serial,
                type(exc).__name__,
            )
        crl_ok = False
        try:
            if pq:
                crl_ok = await self._ca.generate_pq_crl() is True
            else:
                crl = await self._ca.generate_crl("intermediate")
                crl_ok = crl.get("success") is True
            if not crl_ok:
                raise LocalCertIssuerError(
                    "Local certificate revocation CRL was not confirmed"
                )
        except Exception as exc:
            crl_ok = False
            _logger.error(
                "Local certificate CRL publication failed (serial=%s): %s",
                serial,
                type(exc).__name__,
            )
        return _CertificateWithdrawal(revoked, crl_ok)

    async def _drain_local_dns_rollback(
        self,
        record: LocalDnsRecord,
        issued_serial: int | None = None,
        issued_pq_serial: int | None = None,
    ) -> bool:
        return await self._drain_cleanup(
            self._rollback_local_dns(record, issued_serial, issued_pq_serial),
            context=f"record:{record.record_id}",
        )

    @staticmethod
    async def _drain_cleanup(
        operation: Coroutine[Any, Any, bool], *, context: str
    ) -> bool:
        try:
            return await LocalCertIssuer._drain_owned(operation, context=context)
        except Exception as exc:
            _logger.error(
                "Local certificate cleanup failed (%s): %s", context, type(exc).__name__
            )
            return False

    @staticmethod
    async def _drain_owned(
        operation: Coroutine[Any, Any, _OperationT], *, context: str
    ) -> _OperationT:
        try:
            return await drain_owned(operation, context=context)
        except OwnedOperationCancelled as exc:
            raise LocalCertIssuerError(str(exc)) from exc

    async def revoke_and_cleanup(
        self,
        *,
        serial: int,
        also_remove_dns_record: bool,
        reason: str,
        actor: str,
        recovered_pq_serial: int | None = None,
        expected_secondary_serial: int | None = None,
    ) -> dict[str, Any]:
        async with _issue_lock, defer_local_dns_commit():
            record = await self._dns.get_by_serial(serial)
            if record is None:
                raise LocalCertNotFoundError(
                    f"No local DNS record is paired with cert serial {serial}"
                )
            record = record.model_copy(deep=True)
            if recovered_pq_serial is not None:
                await self._recover_custom_pq_reference(record, recovered_pq_serial)
            if record.custom_domain and (
                record.signature_algorithm == "dual" or record.pq_cert_pem is not None
            ):
                await self._recover_custom_dual_reference(record)
            await self._validate_legacy_reference(record)
            if expected_secondary_serial is not None:
                targets = self._cleanup_targets(record)
                if len(targets) != 2 or targets[1] != (expected_secondary_serial, True):
                    raise LocalCertIssuerError(
                        "Custom pair changed; DNS record retained"
                    )
            return await self._drain_owned(
                self._revoke_cleanup_owned(
                    record, also_remove_dns_record, reason, actor
                ),
                context=f"revoke:{record.record_id}",
            )

    async def _recover_custom_pq_reference(
        self, record: LocalDnsRecord, expected_serial: int
    ) -> None:
        try:
            if (
                not record.custom_domain
                or not record.cert_pem
                or record.signature_algorithm == "dual"
                or record.pq_cert_pem is not None
            ):
                raise ValueError("Not a historical single-PQ custom pairing")
            leaf = x509.load_pem_x509_certificate(record.cert_pem.encode())
            historical = int(_fingerprint_sha256(record.cert_pem)[:15], 16)
            if (
                not (
                    record.cert_serial == historical
                    or (
                        record.cert_serial == expected_serial
                        and record.signature_algorithm == "pq"
                    )
                )
                or leaf.serial_number != expected_serial
            ):
                raise ValueError("Historical custom PQ identity changed")
            candidate = record.model_copy(deep=True)
            candidate.cert_serial = None
            candidate.status = "revoked"
            candidate.signature_algorithm = "pq"
            await self._validate_legacy_reference(candidate)
            record.cert_serial = expected_serial
            record.signature_algorithm = "pq"
        except ValueError as exc:
            raise LocalCertIssuerError(
                "Custom PQ identity is inconsistent; DNS record retained"
            ) from exc

    async def _recover_custom_dual_reference(self, record: LocalDnsRecord) -> None:
        try:
            if not record.cert_pem or not record.pq_cert_pem:
                raise ValueError("Custom dual certificates are missing")
            if record.cert_serial is None and record.status != "revoked":
                raise ValueError("Active custom dual primary reference is missing")
            candidate = record.model_copy(deep=True)
            candidate.cert_serial = None
            candidate.status = "revoked"
            candidate.signature_algorithm = "classical"
            primary = local_record_certificate_serial(candidate)
            if primary is None or (
                record.cert_serial is not None and record.cert_serial != primary
            ):
                raise ValueError("Custom dual primary serial is inconsistent")
            await self._validate_legacy_reference(
                candidate, allow_active=record.cert_serial is not None
            )
            candidate.cert_pem = record.pq_cert_pem
            candidate.signature_algorithm = "pq"
            secondary = local_record_certificate_serial(candidate)
            if secondary is None or secondary == primary:
                raise ValueError("Custom dual secondary serial is inconsistent")
            await self._validate_legacy_reference(candidate, allow_active=True)
            record.cert_serial = primary
            record.signature_algorithm = "dual"
        except ValueError as exc:
            raise LocalCertIssuerError(
                "Custom dual identity is inconsistent; DNS record retained"
            ) from exc

    @staticmethod
    def _cleanup_targets(record: LocalDnsRecord) -> list[tuple[int, bool]]:
        try:
            primary = local_record_certificate_serial(record)
            if primary is None:
                raise ValueError("Paired certificate serial is missing")
            targets = [(primary, record.signature_algorithm == "pq")]
            if record.signature_algorithm == "dual":
                if not record.pq_cert_pem:
                    raise ValueError("Paired PQ certificate is missing")
                pq_leaf = x509.load_pem_x509_certificate(record.pq_cert_pem.encode())
                targets.append((pq_leaf.serial_number, True))
            return targets
        except ValueError as exc:
            raise LocalCertIssuerError(
                "Certificate pair identity is inconsistent; DNS record retained"
            ) from exc

    async def _revoke_cleanup_owned(
        self,
        record: LocalDnsRecord,
        remove_dns: bool,
        reason: str,
        actor: str,
    ) -> dict[str, Any]:
        targets = self._cleanup_targets(record)
        outcomes = [
            await self._withdraw_certificate(serial, actor, pq=pq, reason=reason)
            for serial, pq in targets
        ]
        if not all(item.revocation_confirmed for item in outcomes):
            raise LocalCertIssuerError(
                "Revocation failed or enforcement was not confirmed; DNS record retained"
            )
        if not all(item.crl_confirmed for item in outcomes):
            await self._audit_revoke_crl_failure(record, targets[0][0], reason, actor)
            raise LocalCertCRLPublishError(
                "Certificates revoked but issuer CRL publication was not confirmed; DNS record retained"
            )
        removed = await self._finish_revoke_dns(record, remove_dns)
        await self._audit_committed_revoke(
            record, targets[0][0], reason, actor, removed
        )
        return {
            "success": True,
            "serial_number": targets[0][0],
            "domain": record.domain,
            "dns_record_removed": removed,
        }

    async def _finish_revoke_dns(
        self, record: LocalDnsRecord, remove_dns: bool
    ) -> bool:
        revoked = record.model_copy(deep=True)
        revoked.status = "revoked"
        revoked.retain_dns_on_revocation = record.custom_domain and not remove_dns
        if revoked.cert_serial is None:
            revoked.cert_serial = local_record_certificate_serial(record)
        if (
            record.status != "revoked"
            or not remove_dns
            or record.retain_dns_on_revocation
        ):
            await self._dns.update_record(revoked)
        if record.ip is not None and await self._dns.reload() is not True:
            raise LocalCertIssuerError(
                "Certificates revoked; DNS reload was not confirmed"
            )
        if not remove_dns:
            return False
        removed = await self._dns.delete_record(record.record_id)
        if type(removed) is not bool:
            raise LocalCertIssuerError("DNS record deletion was not confirmed")
        if await self._dns.get_record(record.record_id) is not None:
            raise LocalCertIssuerError("DNS record remains after deletion")
        return removed

    async def _audit_revoke_crl_failure(
        self,
        record: LocalDnsRecord,
        serial: int,
        reason: str,
        actor: str,
    ) -> None:
        try:
            await audit_logger.log_security_event(
                event_type="local_cert_revoke_crl_publish_failed",
                username=actor,
                details={
                    "serial_number": serial,
                    "reason": reason,
                    "record_id": record.record_id,
                    "error": "Issuer CRL publication was not confirmed",
                    "remediation": "retry POST /admin/api/certificates/crl/regenerate",
                },
                severity="critical",
            )
        except Exception as exc:
            _logger.error(
                "Local revocation failure audit failed (record=%s): %s",
                record.record_id,
                type(exc).__name__,
            )

    async def _audit_committed_revoke(
        self,
        record: LocalDnsRecord,
        serial: int,
        reason: str,
        actor: str,
        removed: bool,
    ) -> None:
        try:
            await audit_logger.log_security_event(
                event_type="local_cert_revoked",
                username=actor,
                details={
                    "record_id": record.record_id,
                    "domain": record.domain,
                    "ip": str(record.ip) if record.ip is not None else None,
                    "serial_number": serial,
                    "reason": reason,
                    "dns_record_removed": removed,
                },
                severity="high",
            )
            if removed:
                await audit_logger.log_security_event(
                    event_type="local_cert_dns_record_removed",
                    username=actor,
                    details={
                        "record_id": record.record_id,
                        "domain": record.domain,
                        "ip": str(record.ip) if record.ip is not None else None,
                    },
                    severity="low",
                )
        except Exception as exc:
            _logger.warning(
                "Committed local revocation audit failed (record=%s): %s",
                record.record_id,
                type(exc).__name__,
            )

    async def change_dns_address(
        self, record_id: str, previous_ip: IPv4Address | None, ip: IPv4Address
    ) -> LocalDnsRecord:
        async with _issue_lock, defer_local_dns_commit():
            record = await self._dns.get_record(record_id)
            if record is None:
                raise LocalCertNotFoundError("Local DNS record not found")
            if record.ip != previous_ip or (
                record.status == "revoked" and not record.retain_dns_on_revocation
            ):
                raise LocalCertConflictError(
                    "Record changed or revoked. Refresh and retry."
                )
            await self._reject_ip_out_of_range(ip)
            try:
                await self._dns.change_address(record, ip)
            except ValueError as exc:
                raise LocalCertConflictError(str(exc)) from exc
            return record.model_copy(update={"ip": ip})

    async def _reject_conflicts(self, *, domain: str, ip: IPv4Address | None) -> None:
        if await self._dns.get_by_domain(domain) is not None:
            raise LocalCertConflictError(
                f"Domain {domain!r} already has a local record"
            )
        if ip is not None and await self._dns.get_by_ip(ip) is not None:
            raise LocalCertConflictError(
                f"IP {ip!s} is already bound to another local record"
            )

    async def _reject_ip_out_of_range(self, ip: IPv4Address) -> None:
        zone = await is_ip_in_any_zone(ip)
        if zone is None:
            raise LocalCertIPOutOfRangeError(
                f"IP {ip!s} is not inside any configured network zone, "
                "or collides with the router/Setup-AP address"
            )

    async def sync_server_certificate(self, domain: str, csr_pem: str) -> dict:
        domain = _validate_local_domain(domain)
        csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
        cn = csr.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
        try:
            timestamp = csr.attributes.get_attribute_for_oid(
                x509.oid.AttributeOID.CHALLENGE_PASSWORD
            ).value
            issued_at = int(timestamp)
        except (x509.AttributeNotFound, ValueError, TypeError) as exc:
            raise LocalCertNotFoundError("Server enrollment unavailable") from exc
        if (
            abs(int(datetime.now(UTC).timestamp()) - issued_at) > 300
            or len(csr.extensions) != 0
            or len(csr.subject) != 1
            or len(cn) != 1
            or cn[0].value != domain
            or not csr.is_signature_valid
        ):
            raise LocalCertNotFoundError("Server enrollment unavailable")
        async with _issue_lock:
            record = await self._dns.get_by_domain(domain)
            if (
                record is None
                or record.domain != domain
                or record.custom_domain
                or record.imported
                or not record.auto_renew
                or record.signature_algorithm == "dual"
                or record.status == "revoked"
                or not record.cert_pem
            ):
                raise LocalCertNotFoundError("Server enrollment unavailable")
            leaf = x509.load_pem_x509_certificate(record.cert_pem.encode())
            now = datetime.now(UTC)
            if (
                csr.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                != leaf.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                or local_record_certificate_serial(record) != leaf.serial_number
                or not leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc
            ):
                raise LocalCertNotFoundError("Server enrollment unavailable")
            row = await self._ca.get_certificate_by_serial(
                leaf.serial_number, strict=True
            )
            if (
                not row
                or row.get("status") != "active"
                or row.get("common_name") != domain
                or row.get("certificate_type") != "local_server"
            ):
                raise LocalCertNotFoundError("Server enrollment unavailable")
            names: list[x509.GeneralName] = [
                x509.DNSName(name)
                for name in dict.fromkeys([domain, *record.extra_sans])
            ]
            if record.ip is not None:
                names.append(x509.IPAddress(record.ip))
            identity = {
                "dns_names": [n.value for n in names if isinstance(n, x509.DNSName)],
                "ip_addresses": [str(record.ip)] if record.ip else [],
            }
            leaf_cn = leaf.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
            if len(leaf_cn) != 1 or leaf_cn[0].value != domain:
                raise LocalCertNotFoundError("Server enrollment unavailable")
            try:
                current_names = set(
                    leaf.extensions.get_extension_for_class(
                        x509.SubjectAlternativeName
                    ).value
                )
            except x509.ExtensionNotFound:
                current_names = set()
            if current_names != set(names):
                raise LocalCertNotFoundError("Server enrollment unavailable")
            issuer_path = (
                self._ca.pq_intermediate_ca_cert
                if record.signature_algorithm == "pq"
                else self._ca.intermediate_ca_cert
            )
            issuer = x509.load_pem_x509_certificate(
                await asyncio.to_thread(issuer_path.read_bytes)
            )
            try:
                leaf.verify_directly_issued_by(issuer)
            except (InvalidSignature, ValueError) as exc:
                raise LocalCertNotFoundError("Server enrollment unavailable") from exc
            certificate = leaf.public_bytes(
                serialization.Encoding.PEM
            ) + issuer.public_bytes(serialization.Encoding.PEM)
            return {"certificate": certificate.decode("ascii"), **identity}

    async def _resign_same_key(self, record: LocalDnsRecord, *, actor: str) -> None:
        leaf = _resignable_leaf(record)
        if leaf is None:
            raise LocalCertIssuerError(
                f"Record {record.record_id!r} has no classical certificate to re-sign"
            )
        previous_serial = record.cert_serial
        result = await self._ca.resign_local_server_key(
            public_key=leaf.public_key(),
            common_name=record.domain,
            san_domains=list(record.extra_sans),
            san_ips=[str(record.ip)] if record.ip is not None else [],
            validity_days=LOCAL_CERT_DEFAULT_VALIDITY_DAYS,
            previous_serial=previous_serial,
        )
        if not result.get("success"):
            errors = result.get("errors") or [result.get("error", "?")]
            raise LocalCertIssuerError(
                f"CA failed to re-sign local cert: {'; '.join(map(str, errors))}"
            )
        cert_pem = result["certificate"]
        record.cert_serial = int(result["serial_number"])
        record.cert_expiry = datetime.fromisoformat(result["expiry_date"])
        record.cert_pem = cert_pem
        record.last_renewed_at = datetime.now(UTC)
        record.status = "active"
        await self._dns.update_record(record)
        await audit_logger.log_security_event(
            event_type="local_cert_auto_renewed",
            username=actor,
            details={
                "record_id": record.record_id,
                "domain": record.domain,
                "ip": str(record.ip) if record.ip is not None else None,
                "serial_number": record.cert_serial,
                "previous_serial": previous_serial,
                "same_key": True,
                "fingerprint_sha256": _fingerprint_sha256(cert_pem),
            },
            severity="medium",
        )

    async def auto_renew_due(self, *, actor: str = "scheduler") -> dict[str, Any]:
        now = datetime.now(UTC)
        deadline = now + timedelta(days=LOCAL_CERT_RENEW_THRESHOLD_DAYS)

        renewed: list[str] = []
        flagged: list[str] = []
        failed: list[str] = []

        for record in await self._dns.list_records():
            if record.cert_expiry is None or record.status == "revoked":
                continue
            if record.cert_expiry > deadline:
                continue

            async with _issue_lock, defer_local_dns_commit():
                current = await self._dns.get_record(record.record_id)
                if (
                    current is None
                    or current.cert_serial != record.cert_serial
                    or current.status == "revoked"
                ):
                    continue
                record = current
                if record.auto_renew and _resignable_leaf(record) is not None:
                    try:
                        await self._resign_same_key(record, actor=actor)
                        renewed.append(record.domain)
                    except Exception as e:
                        failed.append(record.domain)
                        _logger.error(
                            "Auto-renew failed for %s (record %s): %s",
                            record.domain,
                            record.record_id,
                            e,
                        )
                        await audit_logger.log_security_event(
                            event_type="local_cert_auto_renew_failed",
                            username=actor,
                            details={
                                "record_id": record.record_id,
                                "domain": record.domain,
                                "error": str(e),
                            },
                            severity="high",
                        )
                else:
                    if record.status != "needs_renew":
                        record.status = "needs_renew"
                        await self._dns.update_record(record)
                    flagged.append(record.domain)

        return {
            "renewed": renewed,
            "flagged_needs_renew": flagged,
            "failed": failed,
        }


_local_cert_issuer: LocalCertIssuer | None = None


def get_local_cert_issuer() -> LocalCertIssuer:
    global _local_cert_issuer
    if _local_cert_issuer is None:
        _local_cert_issuer = LocalCertIssuer()
    return _local_cert_issuer


__all__ = [
    "LOCAL_CERT_DEFAULT_VALIDITY_DAYS",
    "LOCAL_CERT_MAX_VALIDITY_DAYS",
    "LOCAL_CERT_RENEW_THRESHOLD_DAYS",
    "ImportedLocalCert",
    "IssuedLocalCert",
    "LocalCertConflictError",
    "LocalCertIPOutOfRangeError",
    "LocalCertIssuer",
    "LocalCertIssuerError",
    "LocalCertNotFoundError",
    "get_local_cert_issuer",
]
