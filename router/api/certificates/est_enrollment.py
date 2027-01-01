from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtensionOID, NameOID
from pydantic import BaseModel, Field

from ..core.config import ESTConfig, _get_system_value, resolve_effective_est_config
from ..core.database import db
from ..core.database_keys import DatabaseKeys
from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.logger_factory import get_module_logger
from ..network.utilities import get_mac_from_ip
from .algorithms import SignatureAlgorithm, pq_supported, pq_supported_reason
from .device_service import router_owned_ip
from .est_crypto import (
    build_csrattrs_b64,
    decode_pkcs10_b64,
    encode_pkcs7_certs_only_b64,
    verify_tls_channel_binding_if_present,
)
from .internal_ca import InternalCAManager, _is_dns_hostname, get_internal_ca_manager
from .ssl_manager import HYBRID_PQC_GROUPS
from .tls_groups import negotiated_group
from .utils import CertificateValidator

_logger = get_module_logger(__name__)

EST_CERT_TYPE = "est_device"
EST_PQ_CERT_TYPE = "est_device_pq"
_TOKEN_KEY_PREFIX = "est:token:"
_TOKEN_CONSUMED_PREFIX = "est:token_consumed:"
_CERT_KEY_PREFIX = "est:cert:"
_TOKEN_INDEX_KEY = "est:token_index"
_CERT_INDEX_KEY = "est:cert_index"
_MAC_RE = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$")
_FQDN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)

ESTProfile = Literal["client", "server", "server_client"]
ESTSignatureAlg = Literal["classical", "pq"]

_PROFILE_EKUS: dict[ESTProfile, list[x509.ObjectIdentifier]] = {
    "client": [x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH],
    "server": [x509.oid.ExtendedKeyUsageOID.SERVER_AUTH],
    "server_client": [
        x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
        x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
    ],
}

_LABEL_TO_POLICY: dict[str, tuple[ESTProfile | None, ESTSignatureAlg | None]] = {
    "client": ("client", "classical"),
    "server": ("server", "classical"),
    "mtls": ("server_client", "classical"),
    "pq": (None, "pq"),
}

_enroll_semaphore = asyncio.Semaphore(4)
_index_lock = asyncio.Lock()


class ESTError(Exception):
    pass


class ESTAuthError(ESTError):
    pass


class ESTForbiddenError(ESTError):
    pass


class ESTValidationError(ESTError):
    pass


class ESTNotFoundError(ESTError):
    pass


class ESTUnavailableError(ESTError):
    pass


class ESTTokenRecord(BaseModel):

    token_id: str
    token_hash: str
    device_mac: str | None = None
    device_name: str = ""
    common_name: str
    profile: ESTProfile = "client"
    signature_algorithm: ESTSignatureAlg = "classical"
    san_domains: list[str] = Field(default_factory=list)
    san_ips: list[str] = Field(default_factory=list)
    validity_days: int = 47
    bind_source_mac: bool = True
    created_by: str
    created_at: str
    expires_at: str


class ESTCertRecord(BaseModel):

    serial_number: str
    common_name: str
    device_mac: str | None = None
    device_name: str = ""
    profile: ESTProfile = "client"
    signature_algorithm: ESTSignatureAlg = "classical"
    san_domains: list[str] = Field(default_factory=list)
    san_ips: list[str] = Field(default_factory=list)
    issued_at: str
    expires_at: str
    renewed_from: str | None = None
    superseded_by: str | None = None
    negotiated_tls_group: str | None = None
    tls_version: str | None = None
    hybrid_pqc: bool = False
    revoked: bool = False
    revoked_at: str | None = None
    revoked_by: str | None = None
    revocation_reason: str | None = None


def _normalize_mac(raw: str | None) -> str | None:
    if not raw or not str(raw).strip():
        return None
    val = str(raw).strip().lower()
    if not _MAC_RE.match(val):
        raise ESTValidationError("Invalid MAC address format")
    return val.replace("-", ":")


def _sha256_hex(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _parse_json_record(raw: Any, model_cls: type[BaseModel]) -> Any | None:
    if raw is None:
        return None
    try:
        if isinstance(raw, dict):
            return model_cls.model_validate(raw)
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8")
        if isinstance(raw, str):
            return model_cls.model_validate_json(raw)
    except Exception:
        return None
    return None


async def _index_add(index_key: str, item_id: str) -> None:
    async with _index_lock:
        raw = await db.get(index_key)
        items: list[str] = []
        if isinstance(raw, list):
            items = [str(x) for x in raw]
        elif isinstance(raw, (str, bytes)):
            try:
                loaded = json.loads(raw)
                if isinstance(loaded, list):
                    items = [str(x) for x in loaded]
            except ValueError:
                items = []
        if item_id not in items:
            items.append(item_id)
            await db.set(index_key, json.dumps(items))


async def _index_list(index_key: str, prefix: str) -> list[str]:
    ids: list[str] = []
    raw = await db.get(index_key)
    if isinstance(raw, list):
        ids = [str(x) for x in raw]
    elif isinstance(raw, (str, bytes)):
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, list):
                ids = [str(x) for x in loaded]
        except ValueError:
            ids = []
    try:
        keys = await db.keys(f"{prefix}*")
        for key in keys:
            item = key[len(prefix) :]
            if item and item not in ids:
                ids.append(item)
    except Exception:
        pass
    return ids


async def _index_remove(index_key: str, item_id: str) -> None:
    async with _index_lock:
        raw = await db.get(index_key)
        items: list[str] = []
        if isinstance(raw, list):
            items = [str(x) for x in raw]
        elif isinstance(raw, (str, bytes)):
            try:
                loaded = json.loads(raw)
                if isinstance(loaded, list):
                    items = [str(x) for x in loaded]
            except ValueError:
                return
        if item_id in items:
            items = [x for x in items if x != item_id]
            await db.set(index_key, json.dumps(items))


def _validate_san_inputs(
    *,
    ca: InternalCAManager,
    common_name: str,
    profile: ESTProfile,
    san_domains: list[str],
    san_ips: list[str],
) -> tuple[list[str], list[str]]:
    if (
        not common_name
        or len(common_name) > 64
        or "/" in common_name
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in common_name)
    ):
        raise ESTValidationError(
            "Common Name must be 1 to 64 printable characters without '/' or control bytes"
        )

    clean_domains: list[str] = []
    for raw in san_domains:
        name = str(raw).strip().lower().rstrip(".")
        if not name:
            continue
        if "*" in name:
            raise ESTValidationError("Wildcard SANs are not allowed for EST devices")
        if not _FQDN_RE.match(name) and not _is_dns_hostname(name):
            raise ESTValidationError(f"Invalid DNS SAN: {raw!r}")
        if name not in clean_domains:
            clean_domains.append(name)

    clean_ips: list[str] = []
    for raw_ip in san_ips:
        ip_str = str(raw_ip).strip()
        if not ip_str:
            continue
        try:
            normalized_ip = str(ipaddress.ip_address(ip_str))
        except ValueError as exc:
            raise ESTValidationError(f"Invalid IP SAN: {raw_ip!r}") from exc
        if router_owned_ip(normalized_ip):
            raise ESTValidationError(
                f"{normalized_ip} is reserved by the router and cannot be in an EST SAN"
            )
        if normalized_ip not in clean_ips:
            clean_ips.append(normalized_ip)

    reserved = ca._reserved_hostnames_in([common_name], clean_domains)
    if reserved:
        raise ESTValidationError(
            "Names reserved by the router are not allowed: "
            + ", ".join(sorted(reserved))
        )

    if profile in ("server", "server_client"):
        if not clean_domains and not clean_ips and not _is_dns_hostname(common_name):
            raise ESTValidationError(
                "Server EST profile requires a DNS Common Name or at least one SAN"
            )
        if _is_dns_hostname(common_name) and common_name.lower() not in clean_domains:
            clean_domains = [common_name.lower(), *clean_domains]

    if ca.intermediate_ca_cert.exists() and (clean_domains or clean_ips):
        try:
            intermediate = x509.load_pem_x509_certificate(
                ca.intermediate_ca_cert.read_bytes()
            )
            san_list: list[x509.GeneralName] = [
                x509.DNSName(d) for d in clean_domains
            ] + [x509.IPAddress(ipaddress.ip_address(ip)) for ip in clean_ips]
            violations = ca._name_constraint_violations(intermediate, san_list)
            if violations:
                raise ESTValidationError("; ".join(violations))
        except ESTValidationError:
            raise
        except Exception:
            pass

    return clean_domains, clean_ips


def _extract_tls_facts(ssl_object: Any) -> tuple[str | None, str | None, bool]:
    if ssl_object is None:
        return None, None, False
    group = negotiated_group(ssl_object)
    ver_fn = getattr(ssl_object, "version", None)
    tls_version = ver_fn() if callable(ver_fn) else None
    return group, tls_version, bool(group and group in HYBRID_PQC_GROUPS)


def _validate_label(
    label: str | None,
    *,
    est_cfg: ESTConfig,
    token_profile: ESTProfile | None = None,
    token_sig: ESTSignatureAlg | None = None,
) -> tuple[ESTProfile | None, ESTSignatureAlg | None]:
    if label is None:
        return token_profile, token_sig
    norm = label.strip().lower()
    if norm not in _LABEL_TO_POLICY:
        raise ESTNotFoundError(f"Unknown EST profile label: {label!r}")
    expected_profile, expected_sig = _LABEL_TO_POLICY[norm]
    if expected_sig == "pq":
        if not est_cfg.EST_PQ_ISSUANCE_ENABLED:
            raise ESTForbiddenError("Post-quantum EST issuance is disabled")
        if not pq_supported():
            reason = pq_supported_reason() or "unavailable"
            raise ESTUnavailableError(f"Post-quantum CA unavailable ({reason})")
    if token_profile is not None and expected_profile is not None:
        if token_profile != expected_profile:
            raise ESTForbiddenError("Token profile does not match EST endpoint label")
    if token_sig is not None and expected_sig is not None:
        if token_sig != expected_sig:
            raise ESTForbiddenError(
                "Token signature algorithm does not match EST endpoint label"
            )
    return expected_profile or token_profile, expected_sig or token_sig


async def create_enrollment_token(
    *,
    common_name: str,
    created_by: str,
    device_mac: str | None = None,
    device_name: str = "",
    profile: ESTProfile = "client",
    signature_algorithm: ESTSignatureAlg = "classical",
    san_domains: list[str] | None = None,
    san_ips: list[str] | None = None,
    validity_days: int | None = None,
    ttl_seconds: int | None = None,
    bind_source_mac: bool | None = None,
    ca_manager: InternalCAManager | None = None,
) -> tuple[ESTTokenRecord, str]:
    est_cfg, _ = resolve_effective_est_config()
    ca = ca_manager or get_internal_ca_manager()

    mac = _normalize_mac(device_mac)
    bind_mac = (
        est_cfg.EST_BIND_SOURCE_MAC
        if bind_source_mac is None
        else bool(bind_source_mac)
    )
    if bind_mac and not mac:
        raise ESTValidationError(
            "A valid device MAC address is required when source MAC binding is enabled"
        )

    if signature_algorithm == "pq":
        if not est_cfg.EST_PQ_ISSUANCE_ENABLED:
            raise ESTValidationError(
                "Enable EST Post-Quantum CA issuance before creating ML-DSA-65 tokens"
            )
        if not pq_supported():
            reason = pq_supported_reason() or "unavailable"
            raise ESTUnavailableError(f"Post-quantum CA unavailable ({reason})")

    clean_cn = str(common_name or "").strip()
    clean_domains, clean_ips = _validate_san_inputs(
        ca=ca,
        common_name=clean_cn,
        profile=profile,
        san_domains=list(san_domains or []),
        san_ips=list(san_ips or []),
    )

    effective_validity = max(
        1, min(int(validity_days or est_cfg.EST_CERT_VALIDITY_DAYS), 100)
    )
    effective_ttl = max(
        60, min(int(ttl_seconds or est_cfg.EST_TOKEN_TTL_SECONDS), 86400)
    )

    if mac and not device_name:
        device_info = await db.get(DatabaseKeys.device_info_key(mac))
        if isinstance(device_info, dict):
            device_name = str(
                device_info.get("name") or device_info.get("hostname") or ""
            )

    now = datetime.now(UTC)
    token_id = f"est-{secrets.token_hex(6)}"
    secret = secrets.token_urlsafe(32)
    record = ESTTokenRecord(
        token_id=token_id,
        token_hash=_sha256_hex(secret),
        device_mac=mac,
        device_name=device_name,
        common_name=clean_cn,
        profile=profile,
        signature_algorithm=signature_algorithm,
        san_domains=clean_domains,
        san_ips=clean_ips,
        validity_days=effective_validity,
        bind_source_mac=bind_mac,
        created_by=created_by,
        created_at=now.isoformat(),
        expires_at=(now + timedelta(seconds=effective_ttl)).isoformat(),
    )

    await db.set(
        f"{_TOKEN_KEY_PREFIX}{token_id}",
        record.model_dump_json(),
        expire=effective_ttl,
    )
    await _index_add(_TOKEN_INDEX_KEY, token_id)

    await audit_logger.log_security_event(
        event_type="est_token_created",
        username=created_by,
        details={
            "token_id": token_id,
            "common_name": clean_cn,
            "device_mac": mac,
            "profile": profile,
            "signature_algorithm": signature_algorithm,
            "ttl_seconds": effective_ttl,
            "validity_days": effective_validity,
        },
        severity="medium",
    )
    return record, secret


async def list_active_tokens() -> list[ESTTokenRecord]:
    now = datetime.now(UTC)
    ids = await _index_list(_TOKEN_INDEX_KEY, _TOKEN_KEY_PREFIX)
    out: list[ESTTokenRecord] = []
    for token_id in ids:
        raw = await db.get(f"{_TOKEN_KEY_PREFIX}{token_id}")
        rec = _parse_json_record(raw, ESTTokenRecord)
        if rec is None:
            await _index_remove(_TOKEN_INDEX_KEY, token_id)
            continue
        try:
            exp = datetime.fromisoformat(rec.expires_at)
        except ValueError:
            continue
        if exp <= now:
            await db.delete(f"{_TOKEN_KEY_PREFIX}{token_id}")
            await _index_remove(_TOKEN_INDEX_KEY, token_id)
            continue
        if await db.get(f"{_TOKEN_CONSUMED_PREFIX}{token_id}"):
            continue
        out.append(rec)
    out.sort(key=lambda r: r.created_at, reverse=True)
    return out


async def revoke_enrollment_token(token_id: str, *, actor: str) -> bool:
    raw = await db.get(f"{_TOKEN_KEY_PREFIX}{token_id}")
    rec = _parse_json_record(raw, ESTTokenRecord)
    if rec is None:
        raise ESTNotFoundError("EST enrollment token not found")
    await db.delete(f"{_TOKEN_KEY_PREFIX}{token_id}")
    await _index_remove(_TOKEN_INDEX_KEY, token_id)
    await audit_logger.log_security_event(
        event_type="est_token_revoked",
        username=actor,
        details={
            "token_id": token_id,
            "common_name": rec.common_name,
            "device_mac": rec.device_mac,
        },
        severity="medium",
    )
    return True


async def revoke_tokens_for_device(device_mac: str, *, actor: str) -> int:
    norm = _normalize_mac(device_mac)
    if not norm:
        return 0
    tokens = await list_active_tokens()
    count = 0
    for rec in tokens:
        if rec.device_mac == norm:
            await db.delete(f"{_TOKEN_KEY_PREFIX}{rec.token_id}")
            await _index_remove(_TOKEN_INDEX_KEY, rec.token_id)
            count += 1
    if count:
        await audit_logger.log_security_event(
            event_type="est_device_tokens_voided",
            username=actor,
            details={"device_mac": norm, "voided_count": count},
            severity="medium",
        )
    return count


async def get_ca_certs(
    *, label: str | None = None, ca_manager: InternalCAManager | None = None
) -> bytes:
    est_cfg, _ = resolve_effective_est_config()
    _, sig_alg = _validate_label(label, est_cfg=est_cfg)
    ca = ca_manager or get_internal_ca_manager()
    if sig_alg == "pq":
        if not await ca._pq_intermediate_exists() or not ca.pq_root_ca_cert.exists():
            raise ESTUnavailableError("Post-quantum CA chain is not provisioned")
        certs = [
            x509.load_pem_x509_certificate(ca.pq_intermediate_ca_cert.read_bytes()),
            x509.load_pem_x509_certificate(ca.pq_root_ca_cert.read_bytes()),
        ]
        return await asyncio.to_thread(encode_pkcs7_certs_only_b64, certs)

    res = await ca.ensure_ca_infrastructure()
    if not res.get("success"):
        raise ESTUnavailableError("Internal CA infrastructure unavailable")
    certs = [
        x509.load_pem_x509_certificate(ca.intermediate_ca_cert.read_bytes()),
        x509.load_pem_x509_certificate(ca.root_ca_cert.read_bytes()),
    ]
    return await asyncio.to_thread(encode_pkcs7_certs_only_b64, certs)


async def get_csr_attrs(*, label: str | None = None) -> bytes:
    est_cfg, _ = resolve_effective_est_config()
    _, sig_alg = _validate_label(label, est_cfg=est_cfg)
    return build_csrattrs_b64(pq=(sig_alg == "pq"))


def _parse_basic_auth(auth_header: str | None) -> tuple[str, str]:
    if not auth_header:
        raise ESTAuthError("Basic authentication required")
    scheme, _, encoded = auth_header.strip().partition(" ")
    if scheme.lower() != "basic" or not encoded:
        raise ESTAuthError("Basic authentication required")
    try:
        decoded = base64.b64decode(encoded.strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
        raise ESTAuthError("Invalid Basic authorization header") from exc
    token_id, sep, secret = decoded.partition(":")
    if not sep or not token_id or not secret:
        raise ESTAuthError("Invalid Basic credentials")
    return token_id.strip(), secret


async def _enforce_device_not_blocked_or_isolated(device_mac: str | None) -> None:
    if not device_mac:
        return
    blocked = await db.get(f"{DatabaseKeys.DEVICE_BLOCK_PREFIX}{device_mac}")
    if blocked:
        raise ESTForbiddenError("Device is blocked")
    info = await db.get(DatabaseKeys.device_info_key(device_mac))
    if isinstance(info, dict):
        zone = str(info.get("zone") or "").strip().lower()
        if zone == "isolation" or info.get("is_blocked") is True:
            raise ESTForbiddenError("Device is isolated or blocked")


def _extract_csr_sans(
    csr: x509.CertificateSigningRequest,
) -> tuple[list[str], list[str]]:
    domains: list[str] = []
    ips: list[str] = []
    try:
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        for d in san.get_values_for_type(x509.DNSName):
            domains.append(d.lower().rstrip("."))
        for ip in san.get_values_for_type(x509.IPAddress):
            ips.append(str(ip))
    except x509.ExtensionNotFound:
        pass
    return domains, ips


def _enforce_csr_san_subset(
    csr: x509.CertificateSigningRequest,
    allowed_domains: list[str],
    allowed_ips: list[str],
) -> None:
    req_domains, req_ips = _extract_csr_sans(csr)
    allowed_d_set = {d.lower().rstrip(".") for d in allowed_domains}
    allowed_i_set = set(allowed_ips)
    if any(d not in allowed_d_set for d in req_domains):
        raise ESTValidationError("CSR requests a DNS SAN outside authorized policy")
    if any(ip not in allowed_i_set for ip in req_ips):
        raise ESTValidationError("CSR requests an IP SAN outside authorized policy")


async def _sign_est_leaf(
    *,
    ca: InternalCAManager,
    csr: x509.CertificateSigningRequest,
    common_name: str,
    profile: ESTProfile,
    signature_algorithm: ESTSignatureAlg,
    san_domains: list[str],
    san_ips: list[str],
    validity_days: int,
    device_mac: str | None,
    renewed_from: str | None = None,
) -> dict[str, Any]:
    ledger_extra: dict[str, Any] = {"est_profile": profile}
    if device_mac:
        ledger_extra["device_mac"] = device_mac
    if renewed_from:
        ledger_extra["renewed_from"] = renewed_from

    if signature_algorithm == "pq":
        _enforce_csr_san_subset(csr, san_domains, san_ips)
        csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        result = await ca.sign_csr(
            csr_pem,
            validity_days=validity_days,
            certificate_type=EST_PQ_CERT_TYPE,
            signature_algorithm=SignatureAlgorithm.PQ,
            override_common_name=common_name,
            client_only=False,
            ledger_extra=ledger_extra,
        )
        if not result.get("success"):
            raise ESTValidationError(
                "; ".join(map(str, result.get("errors") or ["PQ CSR signing failed"]))
            )
        return result

    cn_in_san = profile != "client" and _is_dns_hostname(common_name)
    domains_arg = [
        d for d in san_domains if not (cn_in_san and d == common_name.lower())
    ]
    result = await ca._sign_external_public_key(
        public_key=csr.public_key(),
        common_name=common_name,
        san_domains=domains_arg,
        san_ips=san_ips,
        validity_days=validity_days,
        certificate_type=EST_CERT_TYPE,
        extended_key_usages=_PROFILE_EKUS[profile],
        eku_critical=False,
        san_critical=False,
        cn_in_san=cn_in_san,
        ledger_extra=ledger_extra,
    )
    if not result.get("success"):
        raise ESTValidationError(
            "; ".join(map(str, result.get("errors") or ["CSR rejected by CA policy"]))
        )
    return result


async def simple_enroll(
    raw_csr_b64: bytes,
    *,
    auth_header: str | None,
    client_ip: str | None,
    ssl_object: Any = None,
    label: str | None = None,
    ca_manager: InternalCAManager | None = None,
) -> bytes:
    est_cfg, _ = resolve_effective_est_config()
    ca = ca_manager or get_internal_ca_manager()

    token_id, secret = _parse_basic_auth(auth_header)
    raw = await db.get(f"{_TOKEN_KEY_PREFIX}{token_id}")
    rec = _parse_json_record(raw, ESTTokenRecord)
    if rec is None:
        raise ESTAuthError("Invalid or expired enrollment token")

    if not hmac.compare_digest(_sha256_hex(secret), rec.token_hash):
        raise ESTAuthError("Invalid enrollment credentials")

    try:
        if datetime.fromisoformat(rec.expires_at) <= datetime.now(UTC):
            await db.delete(f"{_TOKEN_KEY_PREFIX}{token_id}")
            raise ESTAuthError("Enrollment token expired")
    except ValueError as exc:
        raise ESTAuthError("Invalid token state") from exc

    _validate_label(
        label,
        est_cfg=est_cfg,
        token_profile=rec.profile,
        token_sig=rec.signature_algorithm,
    )
    await _enforce_device_not_blocked_or_isolated(rec.device_mac)

    if rec.bind_source_mac and rec.device_mac:
        resolved_mac = await get_mac_from_ip(client_ip or "")
        if not resolved_mac or resolved_mac.lower().replace("-", ":") != rec.device_mac:
            raise ESTForbiddenError("Client source MAC does not match enrollment token")

    try:
        csr = await asyncio.to_thread(
            decode_pkcs10_b64, raw_csr_b64, max_bytes=est_cfg.EST_MAX_CSR_BYTES
        )
        verify_tls_channel_binding_if_present(csr, ssl_object)
    except ValueError as exc:
        raise ESTValidationError(str(exc)) from exc

    if rec.signature_algorithm == "classical":
        weak_errs = ca._validate_subscriber_key_strength(csr.public_key())
        if weak_errs:
            raise ESTValidationError("; ".join(weak_errs))

    req_domains, _ = _extract_csr_sans(csr)
    cn_attrs = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    csr_cn = [str(a.value) for a in cn_attrs]
    if ca._reserved_hostnames_in(csr_cn, req_domains):
        raise ESTValidationError("CSR names a reserved router hostname")
    _enforce_csr_san_subset(csr, rec.san_domains, rec.san_ips)

    consumed = await db.set_nx(
        f"{_TOKEN_CONSUMED_PREFIX}{token_id}",
        "1",
        expire=max(est_cfg.EST_TOKEN_TTL_SECONDS, 600),
    )
    if not consumed:
        raise ESTAuthError("Enrollment token already used")
    await db.delete(f"{_TOKEN_KEY_PREFIX}{token_id}")
    await _index_remove(_TOKEN_INDEX_KEY, token_id)

    async with _enroll_semaphore:
        signed = await _sign_est_leaf(
            ca=ca,
            csr=csr,
            common_name=rec.common_name,
            profile=rec.profile,
            signature_algorithm=rec.signature_algorithm,
            san_domains=rec.san_domains,
            san_ips=rec.san_ips,
            validity_days=rec.validity_days,
            device_mac=rec.device_mac,
        )

    chain = x509.load_pem_x509_certificates(signed["certificate"].encode("utf-8"))
    leaf = chain[0]
    serial_str = str(signed["serial_number"])
    tls_group, tls_version, hybrid_pqc = _extract_tls_facts(ssl_object)

    cert_rec = ESTCertRecord(
        serial_number=serial_str,
        common_name=rec.common_name,
        device_mac=rec.device_mac,
        device_name=rec.device_name,
        profile=rec.profile,
        signature_algorithm=rec.signature_algorithm,
        san_domains=rec.san_domains,
        san_ips=rec.san_ips,
        issued_at=leaf.not_valid_before_utc.isoformat(),
        expires_at=leaf.not_valid_after_utc.isoformat(),
        negotiated_tls_group=tls_group,
        tls_version=tls_version,
        hybrid_pqc=hybrid_pqc,
    )
    await db.set(
        f"{_CERT_KEY_PREFIX}{serial_str}",
        cert_rec.model_dump_json(),
        expire=rec.validity_days * 86400 + 30 * 86400,
    )
    await _index_add(_CERT_INDEX_KEY, serial_str)

    await audit_logger.log_security_event(
        event_type="est_enroll_succeeded",
        username=rec.created_by,
        details={
            "token_id": token_id,
            "serial_number": serial_str,
            "common_name": rec.common_name,
            "device_mac": rec.device_mac,
            "profile": rec.profile,
            "signature_algorithm": rec.signature_algorithm,
            "tls_group": tls_group,
            "tls_version": tls_version,
            "hybrid_pqc": hybrid_pqc,
        },
        severity="medium",
    )
    return await asyncio.to_thread(encode_pkcs7_certs_only_b64, [leaf])


async def _verify_est_peer_certificate(
    *,
    peer_cert: x509.Certificate,
    old_record: ESTCertRecord,
    ca: InternalCAManager,
) -> None:
    now = datetime.now(UTC)
    if peer_cert.not_valid_before_utc > now or peer_cert.not_valid_after_utc < now:
        raise ESTAuthError(
            "Presented client certificate is outside its validity window"
        )
    if CertificateValidator.is_ca_certificate(peer_cert):
        raise ESTForbiddenError("CA certificates cannot re-enroll")
    if not CertificateValidator.validate_key_usage(peer_cert):
        raise ESTForbiddenError("Certificate KeyUsage invalid for client mTLS")
    try:
        eku = peer_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        if x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
            raise ESTForbiddenError(
                "Certificate lacks clientAuth EKU required for mTLS re-enrollment"
            )
    except x509.ExtensionNotFound:
        pass

    if old_record.signature_algorithm == "pq":
        if not await ca._pq_intermediate_exists() or not ca.pq_root_ca_cert.exists():
            raise ESTUnavailableError("Post-quantum CA unavailable")
        intermediate = x509.load_pem_x509_certificate(
            ca.pq_intermediate_ca_cert.read_bytes()
        )
        root = x509.load_pem_x509_certificate(ca.pq_root_ca_cert.read_bytes())
        try:
            await asyncio.to_thread(peer_cert.verify_directly_issued_by, intermediate)
            await asyncio.to_thread(intermediate.verify_directly_issued_by, root)
        except (InvalidSignature, ValueError) as exc:
            raise ESTAuthError(
                "PQ client certificate chain verification failed"
            ) from exc
    else:
        if not ca.intermediate_ca_cert.exists() or not ca.root_ca_cert.exists():
            raise ESTUnavailableError("Internal CA unavailable")
        intermediate = x509.load_pem_x509_certificate(
            ca.intermediate_ca_cert.read_bytes()
        )
        root = x509.load_pem_x509_certificate(ca.root_ca_cert.read_bytes())
        try:
            await asyncio.to_thread(peer_cert.verify_directly_issued_by, intermediate)
            await asyncio.to_thread(intermediate.verify_directly_issued_by, root)
        except (InvalidSignature, ValueError) as exc:
            raise ESTAuthError("Client certificate chain verification failed") from exc

    from . import certificate_manager

    if certificate_manager is not None:
        ok = await certificate_manager._revocation_checker.check_certificate_revocation(
            peer_cert, issuer=intermediate
        )
        if not ok:
            raise ESTAuthError("Presented client certificate has been revoked")
    else:
        row = await ca.get_certificate_by_serial(peer_cert.serial_number)
        if not row or str(row.get("status", "")).lower() == "revoked":
            raise ESTAuthError("Presented client certificate has been revoked")


async def simple_reenroll(
    raw_csr_b64: bytes,
    *,
    peer_cert_pem: str | None,
    client_ip: str | None,
    ssl_object: Any = None,
    label: str | None = None,
    ca_manager: InternalCAManager | None = None,
) -> bytes:
    est_cfg, _ = resolve_effective_est_config()
    if not est_cfg.EST_REENROLL_ENABLED:
        raise ESTForbiddenError("EST mTLS re-enrollment is disabled")
    if not peer_cert_pem:
        raise ESTAuthError("Client TLS certificate required for simplereenroll")

    try:
        peer_cert = x509.load_pem_x509_certificate(peer_cert_pem.encode("utf-8"))
    except Exception as exc:
        raise ESTAuthError("Unparsable client TLS certificate") from exc

    old_serial = str(peer_cert.serial_number)
    raw_old = await db.get(f"{_CERT_KEY_PREFIX}{old_serial}")
    old_rec = _parse_json_record(raw_old, ESTCertRecord)
    if old_rec is None or old_rec.revoked:
        raise ESTForbiddenError(
            "Only active EST-issued certificates can re-enroll via EST"
        )
    if old_rec.superseded_by:
        raise ESTForbiddenError(
            "This EST certificate has already been renewed and superseded"
        )

    _validate_label(
        label,
        est_cfg=est_cfg,
        token_profile=old_rec.profile,
        token_sig=old_rec.signature_algorithm,
    )

    ca = ca_manager or get_internal_ca_manager()
    await _verify_est_peer_certificate(peer_cert=peer_cert, old_record=old_rec, ca=ca)
    await _enforce_device_not_blocked_or_isolated(old_rec.device_mac)
    if est_cfg.EST_BIND_SOURCE_MAC and old_rec.device_mac:
        resolved_mac = await get_mac_from_ip(client_ip or "")
        if (
            not resolved_mac
            or resolved_mac.lower().replace("-", ":") != old_rec.device_mac
        ):
            raise ESTForbiddenError(
                "Client source MAC does not match certificate binding"
            )

    try:
        csr = await asyncio.to_thread(
            decode_pkcs10_b64, raw_csr_b64, max_bytes=est_cfg.EST_MAX_CSR_BYTES
        )
        verify_tls_channel_binding_if_present(csr, ssl_object)
    except ValueError as exc:
        raise ESTValidationError(str(exc)) from exc

    if old_rec.signature_algorithm == "classical":
        weak_errs = ca._validate_subscriber_key_strength(csr.public_key())
        if weak_errs:
            raise ESTValidationError("; ".join(weak_errs))

    cn_attrs = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if len(cn_attrs) > 1 or any(str(a.value) != old_rec.common_name for a in cn_attrs):
        raise ESTForbiddenError("Re-enrollment CSR cannot change Common Name")
    _enforce_csr_san_subset(csr, old_rec.san_domains, old_rec.san_ips)

    async with _enroll_semaphore:
        signed = await _sign_est_leaf(
            ca=ca,
            csr=csr,
            common_name=old_rec.common_name,
            profile=old_rec.profile,
            signature_algorithm=old_rec.signature_algorithm,
            san_domains=old_rec.san_domains,
            san_ips=old_rec.san_ips,
            validity_days=est_cfg.EST_CERT_VALIDITY_DAYS,
            device_mac=old_rec.device_mac,
            renewed_from=old_serial,
        )

    chain = x509.load_pem_x509_certificates(signed["certificate"].encode("utf-8"))
    new_leaf = chain[0]
    new_serial = str(signed["serial_number"])
    tls_group, tls_version, hybrid_pqc = _extract_tls_facts(ssl_object)

    new_rec = ESTCertRecord(
        serial_number=new_serial,
        common_name=old_rec.common_name,
        device_mac=old_rec.device_mac,
        device_name=old_rec.device_name,
        profile=old_rec.profile,
        signature_algorithm=old_rec.signature_algorithm,
        san_domains=old_rec.san_domains,
        san_ips=old_rec.san_ips,
        issued_at=new_leaf.not_valid_before_utc.isoformat(),
        expires_at=new_leaf.not_valid_after_utc.isoformat(),
        renewed_from=old_serial,
        negotiated_tls_group=tls_group,
        tls_version=tls_version,
        hybrid_pqc=hybrid_pqc,
    )
    await db.set(
        f"{_CERT_KEY_PREFIX}{new_serial}",
        new_rec.model_dump_json(),
        expire=est_cfg.EST_CERT_VALIDITY_DAYS * 86400 + 30 * 86400,
    )
    await _index_add(_CERT_INDEX_KEY, new_serial)

    old_rec.superseded_by = new_serial
    old_rec.revoked = True
    old_rec.revoked_at = datetime.now(UTC).isoformat()
    old_rec.revoked_by = "system-est"
    old_rec.revocation_reason = "superseded"
    await db.set(f"{_CERT_KEY_PREFIX}{old_serial}", old_rec.model_dump_json())
    try:
        sup_res = await ca.revoke_certificate(
            int(old_serial), reason="superseded", actor="system-est"
        )
        if sup_res.get("success"):
            await ca.generate_all_crls()
    except Exception as exc:
        _logger.warning(
            "EST supersede revocation warning for %s -> %s: %s",
            old_serial,
            new_serial,
            exc,
        )

    await audit_logger.log_security_event(
        event_type="est_reenroll_succeeded",
        username="system-est",
        details={
            "serial_number": new_serial,
            "renewed_from": old_serial,
            "common_name": old_rec.common_name,
            "device_mac": old_rec.device_mac,
            "profile": old_rec.profile,
            "signature_algorithm": old_rec.signature_algorithm,
            "tls_group": tls_group,
            "tls_version": tls_version,
            "hybrid_pqc": hybrid_pqc,
            "client_ip": client_ip,
        },
        severity="medium",
    )
    return await asyncio.to_thread(encode_pkcs7_certs_only_b64, [new_leaf])


async def list_est_certificates() -> list[ESTCertRecord]:
    serials = await _index_list(_CERT_INDEX_KEY, _CERT_KEY_PREFIX)
    out: list[ESTCertRecord] = []
    for serial in serials:
        raw = await db.get(f"{_CERT_KEY_PREFIX}{serial}")
        rec = _parse_json_record(raw, ESTCertRecord)
        if rec is None:
            await _index_remove(_CERT_INDEX_KEY, serial)
            continue
        out.append(rec)
    out.sort(key=lambda r: r.issued_at, reverse=True)
    return out


async def _collect_renewal_family(
    start_serial: str, *, include_ancestors: bool
) -> list[ESTCertRecord]:
    records = await list_est_certificates()
    by_serial = {r.serial_number: r for r in records}
    children: dict[str, list[str]] = {}
    for rec in records:
        if rec.renewed_from:
            children.setdefault(rec.renewed_from, []).append(rec.serial_number)
    visited: list[str] = []
    seen: set[str] = set()
    stack = [start_serial]
    while stack:
        current = stack.pop()
        if current in seen or current not in by_serial:
            continue
        seen.add(current)
        visited.append(current)
        stack.extend(children.get(current, ()))
        if include_ancestors:
            parent = by_serial[current].renewed_from
            if parent:
                stack.append(parent)
    return [by_serial[s] for s in visited]


async def revoke_est_certificate(
    serial: str,
    *,
    reason: str = "cessation_of_operation",
    actor: str,
    ca_manager: InternalCAManager | None = None,
) -> ESTCertRecord:
    raw = await db.get(f"{_CERT_KEY_PREFIX}{serial}")
    rec = _parse_json_record(raw, ESTCertRecord)
    if rec is None:
        raise ESTNotFoundError("EST certificate not found")

    ca = ca_manager or get_internal_ca_manager()
    family = await _collect_renewal_family(
        serial, include_ancestors=(reason == "key_compromise")
    )
    if not family:
        family = [rec]

    now = datetime.now(UTC).isoformat()
    revoked_serials: list[str] = []
    primary_failed: str | None = None
    for member in family:
        if member.revoked:
            continue
        res = await ca.revoke_certificate(
            int(member.serial_number), reason=reason, actor=actor
        )
        if not res.get("success"):
            if member.serial_number == serial:
                primary_failed = res.get("error") or "Certificate revocation failed"
                break
            _logger.warning(
                "EST cascade revocation failed for %s: %s",
                member.serial_number,
                res.get("error"),
            )
            continue
        member.revoked = True
        member.revoked_at = now
        member.revoked_by = actor
        member.revocation_reason = reason
        await db.set(
            f"{_CERT_KEY_PREFIX}{member.serial_number}", member.model_dump_json()
        )
        revoked_serials.append(member.serial_number)
        if member.serial_number == serial:
            rec = member

    if primary_failed is not None:
        raise ESTError(primary_failed)

    if revoked_serials:
        try:
            await ca.generate_all_crls()
        except Exception as exc:
            _logger.warning(
                "EST CRL publish warning after revoking %s: %s", revoked_serials, exc
            )
        await audit_logger.log_security_event(
            event_type="est_cert_revoked",
            username=actor,
            details={
                "serial_number": serial,
                "cascaded_serials": [s for s in revoked_serials if s != serial],
                "common_name": rec.common_name,
                "device_mac": rec.device_mac,
                "reason": reason,
            },
            severity="medium",
        )
    return rec


async def count_active_certs_for_device(mac_address: str) -> int:
    norm = _normalize_mac(mac_address)
    if not norm:
        return 0
    return sum(
        1
        for rec in await list_est_certificates()
        if not rec.revoked and rec.device_mac == norm
    )


async def revoke_certs_for_device(
    mac_address: str,
    *,
    actor: str,
    reason: str = "cessation_of_operation",
    ca_manager: InternalCAManager | None = None,
) -> list[str]:
    norm = _normalize_mac(mac_address)
    if not norm:
        return []
    revoked: list[str] = []
    for rec in await list_est_certificates():
        if rec.revoked or rec.device_mac != norm:
            continue
        try:
            await revoke_est_certificate(
                rec.serial_number,
                reason=reason,
                actor=actor,
                ca_manager=ca_manager,
            )
            revoked.append(rec.serial_number)
        except ESTError as exc:
            _logger.warning(
                "Could not revoke EST cert %s for device %s: %s",
                rec.serial_number,
                norm,
                exc,
            )
    return revoked


__all__ = [
    "ESTAuthError",
    "ESTCertRecord",
    "ESTError",
    "ESTForbiddenError",
    "ESTNotFoundError",
    "ESTProfile",
    "ESTSignatureAlg",
    "ESTTokenRecord",
    "ESTUnavailableError",
    "ESTValidationError",
    "create_enrollment_token",
    "get_ca_certs",
    "get_csr_attrs",
    "list_active_tokens",
    "list_est_certificates",
    "revoke_enrollment_token",
    "revoke_est_certificate",
    "revoke_tokens_for_device",
    "simple_enroll",
    "simple_reenroll",
]
