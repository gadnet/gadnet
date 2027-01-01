from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    field_validator,
    model_validator,
)

from ..core.config import _get_system_value
from ..core.database import db
from ..core.database_keys import DatabaseKeys
from ..infrastructure.logging.audit_logger import audit_logger
from ..infrastructure.logging.logger_factory import get_module_logger
from .internal_ca import (
    CertificateLedgerError,
    InternalCAManager,
    _generate_classical_leaf_key,
    get_internal_ca_manager,
)

_logger = get_module_logger(__name__)

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.types import (
        PrivateKeyTypes,
        PublicKeyTypes,
    )

DEVICE_SERVICE_CERT_TYPE = "device_service"
_REGISTRY_PREFIX = "cert:device_service:"
_REGISTRY_GRACE_SECONDS = 30 * 86400
_CSR_MAX_CHARS = 16 * 1024
_MAX_EXTRA_NAMES = 8
_P12_KDF_ROUNDS = 200_000

_ROUTER_IP_KEYS = (
    "ROUTER_IP",
    "SETUP_AP_IP",
    "ISOLATION_GATEWAY",
    "TRUSTED_GATEWAY",
    "IOT_GATEWAY",
    "GUEST_GATEWAY",
    "ADMIN_GATEWAY",
)


def _router_ip_addresses() -> set[str]:
    out: set[str] = set()
    for key in _ROUTER_IP_KEYS:
        raw = str(_get_system_value(key, "") or "").strip()
        try:
            out.add(str(ipaddress.ip_address(raw)))
        except ValueError:
            continue
    return out


def router_owned_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return (
        addr.is_loopback
        or addr.is_unspecified
        or addr.is_multicast
        or str(addr) in _router_ip_addresses()
    )


_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FQDN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_MAC_RE = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$")


class DeviceCertProfile(StrEnum):

    SERVER = "server"
    CLIENT = "client"
    SERVER_CLIENT = "server_client"


class DeviceCertKeyFormat(StrEnum):

    PEM = "pem"
    P12 = "p12"


_PROFILE_EKUS: dict[DeviceCertProfile, list[x509.ObjectIdentifier]] = {
    DeviceCertProfile.SERVER: [ExtendedKeyUsageOID.SERVER_AUTH],
    DeviceCertProfile.CLIENT: [ExtendedKeyUsageOID.CLIENT_AUTH],
    DeviceCertProfile.SERVER_CLIENT: [
        ExtendedKeyUsageOID.SERVER_AUTH,
        ExtendedKeyUsageOID.CLIENT_AUTH,
    ],
}


class DeviceServiceCertError(Exception):
    pass


class DeviceServiceCertValidationError(DeviceServiceCertError):
    pass


class DeviceServiceCertNotFoundError(DeviceServiceCertError):
    pass


class DeviceServiceCertDisabledError(DeviceServiceCertError):
    pass


class DeviceServiceCRLPublishError(DeviceServiceCertError):
    pass


def device_service_certs_enabled() -> bool:
    return bool(_get_system_value("DEVICE_SERVICE_CERTS_ENABLED", True, bool))


def _local_domain() -> str:
    return (
        str(_get_system_value("GADNET_HOSTNAME", "gadnet.lan"))
        .strip()
        .lower()
        .strip(".")
    )


def normalize_label(raw: str) -> str:
    label = re.sub(r"[^a-z0-9-]+", "-", (raw or "").strip().lower())
    label = re.sub(r"-{2,}", "-", label).strip("-")[:63].rstrip("-")
    return label if _LABEL_RE.match(label) else ""


class DeviceServiceCertRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    device_mac: str = Field(..., description="MAC of a device the router knows.")
    profile: DeviceCertProfile = Field(
        DeviceCertProfile.SERVER,
        description="server = serverAuth, client = clientAuth, server_client = both.",
    )
    hostname: str | None = Field(
        None,
        description=(
            "DNS label; the certificate names <label>.<GADNET_HOSTNAME>. "
            "Defaults to the device's name."
        ),
    )
    extra_dns_names: list[str] = Field(
        default_factory=list,
        max_length=_MAX_EXTRA_NAMES,
        description="Additional DNS names (no wildcards), inside the CA's permitted suffixes.",
    )
    include_device_ip: bool = Field(
        True, description="Add the device's current IP address as an IP SAN."
    )
    validity_days: int = Field(47, ge=1, le=100)
    csr_pem: str | None = Field(
        None,
        max_length=_CSR_MAX_CHARS,
        description=(
            "PEM CSR made on the device. Recommended: the private key then never "
            "leaves the device. Its subject and SANs are ignored."
        ),
    )
    key_format: DeviceCertKeyFormat = Field(
        DeviceCertKeyFormat.PEM,
        description="Without a CSR: 'pem' returns the key as PKCS#8 PEM, 'p12' as an encrypted PKCS#12.",
    )
    p12_passphrase: SecretStr | None = Field(
        None, description="Required for key_format=p12; 12-128 characters."
    )

    @field_validator("device_mac")
    @classmethod
    def _mac(cls, v: str) -> str:
        v = v.strip().lower()
        if not _MAC_RE.match(v):
            raise ValueError("Invalid MAC address format")
        return v.replace("-", ":")

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        v = v.strip().lower()
        if not _LABEL_RE.match(v):
            raise ValueError(
                "Hostname must be a single DNS label: a-z, 0-9 and '-', 1-63 characters"
            )
        return v

    @field_validator("extra_dns_names")
    @classmethod
    def _extra(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for raw in v:
            name = raw.strip().lower().rstrip(".")
            if "*" in name:
                raise ValueError("Wildcard names are not issued for a device")
            if not _FQDN_RE.match(name):
                raise ValueError(f"Invalid DNS name: {raw!r}")
            if name not in out:
                out.append(name)
        return out

    @model_validator(mode="after")
    def _key_delivery(self) -> DeviceServiceCertRequest:
        passphrase = (
            self.p12_passphrase.get_secret_value() if self.p12_passphrase else None
        )
        if self.csr_pem:
            if self.key_format is DeviceCertKeyFormat.P12 or passphrase:
                raise ValueError(
                    "With a CSR the router never holds the private key, so it "
                    "cannot build a PKCS#12; omit key_format/p12_passphrase"
                )
        elif self.key_format is DeviceCertKeyFormat.P12:
            if not passphrase or not 12 <= len(passphrase) <= 128:
                raise ValueError("key_format=p12 needs a 12-128 character passphrase")
        elif passphrase:
            raise ValueError("p12_passphrase is only used with key_format=p12")
        return self


@dataclass
class IssuedDeviceServiceCert:

    serial_number: int
    common_name: str
    device_mac: str
    profile: str
    san_dns: list[str]
    san_ips: list[str]
    expiry_date: str
    fingerprint_sha256: str
    cert_pem: str
    ca_chain_pem: str
    key_pem: str | None = None
    p12_b64: str | None = None
    warnings: list[str] = field(default_factory=list)


def _registry_key(serial_number: int) -> str:
    return f"{_REGISTRY_PREFIX}{serial_number}"


class DeviceServiceCertIssuer:

    def __init__(self, ca_manager: InternalCAManager | None = None) -> None:
        self._ca = ca_manager or get_internal_ca_manager()

    async def issue(
        self, req: DeviceServiceCertRequest, *, actor: str
    ) -> IssuedDeviceServiceCert:
        if not device_service_certs_enabled():
            raise DeviceServiceCertDisabledError(
                "Device certificates are disabled (DEVICE_SERVICE_CERTS_ENABLED=false)"
            )

        device = await db.get(DatabaseKeys.device_info_key(req.device_mac))
        if not isinstance(device, dict):
            raise DeviceServiceCertNotFoundError(
                f"No known device with MAC {req.device_mac}"
            )

        fqdn, extras, san_ips, warnings = self._device_certificate_names(req, device)
        san_dns = [fqdn, *extras]
        public_key, private_key, key_origin = await self._device_certificate_key(req)
        result = await self._sign_device_service_leaf(
            req, actor, public_key, key_origin, fqdn, extras, san_ips
        )

        serial = int(result["serial_number"])
        serial_text = str(serial)
        chain_pem: str = result["certificate"]
        chain = x509.load_pem_x509_certificates(chain_pem.encode())
        leaf = chain[0]
        fingerprint = leaf.fingerprint(hashes.SHA256()).hex()
        cert_pem = leaf.public_bytes(serialization.Encoding.PEM).decode()
        ca_chain_pem = (
            "".join(
                c.public_bytes(serialization.Encoding.PEM).decode() for c in chain[1:]
            )
            + await self._read_root_pem()
        )

        await self._store_registry_or_revoke(
            serial=serial,
            record={
                "serial_number": serial_text,
                "common_name": fqdn,
                "device_mac": req.device_mac,
                "profile": req.profile.value,
                "san_dns": san_dns,
                "san_ips": san_ips,
                "expiry_date": result["expiry_date"],
                "issued_by": actor,
                "issued_at": datetime.now(UTC).isoformat(),
                "cert_pem": chain_pem,
            },
            validity_days=req.validity_days,
            actor=actor,
        )

        key_pem, p12_b64 = await self._device_certificate_key_export(
            req, private_key, leaf, ca_chain_pem, fqdn
        )
        await audit_logger.log_security_event(
            event_type="device_service_cert_issued",
            username=actor,
            details={
                "serial_number": serial_text,
                "common_name": fqdn,
                "device_mac": req.device_mac,
                "profile": req.profile.value,
                "san_dns": san_dns,
                "san_ips": san_ips,
                "validity_days": req.validity_days,
                "key_origin": key_origin,
                "key_format": req.key_format.value if private_key else None,
                "fingerprint_sha256": fingerprint,
            },
            severity="medium",
        )

        return IssuedDeviceServiceCert(
            serial_number=serial,
            common_name=fqdn,
            device_mac=req.device_mac,
            profile=req.profile.value,
            san_dns=san_dns,
            san_ips=san_ips,
            expiry_date=result["expiry_date"],
            fingerprint_sha256=fingerprint,
            cert_pem=cert_pem,
            ca_chain_pem=ca_chain_pem,
            key_pem=key_pem,
            p12_b64=p12_b64,
            warnings=warnings,
        )

    def _device_certificate_names(
        self, req: DeviceServiceCertRequest, device: dict[str, Any]
    ) -> tuple[str, list[str], list[str], list[str]]:
        warnings: list[str] = []
        label = req.hostname or normalize_label(
            str(device.get("name") or device.get("hostname") or "")
        )
        if not label or label == "unknown":
            raise DeviceServiceCertValidationError(
                "The device has no usable name; enter a hostname"
            )
        fqdn = f"{label}.{_local_domain()}"
        if len(fqdn) > 64:
            raise DeviceServiceCertValidationError(
                "Hostname plus domain exceeds 64 characters (X.509 CN limit)"
            )
        extras = [n for n in req.extra_dns_names if n != fqdn]
        reserved = self._ca._reserved_hostnames_in([fqdn], extras)
        if reserved:
            raise DeviceServiceCertValidationError(
                "Names reserved by the router: " + ", ".join(sorted(reserved))
            )

        san_ips: list[str] = []
        if req.include_device_ip:
            ip_raw = device.get("ip_address") or device.get("ip")
            try:
                device_ip = str(ipaddress.ip_address(str(ip_raw)))
            except ValueError:
                device_ip = None
                warnings.append(
                    "The device has no current IP address; the certificate names "
                    "it by DNS only"
                )
            if device_ip is not None:
                if router_owned_ip(device_ip):
                    raise DeviceServiceCertValidationError(
                        f"{device_ip} is an address of the router itself; "
                        "untick 'include the device IP'"
                    )
                san_ips.append(device_ip)
        if str(device.get("zone") or "") == "isolation":
            warnings.append(
                "The device is in the isolation zone, which blocks traffic between "
                "devices; move it to a shared zone for mutual TLS to be reachable"
            )
        return fqdn, extras, san_ips, warnings

    @staticmethod
    async def _device_certificate_key(
        req: DeviceServiceCertRequest,
    ) -> tuple[PublicKeyTypes, PrivateKeyTypes | None, str]:
        private_key = None
        if req.csr_pem:
            try:
                csr = x509.load_pem_x509_csr(req.csr_pem.encode("utf-8"))
            except (ValueError, TypeError) as e:
                raise DeviceServiceCertValidationError(f"Malformed CSR: {e}") from e
            if not csr.is_signature_valid:
                raise DeviceServiceCertValidationError(
                    "CSR signature verification failed"
                )
            public_key = csr.public_key()
            key_origin = "csr"
        else:
            private_key = await asyncio.to_thread(_generate_classical_leaf_key, None)
            public_key = private_key.public_key()
            key_origin = "generated"
        return public_key, private_key, key_origin

    async def _sign_device_service_leaf(
        self,
        req: DeviceServiceCertRequest,
        actor: str,
        public_key: PublicKeyTypes,
        key_origin: str,
        fqdn: str,
        extras: list[str],
        san_ips: list[str],
    ) -> dict[str, Any]:
        try:
            result = await self._ca._sign_external_public_key(
                public_key=public_key,
                common_name=fqdn,
                san_domains=extras,
                san_ips=san_ips,
                validity_days=req.validity_days,
                certificate_type=DEVICE_SERVICE_CERT_TYPE,
                extended_key_usages=_PROFILE_EKUS[req.profile],
                eku_critical=False,
                san_critical=False,
                ledger_extra={
                    "device_mac": req.device_mac,
                    "profile": req.profile.value,
                    "key_origin": key_origin,
                    "issued_by": actor,
                },
            )
        except CertificateLedgerError as e:
            raise DeviceServiceCertError(
                f"Certificate ledger could not be written: {e}"
            ) from e
        if not result.get("success"):
            errors = "; ".join(map(str, result.get("errors") or ["?"]))
            if result.get("error_kind") == "name_constraints" or any(
                s in errors for s in ("too weak", "Unsupported public key")
            ):
                raise DeviceServiceCertValidationError(errors)
            raise DeviceServiceCertError(f"CA refused to issue: {errors}")
        return result

    async def _device_certificate_key_export(
        self,
        req: DeviceServiceCertRequest,
        private_key: PrivateKeyTypes | None,
        leaf: x509.Certificate,
        ca_chain_pem: str,
        fqdn: str,
    ) -> tuple[str | None, str | None]:
        key_pem: str | None = None
        p12_b64: str | None = None
        if private_key is not None:
            if req.key_format is DeviceCertKeyFormat.P12:
                assert req.p12_passphrase is not None
                p12_b64 = await self._build_p12(
                    private_key=private_key,
                    leaf=leaf,
                    ca_chain_pem=ca_chain_pem,
                    friendly_name=fqdn,
                    passphrase=req.p12_passphrase.get_secret_value(),
                )
            else:
                key_pem = private_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                ).decode()
        return key_pem, p12_b64

    async def _read_root_pem(self) -> str:
        import asyncio  # noqa: PLC0415
        from pathlib import Path  # noqa: PLC0415

        try:
            return await asyncio.to_thread(Path(self._ca.root_ca_cert).read_text)
        except OSError as e:
            raise DeviceServiceCertError(f"Root CA certificate unreadable: {e}") from e

    @staticmethod
    async def _build_p12(
        *,
        private_key: Any,
        leaf: x509.Certificate,
        ca_chain_pem: str,
        friendly_name: str,
        passphrase: str,
    ) -> str:
        import asyncio  # noqa: PLC0415

        cas = x509.load_pem_x509_certificates(ca_chain_pem.encode())
        encryption = (
            serialization.PrivateFormat.PKCS12.encryption_builder()
            .kdf_rounds(_P12_KDF_ROUNDS)
            .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
            .hmac_hash(hashes.SHA256())
            .build(passphrase.encode("utf-8"))
        )
        blob = await asyncio.to_thread(
            pkcs12.serialize_key_and_certificates,
            friendly_name.encode("utf-8"),
            private_key,
            leaf,
            cas,
            encryption,
        )
        return base64.b64encode(blob).decode("ascii")

    async def _store_registry_or_revoke(
        self,
        *,
        serial: int,
        record: dict[str, Any],
        validity_days: int,
        actor: str,
    ) -> None:
        try:
            await db.set(
                _registry_key(serial),
                json.dumps(record),
                expire=validity_days * 86400 + _REGISTRY_GRACE_SECONDS,
            )
        except Exception as e:
            _logger.error("Device-cert registry write failed for %s: %s", serial, e)
            revoked = False
            try:
                res = await self._ca.revoke_certificate(
                    serial, reason="cessation_of_operation", actor=actor
                )
                revoked = bool(res.get("success"))
                if revoked:
                    await self._ca.generate_all_crls()
            except Exception as revoke_exc:
                _logger.error("Rollback revoke of %s failed: %s", serial, revoke_exc)
            raise DeviceServiceCertError(
                "Certificate registry write failed; the certificate was revoked"
                if revoked
                else "Certificate registry write failed and the certificate could "
                "not be revoked automatically; revoke serial "
                f"{serial} from the Issued tab"
            ) from e

    async def list_certs(
        self, device_mac: str | None = None, *, strict: bool = False
    ) -> list[dict[str, Any]]:
        listing = (
            await self._ca.list_certificates(strict=True)
            if strict
            else await self._ca.list_certificates()
        )
        rows = listing.get("certificates") or {}
        now = datetime.now(UTC)
        mac = device_mac.lower().replace("-", ":") if device_mac else None
        out: list[dict[str, Any]] = []
        for serial, row in rows.items():
            if row.get("certificate_type") != DEVICE_SERVICE_CERT_TYPE:
                continue
            if mac and row.get("device_mac") != mac:
                continue
            status = row.get("status") or "active"
            try:
                if (
                    status == "active"
                    and datetime.fromisoformat(row["expiry_date"]) <= now
                ):
                    status = "expired"
            except (KeyError, ValueError, TypeError):
                pass
            out.append(
                {
                    "serial_number": str(serial),
                    "common_name": row.get("common_name"),
                    "device_mac": row.get("device_mac"),
                    "profile": row.get("profile"),
                    "san_dns": list(
                        dict.fromkeys(
                            [row.get("common_name"), *(row.get("san_domains") or [])]
                        )
                    ),
                    "san_ips": list(row.get("san_ips") or []),
                    "issued_date": row.get("issued_date"),
                    "expiry_date": row.get("expiry_date"),
                    "status": status,
                    "key_origin": row.get("key_origin"),
                    "issued_by": row.get("issued_by"),
                }
            )
        out.sort(key=lambda r: r.get("issued_date") or "", reverse=True)
        return out

    async def get_chain_pem(self, serial_number: int) -> str:
        raw = await db.get(_registry_key(serial_number))
        if raw is None:
            raise DeviceServiceCertNotFoundError("Certificate not found")
        record = json.loads(raw) if isinstance(raw, (str, bytes)) else raw
        chain = record.get("cert_pem") if isinstance(record, dict) else None
        if not chain:
            raise DeviceServiceCertNotFoundError("Certificate not found")
        return str(chain)

    async def revoke(
        self, serial_number: int, *, reason: str, actor: str
    ) -> dict[str, Any]:
        row = await self._ca.get_certificate_by_serial(serial_number)
        if not row or row.get("certificate_type") != DEVICE_SERVICE_CERT_TYPE:
            raise DeviceServiceCertNotFoundError("Device certificate not found")

        result = await self._ca.revoke_certificate(
            serial_number, reason=reason, actor=actor
        )
        if not result.get("success"):
            raise DeviceServiceCertError(result.get("error") or "Revocation failed")

        try:
            await self._ca.generate_all_crls()
        except Exception as e:
            await audit_logger.log_security_event(
                event_type="device_service_cert_revoke_crl_publish_failed",
                username=actor,
                details={"serial_number": str(serial_number), "error": str(e)[:200]},
                severity="critical",
            )
            raise DeviceServiceCRLPublishError(
                "Certificate marked revoked but CRL publish failed; retry CRL "
                "regeneration"
            ) from e

        try:
            await db.delete(_registry_key(serial_number))
        except Exception as e:
            _logger.warning("Registry cleanup for %s failed: %s", serial_number, e)

        await audit_logger.log_security_event(
            event_type="device_service_cert_revoked",
            username=actor,
            details={
                "serial_number": str(serial_number),
                "common_name": row.get("common_name"),
                "device_mac": row.get("device_mac"),
                "reason": reason,
            },
            severity="medium",
        )
        return {
            "serial_number": str(serial_number),
            "reason": reason,
            "revocation_date": result.get("revocation_date"),
        }


def get_device_service_cert_issuer() -> DeviceServiceCertIssuer:
    return DeviceServiceCertIssuer()
