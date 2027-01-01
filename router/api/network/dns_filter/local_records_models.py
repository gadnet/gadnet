#!/usr/bin/env python3

import uuid
from datetime import UTC, datetime
from ipaddress import IPv4Address
from typing import Literal

from pydantic import BaseModel, Field, ValidationInfo, field_validator

from .models import _DOMAIN_PATTERN

RESERVED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "admin.gadnet",
        "setup.gadnet",
        "pki.gadnet",
        "gadnet",
        "gadnet.local",
    }
)

ROUTER_RESERVED_LABELS: frozenset[str] = frozenset(
    {"admin", "admin-pq", "setup", "pki", "www", "wpad", "onboarding"}
)


def router_reserved_hostnames() -> frozenset[str]:
    from ...core.config import (  # noqa: PLC0415
        _get_system_value,
        _resolve_pki_fqdn,
        legacy_router_hostname,
        router_hostname,
    )

    hostname = router_hostname().strip().lower()
    domains = {
        "gadnet",
        hostname,
        hostname.split(".", 1)[0],
        legacy_router_hostname(),
    }
    names: set[str] = set(RESERVED_HOSTNAMES)
    for domain in filter(None, (d.strip(".") for d in domains)):
        for base in (domain, f"{domain}.local"):
            names.add(base)
            names.update(f"{label}.{base}" for label in ROUTER_RESERVED_LABELS)
    names.add(str(_get_system_value("CA_PQ_SERVER_HOSTNAME", "admin-pq.gadnet")))
    names.add(_resolve_pki_fqdn())
    return frozenset(n.strip().lower().strip(".") for n in names if n and n.strip())


def is_reserved_router_hostname(name: str) -> bool:
    normalised = (name or "").strip().lower().strip(".")
    if not normalised:
        return False
    reserved = router_reserved_hostnames()
    if normalised in reserved:
        return True
    from ...wp_agent.plugin_host import plugin_host_suffix  # noqa: PLC0415

    plugin_domain = plugin_host_suffix()
    if plugin_domain and f".{normalised}".endswith(f".{plugin_domain}"):
        return True
    if normalised.startswith("*."):
        parent = normalised[2:]
        return any(r == parent or r.endswith("." + parent) for r in reserved)
    return False


ALLOWED_LOCAL_TLDS: frozenset[str] = frozenset(
    {"lan", "internal", "home.arpa", "gadnet"}
)
GADNET_NAMESPACE_SUFFIX = ".gadnet.local"


def _validate_local_domain(domain: str) -> str:
    if not domain or not domain.strip():
        raise ValueError("Domain cannot be empty")

    normalised = domain.strip().lower().strip(".")

    if len(normalised) > 253:
        raise ValueError("Domain name too long (max 253 characters)")

    if not _DOMAIN_PATTERN.match(normalised):
        raise ValueError(f"Invalid domain name format: {normalised}")

    if "." not in normalised:
        raise ValueError(f"Single-label domain not allowed: {normalised}")

    if is_reserved_router_hostname(normalised):
        raise ValueError(
            f"Domain {normalised!r} is reserved by the router and cannot be reused"
        )

    if normalised.endswith(GADNET_NAMESPACE_SUFFIX):
        return normalised

    last_label = normalised.rsplit(".", 1)[-1]
    last_two = ".".join(normalised.rsplit(".", 2)[-2:])

    if last_label in ALLOWED_LOCAL_TLDS or last_two in ALLOWED_LOCAL_TLDS:
        return normalised

    raise ValueError(
        f"Domain {normalised!r} is not allowed (top-level label "
        f"{last_label!r}). Use one of: nas.lan, nas.internal, nas.home.arpa, "
        f"nas.gadnet, or sub.gadnet.local."
    )


def _validate_custom_domain(domain: str) -> str:
    if not domain or not domain.strip():
        raise ValueError("Domain cannot be empty")
    normalised = domain.strip().lower().strip(".")
    if len(normalised) > 253:
        raise ValueError("Domain name too long (max 253 characters)")
    if not _DOMAIN_PATTERN.match(normalised):
        raise ValueError(f"Invalid domain name format: {normalised}")
    if "." not in normalised:
        raise ValueError(f"Single-label domain not allowed: {normalised}")
    if is_reserved_router_hostname(normalised):
        raise ValueError(
            f"Domain {normalised!r} is reserved by the router and cannot be reused"
        )
    return normalised


def _validate_extra_san(domain: str) -> str:
    return _validate_local_domain(domain)


class LocalDnsRecord(BaseModel):

    record_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    custom_domain: bool = False
    domain: str
    ip: IPv4Address | None = None
    cert_serial: int | None = None
    cert_expiry: datetime | None = None
    cert_pem: str | None = None
    pq_cert_pem: str | None = None
    pq_cert_expiry: datetime | None = None
    signature_algorithm: Literal["classical", "pq", "dual"] = "classical"
    classical_key_algo: str | None = None
    auto_renew: bool = True
    extra_sans: list[str] = Field(default_factory=list, max_length=10)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_renewed_at: datetime | None = None
    created_by: str
    status: Literal["active", "revoked", "needs_renew"] = "active"
    retain_dns_on_revocation: bool = Field(
        default=False, exclude_if=lambda value: value is False
    )
    imported: bool = False

    @field_validator("domain")
    @classmethod
    def _validate_domain(cls, v: str, info: ValidationInfo) -> str:
        if info.data.get("custom_domain"):
            return _validate_custom_domain(v)
        return _validate_local_domain(v)

    @field_validator("extra_sans")
    @classmethod
    def _validate_extra_sans(cls, v: list[str]) -> list[str]:
        return [_validate_extra_san(d) for d in v]


def local_record_certificate_serial(record: LocalDnsRecord) -> int | None:
    recovering = (
        record.cert_serial is None
        and record.status == "revoked"
        and bool(record.cert_pem)
    )
    if not recovering and (
        record.signature_algorithm != "pq" or record.cert_serial is None
    ):
        return record.cert_serial
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID

    if not record.cert_pem:
        raise ValueError("A paired PQ record must contain its certificate")
    leaf = x509.load_pem_x509_certificate(record.cert_pem.encode())
    serial = leaf.serial_number
    if recovering:
        names = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if (
            len(names) != 1
            or not isinstance(names[0].value, str)
            or names[0].value.strip().casefold().rstrip(".") != record.domain
        ):
            raise ValueError("Recovered certificate name does not match its DNS record")
        return serial
    historical_id = int(leaf.fingerprint(hashes.SHA256()).hex()[:15], 16)
    if record.cert_serial not in (serial, historical_id):
        raise ValueError("PQ record serial does not match its certificate")
    return serial


__all__ = [
    "ALLOWED_LOCAL_TLDS",
    "GADNET_NAMESPACE_SUFFIX",
    "LocalDnsRecord",
    "RESERVED_HOSTNAMES",
    "ROUTER_RESERVED_LABELS",
    "is_reserved_router_hostname",
    "local_record_certificate_serial",
    "router_reserved_hostnames",
    "_validate_custom_domain",
    "_validate_local_domain",
]
