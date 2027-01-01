from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal

PrintMode = Literal["disabled", "privacy", "audit"]
PrintJobState = Literal[
    "received",
    "persisted",
    "forwarding",
    "completed",
    "failed",
    "cancelled",
    "expired",
]

PRINTER_SERVICE_TYPES: tuple[str, ...] = (
    "_ipp._tcp",
    "_ipps._tcp",
    "_pdl-datastream._tcp",
    "_printer._tcp",
)


@dataclass(slots=True)
class PrinterCapability:

    mac: str
    zone_id: str
    is_target: bool = False
    is_consumer: bool = False
    current_ip: str | None = None
    device_name: str | None = None


@dataclass(slots=True)
class PrintJob:

    job_id: str
    owner_mac: str
    owner_user_label: str | None
    printer_mac: str
    mime: str
    bytes: int
    doc_name_hash: str
    state: PrintJobState = "received"
    page_count: int | None = None
    encrypted_path: str | None = None
    aes_key_id: str | None = None
    failure_reason: str | None = None
    upstream_status: int | None = None
    latency_ms: int | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    ttl_expires_at: datetime | None = None
    upstream_ipp_status: int | None = None

    def to_redis_dict(self) -> dict[str, str]:
        out: dict[str, str] = {
            "job_id": self.job_id,
            "owner_mac": self.owner_mac,
            "printer_mac": self.printer_mac,
            "mime": self.mime,
            "bytes": str(self.bytes),
            "doc_name_hash": self.doc_name_hash,
            "state": self.state,
            "created_at": self.created_at.isoformat(),
        }
        if self.owner_user_label is not None:
            out["owner_user_label"] = self.owner_user_label
        if self.page_count is not None:
            out["page_count"] = str(self.page_count)
        if self.encrypted_path is not None:
            out["encrypted_path"] = self.encrypted_path
        if self.aes_key_id is not None:
            out["aes_key_id"] = self.aes_key_id
        if self.failure_reason is not None:
            out["failure_reason"] = self.failure_reason
        if self.upstream_status is not None:
            out["upstream_status"] = str(self.upstream_status)
        if self.upstream_ipp_status is not None:
            out["upstream_ipp_status"] = str(self.upstream_ipp_status)
        if self.latency_ms is not None:
            out["latency_ms"] = str(self.latency_ms)
        if self.ttl_expires_at is not None:
            out["ttl_expires_at"] = self.ttl_expires_at.isoformat()
        return out


__all__ = [
    "PRINTER_SERVICE_TYPES",
    "PrintJob",
    "PrintJobState",
    "PrintMode",
    "PrinterCapability",
]
