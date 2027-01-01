from __future__ import annotations

import os
import uuid
from pathlib import Path
from typing import TYPE_CHECKING

from api.project_paths import PROJECT_ROOT

from ...core.config import IS_DEVELOPMENT, IS_WINDOWS
from ...infrastructure.logging.logger_factory import get_module_logger

if TYPE_CHECKING:
    from ..zones.models import DeviceZoneAssignment

_logger = get_module_logger(__name__)

_DEFAULT_URF = "V1.4,CP1,PQ4-5,RS300-600,SRGB24,W8,DM3,IS1,MT1-3-4-5-6-8-10-11-12-13"
_DEFAULT_PDL = "image/urf,image/pwg-raster,application/pdf,image/jpeg"
_DEFAULT_SIDES = "one-sided,two-sided-long-edge,two-sided-short-edge"

TXT_STRING_MAX_OCTETS = 255
INSTANCE_NAME_MAX_OCTETS = 63


def fit_utf8(text: str, max_octets: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_octets:
        return text
    return raw[:max_octets].decode("utf-8", "ignore")


def _printer_uuid_path() -> Path:
    if IS_WINDOWS or IS_DEVELOPMENT:
        repo_root = PROJECT_ROOT
        return Path(repo_root) / "config" / "printing" / "printer-uuid"
    return Path("/etc/gadnet/printing/printer-uuid")


def _load_or_create_uuid() -> str:
    from ...core.config import get_config

    if not get_config().network.AIRPRINT_UUID_STABLE:
        return str(uuid.uuid4())

    path = _printer_uuid_path()
    try:
        if path.exists():
            text = path.read_text(encoding="utf-8").strip()
            if text:
                return text
    except OSError:
        pass
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        new_uuid = str(uuid.uuid4())
        path.write_text(new_uuid + "\n", encoding="utf-8")
        return new_uuid
    except OSError as exc:
        _logger.warning(f"printer-uuid persist failed (using transient): {exc!r}")
        return str(uuid.uuid4())


def build_airprint_txt_records(
    *,
    target: DeviceZoneAssignment,
    ipp_port: int,
    probe_overrides: dict[str, str] | None = None,
) -> list[str]:
    overrides = probe_overrides or {}

    real_ty = overrides.get("ty") or getattr(target, "device_name", None)
    ty = (
        f"GADNET-Printer ({real_ty})"
        if real_ty and real_ty != "GADNET-Printer"
        else "GADNET-Printer"
    )

    color = overrides.get("Color", "T")
    sides = overrides.get("Sides", _DEFAULT_SIDES)
    duplex = overrides.get("Duplex", "F")
    urf = overrides.get("URF", _DEFAULT_URF)
    pdl = overrides.get("pdl", _DEFAULT_PDL)

    printer_uuid = _load_or_create_uuid()

    records = [
        "txtvers=1",
        "qtotal=1",
        "rp=ipp/print",
        f"ty={ty}",
        "priority=50",
        "product=(GADNET)",
        f"pdl={pdl}",
        f"URF={urf}",
        f"Color={color}",
        f"Sides={sides}",
        f"Duplex={duplex}",
        "Copies=T",
        "Collate=T",
        f"UUID={printer_uuid}",
        f"port={ipp_port}",
        "TLS=1.2",
        "kind=document,photo",
    ]

    from ...core.config import get_config

    note = str(get_config().network.AIRPRINT_NOTE).strip()
    if note:
        records.insert(4, f"note={note}")

    return [fit_utf8(record, TXT_STRING_MAX_OCTETS) for record in records]


__all__ = ["build_airprint_txt_records"]
