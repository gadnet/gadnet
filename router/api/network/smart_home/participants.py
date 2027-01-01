from __future__ import annotations

from typing import Any

PARTICIPANT_FLAGS: tuple[str, ...] = (
    "cast_receiver",
    "cast_discoverer",
    "printer_target",
    "printer_consumer",
)

EXCLUDED_ZONES: frozenset[str] = frozenset({"isolation"})


def is_mdns_participant(device: Any) -> bool:
    if not getattr(device, "is_active", True):
        return False
    if getattr(device, "zone_id", None) in EXCLUDED_ZONES:
        return False
    return any(getattr(device, flag, False) for flag in PARTICIPANT_FLAGS)


def has_mac(device: Any) -> bool:
    return bool(getattr(device, "device_mac", None))


__all__ = [
    "EXCLUDED_ZONES",
    "PARTICIPANT_FLAGS",
    "has_mac",
    "is_mdns_participant",
]
