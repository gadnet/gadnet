from __future__ import annotations

from typing import Any

from .constants import mac_from_cert_binding_key


async def newest_mac_per_cert(
    db: Any, *, primary_only: bool = False
) -> dict[str, tuple[str, str]]:
    newest: dict[str, tuple[str, str]] = {}
    if primary_only:
        keys = await db.keys(
            "mac_cert_binding:*", user_context=None, primary_only=True, scan_count=500
        )
    else:
        keys = await db.keys("mac_cert_binding:*", user_context=None)
    for key in keys or []:
        mac = mac_from_cert_binding_key(key)
        if not mac:
            continue
        binding = await db.get(key)
        if not isinstance(binding, dict):
            continue
        serial = str(binding.get("certificate_serial") or "")
        if not serial:
            continue
        created_at = str(binding.get("created_at") or "")
        current = newest.get(serial)
        if current is None or created_at > current[1]:
            newest[serial] = (mac.lower(), created_at)
    return newest


async def macs_per_cert(db: Any) -> dict[str, list[tuple[str, str]]]:
    grouped: dict[str, list[tuple[str, str]]] = {}
    keys = await db.keys("mac_cert_binding:*", user_context=None)
    for key in keys or []:
        mac = mac_from_cert_binding_key(key)
        if not mac:
            continue
        binding = await db.get(key)
        if not isinstance(binding, dict):
            continue
        serial = str(binding.get("certificate_serial") or "")
        if not serial:
            continue
        grouped.setdefault(serial, []).append(
            (mac.lower(), str(binding.get("created_at") or ""))
        )
    for macs in grouped.values():
        macs.sort(key=lambda item: item[1], reverse=True)
    return grouped


__all__ = ["macs_per_cert", "newest_mac_per_cert"]
