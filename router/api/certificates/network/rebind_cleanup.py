from __future__ import annotations

from typing import Any

from api.auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock
from api.core.db_utils.constants import mac_cert_binding_key, mac_from_cert_binding_key
from api.infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

_IP_BINDING_PREFIX = "ip_cert_binding:"
_MAC_BINDING_PREFIX = "mac_cert_binding:"
_CID_PREFIX = "mac_cert_binding:cid:"
_RESERVATION_PREFIX = "dhcp_reservation:"


def _db():
    from api.core.database import db

    return db


def _as_str(key: Any) -> str:
    return key.decode() if isinstance(key, bytes) else str(key)


async def _keep_ips(serial: str, current_ip: str | None) -> set[str]:
    from .ip_binding import cert_ip_binding_manager

    keep = {current_ip} if current_ip else set()
    reserved = await cert_ip_binding_manager.get_reserved_static_ip(serial, strict=True)
    if reserved:
        keep.add(reserved)
    binding = await cert_ip_binding_manager.get_binding(
        serial, identifier_type="cert", strict=True
    )
    if binding and binding.ip_address:
        keep.add(binding.ip_address)
    return keep


async def _purge_stale_ip_bindings(serial: str, current_ip: str | None) -> list[str]:
    async with security_lock(IPS_MUTATION_LOCK_KEY):
        keep = await _keep_ips(serial, current_ip)
        return await _purge_ip_bindings(serial, keep)


async def _purge_ip_bindings(serial: str, keep: set[str]) -> list[str]:
    db = _db()
    removed: list[str] = []
    for key in await db.keys(f"{_IP_BINDING_PREFIX}*") or []:
        key = _as_str(key)
        ip = key[len(_IP_BINDING_PREFIX) :]
        if ip in keep:
            continue
        row = await db.get(key)
        if isinstance(row, dict) and str(row.get("certificate_serial")) == serial:
            if await db.delete_matching_durable(key, row) is True:
                removed.append(ip)
            else:
                _logger.warning("REBIND-CLEANUP: IP binding retirement unconfirmed")
    return removed


async def _purge_old_macs(serial: str, current_mac: str) -> list[str]:
    db = _db()
    current = current_mac.lower()
    old_macs: set[str] = set()
    for key in await db.keys(f"{_MAC_BINDING_PREFIX}*") or []:
        key = _as_str(key)
        row = await db.get(key)
        if not isinstance(row, dict) or str(row.get("certificate_serial")) != serial:
            continue
        mac = mac_from_cert_binding_key(key)
        if mac is None and key.startswith(_CID_PREFIX):
            cid = key[len(_CID_PREFIX) :].lower()
            if cid.endswith(current):
                continue
            await db.delete(key)
            continue
        if not mac or mac.lower() == current:
            continue
        old_macs.add(mac.lower())
        await db.delete(key)
        if key != mac_cert_binding_key(mac):
            await db.delete(mac_cert_binding_key(mac))
    return sorted(old_macs)


async def _purge_reservations(old_macs: list[str]) -> list[str]:
    db = _db()
    removed: list[str] = []
    for mac in old_macs:
        key = f"{_RESERVATION_PREFIX}{mac}"
        if await db.get(key):
            await db.delete(key)
            removed.append(mac)
    return removed


async def _purge_mac_rules(
    old_macs: list[str], *, preserved_macs: set[str] | None = None
) -> list[str]:
    if not old_macs:
        return []
    from api.network.firewall import firewall_manager

    db = _db()
    wanted = {m.lower() for m in old_macs}
    removed: list[str] = []
    for key in await db.keys("firewall_rule:*") or []:
        key = _as_str(key)
        row = await db.get(key)
        if not isinstance(row, dict):
            continue
        if str(row.get("source_mac") or "").lower() not in wanted:
            continue
        rule_id = key.split(":", 1)[1]
        if (
            str(row.get("source_mac") or "").lower() in (preserved_macs or set())
            and row.get("action") != "ACCEPT"
        ):
            continue
        if await firewall_manager.remove_rule_by_id(rule_id):
            removed.append(rule_id)
    return removed


_FOLDED_INFO_FIELDS = ("hostname", "device_type", "vendor", "connection_type")
_FOLDED_CUSTOM_FIELDS = ("name", "tags", "notes", "icon")


def _as_mac_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(m).lower() for m in value if m]
    return []


async def _fold_device_rows(old_mac: str, new_mac: str) -> bool:
    from api.core.database_keys import DatabaseKeys

    db = _db()
    old_key = DatabaseKeys.device_info_key(old_mac)
    new_key = DatabaseKeys.device_info_key(new_mac)
    old_info = await db.get(old_key)
    if not isinstance(old_info, dict):
        return False
    new_info = await db.get(new_key)
    if isinstance(new_info, dict):
        for field in _FOLDED_INFO_FIELDS:
            current = str(new_info.get(field) or "").strip().lower()
            if current in ("", "unknown") and old_info.get(field):
                new_info[field] = old_info[field]
        old_first = str(old_info.get("first_seen") or "")
        new_first = str(new_info.get("first_seen") or "")
        if old_first and (not new_first or old_first < new_first):
            new_info["first_seen"] = old_first
        previous = _as_mac_list(new_info.get("previous_macs"))
        for mac in [*_as_mac_list(old_info.get("previous_macs")), old_mac.lower()]:
            if mac not in previous and mac != new_mac.lower():
                previous.append(mac)
        new_info["previous_macs"] = previous
        await db.set(new_key, new_info)
    old_custom = await db.get(DatabaseKeys.device_key(old_mac))
    if isinstance(old_custom, dict):
        new_custom_key = DatabaseKeys.device_key(new_mac)
        new_custom = await db.get(new_custom_key)
        merged = dict(new_custom) if isinstance(new_custom, dict) else {}
        changed = False
        for field in _FOLDED_CUSTOM_FIELDS:
            if not merged.get(field) and old_custom.get(field):
                merged[field] = old_custom[field]
                changed = True
        if changed:
            await db.set(new_custom_key, merged)
    return True


async def _delete_old_device_keys(old_mac: str) -> None:
    from api.core.database_keys import DatabaseKeys
    from api.devices.manager import _DEVICE_INFO_BY_LAST_SEEN_ZSET

    db = _db()
    info_key = DatabaseKeys.device_info_key(old_mac)
    old_info = await db.get(info_key)
    old_ip = old_info.get("ip_address") if isinstance(old_info, dict) else None
    for key in (
        info_key,
        DatabaseKeys.device_key(old_mac),
        DatabaseKeys.device_session_key(old_mac),
        DatabaseKeys.dhcp_lease_key(old_mac),
        DatabaseKeys.connection_rule_by_device_key(old_mac),
        f"device_discovered:{old_mac.lower()}",
        f"device_discovered:{old_mac.upper()}",
        f"dhcp_config:{old_mac.lower()}",
        f"dhcp_config:{old_mac.upper()}",
    ):
        await db.delete(key)
    await db.srem("index:device_info", info_key)
    await db.zrem(_DEVICE_INFO_BY_LAST_SEEN_ZSET, info_key)
    if old_ip:
        reverse = await db.get(f"dhcp_lease_by_ip:{old_ip}")
        if (
            isinstance(reverse, dict)
            and str(reverse.get("mac_address") or "").lower() == old_mac.lower()
        ):
            await db.delete(f"dhcp_lease_by_ip:{old_ip}")


async def _retire_superseded_devices(
    old_macs: list[str], current_mac: str, current_ip: str | None, serial: str
) -> list[str]:
    retired: list[str] = []
    for old in old_macs:
        try:
            await _fold_device_rows(old, current_mac)
            try:
                from api.core.database_keys import DatabaseKeys
                from api.network.ui.network_map import network_map_service

                rule_ids = await network_map_service._rule_ids_in(
                    DatabaseKeys.connection_rule_by_device_key(old)
                )
                if rule_ids:
                    await network_map_service.move_rules_to_mac(
                        rule_ids,
                        {old.lower()},
                        current_mac,
                        current_ip or "",
                        reason=f"certificate {serial[:16]} moved to {current_mac}",
                    )
            except Exception as exc:  # noqa: BLE001
                _logger.warning(
                    f"REBIND-CLEANUP: rule move {old}->{current_mac}: {exc}"
                )
            try:
                from api.network.zones.manager import zone_manager

                svc = zone_manager.device_service
                if svc is not None:
                    await svc.retire_mac_assignments(old)
            except Exception as exc:  # noqa: BLE001
                _logger.warning(f"REBIND-CLEANUP: zone retire for {old}: {exc}")
            await _delete_old_device_keys(old)
            retired.append(old)
        except Exception as exc:  # noqa: BLE001
            _logger.warning(f"REBIND-CLEANUP: retire of {old} failed: {exc}")
    if retired:
        try:
            from api.devices.manager import device_manager

            device_manager.invalidate_devices_cache()
        except Exception as exc:  # noqa: BLE001
            _logger.debug(f"REBIND-CLEANUP: cache invalidate failed: {exc}")
    return retired


async def purge_stale_certificate_artifacts(
    certificate_serial: str,
    *,
    current_ip: str | None,
    current_mac: str | None,
) -> dict[str, list[str]]:
    serial = str(certificate_serial or "")
    result: dict[str, list[str]] = {
        "ip_bindings": [],
        "macs": [],
        "reservations": [],
        "firewall_rules": [],
        "devices": [],
    }
    if not serial:
        return result
    try:
        result["ip_bindings"] = await _purge_stale_ip_bindings(serial, current_ip)
        if current_mac:
            result["macs"] = await _purge_old_macs(serial, current_mac)
            from api.network.zones.mac_assignment import active_mac_assignments
            from api.network.zones.services.device_service import SYSTEM_ASSIGNERS

            preserved = set()
            for mac in result["macs"]:
                assignments = await active_mac_assignments(_db(), mac)
                if any(
                    row["zone_id"] != "admin"
                    and row.get("assigned_by")
                    and row["assigned_by"] not in SYSTEM_ASSIGNERS
                    for row in assignments
                ):
                    preserved.add(mac)
            result["reservations"] = await _purge_reservations(result["macs"])
            result["firewall_rules"] = await _purge_mac_rules(
                result["macs"], preserved_macs=preserved
            )
            result["devices"] = await _retire_superseded_devices(
                [mac for mac in result["macs"] if mac not in preserved],
                current_mac,
                current_ip,
                serial,
            )

        from api.network.firewall import firewall_manager

        await firewall_manager.compact_certificate_rule_index(serial)

        if result["reservations"] or result["macs"]:
            try:
                from api.network.zones.services.dhcp_service import DHCPService

                svc = DHCPService()
                await svc.generate_flat_mode_hosts("admin")
                await svc.reload_dnsmasq_debounced()
            except Exception as exc:  # noqa: BLE001
                _logger.warning(f"REBIND-CLEANUP: admin hosts regen failed: {exc}")

        if any(result.values()):
            _logger.info(
                f"REBIND-CLEANUP: cert:{serial[:16]}... now at "
                f"{current_ip or '?'} / {current_mac or '?'} - removed "
                f"ip bindings {result['ip_bindings']}, MACs {result['macs']}, "
                f"reservations {result['reservations']}, "
                f"rules {result['firewall_rules']}, "
                f"folded devices {result['devices']}"
            )
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"REBIND-CLEANUP: cert:{serial[:16]}... failed: {exc}")
    return result


async def purge_for_caller(certificate_serial: str, client_ip: str) -> None:
    mac: str | None = None
    try:
        from api.network.infrastructure.lease_lookup import resolve_mac_from_ip

        mac = await resolve_mac_from_ip(client_ip)
        if not mac:
            from api.network.utilities import get_mac_from_ip

            mac = await get_mac_from_ip(client_ip)
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"REBIND-CLEANUP: MAC lookup for {client_ip} failed: {exc}")
    await purge_stale_certificate_artifacts(
        certificate_serial, current_ip=client_ip, current_mac=mac
    )
