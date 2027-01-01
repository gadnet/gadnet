from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from ..core.database import db
from ..core.database_keys import DatabaseKeys
from ..infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

_FP_MACS = "device_fp_macs:{fp}"
_PROPOSAL = "device_merge_proposal:{mac}"
_DISMISSED = "device_merge_dismissed:{mac}:{old}"
_FP_MACS_TTL = 90 * 86400
_DISMISSED_TTL = 30 * 86400


def _mac(value: Any) -> str:
    return str(value or "").strip().lower().replace("-", ":")


async def fingerprint_for(
    mac: str, hostname: str | None, client_id: str | None
) -> str | None:
    info = await db.get(DatabaseKeys.device_info_key(mac))
    nic_vendor = None
    if isinstance(info, dict):
        stored = info.get("fingerprint")
        if isinstance(stored, dict) and stored.get("dhcp_fp"):
            return str(stored["dhcp_fp"])
        if info.get("dhcp_fp"):
            return str(info["dhcp_fp"])
        nic_vendor = info.get("nic_vendor") or info.get("vendor")
    from .device_fingerprint import compute_dhcp_fingerprint

    return compute_dhcp_fingerprint(
        mac=mac, client_id=client_id, hostname=hostname, nic_vendor=nic_vendor
    )


async def on_lease_fingerprint(mac: str, ip: str, fp: str | None) -> None:
    from ..core.config import get_config

    if not fp:
        return
    net = get_config().network
    mac = _mac(mac)
    key = _FP_MACS.format(fp=fp)
    await db.sadd(key, mac)
    await db.expire(key, _FP_MACS_TTL)
    members = {
        _mac(m.decode() if isinstance(m, bytes) else m)
        for m in (await db.smembers(key) or ())
    }
    olds = members - {mac}
    if not olds:
        return
    if net.NETMAP_BLOCK_FOLLOW_FINGERPRINT:
        from ..network.connection_rule_scope import canonical_mac
        from ..network.ui.network_map import network_map_service

        await network_map_service.add_deny_aliases(
            {canonical_mac(o) for o in olds}, mac, ip
        )
    if net.DEVICE_MERGE_PROPOSALS_ENABLED:
        await _propose(mac, ip, fp, olds, int(net.DEVICE_MERGE_PROPOSAL_TTL_HOURS))


async def _worth(old: str) -> tuple[int, dict[str, Any]]:
    from ..network.zones import zone_manager

    info = await db.get(DatabaseKeys.device_info_key(old)) or {}
    name = info.get("name") if isinstance(info, dict) else None
    try:
        zone = await zone_manager.get_device_zone(old)
    except Exception:  # noqa: BLE001
        zone = None
    rules = await db.smembers(DatabaseKeys.connection_rule_by_device_key(old)) or ()
    score = (2 if name else 0) + (2 if zone and zone != "isolation" else 0) + len(rules)
    return score, {"name": name, "zone": zone, "rule_count": len(rules)}


async def _propose(mac: str, ip: str, fp: str, olds: set[str], ttl_hours: int) -> None:
    if await db.get(_PROPOSAL.format(mac=mac)):
        return
    best: tuple[int, str, dict[str, Any]] | None = None
    for old in sorted(olds):
        if await db.get(_DISMISSED.format(mac=mac, old=old)):
            continue
        score, facts = await _worth(old)
        if score and (best is None or score > best[0]):
            best = (score, old, facts)
    if best is None:
        return
    _score, old, facts = best
    proposal = {
        "mac": mac,
        "ip": ip,
        "old_mac": old,
        "fingerprint": fp,
        "old_name": facts["name"],
        "old_zone": facts["zone"],
        "rule_count": facts["rule_count"],
        "created_at": datetime.now(UTC).isoformat(),
    }
    await db.set(_PROPOSAL.format(mac=mac), proposal, expire=max(1, ttl_hours) * 3600)
    _logger.info(f"Device merge proposed: {mac} looks like {old} (DHCP fingerprint)")
    try:
        from ..infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="device_merge_proposed",
            details={"mac": mac, "old_mac": old, "rule_count": facts["rule_count"]},
            severity="low",
        )
    except Exception:  # noqa: BLE001
        _logger.debug("device_merge_proposed audit failed", exc_info=True)


async def list_proposals(*, primary_only: bool = False) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    cursor = 0
    seen: set[str] = set()
    cursors: set[int] = set()
    while True:
        if primary_only:
            if cursor in cursors:
                raise RuntimeError("Device merge proposal scan repeated a cursor")
            cursors.add(cursor)
            cursor, keys = await db.scan_primary(
                cursor, match="device_merge_proposal:*", count=1000
            )
            keys = list(set(keys) - seen)
            seen.update(keys)
            for offset in range(0, len(keys), 100):
                batch = keys[offset : offset + 100]
                for _, value in zip(batch, await db.mget_primary(batch), strict=True):
                    if isinstance(value, dict):
                        out.append(value)
                    elif value is not None:
                        raise ValueError("Invalid device merge proposal")
        else:
            cursor, keys = await db.scan(
                cursor, match="device_merge_proposal:*", count=100
            )
            for key in keys:
                data = await db.get(key)
                if isinstance(data, dict):
                    out.append(data)
        if cursor == 0:
            break
    return sorted(out, key=lambda p: str(p.get("created_at") or ""), reverse=True)


async def accept(mac: str, username: str) -> dict[str, Any]:
    from ..network.connection_rule_scope import canonical_mac
    from ..network.ui.network_map import network_map_service
    from ..network.zones import zone_manager

    mac = _mac(mac)
    proposal = await db.get(_PROPOSAL.format(mac=mac))
    if not isinstance(proposal, dict):
        raise LookupError(mac)
    old = _mac(proposal.get("old_mac"))
    ip = str(proposal.get("ip") or "")

    rule_ids = {
        r.decode() if isinstance(r, bytes) else str(r)
        for r in (
            await db.smembers(DatabaseKeys.connection_rule_by_device_key(old)) or ()
        )
    }
    moved = await network_map_service.move_rules_to_mac(
        rule_ids, {canonical_mac(old)}, mac, ip, reason=f"admin merge by {username}"
    )

    old_info = await db.get(DatabaseKeys.device_info_key(old)) or {}
    name = old_info.get("name") if isinstance(old_info, dict) else None
    if name:
        await db.update_fields_atomic(
            DatabaseKeys.device_info_key(mac),
            {
                "name": name,
                "name_updated_at": datetime.now(UTC).isoformat(),
                "name_updated_by": username,
                "mac_address": mac,
            },
            default_data={"mac_address": mac},
        )

    zone_moved = None
    old_zone = await zone_manager.get_device_zone(old)
    if old_zone and old_zone != await zone_manager.get_device_zone(mac):
        await zone_manager.assign_device_to_zone(mac, name or mac, old_zone, username)
        zone_moved = old_zone

    owner = await _step("owner", _move_owner(old, mac, username))
    browser_only = await _step("browser_only", _move_browser_only(old, mac))
    dns_moved = await _step("dns", _move_dns_assignments(old, mac))
    ai_moved = await _step("ai_access", _move_ai_rule(old, mac, username))
    egress_moved = await _step("internet_access", _move_egress_rule(old, mac, username))
    try:
        from ..auth.roles.store import schedule_dns_reapply

        schedule_dns_reapply(f"device-merge:{mac}")
    except Exception as exc:  # noqa: BLE001
        _logger.warning(
            f"Device merge {old} -> {mac}: DNS reapply not scheduled: {exc}"
        )

    await db.delete(_PROPOSAL.format(mac=mac))
    result = {
        "mac": mac,
        "old_mac": old,
        "rules_moved": moved,
        "zone": zone_moved,
        "name": name,
        "owner": owner,
        "browser_only": bool(browser_only),
        "dns_assignments_moved": dns_moved or 0,
        "ai_rule_moved": bool(ai_moved),
        "internet_access_rule_moved": bool(egress_moved),
    }
    from ..infrastructure.logging.audit_logger import audit_logger

    await audit_logger.log_security_event(
        event_type="device_merge_accepted",
        username=username,
        details=result,
        severity="high",
    )
    return result


async def _step(label: str, coro: Any) -> Any:
    try:
        return await coro
    except Exception as exc:  # noqa: BLE001
        _logger.warning(f"Device merge step {label} failed: {exc}")
        return None


async def _move_owner(old: str, mac: str, username: str) -> str | None:
    from . import device_ownership_manager as owners

    owner, _uuid = await owners.get_device_owner(old)
    if not owner:
        return None
    current, _cur_uuid = await owners.get_device_owner(mac)
    if current:
        return current
    if await owners.assign_ownership(mac, owner, username):
        await owners.remove_ownership(old, username)
        return owner
    return None


async def _zone_assignment(mac: str) -> tuple[Any, str, Any] | None:
    from ..network.zones import zone_manager

    device_service = getattr(zone_manager, "device_service", None)
    if device_service is None:
        return None
    for zone_id in list(getattr(zone_manager, "zones", {}) or {}):
        for assignment in await device_service.get_zone_devices(zone_id):
            if _mac(getattr(assignment, "device_mac", None)) == mac:
                return device_service, zone_id, assignment
    return None


async def _move_browser_only(old: str, mac: str) -> bool:
    found_old = await _zone_assignment(old)
    if found_old is None or not getattr(found_old[2], "browser_only", False):
        return False
    found = await _zone_assignment(mac)
    if found is None:
        return False
    device_service, zone_id, assignment = found
    if not getattr(assignment, "browser_only", False):
        assignment.browser_only = True
        await device_service.save_zone_device(zone_id, assignment)
        from ..network.browser.mode_manager import get_browser_only_manager

        mgr = get_browser_only_manager()
        if mgr is not None:
            await mgr.reapply(reason=f"device merge {old} -> {mac}")
    return True


async def _move_dns_assignments(old: str, mac: str) -> int:
    from ..network.dns_filter.category_manager import category_manager
    from ..network.dns_filter.manager import dns_filter_manager as mgr
    from ..network.dns_filter.models import (
        CustomListAssignmentCreate,
        CustomListAssignmentScope,
        PolicyAssignmentScope,
    )

    moved = 0
    policies = await category_manager.list_policy_assignments()
    has_policy = any(
        a.scope == PolicyAssignmentScope.DEVICE and a.device_uuid == mac
        for a in policies
    )
    for a in policies:
        changed = False
        if a.scope == PolicyAssignmentScope.DEVICE and a.device_uuid == old:
            if has_policy:
                continue
            a.device_uuid = mac
            has_policy = changed = True
        if old in (a.excluded_device_uuids or []):
            a.excluded_device_uuids = list(
                dict.fromkeys(mac if d == old else d for d in a.excluded_device_uuids)
            )
            changed = True
        if changed:
            await category_manager._save_assignment(a)
            moved += 1

    from ..network.ai_access.planner import MANAGED_BY as AI_MANAGED_BY

    for la in await mgr.get_assignments_for_device(old):
        if la.created_by == AI_MANAGED_BY:
            continue
        await mgr.create_assignment(
            CustomListAssignmentCreate(
                list_id=la.list_id,
                source_id=la.source_id,
                scope=CustomListAssignmentScope.DEVICE,
                action=la.action,
                device_uuid=mac,
                priority=la.priority,
                enabled=la.enabled,
            ),
            created_by=la.created_by,
        )
        await mgr.delete_assignment(la.assignment_id)
        moved += 1
    return moved


async def _move_ai_rule(old: str, mac: str, username: str) -> bool:
    from ..network.ai_access.service import move_device_target

    return await move_device_target(old, mac, username)


async def _move_egress_rule(old: str, mac: str, username: str) -> bool:
    try:
        from ..network.internet_access.service import move_device_rule
    except ImportError:
        return False
    return bool(await move_device_rule(old, mac, username))


async def dismiss(mac: str, username: str) -> None:
    mac = _mac(mac)
    proposal = await db.get(_PROPOSAL.format(mac=mac))
    if not isinstance(proposal, dict):
        raise LookupError(mac)
    old = _mac(proposal.get("old_mac"))
    await db.set(_DISMISSED.format(mac=mac, old=old), True, expire=_DISMISSED_TTL)
    await db.delete(_PROPOSAL.format(mac=mac))
    from ..infrastructure.logging.audit_logger import audit_logger

    await audit_logger.log_security_event(
        event_type="device_merge_dismissed",
        username=username,
        details={"mac": mac, "old_mac": old},
        severity="low",
    )
