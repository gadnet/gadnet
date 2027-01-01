#!/usr/bin/env python3

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError as ModelValidationError

from ....auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock
from ....core.database import db
from ....core.exceptions import NetworkError, ValidationError
from ....infrastructure.logging.audit_logger import audit_logger
from ....infrastructure.logging.logger_factory import get_module_logger
from ..utils import ip_in_range

if TYPE_CHECKING:
    from ....core.config import NetworkConfig
    from ..models import DeviceZoneAssignment, NetworkZone
    from .dhcp_service import DHCPService
    from .firewall_service import FirewallService

ZoneChangeReporter = Callable[[str], Awaitable[None]]


ZONE_COUNT_KEY_PREFIX = "zone:assignment_count:"

ZONE_DEVICES_INDEX_PREFIX = "zone:devices_index:"
_ZONE_ASSIGNMENT_SCAN_COUNT = 500
_ZONE_ASSIGNMENT_MGET_BATCH = 100
_ZONE_DEVICES_INDEX_READY = "__gadnet_zone_index_ready__"

AUTO_ISOLATION_ASSIGNER = "system-auto"
FINGERPRINT_REISOLATION_ASSIGNER = "fingerprint-reisolation"
SYSTEM_ASSIGNERS = frozenset(
    {AUTO_ISOLATION_ASSIGNER, FINGERPRINT_REISOLATION_ASSIGNER, "system"}
)


def _mac_compact(mac: object) -> str:
    if not isinstance(mac, str):
        return ""
    return "".join(ch for ch in mac.lower() if ch in "0123456789abcdef")


def zone_count_key(zone_id: str) -> str:
    return f"{ZONE_COUNT_KEY_PREFIX}{zone_id}"


def zone_devices_index_key(zone_id: str) -> str:
    return f"{ZONE_DEVICES_INDEX_PREFIX}{zone_id}"


class DeviceService:

    def __init__(
        self,
        zones_dict: dict[str, "NetworkZone"],
        firewall_svc: "FirewallService | None" = None,
    ):
        self._logger = get_module_logger(__name__)
        self._zones = zones_dict
        self._firewall_svc = firewall_svc

    def _get_zone_or_raise(self, zone_id: str) -> "NetworkZone":
        if zone_id not in self._zones:
            raise ValidationError(f"Zone '{zone_id}' not found")
        return self._zones[zone_id]

    async def _adjust_zone_count(self, zone_id: str | None, delta: int) -> None:
        if not zone_id or delta == 0:
            return
        try:
            new_value = await db.incr(zone_count_key(zone_id), amount=delta)
            if isinstance(new_value, int) and new_value < 0:
                await db.set(zone_count_key(zone_id), 0)
        except Exception as exc:  # pragma: no cover
            self._logger.debug(
                "zone counter %s adjust by %d failed: %s",
                zone_id,
                delta,
                exc,
            )

    async def _index_assignment(self, zone_id: str | None, assignment_key: str) -> None:
        if not zone_id or not assignment_key:
            return
        key = zone_devices_index_key(zone_id)
        try:
            result = await db.sadd(key, assignment_key)
        except Exception as exc:  # pragma: no cover
            self._logger.debug(
                "zone devices index %s SADD %s failed: %s",
                zone_id,
                assignment_key,
                exc,
            )
            return
        if result == 0:
            await self._self_heal_wrongtype_set(key, assignment_key, "SADD")

    async def _unindex_assignment(
        self, zone_id: str | None, assignment_key: str
    ) -> None:
        if not zone_id or not assignment_key:
            return
        key = zone_devices_index_key(zone_id)
        try:
            result = await db.srem(key, assignment_key)
        except Exception as exc:  # pragma: no cover
            self._logger.debug(
                "zone devices index %s SREM %s failed: %s",
                zone_id,
                assignment_key,
                exc,
            )
            return
        if result == 0:
            await self._self_heal_wrongtype_set(key, assignment_key, "SREM")

    async def _self_heal_wrongtype_set(self, key: str, member: str, op: str) -> None:
        try:
            actual_type = None
            try:
                client = getattr(db, "client", None)
                if client is None:
                    redis_backend = getattr(db, "redis_backend", None)
                    client = (
                        getattr(redis_backend, "client", None)
                        if redis_backend
                        else None
                    )
                if client is not None:
                    type_value = await client.type(key)
                    if isinstance(type_value, bytes):
                        type_value = type_value.decode("utf-8")
                    actual_type = type_value
            except Exception:
                actual_type = None

            if actual_type in (None, "set", "none"):
                return

            self._logger.warning(
                "zone devices index %s held type=%r (expected set) — "
                "self-healing by DEL + retry %s of %r",
                key,
                actual_type,
                op,
                member,
            )
            await db.delete(key)
            if op == "SADD":
                await db.sadd(key, member)
        except Exception as exc:  # pragma: no cover
            self._logger.debug(
                "zone devices index %s self-heal failed: %s",
                key,
                exc,
            )

    async def retire_mac_assignments(self, device_mac: str) -> list[str]:
        mac_clean = device_mac.replace(":", "").replace("-", "").lower()
        if not mac_clean:
            return []
        retired: list[str] = []
        try:
            cursor = 0
            while True:
                cursor, keys = await db.scan(
                    cursor, match="zone_assignment:*", count=100
                )
                for key in keys:
                    key = key.decode() if isinstance(key, bytes) else str(key)
                    if ":cert:" in key:
                        continue
                    suffix = key.replace("zone_assignment:", "", 1).lower()
                    if not suffix.startswith(mac_clean + "_"):
                        continue
                    data = await db.get(key)
                    zone_id = data.get("zone_id") if isinstance(data, dict) else None
                    await db.delete(key)
                    try:
                        await db.srem("index:zone_assignment", key)
                    except Exception as exc:  # noqa: BLE001
                        self._logger.warning(
                            f"Could not drop {key} from index:zone_assignment: {exc}"
                        )
                    await self._unindex_assignment(zone_id, key)
                    await self._adjust_zone_count(zone_id, -1)
                    retired.append(key)
                if cursor == 0:
                    break
        except Exception as exc:  # noqa: BLE001
            self._logger.warning(
                f"retire_mac_assignments({device_mac}) stopped early: {exc}"
            )
        if retired:
            self._logger.info(
                f"Retired zone assignment(s) of superseded MAC {device_mac}: {retired}"
            )
        return retired

    async def assign_device_to_zone(
        self,
        device_mac: str,
        device_name: str,
        zone_id: str,
        assigned_by: str,
        expires_at: datetime | None = None,
        skip_lease_release: bool = False,
        status_reporter: "ZoneChangeReporter | None" = None,
        departing_zone: str | None = None,
    ) -> "DeviceZoneAssignment":
        try:
            assignment, old_zone_ids = await self.begin_zone_change(
                device_mac=device_mac,
                device_name=device_name,
                zone_id=zone_id,
                assigned_by=assigned_by,
                expires_at=expires_at,
                departing_zone=departing_zone,
            )
            await self.apply_zone_network_effects(
                device_mac=device_mac,
                device_name=device_name,
                zone_id=zone_id,
                assigned_by=assigned_by,
                old_zone_ids=old_zone_ids,
                skip_lease_release=skip_lease_release,
                status_reporter=status_reporter,
            )
            return assignment

        except Exception as e:
            self._logger.error(f"Error assigning device to zone: {e}")
            raise NetworkError(f"Failed to assign device to zone: {e!s}")

    @staticmethod
    async def _sync_session_zone(device_mac: str, zone_id: str) -> None:
        try:
            from ....devices.manager import device_manager

            await device_manager.sync_device_session_zone(
                device_mac, zone_id, database=db
            )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "Session zone sync failed (%s)", type(exc).__name__
            )

    @staticmethod
    async def _invalidate_network_map_cache() -> None:
        try:
            from ...ui.network_map import network_map_service

            await network_map_service.invalidate_cache()
        except Exception as exc:  # pragma: no cover
            get_module_logger(__name__).warning(
                "network map cache invalidation skipped after zone change: %s", exc
            )

    async def begin_zone_change(
        self,
        device_mac: str,
        device_name: str,
        zone_id: str,
        assigned_by: str,
        expires_at: datetime | None = None,
        departing_zone: str | None = None,
    ) -> "tuple[DeviceZoneAssignment, list[str]]":
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            return await self._begin_zone_change_locked(
                device_mac,
                device_name,
                zone_id,
                assigned_by,
                expires_at,
                departing_zone,
            )

    async def _begin_zone_change_locked(
        self,
        device_mac: str,
        device_name: str,
        zone_id: str,
        assigned_by: str,
        expires_at: datetime | None = None,
        departing_zone: str | None = None,
    ) -> "tuple[DeviceZoneAssignment, list[str]]":
        from ..models import DeviceZoneAssignment

        zone = self._get_zone_or_raise(zone_id)
        from ..bridge_zone import check_zone_allowed

        await check_zone_allowed(device_mac, zone_id, departing_zone=departing_zone)
        mac_clean = device_mac.replace(":", "").lower()
        assignment_key = f"zone_assignment:{device_mac.replace(':', '')}_{zone_id}"

        previous = await self._snapshot_mac_assignments(mac_clean)
        carried = self._carried_assignment_settings(previous, assignment_key)

        assignment = DeviceZoneAssignment(
            assignment_id=f"{device_mac.replace(':', '')}_{zone_id}",
            device_mac=device_mac,
            device_name=device_name,
            zone_id=zone_id,
            assigned_by=assigned_by,
            assigned_at=datetime.now(UTC),
            expires_at=expires_at,
            **carried,
        )
        await self._persist_mac_assignment(
            assignment, assignment_key, zone_id, previous
        )

        old_zone_ids = await self._retire_mac_assignments(
            previous, assignment_key, zone_id
        )

        await self._sync_assignment_metadata(device_mac, zone_id, zone)

        await audit_logger.log_security_event(
            event_type="device_zone_assigned",
            username=assigned_by,
            details={
                "device_mac": device_mac,
                "device_name": device_name,
                "zone_id": zone_id,
                "zone_name": zone.zone_name,
                "previous_zone_ids": [z for z in old_zone_ids if z != zone_id],
                "expires_at": expires_at.isoformat() if expires_at else None,
            },
            severity="medium",
        )
        self._logger.info(f"Assigned device {device_name} to zone {zone.zone_name}")
        await self._record_zone_application(device_mac, zone_id, "pending")
        return assignment, old_zone_ids

    @staticmethod
    async def _snapshot_mac_assignments(
        mac_clean: str,
    ) -> list[tuple[str, dict[str, Any]]]:
        previous: list[tuple[str, dict]] = []
        cursor = 0
        while True:
            cursor, keys = await db.scan(cursor, match="zone_assignment:*", count=100)
            for key in keys:
                if ":cert:" in key:
                    continue
                key_suffix = key.replace("zone_assignment:", "", 1)
                if not key_suffix.lower().startswith(mac_clean + "_"):
                    continue
                old_data = await db.get(key)
                if (
                    isinstance(old_data, dict)
                    and old_data.get("device_mac", "").replace(":", "").lower()
                    == mac_clean
                ):
                    previous.append((key, old_data))
            if cursor == 0:
                break
        return previous

    @staticmethod
    def _carried_assignment_settings(
        previous: list[tuple[str, dict[str, Any]]], assignment_key: str
    ) -> dict[str, bool | str]:
        from ..models import DEVICE_CAPABILITY_FLAGS

        carried: dict[str, bool | str] = {
            flag: True
            for flag in DEVICE_CAPABILITY_FLAGS
            if any(bool(data.get(flag)) for _key, data in previous)
        }
        same_zone_pin = next(
            (
                data.get("static_ip")
                for key, data in previous
                if key == assignment_key and data.get("static_ip")
            ),
            None,
        )
        if same_zone_pin:
            carried["static_ip"] = same_zone_pin

        return carried

    async def _persist_mac_assignment(
        self,
        assignment: "DeviceZoneAssignment",
        assignment_key: str,
        zone_id: str,
        previous: list[tuple[str, dict[str, Any]]],
    ) -> None:
        from .application_recovery import enqueue

        await enqueue(
            assignment,
            list(
                {
                    data["zone_id"]
                    for _, data in previous
                    if data.get("zone_id") and data["zone_id"] != zone_id
                }
            ),
            database=db,
        )
        if await db.set(assignment_key, assignment.model_dump()) is not True:
            raise NetworkError("Zone assignment write unconfirmed")
        await db.sadd("index:zone_assignment", assignment_key)
        if not any(
            key == assignment_key and data.get("is_active", True)
            for key, data in previous
        ):
            await self._adjust_zone_count(zone_id, +1)
        await self._index_assignment(zone_id, assignment_key)

    async def _retire_mac_assignments(
        self,
        previous: list[tuple[str, dict[str, Any]]],
        assignment_key: str,
        zone_id: str,
    ) -> list[str]:
        old_zone_ids: list[str] = []
        for key, old_data in previous:
            if key == assignment_key or key.endswith("_" + zone_id):
                continue
            old_zone_id = old_data.get("zone_id")
            if old_zone_id:
                old_zone_ids.append(old_zone_id)
            await db.delete(key)
            try:
                await db.srem("index:zone_assignment", key)
            except Exception as exc:
                self._logger.warning(
                    f"Could not drop {key} from index:zone_assignment: {exc}"
                )
            await self._unindex_assignment(old_zone_id, key)
            if old_data.get("is_active", True):
                await self._adjust_zone_count(old_zone_id, -1)
            self._logger.info(
                f"Removed stale zone assignment {key} (moving to {zone_id})"
            )

        return old_zone_ids

    async def _sync_assignment_metadata(
        self, device_mac: str, zone_id: str, zone: "NetworkZone"
    ) -> None:
        from ....core.database_keys import DatabaseKeys

        device_key = DatabaseKeys.device_info_key(device_mac)
        device_info = await db.get(device_key)
        if device_info and isinstance(device_info, dict):
            device_info["zone"] = zone_id
            await db.set(device_key, device_info)
            await db.sadd("index:device_info", device_key)

        await self._sync_session_zone(device_mac, zone_id)

        zone.device_count = await self.get_zone_device_count(zone_id)
        zone_key = f"network_zone:{zone_id}"
        await db.set(zone_key, zone.model_dump())
        await db.sadd("index:network_zone", zone_key)

    async def _record_zone_application(
        self,
        device_mac: str,
        zone_id: str,
        state: str,
        error: str | None = None,
        *,
        operation_id: str | None = None,
    ) -> None:
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            await self._record_zone_application_locked(
                device_mac, zone_id, state, error, operation_id=operation_id
            )

    async def _record_zone_application_locked(
        self,
        device_mac: str,
        zone_id: str,
        state: str,
        error: str | None = None,
        *,
        operation_id: str | None = None,
    ) -> None:
        from ....core.database_keys import DatabaseKeys
        from .application_recovery import (
            MAX_ATTEMPTS,
            _latest_intent_state,
            _matches_assignment,
            _valid_job,
            current_key,
            job_key,
        )

        revision = operation_id or await db.get(current_key(device_mac))
        job = None
        generation = {}
        if revision is not None:
            if not isinstance(revision, str) or not revision:
                return
            pending_key = job_key(device_mac, revision)
            job = await db.get(pending_key)
            if (
                not _valid_job(pending_key, job)
                or job["mac"] != device_mac
                or job["zone_id"] != zone_id
            ):
                return
            canonical = await db.get(job["assignment_key"])
            if (
                not _matches_assignment(job, canonical)
                or await _latest_intent_state(job, database=db) != "current"
            ):
                return
            actor, stamp = job["assigned_by"], job["assigned_at"]
            generation = {
                "operation_id": revision,
                "assigned_by": actor,
                "assigned_at": stamp,
                "assignment_key": job["assignment_key"],
            }
        key = DatabaseKeys.device_info_key(device_mac)
        info = await db.get(key)
        if not isinstance(info, dict) or (info.get("zone") and info["zone"] != zone_id):
            return
        previous = info.get("zone_application")
        previous = previous if isinstance(previous, dict) else {}
        if revision is None and previous.get("operation_id"):
            return
        retry = {}
        if isinstance(job, dict) and job.get("zone_id") == zone_id:
            attempts = int(job.get("attempts", 0))
            retry = {
                "attempts": attempts,
                "retry_limit": MAX_ATTEMPTS,
                "retry_exhausted": attempts >= MAX_ATTEMPTS and state != "configured",
                "next_retry_at": (
                    job.get("next_attempt_at")
                    if state != "configured" and attempts < MAX_ATTEMPTS
                    else None
                ),
            }
        info["zone_application"] = {
            "desired_zone": zone_id,
            "configured_zone": (
                zone_id if state == "configured" else previous.get("configured_zone")
            ),
            "state": state,
            "updated_at": datetime.now(UTC).isoformat(),
            "error": error,
            **retry,
            **generation,
        }
        await db.set(key, info)
        from ....devices import device_manager

        device_manager.invalidate_devices_cache()
        await self._invalidate_network_map_cache()

    async def apply_zone_network_effects(
        self,
        device_mac: str,
        device_name: str,
        zone_id: str,
        assigned_by: str,
        old_zone_ids: "list[str] | None" = None,
        skip_lease_release: bool = False,
        status_reporter: "ZoneChangeReporter | None" = None,
        *,
        _operation_id: str | None = None,
    ) -> None:
        from .application_recovery import complete, start_attempt

        operation_id = await start_attempt(
            device_mac,
            zone_id,
            skip_lease_release,
            database=db,
            operation_id=_operation_id,
            record_lease_policy=_operation_id is None,
        )
        await self._record_zone_application(
            device_mac, zone_id, "applying", operation_id=operation_id
        )
        try:
            async with asyncio.timeout(120):
                await self._apply_zone_network_effects(
                    device_mac,
                    device_name,
                    zone_id,
                    assigned_by,
                    old_zone_ids,
                    skip_lease_release,
                    status_reporter,
                )
                if (
                    zone_id == "isolation"
                    and assigned_by not in SYSTEM_ASSIGNERS
                    and assigned_by != "ips_enforcer"
                ):
                    from ..operation_ownership import retire_ips_metadata

                    await retire_ips_metadata(db, device_mac, assigned_by, operation_id)
        except asyncio.CancelledError:
            await self._record_zone_application(
                device_mac,
                zone_id,
                "failed",
                "Zone application interrupted; automatic retry is pending.",
                operation_id=operation_id,
            )
            raise
        except Exception as exc:
            await self._record_zone_application(
                device_mac, zone_id, "failed", str(exc), operation_id=operation_id
            )
            raise
        await self._record_zone_application(
            device_mac, zone_id, "configured", operation_id=operation_id
        )
        if operation_id:
            await complete(device_mac, operation_id, database=db)

    async def _apply_zone_network_effects(
        self,
        device_mac: str,
        device_name: str,
        zone_id: str,
        assigned_by: str,
        old_zone_ids: "list[str] | None" = None,
        skip_lease_release: bool = False,
        status_reporter: "ZoneChangeReporter | None" = None,
    ) -> None:

        async def _report(stage: str) -> None:
            if status_reporter is not None:
                try:
                    await status_reporter(stage)
                except Exception as report_err:
                    self._logger.debug(
                        f"zone-change status report failed: {report_err}"
                    )

        await _report("applying_firewall")
        await self._apply_isolation_side_effects(
            device_mac, device_name, zone_id, evict=False, assigned_by=assigned_by
        )
        await _report("regenerating_dhcp")
        prepared_hosts = False
        for affected_zone in dict.fromkeys([*(old_zone_ids or []), zone_id]):
            if (
                await self._update_flat_mode_dhcp_hosts(affected_zone, strict=True)
                is True
            ):
                prepared_hosts = True

        renew_lease = bool(device_mac) and not skip_lease_release
        lease_in_range = False
        if prepared_hosts or renew_lease:
            from .dhcp_service import DHCPService

            dhcp_svc = DHCPService()
            await self._reload_zone_dhcp(dhcp_svc, device_mac, assigned_by)
            if renew_lease:
                lease_in_range = await self._renew_zone_lease(
                    dhcp_svc, device_mac, zone_id, old_zone_ids
                )

        await _report("reconnecting_device")
        await self._apply_isolation_side_effects(
            device_mac,
            device_name,
            zone_id,
            zone_changed=bool(old_zone_ids),
            evict=not lease_in_range and not skip_lease_release,
            assigned_by=assigned_by,
        )
        await _report("configuration_complete")

    @staticmethod
    async def _reload_zone_dhcp(
        dhcp_svc: "DHCPService", device_mac: str, assigned_by: str
    ) -> None:
        if await dhcp_svc.reload_dnsmasq_debounced() is not True:
            raise NetworkError("DHCP configuration reload failed")
        await audit_logger.log_security_event(
            event_type="service_restarted",
            username=assigned_by,
            details={
                "unit": "dnsmasq",
                "reason": "zone_change",
                "device_mac": device_mac,
            },
            severity="low",
        )

    async def _renew_zone_lease(
        self,
        dhcp_svc: "DHCPService",
        device_mac: str,
        zone_id: str,
        old_zone_ids: "list[str] | None",
    ) -> bool:
        try:
            lease_ip = await self._current_lease_ip(device_mac)
            if lease_ip and self._lease_already_in_zone_range(lease_ip, zone_id):
                self._logger.info(
                    f"Lease {lease_ip} for {device_mac} already in "
                    f"{zone_id} range — kept (no release, no eviction)"
                )
                lease_in_range = True
                released = False
            else:
                lease_in_range = False
                released = await dhcp_svc.release_and_remove_lease(
                    device_mac, lease_ip_hint=lease_ip
                )
            if lease_ip and not lease_in_range and released is not True:
                raise NetworkError("Required DHCP lease release unconfirmed")
            if released:
                self._logger.info(
                    f"Released DHCP lease for {device_mac} (zone change to {zone_id})"
                )
                if zone_id != "isolation" and old_zone_ids and lease_ip:
                    await self._nudge_zone_lease(
                        dhcp_svc, device_mac, lease_ip, zone_id
                    )
        except Exception as e:
            self._logger.warning(f"Failed to release DHCP lease for {device_mac}: {e}")
            raise
        return lease_in_range

    async def _nudge_zone_lease(
        self, dhcp_svc: "DHCPService", device_mac: str, lease_ip: str, zone_id: str
    ) -> None:
        try:
            method = await dhcp_svc.nudge_client_redhcp(device_mac, lease_ip)
            self._logger.info(
                f"Nudged {device_mac} ({lease_ip}) to re-DHCP "
                f"into {zone_id} range via {method}"
            )
        except Exception as nudge_err:
            self._logger.warning(
                f"Post-release re-DHCP nudge failed for "
                f"{device_mac} ({lease_ip}): {nudge_err}"
            )

    def _lease_already_in_zone_range(self, lease_ip: str, zone_id: str) -> bool:
        zone = self._zones.get(zone_id)
        if zone is None:
            return False
        start = getattr(zone, "flat_mode_ip_start", None) or getattr(
            zone, "dhcp_range_start", None
        )
        end = getattr(zone, "flat_mode_ip_end", None) or getattr(
            zone, "dhcp_range_end", None
        )
        if not isinstance(start, str) or not isinstance(end, str):
            return False
        return ip_in_range(lease_ip, start, end)

    async def _current_lease_ip(self, device_mac: str) -> str | None:
        try:
            lease = await db.get(f"dhcp_lease:{device_mac}")
            if isinstance(lease, dict) and lease.get("ip_address"):
                return str(lease["ip_address"])
            info = await db.get(f"device_info:{device_mac}")
            if isinstance(info, dict):
                ip = info.get("ip_address") or info.get("ip")
                if ip:
                    return str(ip)
        except Exception as e:
            self._logger.debug(f"lease IP lookup skipped for {device_mac}: {e}")
        return None

    async def _apply_isolation_side_effects(
        self,
        device_mac: str | None,
        device_name: str,
        zone_id: str,
        zone_changed: bool = True,
        evict: bool = True,
        assigned_by: str | None = None,
    ) -> None:
        from ....core.config import get_config

        cfg = get_config().network
        is_isolation = zone_id == "isolation"

        if device_mac and cfg.ISOLATION_FINGERPRINT_ENABLED:
            try:
                await self._sync_isolation_fingerprint(
                    device_mac, is_isolation, assigned_by=assigned_by
                )
            except Exception as e:
                if not is_isolation:
                    self._logger.warning(
                        f"Isolation fingerprint cleanup failed for {device_mac}: {e}"
                    )
                    raise
                self._logger.debug(
                    f"isolation fingerprint sync skipped for {device_mac}: {e}"
                )

        if self._firewall_svc is not None:
            try:
                result = await self._firewall_svc.reconcile_isolation_rules()
                if isinstance(result, tuple) and result[0] is False:
                    raise NetworkError(
                        f"Isolation firewall was not applied: {result[1]}"
                    )
            except Exception as e:
                self._logger.warning(
                    f"isolation chain reconcile failed for {device_mac}: {e}"
                )
                raise

        if not device_mac:
            return

        if not is_isolation:
            from ..mac_assignment import clear_discovery_isolation

            await clear_discovery_isolation(db, device_mac)

        await self._evict_zone_client(
            device_mac, zone_id, zone_changed=zone_changed, evict=evict, cfg=cfg
        )

    async def _evict_zone_client(
        self,
        device_mac: str,
        zone_id: str,
        *,
        zone_changed: bool,
        evict: bool,
        cfg: "NetworkConfig",
    ) -> None:
        is_isolation = zone_id == "isolation"
        should_evict = False
        if not evict:
            return
        if is_isolation:
            should_evict = cfg.ISOLATION_ACTIVE_EVICTION_ENABLED
        elif (
            zone_changed
            and zone_id != "admin"
            and cfg.ZONE_CHANGE_ACTIVE_EVICTION_ENABLED
        ):
            try:
                from ....core.admin_state import is_admin_configured

                should_evict = await is_admin_configured()
            except Exception as e:
                self._logger.debug(f"admin-state check skipped for eviction: {e}")
                should_evict = False

        if should_evict:
            try:
                from .dhcp_service import disassociate_station

                if await disassociate_station(device_mac):
                    self._logger.info(
                        f"Disassociated {device_mac} to force {zone_id}-range DHCP renewal"
                    )
                else:
                    self._logger.debug(
                        f"hostapd disassociate {device_mac}: no-op (device may be wired)"
                    )
            except Exception as e:
                self._logger.debug(
                    f"hostapd_cli disassociate unavailable for {device_mac}: {e}"
                )

    async def _sync_isolation_fingerprint(
        self,
        device_mac: str,
        is_isolation: bool,
        assigned_by: str | None = None,
    ) -> None:
        from ....devices.device_fingerprint import compute_dhcp_fingerprint

        if is_isolation and assigned_by == AUTO_ISOLATION_ASSIGNER:
            return

        device_info = await db.get(f"device_info:{device_mac}")
        fp = None
        if isinstance(device_info, dict):
            fp = device_info.get("dhcp_fp")
            if not fp:
                fp = compute_dhcp_fingerprint(
                    mac=device_mac,
                    hostname=device_info.get("hostname"),
                    nic_vendor=device_info.get("nic_vendor")
                    or device_info.get("vendor"),
                )
        if not fp:
            return

        from ..isolation_fingerprint import sync_fingerprint

        await sync_fingerprint(db, fp, device_mac, isolated=is_isolation)

    async def assign_device_by_certificate(
        self,
        certificate_serial: str,
        zone_id: str,
        device_name: str,
        assigned_by: str,
        expires_at: datetime | None = None,
        current_ip: str | None = None,
        create_firewall_rule: bool = True,
    ) -> dict[str, Any]:
        try:
            async with security_lock(IPS_MUTATION_LOCK_KEY):
                return await self._assign_certificate_locked(
                    certificate_serial,
                    zone_id,
                    device_name,
                    assigned_by,
                    expires_at,
                    current_ip,
                    create_firewall_rule,
                )
        except NetworkError:
            raise
        except Exception as exc:
            raise NetworkError("Certificate assignment serialization failed") from exc

    async def _assign_certificate_locked(
        self,
        certificate_serial: str,
        zone_id: str,
        device_name: str,
        assigned_by: str,
        expires_at: datetime | None = None,
        current_ip: str | None = None,
        create_firewall_rule: bool = True,
    ) -> dict[str, Any]:
        try:
            zone = self._get_zone_or_raise(zone_id)

            assignment_data, cert_assignment_key = (
                await self._prepare_certificate_assignment(
                    certificate_serial,
                    zone_id,
                    device_name,
                    assigned_by,
                    expires_at,
                    current_ip,
                    create_firewall_rule,
                )
            )

            firewall_rule_id = None
            if current_ip and create_firewall_rule:
                try:
                    firewall_rule_id = await self._create_certificate_zone_binding(
                        certificate_serial,
                        current_ip,
                        zone_id,
                        assigned_by,
                        device_name,
                        expires_at,
                    )
                    assignment_data["firewall_rule_id"] = firewall_rule_id

                    self._logger.info(
                        f"ZONE-ASSIGN: Created firewall rule for cert:{certificate_serial[:16]}... "
                        f"IP:{current_ip} -> zone:{zone_id}"
                    )
                except Exception as fw_error:
                    self._logger.warning(
                        f"ZONE-ASSIGN: Could not create firewall rule for cert:{certificate_serial[:16]}...: {fw_error}"
                    )
                    assignment_data["is_active"] = False
                    assignment_data["application_state"] = "failed"
                    await self._save_certificate_assignment(
                        cert_assignment_key, assignment_data
                    )
                    raise NetworkError(
                        "Certificate zone firewall was not applied"
                    ) from fw_error

                assignment_data["application_state"] = "configured"
                assignment_data["is_active"] = True
            await self._save_certificate_assignment(
                cert_assignment_key, assignment_data
            )

            if current_ip and create_firewall_rule:
                await self._adjust_zone_count(zone_id, +1)

            assignment_data = await self._complete_certificate_dhcp(
                cert_assignment_key, assignment_data
            )

            self._logger.info(
                f"Assigned device {device_name} (cert:{certificate_serial[:16]}...) to zone {zone.zone_name}"
            )
            await self._audit_certificate_zone_assignment(
                certificate_serial,
                zone_id,
                device_name,
                assigned_by,
                current_ip,
                firewall_rule_id,
            )
            return assignment_data

        except Exception as e:
            self._logger.error(f"Error assigning device by certificate to zone: {e}")
            raise NetworkError(f"Failed to assign device to zone: {e!s}")

    async def _save_certificate_assignment(
        self, key: str, data: dict[str, Any]
    ) -> None:
        if await db.set_durable(key, data) is not True:
            raise NetworkError("Certificate zone assignment write unconfirmed")

    async def _complete_certificate_dhcp(
        self, key: str, assignment: dict[str, Any]
    ) -> dict[str, Any]:
        from .dhcp_service import DHCPService

        prepared_hosts = False
        pending = assignment["pending_dhcp_zones"]
        if not isinstance(pending, list):
            raise NetworkError("Invalid certificate DHCP recovery data")
        for zone in pending:
            if (
                isinstance(zone, str)
                and zone in self._zones
                and await self._update_flat_mode_dhcp_hosts(zone, strict=True) is True
            ):
                prepared_hosts = True
        if (
            prepared_hosts
            and await DHCPService().reload_dnsmasq_debounced() is not True
        ):
            raise NetworkError("Certificate zone DHCP reload failed")

        confirmed = dict(assignment)
        del confirmed["pending_dhcp_zones"]
        await self._save_certificate_assignment(key, confirmed)
        return confirmed

    async def retry_pending_certificate_dhcp(self, serial: str) -> None:
        from ..certificate_assignment import active_certificate_assignment

        async with security_lock(IPS_MUTATION_LOCK_KEY):
            assignment = await active_certificate_assignment(db, serial)
            if assignment and assignment.get("pending_dhcp_zones"):
                await self._complete_certificate_dhcp(
                    f"zone_assignment:cert:{serial}", assignment
                )

    async def _prepare_certificate_assignment(
        self,
        certificate_serial: str,
        zone_id: str,
        device_name: str,
        assigned_by: str,
        expires_at: datetime | None,
        current_ip: str | None,
        create_firewall_rule: bool,
    ) -> tuple[dict[str, Any], str]:
        assignment_id = f"cert_{certificate_serial}_{zone_id}"
        assignment_data = {
            "assignment_id": assignment_id,
            "device_mac": None,
            "certificate_serial": certificate_serial,
            "device_name": device_name,
            "zone_id": zone_id,
            "ip_address": current_ip,
            "current_ip": current_ip,
            "assigned_by": assigned_by,
            "assigned_at": datetime.now(UTC).isoformat(),
            "expires_at": expires_at.isoformat() if expires_at else None,
            "is_active": not (current_ip and create_firewall_rule),
            "assignment_type": "certificate",
            "application_state": (
                "pending" if current_ip and create_firewall_rule else "not_requested"
            ),
        }

        cert_assignment_key = f"zone_assignment:cert:{certificate_serial}"
        previous = await db.get(cert_assignment_key)
        previous = previous if isinstance(previous, dict) else {}
        previous_zone = previous.get("zone_id")
        pending_zones = previous.get("pending_dhcp_zones")
        if not isinstance(pending_zones, list):
            pending_zones = []
        assignment_data["pending_dhcp_zones"] = list(
            dict.fromkeys(
                zone
                for zone in [*pending_zones, previous_zone, zone_id]
                if isinstance(zone, str) and zone in self._zones
            )
        )
        await self._save_certificate_assignment(cert_assignment_key, assignment_data)
        await db.sadd("index:zone_assignment", cert_assignment_key)
        if previous_zone and previous.get("is_active", True):
            await self._adjust_zone_count(previous_zone, -1)
        if assignment_data["is_active"]:
            await self._adjust_zone_count(zone_id, +1)
        if previous_zone and previous_zone != zone_id:
            await self._unindex_assignment(previous_zone, cert_assignment_key)
            old_certs_key = f"zone_certificates:{previous_zone}"
            old_certs = await db.get(old_certs_key) or []
            await db.set(
                old_certs_key, [s for s in old_certs if s != certificate_serial]
            )
        await self._index_assignment(zone_id, cert_assignment_key)

        zone_certs_key = f"zone_certificates:{zone_id}"
        zone_certs = await db.get(zone_certs_key) or []
        if certificate_serial not in zone_certs:
            zone_certs.append(certificate_serial)
            await db.set(zone_certs_key, zone_certs)
        return assignment_data, cert_assignment_key

    async def _create_certificate_zone_binding(
        self,
        certificate_serial: str,
        current_ip: str,
        zone_id: str,
        assigned_by: str,
        device_name: str,
        expires_at: datetime | None,
    ) -> str | None:
        from ....certificates.network.ip_binding import (
            cert_ip_binding_manager,
        )

        duration_hours = 8
        if expires_at:
            duration = (expires_at - datetime.now(UTC)).total_seconds() / 3600
            duration_hours = max(1, int(duration))

        binding = await cert_ip_binding_manager.bind(
            certificate_serial=certificate_serial,
            ip_address=current_ip,
            zone=zone_id,
            username=assigned_by,
            device_name=device_name,
            duration_hours=duration_hours,
            create_firewall_rule=True,
        )
        return binding.firewall_rule_id

    @staticmethod
    async def _audit_certificate_zone_assignment(
        certificate_serial: str,
        zone_id: str,
        device_name: str,
        assigned_by: str,
        current_ip: str | None,
        firewall_rule_id: str | None,
    ) -> None:
        await audit_logger.log_security_event(
            event_type="device_identity_transition",
            username=assigned_by,
            ip_address=current_ip,
            details={
                "trigger": "cert_zone_assignment",
                "cert_serial": certificate_serial[:16] + "...",
                "device_name": device_name,
                "zone_id": zone_id,
                "current_ip": current_ip,
                "firewall_rule_id": firewall_rule_id,
            },
            severity="medium",
        )

    async def get_zone_by_certificate(self, certificate_serial: str) -> str | None:
        try:
            from ..certificate_assignment import active_certificate_assignment

            assignment = await active_certificate_assignment(db, certificate_serial)
            return assignment["zone_id"] if assignment is not None else None
        except Exception as e:
            self._logger.error(f"Error getting zone by certificate: {e}")
            return None

    async def get_device_zone(self, device_id: str) -> str | None:
        try:
            data = await db.get(f"zone_assignment:{device_id}")
            if data and data.get("zone_id"):
                return data.get("zone_id")
            data = await db.get(f"zone_assignment:cert:{device_id}")
            if data and data.get("zone_id"):
                return data.get("zone_id")
            cursor = 0
            while True:
                cursor, keys = await db.scan(
                    cursor, match="zone_assignment:*", count=100
                )
                for key in keys:
                    d = await db.get(key)
                    if d and (
                        d.get("assignment_id") == device_id
                        or d.get("device_mac") == device_id
                    ):
                        return d.get("zone_id")
                if cursor == 0:
                    break
            return None
        except Exception as e:
            self._logger.warning(f"get_device_zone({device_id}) failed: {e}")
            return None

    async def get_zone_device_count(self, zone_id: str) -> int:
        try:
            count = 0
            cursor = 0

            while True:
                cursor, keys = await db.scan(
                    cursor, match="zone_assignment:*", count=100
                )

                for key in keys:
                    assignment_data = await db.get(key)
                    if assignment_data:
                        try:
                            if assignment_data.get("zone_id") != zone_id:
                                continue
                            if not assignment_data.get("is_active", True):
                                continue

                            if assignment_data.get(
                                "assignment_type"
                            ) == "certificate" or not assignment_data.get("device_mac"):
                                continue

                            expires_at = assignment_data.get("expires_at")
                            if expires_at:
                                if isinstance(expires_at, str):
                                    expires_at = datetime.fromisoformat(expires_at)
                                if expires_at < datetime.now(UTC):
                                    continue

                            count += 1

                        except Exception as ve:
                            self._logger.warning(
                                f"Skipping invalid assignment {key}: {ve}"
                            )
                            continue

                if cursor == 0:
                    break

            return count

        except Exception as e:
            self._logger.error(f"Error counting zone devices: {e}")
            return 0

    async def find_active_device_by_mac(
        self, device_mac: str
    ) -> tuple[str | None, "DeviceZoneAssignment | None"]:
        target = device_mac.lower()
        compact = target.replace(":", "")
        zones = tuple(self._zones)
        key_zones = {
            f"zone_assignment:{spelling}_{zone_id}": zone_id
            for zone_id in zones
            for spelling in dict.fromkeys((compact, compact.upper()))
        }
        try:
            async for key, row in self._read_assignment_batches(list(key_zones)):
                zone_id = key_zones[key]
                if (
                    isinstance(row, dict)
                    and row.get("zone_id") == zone_id
                    and str(row.get("device_mac") or "").lower() == target
                ):
                    assignment = self._parse_active_zone_device(row)
                    if assignment is not None:
                        return zone_id, assignment
            return await self._find_legacy_device_by_mac(target, zones, key_zones)
        except Exception as exc:
            self._logger.error("Error looking up zone assignment by MAC: %s", exc)
            return None, None

    async def _find_legacy_device_by_mac(
        self, target: str, zones: tuple[str, ...], canonical_keys: dict[str, str]
    ) -> tuple[str | None, "DeviceZoneAssignment | None"]:
        if not zones:
            return None, None
        matching = {}
        cursor = 0
        while True:
            cursor, keys = await db.scan(
                cursor, match="zone_assignment:*", count=_ZONE_ASSIGNMENT_SCAN_COUNT
            )
            legacy_keys = [key for key in keys if key not in canonical_keys]
            async for _, row in self._read_assignment_batches(legacy_keys):
                if not isinstance(row, dict):
                    continue
                zone_id = row.get("zone_id")
                if (
                    zone_id in zones
                    and zone_id not in matching
                    and str(row.get("device_mac") or "").lower() == target
                ):
                    assignment = self._parse_active_zone_device(row)
                    if assignment is not None:
                        if zone_id == zones[0]:
                            return zone_id, assignment
                        matching[zone_id] = assignment
            if cursor == 0:
                break
        for zone_id in zones:
            if zone_id in matching:
                return zone_id, matching[zone_id]
        return None, None

    async def get_zone_devices(
        self, zone_id: str, *, raise_on_error: bool = False
    ) -> list["DeviceZoneAssignment"]:
        try:
            members = await db.smembers(zone_devices_index_key(zone_id))
            if members:
                keys = [
                    key
                    for key in members
                    if isinstance(key, str) and key != _ZONE_DEVICES_INDEX_READY
                ]
                return await self._read_indexed_zone_devices(zone_id, keys)
            return await self._rebuild_zone_device_indexes(zone_id)
        except Exception as e:
            self._logger.error(f"Error getting devices for zone {zone_id}: {e}")
            if raise_on_error:
                raise
            return []

    @staticmethod
    async def _read_assignment_batches(
        keys: list[str],
    ) -> AsyncIterator[tuple[str, Any]]:
        for offset in range(0, len(keys), _ZONE_ASSIGNMENT_MGET_BATCH):
            batch = keys[offset : offset + _ZONE_ASSIGNMENT_MGET_BATCH]
            for key, row in zip(batch, await db.mget(batch), strict=True):
                yield key, row

    def _parse_active_zone_device(
        self, row: dict[str, Any]
    ) -> "DeviceZoneAssignment | None":
        from ..models import DeviceZoneAssignment

        if not row.get("is_active", True):
            return None
        try:
            assignment = DeviceZoneAssignment.model_validate(row)
        except ModelValidationError:
            self._logger.warning("Skipping invalid zone assignment record")
            return None
        return assignment if assignment.is_active else None

    async def _read_indexed_zone_devices(
        self, zone_id: str, keys: list[str]
    ) -> list["DeviceZoneAssignment"]:
        devices = []
        stale_keys = []
        async for key, row in self._read_assignment_batches(keys):
            if row is None or (isinstance(row, dict) and row.get("zone_id") != zone_id):
                stale_keys.append(key)
            elif isinstance(row, dict):
                assignment = self._parse_active_zone_device(row)
                if assignment is not None:
                    devices.append(assignment)
            else:
                self._logger.warning("Skipping invalid zone assignment record")

        for key in stale_keys:
            await self._unindex_assignment(zone_id, key)
        return devices

    async def _rebuild_zone_device_indexes(
        self, zone_id: str
    ) -> list["DeviceZoneAssignment"]:
        devices = []
        populated_zones: set[str] = set()
        seen: set[str] = set()
        cursor = 0
        while True:
            cursor, keys = await db.scan(
                cursor, match="zone_assignment:*", count=_ZONE_ASSIGNMENT_SCAN_COUNT
            )
            page = list(dict.fromkeys(key for key in keys if key not in seen))
            seen.update(page)
            async for key, row in self._read_assignment_batches(page):
                record_zone = row.get("zone_id") if isinstance(row, dict) else None
                if not isinstance(record_zone, str) or not record_zone:
                    continue
                populated_zones.add(record_zone)
                await self._index_assignment(record_zone, key)
                if record_zone == zone_id:
                    assignment = self._parse_active_zone_device(row)
                    if assignment is not None:
                        devices.append(assignment)
            if cursor == 0:
                break

        for empty_zone in {*self._zones, zone_id} - populated_zones:
            await db.sadd(zone_devices_index_key(empty_zone), _ZONE_DEVICES_INDEX_READY)
        return devices

    async def save_zone_device(
        self, zone_id: str, assignment: "DeviceZoneAssignment"
    ) -> None:
        if assignment.zone_id != zone_id:
            raise ValidationError(
                f"assignment {assignment.assignment_id} belongs to zone "
                f"{assignment.zone_id}, not {zone_id}"
            )
        _data, key = await self._resolve_assignment(assignment.assignment_id)
        if not key:
            key = f"zone_assignment:{assignment.assignment_id}"
        await db.set(key, assignment.model_dump(mode="json"))
        await db.sadd("index:zone_assignment", key)
        await self._index_assignment(zone_id, key)
        self._logger.info(
            f"Saved zone assignment {key} "
            f"(device {assignment.device_mac or assignment.certificate_serial})"
        )

    async def migrate_zone_devices(
        self,
        devices: list["DeviceZoneAssignment"],
        target_zone_id: str,
        admin_username: str,
        source_zone_id: str | None = None,
    ) -> None:
        if devices and target_zone_id in self._zones:
            await self._refuse_port_fixed_migration(
                devices, target_zone_id, source_zone_id
            )
        try:
            if not devices:
                self._logger.info("No devices to migrate")
                return

            if target_zone_id not in self._zones:
                raise ValidationError(f"Target zone '{target_zone_id}' does not exist")

            self._logger.info(
                f"Migrating {len(devices)} devices to zone {target_zone_id}"
            )

            for device in devices:
                is_cert = getattr(
                    device, "assignment_type", None
                ) == "certificate" or getattr(device, "certificate_serial", None)

                if is_cert and device.certificate_serial:
                    await self.assign_device_by_certificate(
                        certificate_serial=device.certificate_serial,
                        zone_id=target_zone_id,
                        device_name=device.device_name,
                        assigned_by=admin_username,
                        expires_at=device.expires_at,
                        current_ip=getattr(device, "current_ip", None)
                        or getattr(device, "ip_address", None),
                    )
                elif device.device_mac:
                    await self.assign_device_to_zone(
                        device_mac=device.device_mac,
                        device_name=device.device_name,
                        zone_id=target_zone_id,
                        assigned_by=admin_username,
                        expires_at=device.expires_at,
                        departing_zone=source_zone_id,
                    )
                else:
                    self._logger.warning(
                        f"Skipping device {device.device_name}: no MAC or certificate"
                    )
                    continue

                self._logger.info(
                    f"Migrated device {device.device_name} to zone {target_zone_id}"
                )

            self._logger.info(f"Successfully migrated {len(devices)} devices")

        except Exception as e:
            self._logger.error(f"Device migration failed: {e}")
            raise NetworkError(f"Failed to migrate devices: {e}")

    @staticmethod
    async def _refuse_port_fixed_migration(
        devices: list["DeviceZoneAssignment"],
        target_zone_id: str,
        source_zone_id: str | None,
    ) -> None:
        from ..bridge_zone import check_zone_allowed

        for device in devices:
            if getattr(device, "certificate_serial", None):
                continue
            mac = getattr(device, "device_mac", None)
            if mac:
                await check_zone_allowed(
                    mac, target_zone_id, departing_zone=source_zone_id
                )

    async def move_device_to_zone(
        self, device_id: str, target_zone_id: str, admin_username: str
    ) -> dict[str, Any]:
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            return await self._move_device_to_zone_locked(
                device_id, target_zone_id, admin_username
            )

    async def _move_device_to_zone_locked(
        self, device_id: str, target_zone_id: str, admin_username: str
    ) -> dict[str, Any]:
        self._get_zone_or_raise(target_zone_id)

        assignment_data, assignment_key = await self._resolve_assignment(device_id)
        if (
            not isinstance(assignment_data, dict)
            or not assignment_data
            or not assignment_key
        ):
            raise ValidationError(f"Device assignment '{device_id}' not found")

        assignment_data = dict(assignment_data)
        source_zone_id = assignment_data.get("zone_id")
        if not isinstance(source_zone_id, str) or not source_zone_id:
            raise ValidationError("Device assignment has no valid source zone")
        if source_zone_id == target_zone_id:
            raise ValidationError(f"Device is already in zone '{target_zone_id}'")

        device_name = assignment_data.get("device_name", "unknown")
        is_cert = assignment_data.get("assignment_type") == "certificate"
        certificate_serial = assignment_data.get("certificate_serial")
        device_mac = assignment_data.get("device_mac")
        current_ip = assignment_data.get("current_ip") or assignment_data.get(
            "ip_address"
        )
        expires_at_str = assignment_data.get("expires_at")
        expires_at = None
        if expires_at_str:
            expires_at = (
                datetime.fromisoformat(expires_at_str)
                if isinstance(expires_at_str, str)
                else expires_at_str
            )

        if not (is_cert and certificate_serial) and not device_mac:
            raise NetworkError(f"Device {device_name} has neither MAC nor certificate")

        self._logger.info(
            f"Moving device {device_name} from zone {source_zone_id} to {target_zone_id}"
        )

        if is_cert and certificate_serial:
            new_assignment = await self.assign_device_by_certificate(
                certificate_serial=certificate_serial,
                zone_id=target_zone_id,
                device_name=device_name,
                assigned_by=admin_username,
                expires_at=expires_at,
                current_ip=current_ip,
            )
            new_assignment_key = f"zone_assignment:cert:{certificate_serial}"
        else:
            new_assignment_obj = await self.assign_device_to_zone(
                device_mac=device_mac,
                device_name=device_name,
                zone_id=target_zone_id,
                assigned_by=admin_username,
                expires_at=expires_at,
            )
            new_assignment = new_assignment_obj.model_dump()
            new_assignment_key = f"zone_assignment:{new_assignment_obj.assignment_id}"

        await self._retire_move_source(
            assignment_key, assignment_data, new_assignment_key, target_zone_id
        )

        await self._refresh_move_zones(source_zone_id, target_zone_id)

        self._logger.info(
            f"Successfully moved device {device_name} from {source_zone_id} to {target_zone_id}"
        )
        await self._after_zone_move(device_mac, current_ip)

        return {
            "device_id": device_id,
            "device_name": device_name,
            "source_zone": source_zone_id,
            "target_zone": target_zone_id,
            "moved_by": admin_username,
            "assignment": new_assignment,
        }

    async def _retire_move_source(
        self, source_key: str, source: dict[str, Any], target_key: str, target_zone: str
    ) -> None:
        if source_key == target_key:
            return
        try:
            current = await db.get(source_key)
            if current is None:
                return
            if current != source:
                self._logger.warning(
                    "Move source changed before cleanup: %s", source_key
                )
                return
            source_zone = source.get("zone_id")
            mac = source.get("device_mac")
            counter_managed = isinstance(mac, str) and source_key.lower().startswith(
                f"zone_assignment:{mac.replace(':', '').lower()}_"
            )
            if await db.delete_durable(source_key) is not True:
                raise NetworkError("Move source deletion unconfirmed")
            if not counter_managed and source.get("is_active", True):
                await self._adjust_zone_count(source_zone, -1)
            await db.srem("index:zone_assignment", source_key)
            await self._unindex_assignment(source_zone, source_key)
            serial = source.get("certificate_serial")
            if (
                source.get("assignment_type") == "certificate"
                and serial
                and source_zone
            ):
                key = f"zone_certificates:{source_zone}"
                certificates = await db.get(key) or []
                if not isinstance(certificates, list):
                    raise NetworkError("Legacy certificate index is invalid")
                if serial in certificates:
                    retained = [item for item in certificates if item != serial]
                    if await db.set_durable(key, retained) is not True:
                        raise NetworkError(
                            "Legacy certificate index cleanup unconfirmed"
                        )
        except Exception as exc:
            self._logger.warning(
                "Move source %s cleanup incomplete after target %s became live: %s",
                source_key,
                target_zone,
                exc,
            )

    async def _refresh_move_zones(self, source_zone: str, target_zone: str) -> None:
        await self._update_flat_mode_dhcp_hosts(source_zone)
        await self._update_flat_mode_dhcp_hosts(target_zone)
        for zone_id in dict.fromkeys((source_zone, target_zone)):
            if zone_id in self._zones:
                try:
                    zone = self._zones[zone_id]
                    zone.device_count = await self.get_zone_device_count(zone_id)
                    if (
                        await db.set(f"network_zone:{zone_id}", zone.model_dump())
                        is not True
                    ):
                        self._logger.warning(
                            "Zone count snapshot unconfirmed: %s", zone_id
                        )
                except Exception as exc:
                    self._logger.warning(
                        "Zone count snapshot refresh failed for %s: %s", zone_id, exc
                    )

    async def _after_zone_move(
        self, device_mac: str | None, stored_ip: str | None
    ) -> None:
        ip = stored_ip
        if device_mac:
            ip = await self._current_lease_ip(device_mac) or stored_ip
        try:
            from ....auth.roles.store import schedule_dns_reapply

            schedule_dns_reapply("device_zone_move")
        except Exception as exc:
            self._logger.debug(f"DNS re-apply after zone move skipped: {exc}")
        if not device_mac:
            return
        try:
            from ...internet_access.service import device_zone_changed

            await device_zone_changed(device_mac, ip)
        except Exception as exc:
            self._logger.debug(f"internet access zone hook skipped: {exc}")

    async def _resolve_assignment(
        self, device_id: str
    ) -> tuple[dict[str, Any] | None, str | None]:
        from ....infrastructure.validation.validators.unified import (
            validate_mac_address,
        )

        data = await db.get(f"zone_assignment:{device_id}")
        if data:
            return data, f"zone_assignment:{device_id}"

        data = await db.get(f"zone_assignment:cert:{device_id}")
        if data:
            return data, f"zone_assignment:cert:{device_id}"

        normalized_mac = validate_mac_address(device_id)
        if normalized_mac:
            mac_clean = normalized_mac.replace(":", "")
            for zone_id in list(self._zones):
                for candidate in (mac_clean, mac_clean.upper()):
                    key = f"zone_assignment:{candidate}_{zone_id}"
                    data = await db.get(key)
                    if data and data.get("zone_id") == zone_id:
                        return data, key

        cursor = 0
        while True:
            cursor, keys = await db.scan(cursor, match="zone_assignment:*", count=100)
            for key in keys:
                data = await db.get(key)
                if not data:
                    continue
                if data.get("assignment_id") == device_id:
                    return data, key
                if normalized_mac:
                    record_mac = validate_mac_address(str(data.get("device_mac") or ""))
                    if record_mac == normalized_mac:
                        return data, key
            if cursor == 0:
                break
        return None, None

    async def _update_flat_mode_dhcp_hosts(
        self, zone_id: str, *, strict: bool = False
    ) -> bool:
        try:
            from ..models import NetworkTopology

            topology_data = await db.get("system:network_topology")
            if (
                not topology_data
                or topology_data.get("mode") != NetworkTopology.FLAT_NETWORK.value
            ):
                return False

            from .dhcp_service import DHCPService

            dhcp_svc = DHCPService()
            await dhcp_svc.generate_flat_mode_hosts(zone_id, raise_on_error=strict)
            return True
        except Exception as e:
            self._logger.warning(
                f"Failed to update flat mode DHCP hosts for {zone_id}: {e}"
            )
            if strict:
                raise
            return False

    async def migrate_certificate_assignments(self) -> None:
        try:
            keys = []
            cursor = 0
            while True:
                cursor, batch = await db.scan(
                    cursor, match="zone_assignment:cert:*", count=100
                )
                keys.extend(batch)
                if cursor == 0:
                    break
            migrated = 0

            for key in keys:
                data = await db.get(key)
                if data and "device_mac" not in data:
                    data["device_mac"] = None
                    if "assignment_type" not in data:
                        data["assignment_type"] = "certificate"
                    await db.set(key, data)
                    migrated += 1

            if migrated > 0:
                self._logger.info(
                    f"Migrated {migrated} certificate assignment(s) to new format"
                )

        except Exception as e:
            self._logger.warning(f"Certificate assignment migration skipped: {e}")


__all__ = ["DeviceService"]
