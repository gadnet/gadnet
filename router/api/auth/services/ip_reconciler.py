#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from functools import cached_property
from ipaddress import IPv6Address
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from ...core.database import db
from ...core.db_utils.constants import mac_from_cert_binding_key
from ...core.exceptions import StorageError
from ...infrastructure.logging.logger_factory import get_logger
from ...network.zones.utils import (
    FLAT_HOSTS_RECONCILE_PENDING,
    flat_hosts_reconcile_key,
    ip_in_range,
    ipv6_in_subnet,
)
from ..security_lock import ADDRESS_RECONCILIATION_LOCK_KEY, security_lock

if TYPE_CHECKING:
    from ...network.zones.services.dhcp_service import DHCPService

_logger = get_logger(__name__)


def _get_zone_range(zone_info: dict) -> tuple[str | None, str | None]:
    range_start = zone_info.get("dhcp_range_start") or zone_info.get(
        "flat_mode_ip_start"
    )
    range_end = zone_info.get("dhcp_range_end") or zone_info.get("flat_mode_ip_end")
    return range_start, range_end


def _get_zone_v6_subnet(zone_info: dict) -> str | None:
    if not zone_info.get("ipv6_enabled", False):
        return None
    return zone_info.get("subnet_v6") or None


async def _detect_flat_mode() -> bool:
    from ...network.services.topology_detector import TOPOLOGY_REDIS_KEY
    from ...network.zones import zone_manager
    from ...network.zones.models import NetworkTopology

    topology = zone_manager.live_topology
    if topology is not None:
        return topology == NetworkTopology.FLAT_NETWORK
    topology_data = await db.get(TOPOLOGY_REDIS_KEY)
    return (
        isinstance(topology_data, dict)
        and topology_data.get("mode") == NetworkTopology.FLAT_NETWORK.value
    )


class IPReconciler:

    LOCK_KEY = ADDRESS_RECONCILIATION_LOCK_KEY

    _IPV6_BLOCK_HASH_KEY = "reconciler:zone_hash:ipv6:block"

    FORCE_RELEASE_AFTER_ATTEMPTS = 2
    _UNRELEASABLE_ESCALATE_AFTER = 5
    _STUCK_COUNTER_TTL = 1800

    def __init__(self):
        self._logger = get_logger(__name__)
        self._scan_stats: dict[str, int] = {}

    def _record_scan(self, pattern: str, matched: int) -> None:
        self._scan_stats[pattern] = self._scan_stats.get(pattern, 0) + matched

    def _format_scan_stats(self) -> str:
        if not self._scan_stats:
            return ""
        parts = " ".join(f"{k}={v}" for k, v in sorted(self._scan_stats.items()))
        return f" scans[{parts}]"

    def _reset_scan_stats(self) -> None:
        self._scan_stats = {}

    @staticmethod
    def _slow_pass_threshold_seconds() -> float:
        try:
            from ...core.config import _get_system_value

            return float(_get_system_value("IP_RECONCILER_MAX_PASS_SECONDS", "60"))
        except Exception:
            return 60.0

    @staticmethod
    def _stuck_key(mac: str) -> str:
        return f"ip_reconciler:stuck:{mac.lower()}"

    async def _bump_stuck_counter(self, mac: str) -> int:
        key = self._stuck_key(mac)
        raw = await db.get(key)
        try:
            count = (int(raw) + 1) if raw is not None else 1
        except (TypeError, ValueError):
            count = 1
        await db.set(key, count, expire=self._STUCK_COUNTER_TTL)
        return count

    async def _clear_stuck_counter(self, mac: str) -> None:
        await db.delete(self._stuck_key(mac))

    _NUDGE_ONCE_TTL = 360

    async def _nudge_once(self, mac: str) -> bool:
        key = f"ip_reconciler:nudged:{mac.lower()}"
        if await db.get(key):
            return False
        await db.set(key, "1", expire=self._NUDGE_ONCE_TTL)
        return True

    async def _ensure_cross_bridge_grant(self, mac: str, lease_ip: str) -> bool:
        try:
            if await db.get(f"cross_bridge_admin:{lease_ip}"):
                return False
            from .zone_assigner import zone_assigner

            created = await zone_assigner._create_cross_bridge_admin_rules(
                lease_ip, mac
            )
            if created:
                self._logger.info(
                    f"IP-RECONCILER[A]: re-minted cross-bridge admin grants for "
                    f"{mac} at transitional {lease_ip} (no record found)"
                )
            return bool(created)
        except Exception as xb_err:
            self._logger.warning(
                f"IP-RECONCILER[A]: cross-bridge self-heal for {mac} at "
                f"{lease_ip} failed: {xb_err}"
            )
            return False

    @classmethod
    def _classify_force_release(
        cls,
        lease_ip: str,
        stuck_count: int,
        setup_pool_start: str,
        setup_pool_end: str,
    ) -> tuple[bool, str]:
        if ip_in_range(lease_ip, setup_pool_start, setup_pool_end):
            return True, "stale setup-pool lease"
        if stuck_count >= cls.FORCE_RELEASE_AFTER_ATTEMPTS:
            return True, f"stuck {cls.FORCE_RELEASE_AFTER_ATTEMPTS}+ passes"
        return False, ""

    LAST_PASS_KEY = "ip_reconciler:last_pass_ts"

    def _min_gap_seconds(self) -> int:
        try:
            from ...core.config import get_config

            return int(get_config().network.IP_RECONCILER_MIN_GAP_SECONDS)
        except Exception:
            return 120

    async def run_once(self, force: bool = False) -> None:
        try:
            async with security_lock(self.LOCK_KEY, timeout=0):
                if not force and await self._within_pass_cooldown():
                    return
                try:
                    await self._reconcile_all()
                except Exception as error:
                    self._logger.error(f"IP reconciler error: {error}", exc_info=True)
                finally:
                    self._reset_scan_stats()
                    try:
                        await db.set(self.LAST_PASS_KEY, time.time(), expire=3600)
                    except Exception as error:
                        self._logger.debug(
                            f"IP reconciler cooldown write failed: {error}"
                        )
        except TimeoutError:
            self._logger.debug("IP reconciler already running, skipping")
        except OSError as error:
            self._logger.warning(f"IP reconciler lock unavailable: {error}")

    async def _within_pass_cooldown(self) -> bool:
        try:
            last_ts = await db.get(self.LAST_PASS_KEY)
            if last_ts is not None:
                gap = time.time() - float(last_ts)
                min_gap = self._min_gap_seconds()
                if 0 <= gap < min_gap:
                    self._logger.debug(
                        f"IP reconciler min-gap: last pass {gap:.0f}s ago"
                    )
                    return True
        except (OSError, RuntimeError, TypeError, ValueError) as error:
            self._logger.debug(f"IP reconciler cooldown could not be read: {error}")
        return False

    PHASE_TIMEOUT = 90

    def _max_pass_seconds(self) -> int:
        try:
            from ...core.config import get_config

            return int(get_config().network.IP_RECONCILER_MAX_PASS_SECONDS)
        except Exception:
            return 60

    async def _reconcile_all(self) -> None:
        from ...certificates.network.revocation_recovery import recover_revocations
        from ...network.zones import zone_manager
        from ...network.zones.services.dhcp_service import DHCPService

        t0 = time.monotonic()
        deadline = t0 + self._max_pass_seconds()
        self._phase_a_macs: set[str] = set()
        aborted = False

        def _phase_budget(label: str) -> float | None:
            nonlocal aborted
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                aborted = True
                self._logger.warning(
                    f"IP-RECONCILER[{label}]: pass budget exhausted, "
                    "skipping remaining phases"
                )
                return None
            return min(float(self.PHASE_TIMEOUT), remaining)

        phase_timings: dict[str, float] = {}

        async def _run_phase(label: str, coro: Any) -> None:
            if aborted:
                coro.close()
                return
            budget = _phase_budget(label)
            if budget is None:
                coro.close()
                return
            phase_t0 = time.monotonic()
            try:
                await asyncio.wait_for(coro, timeout=budget)
            except TimeoutError:
                self._logger.warning(f"IP-RECONCILER[{label}]: phase timed out")
            finally:
                phase_timings[label] = time.monotonic() - phase_t0

        if zone_manager.topology_recovery_required:
            self._logger.debug("IP reconciliation deferred until topology is recovered")
            await _run_phase("revocation", recover_revocations())
            return

        is_flat = await _detect_flat_mode()
        dhcp_svc = DHCPService()
        from ...network.zones.services.application_recovery import recover

        if zone_manager.device_service is not None:
            await _run_phase("zone_application", recover(zone_manager.device_service))

        await _run_phase("revocation", recover_revocations())

        await _run_phase("A", self._reconcile_admin_devices(is_flat, dhcp_svc))

        await _run_phase("B", self._reconcile_zones(is_flat, dhcp_svc))

        await _run_phase("C", self._reconcile_cert_assignments(is_flat, dhcp_svc))

        await _run_phase("D", self._resume_pending_migrations())

        await _run_phase("E", self._reconcile_ipv6_zones(is_flat))

        self._log_reconcile_pass(t0, phase_timings, aborted)
        self._reset_scan_stats()

    def _log_reconcile_pass(
        self, started_at: float, phase_timings: dict[str, float], aborted: bool
    ) -> None:
        elapsed = time.monotonic() - started_at
        suffix = " (ABORTED on pass budget)" if aborted else ""
        breakdown = " ".join(f"{k}={v:.2f}s" for k, v in sorted(phase_timings.items()))
        scans = self._format_scan_stats()

        message = (
            f"IP-RECONCILER: pass complete in {elapsed:.2f}s{suffix} "
            f"[{breakdown}]{scans}"
        )
        if elapsed >= self._slow_pass_threshold_seconds():
            self._logger.warning(
                f"{message} — exceeds IP_RECONCILER_MAX_PASS_SECONDS="
                f"{self._slow_pass_threshold_seconds():.0f}s"
            )
        else:
            self._logger.info(message)

    async def _reconcile_admin_devices(
        self, is_flat: bool, dhcp_svc: DHCPService
    ) -> None:
        from ...core.admin_state import is_admin_configured
        from ...core.config import get_config

        if not await is_admin_configured():
            return

        pattern = "cert_ip_binding:device:*"
        keys = await db.keys(pattern, user_context=None)
        self._record_scan(pattern, len(keys))
        if not keys:
            return

        repaired_zones: set[str] = set()
        leases = await self._collect_admin_leases(
            dhcp_svc, keys, await db.mget(keys), repaired_zones
        )
        if not leases:
            return

        net_cfg = get_config().network
        release_checks: list[tuple[str, str, int, str]] = []
        for zone, mac, lease_ip, count in leases:
            should_release, reason = self._classify_force_release(
                lease_ip,
                count,
                net_cfg.SETUP_LAN_DHCP_START,
                net_cfg.SETUP_LAN_DHCP_END,
            )
            if should_release:
                repaired_zones.add(zone)
            release_checks.append((mac, lease_ip, count, reason))

        if is_flat:
            for zone_id in sorted(repaired_zones):
                try:
                    await dhcp_svc.generate_flat_mode_hosts(
                        zone_id, raise_on_error=True
                    )
                except Exception as error:
                    self._logger.warning(
                        f"IP-RECONCILER[A]: DHCP host generation failed for {zone_id}: {error}"
                    )
                    return

        if await self._reload_admin_dhcp(dhcp_svc):
            await self._release_admin_leases(dhcp_svc, release_checks)

    async def _collect_admin_leases(
        self,
        dhcp_svc: DHCPService,
        keys: list[str],
        bindings: list[Any],
        repaired_zones: set[str],
    ) -> list[tuple[str, str, str, int]]:
        zones: dict[str, tuple[str | None, str | None]] = {}
        leases: list[tuple[str, str, str, int]] = []
        failures = 0
        for key, binding in zip(keys, bindings):
            if failures >= self.MAX_PHASE_FAILURES:
                self._logger.error(
                    f"IP-RECONCILER[A]: aborting after {failures} preparation failures"
                )
                break
            if not isinstance(binding, dict) or not (zone_id := binding.get("zone")):
                continue

            mac = binding.get("mac_address")
            cert_serial = binding.get("certificate_serial")
            if not mac and cert_serial:
                mac = await dhcp_svc._find_mac_for_cert(cert_serial)
            if not mac:
                self._logger.error(f"IP-RECONCILER[A]: cannot resolve a MAC for {key}")
                failures += 1
                continue

            if zone_id not in zones:
                info = await db.get(f"network_zone:{zone_id}")
                zones[zone_id] = (
                    _get_zone_range(info) if isinstance(info, dict) else (None, None)
                )
            first_ip, last_ip = zones[zone_id]
            if not first_ip or not last_ip:
                continue

            lease_ip = await self._get_lease_ip(mac, dhcp_svc)
            if not lease_ip:
                continue
            if ip_in_range(lease_ip, first_ip, last_ip):
                await self._clear_stuck_counter(mac)
                continue
            if await self._is_device_in_transition(
                mac, key.removeprefix("cert_ip_binding:device:")
            ):
                continue

            self._phase_a_macs.add(mac)
            if zone_id == "admin":
                await self._ensure_cross_bridge_grant(mac, lease_ip)

            if cert_serial:
                try:
                    reservation_ready = await self._fix_admin_static_ip(
                        cert_serial,
                        mac,
                        binding.get("username", ""),
                        zone_id,
                        first_ip,
                        last_ip,
                        repaired_zones,
                    )
                except Exception as error:
                    self._logger.warning(
                        f"IP-RECONCILER[A]: reservation repair failed for {mac}: {error}"
                    )
                    reservation_ready = False
                if not reservation_ready:
                    failures += 1
                    continue

            leases.append((zone_id, mac, lease_ip, await self._bump_stuck_counter(mac)))
        return leases

    async def _reload_admin_dhcp(self, dhcp_svc: DHCPService) -> bool:
        try:
            if await dhcp_svc.reload_dnsmasq():
                return True
        except Exception as error:
            self._logger.warning(f"IP-RECONCILER[A]: dnsmasq reload failed: {error}")
            return False
        self._logger.warning("IP-RECONCILER[A]: dnsmasq reload was unconfirmed")
        return False

    async def _release_admin_leases(
        self, dhcp_svc: DHCPService, leases: list[tuple[str, str, int, str]]
    ) -> None:
        for mac, lease_ip, stuck_count, reason in leases:
            pin_present = await dhcp_svc.verify_admin_pin_present(mac, "admin")
            self._logger.info(
                f"IP-RECONCILER[A-DIAG] mac={mac} lease_ip={lease_ip} "
                f"pin_present={pin_present} stuck_count={stuck_count} "
                f"classify={reason or 'hold'}"
            )
            if not reason:
                continue

            if not pin_present:
                if not await dhcp_svc.ensure_admin_pin(mac):
                    self._logger.error(
                        f"IP-RECONCILER[A]: admin pin still absent for {mac}"
                    )
                    await self._bump_stuck_counter(mac)
                    continue
                if not await self._reload_admin_dhcp(dhcp_svc):
                    return

            try:
                released = await dhcp_svc.release_and_remove_lease(
                    mac, lease_ip_hint=lease_ip, expected_ip=lease_ip
                )
            except Exception as error:
                self._logger.warning(
                    f"IP-RECONCILER[A]: forced release failed for {mac}: {error}"
                )
                continue
            if released:
                nudge = await dhcp_svc.nudge_client_redhcp(mac, lease_ip)
                await self._clear_stuck_counter(mac)
                self._logger.info(
                    f"IP-RECONCILER[A]: released {lease_ip} for {mac} ({reason}); nudge={nudge}"
                )
            elif reason == "stale setup-pool lease" and await self._nudge_once(mac):
                nudge = await dhcp_svc.nudge_client_redhcp(mac, lease_ip)
                self._logger.info(
                    f"IP-RECONCILER[A]: no releasable setup lease for {mac}; nudge={nudge}"
                )
            elif stuck_count >= self._UNRELEASABLE_ESCALATE_AFTER:
                await self._clear_stuck_counter(mac)
                self._logger.warning(
                    f"IP-RECONCILER[A]: no releasable lease for {mac} at {lease_ip} "
                    f"after {stuck_count} passes; verify its certificate binding"
                )

    async def _reconcile_zones(self, is_flat: bool, dhcp_svc: DHCPService) -> None:
        assignments = await self._load_mac_zone_assignments()
        zone_cache = await self._load_reconcile_zones(assignments, is_flat)

        isolation_wrong_ip = False
        for zone, devices in assignments.items():
            info = zone_cache.get(zone)
            if not info:
                continue
            first_ip, last_ip = _get_zone_range(info)
            if not first_ip or not last_ip:
                continue
            stale = await self._count_stale_zone_leases(
                zone, devices, first_ip, last_ip
            )
            if zone == "isolation" and stale:
                isolation_wrong_ip = True

        try:
            from ...network.zones import zone_manager

            if zone_manager._firewall_svc:
                await zone_manager._firewall_svc.reconcile_isolation_rules(
                    pending_only=not isolation_wrong_ip
                )
        except Exception as error:
            self._logger.warning(f"IP-RECONCILER[B]: isolation rebuild failed: {error}")

        if is_flat and zone_cache:
            await self._reconcile_flat_zone_hosts(dhcp_svc, assignments, zone_cache)

    async def _load_mac_zone_assignments(self) -> dict[str, list[dict]]:
        assignments: dict[str, list[dict]] = {}
        for entry in await self._load_active_mac_assignments():
            if zone := entry.get("zone_id"):
                assignments.setdefault(zone, []).append(entry)
        return assignments

    @staticmethod
    async def _load_active_mac_assignments() -> list[dict]:
        assignment_keys: list[str] = []
        cursor = 0
        while True:
            cursor, keys = await db.scan(cursor, match="zone_assignment:*", count=100)
            assignment_keys.extend(
                key for key in keys if ":cert:" not in key and ":device:" not in key
            )
            if cursor == 0:
                break
        return [
            entry
            for entry in await db.mget(assignment_keys)
            if isinstance(entry, dict) and entry.get("is_active", True)
        ]

    @staticmethod
    async def _load_reconcile_zones(
        assignments: dict[str, list[dict]], is_flat: bool
    ) -> dict[str, dict]:
        prefix = "network_zone:"
        keys = dict.fromkeys(f"{prefix}{zone}" for zone in assignments)
        if is_flat:
            indexed = await db.smembers("index:network_zone")
            for member in indexed or await db.keys(f"{prefix}*"):
                key = member.decode() if isinstance(member, bytes) else member
                if isinstance(key, str) and key.startswith(prefix):
                    keys[key] = None
        return {
            key.removeprefix(prefix): info
            for key, info in zip(keys, await db.mget(list(keys)))
            if isinstance(info, dict)
        }

    async def _reconcile_flat_zone_hosts(
        self,
        dhcp_svc: DHCPService,
        assignments: dict[str, list[dict]],
        zone_cache: dict[str, dict],
    ) -> None:
        keys = [flat_hosts_reconcile_key(zone) for zone in zone_cache]
        applied = await db.mget(keys)
        prepared: dict[str, str] = {}
        pending = FLAT_HOSTS_RECONCILE_PENDING
        for (zone, info), key, previous in zip(zone_cache.items(), keys, applied):
            digest = self._zone_assignment_digest(assignments.get(zone, []), info)
            if previous == digest:
                continue
            try:
                if previous != pending and not await db.set(key, pending, expire=86400):
                    self._logger.warning(
                        f"IP-RECONCILER[B]: could not mark {zone} pending"
                    )
                    continue
                await dhcp_svc.generate_flat_mode_hosts(zone, raise_on_error=True)
            except Exception as error:
                self._logger.warning(
                    f"IP-RECONCILER[B]: DHCP host preparation failed for {zone}: {error}"
                )
                continue
            prepared[key] = digest
        if not prepared:
            return

        try:
            if not await dhcp_svc.reload_dnsmasq():
                self._logger.warning("IP-RECONCILER[B]: dnsmasq reload was unconfirmed")
                return
        except Exception as error:
            self._logger.warning(f"IP-RECONCILER[B]: dnsmasq reload failed: {error}")
            return

        for key, digest in prepared.items():
            try:
                if await db.set(key, digest, expire=86400):
                    continue
            except (OSError, RuntimeError, StorageError) as error:
                self._logger.warning(
                    f"IP-RECONCILER[B]: applied hash write failed for {key}: {error}"
                )
                continue
            self._logger.warning(
                f"IP-RECONCILER[B]: applied hash write unconfirmed for {key}"
            )

    async def _count_stale_zone_leases(
        self, zone: str, assignments: list[dict], first_ip: str, last_ip: str
    ) -> int:
        mac_to_uuid = {
            entry["device_mac"]: entry.get("device_uuid")
            for entry in assignments
            if entry.get("device_mac") and entry["device_mac"] not in self._phase_a_macs
        }
        if not mac_to_uuid:
            return 0
        leases = await db.mget([f"dhcp_lease:{mac}" for mac in mac_to_uuid])
        stale = 0
        for mac, lease in zip(mac_to_uuid, leases):
            current_ip = lease.get("ip_address") if isinstance(lease, dict) else None
            if not current_ip or ip_in_range(current_ip, first_ip, last_ip):
                continue
            if await self._is_device_in_transition(mac, mac_to_uuid[mac]):
                continue
            self._logger.info(
                f"IP-RECONCILER[B]: {mac} at {current_ip} is outside zone '{zone}' "
                f"range {first_ip}-{last_ip}; awaiting DHCP renewal"
            )
            stale += 1
        return stale

    _CERT_RELOAD_PENDING_KEY = "reconciler:zone_hash:certificate:reload_pending"

    async def _reconcile_cert_assignments(
        self, is_flat: bool, dhcp_svc: DHCPService
    ) -> None:
        assignments = await self._load_cert_zone_assignments()
        pending = [
            serial
            for serial, entry in assignments.items()
            if entry.get("pending_dhcp_zones")
        ]
        if pending:
            from ...network.zones import zone_manager

            if zone_manager.device_service is not None:
                for serial in pending:
                    try:
                        await zone_manager.device_service.retry_pending_certificate_dhcp(
                            serial
                        )
                    except Exception as error:
                        self._logger.warning(
                            f"IP-RECONCILER[C]: certificate DHCP retry failed: {error}"
                        )
        affected_zones = await self._find_cert_zone_mismatches(assignments, dhcp_svc)
        if is_flat:
            await self._refresh_cert_zone_hosts(affected_zones, dhcp_svc)
        elif affected_zones:
            await self._reload_cert_zone_hosts(dhcp_svc)

    @staticmethod
    async def _load_cert_zone_assignments() -> dict[str, dict]:
        prefix = "zone_assignment:cert:"
        keys: dict[str, None] = {}
        cursor = 0
        while True:
            cursor, page = await db.scan(cursor, match=f"{prefix}*", count=100)
            keys.update(dict.fromkeys(page))
            if cursor == 0:
                break
        assignments: dict[str, dict] = {}
        for key, data in zip(keys, await db.mget(list(keys))):
            if not isinstance(data, dict) or not data.get("is_active", True):
                continue
            zone = data.get("zone_id")
            serial = key.removeprefix(prefix)
            if (
                serial
                and isinstance(zone, str)
                and zone
                and data.get("certificate_serial", "") in ("", serial)
            ):
                assignments[serial] = data
        return assignments

    async def _latest_cert_macs(self, serials: set[str]) -> dict[str, tuple[str, str]]:
        keys = await db.keys("mac_cert_binding:*", user_context=None)
        self._record_scan("mac_cert_binding:*", len(keys))
        macs = {key: mac for key in keys if (mac := mac_from_cert_binding_key(key))}
        latest: dict[str, tuple[str, str]] = {}
        for mac, binding in zip(macs.values(), await db.mget(list(macs))):
            if not isinstance(binding, dict):
                continue
            serial = binding.get("certificate_serial")
            if not isinstance(serial, str) or serial not in serials:
                continue
            created_at = str(binding.get("created_at") or "")
            if serial not in latest or created_at > latest[serial][1]:
                latest[serial] = (mac, created_at)
        return latest

    async def _find_cert_zone_mismatches(
        self, assignments: dict[str, dict], dhcp_svc: DHCPService
    ) -> set[str]:
        if not assignments:
            return set()
        latest = await self._latest_cert_macs(set(assignments))
        zone_ids = list(dict.fromkeys(data["zone_id"] for data in assignments.values()))
        zone_rows = await db.mget([f"network_zone:{zone}" for zone in zone_ids])
        ranges = {
            zone: _get_zone_range(info)
            for zone, info in zip(zone_ids, zone_rows)
            if isinstance(info, dict)
        }
        affected_zones: set[str] = set()
        for serial, data in assignments.items():
            mac = latest[serial][0] if serial in latest else data.get("mac_address")
            if not mac or mac in self._phase_a_macs:
                continue
            zone = data["zone_id"]
            first_ip, last_ip = ranges.get(zone, (None, None))
            if not first_ip or not last_ip:
                continue
            lease_ip = await self._get_lease_ip(mac, dhcp_svc)
            if not lease_ip or ip_in_range(lease_ip, first_ip, last_ip):
                continue
            if await self._is_device_in_transition(mac, data.get("device_uuid")):
                continue
            self._logger.info(
                f"IP-RECONCILER[C]: {mac} at {lease_ip} is outside "
                f"zone '{zone}' range {first_ip}-{last_ip}; awaiting DHCP renewal"
            )
            affected_zones.add(zone)
        return affected_zones

    async def _refresh_cert_zone_hosts(
        self, zones: set[str], dhcp_svc: DHCPService
    ) -> None:
        key = self._CERT_RELOAD_PENDING_KEY
        was_pending = await db.get(key) == "pending"
        if not zones and not was_pending:
            return

        if not was_pending and not await db.set(key, "pending", expire=86400):
            self._logger.warning(
                "IP-RECONCILER[C]: could not mark dnsmasq reload pending"
            )
            return
        changed = False
        generation_failed = False
        for zone in sorted(zones):
            try:
                if await dhcp_svc.generate_flat_mode_hosts(zone, raise_on_error=True):
                    changed = True
            except Exception as error:
                generation_failed = True
                self._logger.warning(
                    f"IP-RECONCILER[C]: DHCP host generation failed for {zone}: {error}"
                )
        if (changed or was_pending) and not await self._reload_cert_zone_hosts(
            dhcp_svc
        ):
            return
        if not generation_failed and not await db.delete(key):
            self._logger.warning(
                "IP-RECONCILER[C]: could not clear pending dnsmasq reload"
            )

    async def _reload_cert_zone_hosts(self, dhcp_svc: DHCPService) -> bool:
        try:
            if await dhcp_svc.reload_dnsmasq():
                return True
            self._logger.warning("IP-RECONCILER[C]: dnsmasq reload was unconfirmed")
        except Exception as error:
            self._logger.warning(f"IP-RECONCILER[C]: dnsmasq reload failed: {error}")
        return False

    async def _resume_pending_migrations(self) -> None:
        try:
            pending_keys = await db.keys("pending_ip_migration:*", user_context=None)
            self._record_scan("pending_ip_migration:*", len(pending_keys))
            if not pending_keys:
                return

            self._logger.info(
                f"IP-RECONCILER[D]: Cleaning up {len(pending_keys)} stale "
                f"pending_ip_migration keys (Phase 2 migration removed)"
            )
            for key in pending_keys:
                await db.delete(key)

        except Exception as e:
            self._logger.warning(f"IP-RECONCILER[D]: Error cleaning migrations: {e}")

    _MIN_NEIGH_PARTS = 5

    @cached_property
    def _ipv6_boot_identity(self) -> str:
        try:
            with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as stream:
                if boot_id := stream.read(64).strip():
                    return boot_id
        except (OSError, UnicodeDecodeError):
            pass
        return uuid4().hex

    async def _reconcile_ipv6_zones(self, is_flat: bool) -> None:
        from ...core.config import get_config

        try:
            if not get_config().network.IPV6_ENABLED:
                return
        except Exception:
            return

        neighbors = await self._get_ipv6_neighbor_table()
        if neighbors is None:
            return
        blocks = await self._desired_ipv6_zone_blocks(neighbors)
        desired_hash = hashlib.sha256(
            json.dumps(
                [
                    3,
                    self._ipv6_boot_identity,
                    True,
                    [(addr, zone) for _, addr, zone in blocks],
                ]
            ).encode()
        ).hexdigest()
        key = self._IPV6_BLOCK_HASH_KEY
        stored_hash = await db.get(key)
        if stored_hash == desired_hash:
            return
        if stored_hash != "pending" and not await db.set(key, "pending", expire=86400):
            self._logger.warning("IP-RECONCILER[E]: could not invalidate applied hash")
            return
        if await self._apply_ipv6_zone_block_nft(blocks):
            if not await db.set(key, desired_hash, expire=86400):
                self._logger.warning("IP-RECONCILER[E]: could not record applied hash")
            self._logger.info(f"IP-RECONCILER[E]: applied {len(blocks)} IPv6 blocks")

    async def _desired_ipv6_zone_blocks(
        self, neighbors: dict[str, list[str]]
    ) -> list[tuple[str, str, str]]:
        if not neighbors:
            return []
        mac_to_zone = await self._build_mac_zone_lookup()
        zone_ids = list(
            dict.fromkeys(mac_to_zone[mac] for mac in neighbors if mac in mac_to_zone)
        )
        zone_rows = await db.mget([f"network_zone:{zone}" for zone in zone_ids])
        prefixes = {
            zone: info.get("ipv6_prefixes") or [_get_zone_v6_subnet(info)]
            for zone, info in zip(zone_ids, zone_rows)
            if isinstance(info, dict)
        }
        blocks: dict[str, tuple[str, str, str]] = {}
        for mac, addresses in sorted(neighbors.items()):
            zone = mac_to_zone.get(mac)
            if not zone or not (
                zone_prefixes := [p for p in prefixes.get(zone, []) if p]
            ):
                continue
            for raw in addresses:
                try:
                    addr = IPv6Address(raw)
                except ValueError:
                    continue
                if addr.is_link_local or addr.scope_id is not None:
                    continue
                address = addr.compressed
                if any(ipv6_in_subnet(address, prefix) for prefix in zone_prefixes):
                    continue
                blocks.setdefault(address, (mac, address, zone))
        return [blocks[addr] for addr in sorted(blocks)]

    async def _get_ipv6_neighbor_table(self) -> dict[str, list[str]] | None:
        from ...network.zones.utils import _execute_validated_command

        result: dict[str, list[str]] = {}
        try:
            returncode, stdout, _ = await _execute_validated_command(
                ["ip", "-6", "neigh", "show"], ignore_errors=True
            )
            if returncode != 0:
                return None

            for line in stdout.strip().splitlines():
                parts = line.split()
                if len(parts) < self._MIN_NEIGH_PARTS:
                    continue

                v6_addr = parts[0]
                try:
                    lladdr_idx = parts.index("lladdr")
                    mac = parts[lladdr_idx + 1].lower()
                except (ValueError, IndexError):
                    self._logger.debug(
                        "IP-RECONCILER[E]: Skipping neigh line (no lladdr)"
                    )
                    continue

                state = parts[-1].upper()
                if state not in ("REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"):
                    continue

                result.setdefault(mac, []).append(v6_addr)

        except Exception as e:
            self._logger.warning(
                f"IP-RECONCILER[E]: Failed to read IPv6 neighbor table: {e}"
            )
            return None

        return result

    async def _build_mac_zone_lookup(self) -> dict[str, str]:
        result: dict[str, str] = {}

        for data in await self._load_active_mac_assignments():
            mac = data.get("device_mac")
            zone = data.get("zone_id")
            if isinstance(mac, str) and mac and isinstance(zone, str) and zone:
                result[mac.lower()] = zone

        cert_keys = await db.keys("mac_cert_binding:*", user_context=None)
        self._record_scan("mac_cert_binding:*", len(cert_keys))
        if cert_keys:
            cert_data = await db.mget(cert_keys)
            for key, data in zip(cert_keys, cert_data):
                if not data or not isinstance(data, dict):
                    continue
                mac = mac_from_cert_binding_key(key) or ""
                zone_id = data.get("zone", "")
                if mac and zone_id:
                    result[mac] = zone_id

        return result

    @staticmethod
    def ipv6_zone_block_rules(blocks: list[tuple[str, str, str]]) -> list[str]:
        from ...network.netfilter.expr import ipv6, log_prefix

        rules: list[str] = []
        seen: set[str] = set()
        for _mac, v6_addr, zone_id in blocks:
            try:
                addr = ipv6(v6_addr)
            except ValueError:
                _logger.warning(
                    f"IP-RECONCILER[E]: skipping malformed IPv6 {v6_addr!r}"
                )
                continue
            if addr in seen:
                continue
            seen.add(addr)
            rules.append(
                f"ip6 saddr {addr} counter "
                f"{log_prefix(f'IPV6_ZONE_BLOCK_{zone_id}:')} level warn"
            )
            rules.append(f"ip6 saddr {addr} counter drop")
        return rules

    async def _apply_ipv6_zone_block_nft(
        self, blocks: list[tuple[str, str, str]]
    ) -> bool:
        from ...network.netfilter import names, nft

        try:
            await nft.replace_chain(
                names.IPV6_ZONE_BLOCK, self.ipv6_zone_block_rules(blocks)
            )
        except Exception as e:
            self._logger.warning(
                f"IP-RECONCILER[E]: Could not rewrite IPV6_ZONE_BLOCK: {e}"
            )
            return False
        return True

    async def _fix_admin_static_ip(
        self,
        cert_serial: str,
        mac_address: str,
        username: str,
        zone_id: str,
        range_start: str,
        range_end: str,
        repaired_zones: set[str],
    ) -> bool:
        reserved_data = await db.get(f"admin_static_ip:{cert_serial}")
        if not reserved_data or not isinstance(reserved_data, dict):
            return True

        reserved_ip = reserved_data.get("ip_address", "")
        if not reserved_ip:
            return True

        if ip_in_range(reserved_ip, range_start, range_end):
            return True

        self._logger.warning(
            f"IP-RECONCILER[A]: admin_static_ip for cert:{cert_serial[:16]}.. "
            f"has {reserved_ip} which is OUTSIDE zone '{zone_id}' range "
            f"{range_start}-{range_end} — re-reserving from correct range"
        )

        if not await db.delete(f"admin_static_ip:{cert_serial}"):
            return False
        await db.delete(f"static_ip_cert:{reserved_ip}")
        try:
            await db.srem("admin_static_ips:index", cert_serial)
        except Exception:
            pass

        from ...certificates.network import cert_ip_binding_manager

        new_ip = await cert_ip_binding_manager.reserve_static_ip_for_certificate(
            certificate_serial=cert_serial,
            mac_address=mac_address,
            username=username,
            lease_time=None,
            preferred_ip=None,
        )

        if new_ip and ip_in_range(new_ip, range_start, range_end):
            self._logger.info(
                f"IP-RECONCILER[A]: Fixed admin_static_ip for "
                f"cert:{cert_serial[:16]}.. — {reserved_ip} -> {new_ip}"
            )
            repaired_zones.add(zone_id)
            return True
        else:
            self._logger.error(
                f"IP-RECONCILER[A]: Failed to re-reserve static IP for "
                f"cert:{cert_serial[:16]}.. in zone '{zone_id}'"
            )
            return False

    MAX_PHASE_FAILURES = 10

    async def _is_device_in_transition(
        self, mac: str, device_uuid: str | None = None
    ) -> bool:
        dedup = await db.get(f"ip_zone_mismatch_fix:{mac}")
        if dedup:
            return True

        if device_uuid:
            token = await db.get(f"zone_transition:device:{device_uuid}")
            if token and isinstance(token, dict) and token.get("status") == "pending":
                return True

        return False

    @staticmethod
    def _zone_assignment_digest(assignments: list[dict], zone_info: dict) -> str:
        entries = sorted(
            (
                str(entry.get("assignment_id") or ""),
                str(entry.get("device_mac") or ""),
                str(entry.get("zone_id") or ""),
                str(entry.get("static_ip") or ""),
                bool(entry.get("is_active", True)),
            )
            for entry in assignments
        )
        zone_range = (
            zone_info.get("flat_mode_ip_start") or zone_info.get("dhcp_range_start"),
            zone_info.get("flat_mode_ip_end") or zone_info.get("dhcp_range_end"),
        )
        payload = json.dumps([2, zone_range, entries])
        return hashlib.sha256(payload.encode()).hexdigest()

    async def _get_lease_ip(
        self, mac: str, dhcp_svc: DHCPService | None = None
    ) -> str | None:
        if dhcp_svc is not None:
            return await dhcp_svc.current_lease_ip(mac)
        lease = await db.get(f"dhcp_lease:{mac}")
        if lease and isinstance(lease, dict):
            return lease.get("ip_address")
        return None
