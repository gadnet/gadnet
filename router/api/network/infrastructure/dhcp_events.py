#!/usr/bin/env python3

import asyncio
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator

from api.infrastructure.validation.validators.unified import (
    validate_ip_address,
    validate_mac_address,
)

from ...core.database import db
from ...core.database_keys import DatabaseKeys
from ...core.db_utils.constants import (
    mac_cert_binding_cid_key,
    mac_cert_binding_key,
)
from ...core.exceptions import NetworkError, StorageError
from ...infrastructure.logging.logger_factory import get_module_logger
from ...network.utilities import get_client_ip
from .lease_lookup import LEASE_EVENT_STAMP, has_newer_lease_event, lease_release_key

_CERT_ASSIGNMENT_SCAN_COUNT = 500

_audit_silent_logger = get_module_logger(__name__)


def _stored_hostname_is_placeholder(hostname: str | None) -> bool:
    from ...devices.identity import is_router_generated_hostname

    return (
        not hostname or hostname == "unknown" or is_router_generated_hostname(hostname)
    )


def _hostname_is_printer(hostname: str | None) -> bool:
    if not hostname:
        return False
    try:
        from api.devices.manager import (
            _HOSTNAME_TYPE_PATTERNS,
            _PRINTER_FACTORY_HOSTNAME,
            hostname_matches_keywords,
        )

        return bool(
            _PRINTER_FACTORY_HOSTNAME.match(hostname.strip())
        ) or hostname_matches_keywords(
            hostname, _HOSTNAME_TYPE_PATTERNS.get("printer", [])
        )
    except Exception:  # noqa: BLE001
        return False


def _fingerprint_collection_enabled() -> bool:
    try:
        from api.core.config import get_config

        return bool(get_config().network.DEVICE_FINGERPRINT_COLLECTION_ENABLED)
    except Exception:  # noqa: BLE001
        return True


def _merge_fingerprint(
    record: dict,
    *,
    mac: str,
    client_id: str | None,
    vendor_class: str | None,
    requested_options: str | None,
) -> bool:
    from ...devices.device_fingerprint import compute_dhcp_fingerprint

    existing = record.get("fingerprint")
    fingerprint: dict = dict(existing) if isinstance(existing, dict) else {}
    changed = False

    vclass = (vendor_class or "").strip()[:255] or None
    if vclass and fingerprint.get("dhcp_vendor_class") != vclass:
        fingerprint["dhcp_vendor_class"] = vclass
        changed = True

    plist = ",".join(
        p.strip() for p in (requested_options or "").split(",") if p.strip().isdigit()
    )
    if plist and fingerprint.get("dhcp_param_list") != plist:
        fingerprint["dhcp_param_list"] = plist
        changed = True

    cid_present = bool((client_id or "").strip())
    if cid_present and not fingerprint.get("dhcp_client_id_present"):
        fingerprint["dhcp_client_id_present"] = True
        changed = True

    fp = compute_dhcp_fingerprint(
        mac=mac,
        client_id=client_id,
        hostname=record.get("hostname"),
        vendor_class=fingerprint.get("dhcp_vendor_class"),
        nic_vendor=record.get("nic_vendor") or record.get("vendor"),
    )
    if fp and fingerprint.get("dhcp_fp") != fp:
        fingerprint["dhcp_fp"] = fp
        changed = True
    if fp and record.get("dhcp_fp") != fp:
        record["dhcp_fp"] = fp
        changed = True

    if changed or (fingerprint and existing is None):
        fingerprint["last_updated"] = datetime.now(UTC).isoformat()
        record["fingerprint"] = fingerprint
        changed = True
    return changed


dhcp_events_router = APIRouter(prefix="/internal/dhcp", tags=["internal"])

_BACKGROUND_TASKS: set[asyncio.Task] = set()


async def _ensure_lease_isolation_fingerprint(
    mac_address: str,
    client_id: str | None,
    hostname: str | None,
    device_info_key: str,
    device_info: Any,
) -> str | None:
    fp: str | None = None
    nic_vendor = None
    if isinstance(device_info, dict):
        stored = device_info.get("fingerprint")
        if isinstance(stored, dict):
            fp = stored.get("dhcp_fp") or None
        fp = fp or device_info.get("dhcp_fp") or None
        nic_vendor = device_info.get("nic_vendor") or device_info.get("vendor")

    if not fp:
        from ...devices.device_fingerprint import compute_dhcp_fingerprint

        fp = compute_dhcp_fingerprint(
            mac=mac_address,
            client_id=client_id,
            hostname=hostname,
            nic_vendor=nic_vendor,
        )
        if not fp:
            return None
        if isinstance(device_info, dict) and device_info.get("dhcp_fp") != fp:
            device_info["dhcp_fp"] = fp
            await db.set(device_info_key, device_info)
    return fp


async def _record_certificate_mac_match(binding_key: str, cert_serial: str) -> None:
    existing = await db.get(binding_key)
    updated = existing if isinstance(existing, dict) else {}
    updated["certificate_serial"] = cert_serial
    updated["created_at"] = _binding_stamp()
    await db.set(binding_key, updated, expire=86400 * 30)


def _same_mac(a: object, b: object) -> bool:
    if not isinstance(a, str) or not isinstance(b, str):
        return False

    def compact(mac: str) -> str:
        return "".join(ch for ch in mac.lower() if ch in "0123456789abcdef")

    return bool(compact(a)) and compact(a) == compact(b)


def _spawn_bg(coro, name: str) -> asyncio.Task:
    from ...infrastructure.tasks import spawn_bg as _spawn_bg_impl

    return _spawn_bg_impl(coro, name, registry=_BACKGROUND_TASKS, module_name=__name__)


_DNS_REAPPLY_PENDING = False
_DNS_REAPPLY_DELAY_SECONDS = 2.0


def _schedule_dns_reapply_coalesced() -> None:
    global _DNS_REAPPLY_PENDING
    if _DNS_REAPPLY_PENDING:
        return

    async def _run() -> None:
        global _DNS_REAPPLY_PENDING
        try:
            await asyncio.sleep(_DNS_REAPPLY_DELAY_SECONDS)
        finally:
            _DNS_REAPPLY_PENDING = False
        from ...auth.roles.store import schedule_dns_reapply

        schedule_dns_reapply("lease_address")

    coro = _run()
    try:
        _spawn_bg(coro, "dns_reapply:lease_address")
        _DNS_REAPPLY_PENDING = True
    except RuntimeError:
        coro.close()


def _invalidate_device_caches() -> None:
    log = get_module_logger(__name__)
    try:
        from ...devices import device_manager

        device_manager.invalidate_devices_cache()
    except Exception:
        log.warning(
            "device-list cache invalidation failed after lease event",
            exc_info=True,
        )
    try:
        from ...admin.pwa import invalidate_dashboard_cache

        invalidate_dashboard_cache(panels=["device_stats"])
    except Exception:
        log.warning(
            "device_stats panel invalidation failed after lease event",
            exc_info=True,
        )


class DhcpEventResponse(BaseModel):
    success: bool
    action: str
    mac: str
    ip: str


class DhcpLeasesResponse(BaseModel):
    success: bool
    count: int
    leases: list[dict[str, Any]]


class DHCPEvent(BaseModel):

    action: str = Field(..., description="DHCP action: add, old, del, decline")
    mac_address: str = Field(..., description="Client MAC address")
    ip_address: str = Field(..., description="Assigned IP address")
    event_stamp: str | None = Field(None, pattern=LEASE_EVENT_STAMP.pattern)
    hostname: str | None = Field(
        None, max_length=255, description="Client hostname (RFC 2132 §3.14: 255 octets)"
    )
    vendor_class: str | None = Field(
        None, max_length=255, description="DHCP vendor class (RFC 2132 §8.4)"
    )
    client_id: str | None = Field(
        None, description="DHCP client-identifier (RFC 4361 Option 61)"
    )
    requested_options: str | None = Field(
        None,
        max_length=255,
        description=(
            "DHCP parameter request list (RFC 2132 Option 55) as the client "
            "sent it: comma-separated decimal option codes in client order. "
            "A passive OS/device-class fingerprint; empty on lease-file "
            "replays."
        ),
    )

    @field_validator("requested_options", mode="before")
    @classmethod
    def _only_option_codes(cls, value):
        if value is None or not isinstance(value, str):
            return None
        cleaned = "".join(ch for ch in value if ch.isdigit() or ch == ",")
        return cleaned[:255] or None

    server_id: str | None = Field(
        None,
        description=(
            "Address of the router interface dnsmasq served the lease on. "
            "dnsmasq's dhcp-script does not export the client's option 54, so "
            "dhcp-hook.sh derives this from the interface (or ROUTER_IP). It is "
            "an interface sanity check against our known gateways, not RFC "
            "2131 option 54 validation: rogue servers are stopped by the "
            "bridge drop of UDP source port 67 from other MACs."
        ),
    )
    interface: str | None = Field(
        None,
        max_length=32,
        description=(
            "Interface the lease arrived on (DNSMASQ_INTERFACE). In VLAN mode "
            "a zone bridge here fixes the device's zone (bridge_zone)."
        ),
    )


def _binding_stamp() -> str:
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True)
class _LeaseObservation:
    mac_address: str
    ip_address: str
    hostname: str | None
    client_id: str | None
    vendor_class: str | None
    requested_options: str | None
    collect_fp: bool
    event_stamp: str | None


@dataclass(frozen=True)
class _RecentLease:
    ip_address: str
    interface: str | None
    observed_at: float


class DHCPEventHandler:

    DEBOUNCE_SECONDS = 90

    def __init__(self) -> None:
        self._recent_events: dict[str, _RecentLease] = {}
        self._lease_index_lock = asyncio.Lock()

    @staticmethod
    async def _emit_lease_audit(
        event_type: str,
        mac: str,
        ip: str,
        severity: str = "low",
        previous_ip: str | None = None,
    ) -> None:
        try:
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type=event_type,
                details=(
                    {"mac": mac, "ip": ip, "previous_ip": previous_ip}
                    if previous_ip
                    else {"mac": mac, "ip": ip}
                ),
                severity=severity,
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "DHCP audit emission failed (best-effort): %s", _audit_exc
            )

    @staticmethod
    def _known_gateways() -> set[str]:
        gateways: set[str] = set()
        try:
            from ...core.config import _get_system_value

            router_ip = _get_system_value("ROUTER_IP")
            if router_ip:
                gateways.add(router_ip)
            from ..zones.manager import zone_manager

            for zone in zone_manager.zones.values():
                gw_v4 = getattr(zone, "default_gateway", None)
                if gw_v4:
                    gateways.add(gw_v4)
                gw_v6 = getattr(zone, "gateway_v6", None)
                if gw_v6:
                    gateways.add(gw_v6)
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )
        return gateways

    _TEARDOWN_ACTIONS = frozenset({"del", "decline"})

    @classmethod
    def _server_id_verdict(cls, server_id: str | None, action: str = "") -> str:
        if action == "add" and not server_id:
            return "valid"

        if not server_id:
            return "invalid"

        known = cls._known_gateways()
        if not known:
            if action in cls._TEARDOWN_ACTIONS:
                return "unverifiable"
            return "invalid"
        return "valid" if server_id in known else "invalid"

    @classmethod
    def _server_id_valid(cls, server_id: str | None, action: str = "") -> bool:
        return cls._server_id_verdict(server_id, action=action) == "valid"

    async def handle_event(
        self, event: DHCPEvent, *, defer_followup: bool = False
    ) -> bool:
        try:
            mac = validate_mac_address(event.mac_address)
            ip = validate_ip_address(event.ip_address, allow_private=True)
            if not mac or not ip:
                get_module_logger(__name__).warning(
                    "DHCP-EVENT: Invalid MAC or IP in event"
                )
                return False
            if not await self._accept_event_gateway(
                event, mac, ip, defer=defer_followup
            ):
                return False

            if event.action in ("add", "old"):
                await self._process_lease_event(event, mac, ip, defer=defer_followup)
            elif event.action == "del":
                await self._process_release_event(event, mac, ip, defer=defer_followup)
            elif event.action == "decline":
                await self._process_decline_event(mac, ip, defer=defer_followup)
            return True
        except Exception as exc:
            get_module_logger(__name__).error(
                "DHCP-EVENT: Error handling event: %s", exc, exc_info=True
            )
            if defer_followup:
                raise
            return False

    async def _accept_event_gateway(
        self, event: DHCPEvent, mac: str, ip: str, *, defer: bool
    ) -> bool:
        verdict = self._server_id_verdict(event.server_id, action=event.action)
        if verdict == "invalid":
            get_module_logger(__name__).warning(
                "DHCP-EVENT: Rejecting event with foreign/missing server_id=%s "
                "(mac=%s, ip=%s, action=%s)",
                event.server_id,
                mac,
                ip,
                event.action,
            )
            return False
        if verdict == "unverifiable":
            get_module_logger(__name__).warning(
                "DHCP-EVENT: Accepting %s for %s (%s) with unverifiable "
                "server_id=%s: gateway inventory is empty",
                event.action,
                mac,
                ip,
                event.server_id,
            )
            await self._record_event_audit(
                "dhcp_server_id_unverifiable", mac, ip, severity="medium", defer=defer
            )
        return True

    async def _process_lease_event(
        self, event: DHCPEvent, mac: str, ip: str, *, defer: bool
    ) -> None:
        now = time.monotonic()
        recent = self._recent_events.get(mac)
        if (
            event.action == "old"
            and recent is not None
            and recent.ip_address == ip
            and recent.interface == event.interface
            and now - recent.observed_at < self.DEBOUNCE_SECONDS
        ):
            get_module_logger(__name__).debug(
                "DHCP-DEBOUNCE: Skipping unchanged renewal for %s", mac
            )
            return
        applied = await self._handle_lease(
            mac,
            ip,
            event.hostname,
            client_id=event.client_id,
            vendor_class=event.vendor_class,
            requested_options=event.requested_options,
            event_stamp=event.event_stamp,
            interface=event.interface,
            defer_followup=defer,
        )
        if applied is False:
            return
        event_type = (
            "dhcp_lease_issued" if event.action == "add" else "dhcp_lease_renewed"
        )
        await self._record_event_audit(event_type, mac, ip, defer=defer)

        recent = self._recent_events.get(mac)
        if recent is not None and recent.observed_at > now:
            return
        self._recent_events[mac] = _RecentLease(ip, event.interface, now)
        if len(self._recent_events) > 500:
            cutoff = now - self.DEBOUNCE_SECONDS
            self._recent_events = {
                key: lease
                for key, lease in self._recent_events.items()
                if lease.observed_at > cutoff
            }

    async def _process_release_event(
        self, event: DHCPEvent, mac: str, ip: str, *, defer: bool
    ) -> None:
        previous = self._recent_events.get(mac)
        reason = await self._handle_release(
            mac, ip, event_stamp=event.event_stamp, defer_followup=defer
        )
        if reason is None:
            return
        await self._record_event_audit(
            {
                "expired": "dhcp_lease_expired",
                "released": "dhcp_lease_released",
            }.get(reason, "dhcp_lease_removed"),
            mac,
            ip,
            defer=defer,
        )
        if (
            previous is not None
            and previous.ip_address == ip
            and self._recent_events.get(mac) is previous
        ):
            self._recent_events.pop(mac, None)

    async def _process_decline_event(self, mac: str, ip: str, *, defer: bool) -> None:
        from .dhcp_decline_reconciler import DHCPDeclineReconciler

        await DHCPDeclineReconciler().invalidate_on_decline(mac=mac, declined_ip=ip)
        await self._record_event_audit(
            "dhcp_lease_declined", mac, ip, severity="medium", defer=defer
        )

    async def _record_event_audit(
        self, event_type: str, mac: str, ip: str, *, defer: bool, severity: str = "low"
    ) -> None:
        operation = self._emit_lease_audit(event_type, mac, ip, severity=severity)
        if defer:
            _spawn_bg(operation, f"dhcp_audit:{mac}")
        else:
            await operation

    async def _handle_lease(
        self,
        mac_address: str,
        ip_address: str,
        hostname: str | None,
        client_id: str | None = None,
        vendor_class: str | None = None,
        requested_options: str | None = None,
        event_stamp: str | None = None,
        interface: str | None = None,
        defer_followup: bool = False,
    ) -> bool:
        observation = _LeaseObservation(
            mac_address,
            ip_address,
            hostname,
            client_id,
            vendor_class,
            requested_options,
            _fingerprint_collection_enabled(),
            event_stamp,
        )
        get_module_logger(__name__).info(
            f"DHCP-LEASE: {mac_address} -> {ip_address} (hostname: {hostname})"
        )

        skip_lease_persist = await self._persist_lease_observation(observation)
        if skip_lease_persist is None:
            return False

        operation = self._finish_lease(
            observation, interface, skip_lease_persist=skip_lease_persist
        )
        if defer_followup:
            _spawn_bg(operation, f"dhcp_lease_followup:{mac_address}")
        else:
            await operation
        return True

    async def _finish_lease(
        self,
        observation: "_LeaseObservation",
        interface: str | None,
        *,
        skip_lease_persist: bool,
    ) -> None:
        mac_address, ip_address = observation.mac_address, observation.ip_address
        try:
            from api.network.zones.bridge_zone import record_lease_interface

            await record_lease_interface(mac_address, interface)
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).debug(
                f"DHCP-EVENT: lease interface not recorded: {exc}"
            )

        device_info_data = await self._sync_lease_device_info(observation)

        await self._apply_lease_address_scopes(
            observation, device_info_data, pin_lease=not skip_lease_persist
        )

        cert_serial = await self._sync_lease_certificate(observation)

        if not skip_lease_persist:
            await self._sync_assignment_address(mac_address, ip_address, cert_serial)

        is_first_boot = await self._lease_is_first_boot()

        if not is_first_boot:
            await self._process_zone_transitions(mac_address, ip_address)
        else:
            get_module_logger(__name__).debug(
                f"DHCP-FIRST-BOOT: Skipping zone transitions for "
                f"{mac_address} (no admin configured)"
            )

        if not cert_serial and not self._is_setup_ap_ip(ip_address):
            await self._handle_uncertified_lease(
                mac_address, ip_address, observation.hostname, is_first_boot
            )

    async def _persist_lease_observation(
        self, observation: "_LeaseObservation"
    ) -> bool | None:
        skip_lease_persist = False
        mac_binding = await db.get(mac_cert_binding_key(observation.mac_address))
        if mac_binding and mac_binding.get("zone") == "admin":
            _cert = mac_binding.get("certificate_serial")
            if _cert:
                from ...certificates.network.ip_binding import cert_ip_binding_manager

                reserved_ip = await cert_ip_binding_manager.get_reserved_static_ip(
                    _cert
                )
                if reserved_ip and reserved_ip != observation.ip_address:
                    get_module_logger(__name__).info(
                        f"DHCP-LEASE: {observation.mac_address} got {observation.ip_address} but has admin reservation at {reserved_ip} — skipping lease persist"
                    )
                    skip_lease_persist = True
        forward_key = DatabaseKeys.dhcp_lease_key(observation.mac_address)
        reverse_key = f"dhcp_lease_by_ip:{observation.ip_address}"
        async with self._lease_index_lock:
            stamp = observation.event_stamp
            if stamp is not None:
                live, saved = await db.mget_durable_copies(
                    [
                        forward_key,
                        reverse_key,
                        lease_release_key(
                            observation.mac_address, observation.ip_address
                        ),
                    ]
                )
                if has_newer_lease_event(stamp, *live, *saved):
                    return None
            if not skip_lease_persist:
                stamp_fields = {"event_stamp": stamp} if stamp is not None else {}
                write = db.set_durable if stamp is not None else db.set
                if not await write(
                    forward_key,
                    {
                        "ip_address": observation.ip_address,
                        "hostname": observation.hostname,
                        "last_seen": datetime.now(UTC).isoformat(),
                        **stamp_fields,
                    },
                    expire=86400,
                ):
                    raise StorageError("DHCP forward lease index was not confirmed")
                if not await write(
                    reverse_key,
                    {"mac_address": observation.mac_address, **stamp_fields},
                    expire=86400,
                ):
                    raise StorageError("DHCP reverse lease index was not confirmed")
        if mac_binding and observation.client_id:
            try:
                await db.set(
                    mac_cert_binding_cid_key(observation.client_id),
                    mac_binding,
                    expire=86400 * 30,
                )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )
        return skip_lease_persist

    async def _update_changed_lease_ip(
        self,
        observation: "_LeaseObservation",
        device_info_key: str,
        device_info_data: dict[str, Any],
    ) -> None:
        old_ip = device_info_data.get("ip_address", "?")
        device_info_data["ip_address"] = observation.ip_address
        device_info_data["last_seen"] = datetime.now(UTC).isoformat()
        if observation.hostname and (
            not _stored_hostname_is_placeholder(observation.hostname)
        ):
            stored_host = device_info_data.get("hostname", "unknown")
            if _stored_hostname_is_placeholder(stored_host):
                device_info_data["hostname"] = observation.hostname
        if observation.collect_fp:
            self._collect_fingerprint(
                device_info_data,
                mac=observation.mac_address,
                client_id=observation.client_id,
                vendor_class=observation.vendor_class,
                requested_options=observation.requested_options,
            )
        await db.set(device_info_key, device_info_data)
        get_module_logger(__name__).info(
            f"DHCP-LEASE: Updated device_info IP for {observation.mac_address}: {old_ip} -> {observation.ip_address}"
        )
        if old_ip and old_ip != "?":
            await self._emit_lease_audit(
                "device_ip_changed",
                observation.mac_address,
                observation.ip_address,
                previous_ip=str(old_ip),
            )
        session_key = DatabaseKeys.device_session_key(observation.mac_address)
        session_data = await db.get(session_key)
        if session_data and session_data.get("ip_address") != observation.ip_address:
            session_data["ip_address"] = observation.ip_address
            await db.set(session_key, session_data)
            get_module_logger(__name__).info(
                f"DHCP-LEASE: Updated device_session IP for {observation.mac_address} -> {observation.ip_address}"
            )
        _invalidate_device_caches()

    async def _update_renewed_lease_identity(
        self,
        observation: "_LeaseObservation",
        device_info_key: str,
        device_info_data: dict[str, Any],
    ) -> None:
        record_changed = False
        if observation.hostname and (
            not _stored_hostname_is_placeholder(observation.hostname)
        ):
            stored_host = device_info_data.get("hostname", "unknown")
            if _stored_hostname_is_placeholder(stored_host):
                device_info_data["hostname"] = observation.hostname
                record_changed = True
                get_module_logger(__name__).info(
                    f"DHCP-LEASE: Updated hostname for {observation.mac_address}: {stored_host} -> {observation.hostname}"
                )
        if observation.collect_fp and self._collect_fingerprint(
            device_info_data,
            mac=observation.mac_address,
            client_id=observation.client_id,
            vendor_class=observation.vendor_class,
            requested_options=observation.requested_options,
        ):
            record_changed = True
        if record_changed:
            device_info_data["last_seen"] = datetime.now(UTC).isoformat()
            await db.set(device_info_key, device_info_data)
            _invalidate_device_caches()

    async def _notify_new_lease_sse(
        self, observation: "_LeaseObservation", default_zone: str
    ) -> None:
        try:
            from api.admin.routes.websocket import notify_device_change

            await notify_device_change(
                "device_added",
                observation.mac_address,
                {
                    "ip_address": observation.ip_address,
                    "hostname": observation.hostname or "unknown",
                    "zone": default_zone,
                    "connection_type": "unknown",
                    "is_online": True,
                },
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

    async def _notify_new_lease_threat(
        self, observation: "_LeaseObservation", default_zone: str
    ) -> None:
        try:
            from ...infrastructure.notifications.dispatch import notify_threat

            await notify_threat(
                db,
                event_key=f"newdev:{observation.mac_address}",
                alert_id="new_device",
                notification_type="security",
                title="New device on the network",
                body=f"{observation.hostname or 'Unknown device'} ({observation.mac_address}) got {observation.ip_address} and was placed in the {default_zone} zone.",
                severity="medium",
                cooldown_seconds=86400,
            )
        except Exception as _notify_exc:
            _audit_silent_logger.debug(
                "New-device push notification failed", exc_info=_notify_exc
            )

    @staticmethod
    def _request_lease_topology_redetect() -> None:
        try:
            import asyncio as _aio

            from ..zones import zone_manager

            if (
                hasattr(zone_manager, "_topology_monitor")
                and zone_manager._topology_monitor
                and (zone_manager._topology_monitor.state == "detecting")
            ):
                _aio.create_task(zone_manager._topology_monitor.trigger_redetect())
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

    async def _known_lease_zone(self, observation: "_LeaseObservation") -> str | None:
        known_zone: str | None = None
        try:
            existing_binding = await db.get(
                mac_cert_binding_key(observation.mac_address)
            )
            if not existing_binding and observation.client_id:
                existing_binding = await db.get(
                    mac_cert_binding_cid_key(observation.client_id)
                )
            if existing_binding and isinstance(existing_binding, dict):
                z = existing_binding.get("zone")
                if z and z in ("admin", "trusted", "guest", "iot"):
                    known_zone = z
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F17.Q6 mac_cert_binding lookup race)",
                exc_info=_audit_exc,
            )
            known_zone = None
        return known_zone

    async def _create_lease_device_info(
        self, observation: "_LeaseObservation", device_info_key: str
    ) -> None:
        now_iso = datetime.now(UTC).isoformat()
        known_zone = await self._known_lease_zone(observation)
        first_boot = await self._lease_is_first_boot()
        device_type, vendor, nic_vendor = await self._classify_new_device(
            observation.hostname,
            observation.mac_address,
            vendor_class=observation.vendor_class,
            requested_options=observation.requested_options,
        )
        is_printer = _hostname_is_printer(observation.hostname)
        if known_zone:
            default_zone = known_zone
        else:
            default_zone = "trusted" if first_boot else "isolation"
        if is_printer and device_type == "unknown":
            device_type = "printer"
        new_device_info = {
            "mac_address": observation.mac_address,
            "ip_address": observation.ip_address,
            "hostname": observation.hostname or "unknown",
            "device_type": device_type,
            "connection_type": "unknown",
            "connection_interface": None,
            "vendor": vendor,
            "nic_vendor": nic_vendor,
            "discovery_method": "dhcp",
            "zone": default_zone,
            "first_seen": now_iso,
            "last_seen": now_iso,
            "is_online": True,
        }
        if observation.collect_fp:
            self._collect_fingerprint(
                new_device_info,
                mac=observation.mac_address,
                client_id=observation.client_id,
                vendor_class=observation.vendor_class,
                requested_options=observation.requested_options,
            )
        await db.set(device_info_key, new_device_info)
        await db.sadd("index:device_info", device_info_key)
        await db.set(
            f"device_discovered:{observation.mac_address}",
            {
                "ip_address": observation.ip_address,
                "first_seen": now_iso,
                "isolated": not first_boot,
            },
            expire=86400,
        )
        get_module_logger(__name__).info(
            f"DHCP-LEASE: Created device_info for new device {observation.mac_address} ({observation.ip_address}, hostname={observation.hostname})"
        )
        _invalidate_device_caches()
        await self._notify_new_lease_sse(observation, default_zone)
        if not first_boot:
            await self._notify_new_lease_threat(observation, default_zone)
        self._request_lease_topology_redetect()

    async def _sync_lease_device_info(
        self, observation: "_LeaseObservation"
    ) -> dict[str, Any] | None:
        key = DatabaseKeys.device_info_key(observation.mac_address)
        previous = await db.get(key)
        if previous and previous.get("ip_address") != observation.ip_address:
            await self._update_changed_lease_ip(observation, key, previous)
        elif previous:
            await self._update_renewed_lease_identity(observation, key, previous)
        elif not self._is_setup_ap_ip(observation.ip_address):
            await self._create_lease_device_info(observation, key)
        return previous

    async def _apply_lease_address_scopes(
        self,
        observation: "_LeaseObservation",
        device_info_data: dict[str, Any] | None,
        *,
        pin_lease: bool,
    ) -> None:
        if device_info_data:
            _spawn_bg(
                self._refresh_returning_device_neighbor(
                    observation.mac_address,
                    observation.ip_address,
                    device_info_data.get("zone"),
                ),
                f"neigh_refresh:{observation.mac_address}",
            )
        if pin_lease:
            await self._apply_mac_ip_pinning(
                observation.mac_address, observation.ip_address
            )
        _spawn_bg(
            self._follow_pinhole_targets(
                observation.mac_address, observation.ip_address
            ),
            f"pinhole_follow:{observation.mac_address}",
        )
        await self._withdraw_reused_address_scope(
            observation.mac_address, observation.ip_address
        )
        _spawn_bg(
            self._follow_connection_rule_peers(
                observation.mac_address, observation.ip_address
            ),
            f"connrule_follow:{observation.mac_address}",
        )
        await self._match_isolation_fingerprint(
            observation.mac_address,
            observation.ip_address,
            observation.hostname,
            observation.client_id,
        )

    async def _sync_lease_certificate(
        self, observation: "_LeaseObservation"
    ) -> str | None:
        cert_serial = await self._find_certificate_for_mac(
            observation.mac_address,
            observation.ip_address,
            client_id=observation.client_id,
        )
        if cert_serial:
            get_module_logger(__name__).info(
                f"DHCP-LEASE: MAC {observation.mac_address} has certificate {cert_serial[:16]}... - updating IP binding"
            )
            await self._update_certificate_ip(
                cert_serial, observation.ip_address, observation.mac_address
            )
            _spawn_bg(
                self._follow_connection_rule_identity(
                    cert_serial, observation.mac_address, observation.ip_address
                ),
                f"connrule_identity:{observation.mac_address}",
            )
            if await self._is_admin_range_ip(observation.ip_address):
                await self._auto_bind_admin_ip(
                    cert_serial, observation.ip_address, observation.mac_address
                )
                await self._retire_cross_bridge_for_previous_ips(
                    observation.mac_address, observation.ip_address
                )
            else:
                await self._handle_admin_device_wrong_ip(
                    cert_serial, observation.ip_address, observation.mac_address
                )
            await self._ensure_admin_dhcp_reservation(
                cert_serial, observation.mac_address, observation.ip_address
            )
        else:
            _spawn_bg(
                self._follow_same_device(
                    observation.mac_address,
                    observation.ip_address,
                    observation.hostname,
                    observation.client_id,
                ),
                f"same_device:{observation.mac_address}",
            )
        return cert_serial

    async def _handle_uncertified_lease(
        self,
        mac_address: str,
        ip_address: str,
        hostname: str | None,
        is_first_boot: bool,
    ) -> None:
        if is_first_boot:
            await self._auto_isolate_device(mac_address, ip_address, hostname)
        else:
            late_binding = await db.get(mac_cert_binding_key(mac_address))
            if late_binding and late_binding.get("zone") == "admin":
                get_module_logger(__name__).debug(
                    f"DHCP-SKIP-ISOLATE: {mac_address} has admin binding, skipping auto-isolate"
                )
                if not await self._is_ip_in_zone_range(ip_address, "admin"):
                    await self._trigger_wrong_ip_release(
                        mac_address, ip_address, "admin"
                    )
            else:
                admin_info = await self._find_webauthn_admin_for_mac(mac_address)
                recheck_binding: dict | None = None
                if admin_info:
                    await self._restore_webauthn_admin_zone(
                        admin_info, ip_address, mac_address
                    )
                else:
                    import asyncio

                    backoff_ms = 100
                    total_waited_ms = 0
                    for _attempt in range(5):
                        await asyncio.sleep(backoff_ms / 1000.0)
                        total_waited_ms += backoff_ms
                        recheck_binding = await db.get(
                            mac_cert_binding_key(mac_address)
                        )
                        if recheck_binding and recheck_binding.get("zone"):
                            break
                        backoff_ms = min(backoff_ms * 2, 800)
                    else:
                        get_module_logger(__name__).debug(
                            f"DHCP-RECHECK: {mac_address} no binding after {total_waited_ms} ms — falling through to isolate"
                        )
                if recheck_binding and recheck_binding.get("zone"):
                    get_module_logger(__name__).info(
                        f"DHCP-SKIP-ISOLATE: {mac_address} acquired binding during recheck (zone={recheck_binding.get('zone')})"
                    )
                else:
                    await self._auto_isolate_device(mac_address, ip_address, hostname)

    @staticmethod
    async def _lease_is_first_boot() -> bool:
        try:
            from api.core.admin_state import pre_admin_access_confirmed

            return await pre_admin_access_confirmed(db)
        except Exception as error:
            _audit_silent_logger.debug(
                "DHCP admin state unavailable; retaining post-setup checks",
                exc_info=error,
            )
            return False

    def _is_setup_ap_ip(self, ip_address: str) -> bool:
        try:
            return ip_address.startswith("192.168.100.")
        except Exception:
            return False

    async def _retire_cross_bridge_for_previous_ips(
        self, mac_address: str, new_ip: str
    ) -> int:
        retired = 0
        try:
            from api.auth.services.zone_assigner import zone_assigner

            mac_lower = (mac_address or "").lower()
            keys = await db.keys("cross_bridge_admin:*", user_context=None)
            for key in keys or []:
                record = await db.get(key)
                if not isinstance(record, dict):
                    continue
                old_ip = record.get("ip_address") or key.split(":", 1)[-1]
                if old_ip == new_ip:
                    continue
                if (record.get("mac_address") or "").lower() != mac_lower:
                    continue
                if await zone_assigner.remove_cross_bridge_admin_rules(old_ip):
                    retired += 1
                    get_module_logger(__name__).info(
                        f"DHCP-LEASE: {mac_address} now at admin-range {new_ip} — "
                        f"retired cross-bridge grants for transitional {old_ip}"
                    )
        except Exception as retire_err:
            get_module_logger(__name__).warning(
                f"DHCP-LEASE: cross-bridge retirement for {mac_address} "
                f"failed: {retire_err}"
            )
        return retired

    async def _is_admin_range_ip(self, ip_address: str) -> bool:
        try:
            import ipaddress

            from api.core.config import get_config as _get_config

            _cfg = _get_config()
            start_ip_str = _cfg.network.ADMIN_STATIC_IP_START
            end_ip_str = _cfg.network.ADMIN_STATIC_IP_END
            try:
                from api.network.zones import zone_manager

                admin_zone = await zone_manager.get_zone_info("admin")
                if admin_zone:
                    if admin_zone.flat_mode_ip_start:
                        start_ip_str = admin_zone.flat_mode_ip_start
                    if admin_zone.flat_mode_ip_end:
                        end_ip_str = admin_zone.flat_mode_ip_end
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )

            ip = ipaddress.IPv4Address(ip_address)
            admin_start = ipaddress.IPv4Address(start_ip_str)
            admin_end = ipaddress.IPv4Address(end_ip_str)
            return admin_start <= ip <= admin_end
        except Exception:
            return False

    async def _auto_bind_admin_ip(
        self, cert_serial: str, ip_address: str, mac_address: str
    ) -> None:
        from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

        try:
            async with security_lock(IPS_MUTATION_LOCK_KEY):
                await self._auto_bind_admin_ip_locked(
                    cert_serial, ip_address, mac_address
                )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "DHCP-ADMIN-BIND: Address reconciliation failed: %s: %s",
                type(exc).__name__,
                exc,
            )

    async def _auto_admin_identity(
        self, cert_serial: str, mac_address: str
    ) -> dict[str, Any] | None:
        row = await db.get(mac_cert_binding_key(mac_address))
        if (
            not isinstance(row, dict)
            or row.get("certificate_serial") != cert_serial
            or not isinstance(row.get("username"), str)
            or not row["username"]
            or await db.confirm_durable_value(mac_cert_binding_key(mac_address), row)
            is not True
        ):
            return None
        row = dict(row)
        device_uuid = row.get("device_uuid")
        if device_uuid is not None and (
            not isinstance(device_uuid, str) or not device_uuid
        ):
            return None
        if row.get("zone") != "admin":
            from ..zones.certificate_assignment import active_certificate_assignment

            assignment = await active_certificate_assignment(db, cert_serial)
            if not assignment or assignment.get("zone_id") != "admin":
                return None
        return row

    async def _auto_bind_admin_ip_locked(
        self, cert_serial: str, ip_address: str, mac_address: str
    ) -> None:
        from ...certificates.network.ip_binding import cert_ip_binding_manager

        identity = await self._auto_admin_identity(cert_serial, mac_address)
        if identity is None:
            return
        device_uuid = identity.get("device_uuid")
        username = identity["username"]
        old_ip = await self._confirm_wrong_ip_primary(
            cert_serial, device_uuid, username
        )
        if old_ip != ip_address:
            if (
                await cert_ip_binding_manager.update_ip(
                    cert_serial, ip_address, identifier_type="cert"
                )
                is not True
            ):
                return
        await self._confirm_wrong_ip_primary(
            cert_serial, device_uuid, username, expected_ip=ip_address
        )
        await db.delete(f"admin_wrong_ip_handler:{mac_address}")
        await db.delete(f"admin_wrong_ip_first_seen:{mac_address}")
        get_module_logger(__name__).info(
            "DHCP-ADMIN-BIND: Confirmed administrator address %s", ip_address
        )
        await self._publish_auto_admin_network_access(ip_address, mac_address)

    async def _publish_auto_admin_network_access(
        self, ip_address: str, mac_address: str
    ) -> None:
        from api.core.config import get_config

        lan_prefix = ".".join(get_config().network.ROUTER_IP.split(".")[:3]) + "."
        if not ip_address.startswith(lan_prefix):
            return
        try:
            from api.network.firewall import FirewallAction, firewall_manager

            granted = await firewall_manager.add_ip_based_rule(
                ip_address=ip_address,
                zone="admin",
                action=FirewallAction.ACCEPT,
                reference_id=f"dhcp_admin_bind_{ip_address.replace('.', '_')}",
                created_by="dhcp_event_auto_bind",
                source_mac=mac_address,
            )
            if granted is not True:
                raise NetworkError("DHCP administrator network grant was not confirmed")
        except Exception as exc:
            get_module_logger(__name__).warning(
                "DHCP-ADMIN-BIND: Firewall publication failed: %s", type(exc).__name__
            )

    async def _handle_admin_device_wrong_ip(
        self, cert_serial: str, ip_address: str, mac_address: str
    ) -> None:
        try:
            mac_binding = await db.get(mac_cert_binding_key(mac_address))
            if not mac_binding or mac_binding.get("zone") != "admin":
                return

            from ...certificates.network.ip_binding import cert_ip_binding_manager

            reserved_ip = await cert_ip_binding_manager.get_reserved_static_ip(
                cert_serial
            )
            if not reserved_ip:
                return

            if reserved_ip == ip_address:
                return

            handler_dedup_key = f"admin_wrong_ip_handler:{mac_address}"
            already_handled = await db.get(handler_dedup_key)
            if already_handled:
                return

            wrong_ip_first_seen_key = f"admin_wrong_ip_first_seen:{mac_address}"
            first_seen_data = await db.get(wrong_ip_first_seen_key)

            if not first_seen_data:
                await db.set(
                    wrong_ip_first_seen_key,
                    {
                        "first_seen": datetime.now(UTC).isoformat(),
                        "ip_address": ip_address,
                        "reserved_ip": reserved_ip,
                    },
                    expire=86400,
                )
                first_seen_dt = datetime.now(UTC)
            else:
                first_seen_dt = datetime.fromisoformat(first_seen_data["first_seen"])

            await db.set(
                handler_dedup_key,
                {"ts": datetime.now(UTC).isoformat()},
                expire=60,
            )

            stuck_duration = (datetime.now(UTC) - first_seen_dt).total_seconds()

            recently_released = await db.get(
                f"admin_recently_released:{mac_address}:{ip_address}"
            )
            if recently_released:
                get_module_logger(__name__).warning(
                    f"DHCP-ADMIN-WRONG-IP: Reservation loop detected for "
                    f"{mac_address} at {ip_address} (already released once). "
                    f"Forcing immediate re-reservation (DECLINE-inferred)."
                )
                stuck_duration = 901

            if stuck_duration > 900:
                await self._escalate_wrong_ip_admin(
                    cert_serial,
                    ip_address,
                    mac_address,
                    reserved_ip,
                    mac_binding,
                    stuck_duration,
                )
                return

            await self._restore_wrong_ip_admin_connectivity(
                cert_serial, ip_address, mac_address, reserved_ip, mac_binding
            )

        except Exception as e:
            get_module_logger(__name__).debug(
                f"DHCP-ADMIN-WRONG-IP: Check failed for {mac_address}: {e}"
            )

    async def _escalate_wrong_ip_admin(
        self,
        cert_serial: str,
        ip_address: str,
        mac_address: str,
        reserved_ip: str,
        mac_binding: dict[str, Any],
        stuck_duration: float,
    ) -> None:
        wrong_ip_first_seen_key = f"admin_wrong_ip_first_seen:{mac_address}"
        handler_dedup_key = f"admin_wrong_ip_handler:{mac_address}"
        from ..zones.utils import ip_in_range

        admin_zone_info = await db.get("network_zone:admin")
        if admin_zone_info and isinstance(admin_zone_info, dict):
            admin_start = admin_zone_info.get(
                "flat_mode_ip_start"
            ) or admin_zone_info.get("dhcp_range_start")
            admin_end = admin_zone_info.get("flat_mode_ip_end") or admin_zone_info.get(
                "dhcp_range_end"
            )

            if (
                admin_start
                and admin_end
                and not ip_in_range(reserved_ip, admin_start, admin_end)
            ):
                await self._rereserve_wrong_ip_admin(
                    cert_serial,
                    ip_address,
                    mac_address,
                    reserved_ip,
                    mac_binding,
                    admin_start,
                    admin_end,
                )
                await db.delete(wrong_ip_first_seen_key)
                await db.delete(handler_dedup_key)
                return

            if (
                admin_start
                and admin_end
                and not ip_in_range(ip_address, admin_start, admin_end)
            ):
                get_module_logger(__name__).warning(
                    f"DHCP-ADMIN-WRONG-IP: Device {mac_address} stuck at "
                    f"{ip_address} for {stuck_duration:.0f}s, reservation "
                    f"{reserved_ip} is correct — forcing lease release"
                )
                from ..zones.services.dhcp_service import DHCPService

                dhcp_svc = DHCPService()
                if await dhcp_svc.ensure_admin_pin(mac_address):
                    if not await dhcp_svc.release_and_remove_lease(
                        mac_address, lease_ip_hint=ip_address
                    ):
                        raise RuntimeError("Admin DHCP lease release was refused")
                    await dhcp_svc.reload_dnsmasq()
                    await dhcp_svc.nudge_client_redhcp(mac_address, ip_address)
                else:
                    get_module_logger(__name__).error(
                        f"DHCP-ADMIN-WRONG-IP: admin pin for {mac_address} "
                        f"absent — NOT releasing {ip_address} (would "
                        f"re-land in base range)"
                    )
                await db.delete(wrong_ip_first_seen_key)
                await db.delete(handler_dedup_key)
                return

        get_module_logger(__name__).error(
            f"DHCP-ADMIN-WRONG-IP: Device {mac_address} stuck at {ip_address} "
            f"for {stuck_duration:.0f}s (expected {reserved_ip}), "
            f"admin zone info unavailable — retrying on next DHCP event"
        )
        await db.delete(handler_dedup_key)
        return

    async def _rereserve_wrong_ip_admin(
        self,
        cert_serial: str,
        ip_address: str,
        mac_address: str,
        reserved_ip: str,
        mac_binding: dict[str, Any],
        admin_start: str,
        admin_end: str,
    ) -> None:
        from ...certificates.network.ip_binding import cert_ip_binding_manager
        from ..zones.utils import ip_in_range

        get_module_logger(__name__).warning(
            f"DHCP-ADMIN-WRONG-IP: Reserved IP {reserved_ip} is "
            f"outside admin range {admin_start}-{admin_end} — "
            f"re-reserving in correct range"
        )
        await db.delete(f"admin_static_ip:{cert_serial}")
        try:
            await db.srem("admin_static_ips:index", cert_serial)
        except Exception:
            pass
        new_ip = await cert_ip_binding_manager.reserve_static_ip_for_certificate(
            certificate_serial=cert_serial,
            mac_address=mac_address,
            username=mac_binding.get("username", "unknown"),
        )
        if new_ip and ip_in_range(new_ip, admin_start, admin_end):
            get_module_logger(__name__).info(
                f"DHCP-ADMIN-WRONG-IP: Re-reserved "
                f"{mac_address} -> {new_ip} (was {reserved_ip})"
            )
            await cert_ip_binding_manager.update_ip(cert_serial, new_ip)
            await db.set(
                f"admin_static_ip:{cert_serial}",
                {
                    "certificate_serial": cert_serial,
                    "ip_address": new_ip,
                    "updated_at": datetime.now(UTC).isoformat(),
                },
            )
            try:
                await db.sadd("admin_static_ips:index", cert_serial)
            except Exception:
                pass
            from ..zones.services.dhcp_service import DHCPService

            dhcp_svc = DHCPService()
            if await dhcp_svc.ensure_admin_pin(mac_address):
                if not await dhcp_svc.release_and_remove_lease(
                    mac_address, lease_ip_hint=ip_address
                ):
                    raise RuntimeError("Admin DHCP lease release was refused")
                await dhcp_svc.reload_dnsmasq()
                await dhcp_svc.nudge_client_redhcp(mac_address, ip_address)
            else:
                get_module_logger(__name__).error(
                    f"DHCP-ADMIN-WRONG-IP: admin pin for "
                    f"{mac_address} absent — NOT releasing "
                    f"{ip_address} (would re-land in base range)"
                )
        else:
            get_module_logger(__name__).error(
                f"DHCP-ADMIN-WRONG-IP: Re-reservation failed "
                f"or still out of range: {new_ip}"
            )

    async def _publish_wrong_ip_admin_binding(
        self,
        cert_serial: str,
        ip_address: str,
        mac_address: str,
        reserved_ip: str,
        mac_binding: dict[str, Any],
    ) -> None:
        from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

        mac_binding = dict(mac_binding)
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            mac_binding = await self._fresh_wrong_ip_admin_owner(
                cert_serial, mac_address, mac_binding
            )
            get_module_logger(__name__).warning(
                "DHCP-ADMIN-WRONG-IP: Admin device %s at %s, expected %s; "
                "publishing transitional access",
                mac_address,
                ip_address,
                reserved_ip,
            )
            await self._publish_wrong_ip_reverse_binding(
                cert_serial,
                ip_address,
                mac_binding.get("device_uuid"),
                mac_binding.get("username", "unknown"),
            )
            await self._publish_wrong_ip_cross_bridge(mac_address, ip_address)

    async def _confirmed_wrong_ip_record(self, key: str) -> dict[str, Any]:
        row = await db.get(key)
        if (
            not isinstance(row, dict)
            or await db.confirm_durable_value(key, row) is not True
        ):
            raise NetworkError("Transitional admin identity was not confirmed")
        return dict(row)

    async def _fresh_wrong_ip_admin_owner(
        self, cert_serial: str, mac_address: str, snapshot: dict[str, Any]
    ) -> dict[str, Any]:
        row = await self._confirmed_wrong_ip_record(mac_cert_binding_key(mac_address))
        if (
            row != snapshot
            or row.get("certificate_serial") != cert_serial
            or row.get("zone") != "admin"
            or not isinstance(row.get("username"), str)
            or not row["username"]
        ):
            raise NetworkError("Transitional admin identity changed")
        device_uuid = row.get("device_uuid")
        if device_uuid is not None and (
            not isinstance(device_uuid, str) or not device_uuid
        ):
            raise NetworkError("Transitional admin device identity is invalid")
        await self._confirm_wrong_ip_primary(cert_serial, device_uuid, row["username"])
        return row

    async def _confirm_wrong_ip_primary(
        self,
        cert_serial: str,
        device_uuid: str | None,
        username: str,
        *,
        expected_ip: str | None = None,
        expected_zone: str = "admin",
    ) -> str:
        from ...certificates.network.ip_binding import (
            CertificateIPBinding,
            CertificateIPBindingManager,
        )

        cert_key = f"{CertificateIPBindingManager.PREFIX_CERT_TO_IP}:{cert_serial}"
        primary_key = (
            f"{CertificateIPBindingManager.PREFIX_DEVICE_TO_IP}:{device_uuid}"
            if device_uuid
            else cert_key
        )
        records = await db.read_durable_records(primary_key)
        if not isinstance(records, tuple) or len(records) != 2:
            raise NetworkError("Transitional admin primary records unavailable")
        now = datetime.now(UTC)
        live_ip = ""
        for index, record in enumerate(records):
            try:
                binding = CertificateIPBinding.model_validate(record)
            except ValueError:
                raise NetworkError(
                    "Transitional admin primary record invalid"
                ) from None
            if (
                binding.certificate_serial != cert_serial
                or binding.device_uuid != device_uuid
                or binding.username != username
                or binding.zone != expected_zone
                or (expected_ip is not None and binding.ip_address != expected_ip)
                or (
                    binding.expires_at is not None
                    and (binding.expires_at.tzinfo is None or binding.expires_at <= now)
                )
            ):
                raise NetworkError("Transitional admin primary identity is inactive")
            if index == 0:
                live_ip = binding.ip_address
        if device_uuid:
            redirect = await self._confirmed_wrong_ip_record(cert_key)
            if redirect.get("device_uuid") != device_uuid or redirect.get(
                "certificate_serial"
            ) not in (None, cert_serial):
                raise NetworkError("Transitional admin certificate redirect changed")
        return live_ip

    async def _publish_wrong_ip_reverse_binding(
        self,
        cert_serial: str,
        ip_address: str,
        device_uuid: str | None,
        username: str,
    ) -> None:
        key = f"ip_cert_binding:{ip_address}"
        existing = await db.get(key)
        if await db.confirm_durable_value(key, existing) is not True:
            raise NetworkError("Transitional reverse binding observation unconfirmed")
        if existing is not None:
            if (
                not isinstance(existing, dict)
                or existing.get("certificate_serial") != cert_serial
                or existing.get("device_uuid") not in (None, device_uuid)
            ):
                raise NetworkError("Transitional reverse binding has another owner")
            return
        record = {
            "device_uuid": device_uuid,
            "certificate_serial": cert_serial,
            "ip_address": ip_address,
            "zone": "admin",
            "username": username,
            "source": "dhcp_admin_wrong_ip_fallback",
            "created_at": datetime.now(UTC).isoformat(),
        }
        if await db.set_durable(key, record, expire=3600) is not True:
            raise NetworkError("Transitional reverse binding publication unconfirmed")

    async def _publish_wrong_ip_cross_bridge(
        self, mac_address: str, ip_address: str
    ) -> None:
        key = f"cross_bridge_rule:{mac_address}:{ip_address}"
        if await db.get(key):
            return
        try:
            from api.auth.services.zone_assigner import zone_assigner

            granted = await zone_assigner._create_cross_bridge_admin_rules(
                ip_address, mac_address
            )
            if granted is not True:
                raise NetworkError("Transitional cross-bridge grant was not confirmed")
            saved = await db.set(
                key, {"ts": datetime.now(UTC).isoformat()}, expire=3600
            )
            if saved is not True:
                raise NetworkError("Transitional cross-bridge dedup was not recorded")
            get_module_logger(__name__).info(
                "DHCP-ADMIN-WRONG-IP: Installed cross-bridge admin rule "
                "for %s at %s",
                mac_address,
                ip_address,
            )
        except Exception as exc:
            get_module_logger(__name__).warning(
                "DHCP transitional cross-bridge grant failed: %s", type(exc).__name__
            )

    async def _restore_wrong_ip_admin_connectivity(
        self,
        cert_serial: str,
        ip_address: str,
        mac_address: str,
        reserved_ip: str,
        mac_binding: dict[str, Any],
    ) -> None:
        from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

        mac_binding = dict(mac_binding)
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            await self._publish_wrong_ip_admin_binding(
                cert_serial, ip_address, mac_address, reserved_ip, mac_binding
            )
            ready = await self._repair_wrong_ip_admin_reservation(
                mac_address, reserved_ip
            )
            if ready is True:
                await self._renew_wrong_ip_admin_lease(
                    mac_address, ip_address, reserved_ip
                )
            await self._install_wrong_ip_admin_network_access(mac_address, ip_address)

    async def _refresh_admin_dhcp_hosts(self, zones: tuple[str, ...]) -> bool:
        try:
            from api.network.zones.services.dhcp_service import DHCPService

            service = DHCPService()
            for zone in zones:
                changed = await service.generate_flat_mode_hosts(
                    zone, raise_on_error=True
                )
                if type(changed) is not bool:
                    return False
            return await service.reload_dnsmasq_debounced() is True
        except Exception as exc:
            get_module_logger(__name__).warning(
                "DHCP admin host refresh failed: %s", type(exc).__name__
            )
            return False

    async def _admin_dhcp_reservation_ready(
        self, mac_address: str, reserved_ip: str
    ) -> bool:
        key = f"dhcp_reservation:{mac_address}"
        row = await db.get(key)
        if await db.confirm_durable_value(key, row) is not True:
            raise NetworkError("Admin DHCP reservation observation was not confirmed")
        if row is None:
            return False
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("mac_address"), str)
            or row["mac_address"].lower() != mac_address.lower()
            or row.get("ip_address") != reserved_ip
        ):
            raise NetworkError("Admin DHCP reservation metadata does not match")
        return True

    async def _repair_wrong_ip_admin_reservation(
        self,
        mac_address: str,
        reserved_ip: str,
    ) -> bool:
        try:
            from ...certificates.network.ip_binding import cert_ip_binding_manager

            if not await self._admin_dhcp_reservation_ready(mac_address, reserved_ip):
                created = await cert_ip_binding_manager._create_dhcp_static_reservation(
                    mac_address, reserved_ip, "admin-device"
                )
                if created is not True:
                    return False
                get_module_logger(__name__).info(
                    "DHCP-ADMIN-WRONG-IP: Created missing DHCP reservation "
                    "MAC:%s -> %s",
                    mac_address,
                    reserved_ip,
                )
            if not await self._refresh_admin_dhcp_hosts(("admin", "isolation")):
                return False
            get_module_logger(__name__).info(
                "DHCP-ADMIN-WRONG-IP: Confirmed admin and isolation host refresh "
                "for MAC:%s",
                mac_address,
            )
            return True
        except Exception as exc:
            get_module_logger(__name__).warning(
                "DHCP admin reservation repair failed: %s", type(exc).__name__
            )
            return False

    async def _renew_wrong_ip_admin_lease(
        self,
        mac_address: str,
        ip_address: str,
        reserved_ip: str,
    ) -> None:
        released = False
        try:
            from api.network.zones.services.dhcp_service import DHCPService

            dhcp_svc = DHCPService()
            if not await dhcp_svc.verify_admin_pin_present(mac_address, "admin"):
                get_module_logger(__name__).error(
                    f"DHCP-ADMIN-WRONG-IP: admin pin for {mac_address} absent "
                    f"after regen — NOT releasing {ip_address} (would re-land "
                    f"in base range)"
                )
            else:
                released = await dhcp_svc.release_and_remove_lease(
                    mac_address, lease_ip_hint=ip_address
                )
            if released:
                get_module_logger(__name__).info(
                    f"DHCP-ADMIN-WRONG-IP: Released lease for {mac_address} "
                    f"(IP hint: {ip_address}) to force DHCPDISCOVER"
                )
                await db.set(
                    f"admin_recently_released:{mac_address}:{ip_address}",
                    {"ts": datetime.now(UTC).isoformat()},
                    expire=600,
                )
        except Exception as release_err:
            get_module_logger(__name__).warning(
                f"DHCP-ADMIN-WRONG-IP: Lease release failed: {release_err}"
            )

        if released:
            try:
                nudge = await dhcp_svc.nudge_client_redhcp(mac_address, ip_address)
                get_module_logger(__name__).info(
                    f"DHCP-ADMIN-WRONG-IP: nudged {mac_address} to re-DHCP "
                    f"(method={nudge}) — will reconnect and get {reserved_ip}"
                )
            except Exception as nudge_err:
                get_module_logger(__name__).warning(
                    f"DHCP-ADMIN-WRONG-IP: client nudge failed: {nudge_err}"
                )

    async def _install_wrong_ip_admin_network_access(
        self,
        mac_address: str,
        ip_address: str,
    ) -> None:
        from api.core.config import get_config as _get_cfg2

        _lan_prefix2 = ".".join(_get_cfg2().network.ROUTER_IP.split(".")[:3]) + "."
        if ip_address.startswith(_lan_prefix2):
            try:
                from api.network.firewall import FirewallAction, firewall_manager

                await firewall_manager.add_ip_based_rule(
                    ip_address=ip_address,
                    zone="admin",
                    action=FirewallAction.ACCEPT,
                    reference_id=f"dhcp_admin_wrong_ip_{ip_address.replace('.', '_')}",
                    created_by="dhcp_event_wrong_ip",
                    source_mac=mac_address,
                )
            except Exception as fw_err:
                get_module_logger(__name__).warning(
                    f"DHCP-ADMIN-WRONG-IP: Firewall rule failed: {fw_err}"
                )

            try:
                from api.core.config import get_config
                from api.network.nat_manager import get_nat_manager

                wan_interface = get_config().network.WAN_INTERFACE
                nat_mgr = get_nat_manager()
                rule_name = f"dhcp_admin_wrong_ip_{ip_address.replace('.', '_')}"
                if rule_name not in nat_mgr.rules:
                    await nat_mgr.add_masquerade_rule(
                        name=rule_name,
                        out_interface=wan_interface,
                        source_address=f"{ip_address}/32",
                        source_zone="admin",
                        description=f"NAT for admin device at wrong IP {ip_address}",
                    )
            except Exception as nat_err:
                get_module_logger(__name__).warning(
                    f"DHCP-ADMIN-WRONG-IP: MASQUERADE rule failed: {nat_err}"
                )

    async def _ensure_admin_dhcp_reservation(
        self, cert_serial: str, mac_address: str, ip_address: str
    ) -> None:
        try:
            from ...certificates.network.ip_binding import cert_ip_binding_manager

            reserved_ip = await cert_ip_binding_manager.get_reserved_static_ip(
                cert_serial
            )
            if not reserved_ip:
                return

            if await self._admin_dhcp_reservation_ready(mac_address, reserved_ip):
                return

            get_module_logger(__name__).info(
                f"DHCP-ENSURE: Creating missing DHCP reservation for MAC:{mac_address} "
                f"-> IP:{reserved_ip} (cert:{cert_serial[:16]}...)"
            )

            created = await cert_ip_binding_manager._create_dhcp_static_reservation(
                mac_address, reserved_ip, "admin-device"
            )
            if created is not True:
                return

            existing_mac_binding = await db.get(mac_cert_binding_key(mac_address))
            if not existing_mac_binding:
                binding = await cert_ip_binding_manager.get_binding(
                    cert_serial, identifier_type="cert"
                )
                username = binding.username if binding else "admin"
                device_uuid = binding.device_uuid if binding else None

                await db.set(
                    mac_cert_binding_key(mac_address),
                    {
                        "certificate_serial": cert_serial,
                        "device_uuid": device_uuid,
                        "username": username,
                        "zone": "admin",
                        "created_at": datetime.now(UTC).isoformat(),
                        "source": "dhcp_event_backfill",
                    },
                )

            if await self._refresh_admin_dhcp_hosts(("admin",)):
                get_module_logger(__name__).info(
                    "DHCP-ENSURE: Confirmed admin host refresh for MAC:%s",
                    mac_address,
                )

        except Exception as e:
            get_module_logger(__name__).debug(
                f"DHCP-ENSURE: Reservation check failed for {mac_address}: {e}"
            )

    async def _find_webauthn_admin_for_mac(self, mac_address: str) -> dict | None:
        try:
            mac_binding = await db.get(mac_cert_binding_key(mac_address))
            if not mac_binding:
                return None

            cert_serial = mac_binding.get("certificate_serial", "")
            if not cert_serial.startswith("webauthn:"):
                return None

            from ..zones.certificate_assignment import active_certificate_assignment

            zone_assignment = await active_certificate_assignment(db, cert_serial)
            if (
                not zone_assignment
                or not zone_assignment.get("is_active", True)
                or zone_assignment.get("zone_id") != "admin"
            ):
                return None

            return {
                "certificate_serial": cert_serial,
                "zone_id": "admin",
                "username": zone_assignment.get("username", "unknown"),
            }

        except Exception as e:
            get_module_logger(__name__).debug(
                f"WebAuthn admin lookup failed for {mac_address}: {e}"
            )
            return None

    async def _restore_webauthn_admin_zone(
        self, admin_info: dict, ip_address: str, mac_address: str
    ) -> None:
        try:
            lock_key = f"admin_reauth_lock:{mac_address}"
            lock_acquired = await db.set_nx(
                lock_key,
                {"ip": ip_address, "ts": datetime.now(UTC).isoformat()},
                expire=30,
            )
            if not lock_acquired:
                get_module_logger(__name__).debug(
                    f"Admin re-auth lock unavailable for {mac_address}"
                )
                return

            cert_serial = admin_info["certificate_serial"]
            username = admin_info.get("username", "unknown")

            get_module_logger(__name__).info(
                f"DHCP-ADMIN-REAUTH: Restoring admin zone for {mac_address} "
                f"(cert: {cert_serial[:16]}..., user: {username}, new IP: {ip_address})"
            )

            from api.network.firewall import firewall_manager

            await firewall_manager.remove_device_rule(mac_address)
            rule_added = await firewall_manager.add_device_to_zone(
                mac_address, "admin", temporary=False
            )
            if rule_added is False:
                raise RuntimeError("Admin zone firewall rule was refused")

            binding_written = await db.set(
                f"ip_cert_binding:{ip_address}",
                {
                    "certificate_serial": cert_serial,
                    "mac_address": mac_address,
                    "ip_address": ip_address,
                    "updated_at": datetime.now(UTC).isoformat(),
                    "source": "dhcp_admin_reauth",
                },
                expire=86400,
            )
            if binding_written is False:
                raise RuntimeError("Admin IP binding persistence was refused")

            get_module_logger(__name__).info(
                f"DHCP-ADMIN-REAUTH: Successfully restored admin zone for {mac_address} -> {ip_address}"
            )

        except Exception as e:
            get_module_logger(__name__).error(
                f"DHCP-ADMIN-REAUTH failed for {mac_address}: {e}", exc_info=True
            )

    async def _auto_isolate_device(
        self, mac_address: str, ip_address: str, hostname: str | None
    ) -> None:
        from api.core.config import get_config as _get_cfg3

        if ip_address == _get_cfg3().network.ROUTER_IP:
            return

        try:
            setup_auth = await db.get(f"setup_authorized_mac:{mac_address}")
            if setup_auth:
                get_module_logger(__name__).info(
                    f"DHCP-AUTO-ISOLATE: Skipping isolation for {mac_address} "
                    f"({ip_address}) — device is currently performing setup"
                )
                return

            if await self._lease_is_first_boot():
                dedup_key = f"dhcp_auto_isolate_skip_logged:{mac_address}"
                if not await db.get(dedup_key):
                    get_module_logger(__name__).info(
                        f"DHCP-AUTO-ISOLATE: Skipping isolation for {mac_address} "
                        f"({ip_address}) — first-boot setup (no admin configured)"
                    )
                    await db.set(
                        dedup_key, {"ts": datetime.now(UTC).isoformat()}, expire=300
                    )
                return
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        existing_zone = await self._find_zone_for_mac(mac_address)

        if existing_zone:
            if await self._port_fixes_zone(mac_address, ip_address, existing_zone):
                return
            if not await self._is_ip_in_zone_range(
                ip_address, existing_zone
            ) and not await self._lease_already_in_zone_range(
                mac_address, ip_address, existing_zone
            ):
                await self._trigger_wrong_ip_release(
                    mac_address, ip_address, existing_zone
                )
            return

        await self._isolate_unassigned_lease(mac_address, ip_address, hostname)

    async def _isolate_unassigned_lease(
        self, mac_address: str, ip_address: str, hostname: str | None
    ) -> None:
        from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock
        from ..zones import zone_manager
        from ..zones.services.device_service import AUTO_ISOLATION_ASSIGNER

        logger = get_module_logger(__name__)
        device_name = hostname or f"unknown-{mac_address[-5:]}"
        try:
            async with security_lock(IPS_MUTATION_LOCK_KEY):
                binding = await db.get(mac_cert_binding_key(mac_address))
                if isinstance(binding, dict) and binding.get("zone") == "admin":
                    logger.info(
                        "DHCP-AUTO-ISOLATE: Admin binding exists for %s", mac_address
                    )
                    return

                logger.info(
                    "DHCP-AUTO-ISOLATE: %s (%s) → isolation", mac_address, ip_address
                )
                _, old_zone_ids = await zone_manager.begin_zone_change(
                    device_mac=mac_address,
                    device_name=device_name,
                    zone_id="isolation",
                    assigned_by=AUTO_ISOLATION_ASSIGNER,
                )
            await zone_manager.apply_zone_network_effects(
                device_mac=mac_address,
                device_name=device_name,
                zone_id="isolation",
                assigned_by=AUTO_ISOLATION_ASSIGNER,
                old_zone_ids=old_zone_ids,
            )
        except Exception as exc:
            logger.warning("DHCP-AUTO-ISOLATE failed: %s", exc)

    async def _port_fixes_zone(
        self, mac_address: str, ip_address: str, assigned_zone: str
    ) -> bool:
        try:
            from api.network.zones.bridge_zone import port_fixed_zone

            fixed = await port_fixed_zone(mac_address)
        except Exception:  # noqa: BLE001
            return False
        if fixed is None:
            return False
        zone_id, bridge = fixed
        if zone_id != assigned_zone:
            dedup_key = f"dhcp_port_fixed_zone_logged:{mac_address}"
            if not await db.get(dedup_key):
                get_module_logger(__name__).info(
                    f"DHCP-PORT-ZONE: {mac_address} ({ip_address}) is on {bridge} "
                    f"(zone '{zone_id}'), assigned '{assigned_zone}' - not "
                    f"releasing, the port decides its segment"
                )
                await db.set(
                    dedup_key, {"ts": datetime.now(UTC).isoformat()}, expire=3600
                )
        return True

    async def _lease_already_in_zone_range(
        self, mac_address: str, event_ip: str, zone_id: str
    ) -> bool:
        try:
            from .lease_lookup import resolve_ips_for_mac

            for current_ip in await resolve_ips_for_mac(mac_address):
                if current_ip != event_ip and await self._is_ip_in_zone_range(
                    current_ip, zone_id
                ):
                    get_module_logger(__name__).info(
                        f"DHCP-ZONE-MISMATCH: {mac_address} event address "
                        f"{event_ip} is stale - current lease {current_ip} is "
                        f"already in zone '{zone_id}', not releasing"
                    )
                    return True
        except Exception as e:  # noqa: BLE001
            get_module_logger(__name__).debug(
                f"DHCP-ZONE-MISMATCH: current-lease check failed for "
                f"{mac_address}: {e}"
            )
        return False

    async def _trigger_wrong_ip_release(
        self, mac_address: str, ip_address: str, target_zone_id: str
    ) -> None:
        dedup_key = f"ip_zone_mismatch_fix:{mac_address}"
        if await db.get(dedup_key):
            return
        await db.set(dedup_key, {"ts": datetime.now(UTC).isoformat()}, expire=120)

        get_module_logger(__name__).warning(
            f"DHCP-ZONE-MISMATCH: {mac_address} has IP {ip_address} "
            f"outside zone '{target_zone_id}' range — forcing re-release"
        )
        try:
            from api.network.zones.services.dhcp_service import DHCPService

            dhcp_svc = DHCPService()
            await dhcp_svc.generate_flat_mode_hosts(target_zone_id)
            await dhcp_svc.reload_dnsmasq_debounced()
            import asyncio

            await asyncio.sleep(0.3)
            if (
                target_zone_id == "admin"
                and not await dhcp_svc.verify_admin_pin_present(mac_address, "admin")
            ):
                get_module_logger(__name__).error(
                    f"DHCP-ZONE-MISMATCH: admin pin for {mac_address} absent after "
                    f"regen — NOT releasing (would re-land in base range)"
                )
                return
            if (
                await dhcp_svc.release_and_remove_lease(
                    mac_address, lease_ip_hint=ip_address, expected_ip=ip_address
                )
                is not True
            ):
                get_module_logger(__name__).warning(
                    "DHCP-ZONE-MISMATCH: release unconfirmed for %s", mac_address
                )
                return
            await dhcp_svc.nudge_client_redhcp(mac_address, ip_address)
        except Exception as e:
            get_module_logger(__name__).warning(
                f"DHCP-ZONE-MISMATCH fix failed for {mac_address}: {e}"
            )

    async def _is_ip_in_zone_range(self, ip_address: str, zone_id: str) -> bool:
        try:
            import ipaddress as _ipa

            from api.network.zones import zone_manager

            if not zone_manager._is_flat_mode():
                return True

            zone = await zone_manager.get_zone_info(zone_id)
            if not zone:
                return True

            start_str = zone.flat_mode_ip_start or zone.dhcp_range_start
            end_str = zone.flat_mode_ip_end or zone.dhcp_range_end
            if not start_str or not end_str:
                return True

            ip = _ipa.IPv4Address(ip_address)
            return _ipa.IPv4Address(start_str) <= ip <= _ipa.IPv4Address(end_str)
        except Exception:
            return True

    async def _find_zone_for_mac(self, mac_address: str) -> str | None:
        binding = await db.get(mac_cert_binding_key(mac_address))
        if binding:
            return binding.get("zone")

        keys = await db.keys(
            f"zone_assignment:{mac_address.replace(':', '')}*", user_context=None
        )
        for key in keys:
            data = await db.get(key)
            if data and data.get("is_active", True):
                return data.get("zone_id")

        return None

    async def _refresh_returning_device_neighbor(
        self, mac_address: str, ip_address: str, zone: str | None
    ) -> None:
        try:
            if not zone or zone == "isolation":
                return
            topology_data = await db.get("system:network_topology")
            if not topology_data or topology_data.get("mode") != "flat":
                return

            from api.core.config import get_config as _get_cfg

            bridge = _get_cfg().network.ROUTER_INTERFACE

            from ...infrastructure.system.command_executor import CommandExecutor

            await CommandExecutor.execute_validated_command(
                cmd=["arping", "-c", "2", "-I", bridge, ip_address],
                command_type="network",
                ignore_errors=True,
                timeout_seconds=4,
            )
            get_module_logger(__name__).debug(
                f"DHCP-RESUME: refreshed neighbour for {mac_address} "
                f"({ip_address}) on {bridge} after DHCP re-announce"
            )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (resume neighbour refresh best-effort)",
                exc_info=_audit_exc,
            )

    async def _follow_pinhole_targets(self, mac_address: str, ip_address: str) -> None:
        from ..zones.manager import zone_manager

        for attr in ("_print_mode_manager", "_camera_mode_manager"):
            manager = getattr(zone_manager, attr, None)
            if manager is None:
                continue
            try:
                await manager.on_lease(mac_address, ip_address)
            except Exception as exc:  # noqa: BLE001
                get_module_logger(__name__).error(
                    f"Pinhole rebuild after lease {mac_address} -> {ip_address} "
                    f"failed ({attr}): {exc!r}"
                )

    async def _withdraw_reused_address_scope(
        self, mac_address: str, ip_address: str
    ) -> None:
        try:
            from ..ui.network_map import network_map_service

            await network_map_service.rescope_address_reuse(mac_address, ip_address)
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).error(
                f"Connection-rule address hand-over check for {ip_address} "
                f"({mac_address}) failed: {exc!r}"
            )

    async def _follow_connection_rule_peers(
        self, mac_address: str, ip_address: str
    ) -> None:
        try:
            from ..ui.network_map import network_map_service

            await network_map_service.on_lease(mac_address, ip_address)
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).error(
                f"Connection-rule re-scope after lease {mac_address} -> "
                f"{ip_address} failed: {exc!r}"
            )

    async def _apply_mac_ip_pinning(self, mac_address: str, ip_address: str) -> None:
        try:
            topology_data = await db.get("system:network_topology")
            mode = (topology_data or {}).get("mode")
            vlan = mode == "vlan"
            from api.core.config import get_config

            if mode != "flat" and not (
                vlan and get_config().network.VLAN_PINNING_ENABLED
            ):
                return

            zone_id = await self._find_zone_for_mac(mac_address)
            if not zone_id:
                if await self._lease_is_first_boot():
                    zone_id = "trusted"
                else:
                    device_info = await db.get(
                        DatabaseKeys.device_info_key(mac_address)
                    )
                    if device_info:
                        zone_id = device_info.get("zone", "isolation")
                    else:
                        zone_id = "isolation"

            from ..zones.manager import zone_manager

            if zone_manager and zone_manager._firewall_svc:
                ok, msg = await zone_manager._firewall_svc.reconcile_mac_ip_pinning(
                    dhcp_lease=(mac_address, ip_address, zone_id),
                )
                if not ok:
                    get_module_logger(__name__).warning(
                        f"MAC/ARP pin reconcile after lease for {mac_address}: {msg}"
                    )
            else:
                get_module_logger(__name__).debug(
                    "MAC-IP pinning skipped: zone_manager not initialized"
                )
        except Exception as e:
            get_module_logger(__name__).warning(
                f"MAC-IP pinning failed for {mac_address}/{ip_address}: {e}"
            )

    @staticmethod
    def _collect_fingerprint(
        record: dict,
        *,
        mac: str,
        client_id: str | None,
        vendor_class: str | None,
        requested_options: str | None,
    ) -> bool:
        try:
            changed = _merge_fingerprint(
                record,
                mac=mac,
                client_id=client_id,
                vendor_class=vendor_class,
                requested_options=requested_options,
            )
            from ...devices.dhcp_fingerprint_db import apply_fingerprint_hints

            if apply_fingerprint_hints(record):
                changed = True
            return changed
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                "DHCP-LEASE: fingerprint collection skipped for %s: %s", mac, exc
            )
            return False

    @staticmethod
    async def _classify_new_device(
        hostname: str | None,
        mac_address: str,
        vendor_class: str | None = None,
        requested_options: str | None = None,
    ) -> tuple[str, str | None, str | None]:
        try:
            from ...devices import device_manager

            return await device_manager._classify_device(
                hostname or "unknown",
                mac_address,
                dhcp_vendor_class=vendor_class,
                dhcp_param_list=requested_options,
            )
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                "DHCP-LEASE: lease-time classification skipped for %s: %s",
                mac_address,
                exc,
            )
            return "unknown", None, None

    async def _match_isolation_fingerprint(
        self,
        mac_address: str,
        ip_address: str,
        hostname: str | None,
        client_id: str | None,
    ) -> None:
        from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

        try:
            async with security_lock(IPS_MUTATION_LOCK_KEY):
                await self._match_isolation_fingerprint_locked(
                    mac_address, ip_address, hostname, client_id
                )
        except Exception as exc:
            get_module_logger(__name__).debug(
                "Fingerprint isolation unavailable for %s: %s", mac_address, exc
            )

    async def _match_isolation_fingerprint_locked(
        self,
        mac_address: str,
        ip_address: str,
        hostname: str | None,
        client_id: str | None,
    ) -> None:
        try:
            from api.core.config import get_config

            if not get_config().network.ISOLATION_FINGERPRINT_ENABLED:
                return

            if await self._lease_is_first_boot():
                return

            device_info_key = DatabaseKeys.device_info_key(mac_address)
            device_info = await db.get(device_info_key)

            fp = await _ensure_lease_isolation_fingerprint(
                mac_address, client_id, hostname, device_info_key, device_info
            )
            if not fp:
                return

            from ..zones.isolation_fingerprint import read_snapshot, refresh_pointer

            snapshot = await read_snapshot(db, fp)
            flagged = snapshot.flag
            if not flagged:
                return

            from ..zones import zone_manager
            from ..zones.services.device_service import (
                FINGERPRINT_REISOLATION_ASSIGNER,
            )

            current_zone = await zone_manager.get_device_zone(mac_address)
            flagged_mac = flagged.get("mac") if isinstance(flagged, dict) else None
            approver = await self._admin_assignment_by(mac_address, current_zone)
            if approver and not _same_mac(flagged_mac, mac_address):
                await self._report_fingerprint_collision(
                    mac_address, current_zone, approver, flagged_mac
                )
                return

            if not await refresh_pointer(db, fp, snapshot, mac_address):
                return

            if current_zone == "isolation":
                if zone_manager._firewall_svc:
                    await zone_manager._firewall_svc.reconcile_isolation_rules()
                return

            device_name = (
                (device_info.get("hostname") if isinstance(device_info, dict) else None)
                or hostname
                or mac_address
            )
            await zone_manager.assign_device_to_zone(
                device_mac=mac_address,
                device_name=device_name,
                zone_id="isolation",
                assigned_by=FINGERPRINT_REISOLATION_ASSIGNER,
            )
            from ...infrastructure.logging.audit_logger import audit_logger

            await audit_logger.log_security_event(
                event_type="device_isolated",
                details={
                    "device_mac": mac_address,
                    "reason": "fingerprint_match_after_mac_rotation",
                },
                severity="high",
            )
            from ...infrastructure.notifications.dispatch import notify_admin_alert

            await notify_admin_alert(
                "device_auto_isolated",
                event_key=mac_address,
                title="Device isolated automatically",
                body=(
                    f"{device_name or mac_address} came back with a new address "
                    f"({mac_address}) but the fingerprint of an isolated device, "
                    "so it was put back in isolation."
                ),
                severity="medium",
                cooldown_seconds=86400,
                url="/admin/devices",
            )
            get_module_logger(__name__).warning(
                f"DHCP-LEASE: re-isolated {mac_address} by fingerprint "
                f"after MAC rotation"
            )
        except Exception as _fp_exc:
            _audit_silent_logger.debug(
                "isolation fingerprint match best-effort: %s", _fp_exc
            )

    @staticmethod
    async def _sync_assignment_address(
        mac_address: str, ip_address: str, cert_serial: str | None
    ) -> bool:
        changed = False
        try:
            keys: list[str] = []
            compact = mac_address.replace(":", "")
            variants = dict.fromkeys((compact, compact.upper(), compact.lower()))
            try:
                from ..zones import zone_manager

                zone_ids = list(zone_manager.zones)
            except Exception:  # noqa: BLE001
                zone_ids = []
            if zone_ids:
                candidates = [
                    f"zone_assignment:{v}_{z}" for v in variants for z in zone_ids
                ]
                rows = await db.mget(candidates)
                keys.extend(k for k, row in zip(candidates, rows) if row)
            else:
                for variant in variants:
                    cursor = 0
                    while True:
                        cursor, found = await db.scan(
                            cursor, match=f"zone_assignment:{variant}_*", count=100
                        )
                        keys.extend(k for k in found if k not in keys)
                        if cursor == 0:
                            break
            if cert_serial:
                keys.append(f"zone_assignment:cert:{cert_serial}")
            for key in keys:
                record = await db.get(key)
                if not isinstance(record, dict) or not record.get("zone_id"):
                    continue
                if ":cert:" not in key and not _same_mac(
                    record.get("device_mac"), mac_address
                ):
                    continue
                if record.get("current_ip") == ip_address:
                    continue
                record["current_ip"] = ip_address
                await db.set(key, record)
                changed = True
        except Exception as exc:
            _audit_silent_logger.debug(
                "assignment address sync best-effort: %s", exc, exc_info=exc
            )
            return False
        if changed:
            _schedule_dns_reapply_coalesced()
        return changed

    @staticmethod
    async def _admin_assignment_by(mac_address: str, zone_id: str | None) -> str | None:
        if not zone_id or zone_id == "isolation":
            return None
        from ..zones.services.device_service import SYSTEM_ASSIGNERS

        compact = mac_address.replace(":", "")
        for variant in dict.fromkeys((compact, compact.upper(), compact.lower())):
            record = await db.get(f"zone_assignment:{variant}_{zone_id}")
            if isinstance(record, dict):
                assigned_by = record.get("assigned_by")
                if assigned_by and assigned_by not in SYSTEM_ASSIGNERS:
                    return str(assigned_by)
                return None
        return None

    @staticmethod
    async def _report_fingerprint_collision(
        mac_address: str,
        zone_id: str | None,
        approver: str,
        flagged_mac: str | None,
    ) -> None:
        from ...infrastructure.logging.audit_logger import audit_logger

        await audit_logger.log_security_event(
            event_type="isolation_fingerprint_collision",
            details={
                "device_mac": mac_address,
                "zone_id": zone_id,
                "assigned_by": approver,
                "flagged_mac": flagged_mac,
            },
            severity="medium",
        )
        get_module_logger(__name__).warning(
            f"DHCP-LEASE: {mac_address} shares the isolation fingerprint of "
            f"{flagged_mac} but was placed in {zone_id} by {approver}; "
            "left in place"
        )

    async def _retire_lease_indexes(
        self, mac_address: str, ip_address: str, event_stamp: str | None
    ) -> tuple[bool, dict | None]:
        from ...core.config import _get_system_value

        forward_key = DatabaseKeys.dhcp_lease_key(mac_address)
        reverse_key = f"dhcp_lease_by_ip:{ip_address}"
        release_key = lease_release_key(mac_address, ip_address)
        keys = [forward_key, reverse_key]
        async with self._lease_index_lock:
            if event_stamp is not None:
                live, saved = await db.mget_durable_copies([*keys, release_key])
                if has_newer_lease_event(event_stamp, *live, *saved):
                    return (False, None)
            else:
                live = await db.mget_primary(keys)
                saved = await db.mget(keys) if None in live else live
            forward, reverse = (
                live_row if live_row is not None else saved_row
                for live_row, saved_row in zip(live[:2], saved[:2], strict=True)
            )
            forward_matches = (
                isinstance(forward, dict) and forward.get("ip_address") == ip_address
            )
            reverse_matches = (
                isinstance(reverse, dict)
                and str(reverse.get("mac_address", "")).lower() == mac_address
            )
            superseded = (forward is not None and not forward_matches) or (
                reverse is not None and not reverse_matches
            )
            if event_stamp is not None and not superseded:
                spool_age = _get_system_value(
                    "DHCP_EVENT_SPOOL_MAX_AGE_SECONDS", 900, int
                )
                if not await db.set_durable(
                    release_key, {"event_stamp": event_stamp}, expire=max(1, spool_age)
                ):
                    raise StorageError("DHCP release marker was not confirmed")
            if forward_matches and not await db.delete_matching_durable(
                forward_key, forward
            ):
                raise StorageError("DHCP forward lease removal was not confirmed")
            if reverse_matches and not await db.delete_matching_durable(
                reverse_key, reverse
            ):
                raise StorageError("DHCP reverse lease removal was not confirmed")
            return (not superseded, forward if forward_matches else None)

    async def _handle_release(
        self,
        mac_address: str,
        ip_address: str,
        *,
        event_stamp: str | None = None,
        defer_followup: bool = False,
    ) -> str | None:
        retired, lease_record = await self._retire_lease_indexes(
            mac_address, ip_address, event_stamp
        )
        if not retired:
            get_module_logger(__name__).info(
                "DHCP: release superseded for %s / %s",
                mac_address,
                ip_address,
            )
            return None
        reason = self._classify_lease_teardown(lease_record)

        if reason == "expired":
            get_module_logger(__name__).info(
                f"DHCP-EXPIRED: {mac_address} lease on {ip_address} timed out "
                f"(no renewal within DHCP_LEASE_TIME) — the device stopped "
                f"talking, it did not release the address"
            )
        elif reason == "released":
            get_module_logger(__name__).info(
                f"DHCP-RELEASE: {mac_address} released {ip_address}"
            )
        else:
            get_module_logger(__name__).info(
                f"DHCP-LEASE-GONE: {mac_address} lost {ip_address} "
                f"(cannot tell expiry from release)"
            )

        operation = self._finish_release(mac_address, ip_address)
        if defer_followup:
            _spawn_bg(operation, f"dhcp_release_followup:{mac_address}")
        else:
            await operation
        return reason

    async def _finish_release(self, mac_address: str, ip_address: str) -> None:
        try:
            from ..zones.manager import zone_manager

            if zone_manager and zone_manager._firewall_svc:
                await zone_manager._firewall_svc.reconcile_mac_ip_pinning()
        except Exception as pin_exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"MAC/ARP pin reconcile after release of {ip_address}: {pin_exc}"
            )

        try:
            from ..ui.network_map import network_map_service

            current = await db.mget_primary(
                [
                    DatabaseKeys.dhcp_lease_key(mac_address),
                    f"dhcp_lease_by_ip:{ip_address}",
                ]
            )
            if all(row is None for row in current):
                await network_map_service.on_release(mac_address, ip_address)
        except Exception as scope_exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"Connection-rule re-scope after release of {ip_address}: {scope_exc}"
            )

    @staticmethod
    def _parse_dnsmasq_duration(value: str) -> int | None:
        text = str(value or "").strip().lower()
        if not text or text == "infinite":
            return None
        units = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
        multiplier = 1
        if text[-1] in units:
            multiplier = units[text[-1]]
            text = text[:-1]
        try:
            seconds = int(text)
        except ValueError:
            return None
        return seconds * multiplier if seconds > 0 else None

    def _classify_lease_teardown(self, lease_record: dict | None) -> str:
        if not isinstance(lease_record, dict):
            return "unknown"
        last_seen_raw = lease_record.get("last_seen")
        if not last_seen_raw:
            return "unknown"

        from ...core.config import _get_system_value

        lease_seconds = self._parse_dnsmasq_duration(
            _get_system_value("DHCP_LEASE_TIME", "12h")
        )
        if lease_seconds is None:
            return "unknown"

        try:
            last_seen = datetime.fromisoformat(
                str(last_seen_raw).replace("Z", "+00:00")
            )
        except (TypeError, ValueError):
            return "unknown"
        if last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=UTC)

        elapsed = (datetime.now(UTC) - last_seen).total_seconds()
        slack = min(60.0, lease_seconds * 0.05)
        if elapsed >= lease_seconds - slack:
            return "expired"
        return "released"

    def _same_subnet(self, ip1: str, ip2: str, prefix: int = 24) -> bool:
        try:
            import ipaddress

            net = ipaddress.IPv4Network(f"{ip1}/{prefix}", strict=False)
            return ipaddress.IPv4Address(ip2) in net
        except (ValueError, TypeError):
            return False

    @staticmethod
    async def _follow_same_device(
        mac_address: str, ip_address: str, hostname: str | None, client_id: str | None
    ) -> None:
        try:
            if await DHCPEventHandler._lease_is_first_boot():
                return
            from ...devices import merge_proposals

            fp = await merge_proposals.fingerprint_for(mac_address, hostname, client_id)
            await merge_proposals.on_lease_fingerprint(mac_address, ip_address, fp)
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"Same-device follow for {mac_address}: {exc}"
            )

    @staticmethod
    async def _follow_connection_rule_identity(
        cert_serial: str, mac_address: str, ip_address: str
    ) -> None:
        try:
            from ..ui.network_map import network_map_service

            await network_map_service.on_device_mac_rotated(
                cert_serial, mac_address, ip_address
            )
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).warning(
                f"Connection-rule identity follow for {mac_address}: {exc}"
            )

    async def _find_certificate_for_mac(
        self,
        mac_address: str,
        ip_address: str | None = None,
        client_id: str | None = None,
    ) -> str | None:
        binding_key = mac_cert_binding_key(mac_address)
        binding_data = await db.get(binding_key)
        if binding_data:
            return binding_data.get("certificate_serial")

        if client_id:
            cid_binding = await db.get(mac_cert_binding_cid_key(client_id))
            if cid_binding:
                cert_serial = cid_binding.get("certificate_serial")
                if cert_serial:
                    await db.set(
                        binding_key,
                        {**cid_binding, "created_at": _binding_stamp()},
                        expire=86400 * 30,
                    )
                    return cert_serial

        cursor = 0
        while True:
            cursor, keys = await db.scan(
                cursor,
                match="zone_assignment:cert:*",
                count=_CERT_ASSIGNMENT_SCAN_COUNT,
            )
            for key in keys:
                assignment = await db.get(key)
                if (
                    assignment
                    and assignment.get("is_active", True)
                    and assignment.get("mac_address") == mac_address
                ):
                    return assignment.get("certificate_serial")
            if cursor == 0:
                break

        if ip_address:
            cursor = 0
            while True:
                cursor, keys = await db.scan(
                    cursor, match="zone_transition:*", count=100
                )
                for key in keys:
                    token = await db.get(key)
                    if not token or token.get("status") != "pending":
                        continue

                    from_ip = token.get("from_ip", "")
                    target_ip = token.get("target_ip", "")
                    if self._same_subnet(from_ip, ip_address) or (
                        target_ip and self._same_subnet(target_ip, ip_address)
                    ):
                        cert_serial = token.get("certificate_serial") or key.replace(
                            "zone_transition:", ""
                        )
                        get_module_logger(__name__).info(
                            f"DHCP-RANDOM-MAC: Found cert via zone transition: "
                            f"{cert_serial[:16]}... for new MAC:{mac_address}"
                        )
                        await _record_certificate_mac_match(binding_key, cert_serial)
                        return cert_serial
                if cursor == 0:
                    break

        if ip_address:
            reverse_data = await db.get(f"ip_cert_binding:{ip_address}")
            if reverse_data:
                cert_serial = reverse_data.get("certificate_serial")
                if cert_serial:
                    get_module_logger(__name__).info(
                        f"DHCP-RANDOM-MAC: Found cert via IP lookup: "
                        f"{cert_serial[:16]}... for MAC:{mac_address}"
                    )
                    await _record_certificate_mac_match(binding_key, cert_serial)
                    return cert_serial

        return None

    async def _update_certificate_ip(
        self, certificate_serial: str, new_ip: str, mac_address: str
    ) -> bool:
        try:
            from ...certificates.network.ip_binding import cert_ip_binding_manager

            static_ip = await cert_ip_binding_manager.get_reserved_static_ip(
                certificate_serial
            )
            if static_ip and new_ip != static_ip:
                get_module_logger(__name__).info(
                    f"DHCP-UPDATE: Skipping IP update for cert:{certificate_serial[:16]}... "
                    f"- has static reservation {static_ip}, DHCP reported {new_ip} "
                    f"(device hasn't renewed yet)"
                )
                return False

            existing_binding = await cert_ip_binding_manager.get_binding(
                certificate_serial
            )
            if not existing_binding:
                get_module_logger(__name__).debug(
                    f"DHCP-UPDATE: Skipping IP update for cert:{certificate_serial[:16]}... "
                    f"(binding not yet created, setup in progress)"
                )
                return False

            success = await cert_ip_binding_manager.update_ip(
                certificate_serial, new_ip
            )

            if success:
                get_module_logger(__name__).info(
                    f"DHCP-UPDATE: Certificate {certificate_serial[:16]}... "
                    f"IP updated to {new_ip} (MAC: {mac_address})"
                )

                _existing = await db.get(mac_cert_binding_key(mac_address))
                _updated = _existing if isinstance(_existing, dict) else {}
                _updated["certificate_serial"] = certificate_serial
                await db.set(
                    mac_cert_binding_key(mac_address),
                    _updated,
                    expire=86400 * 30,
                )

            return success

        except Exception as e:
            get_module_logger(__name__).error(
                f"DHCP-UPDATE: Failed to update cert IP: {e}"
            )
            return False

    async def _process_zone_transitions(
        self,
        mac_address: str,
        ip_address: str,
        max_retries: int = 3,
        retry_delay: float = 1.0,
    ) -> None:
        from ...core.config import is_setup_ap_ip

        if is_setup_ap_ip(ip_address):
            return
        for attempt in range(max_retries):
            try:
                if await self._complete_pending_vlan_transition(
                    mac_address, ip_address
                ):
                    return
                if await self._complete_pending_legacy_transition(
                    mac_address, ip_address
                ):
                    return
            except Exception as exc:
                get_module_logger(__name__).warning(
                    "DHCP-TRANSITION: Attempt failed: %s", type(exc).__name__
                )
            if attempt < max_retries - 1:
                await asyncio.sleep(retry_delay)

    async def _complete_pending_vlan_transition(
        self, mac_address: str, ip_address: str
    ) -> bool:
        try:
            from .vlan_transition import vlan_transition_manager

            serial = await self._find_certificate_for_mac(mac_address, ip_address)
            if not serial:
                return False
            status = await vlan_transition_manager.get_transition_status(serial)
            if not isinstance(status, dict) or status.get("status") != "pending":
                return False
            success, message = await vlan_transition_manager.complete_transition(
                certificate_serial=serial, new_ip=ip_address, mac_address=mac_address
            )
            if success is True:
                get_module_logger(__name__).info("DHCP-TRANSITION: %s", message)
                return True
            return False
        except Exception as exc:
            get_module_logger(__name__).debug(
                "DHCP-TRANSITION: VLAN path unavailable: %s", type(exc).__name__
            )
            return False

    @staticmethod
    def _matching_legacy_transition(
        key: str, token: Any, ip_address: str
    ) -> str | None:
        from ...core.config import is_setup_ap_ip

        if not isinstance(token, dict) or token.get("status") != "pending":
            return None
        target = token.get("target_ip")
        if target is not None and target != ip_address:
            return None
        source = token.get("from_ip")
        if target != ip_address and not (
            isinstance(source, str) and is_setup_ap_ip(source)
        ):
            return None
        serial = token.get("certificate_serial")
        if not serial:
            if key.startswith("zone_transition:device:"):
                return None
            serial = key.removeprefix("zone_transition:")
        return serial if isinstance(serial, str) and serial else None

    async def _complete_pending_legacy_transition(
        self, mac_address: str, ip_address: str
    ) -> bool:
        cursor = 0
        visited: set[int] = set()
        while True:
            if cursor in visited:
                raise NetworkError("Transition scan cursor did not advance")
            visited.add(cursor)
            cursor, keys = await db.scan(cursor, match="zone_transition:*", count=100)
            for key in keys:
                token = await db.get(key)
                serial = self._matching_legacy_transition(key, token, ip_address)
                if (
                    serial
                    and await self._complete_zone_transition(
                        cert_serial=serial,
                        token=token,
                        new_ip=ip_address,
                        mac_address=mac_address,
                    )
                    is True
                ):
                    return True
            if cursor == 0:
                return False

    @staticmethod
    def _transition_instant(value: Any) -> datetime:
        try:
            instant = datetime.fromisoformat(value) if isinstance(value, str) else value
        except ValueError:
            raise NetworkError("Transition timestamp is invalid") from None
        if not isinstance(instant, datetime) or instant.utcoffset() is None:
            raise NetworkError("Transition timestamp must include a timezone")
        return instant

    def _pending_transition_deadline(self, token: dict[str, Any]) -> datetime:
        from ...auth.services.zone_assigner import ZoneAssigner

        created = self._transition_instant(token.get("created_at"))
        raw_expiry = token.get("expires_at")
        deadline = (
            self._transition_instant(raw_expiry)
            if raw_expiry is not None
            else created
            + timedelta(minutes=ZoneAssigner.TRANSITION_TOKEN_LIFETIME_MINUTES)
        )
        now = datetime.now(UTC)
        if not (
            created
            <= now
            < deadline
            <= created + timedelta(hours=ZoneAssigner.MAX_TOKEN_LIFETIME_HOURS)
        ):
            raise NetworkError("Transition lifetime is invalid or expired")
        return deadline

    async def _read_pending_zone_transition(
        self, serial: str, snapshot: dict[str, Any], new_ip: str
    ) -> tuple[dict[str, Any], list[str], datetime] | None:
        key = f"zone_transition:{serial}"
        token = await db.get(key)
        if (
            not isinstance(token, dict)
            or token != snapshot
            or token.get("status") != "pending"
            or token.get("certificate_serial") not in (None, serial)
            or not isinstance(token.get("target_zone"), str)
            or not token["target_zone"]
            or not isinstance(token.get("username"), str)
            or not token["username"]
            or not validate_ip_address(new_ip, allow_private=True)
            or (token.get("target_ip") is not None and token["target_ip"] != new_ip)
        ):
            return None
        token = dict(token)
        if await db.confirm_durable_value(key, token) is not True:
            return None
        keys = [key]
        device_uuid = token.get("device_uuid")
        if device_uuid is not None:
            if not isinstance(device_uuid, str) or not device_uuid:
                return None
            alias = f"zone_transition:device:{device_uuid}"
            if await db.confirm_durable_value(alias, token) is not True:
                return None
            keys.insert(0, alias)
        return token, keys, self._pending_transition_deadline(token)

    async def _apply_confirmed_zone_transition(
        self, serial: str, token: dict[str, Any], new_ip: str, mac_address: str
    ) -> None:
        from ...certificates.network.ip_binding import cert_ip_binding_manager
        from ..zones.certificate_assignment import active_certificate_assignment

        identity = await self._confirmed_wrong_ip_record(
            mac_cert_binding_key(mac_address)
        )
        device_uuid = identity.get("device_uuid")
        zone = token["target_zone"]
        if (
            identity.get("certificate_serial") != serial
            or identity.get("username") != token["username"]
            or (
                device_uuid is not None
                and (not isinstance(device_uuid, str) or not device_uuid)
            )
            or (
                token.get("device_uuid") is not None
                and token["device_uuid"] != device_uuid
            )
        ):
            raise NetworkError("Transition MAC identity does not match")
        if identity.get("zone") != zone:
            assignment = await active_certificate_assignment(db, serial)
            if not assignment or assignment.get("zone_id") != zone:
                raise NetworkError("Transition target zone is not assigned")
        if zone == "admin":
            reserved = await cert_ip_binding_manager.get_reserved_static_ip(
                serial, strict=True
            )
            if (reserved is not None and reserved != new_ip) or (
                reserved is None and not await self._is_admin_range_ip(new_ip)
            ):
                raise NetworkError(
                    "Transition address does not match administrator policy"
                )
        previous_ip = await self._confirm_wrong_ip_primary(
            serial, device_uuid, token["username"], expected_zone=zone
        )
        if (
            previous_ip != new_ip
            and await cert_ip_binding_manager.update_ip(
                serial, new_ip, identifier_type="cert"
            )
            is not True
        ):
            raise NetworkError("Transition address move was not confirmed")
        await self._confirm_wrong_ip_primary(
            serial,
            device_uuid,
            token["username"],
            expected_zone=zone,
            expected_ip=new_ip,
        )

    async def _consume_confirmed_zone_transition(
        self,
        token: dict[str, Any],
        keys: list[str],
        deadline: datetime,
        new_ip: str,
        mac_address: str,
    ) -> bool:
        ttl = int((deadline - datetime.now(UTC)).total_seconds())
        if ttl <= 0:
            return False
        for key in keys:
            if await db.confirm_durable_value(key, token) is not True:
                return False
        consumed = {
            **token,
            "status": "consumed",
            "consumed_at": datetime.now(UTC).isoformat(),
            "consumed_ip": new_ip,
            "consumed_mac": mac_address,
        }
        for key in keys:
            if await db.set_durable(key, consumed, expire=ttl) is not True:
                return False
        for key in keys:
            if await db.confirm_durable_value(key, consumed) is not True:
                return False
        return True

    async def _complete_zone_transition(
        self, cert_serial: str, token: dict, new_ip: str, mac_address: str
    ) -> bool:
        from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

        try:
            snapshot = dict(token)
            async with security_lock(IPS_MUTATION_LOCK_KEY):
                pending = await self._read_pending_zone_transition(
                    cert_serial, snapshot, new_ip
                )
                if pending is None:
                    return False
                current, keys, deadline = pending
                await self._apply_confirmed_zone_transition(
                    cert_serial, current, new_ip, mac_address
                )
                completed = await self._consume_confirmed_zone_transition(
                    current, keys, deadline, new_ip, mac_address
                )
                if completed is True:
                    get_module_logger(__name__).info(
                        "DHCP-TRANSITION: Zone transition completed"
                    )
                return completed
        except Exception as exc:
            get_module_logger(__name__).warning(
                "DHCP-TRANSITION: Legacy completion unconfirmed: %s", type(exc).__name__
            )
            return False


dhcp_event_handler = DHCPEventHandler()

@dhcp_events_router.post(
    "/event",
    responses={200: {"model": DhcpEventResponse}},
)
async def handle_dhcp_event(request: Request, event: DHCPEvent) -> JSONResponse:
    client_ip = get_client_ip(request)
    if client_ip not in ("127.0.0.1", "::1", "localhost"):
        get_module_logger(__name__).warning(
            f"DHCP-EVENT: Rejected request from non-local IP: {client_ip}"
        )
        return JSONResponse(
            status_code=403,
            content={
                "error": "Access denied",
                "message": "DHCP events only accepted from localhost",
            },
        )

    try:
        accepted = await dhcp_event_handler.handle_event(event, defer_followup=True)
    except Exception:
        return JSONResponse(
            status_code=503,
            content={"success": False, "error": "DHCP processing unavailable"},
        )

    return JSONResponse(
        content={
            "success": accepted,
            "action": event.action,
            "mac": event.mac_address,
            "ip": event.ip_address,
        }
    )


@dhcp_events_router.get(
    "/leases",
    responses={200: {"model": DhcpLeasesResponse}},
)
async def get_dhcp_leases(request: Request) -> JSONResponse:
    client_ip = get_client_ip(request)
    if client_ip not in ("127.0.0.1", "::1", "localhost"):
        get_module_logger(__name__).warning(
            f"DHCP-LEASES: Rejected request from non-local IP: {client_ip}"
        )
        return JSONResponse(
            status_code=403,
            content={
                "error": "Access denied",
                "message": "DHCP leases only accessible from localhost",
            },
        )

    try:
        leases = []
        scan_cursor = 0
        all_keys = []
        while True:
            scan_cursor, batch = await db.scan(
                scan_cursor, match="dhcp_lease:*", count=100
            )
            all_keys.extend(batch)
            if scan_cursor == 0:
                break

        for key in all_keys:
            mac = key.replace("dhcp_lease:", "")
            lease_data = await db.get(key)
            if lease_data:
                leases.append({"mac_address": mac, **lease_data})

        return JSONResponse(
            content={"success": True, "count": len(leases), "leases": leases}
        )

    except Exception as e:
        get_module_logger(__name__).error(f"DHCP-LEASES: Error getting leases: {e}")
        from ...i18n import _

        return JSONResponse(
            status_code=500, content={"error": _("Failed to get leases")}
        )
