#!/usr/bin/env python3

import logging as _audit_logging
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

from ...core.database import db
from ...core.db_utils.constants import mac_cert_binding_key
from ...infrastructure.logging.logger_factory import get_logger
from .firewall_result import FirewallRuleCreationResult

_audit_silent_logger = _audit_logging.getLogger(__name__)

XBRIDGE_V6_SET = "G_XBRIDGE_V6"
XBRIDGE_V6_TAG = "gadnet:fw:xbridge-v6"


def xbridge_v6_script(client_ipv6: str, ttl_seconds: int):
    from ...network.netfilter import names, nft
    from ...network.netfilter.expr import comment, ipv6

    addr = ipv6(client_ipv6)
    s = nft.NftScript()
    s.add_set(XBRIDGE_V6_SET, "ipv6_addr", flags=("timeout",))
    s.add_chain(names.XBRIDGE_V6)
    s.flush_chain(names.XBRIDGE_V6)
    s.add_rule(
        names.XBRIDGE_V6,
        f"ip6 saddr @{XBRIDGE_V6_SET} counter accept {comment(XBRIDGE_V6_TAG)}",
    )
    s.destroy_elements(XBRIDGE_V6_SET, [addr])
    s.add_elements(XBRIDGE_V6_SET, [addr], timeout=max(1, int(ttl_seconds)))
    return s


ZONE_ASSIGNMENT_TIMEOUT_SECONDS = 5


@dataclass
class ZoneAssignmentResult:

    success: bool
    mac_assigned: bool = False
    cert_assigned: bool = False
    transition_token_created: bool = False
    error_message: str | None = None
    dhcp_renewal_required: bool = False
    reserved_ip: str | None = None
    mac_lookup_failed: bool = False
    pin_verification_failed: bool = False


@dataclass(frozen=True)
class _AdminAssignmentContext:
    device_uuid: str
    cert_serial: str
    username: str
    client_ip: str
    zone: str
    device_mac: str | None
    reserved_static_ip: str | None = None


class ZoneAssigner:

    TRANSITION_TOKEN_LIFETIME_MINUTES = 60

    def __init__(self):
        self._logger = get_logger(__name__)

    async def assign_admin_device(
        self,
        device_uuid: str,
        cert_serial: str,
        username: str,
        client_ip: str,
        zone: str = "admin",
        create_firewall_rule: bool = True,
        defer_ip_migration: bool = False,
        use_current_ip: bool = False,
    ) -> ZoneAssignmentResult:
        self._logger.info(
            f"ZONE-ASSIGN: Assigning admin device to {zone} zone "
            f"for {username}, IP: {client_ip}, device:{device_uuid[:8]}... cert:{cert_serial[:16]}..."
        )

        result = ZoneAssignmentResult(success=False)

        try:
            device_mac = await self._resolve_admin_device_mac(device_uuid, client_ip)
            context = _AdminAssignmentContext(
                device_uuid, cert_serial, username, client_ip, zone, device_mac
            )
            await self._write_early_admin_binding(context)

            reserved_static_ip = await self._reserve_admin_static_ip(context)
            result.reserved_ip = reserved_static_ip
            result.dhcp_renewal_required = reserved_static_ip is not None
            context = replace(context, reserved_static_ip=reserved_static_ip)
            if reserved_static_ip:
                await self._bind_admin_static_ip(context)

            await self._write_current_admin_ip(context)

            await self._register_admin_device_metadata(context)

            firewall_result = await self._ensure_admin_transition_firewall(context)

            transition_token = await self._create_admin_transition(
                context, firewall_result
            )
            result.transition_token_created = True

            mac_assigned = await self._assign_admin_mac(
                context, skip_lease_release=defer_ip_migration or use_current_ip
            )
            result.mac_assigned = mac_assigned

            cert_assigned = await self._assign_admin_certificate(
                context, create_firewall_rule
            )
            result.cert_assigned = cert_assigned

            if await self._client_ip_needs_cross_bridge(client_ip):
                await self._create_cross_bridge_admin_rules(client_ip, device_mac)

            result = await self._admin_assignment_result(
                context, mac_assigned, cert_assigned, result.transition_token_created
            )
            if result.success:
                await self._complete_admin_transition(
                    device_uuid,
                    cert_serial,
                    transition_token,
                    mac_assigned,
                    cert_assigned,
                )
            return result

        except Exception as e:
            self._logger.error(f"ZONE-ASSIGN: Failed - {e}")
            result.success = False
            result.error_message = str(e)
            return result

    async def _persist_admin_record(
        self,
        key: str,
        record: dict[str, object],
        *,
        operation: str,
        expire: int | None = None,
    ) -> None:
        if key.startswith("zone_transition:"):
            confirmed = await db.set_durable(key, record, expire=expire)
            if confirmed is not True:
                raise RuntimeError(f"Admin transition persistence failed: {operation}")
        elif await db.set(key, record, expire=expire) is False:
            raise RuntimeError(f"Admin zone assignment persistence failed: {operation}")

    async def _resolve_admin_device_mac(
        self, device_uuid: str, client_ip: str
    ) -> str | None:
        from api.certificates.network import cert_ip_binding_manager

        device_mac = await self._get_mac_from_ip(client_ip)
        if not device_mac:
            try:
                existing_binding = await cert_ip_binding_manager.get_binding_by_uuid(
                    device_uuid
                )
                if existing_binding and getattr(existing_binding, "mac_address", None):
                    device_mac = existing_binding.mac_address
                    self._logger.info(
                        f"ZONE-ASSIGN: Recovered MAC {device_mac} from existing binding for device:{device_uuid[:8]}..."
                    )
            except Exception as _audit_exc:
                _audit_silent_logger.debug(
                    "Suppressed exception (F3.17 audit best-effort cleanup)",
                    exc_info=_audit_exc,
                )
        return device_mac

    async def _write_early_admin_binding(
        self, context: "_AdminAssignmentContext"
    ) -> None:
        if context.device_mac:
            await self._persist_admin_record(
                mac_cert_binding_key(context.device_mac),
                {
                    "certificate_serial": str(context.cert_serial),
                    "device_uuid": context.device_uuid,
                    "username": context.username,
                    "zone": context.zone,
                    "created_at": datetime.now(UTC).isoformat(),
                    "source": "zone_assigner_early",
                },
                operation="early MAC binding",
            )
            self._logger.info(
                f"ZONE-ASSIGN: Early mac_cert_binding written for {context.device_mac} (prevents race with DHCP auto-isolate)"
            )

    async def _reserve_admin_static_ip(
        self, context: "_AdminAssignmentContext"
    ) -> str | None:
        from api.certificates.network import cert_ip_binding_manager

        reserved_static_ip = (
            await cert_ip_binding_manager.reserve_static_ip_for_certificate(
                certificate_serial=str(context.cert_serial),
                mac_address=context.device_mac,
                username=context.username,
                lease_time=None,
                preferred_ip=None,
            )
        )
        if reserved_static_ip:
            self._logger.info(
                f"ZONE-ASSIGN: Reserved static IP {reserved_static_ip} for cert:{context.cert_serial[:16]}... (device at {context.client_ip} will transition on next DHCP renewal)"
            )
            await self._reload_dnsmasq()
        return reserved_static_ip

    async def _bind_admin_static_ip(self, context: "_AdminAssignmentContext") -> None:
        from api.certificates.network import cert_ip_binding_manager
        from api.certificates.network.ip_binding import is_passkey_cert

        prior_2fa = False
        prior_method: str | None = None
        try:
            prior = await cert_ip_binding_manager.get_binding_by_uuid(
                context.device_uuid
            )
            if prior and prior.two_fa_verified:
                prior_2fa = True
                prior_method = prior.two_fa_method
        except Exception as prior_lookup_err:
            self._logger.debug(
                f"ZONE-ASSIGN: prior binding lookup failed: {prior_lookup_err}"
            )
        if not prior_2fa and await is_passkey_cert(str(context.cert_serial)):
            prior_2fa = True
            prior_method = "webauthn"
        try:
            await cert_ip_binding_manager.bind(
                certificate_serial=str(context.cert_serial),
                device_uuid=context.device_uuid,
                ip_address=context.reserved_static_ip,
                zone=context.zone,
                username=context.username,
                mac_address=context.device_mac,
                duration_hours=0,
                create_firewall_rule=True,
                two_fa_verified=prior_2fa,
                two_fa_method=prior_method,
            )
            self._logger.info(
                f"ZONE-ASSIGN: Bound reserved static IP {context.reserved_static_ip} for cert:{context.cert_serial[:16]}... (2FA verified={prior_2fa} method={prior_method})"
            )
        except Exception as bind_err:
            self._logger.warning(f"ZONE-ASSIGN: Failed to bind static IP: {bind_err}")

    async def _write_current_admin_ip(self, context: "_AdminAssignmentContext") -> None:
        if context.client_ip != context.reserved_static_ip:
            try:
                await self._persist_admin_record(
                    f"ip_cert_binding:{context.client_ip}",
                    {
                        "device_uuid": context.device_uuid,
                        "certificate_serial": str(context.cert_serial),
                        "ip_address": context.client_ip,
                        "zone": context.zone,
                        "username": context.username,
                        "source": "zone_assigner_current_ip",
                        "created_at": datetime.now(UTC).isoformat(),
                    },
                    expire=28800,
                    operation="current-IP lookup",
                )
                self._logger.info(
                    f"ZONE-ASSIGN: Added reverse-lookup for current IP {context.client_ip} (temporary, preserving permanent binding for {context.reserved_static_ip})"
                )
            except Exception as bind_err:
                self._logger.warning(
                    f"ZONE-ASSIGN: Failed to add current IP reverse-lookup: {bind_err}"
                )

    async def _register_admin_device_metadata(
        self, context: "_AdminAssignmentContext"
    ) -> None:
        if context.device_mac:
            await self._register_admin_mac_metadata(context)
        else:
            await self._register_admin_ip_metadata(context)

    async def _register_admin_mac_metadata(
        self, context: "_AdminAssignmentContext"
    ) -> None:
        assert context.device_mac is not None
        from ...core.database_keys import DatabaseKeys

        device_info_key = DatabaseKeys.device_info_key(context.device_mac)
        existing_info = await db.get(device_info_key)
        device_ip = context.client_ip
        target_ip = context.reserved_static_ip
        if existing_info:
            existing_info["is_online"] = True
            existing_info["last_seen"] = datetime.now(UTC).isoformat()
            existing_info["ip_address"] = device_ip
            existing_info["zone"] = context.zone
            if target_ip:
                existing_info["target_ip"] = target_ip
            await self._persist_admin_record(
                device_info_key, existing_info, operation="device metadata"
            )
            await db.sadd("index:device_info", device_info_key)
        else:
            device_data = {
                "mac_address": context.device_mac,
                "ip_address": device_ip,
                "hostname": "unknown",
                "device_type": "laptop",
                "connection_type": "unknown",
                "auth_method": "certificate",
                "zone": context.zone,
                "first_seen": datetime.now(UTC).isoformat(),
                "last_seen": datetime.now(UTC).isoformat(),
                "is_online": True,
            }
            if target_ip:
                device_data["target_ip"] = target_ip
            await self._persist_admin_record(
                device_info_key, device_data, operation="device metadata"
            )
            await db.sadd("index:device_info", device_info_key)
        self._logger.info(
            f"ZONE-ASSIGN: Registered device_info for {context.device_mac} (IP: {device_ip}, target: {target_ip})"
        )

    async def _register_admin_ip_metadata(
        self, context: "_AdminAssignmentContext"
    ) -> None:
        device_info_keys = await db.keys("device_info:*", user_context=None)
        found_by_ip = False
        for key in device_info_keys:
            info = await db.get(key)
            if info and info.get("ip_address") == context.client_ip:
                info["zone"] = context.zone
                info["is_online"] = True
                info["last_seen"] = datetime.now(UTC).isoformat()
                if context.reserved_static_ip:
                    info["target_ip"] = context.reserved_static_ip
                await self._persist_admin_record(key, info, operation="device metadata")
                self._logger.info(
                    f"ZONE-ASSIGN: Updated device_info by IP {context.client_ip} (no MAC available, zone={context.zone})"
                )
                found_by_ip = True
                break
        if not found_by_ip:
            device_data = {
                "ip_address": context.client_ip,
                "hostname": "unknown",
                "device_type": "laptop",
                "connection_type": "unknown",
                "auth_method": "certificate",
                "zone": context.zone,
                "first_seen": datetime.now(UTC).isoformat(),
                "last_seen": datetime.now(UTC).isoformat(),
                "is_online": True,
            }
            if context.reserved_static_ip:
                device_data["target_ip"] = context.reserved_static_ip
            device_key = f"device_info:ip:{context.client_ip}"
            await self._persist_admin_record(
                device_key, device_data, operation="device metadata"
            )
            await db.sadd("index:device_info", device_key)
            self._logger.info(
                f"ZONE-ASSIGN: Created device_info by IP {context.client_ip} (no MAC available, zone={context.zone})"
            )

    async def _ensure_admin_transition_firewall(
        self, context: "_AdminAssignmentContext"
    ) -> FirewallRuleCreationResult:
        firewall_result = await self._pre_create_firewall_rules(
            cert_serial=str(context.cert_serial),
            current_ip=context.client_ip,
            target_ip=context.reserved_static_ip,
            zone=context.zone,
        )
        if not firewall_result.static_ip_rule_ok:
            self._logger.error(
                f"ZONE-ASSIGN: Static IP pre-create rule failed — aborting admin zone assignment (errors={firewall_result.errors})"
            )
            raise RuntimeError(
                "Pre-firewall static IP rule failed; aborting zone transition to avoid leaving the admin device without post-DHCP access."
            )
        return firewall_result

    async def _create_admin_transition(
        self,
        context: "_AdminAssignmentContext",
        firewall_result: FirewallRuleCreationResult,
    ) -> dict[str, object]:
        firewall_pre_created = firewall_result.success
        transition_token: dict[str, object] = {
            "device_uuid": context.device_uuid,
            "certificate_serial": str(context.cert_serial),
            "username": context.username,
            "target_zone": context.zone,
            "from_ip": context.client_ip,
            "target_ip": context.reserved_static_ip,
            "firewall_pre_created": firewall_pre_created,
            "firewall_setup_ap_rule_ok": firewall_result.setup_ap_rule_ok,
            "firewall_static_ip_rule_ok": firewall_result.static_ip_rule_ok,
            "created_at": datetime.now(UTC).isoformat(),
            "expires_at": (
                datetime.now(UTC)
                + timedelta(minutes=self.TRANSITION_TOKEN_LIFETIME_MINUTES)
            ).isoformat(),
            "status": "pending",
        }
        await self._persist_admin_record(
            f"zone_transition:device:{context.device_uuid}",
            transition_token,
            expire=self.TRANSITION_TOKEN_LIFETIME_MINUTES * 60,
            operation="pending transition UUID alias",
        )
        await self._persist_admin_record(
            f"zone_transition:{context.cert_serial}",
            transition_token,
            expire=self.TRANSITION_TOKEN_LIFETIME_MINUTES * 60,
            operation="pending transition certificate alias",
        )
        self._logger.info(
            f"ZONE-ASSIGN: Created zone transition token for device:{context.device_uuid[:8]}... (firewall_pre_created={firewall_pre_created}, target_ip={context.reserved_static_ip})"
        )
        return transition_token

    async def _assign_admin_mac(
        self, context: "_AdminAssignmentContext", skip_lease_release: bool
    ) -> bool:
        from api.network.zones import zone_manager

        mac_assigned = False
        if context.device_mac:
            self._logger.info(
                f"ZONE-ASSIGN: MAC found for {context.client_ip}: {context.device_mac}"
            )
            try:
                await zone_manager.assign_device_to_zone(
                    device_mac=context.device_mac,
                    device_name=f"{context.username}-device",
                    zone_id=context.zone,
                    assigned_by=context.username,
                    expires_at=None,
                    skip_lease_release=skip_lease_release,
                )
                mac_assigned = True
                self._logger.info(
                    f"ZONE-ASSIGN: MAC-based assignment completed for {context.device_mac}"
                )
            except Exception as mac_error:
                self._logger.error(
                    f"ZONE-ASSIGN: MAC-based assignment failed: {mac_error}",
                    exc_info=True,
                )
        else:
            self._logger.info(
                f"ZONE-ASSIGN: No MAC found for {context.client_ip} - using cert-only assignment"
            )
        return mac_assigned

    async def _assign_admin_certificate(
        self, context: "_AdminAssignmentContext", create_firewall_rule: bool
    ) -> bool:
        from api.network.zones import zone_manager

        cert_assigned = False
        cert_assignment_ip = context.reserved_static_ip or context.client_ip
        skip_firewall = context.reserved_static_ip is not None
        try:
            await zone_manager.assign_device_by_certificate(
                certificate_serial=str(context.cert_serial),
                zone_id=context.zone,
                device_name=f"{context.username}-device",
                assigned_by=context.username,
                current_ip=cert_assignment_ip,
                create_firewall_rule=create_firewall_rule and (not skip_firewall),
            )
            cert_assigned = True
            self._logger.info(
                f"ZONE-ASSIGN: Certificate-based assignment completed for cert:{context.cert_serial[:16]}... with IP:{cert_assignment_ip}{(' (firewall skipped: permanent binding exists)' if skip_firewall else '')}"
            )
        except Exception as cert_error:
            self._logger.error(
                f"ZONE-ASSIGN: Certificate-based assignment failed: {cert_error}",
                exc_info=True,
            )
        return cert_assigned

    async def _admin_assignment_result(
        self,
        context: "_AdminAssignmentContext",
        mac_assigned: bool,
        cert_assigned: bool,
        transition_token_created: bool,
    ) -> ZoneAssignmentResult:
        mac_lookup_failed_flag, pin_verification_failed_flag, error_message = (
            await self._admin_assignment_postconditions(
                context.zone, context.device_mac, context.client_ip
            )
        )
        assignment_succeeded = (
            (mac_assigned or cert_assigned)
            and (not mac_lookup_failed_flag)
            and (not pin_verification_failed_flag)
        )
        self._logger.info(
            f"ZONE-ASSIGN: {('SUCCESS' if assignment_succeeded else 'FAIL')} - device:{context.device_uuid[:8]}... cert:{context.cert_serial[:16]}... to zone:{context.zone} (mac_assigned={mac_assigned}, cert_assigned={cert_assigned}, mac_lookup_failed={mac_lookup_failed_flag}, pin_verification_failed={pin_verification_failed_flag})"
        )
        return ZoneAssignmentResult(
            success=assignment_succeeded,
            mac_assigned=mac_assigned,
            cert_assigned=cert_assigned,
            transition_token_created=transition_token_created,
            dhcp_renewal_required=context.reserved_static_ip is not None,
            reserved_ip=context.reserved_static_ip,
            mac_lookup_failed=mac_lookup_failed_flag,
            pin_verification_failed=pin_verification_failed_flag,
            error_message=error_message,
        )

    async def _admin_assignment_postconditions(
        self, zone: str, device_mac: str | None, client_ip: str
    ) -> tuple[bool, bool, str | None]:
        mac_lookup_failed_flag = False
        pin_verification_failed_flag = False
        if zone == "admin":
            if not device_mac:
                mac_lookup_failed_flag = True
                self._logger.error(
                    "ZONE-ASSIGN: ADMIN POST-CONDITION FAILED — "
                    f"MAC for {client_ip} could not be resolved after "
                    "Redis lease cache, dnsmasq leasefile, ARP, and "
                    "ip-neigh fallbacks. /etc/dhcp/hosts/admin.conf "
                    "will be empty; device WILL land in isolation on "
                    "next DHCPDISCOVER. Caller must retry finalize-setup."
                )
            else:
                try:
                    from ...network.zones.services.dhcp_service import (
                        DHCPService,
                    )

                    _dhcp_svc = DHCPService()
                    await _dhcp_svc.generate_flat_mode_hosts("admin")
                    pin_present = await _dhcp_svc.verify_admin_pin_present(
                        device_mac, "admin"
                    )
                except Exception as verify_err:
                    self._logger.warning(
                        "ZONE-ASSIGN: pin verification raised "
                        f"({verify_err}); treating as failure"
                    )
                    pin_present = False

                if not pin_present:
                    pin_verification_failed_flag = True
                    self._logger.error(
                        "ZONE-ASSIGN: ADMIN POST-CONDITION FAILED — "
                        f"MAC {device_mac} resolved but no "
                        f"`set:zone_admin,{device_mac},...` entry in "
                        "/etc/dhcp/hosts/admin.conf after regeneration. "
                        "Device WILL land in isolation on next "
                        "DHCPDISCOVER. Caller must retry finalize-setup."
                    )
                else:
                    self._logger.info(
                        "ZONE-ASSIGN: Admin DHCP-host pin verified for "
                        f"{device_mac} in /etc/dhcp/hosts/admin.conf"
                    )

        error_message: str | None = None
        if mac_lookup_failed_flag:
            error_message = (
                "Admin MAC resolution failed; DHCP host pin not written. "
                "Retry finalize-setup after the DHCP lease propagates."
            )
        elif pin_verification_failed_flag:
            error_message = (
                "Admin DHCP host pin verification failed; "
                "/etc/dhcp/hosts/admin.conf is missing the device MAC."
            )
        return mac_lookup_failed_flag, pin_verification_failed_flag, error_message

    async def _complete_admin_transition(
        self,
        device_uuid: str,
        cert_serial: str,
        transition_token: dict[str, object],
        mac_assigned: bool,
        cert_assigned: bool,
    ) -> None:
        completed = {
            **transition_token,
            "status": "completed",
            "completed_at": datetime.now(UTC).isoformat(),
            "mac_assigned": mac_assigned,
            "cert_assigned": cert_assigned,
        }
        ttl = self.TRANSITION_TOKEN_LIFETIME_MINUTES * 60
        await self._persist_admin_record(
            f"zone_transition:device:{device_uuid}",
            completed,
            expire=ttl,
            operation="completed transition UUID alias",
        )
        await self._persist_admin_record(
            f"zone_transition:{cert_serial}",
            completed,
            expire=ttl,
            operation="completed transition certificate alias",
        )

    async def _get_mac_from_ip(
        self, ip_address: str, retries: int = 10, delay: float = 1.0
    ) -> str | None:
        import asyncio

        from ...network.utilities import get_mac_from_ip

        mac = await self._get_mac_from_dhcp_lease(ip_address)
        if mac:
            self._logger.info(
                f"ZONE-ASSIGN: Found MAC {mac} for {ip_address} via DHCP lease data"
            )
            return mac

        mac = await self._get_mac_from_dnsmasq_leasefiles(ip_address)
        if mac:
            self._logger.info(
                f"ZONE-ASSIGN: Found MAC {mac} for {ip_address} via dnsmasq leasefile"
            )
            await self._seed_lease_cache(mac, ip_address)
            return mac

        await self._ping_to_populate_arp(ip_address)

        for attempt in range(retries):
            mac = await get_mac_from_ip(ip_address)
            if mac:
                return mac

            mac = await self._get_mac_from_ip_neigh(ip_address)
            if mac:
                return mac

            mac = await self._get_mac_from_dhcp_lease(ip_address)
            if mac:
                self._logger.info(
                    f"ZONE-ASSIGN: Found MAC {mac} for {ip_address} via DHCP lease data "
                    f"(attempt {attempt + 1})"
                )
                return mac

            mac = await self._get_mac_from_dnsmasq_leasefiles(ip_address)
            if mac:
                self._logger.info(
                    f"ZONE-ASSIGN: Found MAC {mac} for {ip_address} via dnsmasq "
                    f"leasefile (attempt {attempt + 1})"
                )
                await self._seed_lease_cache(mac, ip_address)
                return mac

            if attempt < retries - 1:
                self._logger.debug(
                    f"ZONE-ASSIGN: ARP lookup attempt {attempt + 1}/{retries} "
                    f"for {ip_address} returned None, retrying in {delay}s"
                )
                if attempt > 0:
                    await self._ping_to_populate_arp(ip_address)
                await asyncio.sleep(delay)

        self._logger.warning(
            f"ZONE-ASSIGN: MAC not found for {ip_address} after {retries} attempts"
        )
        return None

    async def _get_mac_from_dnsmasq_leasefiles(self, ip_address: str) -> str | None:
        from api.infrastructure.validation.validators.unified import (
            validate_mac_address,
        )

        candidate_paths = (
            "/var/lib/dhcp/dhcpd.leases",
            "/var/lib/dhcp/dhcpd-gadnet-setup.leases",
        )

        from ...infrastructure.system.privileged import (
            PrivilegedOperationError,
            priv_read_async,
        )

        for path in candidate_paths:
            try:
                content_bytes = await priv_read_async(path)
            except FileNotFoundError:
                continue
            except PrivilegedOperationError:
                continue
            except Exception as e:
                self._logger.debug(f"ZONE-ASSIGN: leasefile {path} read failed: {e}")
                continue

            try:
                content = content_bytes.decode("utf-8", errors="replace")
            except Exception:
                continue

            for line in content.strip().splitlines():
                parts = line.split()
                if len(parts) < 3:
                    continue
                if parts[2] != ip_address:
                    continue
                validated = validate_mac_address(parts[1])
                if validated:
                    return validated

        return None

    async def _seed_lease_cache(self, mac: str, ip_address: str) -> None:
        try:
            from ...core.database import db as _db

            await _db.set(
                f"dhcp_lease:{mac}",
                {
                    "ip_address": ip_address,
                    "hostname": None,
                    "last_seen": datetime.now(UTC).isoformat(),
                    "source": "zone_assigner_leasefile_seed",
                },
                expire=86400,
            )
            await _db.set(
                f"dhcp_lease_by_ip:{ip_address}",
                {"mac_address": mac},
                expire=86400,
            )
        except Exception as e:
            self._logger.debug(f"ZONE-ASSIGN: lease cache seed failed: {e}")

    async def _get_mac_from_dhcp_lease(self, ip_address: str) -> str | None:
        try:
            from api.infrastructure.validation.validators.unified import (
                validate_mac_address,
            )

            reverse_data = await db.get(f"dhcp_lease_by_ip:{ip_address}")
            if reverse_data:
                raw_mac = reverse_data.get("mac_address")
                if raw_mac:
                    validated = validate_mac_address(raw_mac)
                    if validated:
                        return validated

            lease_keys = await db.keys("dhcp_lease:*", user_context=None)
            for key in lease_keys:
                lease_data = await db.get(key)
                if lease_data and lease_data.get("ip_address") == ip_address:
                    raw_mac = key.split(":", 1)[1] if ":" in key else None
                    if raw_mac:
                        validated = validate_mac_address(raw_mac)
                        if validated:
                            return validated
        except Exception as e:
            self._logger.debug(
                f"ZONE-ASSIGN: DHCP lease lookup failed for {ip_address}: {e}"
            )
        return None

    async def _ping_to_populate_arp(self, ip_address: str) -> None:
        import ipaddress as _ipaddress
        import re as _re

        try:
            _ipaddress.ip_address(ip_address)
        except ValueError:
            self._logger.warning(
                f"ZONE-ASSIGN: refusing ARP probe for non-IP target {ip_address!r}"
            )
            return
        try:
            from ...infrastructure.system.command_executor import CommandExecutor

            iface = await self._get_lan_interface(ip_address)
            if iface and not _re.fullmatch(r"[a-z][a-z0-9.-]{0,14}", iface):
                self._logger.debug(
                    f"ZONE-ASSIGN: ignoring unexpected interface name {iface!r}"
                )
                iface = None
            arping_cmd = ["arping", "-c", "1", "-w", "2", ip_address]
            if iface:
                arping_cmd = ["arping", "-c", "1", "-w", "2", "-I", iface, ip_address]
            result = await CommandExecutor.execute_validated_command(
                cmd=arping_cmd,
                command_type="network",
                ignore_errors=True,
                timeout_seconds=4,
            )
            rc = result.return_code
            if rc == 0:
                self._logger.debug(
                    f"ZONE-ASSIGN: arping to {ip_address} via {iface} succeeded"
                )
                return
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )
        try:
            from ...infrastructure.system.subprocess_manager import (
                run_command_with_timeout,
            )

            await run_command_with_timeout(
                ["ping", "-c", "1", "-W", "1", ip_address], timeout=3.0
            )
            self._logger.debug(f"ZONE-ASSIGN: ping to {ip_address} sent")
        except Exception as e:
            self._logger.debug(f"ZONE-ASSIGN: ping to {ip_address} failed: {e}")

    async def _get_lan_interface(self, ip_address: str) -> str | None:
        try:
            from ...infrastructure.system.subprocess_manager import (
                run_command_with_timeout,
            )

            rc, out, _err = await run_command_with_timeout(
                ["ip", "route", "get", ip_address], timeout=3.0
            )
            if rc == 0 and out:
                parts = out.decode("utf-8", errors="replace").split()
                for i, part in enumerate(parts):
                    if part == "dev" and i + 1 < len(parts):
                        return parts[i + 1]
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )
        return "br-lan"

    async def _get_mac_from_ip_neigh(self, ip_address: str) -> str | None:
        try:
            from api.infrastructure.validation.validators.unified import (
                validate_mac_address,
            )

            from ...infrastructure.system.subprocess_manager import (
                run_command_with_timeout,
            )

            rc, out, _err = await run_command_with_timeout(
                ["ip", "neigh", "show", ip_address], timeout=5.0
            )
            neigh_text = out.decode("utf-8", errors="replace")
            if rc != 0 or not neigh_text.strip():
                return None

            for line in neigh_text.strip().split("\n"):
                parts = line.split()
                if len(parts) >= 5 and parts[0] == ip_address and "lladdr" in parts:
                    lladdr_idx = parts.index("lladdr")
                    if lladdr_idx + 1 < len(parts):
                        raw_mac = parts[lladdr_idx + 1]
                        validated = validate_mac_address(raw_mac)
                        if validated:
                            self._logger.debug(
                                f"ZONE-ASSIGN: Found MAC {validated} for {ip_address} via ip neigh"
                            )
                            return validated
        except Exception as e:
            self._logger.debug(
                f"ZONE-ASSIGN: ip neigh lookup failed for {ip_address}: {e}"
            )
        return None

    async def _reload_dnsmasq(self) -> bool:
        try:
            from ...network.zones.services.dhcp_service import DHCPService

            dhcp_svc = DHCPService()
            result = await dhcp_svc.reload_dnsmasq_debounced()
            if result:
                self._logger.info("ZONE-ASSIGN: dnsmasq reload (debounced) succeeded")
            return result
        except Exception as e:
            self._logger.warning(f"ZONE-ASSIGN: dnsmasq reload failed: {e}")
            return False

    async def _pre_create_firewall_rules(
        self, cert_serial: str, current_ip: str, target_ip: str | None, zone: str
    ) -> FirewallRuleCreationResult:
        errors: list[str] = []
        setup_ap_rule_ok = False
        static_ip_rule_ok = False
        static_ip_required = bool(target_ip and target_ip != current_ip)
        if not static_ip_required:
            static_ip_rule_ok = True

        try:
            from api.network.firewall import FirewallAction, firewall_manager

            try:
                await firewall_manager.add_certificate_rule(
                    certificate_serial=cert_serial,
                    current_ip=current_ip,
                    zone=zone,
                    action=FirewallAction.ACCEPT,
                    duration_hours=0.5,
                )
                setup_ap_rule_ok = True
                self._logger.info(
                    f"ZONE-ASSIGN: Pre-created firewall rule for Setup AP IP {current_ip}"
                )
            except Exception as e:
                msg = f"Setup AP rule failed: {e}"
                errors.append(msg)
                self._logger.warning(f"ZONE-ASSIGN: {msg}")

            if static_ip_required:
                try:
                    await firewall_manager.add_certificate_rule(
                        certificate_serial=f"{cert_serial}_static",
                        current_ip=target_ip,
                        zone=zone,
                        action=FirewallAction.ACCEPT,
                        duration_hours=8,
                    )
                    static_ip_rule_ok = True
                    self._logger.info(
                        f"ZONE-ASSIGN: Pre-created firewall rule for static IP {target_ip}"
                    )
                except Exception as e:
                    msg = f"Static IP rule failed: {e}"
                    errors.append(msg)
                    self._logger.warning(f"ZONE-ASSIGN: {msg}")

        except Exception as e:
            msg = f"Pre-create firewall rules aborted: {e}"
            errors.append(msg)
            self._logger.error(f"ZONE-ASSIGN: {msg}")

        return FirewallRuleCreationResult(
            success=setup_ap_rule_ok and static_ip_rule_ok,
            setup_ap_rule_ok=setup_ap_rule_ok,
            static_ip_rule_ok=static_ip_rule_ok,
            errors=errors,
        )

    async def _create_cross_bridge_admin_rules(
        self, client_ip: str, device_mac: str | None
    ) -> bool:
        try:
            from api.network.firewall import FirewallAction, firewall_manager

            reference_id = f"cross_bridge_admin_{client_ip.replace('.', '_')}"
            self._logger.info(
                f"ZONE-ASSIGN: Creating cross-bridge admin rules for {client_ip} on br-lan"
            )

            success = await firewall_manager.add_ip_based_rule(
                ip_address=client_ip,
                zone="admin",
                action=FirewallAction.ACCEPT,
                reference_id=reference_id,
                created_by="zone_assigner_cross_bridge",
            )

            if success:
                await self._activate_ipv4_admin_transition(
                    client_ip, device_mac, reference_id
                )
                client_ipv6 = await self._activate_ipv6_admin_transition(device_mac)
                await db.set(
                    f"cross_bridge_admin:{client_ip}",
                    {
                        "ip_address": client_ip,
                        "ip_address_v6": client_ipv6,
                        "mac_address": device_mac,
                        "zone": "admin",
                        "created_at": datetime.now(UTC).isoformat(),
                    },
                    expire=self.IPV6_CROSS_BRIDGE_RULE_TTL_HOURS * 3600 + 3600,
                )
                self._logger.info(
                    f"ZONE-ASSIGN: Cross-bridge admin rules created for {client_ip}"
                )
            else:
                self._logger.warning(
                    f"ZONE-ASSIGN: Failed to create cross-bridge admin rules for {client_ip}"
                )
            return success
        except Exception as exc:
            self._logger.error(f"ZONE-ASSIGN: Cross-bridge admin rules failed: {exc}")
            return False

    async def _activate_ipv4_admin_transition(
        self, client_ip: str, device_mac: str | None, reference_id: str
    ) -> None:
        from api.core.config import get_config
        from api.network.firewall import FirewallAction, firewall_manager
        from api.network.nat_manager import get_nat_manager

        try:
            await firewall_manager.add_port_rule(
                port=get_config().network.GADNET_PORT,
                protocol="tcp",
                action=FirewallAction.ACCEPT,
                source_ip=client_ip,
                source_mac=device_mac,
                created_by="zone_assigner_cross_bridge",
                duration_hours=self.IPV6_CROSS_BRIDGE_RULE_TTL_HOURS,
                reference_id=self._cross_bridge_input_reference(client_ip),
            )
            self._logger.info(
                f"ZONE-ASSIGN: Admin-port INPUT grant created for "
                f"transitional IP {client_ip}"
            )
        except Exception as input_err:
            self._logger.warning(
                f"ZONE-ASSIGN: Failed to create admin-port INPUT grant "
                f"for {client_ip}: {input_err}. Admin UI unreachable "
                "from this address until DHCP renewal."
            )

        if device_mac:
            try:
                if await firewall_manager.exempt_unzoned_source(client_ip, device_mac):
                    self._logger.info(
                        f"ZONE-ASSIGN: UNZONED_SRC exemption created for "
                        f"transitional IP {client_ip}"
                    )
            except Exception as exempt_err:
                self._logger.warning(
                    f"ZONE-ASSIGN: UNZONED_SRC exemption for {client_ip} "
                    f"failed: {exempt_err}. DNS from this address is "
                    "dropped until the guard is rebuilt."
                )

        try:
            wan_interface = get_config().network.WAN_INTERFACE
            nat_mgr = get_nat_manager()
            await nat_mgr.add_masquerade_rule(
                name=reference_id,
                out_interface=wan_interface,
                source_address=f"{client_ip}/32",
                source_zone="admin",
                description=f"NAT for admin transitional IP {client_ip}",
            )
            self._logger.info(
                f"ZONE-ASSIGN: MASQUERADE rule created for transitional IP {client_ip}"
            )
        except Exception as e:
            self._logger.warning(
                f"ZONE-ASSIGN: Failed to create MASQUERADE for {client_ip}: {e}. "
                "Admin may not have internet until DHCP renewal."
            )

    async def _activate_ipv6_admin_transition(
        self, device_mac: str | None
    ) -> str | None:
        client_ipv6: str | None = None
        if device_mac:
            try:
                client_ipv6 = await self._find_global_ipv6_for_mac(device_mac)
            except Exception as v6_lookup_err:
                self._logger.debug(
                    "ZONE-ASSIGN: IPv6 neighbor lookup for "
                    f"{device_mac} failed: {v6_lookup_err}"
                )

        if client_ipv6:
            try:
                await self._install_ipv6_cross_bridge_rule(client_ipv6)
                self._logger.info(
                    f"ZONE-ASSIGN: IPv6 cross-bridge rule created "
                    f"for {client_ipv6} (mac {device_mac})"
                )
            except Exception as v6_err:
                self._logger.warning(
                    f"ZONE-ASSIGN: Failed to install IPv6 cross-"
                    f"bridge rule for {client_ipv6}: {v6_err}. "
                    "Admin reachable over IPv4 only."
                )
        return client_ipv6

    async def remove_cross_bridge_admin_rules(self, client_ip: str) -> bool:
        try:
            from ...core.database import db
            from ...network.firewall import firewall_manager
            from ...network.nat_manager import get_nat_manager

            safe_ip = client_ip.replace(".", "_")
            ref_id = f"cross_bridge_admin_{safe_ip}"

            for ref in (ref_id, self._cross_bridge_input_reference(client_ip)):
                try:
                    ref_rules = await db.get(f"firewall_ref:{ref}") or []
                    for rule_id in ref_rules:
                        await firewall_manager.remove_rule_by_id(rule_id)
                    await db.delete(f"firewall_ref:{ref}")
                except Exception as fw_err:
                    self._logger.warning(
                        f"ZONE-ASSIGN: cross-bridge firewall rule cleanup for "
                        f"{client_ip} ({ref}) failed: {fw_err}"
                    )

            try:
                await firewall_manager.unexempt_unzoned_source(client_ip)
            except Exception as exempt_err:
                self._logger.warning(
                    f"ZONE-ASSIGN: UNZONED_SRC exemption cleanup for "
                    f"{client_ip} failed: {exempt_err}"
                )

            try:
                await get_nat_manager().remove_rule(ref_id)
            except Exception as nat_err:
                self._logger.warning(
                    f"ZONE-ASSIGN: cross-bridge MASQUERADE cleanup for "
                    f"{client_ip} failed: {nat_err}"
                )

            try:
                await db.delete(f"cross_bridge_admin:{client_ip}")
            except Exception as state_err:
                self._logger.warning(
                    f"ZONE-ASSIGN: cross-bridge state cleanup for "
                    f"{client_ip} failed: {state_err}"
                )

            self._logger.info(
                f"ZONE-ASSIGN: Removed cross-bridge admin rules for {client_ip}"
            )
            return True

        except Exception as e:
            self._logger.error(
                f"ZONE-ASSIGN: Cross-bridge admin rule removal failed for "
                f"{client_ip}: {e}"
            )
            return False

    async def _find_global_ipv6_for_mac(self, device_mac: str) -> str | None:
        from ...network.zones.utils import _execute_validated_command

        mac_lower = device_mac.lower().strip()
        if not mac_lower:
            return None

        returncode, stdout, _ = await _execute_validated_command(
            ["ip", "-6", "neigh", "show"], ignore_errors=True
        )
        if returncode != 0 or not stdout:
            return None

        import ipaddress as _ip

        for line in stdout.strip().splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            try:
                lladdr_idx = parts.index("lladdr")
                neigh_mac = parts[lladdr_idx + 1].lower()
            except (ValueError, IndexError):
                continue
            if neigh_mac != mac_lower:
                continue
            state = parts[-1].upper()
            if state not in ("REACHABLE", "STALE", "DELAY"):
                continue
            v6_addr = parts[0]
            try:
                addr = _ip.ip_address(v6_addr)
            except ValueError:
                continue
            if not isinstance(addr, _ip.IPv6Address):
                continue
            if addr.is_link_local or addr.is_unspecified or addr.is_multicast:
                continue
            return str(addr)

        return None

    IPV6_CROSS_BRIDGE_RULE_TTL_HOURS = 2

    async def _client_ip_needs_cross_bridge(self, client_ip: str) -> bool:
        import ipaddress as _ipaddress

        from ...core.config import _get_system_value, get_config

        try:
            ip = _ipaddress.ip_address(client_ip)
        except ValueError:
            return False

        is_flat = False
        try:
            topology = await db.get("system:network_topology")
            from ...network.services.topology_detector import NetworkTopology

            is_flat = bool(
                topology and topology.get("mode") == NetworkTopology.FLAT_NETWORK.value
            )
        except Exception as topo_err:
            self._logger.debug(f"ZONE-ASSIGN: topology lookup failed: {topo_err}")

        if not is_flat:
            _admin_subnet = _get_system_value("ADMIN_SUBNET", "192.168.5.0/24")
            _admin_net = _ipaddress.ip_network(_admin_subnet, strict=False)
            return ip not in _admin_net

        net_cfg = get_config().network
        start_str = net_cfg.ADMIN_STATIC_IP_START
        end_str = net_cfg.ADMIN_STATIC_IP_END
        try:
            zone_info = await db.get("network_zone:admin")
            if isinstance(zone_info, dict):
                start_str = zone_info.get("flat_mode_ip_start") or start_str
                end_str = zone_info.get("flat_mode_ip_end") or end_str
        except Exception as zone_err:
            self._logger.debug(f"ZONE-ASSIGN: admin zone lookup failed: {zone_err}")

        try:
            in_range = (
                _ipaddress.ip_address(start_str) <= ip <= _ipaddress.ip_address(end_str)
            )
        except ValueError:
            return False
        if not in_range:
            self._logger.info(
                f"ZONE-ASSIGN: {client_ip} is outside admin range "
                f"{start_str}-{end_str} (flat mode) — cross-bridge grants needed"
            )
        return not in_range

    @staticmethod
    def _cross_bridge_input_reference(client_ip: str) -> str:
        return f"cross_bridge_admin_input_{client_ip.replace('.', '_')}"

    async def _install_ipv6_cross_bridge_rule(self, client_ipv6: str) -> None:
        from ...network.netfilter import nft

        try:
            script = xbridge_v6_script(
                client_ipv6, self.IPV6_CROSS_BRIDGE_RULE_TTL_HOURS * 3600
            )
        except ValueError as exc:
            raise RuntimeError(f"invalid cross-bridge IPv6 address: {exc}") from exc
        try:
            await nft.apply(script)
        except Exception as exc:
            raise RuntimeError(f"nft cross-bridge grant failed: {exc}") from exc

    @classmethod
    async def sweep_stale_ipv6_cross_bridge_rules(cls) -> int:
        return 0

    async def get_transition_token(
        self, identifier: str, identifier_type: str = "auto"
    ) -> dict | None:
        token = None

        if identifier_type == "uuid":
            token = await db.get(f"zone_transition:device:{identifier}")
        elif identifier_type == "cert":
            token = await db.get(f"zone_transition:{identifier}")
        else:
            if "-" in identifier and len(identifier) == 36:
                token = await db.get(f"zone_transition:device:{identifier}")
            if not token:
                token = await db.get(f"zone_transition:{identifier}")

        return token

    MAX_TOKEN_LIFETIME_HOURS = 2

    async def extend_transition_token(
        self, identifier: str, identifier_type: str = "auto"
    ) -> bool:
        token = await self.get_transition_token(identifier, identifier_type)

        if not token:
            self._logger.debug(
                f"ZONE-EXTEND: No token found for identifier:{identifier[:16]}..."
            )
            return False

        if token.get("status") != "pending":
            self._logger.debug(
                f"ZONE-EXTEND: Token not pending (status={token.get('status')}) "
                f"for identifier:{identifier[:16]}..."
            )
            return False

        try:
            created_at = datetime.fromisoformat(token["created_at"])
            max_lifetime = created_at + timedelta(hours=self.MAX_TOKEN_LIFETIME_HOURS)

            if datetime.now(UTC) > max_lifetime:
                self._logger.info(
                    f"ZONE-EXTEND: Token exceeded max lifetime for identifier:{identifier[:16]}... "
                    f"(created: {token['created_at']})"
                )
                return False

            new_expires = datetime.now(UTC) + timedelta(
                minutes=self.TRANSITION_TOKEN_LIFETIME_MINUTES
            )

            new_expires = min(new_expires, max_lifetime)

            token = dict(token)
            token["expires_at"] = new_expires.isoformat()
            token["last_activity"] = datetime.now(UTC).isoformat()
            token["extend_count"] = token.get("extend_count", 0) + 1

            ttl_seconds = int((new_expires - datetime.now(UTC)).total_seconds())
            if ttl_seconds <= 0:
                return False

            device_uuid = token.get("device_uuid")
            cert_serial = token.get("certificate_serial")

            if not device_uuid and not cert_serial:
                self._logger.warning("ZONE-EXTEND: Token has no identity aliases")
                return False

            if device_uuid:
                await self._persist_admin_record(
                    f"zone_transition:device:{device_uuid}",
                    token,
                    expire=ttl_seconds,
                    operation="transition extension UUID alias",
                )
            if cert_serial:
                await self._persist_admin_record(
                    f"zone_transition:{cert_serial}",
                    token,
                    expire=ttl_seconds,
                    operation="transition extension certificate alias",
                )

            self._logger.info(
                f"ZONE-EXTEND: Extended token for device:{device_uuid[:8] if device_uuid else 'none'}... "
                f"(new_expires: {new_expires.isoformat()}, extend_count: {token['extend_count']})"
            )

            return True

        except Exception as e:
            self._logger.warning(f"ZONE-EXTEND: Failed to extend token: {e}")
            return False


zone_assigner = ZoneAssigner()
