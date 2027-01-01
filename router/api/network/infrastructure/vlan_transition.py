#!/usr/bin/env python3

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from ...certificates.network.ip_binding import CertificateIPBinding

from ...core.config import _get_system_value
from ...core.database import db
from ...core.db_utils.constants import mac_cert_binding_key
from ...core.exceptions import NetworkError
from ...infrastructure.logging.audit_logger import audit_logger
from ...infrastructure.logging.logger_factory import get_module_logger

class VLANTransitionToken(BaseModel):

    token_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    certificate_serial: str
    username: str
    source_ip: str
    source_zone: str = "setup_ap"
    target_zone: str
    target_ip: str | None = None
    reservation_id: str | None = None
    mac_address: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC) + timedelta(minutes=5)
    )
    status: str = "pending"
    completed_at: datetime | None = None
    error_message: str | None = None


class VLANTransitionResult(BaseModel):

    success: bool
    token_id: str
    target_zone: str
    reserved_ip: str | None = None
    target_ssid: str = "GADNET-Main"
    instructions: list = Field(default_factory=list)
    expires_in_seconds: int = 300


VLAN_CONFIG = {
    "admin": {
        "vlan_id": 5,
        "subnet": _get_system_value("ADMIN_SUBNET", "192.168.5.0/24"),
        "gateway": _get_system_value("ADMIN_GATEWAY", "192.168.5.1"),
        "dhcp_start": 10,
        "dhcp_end": 50,
        "bridge": "br-admin",
        "ssid": "GADNET-Main",
    },
    "trusted": {
        "vlan_id": 10,
        "subnet": _get_system_value("TRUSTED_SUBNET", "192.168.20.0/24"),
        "gateway": _get_system_value("TRUSTED_GATEWAY", "192.168.20.1"),
        "dhcp_start": 100,
        "dhcp_end": 200,
        "bridge": "br-trusted",
        "ssid": "GADNET-Main",
    },
    "setup_ap": {
        "vlan_id": None,
        "subnet": _get_system_value("SETUP_AP_SUBNET", "192.168.100.0/24"),
        "gateway": _get_system_value("SETUP_AP_IP", "192.168.100.1"),
        "dhcp_start": 10,
        "dhcp_end": 200,
        "bridge": "br-setup",
        "ssid": _get_system_value("SETUP_AP_SSID", "GADNET-Setup"),
    },
}

TOKEN_PREFIX = "vlan_transition"
TOKEN_BY_CERT_PREFIX = "vlan_transition_cert"
RESERVED_IP_PREFIX = "vlan_reserved_ip"

TOKEN_TTL_SECONDS = 300
TOKEN_WINDOW_SKEW_SECONDS = 1
IP_RESERVATION_TTL_SECONDS = 600

class VLANTransitionManager:

    def _get_zone_config(self, zone_id: str) -> dict[str, Any] | None:
        try:
            import ipaddress

            from ..zones.manager import zone_manager

            if zone_manager._initialized and zone_id in zone_manager.zones:
                zone = zone_manager.zones[zone_id]
                return {
                    "vlan_id": zone.vlan_id,
                    "subnet": zone.subnet,
                    "gateway": str(
                        next(
                            iter(
                                ipaddress.ip_network(zone.subnet, strict=False).hosts()
                            )
                        )
                    ),
                    "dhcp_start": (
                        int(zone.dhcp_range_start.split(".")[-1])
                        if zone.dhcp_range_start
                        else 10
                    ),
                    "dhcp_end": (
                        int(zone.dhcp_range_end.split(".")[-1])
                        if zone.dhcp_range_end
                        else 200
                    ),
                    "bridge": zone.bridge_name,
                    "ssid": "GADNET-Main" if zone_id != "setup_ap" else "GADNET-Setup",
                }
        except Exception as e:
            get_module_logger(__name__).debug(
                f"Dynamic zone config lookup failed for {zone_id}: {e}"
            )

        return VLAN_CONFIG.get(zone_id)

    async def initiate_transition(
        self,
        certificate_serial: str,
        username: str,
        current_ip: str,
        target_zone: str = "admin",
        mac_address: str | None = None,
    ) -> VLANTransitionResult:
        from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

        try:
            async with security_lock(IPS_MUTATION_LOCK_KEY):
                return await self._initiate_transition_locked(
                    certificate_serial, username, current_ip, target_zone, mac_address
                )
        except Exception as exc:
            get_module_logger(__name__).error(
                "VLAN transition issuance failed: %s", exc, exc_info=True
            )
            return self._transition_failure(target_zone, f"Transition failed: {exc!s}")

    @staticmethod
    def _transition_failure(target_zone: str, message: str) -> VLANTransitionResult:
        return VLANTransitionResult(
            success=False, token_id="", target_zone=target_zone, instructions=[message]
        )

    async def _initiate_transition_locked(
        self,
        certificate_serial: str,
        username: str,
        current_ip: str,
        target_zone: str,
        mac_address: str | None,
    ) -> VLANTransitionResult:
        if not self._is_setup_ap_ip(current_ip):
            return self._transition_failure(
                target_zone, "Current IP is not on Setup AP network"
            )
        config = self._get_zone_config(target_zone)
        if not config:
            return self._transition_failure(target_zone, "Invalid target zone")
        if not certificate_serial or not username:
            return self._transition_failure(
                target_zone, "Transition identity is missing"
            )
        existing = await self._get_pending_transition(certificate_serial)
        if (
            existing is None
            and await db.confirm_durable_value(
                f"{TOKEN_BY_CERT_PREFIX}:{certificate_serial}", None
            )
            is not True
        ):
            raise NetworkError("Existing transition state could not be confirmed")
        if existing and existing.status == "pending":
            return await self._reuse_transition(
                existing, username, current_ip, target_zone, mac_address, config
            )
        reservation_id = uuid.uuid4().hex
        reserved = await self._reserve_ip(
            target_zone, certificate_serial, mac_address, reservation_id=reservation_id
        )
        if not reserved:
            return self._transition_failure(target_zone, "Failed to reserve IP address")
        token = VLANTransitionToken(
            certificate_serial=certificate_serial,
            username=username,
            source_ip=current_ip,
            target_zone=target_zone,
            target_ip=reserved,
            reservation_id=reservation_id,
            mac_address=mac_address,
        )
        intended = await self._current_transition_address(token)
        if not await self._pre_create_firewall_rules(
            certificate_serial, intended, target_zone
        ):
            await self._release_token_reservation(token)
            return self._transition_failure(
                target_zone, "Failed to pre-create firewall rule for target IP"
            )
        issued = datetime.now(UTC)
        token = token.model_copy(
            update={
                "created_at": issued,
                "expires_at": issued + timedelta(seconds=TOKEN_TTL_SECONDS),
            }
        )
        await self._store_token(token)
        await self._audit_transition_issued(token, intended)
        return self._transition_response(token, config, intended)

    async def _reuse_transition(
        self,
        token: VLANTransitionToken,
        username: str,
        source_ip: str,
        zone: str,
        mac_address: str | None,
        config: dict[str, Any],
    ) -> VLANTransitionResult:
        if (
            token.username != username
            or token.source_ip != source_ip
            or token.target_zone != zone
            or (
                token.mac_address
                and mac_address
                and token.mac_address.lower() != mac_address.lower()
            )
        ):
            return self._transition_failure(
                zone, "Pending transition does not match this request"
            )
        if self._transition_window_expired(token):
            await self._store_token(token.model_copy(update={"status": "expired"}))
            return self._transition_failure(zone, "Transition token expired")
        intended = await self._current_transition_address(token)
        return self._transition_response(token, config, intended)

    def _transition_response(
        self,
        token: VLANTransitionToken,
        config: dict[str, Any],
        intended: str,
    ) -> VLANTransitionResult:
        if self._transition_window_expired(token):
            return self._transition_failure(
                token.target_zone, "Transition token expired"
            )
        remaining = max(1, int((token.expires_at - datetime.now(UTC)).total_seconds()))
        return VLANTransitionResult(
            success=True,
            token_id=token.token_id,
            target_zone=token.target_zone,
            reserved_ip=intended,
            target_ssid=config.get("ssid", "GADNET-Main"),
            instructions=self._get_reconnect_instructions(token.target_zone),
            expires_in_seconds=remaining,
        )

    @staticmethod
    async def _audit_transition_issued(
        token: VLANTransitionToken, intended: str
    ) -> None:
        await audit_logger.log_security_event(
            event_type="vlan_transition_initiated",
            username=token.username,
            ip_address=token.source_ip,
            details={
                "certificate_serial": token.certificate_serial[:16] + "...",
                "target_zone": token.target_zone,
                "reserved_ip": intended,
                "token_id": token.token_id,
            },
            severity="medium",
        )

    async def complete_transition(
        self, certificate_serial: str, new_ip: str, mac_address: str | None = None
    ) -> tuple[bool, str]:
        from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

        try:
            async with security_lock(IPS_MUTATION_LOCK_KEY):
                return await self._complete_transition_locked(
                    certificate_serial, new_ip, mac_address
                )
        except Exception as exc:
            get_module_logger(__name__).error("VLAN transition lock failed: %s", exc)
            return False, "Transition lock unavailable"

    async def _complete_transition_locked(
        self, certificate_serial: str, new_ip: str, mac_address: str | None = None
    ) -> tuple[bool, str]:
        try:
            get_module_logger(__name__).info(
                f"VLAN-TRANSITION: Completing for cert:{certificate_serial[:16]}... "
                f"new IP: {new_ip}"
            )

            token = await self._get_pending_transition(certificate_serial)
            if not token:
                get_module_logger(__name__).debug(
                    f"No pending transition for cert:{certificate_serial[:16]}..."
                )
                return False, "No pending transition found"

            if token.status != "pending":
                return False, "Transition is not pending"

            if self._transition_window_expired(token):
                token.status = "expired"
                await self._store_token(token)
                get_module_logger(__name__).warning(
                    f"Transition token expired: {token.token_id}"
                )
                return False, "Transition token expired"

            target_config = self._get_zone_config(token.target_zone)
            if not target_config:
                return False, f"Unknown target zone: {token.target_zone}"

            if not self._is_ip_in_subnet(new_ip, target_config["subnet"]):
                get_module_logger(__name__).warning(
                    f"New IP {new_ip} not in target subnet {target_config['subnet']}"
                )
                return False, "New IP not in target subnet"

            if (
                mac_address
                and token.mac_address
                and mac_address.lower() != token.mac_address.lower()
            ):
                return False, "Transition MAC identity changed"
            effective_mac = mac_address or token.mac_address

            await self._confirm_transition_address(token, new_ip)

            await self._update_cert_ip_binding(
                certificate_serial=certificate_serial,
                new_ip=new_ip,
                zone=token.target_zone,
                username=token.username,
                mac_address=effective_mac,
            )

            await self._cleanup_old_rules(token.source_ip, certificate_serial)

            await self._release_token_reservation(token)

            token.status = "completed"
            token.completed_at = datetime.now(UTC)
            if mac_address:
                token.mac_address = mac_address
            await self._store_token(token)

            await audit_logger.log_security_event(
                event_type="vlan_transition_completed",
                username=token.username,
                ip_address=new_ip,
                details={
                    "certificate_serial": certificate_serial[:16] + "...",
                    "old_ip": token.source_ip,
                    "target_zone": token.target_zone,
                    "token_id": token.token_id,
                },
                severity="medium",
            )

            get_module_logger(__name__).info(
                f"VLAN-TRANSITION: Completed for {token.username} "
                f"from {token.source_ip} to {new_ip} ({token.target_zone})"
            )

            return True, f"Transition completed: {token.source_ip} -> {new_ip}"

        except Exception as e:
            get_module_logger(__name__).error(
                f"VLAN-TRANSITION: Failed to complete: {e}", exc_info=True
            )
            return False, f"Transition failed: {e!s}"

    @staticmethod
    def _transition_window_expired(token: VLANTransitionToken) -> bool:
        created, expires = token.created_at, token.expires_at
        if any(
            value.tzinfo is None or value.utcoffset() is None
            for value in (created, expires)
        ):
            raise NetworkError("Transition timestamps must include a timezone")
        now = datetime.now(UTC)
        if expires <= now:
            return True
        limit = timedelta(seconds=TOKEN_TTL_SECONDS + TOKEN_WINDOW_SKEW_SECONDS)
        if created > now or expires <= created or expires - created > limit:
            raise NetworkError("Transition validity window is invalid")
        return False

    async def _confirm_transition_address(
        self, token: VLANTransitionToken, new_ip: str
    ) -> None:
        import ipaddress

        intended = await self._current_transition_address(token)
        if ipaddress.ip_address(new_ip) != ipaddress.ip_address(intended):
            raise NetworkError("Transition IP does not match its current allocation")

    async def _current_transition_address(self, token: VLANTransitionToken) -> str:
        import ipaddress

        if token.target_ip is not None:
            await self._read_owned_reservation(
                token.target_zone,
                str(ipaddress.ip_address(token.target_ip)),
                token.certificate_serial,
                token.reservation_id,
                allow_absent=token.reservation_id is None,
            )
        elif token.reservation_id is not None:
            raise NetworkError("Transition attempt has no reserved address")
        expected = token.target_ip
        if token.target_zone == "admin":
            static = await self._confirmed_static_transition_target(token)
            if static is not None:
                expected = static
        if expected is None:
            raise NetworkError("Transition has no intended address")
        return str(ipaddress.ip_address(expected))

    async def _confirmed_static_transition_target(
        self, token: VLANTransitionToken
    ) -> str | None:
        import ipaddress

        from ...certificates.network.ip_binding import CertificateIPBindingManager

        serial = token.certificate_serial
        key = f"{CertificateIPBindingManager.PREFIX_ADMIN_STATIC_IP}:{serial}"
        record = await db.get(key)
        if await db.confirm_durable_value(key, record) is not True:
            raise NetworkError("Static transition allocation is unconfirmed")
        if record is None:
            if token.target_ip is not None:
                address = str(ipaddress.ip_address(token.target_ip))
                reverse = (
                    f"{CertificateIPBindingManager.PREFIX_STATIC_IP_CERT}:{address}"
                )
                if await db.confirm_durable_value(reverse, None) is not True:
                    raise NetworkError(
                        "Transition address has another static allocation"
                    )
            return None
        address = CertificateIPBindingManager._reserved_ip_address(record, serial)
        reverse = f"{CertificateIPBindingManager.PREFIX_STATIC_IP_CERT}:{address}"
        owner = await db.get(reverse)
        if (
            not isinstance(owner, dict)
            or owner.get("certificate_serial") != serial
            or await db.confirm_durable_value(reverse, owner) is not True
        ):
            raise NetworkError("Static transition reverse ownership is unconfirmed")
        return address

    async def get_transition_status(
        self, certificate_serial: str
    ) -> dict[str, Any] | None:
        token = await self._get_pending_transition(certificate_serial)
        if not token:
            return None

        return {
            "token_id": token.token_id,
            "status": token.status,
            "source_ip": token.source_ip,
            "target_zone": token.target_zone,
            "target_ip": token.target_ip,
            "created_at": token.created_at.isoformat(),
            "expires_at": token.expires_at.isoformat(),
            "completed_at": (
                token.completed_at.isoformat() if token.completed_at else None
            ),
            "completed": token.status == "completed",
        }

    def _is_setup_ap_ip(self, ip: str) -> bool:
        return self._is_ip_in_subnet(ip, VLAN_CONFIG["setup_ap"]["subnet"])

    def _is_ip_in_subnet(self, ip: str, subnet: str) -> bool:
        try:
            import ipaddress

            ip_obj = ipaddress.ip_address(ip)
            network = ipaddress.ip_network(subnet, strict=False)
            return ip_obj in network
        except Exception:
            return False

    async def _confirmed_reservation_list(self, zone: str) -> list[str]:
        key = f"{RESERVED_IP_PREFIX}:{zone}"
        value = await db.get(key)
        if await db.confirm_durable_value(key, value) is not True:
            raise NetworkError("VLAN reservation index is unconfirmed")
        if value is None:
            return []
        if (
            not isinstance(value, list)
            or any(not isinstance(ip, str) or not ip for ip in value)
            or len(value) != len(set(value))
        ):
            raise NetworkError("VLAN reservation index is invalid")
        return list(value)

    async def _confirmed_reservation_owner(self, ip: str) -> dict[str, Any] | None:
        key = f"{RESERVED_IP_PREFIX}:ip:{ip}"
        value = await db.get(key)
        if await db.confirm_durable_value(key, value) is not True:
            raise NetworkError("VLAN reservation owner is unconfirmed")
        if value is None:
            return None
        if not isinstance(value, dict):
            raise NetworkError("VLAN reservation owner is invalid")
        return dict(value)

    async def _publish_reservation_list(self, zone: str, reserved: list[str]) -> None:
        key = f"{RESERVED_IP_PREFIX}:{zone}"
        if reserved:
            result = await db.set_durable(
                key, reserved, expire=IP_RESERVATION_TTL_SECONDS
            )
        else:
            result = await db.delete_durable(key)
        if result is not True:
            raise NetworkError("VLAN reservation index publication unconfirmed")
        expected = reserved if reserved else None
        if await db.confirm_durable_value(key, expected) is not True:
            raise NetworkError("VLAN reservation index readback unconfirmed")

    async def _reserve_ip(
        self,
        zone: str,
        certificate_serial: str,
        mac_address: str | None = None,
        *,
        reservation_id: str | None = None,
    ) -> str | None:
        from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

        try:
            async with security_lock(IPS_MUTATION_LOCK_KEY):
                return await self._reserve_ip_locked(
                    zone, certificate_serial, reservation_id or uuid.uuid4().hex
                )
        except Exception as exc:
            get_module_logger(__name__).error("Failed to reserve VLAN IP: %s", exc)
            return None

    async def _reserve_ip_locked(
        self, zone: str, certificate_serial: str, reservation_id: str
    ) -> str | None:
        import ipaddress

        from ...certificates.network.ip_binding import CertificateIPBindingManager

        config = self._get_zone_config(zone)
        if not config or not certificate_serial or not reservation_id:
            return None
        reserved = await self._confirmed_reservation_list(zone)
        network = ipaddress.ip_network(config["subnet"], strict=False)
        for offset in range(config["dhcp_start"], config["dhcp_end"] + 1):
            candidate = network.network_address + offset
            ip = str(candidate)
            if candidate not in network or ip in reserved:
                continue
            if not await CertificateIPBindingManager._candidate_address_available(
                db, ip, certificate_serial, zone
            ):
                continue
            owner = {
                "certificate_serial": certificate_serial,
                "zone": zone,
                "reservation_id": reservation_id,
                "reserved_at": datetime.now(UTC).isoformat(),
            }
            if (
                await db.set_durable(
                    f"{RESERVED_IP_PREFIX}:ip:{ip}",
                    owner,
                    expire=IP_RESERVATION_TTL_SECONDS,
                )
                is not True
            ):
                raise NetworkError("VLAN reservation owner publication unconfirmed")
            await self._publish_reservation_list(zone, [*reserved, ip])
            return ip
        return None

    async def _read_owned_reservation(
        self,
        zone: str,
        ip: str,
        certificate_serial: str,
        reservation_id: str | None,
        *,
        allow_absent: bool = True,
    ) -> tuple[list[str], dict[str, Any] | None]:
        reserved = await self._confirmed_reservation_list(zone)
        owner = await self._confirmed_reservation_owner(ip)
        if owner is None:
            if ip in reserved or not allow_absent:
                raise NetworkError("VLAN reservation index has no owner")
            return reserved, None
        if (
            owner.get("certificate_serial") != certificate_serial
            or owner.get("zone") != zone
            or owner.get("reservation_id") != reservation_id
            or (not allow_absent and ip not in reserved)
        ):
            raise NetworkError("VLAN reservation belongs to another attempt")
        return reserved, owner

    async def _release_token_reservation(self, token: VLANTransitionToken) -> None:
        await self._release_ip_reservation(
            token.target_zone,
            token.target_ip,
            token.certificate_serial,
            reservation_id=token.reservation_id,
        )

    async def _release_ip_reservation(
        self,
        zone: str,
        ip: str | None,
        certificate_serial: str | None = None,
        *,
        reservation_id: str | None = None,
    ) -> None:
        from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock

        if ip is None:
            return
        if not certificate_serial:
            raise NetworkError("VLAN reservation release requires owner identity")
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            reserved, owner = await self._read_owned_reservation(
                zone, ip, certificate_serial, reservation_id
            )
            if owner is None:
                return
            if ip in reserved:
                await self._publish_reservation_list(
                    zone, [value for value in reserved if value != ip]
                )
            key = f"{RESERVED_IP_PREFIX}:ip:{ip}"
            if await db.delete_matching_durable(key, owner) is not True:
                raise NetworkError("VLAN reservation owner retirement unconfirmed")
            if await db.confirm_durable_value(key, None) is not True:
                raise NetworkError("VLAN reservation owner remains stored")

    async def _pre_create_firewall_rules(
        self, certificate_serial: str, target_ip: str, zone: str
    ) -> bool:
        try:
            from ..firewall import firewall_manager

            rule_id = await firewall_manager.add_certificate_rule(
                certificate_serial=certificate_serial,
                current_ip=target_ip,
                zone=zone,
                duration_hours=1,
            )

            get_module_logger(__name__).debug(f"Pre-created firewall rule: {rule_id}")
            return bool(rule_id)

        except Exception as e:
            get_module_logger(__name__).error(
                f"Failed to pre-create firewall rules: {e}"
            )
            return False

    async def _cleanup_old_rules(self, old_ip: str, certificate_serial: str) -> None:
        from ..firewall import firewall_manager

        result = await firewall_manager.remove_certificate_rules_for_ip(
            certificate_serial, old_ip, strict=True
        )
        if type(result) is not int or result < 0:
            raise NetworkError("Old certificate rule cleanup was not confirmed")

    async def _confirmed_transition_binding(
        self,
        certificate_serial: str,
        zone: str,
        username: str,
        *,
        expected_ip: str | None = None,
    ) -> "CertificateIPBinding":
        from ...certificates.network.ip_binding import CertificateIPBinding

        cert_key = f"cert_ip_binding:{certificate_serial}"
        redirect = await db.get(cert_key)
        if not isinstance(redirect, dict):
            raise NetworkError("Transition certificate identity is unconfirmed")
        device_uuid = redirect.get("device_uuid")
        if device_uuid is not None and (
            not isinstance(device_uuid, str) or not device_uuid
        ):
            raise NetworkError("Transition device identity is invalid")
        if redirect.get("certificate_serial") not in (None, certificate_serial):
            raise NetworkError("Transition certificate identity changed")
        if (
            device_uuid
            and await db.confirm_durable_value(cert_key, redirect) is not True
        ):
            raise NetworkError("Transition certificate redirect is unconfirmed")
        key = f"cert_ip_binding:device:{device_uuid}" if device_uuid else cert_key
        rows = await db.read_durable_records(key)
        if not isinstance(rows, tuple) or len(rows) != 2:
            raise NetworkError("Transition primary copies unavailable")
        try:
            bindings = [CertificateIPBinding.model_validate(row) for row in rows]
        except ValueError:
            raise NetworkError("Transition primary records are invalid") from None
        now = datetime.now(UTC)
        for binding in bindings:
            if (
                binding.certificate_serial != certificate_serial
                or binding.device_uuid != device_uuid
                or not username
                or binding.username != username
                or binding.zone != zone
                or (expected_ip is not None and binding.ip_address != expected_ip)
                or binding.ip_address != bindings[0].ip_address
                or (
                    binding.expires_at is not None
                    and (binding.expires_at.tzinfo is None or binding.expires_at <= now)
                )
            ):
                raise NetworkError("Transition primary authority is inactive")
        return bindings[0]

    async def _confirm_transition_mac(
        self, binding: "CertificateIPBinding", mac_address: str
    ) -> None:
        key = mac_cert_binding_key(mac_address)
        row = await db.get(key)
        if (
            not isinstance(row, dict)
            or row.get("certificate_serial") != binding.certificate_serial
            or row.get("username") != binding.username
            or row.get("device_uuid") != binding.device_uuid
            or row.get("zone") != binding.zone
            or await db.confirm_durable_value(key, row) is not True
        ):
            raise NetworkError("Transition MAC identity is unconfirmed")

    async def _update_cert_ip_binding(
        self,
        certificate_serial: str,
        new_ip: str,
        zone: str,
        username: str,
        mac_address: str | None = None,
    ) -> None:
        from ...auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock
        from ...certificates.network.ip_binding import cert_ip_binding_manager

        async with security_lock(IPS_MUTATION_LOCK_KEY):
            before = await self._confirmed_transition_binding(
                certificate_serial, zone, username
            )
            if mac_address:
                await self._confirm_transition_mac(before, mac_address)
            if (
                await cert_ip_binding_manager.update_ip(
                    certificate_serial, new_ip, identifier_type="cert"
                )
                is not True
            ):
                raise NetworkError("Transition binding move was not confirmed")
            after = await self._confirmed_transition_binding(
                certificate_serial, zone, username, expected_ip=new_ip
            )
            if after.device_uuid != before.device_uuid:
                raise NetworkError("Transition device identity changed during move")

    async def _store_token(self, token: VLANTransitionToken) -> None:
        if (
            await db.set_durable(
                f"{TOKEN_PREFIX}:{token.token_id}",
                token.model_dump_json(),
                expire=TOKEN_TTL_SECONDS * 2,
            )
            is not True
        ):
            raise NetworkError("VLAN transition token publication was not confirmed")
        if (
            await db.set_durable(
                f"{TOKEN_BY_CERT_PREFIX}:{token.certificate_serial}",
                token.token_id,
                expire=TOKEN_TTL_SECONDS * 2,
            )
            is not True
        ):
            raise NetworkError("VLAN transition index publication was not confirmed")

    async def _get_pending_transition(
        self, certificate_serial: str
    ) -> VLANTransitionToken | None:
        try:
            index_key = f"{TOKEN_BY_CERT_PREFIX}:{certificate_serial}"
            token_id = await db.get(index_key)
            if not isinstance(token_id, str) or not token_id:
                return None
            if await db.confirm_durable_value(index_key, token_id) is not True:
                return None

            body_key = f"{TOKEN_PREFIX}:{token_id}"
            token_data = await db.get(body_key)
            if not isinstance(token_data, str) or not token_data:
                return None
            if await db.confirm_durable_value(body_key, token_data) is not True:
                return None

            token = VLANTransitionToken.model_validate_json(token_data)
            if not {"token_id", "created_at", "expires_at", "status"}.issubset(
                token.model_fields_set
            ):
                return None
            if (
                token.token_id != token_id
                or token.certificate_serial != certificate_serial
            ):
                return None
            return token

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to get pending transition: {e}")
            return None

    def _get_reconnect_instructions(self, target_zone: str) -> list:
        zone_config = (
            self._get_zone_config(target_zone)
            or self._get_zone_config("admin")
            or VLAN_CONFIG["admin"]
        )

        return [
            "Open Wi-Fi settings on your device.",
            'Disconnect from "GADNET-Setup".',
            f'Connect to "{zone_config["ssid"]}" and enter the password if prompted.',
            "A brief disconnect is expected while the network switches. Your browser will reload on its own.",
        ]


vlan_transition_manager = VLANTransitionManager()
