#!/usr/bin/env python3

import asyncio
import ipaddress
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import wraps
from typing import Any, Optional, ParamSpec, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_serializer

from api.auth.security_lock import IPS_MUTATION_LOCK_KEY, security_lock
from api.core.config import get_config
from api.core.db_utils.constants import REDIS_SCAN_BATCH_SIZE
from api.core.db_utils.persist_throttle import PersistThrottle
from api.core.exceptions import NetworkError, ValidationError
from api.infrastructure.logging.logger_factory import get_module_logger
from api.infrastructure.validation.validators.unified import validate_ip_address

_audit_silent_logger = get_module_logger(__name__)

_TOUCH_PERSIST_INTERVAL_DEFAULT_SEC = 300
_touch_persist_throttle = PersistThrottle()
_Params = ParamSpec("_Params")
_Result = TypeVar("_Result")


def _serialize_binding_mutation(
    operation: Callable[_Params, Awaitable[_Result]],
) -> Callable[_Params, Awaitable[_Result]]:

    @wraps(operation)
    async def locked(*args: _Params.args, **kwargs: _Params.kwargs) -> _Result:
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            return await operation(*args, **kwargs)

    return locked


def _touch_persist_interval_sec() -> int:
    try:
        from api.core.config import _get_system_value

        return int(
            _get_system_value(
                "CERT_BINDING_TOUCH_PERSIST_INTERVAL_SEC",
                str(_TOUCH_PERSIST_INTERVAL_DEFAULT_SEC),
            )
        )
    except Exception:  # noqa: BLE001
        return _TOUCH_PERSIST_INTERVAL_DEFAULT_SEC


def _get_db():
    from api.core.database import db

    return db


class CertificateIPBinding(BaseModel):

    model_config = ConfigDict(ser_json_timedelta="iso8601")

    binding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    device_uuid: str | None = (
        None
    )
    certificate_serial: str
    ip_address: str
    mac_address: str | None = None
    zone: str = "trusted"
    firewall_rule_id: str | None = None
    username: str | None = None
    user_uuid: str | None = None
    device_name: str | None = None
    two_fa_verified: bool = False
    two_fa_method: str | None = None
    two_fa_verified_at: datetime | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime | None = None
    last_activity: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_serializer("expires_at", "two_fa_verified_at", mode="plain")
    @classmethod
    def serialize_optional_dt(cls, v: datetime | None, _info) -> str | None:
        return v.isoformat() if v is not None else None


@dataclass(frozen=True)
class _TargetIPOwner:
    reverse: dict[str, Any] | None
    binding: CertificateIPBinding | None
    same_identity: bool


class CertificateIPBindingManager:

    DEFAULT_TTL_HOURS = 8

    PREFIX_CERT_TO_IP = "cert_ip_binding"
    PREFIX_IP_TO_CERT = "ip_cert_binding"
    PREFIX_HISTORY = "cert_binding_history"
    PREFIX_ADMIN_STATIC_IP = "admin_static_ip"
    PREFIX_STATIC_IP_CERT = "static_ip_cert"
    INDEX_ADMIN_STATIC_IPS = "admin_static_ips:index"
    PREFIX_DHCP_RESERVATION = "dhcp_reservation"
    PREFIX_DECLINE_NONCE = "decline_nonce"

    PREFIX_DEVICE_TO_IP = "cert_ip_binding:device"
    PREFIX_CERT_TO_UUID = "cert_device_uuid"
    PREFIX_UUID_TO_CERT = "device_uuid_cert"

    @_serialize_binding_mutation
    async def bind(
        self,
        certificate_serial: str,
        ip_address: str,
        device_uuid: str | None = None,
        zone: str = "trusted",
        username: str | None = None,
        user_uuid: str | None = None,
        device_name: str | None = None,
        mac_address: str | None = None,
        duration_hours: int = DEFAULT_TTL_HOURS,
        create_firewall_rule: bool = True,
        two_fa_verified: bool = False,
        two_fa_method: str | None = None,
        resolve_device_uuid: bool = True,
    ) -> CertificateIPBinding:
        validated_ip = validate_ip_address(ip_address, allow_private=True)
        if not validated_ip:
            raise ValidationError(f"Invalid IP address: {ip_address}")

        if not device_uuid and resolve_device_uuid:
            device_uuid = await self._resolve_binding_device_uuid(certificate_serial)

        expires_at = self._binding_expiry(duration_hours)

        binding = CertificateIPBinding(
            device_uuid=device_uuid,
            certificate_serial=certificate_serial,
            ip_address=validated_ip,
            mac_address=mac_address,
            zone=zone,
            username=username,
            user_uuid=user_uuid,
            device_name=device_name,
            expires_at=expires_at,
            two_fa_verified=two_fa_verified,
            two_fa_method=two_fa_method,
            two_fa_verified_at=datetime.now(UTC) if two_fa_verified else None,
        )

        target_owner = await self._plan_target_ip_owner(
            validated_ip, certificate_serial, device_uuid
        )
        is_transition = await self._prepare_existing_binding(
            certificate_serial, validated_ip, device_uuid, zone, duration_hours
        )

        await self._retire_previous_ip_owner(validated_ip, target_owner)

        firewall_rule_id = None
        if create_firewall_rule:
            try:
                firewall_rule_id = await self._create_firewall_rule(
                    certificate_serial=certificate_serial,
                    ip_address=validated_ip,
                    zone=zone,
                    duration_hours=duration_hours,
                )
                binding.firewall_rule_id = self._confirmed_firewall_rule_id(
                    firewall_rule_id
                )
                get_module_logger(__name__).info(
                    f"CERT-BIND: Firewall rule created: {firewall_rule_id}"
                )
            except Exception as fw_error:
                get_module_logger(__name__).error(
                    f"CERT-BIND: Failed to create firewall rule: {fw_error}"
                )
                raise NetworkError(f"Failed to create firewall rule: {fw_error}")

        expire_seconds = duration_hours * 3600 if duration_hours > 0 else None

        await self._publish_new_binding(binding, is_transition, expire_seconds)

        await self._add_to_history(certificate_serial, validated_ip)

        get_module_logger(__name__).info(
            f"CERT-BIND: SUCCESS - device:{device_uuid[:8] if device_uuid else 'none'}... "
            f"cert:{certificate_serial[:16]}... -> IP:{validated_ip} expires:{expires_at.isoformat() if expires_at else 'permanent'}"
        )

        return binding

    async def _resolve_binding_device_uuid(self, serial: str) -> str | None:
        device_uuid = await self._get_device_uuid_for_cert(serial) or None
        expected = {"device_uuid": device_uuid} if device_uuid is not None else None
        database = _get_db()
        if (
            await database.confirm_durable_value(
                f"{self.PREFIX_CERT_TO_UUID}:{serial}", expected
            )
            is not True
        ):
            raise NetworkError("Binding device mapping is unconfirmed")
        if device_uuid is not None:
            if (
                await database.confirm_durable_value(
                    f"{self.PREFIX_CERT_TO_IP}:{serial}", expected
                )
                is not True
            ):
                raise NetworkError("Binding device redirect is unconfirmed")
            binding = await self.get_binding(
                serial, identifier_type="cert", strict=True
            )
            if binding is None or binding.device_uuid != device_uuid:
                raise NetworkError("Binding device mapping target is inconsistent")
        return device_uuid

    @staticmethod
    def _binding_expiry(duration_hours: int) -> datetime | None:
        if type(duration_hours) is not int or duration_hours < 0:
            raise ValidationError("Binding duration must be a nonnegative integer")
        try:
            return (
                datetime.now(UTC) + timedelta(hours=duration_hours)
                if duration_hours
                else None
            )
        except OverflowError:
            raise ValidationError(
                "Binding duration exceeds the supported range"
            ) from None

    async def _prepare_existing_binding(
        self,
        serial: str,
        address: str,
        device_uuid: str | None,
        zone: str,
        duration_hours: int,
    ) -> bool:
        existing = (
            await self.get_binding_by_uuid(device_uuid, strict=True)
            if device_uuid
            else await self.get_binding(serial, identifier_type="cert", strict=True)
        )
        if existing is None:
            await self._confirm_missing_binding_aliases(
                device_uuid or serial, "uuid" if device_uuid else "cert"
            )
            return False
        primary_key = await self._confirm_handover_binding(existing)
        if (
            existing.ip_address != address
            and existing.expires_at is None
            and duration_hours > 0
            and existing.zone == zone
        ):
            return True
        if (
            await _get_db().confirm_durable_value(
                primary_key, existing.model_dump(mode="json")
            )
            is not True
        ):
            raise NetworkError("Previous binding snapshot is not ready for retirement")
        removed = (
            await self.unbind_by_uuid(device_uuid)
            if device_uuid
            else await self.unbind(serial)
        )
        if removed is not True:
            raise NetworkError("Could not remove the previous primary binding")
        return False

    async def _confirm_handover_binding(self, binding: CertificateIPBinding) -> str:
        primary_key = (
            f"{self.PREFIX_DEVICE_TO_IP}:{binding.device_uuid}"
            if binding.device_uuid
            else f"{self.PREFIX_CERT_TO_IP}:{binding.certificate_serial}"
        )
        rows = await _get_db().read_durable_records(primary_key)
        if not isinstance(rows, tuple) or len(rows) != 2:
            raise NetworkError("Previous binding copies are unavailable")
        try:
            copies = [CertificateIPBinding.model_validate(row) for row in rows]
            expected = self._handover_identity(binding)
            if any(self._handover_identity(copy) != expected for copy in copies):
                raise NetworkError("Previous binding authority copies are inconsistent")
        except (TypeError, ValueError):
            raise NetworkError("Previous binding authority is invalid") from None
        await self._confirm_owned_binding_aliases(binding)
        return primary_key

    @classmethod
    def _handover_identity(cls, binding: CertificateIPBinding) -> tuple[Any, ...]:
        return (
            *cls._binding_owner_identity(binding),
            binding.expires_at is None,
            binding.firewall_rule_id,
            binding.two_fa_verified,
            binding.two_fa_method,
            binding.two_fa_verified_at,
        )

    async def _read_target_ip_reverse(self, address: str) -> dict[str, Any] | None:
        confirmed, owner = await self._confirmed_address_owner(
            _get_db(), f"{self.PREFIX_IP_TO_CERT}:{address}"
        )
        if not confirmed:
            raise NetworkError("Target IP ownership is unconfirmed")
        if owner is None:
            return None
        serial, device_uuid = owner.get("certificate_serial"), owner.get("device_uuid")
        if not isinstance(serial, str) or not serial:
            raise NetworkError("Target IP certificate identity is invalid")
        if device_uuid is not None and (
            not isinstance(device_uuid, str) or not device_uuid
        ):
            raise NetworkError("Target IP device identity is invalid")
        if owner.get("pending_transition") is not True and owner != {
            "certificate_serial": serial,
            "device_uuid": device_uuid,
        }:
            raise NetworkError("Target IP ownership record is not canonical")
        return owner

    async def _plan_target_ip_owner(
        self, address: str, serial: str, device_uuid: str | None
    ) -> _TargetIPOwner:
        owner = await self._read_target_ip_reverse(address)
        if owner is None:
            return _TargetIPOwner(None, None, True)
        previous_serial, previous_uuid = (
            owner["certificate_serial"],
            owner.get("device_uuid"),
        )
        if owner.get("pending_transition") is True:
            if (
                previous_serial != serial
                or previous_uuid not in (None, device_uuid)
                or not await self._candidate_static_available(
                    _get_db(), address, serial, require_owned=True
                )
            ):
                raise NetworkError(
                    "Target pending reservation ownership is unconfirmed"
                )
            return _TargetIPOwner(owner, None, True)
        binding = await self.get_binding(
            previous_uuid or previous_serial,
            identifier_type="uuid" if previous_uuid else "cert",
            strict=True,
        )
        if (
            binding is None
            or binding.certificate_serial != previous_serial
            or binding.device_uuid != previous_uuid
        ):
            raise NetworkError("Target reverse does not match its primary identity")
        same = (bool(device_uuid) and device_uuid == binding.device_uuid) or (
            not device_uuid
            and binding.device_uuid is None
            and serial == previous_serial
        )
        if not same and ipaddress.ip_address(
            binding.ip_address
        ) != ipaddress.ip_address(address):
            raise NetworkError("Target reverse points to another primary address")
        primary_key = await self._confirm_handover_binding(binding)
        if (
            not same
            and await _get_db().confirm_durable_value(
                primary_key, binding.model_dump(mode="json")
            )
            is not True
        ):
            raise NetworkError("Target primary is not ready for retirement")
        return _TargetIPOwner(owner, binding, same)

    async def _retire_previous_ip_owner(
        self, address: str, expected: _TargetIPOwner
    ) -> None:
        owner = await self._read_target_ip_reverse(address)
        if owner is None:
            return
        if owner != expected.reverse:
            raise NetworkError("Target IP owner changed during handover")
        if expected.same_identity:
            return
        binding = expected.binding
        if binding is None:
            raise NetworkError("Target primary retirement plan is unavailable")
        primary_key = await self._confirm_handover_binding(binding)
        if (
            await _get_db().confirm_durable_value(
                primary_key, binding.model_dump(mode="json")
            )
            is not True
        ):
            raise NetworkError("Target primary changed during handover")
        removed = (
            await self.unbind_by_uuid(
                binding.device_uuid, expected_serial=binding.certificate_serial
            )
            if binding.device_uuid
            else await self.unbind(binding.certificate_serial)
        )
        if removed is not True:
            raise NetworkError("Could not remove the previous IP owner")
        if (
            await _get_db().confirm_durable_value(
                f"{self.PREFIX_IP_TO_CERT}:{address}", None
            )
            is not True
        ):
            raise NetworkError("Previous target IP reverse removal is unconfirmed")

    async def _publish_new_binding(
        self,
        binding: CertificateIPBinding,
        is_transition: bool,
        expire_seconds: int | None,
    ) -> None:
        database = _get_db()
        if not is_transition:
            primary_key = (
                f"{self.PREFIX_DEVICE_TO_IP}:{binding.device_uuid}"
                if binding.device_uuid
                else f"{self.PREFIX_CERT_TO_IP}:{binding.certificate_serial}"
            )
            if (
                await database.set_durable(
                    primary_key, binding.model_dump(mode="json"), expire=expire_seconds
                )
                is not True
            ):
                raise NetworkError("Binding primary publication unconfirmed")
            if binding.device_uuid:
                await self._create_uuid_cert_mapping(
                    binding.device_uuid, binding.certificate_serial, expire_seconds
                )
                if (
                    await database.set_durable(
                        f"{self.PREFIX_CERT_TO_IP}:{binding.certificate_serial}",
                        {"device_uuid": binding.device_uuid},
                        expire=expire_seconds,
                    )
                    is not True
                ):
                    raise NetworkError(
                        "Binding certificate redirect publication unconfirmed"
                    )
        if (
            await database.set_durable(
                f"{self.PREFIX_IP_TO_CERT}:{binding.ip_address}",
                {
                    "device_uuid": binding.device_uuid,
                    "certificate_serial": binding.certificate_serial,
                },
                expire=expire_seconds,
            )
            is not True
        ):
            raise NetworkError("Binding reverse publication unconfirmed")

    async def update_ip(
        self, identifier: str, new_ip: str, identifier_type: str = "auto"
    ) -> bool:
        async with security_lock(IPS_MUTATION_LOCK_KEY):
            return await self._update_ip_locked(identifier, new_ip, identifier_type)

    async def _confirm_binding_firewall_ip_move(
        self, binding: CertificateIPBinding, new_ip: str
    ) -> bool:
        if not binding.firewall_rule_id:
            return True
        try:
            result = await self._update_firewall_rule(
                rule_id=binding.firewall_rule_id,
                old_ip=binding.ip_address,
                new_ip=new_ip,
            )
            if result is True:
                return True
            get_module_logger(__name__).error("CERT-BIND: Firewall IP move unconfirmed")
        except Exception as exc:
            get_module_logger(__name__).error(
                "CERT-BIND: Firewall IP move failed: %s", exc
            )
        return False

    async def _binding_ip_target_available(
        self, binding: CertificateIPBinding, new_ip: str
    ) -> bool:
        confirmed, owner = await self._confirmed_address_owner(
            _get_db(), f"{self.PREFIX_IP_TO_CERT}:{new_ip}"
        )
        if not confirmed:
            return False
        if owner is None:
            return True
        if owner.get("pending_transition") is True:
            return (
                owner.get("certificate_serial") == binding.certificate_serial
                and owner.get("device_uuid") in (None, binding.device_uuid)
                and await self._candidate_static_available(
                    _get_db(), new_ip, binding.certificate_serial, require_owned=True
                )
            )
        if (
            isinstance(owner, dict)
            and owner.get("device_uuid") == binding.device_uuid
            and owner.get("certificate_serial") == binding.certificate_serial
        ):
            return True
        get_module_logger(__name__).warning(
            "CERT-BIND: Target IP has another or invalid binding owner"
        )
        return False

    async def _update_ip_locked(
        self,
        identifier: str,
        new_ip: str,
        identifier_type: str = "auto",
        *,
        expected_binding: CertificateIPBinding | None = None,
    ) -> bool:
        validated_ip = validate_ip_address(new_ip, allow_private=True)
        if not validated_ip:
            raise ValidationError(f"Invalid IP address: {new_ip}")

        binding = (
            expected_binding.model_copy(deep=True)
            if expected_binding is not None
            else await self.get_binding(identifier, identifier_type)
        )
        if not binding:
            get_module_logger(__name__).warning(
                f"CERT-BIND: No binding found for identifier:{identifier[:16]}..."
            )
            return False

        remaining_seconds = self._touch_remaining_seconds(
            binding, datetime.now(UTC), False
        )
        if remaining_seconds is not None and remaining_seconds <= 0:
            return False
        old_ip = binding.ip_address
        device_uuid = binding.device_uuid
        certificate_serial = binding.certificate_serial

        if old_ip == validated_ip:
            if expected_binding is not None:
                return await self._publish_binding_ip_move(binding, remaining_seconds)
            get_module_logger(__name__).debug(
                f"CERT-BIND: IP unchanged for identifier:{identifier[:16]}..."
            )
            return True

        get_module_logger(__name__).info(
            f"CERT-BIND: Updating IP for device:{device_uuid[:8] if device_uuid else 'none'}... "
            f"cert:{certificate_serial[:16]}... from {old_ip} to {validated_ip}"
        )

        if not await self._binding_ip_target_available(binding, validated_ip):
            return False
        if not await self._confirm_binding_firewall_ip_move(binding, validated_ip):
            return False

        binding.ip_address = validated_ip
        binding.updated_at = datetime.now(UTC)
        binding.last_activity = datetime.now(UTC)

        if not await self._publish_binding_ip_move(binding, remaining_seconds):
            return False

        if not await self._retire_previous_binding_reverse(
            old_ip, device_uuid, certificate_serial
        ):
            return False

        await self._add_to_history(certificate_serial, validated_ip)

        get_module_logger(__name__).info(
            f"CERT-BIND: IP updated successfully for device:{device_uuid[:8] if device_uuid else 'none'}..."
        )
        return True

    async def _retire_previous_binding_reverse(
        self, address: str, device_uuid: str | None, serial: str
    ) -> bool:
        database = _get_db()
        key = f"{self.PREFIX_IP_TO_CERT}:{address}"
        confirmed, owner = await self._confirmed_address_owner(database, key)
        if not confirmed:
            return False
        expected = {"device_uuid": device_uuid, "certificate_serial": serial}
        if owner is None or owner != expected:
            return True
        return await database.delete_matching_durable(key, expected) is True

    async def _publish_binding_ip_move(
        self, binding: CertificateIPBinding, remaining_seconds: int | None
    ) -> bool:
        live_remaining = self._touch_remaining_seconds(
            binding, datetime.now(UTC), False
        )
        if live_remaining is not None:
            if live_remaining <= 0:
                return False
            remaining_seconds = (
                min(remaining_seconds, live_remaining)
                if remaining_seconds is not None
                else live_remaining
            )
        database = _get_db()
        reverse_key = f"{self.PREFIX_IP_TO_CERT}:{binding.ip_address}"
        owner = {
            "device_uuid": binding.device_uuid,
            "certificate_serial": binding.certificate_serial,
        }
        if (
            await database.set_durable(reverse_key, owner, expire=remaining_seconds)
            is not True
        ):
            return False
        primary_key = (
            f"{self.PREFIX_DEVICE_TO_IP}:{binding.device_uuid}"
            if binding.device_uuid
            else f"{self.PREFIX_CERT_TO_IP}:{binding.certificate_serial}"
        )
        return (
            await database.set_durable(
                primary_key, binding.model_dump(mode="json"), expire=remaining_seconds
            )
            is True
        )

    @_serialize_binding_mutation
    async def unbind(self, certificate_serial: str) -> bool:
        binding = await self.get_binding(
            certificate_serial, identifier_type="cert", strict=True
        )
        if not binding:
            return False

        if binding.device_uuid:
            if (
                await self.unbind_by_uuid(
                    binding.device_uuid, expected_serial=certificate_serial
                )
                is not True
            ):
                return False
            return (
                await self.get_binding(
                    certificate_serial, identifier_type="cert", strict=True
                )
                is None
            )

        binding_key = await self._confirm_retiring_primary(binding)
        get_module_logger(__name__).info(
            f"CERT-BIND: Unbinding cert:{certificate_serial[:16]}..."
        )

        if binding.firewall_rule_id:
            try:
                if (
                    await self._remove_firewall_rule(binding.firewall_rule_id)
                    is not True
                ):
                    return False
            except Exception as fw_error:
                get_module_logger(__name__).warning(
                    f"CERT-BIND: Failed to remove firewall rule: {fw_error}"
                )
                return False

        reverse_key = f"{self.PREFIX_IP_TO_CERT}:{binding.ip_address}"
        if not await self._delete_binding_data(
            {
                reverse_key: {
                    "device_uuid": None,
                    "certificate_serial": certificate_serial,
                }
            },
            binding_key,
            binding.model_dump(mode="json"),
        ):
            return False

        if (
            await self.get_binding(
                certificate_serial, identifier_type="cert", strict=True
            )
            is not None
        ):
            return False
        get_module_logger(__name__).info(
            f"CERT-BIND: Unbound cert:{certificate_serial[:16]}..."
        )
        return True

    async def _confirm_retiring_primary(self, binding: CertificateIPBinding) -> str:
        primary = (
            f"{self.PREFIX_DEVICE_TO_IP}:{binding.device_uuid}"
            if binding.device_uuid
            else f"{self.PREFIX_CERT_TO_IP}:{binding.certificate_serial}"
        )
        if (
            await _get_db().confirm_durable_value(
                primary, binding.model_dump(mode="json")
            )
            is not True
        ):
            raise NetworkError("Binding retirement snapshot could not be confirmed")
        return primary

    async def _read_binding_data(self, key: str, *, strict: bool) -> Any:
        database = _get_db()
        try:
            data = await database.get(key)
            if (
                strict
                and data is None
                and await database.confirm_durable_value(key, None) is not True
            ):
                raise NetworkError("Certificate binding absence was not confirmed")
            return data
        except Exception:
            if not strict:
                raise
            raise NetworkError(
                "Certificate binding read could not be confirmed"
            ) from None

    @staticmethod
    def _decode_binding_data(
        key: str, data: Any, *, strict: bool
    ) -> CertificateIPBinding | None:
        try:
            binding = CertificateIPBinding(**data)
            if strict:
                ipaddress.ip_address(binding.ip_address)
            return binding
        except (TypeError, ValueError) as exc:
            get_module_logger(__name__).error(
                "CERT-BIND: Invalid binding record (%s): %s", key, type(exc).__name__
            )
            if strict:
                raise NetworkError("Certificate binding record is invalid") from None
            return None

    async def _find_orphan_binding(self, serial: str) -> CertificateIPBinding | None:
        database = _get_db()
        pattern = f"{self.PREFIX_DEVICE_TO_IP}:*"
        keys: set[str] = set()
        visited: set[int] = set()
        cursor = 0
        while True:
            if cursor in visited:
                raise NetworkError("Binding inventory cursor did not advance")
            visited.add(cursor)
            cursor, page = await database.scan(cursor, match=pattern, count=100)
            keys.update(page)
            if cursor == 0:
                break
        if await database.confirm_durable_keyset(pattern, list(keys)) is not True:
            raise NetworkError("Binding inventory could not be confirmed")
        found: CertificateIPBinding | None = None
        snapshot: tuple[str, dict[str, Any]] | None = None
        for key in sorted(keys):
            data = await self._read_binding_data(key, strict=True)
            if data is None:
                continue
            if not isinstance(data, dict) or not isinstance(
                data.get("certificate_serial"), str
            ):
                raise NetworkError("Binding inventory record is invalid")
            if await database.confirm_durable_value(key, data) is not True:
                raise NetworkError("Binding inventory copies could not be confirmed")
            if data["certificate_serial"] == serial:
                binding = self._decode_binding_data(key, data, strict=True)
                if (
                    binding is None
                    or key != f"{self.PREFIX_DEVICE_TO_IP}:{binding.device_uuid}"
                ):
                    raise NetworkError("Binding inventory UUID does not match its key")
                if found is not None:
                    raise NetworkError("Certificate has multiple orphan bindings")
                found = binding
                snapshot = (key, data)
        if await database.confirm_durable_keyset(pattern, list(keys)) is not True:
            raise NetworkError("Binding inventory changed during lookup")
        if (
            snapshot is not None
            and await database.confirm_durable_value(*snapshot) is not True
        ):
            raise NetworkError("Orphan binding changed during lookup")
        return found

    async def _delete_binding_data(
        self, keys: dict[str, Any], primary: str, expected_primary: dict[str, Any]
    ) -> bool:
        database = _get_db()
        for key, expected in keys.items():
            current = await self._read_binding_data(key, strict=True)
            if current is None:
                continue
            if current != expected:
                if await database.confirm_durable_value(key, current) is not True:
                    return False
                continue
            if await database.delete_matching_durable(key, expected) is not True:
                return False
        return await database.delete_matching_durable(primary, expected_primary) is True

    async def get_binding(
        self, identifier: str, identifier_type: str = "auto", *, strict: bool = False
    ) -> CertificateIPBinding | None:
        if identifier_type == "uuid":
            return await self.get_binding_by_uuid(identifier, strict=strict)
        if identifier_type == "cert":
            return await self._get_binding_by_cert(identifier, strict=strict)
        if "-" in identifier and len(identifier) == 36:
            binding = await self.get_binding_by_uuid(identifier, strict=strict)
            if binding:
                return binding

        return await self._get_binding_by_cert(identifier, strict=strict)

    async def get_binding_by_uuid(
        self, device_uuid: str, *, strict: bool = False
    ) -> CertificateIPBinding | None:
        if not device_uuid:
            return None

        binding_key = f"{self.PREFIX_DEVICE_TO_IP}:{device_uuid}"
        data = await self._read_binding_data(binding_key, strict=strict)
        if data is None or (not strict and not data):
            return None
        binding = self._decode_binding_data(binding_key, data, strict=strict)
        if strict and binding is not None and binding.device_uuid != device_uuid:
            raise NetworkError("Certificate binding UUID does not match its key")
        return binding

    async def _get_binding_by_cert(
        self, certificate_serial: str, *, strict: bool = False
    ) -> CertificateIPBinding | None:
        binding_key = f"{self.PREFIX_CERT_TO_IP}:{certificate_serial}"
        data = await self._read_binding_data(binding_key, strict=strict)
        if data is None:
            return (
                await self._find_orphan_binding(certificate_serial) if strict else None
            )
        if not strict and not data:
            return None
        if (
            isinstance(data, dict)
            and "device_uuid" in data
            and "certificate_serial" not in data
        ):
            device_uuid = data.get("device_uuid")
            if not isinstance(device_uuid, str) or not device_uuid:
                if strict:
                    raise NetworkError("Certificate binding redirect is invalid")
                return None
            binding = await self.get_binding_by_uuid(device_uuid, strict=strict)
            if strict and (
                binding is None or binding.certificate_serial != certificate_serial
            ):
                raise NetworkError(
                    "Certificate binding redirect target is missing or mismatched"
                )
            return binding
        binding = self._decode_binding_data(binding_key, data, strict=strict)
        if (
            strict
            and binding is not None
            and binding.certificate_serial != certificate_serial
        ):
            raise NetworkError("Certificate binding serial does not match its key")
        return binding

    @_serialize_binding_mutation
    async def unbind_by_uuid(
        self, device_uuid: str, *, expected_serial: str | None = None
    ) -> bool:
        if not device_uuid:
            return False

        binding = await self.get_binding_by_uuid(device_uuid, strict=True)
        if not binding:
            return False
        if (
            expected_serial is not None
            and binding.certificate_serial != expected_serial
        ):
            raise NetworkError("Certificate binding changed before cleanup")

        primary = await self._confirm_retiring_primary(binding)
        get_module_logger(__name__).info(
            f"CERT-BIND: Unbinding device:{device_uuid[:8]}..."
        )

        if binding.firewall_rule_id:
            try:
                if (
                    await self._remove_firewall_rule(binding.firewall_rule_id)
                    is not True
                ):
                    return False
            except Exception as fw_error:
                get_module_logger(__name__).warning(
                    f"CERT-BIND: Failed to remove firewall rule: {fw_error}"
                )
                return False

        keys: dict[str, Any] = {
            f"{self.PREFIX_IP_TO_CERT}:{binding.ip_address}": {
                "device_uuid": device_uuid,
                "certificate_serial": binding.certificate_serial,
            }
        }
        if binding.certificate_serial:
            keys[f"{self.PREFIX_CERT_TO_IP}:{binding.certificate_serial}"] = {
                "device_uuid": device_uuid
            }
            keys[f"{self.PREFIX_CERT_TO_UUID}:{binding.certificate_serial}"] = {
                "device_uuid": device_uuid
            }
        keys[f"{self.PREFIX_UUID_TO_CERT}:{device_uuid}"] = {
            "certificate_serial": binding.certificate_serial
        }
        if not await self._delete_binding_data(
            keys, primary, binding.model_dump(mode="json")
        ):
            return False

        get_module_logger(__name__).info(
            f"CERT-BIND: Unbound device:{device_uuid[:8]}..."
        )
        return True

    @_serialize_binding_mutation
    async def get_owned_binding(
        self,
        identifier: str,
        *,
        username: str,
        user_uuid: str | None = None,
        identifier_type: str = "auto",
    ) -> CertificateIPBinding | None:
        if not isinstance(username, str) or not username:
            raise NetworkError("Binding owner is unavailable")
        if user_uuid is not None and (not isinstance(user_uuid, str) or not user_uuid):
            raise NetworkError("Binding account identity is unavailable")
        binding = await self.get_binding(identifier, identifier_type, strict=True)
        if binding is None:
            await self._confirm_missing_binding_aliases(identifier, identifier_type)
            return None
        key = (
            f"{self.PREFIX_DEVICE_TO_IP}:{binding.device_uuid}"
            if binding.device_uuid
            else f"{self.PREFIX_CERT_TO_IP}:{binding.certificate_serial}"
        )
        rows = await _get_db().read_durable_records(key)
        if not isinstance(rows, tuple) or len(rows) != 2:
            raise NetworkError("Binding primary copies are unavailable")
        try:
            copies = [CertificateIPBinding.model_validate(row) for row in rows]
            expected = self._binding_owner_identity(binding)
            for copy in copies:
                if (
                    self._binding_owner_identity(copy) != expected
                    or copy.username != username
                    or (copy.user_uuid is not None and copy.user_uuid != user_uuid)
                ):
                    raise NetworkError("Binding primary owner is inconsistent")
        except (TypeError, ValueError):
            raise NetworkError("Binding primary identity is invalid") from None
        await self._confirm_owned_binding_aliases(copies[0])
        return copies[0]

    async def _confirm_missing_binding_aliases(
        self, identifier: str, identifier_type: str
    ) -> None:
        alias_prefixes = {
            "cert": (self.PREFIX_CERT_TO_UUID,),
            "uuid": (self.PREFIX_UUID_TO_CERT,),
        }.get(identifier_type, (self.PREFIX_CERT_TO_UUID, self.PREFIX_UUID_TO_CERT))
        for alias_prefix in alias_prefixes:
            if (
                await _get_db().confirm_durable_value(
                    f"{alias_prefix}:{identifier}", None
                )
                is not True
            ):
                raise NetworkError("Missing binding has an unconfirmed identity alias")

    @staticmethod
    def _binding_owner_identity(binding: CertificateIPBinding) -> tuple[Any, ...]:
        return (
            binding.certificate_serial,
            binding.device_uuid,
            binding.username,
            binding.user_uuid,
            str(ipaddress.ip_address(binding.ip_address)),
            binding.zone,
        )

    async def _confirm_owned_binding_aliases(
        self, binding: CertificateIPBinding
    ) -> None:
        serial, device_uuid = binding.certificate_serial, binding.device_uuid
        database = _get_db()
        cert_alias = f"{self.PREFIX_CERT_TO_UUID}:{serial}"
        if device_uuid is None:
            if await database.confirm_durable_value(cert_alias, None) is not True:
                raise NetworkError("Legacy binding has an unconfirmed device alias")
            return
        if not device_uuid:
            raise NetworkError("Binding device identity is invalid")
        expected = {
            f"{self.PREFIX_CERT_TO_IP}:{serial}": {"device_uuid": device_uuid},
            cert_alias: {"device_uuid": device_uuid},
            f"{self.PREFIX_UUID_TO_CERT}:{device_uuid}": {"certificate_serial": serial},
        }
        for key, value in expected.items():
            if await database.confirm_durable_value(key, value) is not True:
                raise NetworkError("Binding device aliases are inconsistent")

    @_serialize_binding_mutation
    async def get_pending_binding(self, address: str) -> CertificateIPBinding | None:
        validated = validate_ip_address(address, allow_private=True)
        if not validated:
            raise ValidationError("Invalid pending binding address")
        address = validated
        owner = await self._read_target_ip_reverse(address)
        if owner is None or owner.get("pending_transition") is not True:
            return None
        serial = owner["certificate_serial"]
        if not await self._candidate_static_available(
            _get_db(), address, serial, require_owned=True
        ):
            return None
        binding = await self.get_binding(serial, identifier_type="cert", strict=True)
        if (
            binding is None
            or binding.certificate_serial != serial
            or owner.get("device_uuid") not in (None, binding.device_uuid)
            or binding.zone != "admin"
            or not binding.username
            or not binding.user_uuid
        ):
            return None
        remaining = self._touch_remaining_seconds(binding, datetime.now(UTC), False)
        if remaining is not None and remaining <= 0:
            return None
        await self._confirm_handover_binding(binding)
        await self._confirm_retiring_primary(binding)
        confirmed, _ = await self._confirmed_address_owner(
            _get_db(), f"{self.PREFIX_IP_TO_CERT}:{binding.ip_address}"
        )
        return binding if confirmed else None

    @_serialize_binding_mutation
    async def consume_pending_binding(
        self, address: str, expected: CertificateIPBinding
    ) -> dict[str, str | None] | None:
        validated = validate_ip_address(address, allow_private=True)
        if not validated:
            raise ValidationError("Invalid pending binding address")
        address = validated
        current = await self.get_pending_binding(address)
        if current is None or current.model_dump() != expected.model_dump():
            return None
        identifier = current.device_uuid or current.certificate_serial
        kind = "uuid" if current.device_uuid else "cert"
        if (
            await self._update_ip_locked(
                identifier, address, kind, expected_binding=current
            )
            is not True
        ):
            return None
        moved = await self.get_binding(identifier, kind, strict=True)
        intended = expected.model_copy(update={"ip_address": address})
        excluded = {"updated_at", "last_activity"}
        if moved is None or moved.model_dump(exclude=excluded) != intended.model_dump(
            exclude=excluded
        ):
            return None
        await self._confirm_retiring_primary(moved)
        owner = {
            "device_uuid": moved.device_uuid,
            "certificate_serial": moved.certificate_serial,
        }
        if (
            await _get_db().confirm_durable_value(
                f"{self.PREFIX_IP_TO_CERT}:{address}", owner
            )
            is not True
        ):
            return None
        remaining = self._touch_remaining_seconds(moved, datetime.now(UTC), False)
        return owner if remaining is None or remaining > 0 else None

    async def get_identifiers_for_ip(self, ip_address: str) -> dict[str, str | None]:
        db = _get_db()
        reverse_key = f"{self.PREFIX_IP_TO_CERT}:{ip_address}"
        data = await db.get(reverse_key)

        if not isinstance(data, dict) or not data or "pending_transition" in data:
            return {"device_uuid": None, "certificate_serial": None}

        return {
            "device_uuid": data.get("device_uuid"),
            "certificate_serial": data.get("certificate_serial"),
        }

    async def _get_device_uuid_for_cert(self, certificate_serial: str) -> str | None:
        db = _get_db()
        cert_to_uuid_key = f"{self.PREFIX_CERT_TO_UUID}:{certificate_serial}"
        data = await db.get(cert_to_uuid_key)

        if data:
            return data.get("device_uuid")
        return None

    async def resolve_device_uuid_for_cert(
        self, certificate_serial: str, *, exclude: set[str] | None = None
    ) -> str | None:
        skip = {str(v) for v in (exclude or set()) if v}
        skip.add(str(certificate_serial))

        def _ok(value: object) -> str | None:
            text = str(value or "").strip()
            return text if text and text not in skip else None

        try:
            found = _ok(await self._get_device_uuid_for_cert(certificate_serial))
            if found:
                return found
            binding = await self._get_binding_by_cert(certificate_serial)
            found = _ok(binding.device_uuid if binding else None)
            if found:
                return found

            from api.core.db_utils.constants import mac_from_cert_binding_key

            db = _get_db()
            newest: tuple[str, str] | None = None
            for key in await db.keys("mac_cert_binding:*", user_context=None) or []:
                if not mac_from_cert_binding_key(key):
                    continue
                row = await db.get(key)
                if not isinstance(row, dict):
                    continue
                if str(row.get("certificate_serial")) != str(certificate_serial):
                    continue
                candidate = _ok(row.get("device_uuid"))
                created = str(row.get("created_at") or "")
                if candidate and (newest is None or created > newest[1]):
                    newest = (candidate, created)
            return newest[0] if newest else None
        except Exception as exc:  # noqa: BLE001
            get_module_logger(__name__).debug(
                f"CERT-BIND: device UUID lookup for cert:{str(certificate_serial)[:16]}... "
                f"failed: {exc}"
            )
            return None

    async def get_device_uuid_for_cert(self, certificate_serial: str) -> str | None:
        return await self._get_device_uuid_for_cert(certificate_serial)

    async def get_device_uuids_for_certs(
        self, certificate_serials: list[str], *, require_complete: bool
    ) -> dict[str, str]:
        if not certificate_serials:
            return {}
        database = _get_db()
        read = database.mget_confirmed_records if require_complete else database.mget
        serials = list(dict.fromkeys(certificate_serials))
        devices: dict[str, str] = {}
        for offset in range(0, len(serials), 100):
            batch = serials[offset : offset + 100]
            rows = await read(
                [f"{self.PREFIX_CERT_TO_UUID}:{serial}" for serial in batch]
            )
            for serial, row in zip(batch, rows, strict=require_complete):
                if row is None:
                    continue
                if not isinstance(row, dict):
                    if require_complete:
                        raise ValueError("Certificate device mapping is invalid")
                    continue
                device_uuid = row.get("device_uuid")
                if isinstance(device_uuid, str) and device_uuid:
                    devices[serial] = device_uuid
                elif require_complete:
                    raise ValueError("Certificate device mapping has no device UUID")
        return devices

    @_serialize_binding_mutation
    async def _create_uuid_cert_mapping(
        self,
        device_uuid: str,
        certificate_serial: str,
        expire_seconds: int | None = None,
    ) -> None:
        db = _get_db()
        cert_to_uuid_key = f"{self.PREFIX_CERT_TO_UUID}:{certificate_serial}"
        if (
            await db.set_durable(
                cert_to_uuid_key, {"device_uuid": device_uuid}, expire=expire_seconds
            )
            is not True
        ):
            raise NetworkError("Certificate UUID mapping publication unconfirmed")

        uuid_to_cert_key = f"{self.PREFIX_UUID_TO_CERT}:{device_uuid}"
        if (
            await db.set_durable(
                uuid_to_cert_key,
                {"certificate_serial": certificate_serial},
                expire=expire_seconds,
            )
            is not True
        ):
            raise NetworkError("UUID certificate mapping publication unconfirmed")

    async def get_certificate_for_ip(self, ip_address: str) -> str | None:
        db = _get_db()
        reverse_key = f"{self.PREFIX_IP_TO_CERT}:{ip_address}"
        data = await db.get(reverse_key)

        if not data:
            get_module_logger(__name__).debug(
                f"FLOW[BINDING]: No binding found for IP:{ip_address}"
            )
            return None

        cert_serial = data.get("certificate_serial")
        get_module_logger(__name__).debug(
            f"FLOW[BINDING]: Found binding for IP:{ip_address} -> cert:{cert_serial[:16] if cert_serial else 'None'}..."
        )
        return cert_serial

    @_serialize_binding_mutation
    async def mark_2fa_verified(
        self,
        identifier: str,
        method: str = "pin",
        identifier_type: str = "auto",
        *,
        expected_username: str | None = None,
        expected_user_uuid: str | None = None,
    ) -> bool:
        binding = (
            await self.get_owned_binding(
                identifier,
                identifier_type=identifier_type,
                username=expected_username,
                user_uuid=expected_user_uuid,
            )
            if expected_username is not None
            else await self.get_binding(identifier, identifier_type)
        )
        if not binding:
            get_module_logger(__name__).warning(
                f"CERT-BIND: Cannot mark 2FA - no binding for identifier:{identifier[:16]}..."
            )
            return False

        binding.two_fa_verified = True
        binding.two_fa_method = method
        binding.two_fa_verified_at = datetime.now(UTC)
        binding.updated_at = datetime.now(UTC)

        if not await self._persist_second_factor(binding):
            return False

        get_module_logger(__name__).info(
            f"FLOW[BINDING]: 2FA verified for device:{binding.device_uuid[:8] if binding.device_uuid else 'none'}... "
            f"cert:{binding.certificate_serial[:16]}... method:{method} IP:{binding.ip_address}"
        )
        return True

    @_serialize_binding_mutation
    async def reset_2fa_verified(
        self, identifier: str, identifier_type: str = "auto"
    ) -> bool:
        binding = await self.get_binding(identifier, identifier_type)
        if not binding:
            get_module_logger(__name__).warning(
                f"CERT-BIND: Cannot reset 2FA - no binding for identifier:{identifier[:16]}..."
            )
            return False

        binding.two_fa_verified = False
        binding.two_fa_verified_at = None
        binding.updated_at = datetime.now(UTC)

        if not await self._persist_second_factor(binding):
            return False

        get_module_logger(__name__).info(
            f"FLOW[BINDING]: 2FA reset for device:{binding.device_uuid[:8] if binding.device_uuid else 'none'}... "
            f"cert:{binding.certificate_serial[:16]}... IP:{binding.ip_address}"
        )
        return True

    async def _persist_second_factor(self, binding: CertificateIPBinding) -> bool:
        remaining_seconds = None
        if binding.expires_at is not None:
            if binding.expires_at.utcoffset() is None:
                return False
            remaining_seconds = int(
                (binding.expires_at - datetime.now(UTC)).total_seconds()
            )
            if remaining_seconds <= 0:
                return False
        key = (
            f"{self.PREFIX_DEVICE_TO_IP}:{binding.device_uuid}"
            if binding.device_uuid
            else f"{self.PREFIX_CERT_TO_IP}:{binding.certificate_serial}"
        )
        if (
            await _get_db().set_durable(
                key, binding.model_dump(mode="json"), expire=remaining_seconds
            )
            is not True
        ):
            get_module_logger(__name__).warning(
                "CERT-BIND: Could not confirm second-factor state persistence"
            )
            return False
        return True

    SLIDING_TTL_EXTENSION_HOURS = 1
    MAX_SLIDING_TTL_HOURS = 24
    TTL_WARNING_MINUTES = 30

    @_serialize_binding_mutation
    async def touch(
        self, identifier: str, extend_ttl: bool = True, identifier_type: str = "auto"
    ) -> bool:
        binding = await self.get_binding(identifier, identifier_type)
        if binding is None:
            return False
        now = datetime.now(UTC)
        remaining_seconds = self._touch_remaining_seconds(binding, now, extend_ttl)
        if remaining_seconds is not None and remaining_seconds <= 0:
            return False
        binding.last_activity = now
        binding.updated_at = now
        if remaining_seconds is not None:
            await self._warn_binding_expiry(binding, remaining_seconds, now)
        return await self._persist_binding_touch(binding, remaining_seconds)

    def _touch_remaining_seconds(
        self, binding: CertificateIPBinding, now: datetime, extend_ttl: bool
    ) -> int | None:
        expires = binding.expires_at
        if expires is None:
            return None
        if expires.utcoffset() is None:
            return 0
        remaining = int((expires - now).total_seconds())
        if remaining <= 0:
            return 0
        if extend_ttl:
            if binding.created_at.utcoffset() is None:
                return 0
            try:
                maximum = binding.created_at + timedelta(
                    hours=self.MAX_SLIDING_TTL_HOURS
                )
            except OverflowError:
                return 0
            if expires < maximum:
                proposed = now + timedelta(
                    hours=self.SLIDING_TTL_EXTENSION_HOURS + self.DEFAULT_TTL_HOURS
                )
                binding.expires_at = max(expires, min(proposed, maximum))
                remaining = int((binding.expires_at - now).total_seconds())
        return remaining

    async def _warn_binding_expiry(
        self, binding: CertificateIPBinding, remaining: int, now: datetime
    ) -> None:
        if binding.expires_at is None or remaining > self.TTL_WARNING_MINUTES * 60:
            return
        minutes = int(remaining / 60)
        get_module_logger(__name__).warning(
            "CERT-BIND: Session expiring soon! device:%s... remaining:%s minutes",
            binding.device_uuid[:8] if binding.device_uuid else "none",
            minutes,
        )
        await _get_db().set(
            f"cert_expiry_warning:{binding.device_uuid or binding.certificate_serial}",
            {
                "device_uuid": binding.device_uuid,
                "certificate_serial": binding.certificate_serial,
                "expires_at": binding.expires_at.isoformat(),
                "minutes_remaining": minutes,
                "warned_at": now.isoformat(),
            },
            expire=self.TTL_WARNING_MINUTES * 60,
        )

    async def _persist_binding_touch(
        self, binding: CertificateIPBinding, remaining_seconds: int | None
    ) -> bool:
        throttle_key = f"touch:{binding.device_uuid or binding.certificate_serial}"
        durable = _touch_persist_throttle.should_persist(
            throttle_key, _touch_persist_interval_sec()
        )
        completed = False
        try:
            completed = await self._write_touch_records(
                binding, remaining_seconds, durable
            )
            return completed
        finally:
            if not completed:
                _touch_persist_throttle.reset(throttle_key)

    async def _write_touch_records(
        self,
        binding: CertificateIPBinding,
        remaining_seconds: int | None,
        durable: bool,
    ) -> bool:
        database = _get_db()
        primary = (
            f"{self.PREFIX_DEVICE_TO_IP}:{binding.device_uuid}"
            if binding.device_uuid
            else f"{self.PREFIX_CERT_TO_IP}:{binding.certificate_serial}"
        )
        records = {primary: binding.model_dump(mode="json")}
        if binding.ip_address:
            records[f"{self.PREFIX_IP_TO_CERT}:{binding.ip_address}"] = {
                "device_uuid": binding.device_uuid,
                "certificate_serial": binding.certificate_serial,
            }
        for key, value in records.items():
            acknowledged = (
                await database.set_durable(key, value, expire=remaining_seconds)
                if durable
                else await database.set(
                    key, value, expire=remaining_seconds, durable=False
                )
            )
            if acknowledged is not True:
                return False
        return True

    async def get_all_bindings(
        self, limit: int = 100, cursor: int = 0
    ) -> tuple[list[CertificateIPBinding], int]:
        db = _get_db()
        bindings = []
        pattern = f"{self.PREFIX_CERT_TO_IP}:*"
        processed = 0

        current_cursor = cursor
        while processed < limit:
            new_cursor, keys = await db.scan(
                cursor=current_cursor,
                match=pattern,
                count=min(limit - processed, 100),
            )

            for key in keys:
                data = await db.get(key)
                if data:
                    try:
                        bindings.append(CertificateIPBinding(**data))
                        processed += 1
                    except Exception as _audit_exc:
                        _audit_silent_logger.debug(
                            "Suppressed exception (F3.17 audit best-effort cleanup)",
                            exc_info=_audit_exc,
                        )

            current_cursor = new_cursor
            if current_cursor == 0:
                break

        return bindings, current_cursor

    @staticmethod
    def _confirmed_firewall_rule_id(value: Any) -> str:
        if not isinstance(value, str) or not value.strip():
            raise NetworkError("Firewall rule identifier is unconfirmed")
        return value

    async def _create_firewall_rule(
        self, certificate_serial: str, ip_address: str, zone: str, duration_hours: int
    ) -> str:
        from api.network.firewall import FirewallAction, firewall_manager

        db = _get_db()
        cert_rules_key = f"firewall_cert_rules:{certificate_serial}"
        old_rules = list(dict.fromkeys(await db.get(cert_rules_key) or []))
        started_at = datetime.now(UTC).replace(microsecond=0)

        rule_id = await firewall_manager.add_certificate_rule(
            certificate_serial=certificate_serial,
            current_ip=ip_address,
            zone=zone,
            action=FirewallAction.ACCEPT,
            duration_hours=duration_hours,
        )

        rule_id = self._confirmed_firewall_rule_id(rule_id)

        if old_rules:
            get_module_logger(__name__).info(
                f"CERT-BIND: Cleaning up {len(old_rules)} old firewall rules "
                f"for cert:{certificate_serial[:16]}... (new rules already active)"
            )
            for old_rule_id in old_rules:
                if old_rule_id == rule_id or await self._rule_created_since(
                    old_rule_id, started_at
                ):
                    continue
                try:
                    await firewall_manager.remove_rule_by_id(old_rule_id)
                except Exception as e:
                    get_module_logger(__name__).warning(
                        f"CERT-BIND: Cleanup warning for rule {old_rule_id}: {e} "
                        "(non-fatal, new rules have higher priority)"
                    )
            await firewall_manager.compact_certificate_rule_index(certificate_serial)

        return rule_id

    @staticmethod
    async def _rule_created_since(rule_id: str, since: datetime) -> bool:
        try:
            data = await _get_db().get(f"firewall_rule:{rule_id}")
            created = data.get("created_at") if isinstance(data, dict) else None
            if not created:
                return False
            when = (
                created
                if isinstance(created, datetime)
                else datetime.fromisoformat(str(created).replace("Z", "+00:00"))
            )
            if when.tzinfo is None:
                when = when.replace(tzinfo=UTC)
            return when >= since
        except (ValueError, TypeError, AttributeError):
            return False

    async def _update_firewall_rule(
        self, rule_id: str, old_ip: str, new_ip: str
    ) -> bool:
        from api.network.firewall import firewall_manager

        return await firewall_manager.update_ip_rule(
            rule_id=rule_id, old_ip=old_ip, new_ip=new_ip
        )

    async def _remove_firewall_rule(self, rule_id: str) -> bool:
        from api.network.firewall import firewall_manager

        return await firewall_manager.remove_rule_by_id(rule_id)

    async def _add_to_history(self, certificate_serial: str, ip_address: str) -> None:
        db = _get_db()
        history_key = f"{self.PREFIX_HISTORY}:{certificate_serial}"

        history = await db.get(history_key) or []

        entry = {"ip": ip_address, "timestamp": datetime.now(UTC).isoformat()}

        history.append(entry)

        if len(history) > 100:
            history = history[-100:]

        await db.set(history_key, history, expire=30 * 24 * 3600)

    async def verify_jwt_claims(
        self, certificate_serial: str, jwt_cert_serial: str, jwt_2fa_verified: bool
    ) -> bool:
        if certificate_serial != jwt_cert_serial:
            get_module_logger(__name__).warning(
                f"CERT-BIND: JWT cert_serial mismatch: "
                f"jwt={jwt_cert_serial[:16]}... != tls={certificate_serial[:16]}..."
            )
            return False

        binding = await self.get_binding(certificate_serial)
        if not binding:
            get_module_logger(__name__).warning(
                f"CERT-BIND: No binding found for cert:{certificate_serial[:16]}..."
            )
            return False

        if not jwt_2fa_verified:
            get_module_logger(__name__).warning(
                f"CERT-BIND: JWT 2FA not verified for cert:{certificate_serial[:16]}..."
            )
            return False

        if not binding.two_fa_verified:
            get_module_logger(__name__).warning(
                f"CERT-BIND: Binding 2FA not verified for cert:{certificate_serial[:16]}..."
            )
            return False

        get_module_logger(__name__).debug(
            f"CERT-BIND: JWT claims verified for cert:{certificate_serial[:16]}..."
        )
        return True

    async def _is_flat_mode(self) -> bool:
        try:
            from api.network.services.topology_detector import (
                NetworkTopology,
                TopologyDetector,
            )

            cached = await TopologyDetector.get_cached_topology()
            if cached == NetworkTopology.FLAT_NETWORK:
                return True
            if cached is not None:
                return False
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        try:
            from api.network.services.topology_detector import NetworkTopology
            from api.network.zones import zone_manager

            if (
                zone_manager
                and hasattr(zone_manager, "_topology")
                and zone_manager._topology == NetworkTopology.FLAT_NETWORK
            ):
                return True
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        return False

    @_serialize_binding_mutation
    async def reserve_static_ip_for_certificate(
        self,
        certificate_serial: str,
        mac_address: str | None = None,
        username: str | None = None,
        device_uuid: str | None = None,
        lease_time: int | None = None,
        preferred_ip: str | None = None,
    ) -> str | None:
        try:
            if not self._valid_static_lease(lease_time):
                return None
            start_ip, end_ip = await self._admin_static_ip_range()
            pool_size = int(end_ip) - int(start_ip) + 1
            if pool_size <= 0:
                return None
            allocation = await self._read_static_allocation(certificate_serial)
            reserved_ip = allocation["ip_address"] if allocation is not None else None
            if allocation is not None:
                if (
                    await self._claim_static_allocation(certificate_serial, allocation)
                    is not True
                ):
                    return None
                lease_time = allocation.get("lease_time")
            else:
                reserved_ip = await self._choose_admin_static_ip(
                    certificate_serial, preferred_ip, start_ip, end_ip
                )
                if not reserved_ip:
                    return None
                reserved_ip = await self._reserve_static_metadata(
                    certificate_serial,
                    reserved_ip,
                    mac_address,
                    username,
                    lease_time,
                    start_ip,
                    end_ip,
                    allow_binding_relocation=preferred_ip is None,
                )
                if not reserved_ip:
                    return None
            return await self._finish_static_ip_reservation(
                certificate_serial,
                reserved_ip,
                mac_address,
                username,
                device_uuid,
                lease_time,
                pool_size,
            )
        except Exception as exc:
            get_module_logger(__name__).error(
                "CERT-BIND: Failed to reserve static IP: %s", type(exc).__name__
            )
            return None

    async def _admin_static_ip_range(
        self,
    ) -> tuple[ipaddress.IPv4Address, ipaddress.IPv4Address]:
        start_ip = None
        end_ip = None
        try:
            from api.network.zones import zone_manager

            admin_zone = await zone_manager.get_zone_info("admin")
            if admin_zone:
                range_start = admin_zone.dhcp_range_start
                range_end = admin_zone.dhcp_range_end
                if range_start and range_end:
                    start_ip = ipaddress.IPv4Address(range_start)
                    end_ip = ipaddress.IPv4Address(range_end)
                    get_module_logger(__name__).info(
                        f"CERT-BIND: Using zone-based admin IP range: {range_start}-{range_end}"
                    )
        except Exception as zone_err:
            get_module_logger(__name__).warning(
                f"CERT-BIND: Zone manager unavailable, falling back to config: {zone_err}"
            )

        if start_ip is None or end_ip is None:
            config = get_config()
            is_flat = await self._is_flat_mode()
            if is_flat:
                start_ip = ipaddress.IPv4Address(config.network.FLAT_ADMIN_IP_START)
                end_ip = ipaddress.IPv4Address(config.network.FLAT_ADMIN_IP_END)
                get_module_logger(__name__).info(
                    f"CERT-BIND: Using FLAT MODE fallback admin IP range: "
                    f"{config.network.FLAT_ADMIN_IP_START}-"
                    f"{config.network.FLAT_ADMIN_IP_END}"
                )
            else:
                start_ip = ipaddress.IPv4Address(config.network.ADMIN_STATIC_IP_START)
                end_ip = ipaddress.IPv4Address(config.network.ADMIN_STATIC_IP_END)
                get_module_logger(__name__).info(
                    f"CERT-BIND: Using VLAN fallback admin IP range: "
                    f"{config.network.ADMIN_STATIC_IP_START}-"
                    f"{config.network.ADMIN_STATIC_IP_END}"
                )
        return start_ip, end_ip

    async def _choose_admin_static_ip(
        self,
        certificate_serial: str,
        preferred_ip: str | None,
        start_ip: ipaddress.IPv4Address,
        end_ip: ipaddress.IPv4Address,
    ) -> str | None:
        import hashlib

        db = _get_db()
        ip_range_size = int(end_ip) - int(start_ip) + 1
        if preferred_ip:
            reserved_ip = str(ipaddress.IPv4Address(preferred_ip))
            get_module_logger(__name__).info(
                f"CERT-BIND: Using preferred IP {preferred_ip} "
                f"(phase-1 two-phase migration)"
            )
        else:
            nonce_val = await db.get(
                f"{self.PREFIX_DECLINE_NONCE}:{certificate_serial}"
            )
            hash_input = certificate_serial
            if nonce_val is not None:
                hash_input = f"{certificate_serial}|{nonce_val}"
            cert_hash = hashlib.sha256(hash_input.encode()).digest()
            hash_int = int.from_bytes(cert_hash[:4], "big")
            ip_index = hash_int % ip_range_size

            reserved_ip = str(ipaddress.IPv4Address(int(start_ip) + ip_index))

        if not preferred_ip:
            conflict = await self._check_ip_conflict(reserved_ip)
            if conflict:
                get_module_logger(__name__).warning(
                    f"CERT-BIND: IP conflict detected for {reserved_ip} "
                    f"via ARP probe, finding alternative"
                )
                reserved_ip = await self._find_available_static_ip(
                    start_ip, end_ip, certificate_serial
                )
                if not reserved_ip:
                    get_module_logger(__name__).error(
                        "CERT-BIND: No available static IPs after conflict detection"
                    )
                    return None
        return reserved_ip

    @staticmethod
    def _valid_static_lease(value: Any) -> bool:
        return value is None or (type(value) is int and value > 0)

    async def _read_static_allocation(
        self, certificate_serial: str
    ) -> dict[str, Any] | None:
        key = f"{self.PREFIX_ADMIN_STATIC_IP}:{certificate_serial}"
        data = await self._read_binding_data(key, strict=True)
        if data is None:
            return None
        self._reserved_ip_address(data, certificate_serial)
        if not self._valid_static_lease(data.get("lease_time")):
            raise NetworkError("Static reservation lease is invalid")
        return data

    async def _claim_static_allocation(
        self, certificate_serial: str, data: dict[str, Any]
    ) -> bool:
        db = _get_db()
        address = self._reserved_ip_address(data, certificate_serial)
        cert_key = f"{self.PREFIX_ADMIN_STATIC_IP}:{certificate_serial}"
        ip_key = f"{self.PREFIX_STATIC_IP_CERT}:{address}"
        owner = {"certificate_serial": certificate_serial}
        if not await self._candidate_address_available(
            db,
            address,
            certificate_serial,
            "admin",
            allow_existing_vlan=True,
            claiming_static=True,
        ):
            return False
        if await db.claim_durable(ip_key, owner) is not True:
            return False
        if await db.claim_durable(cert_key, data) is not True:
            return False
        if await db.confirm_durable_value(cert_key, data) is not True:
            return False
        if await db.confirm_durable_value(ip_key, owner) is not True:
            return False
        try:
            await db.sadd(self.INDEX_ADMIN_STATIC_IPS, certificate_serial)
        except Exception as exc:
            get_module_logger(__name__).debug(
                "Static IP index update failed: %s", type(exc).__name__
            )
        return True

    async def _known_static_ip_collision(
        self, address: str, certificate_serial: str, *, include_binding: bool = True
    ) -> bool:
        database = _get_db()
        prefixes = [self.PREFIX_STATIC_IP_CERT, "vlan_reserved_ip:ip"]
        if include_binding:
            prefixes.append(self.PREFIX_IP_TO_CERT)
        for prefix in prefixes:
            confirmed, owner = await self._confirmed_address_owner(
                database, f"{prefix}:{address}"
            )
            if (
                confirmed
                and owner is not None
                and isinstance(owner.get("certificate_serial"), str)
                and owner["certificate_serial"] != certificate_serial
            ):
                return True
        return False

    async def _reserve_static_metadata(
        self,
        certificate_serial: str,
        reserved_ip: str,
        mac_address: str | None,
        username: str | None,
        lease_time: int | None,
        start_ip: ipaddress.IPv4Address,
        end_ip: ipaddress.IPv4Address,
        *,
        allow_binding_relocation: bool = True,
    ) -> str | None:
        data: dict[str, Any] = {
            "certificate_serial": certificate_serial,
            "ip_address": reserved_ip,
            "mac_address": mac_address,
            "username": username,
            "reserved_at": datetime.now(UTC).isoformat(),
        }
        if lease_time:
            data["lease_time"] = lease_time
        if await self._claim_static_allocation(certificate_serial, data) is True:
            return reserved_ip
        if not await self._known_static_ip_collision(
            reserved_ip, certificate_serial, include_binding=allow_binding_relocation
        ):
            return None
        alternative = await self._find_available_static_ip(
            start_ip, end_ip, certificate_serial
        )
        if alternative is None:
            return None
        data["ip_address"] = alternative
        if await self._claim_static_allocation(certificate_serial, data) is not True:
            return None
        return alternative

    async def _publish_static_transition(
        self, certificate_serial: str, reserved_ip: str, device_uuid: str | None
    ) -> bool:
        db = _get_db()
        key = f"{self.PREFIX_IP_TO_CERT}:{reserved_ip}"
        current = await db.get(key)
        if current is not None:
            if (
                not isinstance(current, dict)
                or current.get("certificate_serial") != certificate_serial
            ):
                return False
            if device_uuid is not None and current.get("device_uuid") not in (
                None,
                device_uuid,
            ):
                return False
            if not current.get("pending_transition"):
                return await db.confirm_durable_value(key, current) is True
            value = current
        else:
            value = {
                "certificate_serial": certificate_serial,
                "device_uuid": device_uuid,
                "pending_transition": True,
            }
        if await db.set_durable(key, value, expire=1800) is not True:
            return False
        return await db.confirm_durable_value(key, value) is True

    async def _finish_static_ip_reservation(
        self,
        certificate_serial: str,
        reserved_ip: str,
        mac_address: str | None,
        username: str | None,
        device_uuid: str | None,
        lease_time: int | None,
        pool_size: int,
    ) -> str | None:
        if (
            mac_address
            and await self._create_dhcp_static_reservation(
                mac_address, reserved_ip, username, lease_time=lease_time
            )
            is not True
        ):
            return None
        if (
            await self._publish_static_transition(
                certificate_serial, reserved_ip, device_uuid
            )
            is not True
        ):
            return None
        get_module_logger(__name__).info(
            "CERT-BIND: Reserved static IP %s for cert:%s...",
            reserved_ip,
            certificate_serial[:16],
        )
        try:
            from ...infrastructure.system.lbu_debounce import (
                schedule_lbu_commit_debounced,
            )

            schedule_lbu_commit_debounced("cert binding")
        except Exception as exc:
            get_module_logger(__name__).debug(
                "lbu debounce scheduling failed: %s", type(exc).__name__
            )
        await self._report_static_ip_pool_usage(pool_size)
        return reserved_ip

    async def _report_static_ip_pool_usage(self, ip_range_size: int) -> None:
        db = _get_db()
        try:
            reserved_count = 0
            try:
                members = await db.smembers(self.INDEX_ADMIN_STATIC_IPS)
                if members:
                    reserved_count = len(members)
            except Exception:
                members = None
            if not reserved_count:
                reserved_keys = await db.keys(f"{self.PREFIX_ADMIN_STATIC_IP}:*")
                reserved_count = len(reserved_keys)
            utilization_pct = (reserved_count / ip_range_size) * 100
            if utilization_pct >= 90:
                get_module_logger(__name__).error(
                    f"CERT-BIND: Admin IP pool CRITICAL: {reserved_count}/{ip_range_size} "
                    f"IPs reserved ({utilization_pct:.0f}%)"
                )
            elif utilization_pct >= 75:
                get_module_logger(__name__).warning(
                    f"CERT-BIND: Admin IP pool running low: {reserved_count}/{ip_range_size} "
                    f"IPs reserved ({utilization_pct:.0f}%)"
                )
        except Exception as pool_err:
            get_module_logger(__name__).debug(
                f"CERT-BIND: Pool utilization check failed: {pool_err}"
            )

    async def get_reserved_static_ip(
        self, certificate_serial: str, *, strict: bool = False
    ) -> str | None:
        key = f"{self.PREFIX_ADMIN_STATIC_IP}:{certificate_serial}"
        data = await self._read_binding_data(key, strict=strict)
        if not strict:
            return data.get("ip_address") if data else None
        if data is None:
            return None
        address = self._reserved_ip_address(data, certificate_serial)
        if await _get_db().confirm_durable_value(key, data) is not True:
            raise NetworkError("Static reservation value was not confirmed")
        return address

    @staticmethod
    def _reserved_ip_address(data: Any, certificate_serial: str) -> str:
        if not isinstance(data, dict) or not isinstance(data.get("ip_address"), str):
            raise NetworkError("Static reservation record is invalid")
        address = data["ip_address"]
        try:
            ipaddress.ip_address(address)
        except ValueError:
            raise NetworkError("Static reservation IP is invalid") from None
        if data.get("certificate_serial", certificate_serial) != certificate_serial:
            raise NetworkError("Static reservation certificate does not match its key")
        return address

    @staticmethod
    async def _confirmed_address_owner(
        database: Any, key: str
    ) -> tuple[bool, dict[str, Any] | None]:
        row = await database.get(key)
        if await database.confirm_durable_value(key, row) is not True:
            return False, None
        if row is None:
            return True, None
        return (True, dict(row)) if isinstance(row, dict) else (False, None)

    @classmethod
    async def _candidate_address_available(
        cls,
        database: Any,
        address: str,
        serial: str,
        zone: str,
        *,
        allow_existing_vlan: bool = False,
        claiming_static: bool = False,
    ) -> bool:
        confirmed, owner = await cls._confirmed_address_owner(
            database, f"vlan_reserved_ip:ip:{address}"
        )
        if not confirmed:
            return False
        if owner is not None and (
            not allow_existing_vlan
            or owner.get("certificate_serial") != serial
            or owner.get("zone") != zone
        ):
            return False
        if not await cls._candidate_binding_available(
            database, address, serial, claiming_static=claiming_static
        ):
            return False
        return claiming_static or await cls._candidate_static_available(
            database, address, serial
        )

    @classmethod
    async def _candidate_static_available(
        cls,
        database: Any,
        address: str,
        serial: str,
        *,
        require_owned: bool = False,
    ) -> bool:
        confirmed, owner = await cls._confirmed_address_owner(
            database, f"{cls.PREFIX_STATIC_IP_CERT}:{address}"
        )
        if not confirmed:
            return False
        if owner is None:
            return not require_owned
        if owner.get("certificate_serial") != serial:
            return False
        key = f"{cls.PREFIX_ADMIN_STATIC_IP}:{serial}"
        row = await database.get(key)
        if await database.confirm_durable_value(key, row) is not True:
            return False
        try:
            return ipaddress.ip_address(
                cls._reserved_ip_address(row, serial)
            ) == ipaddress.ip_address(address)
        except (NetworkError, ValueError):
            return False

    @classmethod
    async def _candidate_binding_available(
        cls,
        database: Any,
        address: str,
        serial: str,
        *,
        claiming_static: bool = False,
    ) -> bool:
        confirmed, owner = await cls._confirmed_address_owner(
            database, f"{cls.PREFIX_IP_TO_CERT}:{address}"
        )
        if not confirmed:
            return False
        if owner is None:
            return True
        if owner.get("certificate_serial") != serial:
            return False
        if claiming_static:
            return True
        if owner.get("pending_transition") is True:
            return await cls._candidate_static_available(
                database, address, serial, require_owned=True
            )
        device_uuid = owner.get("device_uuid")
        if device_uuid is not None and (
            not isinstance(device_uuid, str) or not device_uuid
        ):
            return False
        cert_key = f"{cls.PREFIX_CERT_TO_IP}:{serial}"
        primary_key = (
            f"{cls.PREFIX_DEVICE_TO_IP}:{device_uuid}" if device_uuid else cert_key
        )
        if device_uuid:
            confirmed, redirect = await cls._confirmed_address_owner(database, cert_key)
            if (
                not confirmed
                or redirect is None
                or redirect.get("device_uuid") != device_uuid
                or redirect.get("certificate_serial") not in (None, serial)
            ):
                return False
        rows = await database.read_durable_records(primary_key)
        if not isinstance(rows, tuple) or len(rows) != 2:
            return False
        return cls._candidate_primary_records_match(rows, address, serial, device_uuid)

    @staticmethod
    def _candidate_primary_records_match(
        rows: tuple[dict[str, Any], dict[str, Any]],
        address: str,
        serial: str,
        device_uuid: str | None,
    ) -> bool:
        try:
            bindings = [CertificateIPBinding.model_validate(row) for row in rows]
        except ValueError:
            return False
        now = datetime.now(UTC)
        for binding in bindings:
            if (
                binding.certificate_serial != serial
                or binding.device_uuid != device_uuid
                or binding.zone != bindings[0].zone
                or binding.ip_address != address
                or binding.username != bindings[0].username
                or (
                    binding.expires_at is not None
                    and (binding.expires_at.tzinfo is None or binding.expires_at <= now)
                )
            ):
                return False
        return True

    async def _find_available_static_ip(
        self,
        start_ip: "ipaddress.IPv4Address",
        end_ip: "ipaddress.IPv4Address",
        certificate_serial: str,
    ) -> str | None:
        import ipaddress

        db = _get_db()
        current = int(start_ip)
        end = int(end_ip)

        while current <= end:
            ip_str = str(ipaddress.IPv4Address(current))

            if await self._candidate_address_available(
                db, ip_str, certificate_serial, "admin", allow_existing_vlan=True
            ):
                return ip_str

            current += 1

        return None

    async def _check_ip_conflict(self, ip_address: str) -> bool:
        try:
            from ...infrastructure.system.command_executor import CommandExecutor

            result = await CommandExecutor.execute_validated_command(
                cmd=["arping", "-D", "-c", "3", "-w", "2", "-I", "br-lan", ip_address],
                command_type="network",
                ignore_errors=True,
                timeout_seconds=5,
            )

            if result.return_code == 1:
                get_module_logger(__name__).warning(
                    f"ARP-CONFLICT: IP {ip_address} is already in use on the network"
                )
                return True

            return False

        except Exception as e:
            get_module_logger(__name__).debug(
                f"ARP conflict check failed for {ip_address}: {e} (assuming no conflict)"
            )
            return False

    async def get_pool_utilization(
        self,
        start_ip: Optional["ipaddress.IPv4Address"] = None,
        end_ip: Optional["ipaddress.IPv4Address"] = None,
        *,
        strict: bool = False,
    ) -> dict:
        import ipaddress

        db = _get_db()
        try:
            if start_ip is None or end_ip is None:
                start_ip, end_ip = await self._get_admin_ip_range()
                if start_ip is None or end_ip is None:
                    return {
                        "pool_size": 0,
                        "used": 0,
                        "available": 0,
                        "utilization_percent": 0.0,
                        "warning": False,
                        "critical": False,
                        "error": "Could not determine admin IP range",
                    }

            start_int = int(start_ip)
            pool_size = int(end_ip) - start_int + 1
            if pool_size < 1:
                raise ValueError("Invalid admin IP range")
            used = 0
            read = db.mget_confirmed_records if strict else db.mget
            for offset in range(0, pool_size, REDIS_SCAN_BATCH_SIZE):
                last = min(offset + REDIS_SCAN_BATCH_SIZE, pool_size)
                keys = [
                    f"{self.PREFIX_STATIC_IP_CERT}:{ipaddress.IPv4Address(start_int + index)}"
                    for index in range(offset, last)
                ]
                records = await read(keys)
                if len(records) != len(keys):
                    raise ValueError("Incomplete static IP reservation read")
                if strict:
                    used += sum(record is not None for record in records)
                else:
                    used += sum(bool(record) for record in records)

            available = pool_size - used
            utilization = used / pool_size * 100

            result = {
                "pool_size": pool_size,
                "used": used,
                "available": available,
                "utilization_percent": round(utilization, 1),
                "range_start": str(start_ip),
                "range_end": str(end_ip),
                "warning": utilization >= 80.0,
                "critical": utilization >= 95.0,
            }

            if utilization >= 80.0:
                get_module_logger(__name__).warning(
                    f"POOL-ALERT: Admin IP pool at {utilization:.1f}% "
                    f"({used}/{pool_size} used, {available} available)"
                )

            return result

        except Exception as e:
            get_module_logger(__name__).error(f"Failed to check pool utilization: {e}")
            return {
                "pool_size": 0,
                "used": 0,
                "available": 0,
                "utilization_percent": 0.0,
                "warning": False,
                "critical": False,
                "error": str(e),
            }

    async def _get_admin_ip_range(self):
        import ipaddress

        try:
            from ...network.zones.manager import zone_manager

            if zone_manager and zone_manager.zones:
                admin_zone = zone_manager.zones.get("admin")
                if admin_zone:
                    start_str = (
                        admin_zone.flat_mode_ip_start or admin_zone.dhcp_range_start
                    )
                    end_str = admin_zone.flat_mode_ip_end or admin_zone.dhcp_range_end
                    if start_str and end_str:
                        return ipaddress.IPv4Address(start_str), ipaddress.IPv4Address(
                            end_str
                        )
        except Exception as _audit_exc:
            _audit_silent_logger.debug(
                "Suppressed exception (F3.17 audit best-effort cleanup)",
                exc_info=_audit_exc,
            )

        try:
            from ...core.config import get_config

            config = get_config()
            is_flat = await self._is_flat_mode()
            if is_flat:
                return (
                    ipaddress.IPv4Address(config.network.FLAT_ADMIN_IP_START),
                    ipaddress.IPv4Address(config.network.FLAT_ADMIN_IP_END),
                )
            return (
                ipaddress.IPv4Address(config.network.ADMIN_STATIC_IP_START),
                ipaddress.IPv4Address(config.network.ADMIN_STATIC_IP_END),
            )
        except Exception:
            return None, None

    async def _drop_other_reservations_for_ip(
        self, keep_mac: str, ip_address: str, *, strict: bool = False
    ) -> list[str]:
        removed: list[str] = []
        try:
            db = _get_db()
            pattern = f"{self.PREFIX_DHCP_RESERVATION}:*"
            keys = {
                key.decode() if isinstance(key, bytes) else str(key)
                for key in await db.keys(pattern) or []
            }
            if (
                strict
                and await db.confirm_durable_keyset(pattern, list(keys)) is not True
            ):
                raise NetworkError("DHCP reservation inventory was not confirmed")
            remaining = set(keys)
            for key in sorted(keys):
                if key.split(":", 1)[1].lower() == keep_mac.lower():
                    continue
                if await self._retire_conflicting_dhcp_reservation(
                    key, ip_address, strict
                ):
                    remaining.discard(key)
                    removed.append(key.split(":", 1)[1].lower())
            if (
                strict
                and await db.confirm_durable_keyset(pattern, list(remaining))
                is not True
            ):
                raise NetworkError("DHCP reservation inventory changed")
        except Exception as exc:
            get_module_logger(__name__).warning(
                "DHCP reservation dedupe unconfirmed: %s", type(exc).__name__
            )
            if strict:
                raise NetworkError(
                    "DHCP reservation dedupe was not confirmed"
                ) from None
        return removed

    async def _retire_conflicting_dhcp_reservation(
        self, key: str, address: str, strict: bool
    ) -> bool:
        row = await _get_db().get(key)
        if not isinstance(row, dict) or not isinstance(row.get("ip_address"), str):
            if strict:
                raise NetworkError("DHCP reservation record is invalid")
            return False
        if strict and await _get_db().confirm_durable_value(key, row) is not True:
            raise NetworkError("DHCP reservation value was not confirmed")
        if row["ip_address"] != address:
            return False
        if await _get_db().delete_matching_durable(key, row) is True:
            return True
        if strict:
            raise NetworkError("DHCP reservation retirement was not confirmed")
        return False

    @_serialize_binding_mutation
    async def _create_dhcp_static_reservation(
        self,
        mac_address: str,
        ip_address: str,
        hostname: str | None = None,
        lease_time: int | None = None,
    ) -> bool:
        try:
            from api.infrastructure.validation.validators.unified import (
                validate_mac_address,
            )
            from api.network.zones.services.dhcp_service import DHCPService

            validated_mac = validate_mac_address(mac_address)
            if not validated_mac or not isinstance(ip_address, str):
                return False
            address = str(ipaddress.IPv4Address(ip_address))
            if not self._valid_static_lease(lease_time):
                return False
            safe_hostname = (
                DHCPService.sanitize_dhcp_hostname(hostname) or "admin-device"
            )
            record = {
                "mac_address": validated_mac,
                "ip_address": address,
                "hostname": safe_hostname,
                "created_at": datetime.now(UTC).isoformat(),
            }
            key = f"{self.PREFIX_DHCP_RESERVATION}:{validated_mac}"
            if await _get_db().set_durable(key, record) is not True:
                return False
            await self._drop_other_reservations_for_ip(
                validated_mac, address, strict=True
            )
            if await _get_db().confirm_durable_value(key, record) is not True:
                return False
            reservation_file = "/etc/dnsmasq.d/admin-static.conf"
            legacy_changed = await self._remove_legacy_dhcp_mac(
                validated_mac, reservation_file
            )
            if legacy_changed is None:
                return False
            service = DHCPService()
            if await self._is_flat_mode():
                return await self._publish_flat_dhcp_reservation(
                    service, reservation_file, legacy_changed
                )
            tagged = await self._tagged_dhcp_reservation_matches(
                validated_mac, address, service.DHCP_HOSTS_DIR, lease_time
            )
            if tagged is not None:
                if tagged is False:
                    return False
                operation = (
                    service.restart_dnsmasq
                    if legacy_changed
                    else service.reload_dnsmasq
                )
                return await operation() is True
            lines = await asyncio.to_thread(
                self._read_dhcp_reservation_lines, reservation_file
            )
            lines = (
                lines
                if lines is not None
                else ["# Admin device static IP reservations\n"]
            )
            lines = [
                line
                for line in lines
                if not self._dhcp_line_has_mac(line, validated_mac)
            ]
            entry = f"dhcp-host={validated_mac},{address},{safe_hostname}"
            if lease_time is not None:
                entry += f",{lease_time}s"
            lines.append(entry + "\n")
            if (
                await self._install_dhcp_reservation_lines(lines, reservation_file)
                is not True
            ):
                return False
            return await service.restart_dnsmasq() is True
        except Exception as exc:
            get_module_logger(__name__).error(
                "CERT-BIND: DHCP reservation unconfirmed: %s", type(exc).__name__
            )
            return False

    @staticmethod
    def _read_dhcp_reservation_lines(path: str) -> list[str] | None:
        try:
            with open(path, encoding="utf-8") as stream:
                return stream.readlines()
        except FileNotFoundError:
            return None

    @staticmethod
    def _dhcp_line_has_mac(line: str, mac: str) -> bool:
        line = line.strip()
        if not line.lower().startswith("dhcp-host="):
            return False
        return mac.lower() in {
            field.strip().lower() for field in line.split("=", 1)[1].split(",")
        }

    @staticmethod
    def _validate_legacy_dhcp_lines(lines: list[str]) -> None:
        for line in lines:
            active = line.strip()
            if (
                active
                and not active.startswith("#")
                and not active.startswith("dhcp-host=")
            ):
                raise NetworkError("Unexpected directive in DHCP reservation file")

    async def _remove_legacy_dhcp_mac(self, mac: str, path: str) -> bool | None:
        lines = await asyncio.to_thread(self._read_dhcp_reservation_lines, path)
        if lines is None:
            return False
        self._validate_legacy_dhcp_lines(lines)
        filtered = [line for line in lines if not self._dhcp_line_has_mac(line, mac)]
        if filtered == lines:
            return False
        if await self._install_dhcp_reservation_lines(filtered, path) is not True:
            return None
        return True

    async def _publish_flat_dhcp_reservation(
        self, service: Any, path: str, legacy_changed: bool
    ) -> bool:
        import os

        generated = await service.generate_flat_mode_hosts("admin", raise_on_error=True)
        if type(generated) is not bool:
            return False
        if await asyncio.to_thread(os.path.exists, path):
            if await self._dhcp_reservation_command(["rm", "-f", path]) is not True:
                return False
            legacy_changed = True
        operation = (
            service.restart_dnsmasq if legacy_changed else service.reload_dnsmasq
        )
        return await operation() is True

    async def _tagged_dhcp_reservation_matches(
        self, mac: str, address: str, directory: str, lease_time: int | None = None
    ) -> bool | None:
        lines = await asyncio.to_thread(
            self._read_dhcp_reservation_lines, f"{directory}/admin.conf"
        )
        if lines is None:
            return None
        matches = []
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            ordered = [field.strip().lower() for field in line.split(",")]
            fields = set(ordered)
            if mac.lower() in fields:
                matches.append(
                    "set:zone_admin" in fields
                    and address.lower() in fields
                    and (lease_time is None or ordered[-1] == f"{lease_time}s")
                )
        return matches[0] if len(matches) == 1 else False if matches else None

    async def _dhcp_reservation_command(
        self, command: list[str], *, ignore_errors: bool = True
    ) -> bool:
        from api.infrastructure.system.command_executor import CommandExecutor

        result = await CommandExecutor.execute_validated_command(
            cmd=command,
            command_type="system",
            ignore_errors=ignore_errors,
            timeout_seconds=5,
        )
        return type(result.return_code) is int and result.return_code == 0

    async def _install_dhcp_reservation_lines(
        self, lines: list[str], path: str
    ) -> bool:
        from api.certificates.owned_operation import drain_owned

        self._validate_legacy_dhcp_lines(lines)
        return await drain_owned(
            self._install_dhcp_reservation_lines_owned(lines, path),
            context="DHCP reservation file",
        )

    @staticmethod
    def _write_dhcp_reservation_temp(lines: list[str]) -> str:
        import os
        import tempfile

        temporary = ""
        completed = False
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".conf", delete=False
            ) as stream:
                temporary = stream.name
                stream.writelines(lines)
            completed = True
            return temporary
        finally:
            if temporary and not completed:
                os.unlink(temporary)

    async def _install_dhcp_reservation_lines_owned(
        self, lines: list[str], path: str
    ) -> bool:
        import os

        temporary = await asyncio.to_thread(self._write_dhcp_reservation_temp, lines)
        try:
            if (
                await self._dhcp_reservation_command(
                    ["mkdir", "-p", os.path.dirname(path)]
                )
                is not True
            ):
                return False
            return await self._dhcp_reservation_command(
                ["mv", temporary, path], ignore_errors=False
            )
        finally:
            try:
                await asyncio.to_thread(os.unlink, temporary)
            except FileNotFoundError:
                pass

    async def cleanup_stale_admin_static_conf(self) -> bool:
        try:
            import os

            admin_static = "/etc/dnsmasq.d/admin-static.conf"
            if not os.path.exists(admin_static):
                return False

            from api.network.services.topology_detector import NetworkTopology
            from api.network.zones import zone_manager

            if (
                not zone_manager
                or zone_manager._topology != NetworkTopology.FLAT_NETWORK
            ):
                return False

            with open(admin_static) as f:
                lines = f.readlines()

            mac_entries = [
                line.strip() for line in lines if line.strip().startswith("dhcp-host=")
            ]
            if not mac_entries:
                return False

            from api.infrastructure.system.command_executor import CommandExecutor

            result = await CommandExecutor.execute_validated_command(
                cmd=["rm", "-f", admin_static],
                command_type="system",
                ignore_errors=True,
                timeout_seconds=5,
            )

            if result.return_code == 0:
                get_module_logger(__name__).info(
                    f"CERT-BIND: Removed stale {admin_static} "
                    f"({len(mac_entries)} entries) — flat mode uses hostsdir"
                )
                await CommandExecutor.execute_validated_command(
                    cmd=["killall", "-HUP", "dnsmasq"],
                    command_type="system",
                    ignore_errors=True,
                    timeout_seconds=5,
                )
                return True

            return False
        except Exception as e:
            get_module_logger(__name__).debug(
                f"CERT-BIND: admin-static.conf cleanup skipped: {e}"
            )
            return False

    async def bind_with_static_ip(
        self,
        certificate_serial: str,
        mac_address: str | None = None,
        zone: str = "trusted",
        username: str | None = None,
        user_uuid: str | None = None,
        device_name: str | None = None,
        duration_hours: int = DEFAULT_TTL_HOURS,
        create_firewall_rule: bool = True,
    ) -> CertificateIPBinding | None:
        static_ip = await self.reserve_static_ip_for_certificate(
            certificate_serial=certificate_serial,
            mac_address=mac_address,
            username=username,
        )

        if not static_ip:
            get_module_logger(__name__).error(
                f"CERT-BIND: Failed to reserve static IP for cert:{certificate_serial[:16]}..."
            )
            return None

        return await self.bind(
            certificate_serial=certificate_serial,
            ip_address=static_ip,
            zone=zone,
            username=username,
            user_uuid=user_uuid,
            device_name=device_name,
            duration_hours=duration_hours,
            create_firewall_rule=create_firewall_rule,
        )


cert_ip_binding_manager = CertificateIPBindingManager()


async def is_passkey_cert(cert_serial: str | None) -> bool:
    if not cert_serial:
        return False
    if cert_serial.startswith("webauthn:"):
        return True
    try:
        cert_pin_data = await _get_db().get(f"cert_pin:{cert_serial}")
        return bool(cert_pin_data and cert_pin_data.get("two_fa_method") == "passkey")
    except Exception:
        return False
