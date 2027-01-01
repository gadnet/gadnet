import asyncio
import hashlib
import json
import re
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit
from uuid import uuid4

from pydantic import BaseModel

from api.core.config import _get_system_value, get_config
from api.core.database import db
from api.core.database_keys import DatabaseKeys
from api.infrastructure.logging.logger_factory import get_module_logger

from .family_dns import (
    DEFAULT_POLICY_LEASE_SECONDS,
    MAX_ORDERED_DOMAINS,
    MAX_POLICY_LEASE_SECONDS,
    MIN_POLICY_LEASE_SECONDS,
    RouterRegistrationStatus,
    router_request,
)

if TYPE_CHECKING:
    from api.network.dns_filter.unbound_config_generator import ScopedDomainList

_ScopedInputs = tuple[list["ScopedDomainList"], list, list]

_PREFIX = "family_dns:registration:"
_lock = asyncio.Lock()
_sync_requested: asyncio.Event | None = None
_logger = get_module_logger(__name__)


class Registration(BaseModel):
    external_id: str
    revision: int = 0
    digest: str = ""
    revoking: bool = False
    refresh_at: int = 0


class DeviceIneligible(ValueError):
    pass


def enabled() -> bool:
    return bool(_get_system_value("FAMILY_DNS_ENABLED", False, bool))


def request_sync() -> None:
    if _sync_requested is not None:
        _sync_requested.set()


async def registration(mac: str) -> Registration | None:
    (record,) = await db.mget_confirmed_records([_PREFIX + mac])
    return Registration.model_validate(record) if record is not None else None


async def _save(mac: str, record: Registration) -> None:
    if not await db.set(_PREFIX + mac, record.model_dump()):
        raise OSError("Could not save Family DNS registration")


def _ordered_domains(lists: list[tuple["ScopedDomainList", bool]]) -> dict[str, int]:
    from api.network.dns_filter.parsers import safe_rpz_value

    ordered: dict[str, int] = {}
    for position, (scoped, allows) in enumerate(lists):
        if allows:
            for entry in scoped.whitelist:
                if name := safe_rpz_value(entry):
                    ordered.setdefault(name, position * 2)
        for entry in scoped.blacklist:
            if name := safe_rpz_value(entry):
                ordered.setdefault(name, position * 2 + 1)
        if len(ordered) > MAX_ORDERED_DOMAINS:
            raise ValueError("Family DNS policy has too many domain entries")
    return ordered


async def _domains(
    mac: str, *, load_scoped: Callable[[], Awaitable[_ScopedInputs]] | None = None
) -> dict:
    from api.devices.ownership import device_ownership_manager
    from api.network.dns_filter.category_manager import category_manager
    from api.network.zones.mac_assignment import active_mac_assignments
    from api.network.zones.models import DEFAULT_ZONE_ID, canonical_zone_id

    assignments = await active_mac_assignments(db, mac, require_confirmed=True)
    if not assignments:
        raise DeviceIneligible
    assignment = max(assignments, key=lambda row: str(row.get("assigned_at", "")))
    zone = canonical_zone_id(assignment["zone_id"])
    owner, _ = await device_ownership_manager.get_device_owner(
        mac, require_confirmed=True
    )
    device, block = await db.mget_confirmed_records(
        [DatabaseKeys.device_session_key(mac), DatabaseKeys.DEVICE_BLOCK_PREFIX + mac]
    )
    if zone == DEFAULT_ZONE_ID or not owner or block is not None:
        raise DeviceIneligible
    device_uuid = (device or {}).get("device_uuid") or assignment.get("device_uuid")
    effective = await category_manager.resolve_effective_policy(
        zone_id=zone,
        device_uuid=device_uuid or mac,
        device_alias=mac,
        username=owner,
        require_complete=True,
    )
    policy: dict = {
        "block": sorted(set(effective.blacklist_domains)),
        "allow": sorted(set(effective.whitelist_domains)),
    }
    from api.network.dns_filter.domain_lookup import (
        lists_reaching_device,
        load_scoped_inputs,
    )

    try:
        lists, _, assignments = (
            await load_scoped()
            if load_scoped is not None
            else await load_scoped_inputs(require_complete=True)
        )
    except RuntimeError as error:
        raise ValueError("Family DNS list contents unavailable") from error
    applicable = lists_reaching_device(
        lists, assignments, zone, {mac, device_uuid or mac}, owner, effective.roles
    )
    if applicable:
        policy["ordered"] = await asyncio.to_thread(_ordered_domains, applicable)
        for action in ("block", "allow"):
            if len(policy[action]) > 1000:
                policy[action] = []
    return policy


async def _request(
    record: Registration,
    method: str,
    resource: str,
    status: int,
    payload: dict | None = None,
    *,
    timeout: float = 10,
) -> bytes:
    cfg = get_config().updates
    return await asyncio.to_thread(
        router_request,
        "https://dns.gadnet.pl",
        record.external_id,
        method,
        resource,
        Path(cfg.DEVICE_CERT_PATH),
        Path(cfg.DEVICE_KEY_PATH),
        payload,
        status,
        timeout=timeout,
    )


async def remote_registration_status(
    record: Registration,
) -> RouterRegistrationStatus | None:
    try:
        async with asyncio.timeout(4):
            payload = await _request(record, "GET", "registration", 200, timeout=3)
        return RouterRegistrationStatus.model_validate_json(payload)
    except (OSError, ValueError):
        return None


async def _publish(
    mac: str, record: Registration, domains: dict, *, invite: bool
) -> bytes:
    lease = _get_system_value(
        "FAMILY_DNS_POLICY_MAX_AGE_SECONDS", DEFAULT_POLICY_LEASE_SECONDS, int
    )
    lease = max(MIN_POLICY_LEASE_SECONDS, min(lease, MAX_POLICY_LEASE_SECONDS))
    published = {**domains, "lease_seconds": lease}
    encoded = await asyncio.to_thread(
        json.dumps, published, sort_keys="ordered" in domains
    )
    if max(len(domains["block"]), len(domains["allow"])) > 1000 or (
        "ordered" not in domains and len(encoded) > 65000
    ):
        raise ValueError("Family DNS domain policy exceeds its size limit")
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    now = int(time.time())
    if not invite and record.digest == digest and now < record.refresh_at:
        return b""

    record.revision = max(record.revision + 1, time.time_ns())
    await _save(mac, record)
    payload = {**published, "revision": record.revision}
    reply = await _request(
        record,
        "POST" if invite else "PUT",
        "invite" if invite else "policy",
        201 if invite else 204,
        payload,
        timeout=30 if "ordered" in domains else 10,
    )
    record.digest = digest
    record.refresh_at = now + min(lease // 3, 86400)
    await _save(mac, record)
    return reply


async def issue_invitation(mac: str) -> str:
    async with _lock:
        domains = await _domains(mac)
        record = await registration(mac)
        if record is None:
            record = Registration(external_id=uuid4().hex)
        elif record.revoking:
            raise ValueError("Family DNS revocation is pending")
        reply = await _publish(mac, record, domains, invite=True)
        url = json.loads(reply)["url"]
        parts = urlsplit(url)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.netloc != parts.hostname
            or parts.query
            or parts.fragment
            or not re.fullmatch(r"/join/[A-Za-z0-9_-]{43}", parts.path)
        ):
            raise ValueError("Invalid Family DNS invitation URL")
        return url


async def _revoke(mac: str, record: Registration) -> None:
    record.revoking = True
    await _save(mac, record)
    await _request(record, "DELETE", "registration", 204)
    if not await db.delete(_PREFIX + mac):
        raise OSError("Could not clear Family DNS registration")


async def revoke(mac: str) -> None:
    async with _lock:
        record = await registration(mac)
        if record is not None:
            await _revoke(mac, record)


async def reconcile(*, publish: bool = True) -> None:
    from api.network.dns_filter.domain_lookup import load_scoped_inputs

    snapshot: _ScopedInputs | None = None

    async def scoped_inputs() -> _ScopedInputs:
        nonlocal snapshot
        if snapshot is None:
            snapshot = await load_scoped_inputs(require_complete=True)
        return snapshot

    keys = await db.read_confirmed_keys(_PREFIX + "*", 100)
    for key in keys:
        mac = key.removeprefix(_PREFIX)
        try:
            async with _lock:
                record = await registration(mac)
                if record is None:
                    continue
                if record.revoking or not publish:
                    await _revoke(mac, record)
                    continue
                try:
                    domains = await _domains(mac, load_scoped=scoped_inputs)
                except DeviceIneligible:
                    await _revoke(mac, record)
                    continue
                await _publish(mac, record, domains, invite=False)
        except Exception as exc:
            _logger.warning("Family DNS device sync failed (%s)", type(exc).__name__)


async def sync_loop() -> None:
    global _sync_requested
    requested = asyncio.Event()
    _sync_requested = requested
    try:
        while True:
            requested.clear()
            try:
                await reconcile(publish=enabled())
            except Exception as exc:
                _logger.warning(
                    "Family DNS reconciliation failed (%s)", type(exc).__name__
                )
            try:
                async with asyncio.timeout(60):
                    await requested.wait()
            except TimeoutError:
                pass
    finally:
        _sync_requested = None
