#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import re
from contextlib import asynccontextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger
from ...infrastructure.system.lbu_debounce import schedule_lbu_commit_debounced
from ._storage import scan_and_load
from .local_records_models import (
    LocalDnsRecord,
    _validate_custom_domain,
    local_record_certificate_serial,
)
from .unbound_utils import atomic_write, negative_soa_local_data, reload_unbound

_logger = get_module_logger(__name__)

LOCAL_RECORDS_CONF = "/etc/unbound/conf.d/gadnet-local-records.conf"

_RECORD_KEY = "dns:local_record:{record_id}"
_RECORD_PATTERN = "dns:local_record:*"
_INDEX_KEY_PREFIXES = ("dns:local_record:by_domain:", "dns:local_record:by_ip:")
_BY_DOMAIN_KEY = "dns:local_record:by_domain:{domain}"
_BY_IP_KEY = "dns:local_record:by_ip:{ip}"
_mutation_lock = asyncio.Lock()

_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$"
)


_pending_dns_commit: ContextVar[asyncio.Event | None] = ContextVar(
    "pending_dns_commit", default=None
)


@asynccontextmanager
async def defer_local_dns_commit():
    dirty = asyncio.Event()
    token = _pending_dns_commit.set(dirty)
    try:
        yield
    finally:
        _pending_dns_commit.reset(token)
        if dirty.is_set():
            _schedule_dns_commit()


def _schedule_dns_commit() -> None:
    pending = _pending_dns_commit.get()
    if pending is None:
        schedule_lbu_commit_debounced("local DNS activated")
    else:
        pending.set()


def _indices(record: LocalDnsRecord) -> list[str]:
    keys = [_BY_DOMAIN_KEY.format(domain=record.domain)]
    if record.ip is not None:
        keys.append(_BY_IP_KEY.format(ip=str(record.ip)))
    return keys


class LocalDnsManager:

    async def list_records(self, *, primary_only: bool = False) -> list[LocalDnsRecord]:
        return await scan_and_load(
            _RECORD_PATTERN,
            LocalDnsRecord,
            key_filter=lambda key: not key.startswith(_INDEX_KEY_PREFIXES),
            sort_key=lambda r: r.created_at,
            log_label="local_dns_record",
            primary_only=primary_only,
            require_complete=primary_only,
        )

    async def get_record(self, record_id: str) -> LocalDnsRecord | None:
        data = await db.get(_RECORD_KEY.format(record_id=record_id))
        if not data:
            return None
        try:
            record = LocalDnsRecord(**data)
            if record.record_id != record_id:
                raise ValueError("Local DNS record ID does not match its key")
            return record
        except Exception as e:
            _logger.warning("Skipping corrupted local_dns_record %s: %s", record_id, e)
            return None

    async def get_by_domain(self, domain: str) -> LocalDnsRecord | None:
        normalised = _validate_custom_domain(domain)
        idx = await db.get(_BY_DOMAIN_KEY.format(domain=normalised))
        if not idx:
            return None
        record_id = idx.get("record_id") if isinstance(idx, dict) else None
        if not record_id:
            return None
        record = await self.get_record(record_id)
        if record is not None and record.domain != normalised:
            raise RuntimeError("Local DNS domain index does not match its record")
        return record

    async def get_by_ip(self, ip: IPv4Address) -> LocalDnsRecord | None:
        idx = await db.get(_BY_IP_KEY.format(ip=str(ip)))
        if not idx:
            return None
        record_id = idx.get("record_id") if isinstance(idx, dict) else None
        if not record_id:
            return None
        record = await self.get_record(record_id)
        if record is not None and record.ip != ip:
            raise RuntimeError("Local DNS IP index does not match its record")
        return record

    async def get_by_serial(self, serial: int) -> LocalDnsRecord | None:
        first_error: ValueError | None = None
        for record in await self.list_records():
            try:
                resolved_serial = local_record_certificate_serial(record)
            except ValueError as exc:
                if record.cert_serial == serial:
                    raise
                if first_error is None:
                    first_error = exc
                _logger.warning(
                    "Invalid local certificate identity during lookup (record=%s): %s",
                    record.record_id,
                    type(exc).__name__,
                )
                continue
            if record.cert_serial == serial or resolved_serial == serial:
                return record
        if first_error is not None:
            raise first_error
        return None

    async def add_record(self, record: LocalDnsRecord) -> None:
        async with _mutation_lock:
            await self._check_new_record(record)
            try:
                values = [
                    (
                        _RECORD_KEY.format(record_id=record.record_id),
                        record.model_dump(mode="json"),
                    ),
                    *(
                        (index, {"record_id": record.record_id})
                        for index in _indices(record)
                    ),
                ]
                for key, value in values:
                    if await db.set_durable(key, value) is not True:
                        raise RuntimeError(
                            "Local DNS record/index persistence was not confirmed"
                        )
            except (Exception, asyncio.CancelledError):
                await self._drain_failed_add(record)
                raise

    async def _check_new_record(self, record: LocalDnsRecord) -> None:
        if await db.get(_RECORD_KEY.format(record_id=record.record_id)) is not None:
            raise ValueError("Local record ID already exists")
        if await self.get_by_domain(record.domain) is not None:
            raise ValueError(f"Local domain {record.domain!r} is already in use")
        if record.ip is not None and await self.get_by_ip(record.ip) is not None:
            raise ValueError(
                f"IP {record.ip!s} is already used by another local record"
            )
        await self._check_canonical_conflicts(record)

    async def _check_canonical_conflicts(
        self, record: LocalDnsRecord, *, moving: bool = False
    ) -> None:
        existing_records = await scan_and_load(
            _RECORD_PATTERN,
            LocalDnsRecord,
            key_filter=lambda key: not key.startswith(_INDEX_KEY_PREFIXES),
            require_complete=True,
        )
        keys = [
            _RECORD_KEY.format(record_id=item.record_id) for item in existing_records
        ]
        if (
            await db.confirm_durable_keyset(
                _RECORD_PATTERN, keys, exclude_prefixes=_INDEX_KEY_PREFIXES
            )
            is not True
        ):
            raise RuntimeError("Local DNS record keysets were not confirmed")
        for existing, key in zip(existing_records, keys, strict=True):
            data = await db.get(key)
            if (
                data is None
                or LocalDnsRecord(**data) != existing
                or await db.confirm_durable_value(key, data) is not True
            ):
                raise RuntimeError("Local DNS record copies were not confirmed")
            if moving and existing.record_id == record.record_id:
                continue
            if existing.domain == record.domain:
                raise ValueError(f"Local domain {record.domain!r} is already in use")
            if record.ip is not None and existing.ip == record.ip:
                raise ValueError(
                    f"IP {record.ip!s} is already used by another local record"
                )

    async def update_record(self, record: LocalDnsRecord) -> None:
        async with _mutation_lock:
            existing = await self.get_record(record.record_id)
            if existing is None:
                raise ValueError(f"Local record {record.record_id!r} does not exist")
            if existing.domain != record.domain or existing.ip != record.ip:
                raise ValueError(
                    "Domain and IP are immutable on LocalDnsRecord; delete the record and create a new one instead"
                )
            for key in _indices(record):
                if (
                    await db.confirm_durable_value(key, {"record_id": record.record_id})
                    is not True
                ):
                    raise RuntimeError("Local DNS index ownership was not confirmed")
            if (
                await db.set_durable(
                    _RECORD_KEY.format(record_id=record.record_id),
                    record.model_dump(mode="json"),
                )
                is not True
            ):
                raise RuntimeError("Local DNS record persistence was not confirmed")

    async def change_address(
        self, record: LocalDnsRecord, address: IPv4Address | None
    ) -> None:
        async with _mutation_lock:
            owner = {"record_id": record.record_id}
            row = _RECORD_KEY.format(record_id=record.record_id)
            before = await db.get(row)
            if not isinstance(before, dict) or LocalDnsRecord(**before) != record:
                raise ValueError("The record has changed. Refresh and retry.")
            after = record.model_copy(update={"ip": address}).model_dump(mode="json")
            if not await db.confirm_durable_value(row, before):
                raise ValueError("The record has changed. Refresh and retry.")
            if record.ip == address:
                return
            old = _BY_IP_KEY.format(ip=str(record.ip)) if record.ip else None
            new = _BY_IP_KEY.format(ip=str(address)) if address else None
            if old and not await db.confirm_durable_value(old, owner):
                raise RuntimeError("Current address ownership could not be confirmed")
            if new and not await db.confirm_durable_value(new, None):
                raise ValueError("This address is already assigned or unavailable")
            await self._check_canonical_conflicts(
                record.model_copy(update={"ip": address}), moving=True
            )
            try:
                if new and not await db.claim_durable(new, owner):
                    raise RuntimeError("New address ownership was not confirmed")
                if not await db.replace_matching_durable(row, before, after):
                    raise RuntimeError("Address update was not confirmed")
                if old and not await db.delete_matching_durable(old, owner):
                    raise RuntimeError("Old address index removal was not confirmed")
                if await self.reload() is not True:
                    raise RuntimeError("DNS activation failed")
            except (Exception, asyncio.CancelledError):
                from ...certificates.owned_operation import drain_owned

                async def restore() -> None:
                    if old and not await db.claim_durable(old, owner):
                        raise RuntimeError(
                            "Old address ownership could not be restored"
                        )
                    if not await db.confirm_durable_candidates(
                        row, [before, after]
                    ) or not await db.set_durable(row, before):
                        raise RuntimeError("Old address could not be restored")
                    if new and not await db.delete_matching_durable(new, owner):
                        raise RuntimeError("New address index could not be released")
                    if await self.reload() is not True:
                        raise RuntimeError("DNS address rollback was not confirmed")

                await drain_owned(restore(), context="local-dns-address")
                raise

    async def restore_record(
        self, previous: LocalDnsRecord, attempted: LocalDnsRecord
    ) -> None:
        old_identity = (previous.record_id, previous.domain, previous.ip)
        if old_identity != (attempted.record_id, attempted.domain, attempted.ip):
            raise ValueError("Local DNS restoration requires the same identity")
        async with _mutation_lock:
            for key in _indices(previous):
                if (
                    await db.confirm_durable_value(
                        key, {"record_id": previous.record_id}
                    )
                    is not True
                ):
                    raise RuntimeError(
                        "Local DNS restoration index ownership was not confirmed"
                    )
            key = _RECORD_KEY.format(record_id=previous.record_id)
            before = previous.model_dump(mode="json")
            if (
                await db.confirm_durable_candidates(
                    key, [before, attempted.model_dump(mode="json")]
                )
                is not True
            ):
                raise RuntimeError(
                    "Local DNS restoration candidates were not confirmed"
                )
            if await db.set_durable(key, before) is not True:
                raise RuntimeError(
                    "Local DNS restoration persistence was not confirmed"
                )

    async def delete_record(self, record_id: str) -> bool:
        async with _mutation_lock:
            return await self._delete_record_unlocked(record_id)

    async def _delete_record_unlocked(
        self, record_id: str, provisional: LocalDnsRecord | None = None
    ) -> bool:
        key = _RECORD_KEY.format(record_id=record_id)
        raw = await db.get(key)
        existed = raw is not None
        if raw is None:
            if provisional is None:
                if await db.confirm_durable_value(key, None) is not True:
                    raise RuntimeError("Local DNS record absence was not confirmed")
                return False
            record = provisional
        else:
            record = LocalDnsRecord(**raw)
            if record.record_id != record_id:
                raise RuntimeError("Local DNS record ID does not match its key")
            if provisional is not None and (
                record.domain != provisional.domain or record.ip != provisional.ip
            ):
                raise RuntimeError("Provisional DNS identity changed during rollback")
        owner = {"record_id": record_id}
        for index in _indices(record):
            current = await db.get(index)
            if current is not None and current != owner:
                continue
            if await db.confirm_durable_candidates(index, [None, owner]) is not True:
                raise RuntimeError(
                    "Local DNS index deletion ownership was not confirmed"
                )
            if await db.delete_durable(index) is not True:
                raise RuntimeError("Local DNS index deletion was not confirmed")
        candidates = (
            [None, raw] if raw is not None else [None, record.model_dump(mode="json")]
        )
        if await db.confirm_durable_candidates(key, candidates) is not True:
            raise RuntimeError("Local DNS record deletion ownership was not confirmed")
        if await db.delete_durable(key) is not True:
            raise RuntimeError("Local DNS record deletion was not confirmed")
        return existed

    async def _drain_failed_add(self, record: LocalDnsRecord) -> None:
        worker = asyncio.create_task(
            self._delete_record_unlocked(record.record_id, record)
        )
        interruption = None
        while not worker.done():
            try:
                await asyncio.shield(worker)
            except asyncio.CancelledError as exc:
                if worker.cancelled():
                    break
                interruption = exc
            except Exception:
                break
        if worker.cancelled():
            _logger.error(
                "Local DNS add rollback cancelled (record=%s)", record.record_id
            )
        else:
            error = worker.exception()
            if error is not None:
                _logger.error(
                    "Local DNS add rollback incomplete (record=%s): %s",
                    record.record_id,
                    type(error).__name__,
                )
        if interruption is not None:
            raise interruption

    async def regenerate_unbound_zone_file(self, *, commit: bool = True) -> bool:
        records = [
            record for record in await self.list_records() if record.ip is not None
        ]
        timestamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

        from ...wp_agent.plugin_host import plugin_dns_lines

        plugin_lines = plugin_dns_lines()
        if not records and not plugin_lines:
            content = (
                "# GADNET local DNS records (none configured)\n"
                f"# Updated: {timestamp}\n"
            )
            return await self._write_zone(content, commit)

        lines: list[str] = [
            "# GADNET local DNS records",
            "# Auto-generated - DO NOT EDIT",
            f"# Updated: {timestamp}",
            f"# Records: {len(records)}",
            "",
            "server:",
            *plugin_lines,
        ]

        zones: set[str] = set()
        for record in records:
            if record.ip is None:
                continue
            domain = record.domain
            if not _DOMAIN_RE.match(domain):
                _logger.error(
                    "Refusing to render local-data for malformed domain %r — "
                    "skipped from Unbound config",
                    domain,
                )
                continue
            try:
                ip_str = str(IPv4Address(record.ip))
            except (ValueError, TypeError) as e:
                _logger.error(
                    "Refusing to render local-data for invalid IP on %r: %s",
                    domain,
                    e,
                )
                continue
            if record.status == "revoked" and not (
                record.custom_domain and record.retain_dns_on_revocation
            ):
                continue
            if domain not in zones:
                zones.add(domain)
                lines.append(f'    local-zone: "{domain}." static')
                lines.append(f"    {negative_soa_local_data(domain)}")
            lines.append(f'    local-data: "{domain}. IN A {ip_str}"')
            lines.append(f'    local-data-ptr: "{ip_str} {domain}."')

        lines.append("")
        return await self._write_zone("\n".join(lines), commit)

    @staticmethod
    async def _write_zone(content: str, commit: bool) -> bool:
        changed = await atomic_write(Path(LOCAL_RECORDS_CONF), content, commit=False)
        if changed and commit:
            _schedule_dns_commit()
        return changed

    async def reload(self) -> bool:
        changed = await self.regenerate_unbound_zone_file(commit=False)
        if await reload_unbound() is not True:
            return False
        if changed:
            _schedule_dns_commit()
        return True


_local_dns_manager: LocalDnsManager | None = None


def get_local_dns_manager() -> LocalDnsManager:
    global _local_dns_manager
    if _local_dns_manager is None:
        _local_dns_manager = LocalDnsManager()
    return _local_dns_manager


__all__ = [
    "LOCAL_RECORDS_CONF",
    "LocalDnsManager",
    "get_local_dns_manager",
]
