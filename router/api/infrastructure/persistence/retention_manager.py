#!/usr/bin/env python3

import asyncio
import ipaddress
import json
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime, timedelta
from enum import Enum
from typing import Any

from ...auth.models import User
from ...core.config import _data_subpath
from ...core.database import db
from ...core.db_utils.constants import TTL_AUDIT_LOG
from ...core.exceptions import StorageError, ValidationError
from ...infrastructure.logging.logger_factory import get_module_logger

_audit_silent_logger = get_module_logger(__name__)


def _anonymize_ip(value: str) -> str:
    if not value or not isinstance(value, str):
        return "[REDACTED]"
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return "[REDACTED]"
    if isinstance(addr, ipaddress.IPv4Address):
        parts = value.split(".")
        return f"{parts[0]}.{parts[1]}.xxx.xxx"
    network = ipaddress.ip_network(f"{addr}/48", strict=False)
    return f"{network.network_address}/48"


class DataCategory(str, Enum):

    USER_PROFILE = "user_profile"
    AUTHENTICATION = "authentication"
    DEVICE_DATA = "device_data"
    SESSION_DATA = "session_data"
    NETWORK_LOGS = "network_logs"
    SECURITY_EVENTS = "security_events"
    AUDIT_LOGS = "audit_logs"
    TEMPORARY_DATA = "temporary_data"
    CONSENT_RECORDS = "consent_records"
    GDPR_REQUESTS = "gdpr_requests"


def retention_stats_key(category: DataCategory, day: date) -> str:
    return f"retention_stats:{category.value}:{day.isoformat()}"


@dataclass
class RetentionPolicy:

    category: DataCategory
    retention_days: int
    description: str
    legal_basis: str
    auto_delete: bool = True
    archive_before_delete: bool = False
    anonymize_instead: bool = False
    grace_period_days: int = 0


class DataRetentionManager:

    @staticmethod
    def _user_context(current_user: User) -> dict[str, Any]:
        return {
            "username": current_user.username,
            "roles": current_user.roles,
            "is_super_admin": (
                "super_admin" in current_user.roles
                or getattr(current_user, "is_super_admin", False) is True
            ),
        }

    def __init__(self):
        self.policies = self._initialize_policies()
        self.cleanup_tasks = {}
        self.cleanup_lock: asyncio.Lock | None = None
        self.deletion_queue = []
        self.archive_path = _data_subpath("archives")
        self._running = False
        self._scheduler_task: asyncio.Task | None = None

    def _get_cleanup_lock(self) -> asyncio.Lock:
        try:
            current_loop = asyncio.get_running_loop()

            if self.cleanup_lock is not None:
                lock_loop = getattr(self.cleanup_lock, "_loop", None)
                if lock_loop is not None and (
                    lock_loop is not current_loop or lock_loop.is_closed()
                ):
                    self.cleanup_lock = asyncio.Lock()
            else:
                self.cleanup_lock = asyncio.Lock()
        except RuntimeError:
            self.cleanup_lock = asyncio.Lock()

        return self.cleanup_lock

    def _initialize_policies(self) -> dict[DataCategory, RetentionPolicy]:
        policies = {
            DataCategory.USER_PROFILE: RetentionPolicy(
                category=DataCategory.USER_PROFILE,
                retention_days=-1,
                description="User profile data retained until account deletion",
                legal_basis="Legitimate interest - service provision",
                auto_delete=False,
            ),
            DataCategory.AUTHENTICATION: RetentionPolicy(
                category=DataCategory.AUTHENTICATION,
                retention_days=90,
                description="Authentication logs retained for 90 days",
                legal_basis="Security and fraud prevention",
                auto_delete=True,
                anonymize_instead=True,
            ),
            DataCategory.DEVICE_DATA: RetentionPolicy(
                category=DataCategory.DEVICE_DATA,
                retention_days=365,
                description="Device data retained for 1 year",
                legal_basis="Network management and security",
                auto_delete=True,
                archive_before_delete=True,
            ),
            DataCategory.SESSION_DATA: RetentionPolicy(
                category=DataCategory.SESSION_DATA,
                retention_days=30,
                description="Session data retained for 30 days",
                legal_basis="Security and user experience",
                auto_delete=True,
            ),
            DataCategory.NETWORK_LOGS: RetentionPolicy(
                category=DataCategory.NETWORK_LOGS,
                retention_days=30,
                description="Network logs retained for 30 days",
                legal_basis="Network diagnostics and security",
                auto_delete=True,
                archive_before_delete=True,
            ),
            DataCategory.SECURITY_EVENTS: RetentionPolicy(
                category=DataCategory.SECURITY_EVENTS,
                retention_days=365,
                description="Security events retained for 1 year",
                legal_basis="Security incident investigation",
                auto_delete=True,
                archive_before_delete=True,
            ),
            DataCategory.AUDIT_LOGS: RetentionPolicy(
                category=DataCategory.AUDIT_LOGS,
                retention_days=2555,
                description="Audit logs retained for 7 years",
                legal_basis="Legal compliance and audit requirements",
                auto_delete=True,
                archive_before_delete=True,
            ),
            DataCategory.TEMPORARY_DATA: RetentionPolicy(
                category=DataCategory.TEMPORARY_DATA,
                retention_days=1,
                description="Temporary data retained for 24 hours",
                legal_basis="Operational requirement",
                auto_delete=True,
            ),
            DataCategory.CONSENT_RECORDS: RetentionPolicy(
                category=DataCategory.CONSENT_RECORDS,
                retention_days=2555,
                description="Consent records retained for 7 years",
                legal_basis="GDPR compliance - proof of consent",
                auto_delete=False,
            ),
            DataCategory.GDPR_REQUESTS: RetentionPolicy(
                category=DataCategory.GDPR_REQUESTS,
                retention_days=2555,
                description="GDPR request records retained for 7 years",
                legal_basis="GDPR compliance - audit trail",
                auto_delete=False,
            ),
        }
        return policies

    async def start(self):
        if self._running:
            return

        self._running = True
        get_module_logger(__name__).info("Data retention manager started")

        for category, policy in self.policies.items():
            if policy.auto_delete and policy.retention_days > 0:
                task = asyncio.create_task(self._cleanup_task(category))
                self.cleanup_tasks[category] = task

        self._scheduler_task = asyncio.create_task(self._main_cleanup_scheduler())

    async def stop(self):
        self._running = False

        for task in self.cleanup_tasks.values():
            task.cancel()

        self.cleanup_tasks.clear()

        if self._scheduler_task is not None:
            self._scheduler_task.cancel()
            self._scheduler_task = None

        get_module_logger(__name__).info("Data retention manager stopped")

    async def _cleanup_task(self, category: DataCategory):
        policy = self.policies[category]

        while self._running:
            try:
                await self._execute_cleanup(category, policy, current_user=None)
                await asyncio.sleep(86400)
            except Exception as e:
                get_module_logger(__name__).error(
                    f"Cleanup task error for {category}: {e}"
                )
                await asyncio.sleep(3600)

    async def _main_cleanup_scheduler(self):
        while self._running:
            try:
                now = datetime.now(UTC)
                next_run = now.replace(hour=3, minute=0, second=0, microsecond=0)
                if next_run < now:
                    next_run += timedelta(days=1)

                wait_time = (next_run - now).total_seconds()
                await asyncio.sleep(wait_time)

                if self._running:
                    await self.execute_comprehensive_cleanup()

            except Exception as e:
                get_module_logger(__name__).error(f"Main cleanup scheduler error: {e}")
                await asyncio.sleep(3600)

    async def _execute_cleanup(
        self,
        category: DataCategory,
        policy: RetentionPolicy,
        current_user: User | None = None,
    ):
        async with self._get_cleanup_lock():
            get_module_logger(__name__).info(f"Starting cleanup for {category.value}")

            deleted_count = 0
            archived_count = 0
            anonymized_count = 0

            cutoff_date = datetime.now(UTC) - timedelta(days=policy.retention_days)

            key_patterns = self._get_key_patterns(category)

            if current_user:
                user_context = self._user_context(current_user)
            else:
                get_module_logger(__name__).info(
                    "SECURITY AUDIT: Using system context for automated retention cleanup. "
                    "This should ONLY occur for scheduled background tasks."
                )
                user_context = {
                    "username": "system_retention_cleanup",
                    "roles": ["admin", "system"],
                    "is_super_admin": True,
                    "automated_task": True,
                    "task_type": "retention_cleanup",
                }

            for pattern in key_patterns:
                keys = await db.keys(pattern, user_context=user_context, scan_count=500)

                for key in keys:
                    try:
                        data = await db.get(key)
                        if not data:
                            continue

                        if not isinstance(data, dict):
                            continue

                        if await self._is_expired(data, cutoff_date):
                            if policy.grace_period_days > 0:
                                grace_cutoff = cutoff_date - timedelta(
                                    days=policy.grace_period_days
                                )
                                if not await self._is_expired(data, grace_cutoff):
                                    continue

                            if policy.archive_before_delete:
                                await self._archive_data(key, data, category)
                                archived_count += 1

                            if policy.anonymize_instead:
                                await self._anonymize_data(key, data)
                                anonymized_count += 1
                            else:
                                await db.delete(key)
                                deleted_count += 1

                    except Exception as e:
                        get_module_logger(__name__).error(
                            f"Error processing key {key}: {e}"
                        )

            get_module_logger(__name__).info(
                f"Cleanup for {category.value} completed: "
                f"deleted={deleted_count}, archived={archived_count}, "
                f"anonymized={anonymized_count}"
            )

            await self._store_cleanup_stats(
                category, deleted_count, archived_count, anonymized_count
            )

    def _get_key_patterns(self, category: DataCategory) -> list[str]:
        patterns = {
            DataCategory.USER_PROFILE: [
                "users:*",
                "user_devices:*",
            ],
            DataCategory.AUTHENTICATION: [
                "auth_attempt:*",
                "failed_attempts_user:*",
                "failed_attempts_ip:*",
                "failed_attempts_method:*",
            ],
            DataCategory.DEVICE_DATA: [
                "device_info:*",
                "device_session:*",
                "device_session:device:*",
                "device_session:cert:*",
                "device_auth_log:*",
                "nmap_scan:*",
                "nmap_scan_status:*",
                "cert_ip_binding:device:*",
                "cert_pin:device:*",
                "zone_assignment:device:*",
                "zone_transition:device:*",
                "webauthn_credential:*",
                "device_fp:device:*",
                "device_fp:*",
                "device_fp_history:*",
                "device_ownership:*",
                "mac_cert_binding:*",
            ],
            DataCategory.SESSION_DATA: [
                "session:*",
                "refresh_token:*",
            ],
            DataCategory.NETWORK_LOGS: [
                "network_log:*",
                "traffic_log:*",
                "notification_event:*",
                "dns:conditional:activation:*",
                "dns:conditional:log",
                "dns:device_override:*",
                "dns_list_assignment:*",
                "traffic:dest:*",
                "traffic:flow:*",
            ],
            DataCategory.SECURITY_EVENTS: ["security_event:*", "security_threat:*"],
            DataCategory.AUDIT_LOGS: ["audit_log:*", "gdpr_audit:*"],
            DataCategory.TEMPORARY_DATA: ["temp:*", "cache:*", "csrf_token:*"],
            DataCategory.CONSENT_RECORDS: ["user_consent:*"],
            DataCategory.GDPR_REQUESTS: ["gdpr_request:*", "gdpr_backup:*"],
        }
        return patterns.get(category, [])

    async def _is_expired(self, data: dict[str, Any], cutoff_date: datetime) -> bool:
        if not isinstance(data, dict):
            return False

        timestamp_fields = [
            "expires_at",
            "last_seen",
            "first_seen",
            "created_at",
            "assigned_at",
            "timestamp",
            "last_used",
            "last_activity",
            "updated_at",
        ]
        latest_activity: datetime | None = None
        for field in timestamp_fields:
            if field in data:
                try:
                    if isinstance(data[field], str):
                        data_date = datetime.fromisoformat(
                            data[field].replace("Z", "+00:00")
                        )
                    elif isinstance(data[field], (int, float)):
                        data_date = datetime.fromtimestamp(data[field], tz=UTC)
                    elif isinstance(data[field], datetime):
                        data_date = data[field]
                    else:
                        continue

                    if data_date.tzinfo is None:
                        data_date = data_date.replace(tzinfo=UTC)

                    if field == "expires_at":
                        return data_date < datetime.now(UTC)

                    if latest_activity is None or data_date > latest_activity:
                        latest_activity = data_date

                except Exception as e:
                    get_module_logger(__name__).debug(
                        f"Error parsing timestamp {field}: {e}"
                    )

        return latest_activity is not None and latest_activity < cutoff_date

    async def _archive_data(
        self, key: str, data: dict[str, Any], category: DataCategory
    ):
        archive_entry = {
            "original_key": key,
            "category": category.value,
            "archived_at": datetime.now(UTC).isoformat(),
            "data": data,
        }

        archive_key = f"archive:{category.value}:{datetime.now(UTC).timestamp()}:{key}"
        archived = await db.set(
            archive_key, archive_entry, expire=86400 * 365 * 7
        )
        if not archived:
            raise StorageError(f"Archive write failed for {key}")

        get_module_logger(__name__).debug(f"Archived {key} to {archive_key}")

    async def _anonymize_data(self, key: str, data: dict[str, Any]):
        sensitive_fields = [
            "username",
            "email",
            "ip_address",
            "user_agent",
            "device_id",
            "mac_address",
            "full_name",
        ]

        anonymized = False
        for field in sensitive_fields:
            if field in data:
                if field == "ip_address":
                    data[field] = _anonymize_ip(data[field])
                elif field == "email":
                    data[field] = "[REDACTED]@example.com"
                elif field == "mac_address":
                    data[field] = "XX:XX:XX:XX:XX:XX"
                else:
                    data[field] = "[REDACTED]"
                anonymized = True

        if anonymized:
            data["anonymized"] = True
            data["anonymized_at"] = datetime.now(UTC).isoformat()
            await db.set(key, data)
            get_module_logger(__name__).debug(f"Anonymized {key}")

    async def _store_cleanup_stats(
        self, category: DataCategory, deleted: int, archived: int, anonymized: int
    ):
        completed_at = datetime.now(UTC)
        stats_key = retention_stats_key(category, completed_at.date())
        stats = {
            "category": category.value,
            "timestamp": completed_at.isoformat(),
            "deleted_count": deleted,
            "archived_count": archived,
            "anonymized_count": anonymized,
        }
        await db.set(stats_key, stats, expire=TTL_AUDIT_LOG)

    async def execute_comprehensive_cleanup(self):
        get_module_logger(__name__).info("Starting comprehensive data cleanup")

        results = {}
        for category, policy in self.policies.items():
            if policy.auto_delete and policy.retention_days > 0:
                await self._execute_cleanup(category, policy, current_user=None)
                results[category.value] = "completed"

        await db.set(
            f"comprehensive_cleanup:{datetime.now(UTC).timestamp()}",
            {"timestamp": datetime.now(UTC).isoformat(), "results": results},
            expire=86400 * 30,
        )

        get_module_logger(__name__).info("Comprehensive data cleanup completed")

    async def get_retention_status(self, current_user: User) -> dict[str, Any]:
        status = {
            "policies": {},
            "statistics": {},
            "next_cleanup": None,
            "last_cleanup": None,
        }

        user_context = self._user_context(current_user)

        for category, policy in self.policies.items():
            status["policies"][category.value] = {
                "retention_days": policy.retention_days,
                "description": policy.description,
                "legal_basis": policy.legal_basis,
                "auto_delete": policy.auto_delete,
                "archive": policy.archive_before_delete,
                "anonymize": policy.anonymize_instead,
            }

        today = datetime.now(UTC).date()
        statistics_keys = []
        for i in range(7):
            day = today - timedelta(days=i)
            for category in DataCategory:
                stats_key = retention_stats_key(category, day)
                statistics_keys.append((category.value, stats_key))
        values = await db.mget([key for _, key in statistics_keys])
        for (category_name, _), stats in zip(statistics_keys, values):
            if stats:
                status["statistics"].setdefault(category_name, []).append(stats)

        now = datetime.now(UTC)
        next_cleanup = now.replace(hour=3, minute=0, second=0, microsecond=0)
        if next_cleanup < now:
            next_cleanup += timedelta(days=1)
        status["next_cleanup"] = next_cleanup.isoformat()

        cleanup_keys = await db.keys(
            "comprehensive_cleanup:*",
            user_context=user_context,
            primary_only=True,
            scan_count=500,
        )
        if cleanup_keys:
            last_key = sorted(cleanup_keys)[-1]
            last_cleanup = await db.get(last_key)
            if last_cleanup:
                status["last_cleanup"] = last_cleanup.get("timestamp")

        return status

    async def update_policy(
        self, category: DataCategory, updates: dict[str, Any]
    ) -> RetentionPolicy:
        if category not in self.policies:
            raise ValidationError(f"Invalid category: {category}")

        policy = self.policies[category]

        allowed_updates = [
            "retention_days",
            "auto_delete",
            "archive_before_delete",
            "anonymize_instead",
            "grace_period_days",
        ]

        for field, value in updates.items():
            if field in allowed_updates:
                setattr(policy, field, value)

        await db.set(f"retention_policy:{category.value}", asdict(policy))

        if category in self.cleanup_tasks:
            self.cleanup_tasks[category].cancel()
            if policy.auto_delete and policy.retention_days > 0:
                task = asyncio.create_task(self._cleanup_task(category))
                self.cleanup_tasks[category] = task

        get_module_logger(__name__).info(
            f"Updated retention policy for {category.value}"
        )
        return policy

    async def manual_cleanup(
        self, category: DataCategory, current_user: User, dry_run: bool = True
    ) -> dict[str, Any]:
        if category not in self.policies:
            raise ValidationError(f"Invalid category: {category}")

        policy = self.policies[category]

        if not policy.auto_delete:
            raise ValidationError(
                f"Policy '{category.value}' is not auto-delete; manual "
                f"cleanup forbidden (retention is enforced exclusively by "
                f"per-key Redis EXPIRE; raise this only by changing the "
                f"policy first)."
            )

        user_context = self._user_context(current_user)

        if dry_run:
            cutoff_date = datetime.now(UTC) - timedelta(days=policy.retention_days)
            key_patterns = self._get_key_patterns(category)

            would_delete = 0
            would_archive = 0
            would_anonymize = 0

            for pattern in key_patterns:
                keys = await db.keys(pattern, user_context=user_context)

                for key in keys:
                    data = await db.get(key)
                    if data and await self._is_expired(data, cutoff_date):
                        would_delete += 1
                        if policy.archive_before_delete:
                            would_archive += 1
                        if policy.anonymize_instead:
                            would_anonymize += 1

            return {
                "dry_run": True,
                "would_delete": would_delete,
                "would_archive": would_archive,
                "would_anonymize": would_anonymize,
            }
        await self._execute_cleanup(category, policy, current_user)
        return {"dry_run": False, "status": "completed"}

    @staticmethod
    def _inventory_age_bucket(data: dict[str, Any], now: datetime) -> str | None:
        for field in ("created_at", "timestamp"):
            if field not in data:
                continue
            try:
                value = data[field]
                if isinstance(value, (int, float)):
                    data_date = datetime.fromtimestamp(value, tz=UTC)
                else:
                    data_date = datetime.fromisoformat(value.replace("Z", "+00:00"))
                age_days = (now - data_date).days
            except (
                ValueError,
                KeyError,
                TypeError,
                AttributeError,
                OverflowError,
                OSError,
            ) as exc:
                _audit_silent_logger.debug(
                    f"silent_except: {type(exc).__name__}: {exc!r}"
                )
                continue

            if age_days <= 7:
                return "0-7_days"
            if age_days <= 30:
                return "7-30_days"
            if age_days <= 90:
                return "30-90_days"
            if age_days <= 365:
                return "90-365_days"
            return "over_365_days"
        return None

    async def get_data_inventory(self, current_user: User) -> dict[str, Any]:
        inventory = {}

        user_context = self._user_context(current_user)

        for category in DataCategory:
            key_patterns = self._get_key_patterns(category)
            category_stats = {
                "total_items": 0,
                "age_distribution": {
                    "0-7_days": 0,
                    "7-30_days": 0,
                    "30-90_days": 0,
                    "90-365_days": 0,
                    "over_365_days": 0,
                },
                "estimated_size": 0,
            }

            now = datetime.now(UTC)

            seen_keys: set[str] = set()
            for pattern in key_patterns:
                keys = await db.keys(
                    pattern,
                    user_context=user_context,
                    primary_only=True,
                    scan_count=500,
                )
                keys = [key for key in dict.fromkeys(keys) if key not in seen_keys]
                seen_keys.update(keys)

                for batch_start in range(0, len(keys), 500):
                    batch = keys[batch_start : batch_start + 500]
                    values = await db.mget(batch)
                    for data in values:
                        category_stats["total_items"] += 1
                        if data:
                            category_stats["estimated_size"] += len(
                                json.dumps(data, default=str)
                            )

                            if isinstance(data, dict):
                                bucket = self._inventory_age_bucket(data, now)
                                if bucket is not None:
                                    category_stats["age_distribution"][bucket] += 1

            inventory[category.value] = category_stats

        return inventory


retention_manager = DataRetentionManager()
