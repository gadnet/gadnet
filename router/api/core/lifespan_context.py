#!/usr/bin/env python3

import asyncio
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from ..infrastructure.logging.logger_factory import get_module_logger

if TYPE_CHECKING:
    from logging import Logger

_audit_silent_logger = get_module_logger(__name__)


@dataclass
class LifespanContext:

    db: Any = None
    advanced_cache: Any = None
    cache_invalidation_manager: Any = None
    session_manager: Any = None

    network_monitor: Any = None
    security_monitor: Any = None
    anomaly_detector: Any = None

    certificate_rotation_manager: Any = None

    hostapd_log_monitor: Any = None

    crl_refresh_task: asyncio.Task | None = None
    fifo_task: asyncio.Task | None = None
    dhcp_decline_task: asyncio.Task | None = None
    dhcp_decline_watcher_task: asyncio.Task | None = None
    connection_rule_cleanup_task: asyncio.Task | None = None
    dhcp_presence_broadcast_task: asyncio.Task | None = None
    dns_healthcheck_task: asyncio.Task | None = None
    switch_init_task: asyncio.Task | None = None
    switch_observer_task: asyncio.Task | None = None
    ip_reconciler_oneshot_task: asyncio.Task | None = None
    push_egress_warm_task: asyncio.Task | None = None
    startup_backup_task: asyncio.Task | None = None
    push_worker_task: asyncio.Task | None = None
    sse_redis_subscriber_task: asyncio.Task | None = None
    sni_verifier_task: asyncio.Task | None = None
    sni_pubsub_task: asyncio.Task | None = None
    sni_capture_active: bool = False
    traffic_acct_pubsub_task: asyncio.Task | None = None
    config_changed_pubsub_task: asyncio.Task | None = None
    web_side_job_tasks: list[asyncio.Task] = field(default_factory=list)
    keys_rotated_subscriber_task: asyncio.Task | None = None
    update_commit_watcher_task: asyncio.Task | None = None

    async def cleanup(self) -> None:
        logger = get_module_logger(__name__)
        logger.info("Beginning lifespan context cleanup...")

        await self._cancel_task(self.fifo_task, "FIFO reader task")

        await self._cancel_route_background_tasks()

        await self._stop_initialized_services()
        await self._cancel_owned_background_tasks()

        if self.sni_capture_active:
            try:
                from ..network.tls_fingerprint.capture import tls_capture_backend

                await tls_capture_backend.stop()
            except Exception as exc:
                logger.warning(f"Error stopping TLS capture for SNI shutdown: {exc}")
            self.sni_capture_active = False

        await self._persist_shutdown_state(logger)

        logger.info("Lifespan context cleanup complete")

    async def _stop_initialized_services(self) -> None:
        services = (
            ("cache_invalidation_manager", "cache invalidation manager", "stop"),
            ("advanced_cache", "advanced cache", "stop"),
            ("session_manager", "session manager", "stop"),
            ("network_monitor", "network monitor", "stop_monitoring"),
            ("security_monitor", "security monitor", "stop_monitoring"),
            ("anomaly_detector", "anomaly detector", "stop"),
            ("certificate_rotation_manager", "certificate rotation manager", "stop"),
            ("hostapd_log_monitor", "hostapd log monitor", "stop_monitoring"),
        )
        for attribute, label, method in services:
            await self._stop_service(getattr(self, attribute), label, method)

    async def _cancel_owned_background_tasks(self) -> None:
        tasks = (
            ("crl_refresh_task", "CRL refresh task"),
            ("push_egress_warm_task", "push-egress warm seed"),
            ("startup_backup_task", "startup database backup"),
            ("dhcp_decline_task", "DHCP decline reconciler"),
            ("dhcp_decline_watcher_task", "DHCP decline watcher"),
            ("connection_rule_cleanup_task", "connection rule cleanup task"),
            ("dhcp_presence_broadcast_task", "DHCP presence broadcast task"),
            ("dns_healthcheck_task", "DNS healthcheck task"),
            ("switch_init_task", "switch orchestrator start"),
            ("switch_observer_task", "switch observer"),
            ("ip_reconciler_oneshot_task", "IP reconciler one-shot task"),
            ("push_worker_task", "WebPush worker task"),
            ("sse_redis_subscriber_task", "SSE relay subscriber task"),
            ("update_commit_watcher_task", "update commit watcher task"),
            ("sni_pubsub_task", "SNI mode pubsub listener"),
            ("traffic_acct_pubsub_task", "Traffic accounting mode pubsub listener"),
            ("config_changed_pubsub_task", "Config change pubsub listener"),
        )
        for attribute, label in tasks:
            await self._cancel_task(getattr(self, attribute), label)

        for _task in self.web_side_job_tasks:
            await self._cancel_task(_task, "web-side job loop")
        await self._cancel_task(
            self.keys_rotated_subscriber_task, "keys-rotated subscriber"
        )
        await self._cancel_task(self.sni_verifier_task, "SNI echconfig verifier")

    async def _persist_shutdown_state(self, logger: "Logger") -> None:
        try:
            from ..infrastructure.logging.audit_logger import flush_audit_queue

            await flush_audit_queue(timeout=5.0)
        except Exception as e:
            logger.warning(f"Error flushing audit queue during cleanup: {e}")

        if self.db is not None:
            try:
                await self.db.backup_to_file(archive_if_due=True)
                logger.info("Database backup completed")
            except Exception as e:
                logger.warning(f"Error during database backup: {e}")

        await self._flush_overlay_on_shutdown()

    async def _flush_overlay_on_shutdown(self) -> None:
        logger = get_module_logger(__name__)
        try:
            from ..infrastructure.system import lbu_debounce

            if lbu_debounce.update_commit_due():
                logger.info("Shutdown lbu commit left to the update's commit")
            else:
                await lbu_debounce.flush_lbu_commit_now(reason="shutdown")
        except Exception as e:
            logger.warning(f"Error during shutdown lbu commit: {e}")

    async def _stop_service(
        self, service: Any, name: str, method_name: str = "stop"
    ) -> None:
        if service is None:
            return

        logger = get_module_logger(__name__)
        try:
            method = getattr(service, method_name, None)
            if method and callable(method):
                result = method()
                if asyncio.iscoroutine(result):
                    await result
                logger.debug(f"Stopped {name}")
        except Exception as e:
            logger.warning(f"Error stopping {name}: {e}")

    async def _cancel_task(self, task: asyncio.Task | None, name: str) -> None:
        if task is None:
            return

        logger = get_module_logger(__name__)
        try:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError as _silent_err:
                _audit_silent_logger.debug(
                    f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                )
            logger.debug(f"Cancelled {name}")
        except Exception as e:
            logger.warning(f"Error cancelling {name}: {e}")

    async def _cancel_route_background_tasks(self) -> None:
        import importlib

        from api.infrastructure.tasks import iter_bg_registries

        logger = get_module_logger(__name__)

        registries: dict[str, set] = dict(iter_bg_registries())

        for module_path in (
            "api.admin.routes.devices",
            "api.admin.routes.wifi",
            "api.admin.routes.dns_filter",
            "api.admin.setup",
            "api.registration.certificate.core_routes",
            "api.network.infrastructure.dhcp_events",
            "api.cache.invalidation",
            "api.network.dns_filter.manager",
            "api.network.dns_filter.category_manager",
        ):
            if module_path in registries:
                continue
            try:
                module = importlib.import_module(module_path)
            except Exception as exc:
                logger.warning(f"BG task cancel: cannot import {module_path}: {exc}")
                continue
            tasks = getattr(module, "_BACKGROUND_TASKS", None)
            if tasks:
                registries[module_path] = tasks

        seen: set[int] = set()
        for module_path, tasks in registries.items():
            if id(tasks) in seen or not tasks:
                continue
            seen.add(id(tasks))
            pending = list(tasks)
            for task in pending:
                if not task.done():
                    task.cancel()
            for task in pending:
                try:
                    await task
                except asyncio.CancelledError as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )
                except Exception as exc:
                    logger.warning(
                        f"BG task cancel: error awaiting task in "
                        f"{module_path}: {exc}"
                    )
            if pending:
                logger.debug(
                    f"Cancelled {len(pending)} background task(s) in {module_path}"
                )

    def is_ready(self) -> bool:
        return (
            self.db is not None
            and self.advanced_cache is not None
            and self.session_manager is not None
        )
