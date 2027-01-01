from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass

from api.core.process_bootstrap import (
    bootstrap_environment,
    install_stop_event,
    start_metrics_server,
    stop_metrics_server,
)

_logger = logging.getLogger("gadnet.worker")

_PROCESS_NAME = "gadnet-worker"


@dataclass
class _WorkerServices:
    detector_started: bool = False
    portscan_started: bool = False
    bruteforce_started: bool = False
    control_task: asyncio.Task | None = None
    acct_mode_task: asyncio.Task | None = None
    config_task: asyncio.Task | None = None
    push_task: asyncio.Task | None = None


async def _start_detection_services(services: _WorkerServices) -> None:
    from api.detection import anomaly_detector

    try:
        await anomaly_detector.start()
        services.detector_started = True
        _logger.info("gadnet-worker: anomaly detector started (single owner)")
    except Exception as exc:
        _logger.warning("gadnet-worker: anomaly detector failed to start: %s", exc)

    try:
        from api.detection.portscan_tail import portscan_producer

        services.portscan_started = await portscan_producer.start()
    except Exception as exc:
        _logger.warning("gadnet-worker: port-scan producer failed to start: %s", exc)

    try:
        from api.detection.auth_failures import brute_force_producer

        services.bruteforce_started = await brute_force_producer.start()
    except Exception as exc:
        _logger.warning("gadnet-worker: brute-force producer failed to start: %s", exc)

    try:
        from api.detection.anomaly_detector import anomaly_control_subscriber

        services.control_task = asyncio.create_task(
            anomaly_control_subscriber(), name="gadnet_worker_anomaly_control"
        )
        _logger.info("gadnet-worker: anomaly control subscriber started")
    except Exception as exc:
        _logger.warning("gadnet-worker: anomaly control subscriber failed: %s", exc)


async def _start_scheduled_jobs() -> None:
    from api.scheduling import setup_scheduler

    try:
        setup_scheduler()
        _logger.info("gadnet-worker: scheduler started")
    except Exception as exc:
        _logger.warning("gadnet-worker: scheduler failed to start: %s", exc)

    try:
        from api.network.tls_fingerprint import (
            setup_tls_fingerprint_scheduler,
            tls_fingerprint_manager,
        )

        await tls_fingerprint_manager.initialize()
        await setup_tls_fingerprint_scheduler()
        _logger.info("gadnet-worker: TLS fingerprint scheduler registered")
    except Exception as exc:
        _logger.warning(
            "gadnet-worker: TLS fingerprint scheduler failed to register: %s", exc
        )


def _start_background_consumers(services: _WorkerServices) -> None:
    from api.infrastructure.notifications.push_worker import push_worker

    try:
        from api.core.config_hot_reload import traffic_acct_mode_pubsub_listener

        services.acct_mode_task = asyncio.create_task(
            traffic_acct_mode_pubsub_listener(kick_poll_job=True),
            name="gadnet_worker_traffic_acct_mode",
        )
        _logger.info("gadnet-worker: traffic accounting mode listener started")
    except Exception as exc:
        _logger.warning(
            "gadnet-worker: traffic accounting mode listener failed: %s", exc
        )

    try:
        from api.core.config_hot_reload import config_changed_pubsub_listener

        services.config_task = asyncio.create_task(
            config_changed_pubsub_listener(), name="gadnet_worker_config_changed"
        )
    except Exception as exc:
        _logger.warning("gadnet-worker: config change listener failed: %s", exc)

    try:
        services.push_task = asyncio.create_task(
            push_worker(), name="gadnet_worker_push"
        )
        _logger.info("gadnet-worker: push-queue consumer started")
    except Exception as exc:
        _logger.warning("gadnet-worker: push consumer failed to start: %s", exc)


async def _cancel_worker_task(task: asyncio.Task | None, name: str) -> None:
    if task is None:
        return
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    except Exception as exc:
        _logger.warning("gadnet-worker: %s stop failed: %s", name, exc)


async def _stop_worker_services(services: _WorkerServices) -> None:
    from api.detection import anomaly_detector
    from api.scheduling import shutdown_scheduler

    await _cancel_worker_task(services.config_task, "config change listener")
    await _cancel_worker_task(
        services.acct_mode_task, "traffic accounting mode listener"
    )
    await _cancel_worker_task(services.control_task, "control task")
    await _cancel_worker_task(services.push_task, "push task")
    try:
        shutdown_scheduler()
    except Exception as exc:
        _logger.warning("gadnet-worker: scheduler stop failed: %s", exc)
    try:
        from api.network.traffic_accounting import traffic_accounting_collector

        await traffic_accounting_collector.save_working_set()
    except Exception as exc:
        _logger.warning("gadnet-worker: traffic working set save failed: %s", exc)
    if services.bruteforce_started:
        try:
            from api.detection.auth_failures import brute_force_producer

            await brute_force_producer.stop()
        except Exception as exc:
            _logger.warning("gadnet-worker: brute-force producer stop failed: %s", exc)
    if services.portscan_started:
        try:
            from api.detection.portscan_tail import portscan_producer

            await portscan_producer.stop()
        except Exception as exc:
            _logger.warning("gadnet-worker: port-scan producer stop failed: %s", exc)
    if services.detector_started:
        try:
            await anomaly_detector.stop()
        except Exception as exc:
            _logger.warning("gadnet-worker: anomaly detector stop failed: %s", exc)


async def _run() -> None:
    from api.core.session_check_broker import SessionCheckBroker
    from api.infrastructure.persistence.retention_manager import retention_manager

    session_broker = SessionCheckBroker()
    from api.network.zones.manager import zone_manager

    await zone_manager.soft_initialize(read_only=True)
    _logger.info("gadnet-worker: zone manager mirrored (read-only)")

    metrics_server = start_metrics_server(
        _PROCESS_NAME,
        _logger,
        port_key="GADNET_WORKER_METRICS_PORT",
        addr_key="GADNET_WORKER_METRICS_ADDR",
        default_port=9109,
    )
    services = _WorkerServices()
    await _start_detection_services(services)
    await _start_scheduled_jobs()
    _start_background_consumers(services)

    retention_started = False
    try:
        await retention_manager.start()
        retention_started = True
        _logger.info("gadnet-worker: retention sweeper started")
    except Exception as exc:
        _logger.warning("gadnet-worker: retention sweeper failed to start: %s", exc)

    try:
        await session_broker.start()
        _logger.info("gadnet-worker: session-check socket ready")
    except Exception as exc:
        _logger.warning(
            "gadnet-worker: session broker unavailable; cron fallback retained: %s", exc
        )
    stop_event = install_stop_event()

    _logger.info("gadnet-worker: running (awaiting SIGTERM)")
    try:
        await stop_event.wait()
    except asyncio.CancelledError:
        pass

    _logger.info("gadnet-worker: shutting down")
    try:
        await session_broker.stop()
    except Exception as exc:
        _logger.warning("gadnet-worker: session broker stop failed: %s", exc)
    if retention_started:
        try:
            await retention_manager.stop()
        except Exception as exc:
            _logger.warning("gadnet-worker: retention stop failed: %s", exc)
    await _stop_worker_services(services)
    stop_metrics_server(_PROCESS_NAME, _logger, metrics_server)
    _logger.info("gadnet-worker: stopped")


def main() -> None:
    bootstrap_environment(_PROCESS_NAME, _logger)

    from api.core.worker_mode import get_worker_mode, is_separate_worker_mode

    if not is_separate_worker_mode():
        _logger.info(
            "gadnet-worker: GADNET_WORKER_MODE=%s — dormant, nothing to run",
            get_worker_mode(),
        )
        return

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        _logger.info("gadnet-worker: interrupted")


if __name__ == "__main__":
    main()
