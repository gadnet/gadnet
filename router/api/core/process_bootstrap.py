from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys
from typing import Any


def bootstrap_environment(process_name: str, logger: logging.Logger) -> None:
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    from api.core.process_identity import set_process_role

    set_process_role(process_name)

    from api.core.startup_state import StartupPhase, get_phase, set_phase

    if get_phase().value < StartupPhase.ENV_LOADED.value:
        set_phase(StartupPhase.ENV_LOADING)
        from api.infrastructure.configuration.env_initializer import (
            initialize_secure_environment,
        )

        if not initialize_secure_environment():
            logger.critical(
                "%s fatal: failed to initialize secure environment (secrets missing)",
                process_name,
            )
            sys.exit(1)
        set_phase(StartupPhase.ENV_LOADED)

    logging.basicConfig(level=logging.INFO)
    logger.info("%s: environment loaded (PID %d)", process_name, os.getpid())

    if get_phase().value < StartupPhase.CONFIG_READY.value:
        set_phase(StartupPhase.CONFIG_INITIALIZING)
        import api.core.config as config_module

        config_module.config = config_module.get_config()
        set_phase(StartupPhase.CONFIG_READY)

    from api.i18n import init_i18n

    init_i18n()

    from api.core import database

    database.set_db(database.get_db())
    logger.info("%s: config + i18n + database ready", process_name)


def start_metrics_server(
    process_name: str,
    logger: logging.Logger,
    *,
    port_key: str,
    addr_key: str,
    default_port: int,
) -> Any:
    from api.core.config import _get_system_value

    try:
        port = int(_get_system_value(port_key, default_port, int))
    except Exception:
        port = default_port
    if port <= 0:
        logger.info("%s: metrics listener disabled (port=%d)", process_name, port)
        return None

    addr = _get_system_value(addr_key, "127.0.0.1", str)
    try:
        from prometheus_client import start_http_server

        from api.monitoring.metrics import registry

        result = start_http_server(port, addr=addr, registry=registry)
        logger.info("%s: metrics listener on %s:%d/metrics", process_name, addr, port)
        return result
    except Exception as exc:
        logger.warning("%s: metrics listener failed to start: %s", process_name, exc)
        return None


def stop_metrics_server(
    process_name: str, logger: logging.Logger, server_handle: Any
) -> None:
    if server_handle is None:
        return
    server = server_handle[0] if isinstance(server_handle, tuple) else server_handle
    try:
        shutdown = getattr(server, "shutdown", None)
        if callable(shutdown):
            shutdown()
    except Exception as exc:
        logger.warning("%s: metrics listener stop failed: %s", process_name, exc)


def install_stop_event() -> asyncio.Event:
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass
    return stop_event
