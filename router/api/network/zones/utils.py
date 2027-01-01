#!/usr/bin/env python3

import asyncio
import ipaddress
import os
from collections.abc import Coroutine
from typing import Any, TypeVar

from api.infrastructure.logging.logger_factory import get_module_logger

from ...infrastructure.logging.logger_factory import get_logger
from ...infrastructure.system.command_executor import CommandExecutor

_audit_silent_logger = get_module_logger(__name__)
_logger = get_logger(__name__)

IP_COMMAND_PATH = "/sbin/ip"
FLAT_HOSTS_RECONCILE_PENDING = "pending"


def flat_hosts_reconcile_key(zone_id: str) -> str:
    return f"reconciler:zone_hash:{zone_id}"


def ip_in_range(ip: str, start: str, end: str) -> bool:
    try:
        return (
            ipaddress.IPv4Address(start)
            <= ipaddress.IPv4Address(ip)
            <= ipaddress.IPv4Address(end)
        )
    except ValueError:
        _logger.error(
            f"Unparseable IP in range check: "
            f"ip={ip!r}, start={start!r}, end={end!r} — rejecting as out-of-range"
        )
        return False


def ipv6_in_subnet(ip: str, subnet: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        net = ipaddress.ip_network(subnet, strict=False)
        return addr in net
    except ValueError:
        _logger.error(
            f"Unparseable IPv6 in subnet check: "
            f"ip={ip!r}, subnet={subnet!r} — rejecting as out-of-subnet"
        )
        return False


_WriteResult = TypeVar("_WriteResult")


async def _finish_zone_write(
    operation: Coroutine[Any, Any, _WriteResult],
) -> _WriteResult:
    write = asyncio.create_task(operation)
    interruption = None
    try:
        while True:
            try:
                return await asyncio.shield(write)
            except asyncio.CancelledError as exc:
                if write.cancelled():
                    raise
                interruption = exc
    finally:
        if interruption is not None:
            raise interruption


def _safe_unlink(filepath: str | None) -> None:
    if filepath:
        try:
            os.unlink(filepath)
        except OSError as _silent_err:
            _audit_silent_logger.debug(
                f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
            )


async def _execute_validated_command(
    cmd: list[str], ignore_errors: bool = False
) -> tuple[int, str, str]:
    result = await CommandExecutor.execute_validated_command(
        cmd=cmd, command_type="network", ignore_errors=ignore_errors, timeout_seconds=30
    )

    return result.return_code, result.stdout, result.stderr


__all__ = [
    "IP_COMMAND_PATH",
    "_execute_validated_command",
    "_safe_unlink",
    "ip_in_range",
    "ipv6_in_subnet",
]
