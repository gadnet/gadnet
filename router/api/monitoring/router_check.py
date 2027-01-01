#!/usr/bin/env python3

import asyncio
import platform

from ..infrastructure.logging.logger_factory import get_module_logger


async def check_router_status() -> str:
    try:
        from ..network.gateway_detector import gateway_detector

        gw = await gateway_detector.get_cached_gateway()
        target_ip = gw.gateway_ip if gw else None
        if not target_ip:
            return "unknown"

        if platform.system().lower() == "windows":
            cmd = ["ping", "-n", "1", "-w", "1000", target_ip]
        else:
            cmd = ["ping", "-c", "1", "-W", "1", target_ip]

        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        await asyncio.wait_for(proc.communicate(), timeout=2.0)
        return "online" if proc.returncode == 0 else "offline"

    except TimeoutError:
        return "offline"
    except Exception as e:
        get_module_logger(__name__).warning(f"Router status check failed: {e}")
        return "unknown"
