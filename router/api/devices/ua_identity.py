from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, datetime

from ..core.database import db
from ..core.database_keys import DatabaseKeys
from ..infrastructure.logging.logger_factory import get_module_logger
from .dhcp_fingerprint_db import SOURCE_RANK, SOURCE_USER_AGENT
from .ua_display import _os, _platform_version_major

_logger = get_module_logger(__name__)

_RECORD_INTERVAL_SECONDS = 3600
_RECORDED_PREFIX = "ua_os_recorded:"
_UA_OS_CONFIDENCE = 0.95

_REDUCED_ANDROID_UA = re.compile(r"android 10; k\b", re.IGNORECASE)


def os_from_headers(headers: Mapping[str, str] | None) -> str:
    if not headers:
        return ""
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    user_agent = lowered.get("user-agent", "")
    if not user_agent:
        return ""
    platform_version = lowered.get("sec-ch-ua-platform-version")
    label = _os(user_agent, platform_version)
    if not label:
        return ""
    if label.lower().startswith("android"):
        major = _platform_version_major(platform_version)
        if major is not None:
            return f"Android {major}"
        return "Android" if _REDUCED_ANDROID_UA.search(user_agent) else label
    return label


async def record_user_agent_os(
    client_ip: str | None, headers: Mapping[str, str] | None
) -> bool:
    try:
        os_label = os_from_headers(headers)
        if not os_label or not client_ip:
            return False

        from ..network.utilities import get_mac_from_ip

        mac = await get_mac_from_ip(client_ip, allow_subprocess=False)
        if not mac:
            return False
        mac_key = DatabaseKeys.normalize_mac_for_key(mac)

        throttle_key = f"{_RECORDED_PREFIX}{mac_key}"
        if await db.get(throttle_key):
            return False

        info_key = DatabaseKeys.device_info_key(mac_key)
        info = await db.get(info_key)
        if not isinstance(info, dict):
            return False
        await db.set(throttle_key, {"os": os_label}, expire=_RECORD_INTERVAL_SECONDS)

        current_os = info.get("os")
        current_source = str(info.get("identity_source") or "")
        current_rank = SOURCE_RANK.get(current_source, 0) if current_os else -1
        if current_os and SOURCE_RANK[SOURCE_USER_AGENT] < current_rank:
            return False
        if current_os == os_label and current_source == SOURCE_USER_AGENT:
            return False

        info["os"] = os_label
        info["identity_source"] = SOURCE_USER_AGENT
        info["identity_confidence"] = _UA_OS_CONFIDENCE
        info["identity_updated_at"] = datetime.now(UTC).isoformat()
        await db.set(info_key, info)
        _logger.info(f"UA-OS: {mac_key} os={os_label!r} (was {current_os!r})")
        return True
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"UA-OS: skipped for {client_ip}: {exc}")
        return False


def schedule_user_agent_os(client_ip: str | None, headers: Mapping[str, str]) -> None:
    try:
        import asyncio

        task = asyncio.get_running_loop().create_task(
            record_user_agent_os(client_ip, dict(headers))
        )
        task.add_done_callback(lambda t: t.exception() if not t.cancelled() else None)
    except Exception as exc:  # noqa: BLE001
        _logger.debug(f"UA-OS task not scheduled: {exc}")


__all__ = ["os_from_headers", "record_user_agent_os", "schedule_user_agent_os"]
