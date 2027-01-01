from __future__ import annotations

import json
import os
import re
from typing import Any

from ...core.config import _get_system_value, _printing_overlay_path

_KNOBS_FILE = "mdns_knobs.json"

ALLOWED_AVAHI_LOG_LEVELS = frozenset({"debug", "info", "notice", "warn", "err"})
DROP_LOG_LIMIT_PATTERN = re.compile(r"^[1-9]\d*/(sec|min|hour|day)$")

DEFAULTS: dict[str, str] = {
    "avahi_log_level": "warn",
    "mdns_filter_drop_log_limit": "5/min",
    "cast_receiver_tcp_ports": "8008,8009,7000,5000,8060",
    "cast_receiver_udp_ports": "5353,1900,3722,6000",
}

_SYSCONF_KEY = {
    "avahi_log_level": "AVAHI_LOG_LEVEL",
    "mdns_filter_drop_log_limit": "MDNS_FILTER_DROP_LOG_LIMIT",
    "cast_receiver_tcp_ports": "CAST_RECEIVER_TCP_PORTS",
    "cast_receiver_udp_ports": "CAST_RECEIVER_UDP_PORTS",
}


def knobs_override_path() -> str:
    return os.environ.get(
        "MDNS_KNOBS_OVERRIDE_PATH", _printing_overlay_path(_KNOBS_FILE)
    )


def resolve_mdns_knobs() -> dict[str, Any]:
    values = {
        key: str(_get_system_value(_SYSCONF_KEY[key], default))
        for key, default in DEFAULTS.items()
    }
    source = "system.conf"

    path = knobs_override_path()
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as fh:
                overrides = json.load(fh)
        except (OSError, ValueError):
            return {"values": values, "source": source}
        if isinstance(overrides, dict):
            for key in values:
                candidate = overrides.get(key)
                if isinstance(candidate, str) and candidate.strip():
                    values[key] = candidate
                    source = "override"
    return {"values": values, "source": source}


def avahi_log_level() -> str:
    return resolve_mdns_knobs()["values"]["avahi_log_level"]


def mdns_filter_drop_log_limit() -> str:
    return resolve_mdns_knobs()["values"]["mdns_filter_drop_log_limit"]


__all__ = [
    "DEFAULTS",
    "avahi_log_level",
    "knobs_override_path",
    "mdns_filter_drop_log_limit",
    "resolve_mdns_knobs",
]
