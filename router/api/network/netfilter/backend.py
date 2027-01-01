from __future__ import annotations

import os
import stat
from typing import Literal

from api.infrastructure.logging.logger_factory import get_module_logger

Backend = Literal["nftables"]

_DEFAULT: Backend = "nftables"
_MARKER_DEFAULT = "/run/gadnet-firewall-backend"
_DEGRADED_FILE = "/run/gadnet-firewall-degraded"
_DEGRADED_WORDS = frozenset({"emergency", "previous", "dnsmasq_no_nftset"})
_WARNED_RETIRED = False

logger = get_module_logger(__name__)


def _normalise(raw: str | None) -> Backend:
    global _WARNED_RETIRED
    value = str(raw or "").strip().lower()
    if value == "iptables" and not _WARNED_RETIRED:
        _WARNED_RETIRED = True
        logger.warning("FIREWALL_BACKEND=iptables is retired; using nftables instead.")
    return _DEFAULT


def configured_backend() -> Backend:
    from api.core.config import _get_system_value

    return _normalise(_get_system_value("FIREWALL_BACKEND", _DEFAULT))


def _marker_path() -> str:
    from api.core.config import _get_system_value

    return str(_get_system_value("FIREWALL_BACKEND_MARKER_PATH", _MARKER_DEFAULT))


def degraded_reasons() -> frozenset[str]:
    try:
        with open(_DEGRADED_FILE, encoding="ascii", errors="replace") as fh:
            return _DEGRADED_WORDS.intersection(fh.read(512).split())
    except OSError:
        return frozenset()


def recorded_backend() -> Backend | None:
    path = _marker_path()
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_uid != 0 and not _is_dev_host():
            return None
        with open(path, encoding="ascii") as fh:
            value = fh.read(32).strip().lower()
            if value in ("nft", "nftables"):
                return _DEFAULT
            return None
    except (OSError, UnicodeDecodeError):
        return None


def _is_dev_host() -> bool:
    from api.core.config import IS_DEVELOPMENT, IS_WINDOWS

    return bool(IS_WINDOWS or IS_DEVELOPMENT)


def firewall_backend() -> Backend:
    return _DEFAULT


def is_nftables() -> bool:
    return True


__all__ = [
    "Backend",
    "configured_backend",
    "firewall_backend",
    "is_nftables",
    "degraded_reasons",
    "recorded_backend",
]
