#!/usr/bin/env python3

DEFAULT_MAX_ATTEMPTS = 5
DEFAULT_BASE_DELAY = 0.05


def is_redis_watch_error(exc: Exception) -> bool:
    error_str = str(exc).upper()
    return "WATCH" in error_str or "MODIFIED" in error_str.upper()
