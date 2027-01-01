#!/usr/bin/env python3

from .retry import DEFAULT_BASE_DELAY, DEFAULT_MAX_ATTEMPTS, is_redis_watch_error

__all__ = [
    "is_redis_watch_error",
    "DEFAULT_MAX_ATTEMPTS",
    "DEFAULT_BASE_DELAY",
]
