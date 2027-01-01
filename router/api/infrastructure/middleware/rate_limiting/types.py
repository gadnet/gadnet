#!/usr/bin/env python3

from enum import Enum


def parse_numeric_rate_limit(raw: str, default: tuple[int, int]) -> tuple[int, int]:
    try:
        count, window = (int(part) for part in raw.split("/", 1))
    except (TypeError, ValueError):
        return default
    if count < 1 or window < 1:
        return default
    return count, window


def parse_rate_limit(rate_str: str) -> tuple[int, int]:
    parts = rate_str.strip().split("/")
    if len(parts) != 2:
        return (5, 60)
    try:
        count = int(parts[0])
    except ValueError:
        return (5, 60)
    unit = parts[1].strip().lower()
    if unit.isdigit() and int(unit) > 0:
        return (count, int(unit))
    unit_map = {
        "second": 1,
        "sec": 1,
        "s": 1,
        "minute": 60,
        "min": 60,
        "m": 60,
        "hour": 3600,
        "h": 3600,
        "day": 86400,
        "d": 86400,
    }
    seconds = unit_map.get(unit, 60)
    return (count, seconds)


class RateLimitStatus(Enum):

    ALLOWED = "allowed"
    LIMITED = "limited"
    BLOCKED = "blocked"
