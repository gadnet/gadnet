#!/usr/bin/env python3

from api.core.db_utils.constants import (
    NON_SENSITIVE_KEY_PREFIXES,
    SENSITIVE_KEY_PREFIXES,
)
from api.network.traffic_accounting.aggregator import CACHE_KEY_PREFIX


def test_cache_prefix_is_sensitive():
    assert CACHE_KEY_PREFIX == "traffic_dashboard_cache:"
    assert any(CACHE_KEY_PREFIX.startswith(p) for p in SENSITIVE_KEY_PREFIXES)
    assert not any(CACHE_KEY_PREFIX.startswith(p) for p in NON_SENSITIVE_KEY_PREFIXES)


def test_db_classifies_cache_key_sensitive():
    from api.core.database import RedisBackend

    backend = RedisBackend.__new__(RedisBackend)
    key = f"{CACHE_KEY_PREFIX}device-abc:download:50"
    assert backend._is_sensitive_key(key) is True
