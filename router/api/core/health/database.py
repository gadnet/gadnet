#!/usr/bin/env python3

import time
from datetime import UTC, datetime
from typing import Any

from ...infrastructure.logging.logger_factory import get_module_logger
from ..database import db


async def check_database_health() -> dict[str, Any]:
    db_start = time.time()

    try:
        test_key = f"health_check_{int(time.time())}"
        test_data = {"timestamp": datetime.now(UTC).isoformat(), "test": True}

        await db.set(test_key, test_data, expire=10)

        test_value = await db.get(test_key)

        await db.delete(test_key)

        db_latency = (time.time() - db_start) * 1000

        cb_status = db.get_circuit_breaker_status()

        if not test_value or test_value.get("test") != True:
            return {
                "status": "unhealthy",
                "latency_ms": db_latency,
                "error": "Database read/write test failed",
                "circuit_breaker": cb_status,
                "timestamp": datetime.now(UTC).isoformat(),
            }

        breaker_open = isinstance(cb_status, dict) and cb_status.get("state") == "open"
        if db_latency > 1000 or breaker_open:
            status = "degraded"
        else:
            status = "healthy"

        return {
            "status": status,
            "latency_ms": round(db_latency, 2),
            "circuit_breaker": cb_status,
            "operations_tested": ["set", "get", "delete"],
            "timestamp": datetime.now(UTC).isoformat(),
        }

    except Exception as e:
        db_latency = (time.time() - db_start) * 1000

        get_module_logger(__name__).error(f"Database health check failed: {e}")

        return {
            "status": "unhealthy",
            "latency_ms": round(db_latency, 2),
            "error": str(e),
            "error_type": type(e).__name__,
            "timestamp": datetime.now(UTC).isoformat(),
            "recommendations": [
                "Check database connectivity",
                "Verify Redis/SQLite services are running",
                "Check system logs for details",
            ],
        }


async def check_redis_health() -> dict[str, Any]:
    try:
        if not db.use_redis:
            return {
                "status": "disabled",
                "available": False,
                "reason": "redis_disabled",
            }

        redis_start = time.time()

        await db.redis_backend._connect()
        await db.redis_backend.client.ping()

        test_key = f"redis_health:{int(time.time())}"
        await db.redis_backend.set(test_key, "test", expire=10)
        test_value = await db.redis_backend.get(test_key)
        await db.redis_backend.delete(test_key)

        redis_latency = (time.time() - redis_start) * 1000

        return {
            "status": "healthy" if test_value == "test" else "unhealthy",
            "latency_ms": round(redis_latency, 2),
            "available": True,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    except Exception as e:
        get_module_logger(__name__).error(f"Redis health check failed: {e}")

        return {
            "status": "unhealthy",
            "available": False,
            "error": str(e),
            "timestamp": datetime.now(UTC).isoformat(),
        }


async def check_sqlite_health() -> dict[str, Any]:
    return {"status": "healthy", "message": "Not applicable (Redis-based)"}


__all__ = [
    "check_database_health",
    "check_redis_health",
    "check_sqlite_health",
]
