#!/usr/bin/env python3

from __future__ import annotations

import asyncio
from typing import Any

from api.infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

KEYS_ROTATED_CHANNEL = "gadnet:keys:rotated"


def _redis_client() -> Any:
    try:
        from api.core.database import db

        return db.redis_backend.client
    except Exception:
        return None


async def publish_keys_rotated() -> None:
    client = _redis_client()
    if client is None:
        _logger.warning("publish_keys_rotated: no Redis client; signal skipped")
        return
    try:
        await client.publish(KEYS_ROTATED_CHANNEL, "1")
        _logger.info("published keys:rotated signal")
    except Exception as e:  # noqa: BLE001
        _logger.warning(f"publish_keys_rotated failed: {e}")


async def _apply_keys_rotated() -> None:
    from api.infrastructure.persistence.encrypted_file_backend import (
        encrypted_file_backend,
    )
    from api.security.key_manager import key_manager

    key_file = key_manager.key_store_path / "encryption_master.key"
    if not key_file.exists():
        _logger.warning("keys:rotated received but encryption_master key is missing")
        return
    new_key = await asyncio.to_thread(
        key_manager.get_or_create_key, "encryption_master"
    )
    encrypted_file_backend.reload_encryption_key(new_key)


async def keys_rotated_subscriber() -> None:
    backoff = 1.0
    while True:
        client = _redis_client()
        if client is None:
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)
            continue

        pubsub = None
        try:
            pubsub = client.pubsub()
            await pubsub.subscribe(KEYS_ROTATED_CHANNEL)
            backoff = 1.0
            _logger.info(
                "keys:rotated subscriber listening on %s", KEYS_ROTATED_CHANNEL
            )
            from api.core.pubsub_utils import iter_pubsub_messages

            async for _message in iter_pubsub_messages(pubsub):
                try:
                    await _apply_keys_rotated()
                except Exception:
                    _logger.warning("keys:rotated apply failed", exc_info=True)
        except asyncio.CancelledError:
            _logger.debug("keys:rotated subscriber cancelled")
            raise
        except Exception:
            _logger.warning(
                "keys:rotated subscriber error; reconnecting", exc_info=True
            )
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)
        finally:
            if pubsub is not None:
                try:
                    await pubsub.aclose()
                except Exception:
                    try:
                        await pubsub.close()
                    except Exception:
                        _logger.debug("keys:rotated pubsub close failed", exc_info=True)
