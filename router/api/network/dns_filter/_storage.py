from collections.abc import Callable
from typing import Any, TypeVar

from ...core.database import db
from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

ModelT = TypeVar("ModelT")


async def save_model(key: str, model: Any) -> None:
    if await db.set(key, model.model_dump(mode="json")) is not True:
        raise RuntimeError("DNS model persistence was not confirmed")


async def scan_and_load(
    pattern: str,
    model_class: Callable[..., ModelT],
    *,
    filter_fn: Callable[[ModelT], bool] | None = None,
    key_filter: Callable[[str], bool] | None = None,
    sort_key: Callable[[ModelT], Any] | None = None,
    log_label: str = "entry",
    scan_count: int = 500,
    require_complete: bool = False,
    primary_only: bool = False,
) -> list[ModelT]:
    if not 1 <= scan_count <= 1000:
        raise ValueError("scan_count must be between 1 and 1000")
    items: list[ModelT] = []
    cursor = 0
    visited_cursors: set[int] = set()
    seen_keys: set[str] = set()
    scan = db.scan_primary if primary_only else db.scan
    while True:
        if require_complete:
            if cursor in visited_cursors:
                raise RuntimeError("DNS record scan repeated a cursor")
            visited_cursors.add(cursor)
        new_cursor, keys = await scan(cursor=cursor, match=pattern, count=scan_count)
        if key_filter is not None:
            keys = [k for k in keys if key_filter(k)]
        if require_complete:
            unique = dict.fromkeys(key for key in keys if key not in seen_keys)
            seen_keys.update(unique)
            keys = list(unique)
        for offset in range(0, len(keys), 100):
            batch_keys = keys[offset : offset + 100]
            mget = db.mget_primary if primary_only else db.mget
            values = await mget(batch_keys)
            if require_complete and len(values) != len(batch_keys):
                raise RuntimeError("DNS record scan returned an incomplete value batch")
            for key, data in zip(batch_keys, values, strict=False):
                instance = _load_scanned_model(
                    key, data, model_class, require_complete, log_label
                )
                if instance is None:
                    continue
                if filter_fn is not None and not filter_fn(instance):
                    continue
                items.append(instance)
        cursor = new_cursor
        if cursor == 0:
            break
    if sort_key is not None:
        items.sort(key=sort_key)
    return items


def _load_scanned_model(
    key: str,
    data: Any,
    model_class: Callable[..., ModelT],
    require_complete: bool,
    log_label: str,
) -> ModelT | None:
    if not data:
        if require_complete:
            raise RuntimeError("DNS record scan could not read a matched key")
        return None
    try:
        return model_class(**data)
    except Exception as exc:
        if require_complete:
            raise RuntimeError("DNS record scan found an invalid value") from exc
        _logger.warning("Skipping corrupted %s %s: %s", log_label, key, exc)
        return None


__all__ = ("save_model", "scan_and_load")
