from __future__ import annotations

import base64
import json
from typing import Any


def bytes_default(obj: Any) -> Any:
    if isinstance(obj, bytes):
        return {"__bytes__": True, "data": base64.b64encode(obj).decode("ascii")}
    return str(obj)


def bytes_object_hook(dct: dict) -> Any:
    if isinstance(dct, dict) and dct.get("__bytes__") is True:
        return base64.b64decode(dct["data"])
    return dct


def canonical_json(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, default=bytes_default)
    except Exception:  # noqa: BLE001
        return repr(value)


def sync_values_equal(a: Any, b: Any) -> bool:
    return canonical_json(a) == canonical_json(b)


__all__ = [
    "bytes_default",
    "bytes_object_hook",
    "canonical_json",
    "sync_values_equal",
]
