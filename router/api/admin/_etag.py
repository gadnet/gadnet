from __future__ import annotations

import hashlib
import json
from typing import Any

from fastapi import Request, Response

from ..cache.conditional import if_none_match_matches
from ..core.config import _get_system_value


def _cache_control() -> str:
    try:
        max_age = max(0, int(_get_system_value("DASHBOARD_ETAG_MAX_AGE_SEC", 0, int)))
    except (TypeError, ValueError):
        max_age = 0
    return f"private, max-age={max_age}, must-revalidate"


ETAG_CACHE_CONTROL = _cache_control()


def make_etag(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f'W/"{digest}"'


def maybe_304(request: Request, etag: str) -> Response | None:
    if if_none_match_matches(request.headers.get("if-none-match"), etag):
        return Response(
            status_code=304,
            headers={"ETag": etag, "Cache-Control": ETAG_CACHE_CONTROL},
        )
    return None


def apply_etag_headers(response: Response, etag: str) -> None:
    response.headers["ETag"] = etag
    response.headers["Cache-Control"] = ETAG_CACHE_CONTROL
