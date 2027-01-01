import hashlib
import json

from fastapi import Response
from pydantic_core import to_json
from starlette.responses import JSONResponse


class FastJSONResponse(JSONResponse):

    def render(self, content: object) -> bytes:
        return to_json(content, inf_nan_mode="null")


_DefaultJSONResponse: type[Response] = FastJSONResponse


def add_cache_headers(
    response: Response,
    max_age: int = 30,
    stale_while_revalidate: int = 60,
    private: bool = True,
) -> None:
    cache_type = "private" if private else "public"
    response.headers["Cache-Control"] = (
        f"{cache_type}, max-age={max_age}, "
        f"stale-while-revalidate={stale_while_revalidate}"
    )
    response.headers["Vary"] = "Cookie, Authorization"


def generate_etag(data: dict | list | str) -> str:
    if isinstance(data, (dict, list)):
        content = json.dumps(data, sort_keys=True, default=str)
    else:
        content = str(data)

    hash_value = hashlib.md5(content.encode(), usedforsecurity=False).hexdigest()[:16]
    return f'W/"{hash_value}"'


def create_cached_response(
    data: dict,
    max_age: int = 30,
    stale_while_revalidate: int = 60,
    include_etag: bool = True,
) -> Response:
    headers = {
        "Cache-Control": f"private, max-age={max_age}, stale-while-revalidate={stale_while_revalidate}",
        "Vary": "Cookie, Authorization",
    }

    if include_etag:
        headers["ETag"] = generate_etag(data)

    return _DefaultJSONResponse(content=data, headers=headers)


class CachePresets:

    DASHBOARD = {"max_age": 30, "stale_while_revalidate": 60}

    CONFIG = {"max_age": 300, "stale_while_revalidate": 600}

    REALTIME = {"max_age": 5, "stale_while_revalidate": 10}

    NO_CACHE = {"max_age": 0, "stale_while_revalidate": 0}
