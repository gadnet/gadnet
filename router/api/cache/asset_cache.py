#!/usr/bin/env python3

import asyncio
import base64
import hashlib
import mimetypes
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path

from fastapi import Request, Response
from fastapi.responses import Response as FastAPIResponse

from ..infrastructure.logging.logger_factory import get_module_logger
from .advanced_cache import CacheLevel, CacheStrategy, advanced_cache
from .conditional import if_none_match_matches

_audit_silent_logger = get_module_logger(__name__)

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


class AssetCacheMiddleware:

    def __init__(
        self,
        static_dir: str | Path = STATIC_DIR,
        max_age: int = 86400,
        version_header: str = "X-Asset-Version",
    ):

        self.static_dir = Path(static_dir)
        self.max_age = max_age
        self.version_header = version_header

        self.asset_metadata: dict[str, dict] = {}

        self.etag_cache: dict[str, str] = {}

        self._asset_keys: dict[str, set[str]] = {}

    async def __call__(self, request: Request, call_next):
        if not request.url.path.startswith("/static/"):
            return await call_next(request)

        try:
            return await self._handle_static_request(request)
        except Exception as e:
            get_module_logger(__name__).error(f"Asset cache error: {e}")
            return await call_next(request)

    async def _handle_static_request(self, request: Request) -> FastAPIResponse:
        file_path = request.url.path[8:]
        full_path = self.static_dir / file_path

        if not full_path.exists() or not full_path.is_file():
            return Response(status_code=404, content="File not found")

        try:
            full_path.resolve().relative_to(self.static_dir.resolve())
        except ValueError:
            get_module_logger(__name__).warning(
                f"Attempted access outside static directory: {file_path}"
            )
            return Response(status_code=403, content="Access denied")

        file_stat = full_path.stat()
        file_size = file_stat.st_size
        last_modified = datetime.fromtimestamp(file_stat.st_mtime, UTC)

        etag = await self._generate_etag(full_path, last_modified, file_size)

        headers = {
            "ETag": f'W/"{etag}"',
            "Last-Modified": last_modified.strftime("%a, %d %b %Y %H:%M:%S GMT"),
            "Cache-Control": f"public, max-age={self.max_age}",
            "Expires": (datetime.now(UTC) + timedelta(seconds=self.max_age)).strftime(
                "%a, %d %b %Y %H:%M:%S GMT"
            ),
            self.version_header: etag[:8],
        }

        client_etag = request.headers.get("If-None-Match")
        if client_etag is not None:
            if if_none_match_matches(client_etag, etag):
                return Response(status_code=304, headers=headers)
        else:
            if_modified_since = request.headers.get("If-Modified-Since")
            if if_modified_since:
                try:
                    client_time = self._parse_http_date(if_modified_since)
                    if last_modified.replace(microsecond=0) <= client_time:
                        return Response(status_code=304, headers=headers)
                except (ValueError, TypeError) as _silent_err:
                    _audit_silent_logger.debug(
                        f"silent_except: {type(_silent_err).__name__}: {_silent_err!r}"
                    )

        file_content, content_encoding = await self._get_file_content(
            full_path, file_path
        )

        if file_content is None:
            return Response(status_code=500, content="Internal server error")

        content_type, _ = mimetypes.guess_type(str(full_path))
        if content_type is None:
            content_type = "application/octet-stream"

        if content_encoding:
            headers["Content-Encoding"] = content_encoding
            headers["Vary"] = "Accept-Encoding"

        if content_type in ["text/css", "text/javascript", "application/javascript"]:
            headers["X-Content-Type-Options"] = "nosniff"

        return Response(content=file_content, media_type=content_type, headers=headers)

    @staticmethod
    def _parse_http_date(value: str) -> datetime:
        try:
            parsed = parsedate_to_datetime(value)
        except (TypeError, ValueError):
            parsed = datetime.fromisoformat(value.replace("GMT", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed

    def _versioned_cache_key(self, full_path: Path, file_path: str) -> str:
        try:
            _st = full_path.stat()
            _version = f"{_st.st_mtime_ns}:{_st.st_size}"
        except OSError:
            _version = "0"
        return f"asset:{file_path}:{_version}"

    async def _get_file_content(
        self, full_path: Path, file_path: str
    ) -> tuple[bytes | None, str | None]:
        cache_key = self._versioned_cache_key(full_path, file_path)

        try:
            try:
                cached_content = await advanced_cache.get(cache_key, CacheLevel.MEMORY)
                if cached_content:
                    content_data = cached_content
                    if isinstance(content_data, dict):
                        content_b64 = content_data.get("content_b64")
                        if content_b64 is not None:
                            return base64.b64decode(content_b64), content_data.get(
                                "encoding"
                            )
            except Exception as cache_error:
                get_module_logger(__name__).warning(
                    f"Cache error for {file_path}, falling back to disk: {cache_error}"
                )

            def _read_file_sync(path: Path) -> bytes:
                with open(path, "rb") as f:
                    return f.read()

            content = await asyncio.to_thread(_read_file_sync, full_path)

            final_content = content
            final_encoding = None

            cache_data = {
                "content_b64": base64.b64encode(final_content).decode("ascii"),
                "encoding": final_encoding,
                "original_size": len(content),
                "compressed_size": len(final_content),
                "compression_ratio": 1.0,
            }

            content_type, _ = mimetypes.guess_type(str(full_path))
            try:
                stored = await advanced_cache.set(
                    cache_key,
                    cache_data,
                    ttl=self.max_age,
                    cache_level=CacheLevel.MEMORY,
                    strategy=CacheStrategy.WRITE_TO_LEVEL,
                    tags=["assets", "static", f"type:{content_type or 'unknown'}"],
                )
                if stored:
                    self._asset_keys.setdefault(file_path, set()).add(cache_key)
            except Exception as cache_error:
                get_module_logger(__name__).warning(
                    f"Cache write failed for {file_path}: {cache_error}"
                )

            return final_content, final_encoding

        except Exception as e:
            get_module_logger(__name__).error(f"Error reading file {file_path}: {e}")
            return None, None

    async def _generate_etag(
        self, file_path: Path, last_modified: datetime, file_size: int
    ) -> str:
        etag_key = f"etag:{file_path}:{file_size}:{last_modified.timestamp()}"

        if etag_key in self.etag_cache:
            return self.etag_cache[etag_key]

        etag_data = f"{file_path}:{file_size}:{last_modified.timestamp()}"
        etag = hashlib.md5(etag_data.encode(), usedforsecurity=False).hexdigest()

        self.etag_cache[etag_key] = etag
        return etag

    async def preload_critical_assets(self, asset_list: list):
        get_module_logger(__name__).info(
            f"Preloading {len(asset_list)} critical assets..."
        )

        async def preload_single(asset_path: str):
            try:
                full_path = self.static_dir / asset_path
                if full_path.exists():
                    await self._get_file_content(full_path, asset_path)
                    get_module_logger(__name__).debug(f"Preloaded asset: {asset_path}")
            except Exception as e:
                get_module_logger(__name__).warning(
                    f"Failed to preload asset {asset_path}: {e}"
                )

        await asyncio.gather(*[preload_single(asset) for asset in asset_list])

        get_module_logger(__name__).info("Critical asset preloading completed")

    async def invalidate_asset_cache(self, asset_path: str | None = None):
        if asset_path:
            keys = self._asset_keys.pop(asset_path, set())
            keys.add(
                self._versioned_cache_key(self.static_dir / asset_path, asset_path)
            )
            for cache_key in keys:
                await advanced_cache.delete(cache_key)

            etag_prefix = f"etag:{self.static_dir / asset_path}:"
            for etag_key in [k for k in self.etag_cache if k.startswith(etag_prefix)]:
                self.etag_cache.pop(etag_key, None)

            get_module_logger(__name__).info(
                f"Invalidated cache for asset: {asset_path}"
            )
        else:
            await advanced_cache.invalidate_by_tags(["assets", "static"])
            self.etag_cache.clear()
            self._asset_keys.clear()

            get_module_logger(__name__).info("Invalidated all asset caches")


CRITICAL_ASSETS = [
    "css/design-system.css",
    "css/main.css",
    "js/theme-manager.js",
    "js/shared-auth.js",
    "manifest.json",
    "images/gadnet-logo-192x192.png",
    "images/gadnet-logo-512x512.png",
]

asset_cache_middleware = AssetCacheMiddleware()
