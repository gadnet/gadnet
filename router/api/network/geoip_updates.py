from __future__ import annotations

import asyncio
import json
import os
import shutil
import tarfile
import tempfile
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Final

import aiohttp

from ..core.config import _data_subpath, _get_system_value
from ..infrastructure.logging.logger_factory import get_module_logger
from ..infrastructure.security.crypto_utils import CryptoUtils
from ..infrastructure.security.url_validator import make_hardened_aiohttp_connector
from .geoip_service import GEOIP_DB_PATH, geoip_service

DOWNLOAD_URL = (
    "https://download.maxmind.com/geoip/databases/GeoLite2-Country/download"
    "?suffix=tar.gz"
)
DEFAULT_INTERVAL_HOURS: Final = 12
_PURPOSE = "maxmind-country-update-v1"
_logger = get_module_logger(__name__)
update_lock = asyncio.Lock()


@dataclass(frozen=True, repr=False)
class UpdateSettings:
    account_id: str
    license_key: str
    interval_hours: int = DEFAULT_INTERVAL_HOURS
    last_check: int | None = None
    result: str | None = None
    retry_until: int = 0

    @property
    def next_check(self) -> int:
        if self.last_check is None:
            return 0
        return max(self.last_check + self.interval_hours * 3600, self.retry_until)


class DownloadError(Exception):
    def __init__(self, status: int | None = None, retry_until: int = 0):
        super().__init__("MaxMind database request failed")
        self.status = status
        self.retry_until = retry_until


def _settings_path() -> Path:
    return Path(_data_subpath("geoip-country-update.enc"))


def load_settings() -> UpdateSettings | None:
    try:
        sealed = _settings_path().read_text(encoding="ascii")
    except FileNotFoundError:
        return None
    meta: dict = {}
    raw = CryptoUtils.decrypt_data(sealed, meta_out=meta)
    if raw == sealed or meta.get("legacy_plaintext"):
        raise ValueError("Unsealed GeoIP update settings")
    payload = json.loads(raw)
    if payload.pop("purpose", None) != _PURPOSE:
        raise ValueError("Invalid GeoIP update settings")
    return UpdateSettings(**payload)


def save_settings(settings: UpdateSettings) -> None:
    raw = json.dumps({"purpose": _PURPOSE, **asdict(settings)})
    sealed = CryptoUtils.encrypt_data(raw)
    if sealed == raw:
        raise ValueError("GeoIP credential encryption unavailable")
    path = _settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as result:
            result.write(sealed)
            result.flush()
            os.fsync(result.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def forget_settings() -> None:
    _settings_path().unlink(missing_ok=True)


def settings_status(settings: UpdateSettings | None) -> dict:
    return {
        "enabled": settings is not None,
        "account_id": settings.account_id if settings else None,
        "interval_hours": (
            settings.interval_hours if settings else DEFAULT_INTERVAL_HOURS
        ),
        "last_check": settings.last_check if settings else None,
        "next_check": (settings.next_check or None) if settings else None,
        "result": settings.result if settings else None,
    }


def max_download_size() -> int:
    return _get_system_value("GEOIP_MAX_UPLOAD_SIZE_MB", 10, int) * 1024 * 1024


def _http_time(value: str | None) -> int | None:
    if value:
        try:
            stamp = parsedate_to_datetime(value)
            if stamp.tzinfo is not None:
                return int(stamp.timestamp())
        except (ValueError, TypeError, OverflowError):
            pass
    return None


def _check_response(response: aiohttp.ClientResponse) -> None:
    if response.status == 200:
        return
    retry = response.headers.get("Retry-After", "")[:128]
    retry_until = (
        int(time.time()) + int(retry)
        if retry.isascii() and retry.isdecimal()
        else _http_time(retry) or 0
    )
    raise DownloadError(response.status, retry_until)


def extract_mmdb(tar_path: str, destination: Path, size_limit: int) -> str | None:
    temporary = None
    try:
        with tarfile.open(tar_path, "r:gz") as archive:
            for member in archive:
                if (
                    Path(member.name).name != destination.name
                    or not member.isfile()
                    or not 0 < member.size <= size_limit
                ):
                    continue
                destination.parent.mkdir(parents=True, exist_ok=True)
                fd, temporary = tempfile.mkstemp(suffix=".mmdb", dir=destination.parent)
                with os.fdopen(fd, "wb") as target:
                    source = archive.extractfile(member)
                    if source is None:
                        raise tarfile.ExtractError("Database member is unreadable")
                    with source:
                        shutil.copyfileobj(source, target)
                return temporary
    except (tarfile.TarError, OSError):
        if temporary:
            Path(temporary).unlink(missing_ok=True)
    return None


def _installed_mtime(destination: Path) -> float:
    try:
        return destination.stat().st_mtime
    except FileNotFoundError:
        return 0


def _validate_database(path: str) -> None:
    from geoip2.database import Reader
    from maxminddb.errors import InvalidDatabaseError

    try:
        with Reader(path) as reader:
            if reader.metadata().database_type != "GeoLite2-Country":
                raise DownloadError()
    except (InvalidDatabaseError, ValueError):
        raise DownloadError() from None


async def download_database(
    account_id: str,
    license_key: str,
    destination: Path,
    size_limit: int,
    *,
    only_new: bool = False,
    connector: Callable = make_hardened_aiohttp_connector,
) -> bool:
    archive_path = candidate = None
    request = {
        "auth": aiohttp.BasicAuth(account_id, license_key),
        "timeout": aiohttp.ClientTimeout(total=120),
    }
    try:
        async with aiohttp.ClientSession(connector=connector()) as session:
            release = None
            if only_new:
                async with session.head(
                    DOWNLOAD_URL, allow_redirects=True, **request
                ) as response:
                    _check_response(response)
                    release = _http_time(response.headers.get("Last-Modified"))
                    if release is None:
                        raise DownloadError()
                    if release <= _installed_mtime(destination):
                        return False

            async with session.get(DOWNLOAD_URL, **request) as response:
                _check_response(response)
                downloaded_release = _http_time(response.headers.get("Last-Modified"))
                if (
                    only_new
                    and downloaded_release
                    and downloaded_release <= _installed_mtime(destination)
                ):
                    return False
                fd, archive_path = tempfile.mkstemp(suffix=".tar.gz")
                with os.fdopen(fd, "wb") as archive:
                    total = 0
                    async for chunk in response.content.iter_chunked(8192):
                        total += len(chunk)
                        if total > size_limit:
                            raise DownloadError()
                        archive.write(chunk)
            candidate = await asyncio.to_thread(
                extract_mmdb, archive_path, destination, size_limit
            )
            if not candidate:
                raise DownloadError()
            await asyncio.to_thread(_validate_database, candidate)
            modified = downloaded_release or release
            if modified is not None:
                os.utime(candidate, (modified, modified))
            os.replace(candidate, destination)
            return True
    finally:
        if archive_path:
            Path(archive_path).unlink(missing_ok=True)
        if candidate:
            Path(candidate).unlink(missing_ok=True)


async def run_due_update() -> None:
    async with update_lock:
        settings = await asyncio.to_thread(load_settings)
        now = int(time.time())
        if not settings or now < settings.next_check:
            return

        settings = replace(settings, last_check=now, result="checking", retry_until=0)
        await asyncio.to_thread(save_settings, settings)
        try:
            updated = await download_database(
                settings.account_id,
                settings.license_key,
                GEOIP_DB_PATH,
                max_download_size(),
                only_new=True,
            )
            if updated:
                await geoip_service.reinitialize()
            result = replace(settings, result="updated" if updated else "current")
        except DownloadError as exc:
            result = replace(
                settings,
                result="credentials" if exc.status in {401, 403} else "failed",
                retry_until=exc.retry_until,
            )
        except (OSError, aiohttp.ClientError, TimeoutError, ValueError) as exc:
            _logger.warning("Scheduled GeoIP update failed (%s)", type(exc).__name__)
            result = replace(settings, result="failed")
        await asyncio.to_thread(save_settings, result)


async def update_loop() -> None:
    while True:
        await asyncio.sleep(60)
        try:
            await run_due_update()
        except Exception as exc:
            _logger.warning("GeoIP update loop failed (%s)", type(exc).__name__)
