from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from api.core.config import _get_system_value

if TYPE_CHECKING:
    from api.updates.manifest import UpdateClient
    from api.updates.models import ClientApp, Manifest

logger = logging.getLogger(__name__)

INDEX_FILENAME = "index.json"
SIGNATURE_SUFFIX = ".sig.json"
KEEP_VERSIONS = 2

MEDIA_TYPES = {
    "apk": "application/vnd.android.package-archive",
    "msi": "application/x-msi",
    "msix": "application/msix",
    "exe": "application/vnd.microsoft.portable-executable",
}

_sync_lock = asyncio.Lock()
_poll_refresh: asyncio.Task | None = None
_poll_refresh_at = 0.0
_REFRESH_MINUTES_DEFAULT = 30


def _refresh_minutes() -> int:
    try:
        value = int(
            _get_system_value(
                "CLIENT_APPS_REFRESH_MINUTES", _REFRESH_MINUTES_DEFAULT, int
            )
        )
    except (TypeError, ValueError):
        value = _REFRESH_MINUTES_DEFAULT
    return max(0, value)


def _last_check_age_seconds() -> float | None:
    from api.core.config import get_config
    from api.updates import state as update_state

    current = update_state.load(get_config().updates.STAGING_DIR)
    raw = current.last_success_at
    if not raw:
        return None
    try:
        at = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if at.tzinfo is None:
        at = at.replace(tzinfo=UTC)
    return (datetime.now(UTC) - at).total_seconds()


def maybe_refresh_from_poll() -> bool:
    global _poll_refresh, _poll_refresh_at
    minutes = _refresh_minutes()
    if minutes <= 0 or not client_apps_enabled():
        return False
    if _poll_refresh is not None and not _poll_refresh.done():
        return False
    if time.monotonic() - _poll_refresh_at < minutes * 60 and _poll_refresh_at:
        return False
    try:
        age = _last_check_age_seconds()
    except Exception as exc:  # noqa: BLE001
        logger.debug("client apps: last check unknown: %s", exc)
        return False
    if age is not None and age < minutes * 60:
        return False
    _poll_refresh_at = time.monotonic()

    async def _run() -> None:
        from api.updates.checker import run_update_check

        try:
            await run_update_check(triggered_by="browser_apps_poll")
        except Exception as exc:  # noqa: BLE001
            logger.info("client apps: poll-triggered update check failed: %s", exc)

    _poll_refresh = asyncio.get_running_loop().create_task(
        _run(), name="gadnet_client_apps_refresh"
    )
    logger.info("client apps: update check started by an app's update poll")
    return True


def client_apps_enabled() -> bool:
    return str(_get_system_value("CLIENT_APPS_ENABLED", "true")).lower() == "true"


def client_apps_dir() -> Path:
    return Path(
        str(_get_system_value("CLIENT_APPS_DIR", "/var/lib/gadnet/updates/client-apps"))
    )


def client_app_max_bytes() -> int:
    try:
        return int(_get_system_value("CLIENT_APP_MAX_BYTES", str(256 * 1024 * 1024)))
    except (TypeError, ValueError):
        return 256 * 1024 * 1024


def media_type_for(filename: str) -> str:
    return MEDIA_TYPES.get(
        filename.rsplit(".", 1)[-1].lower(), "application/octet-stream"
    )


def load_index(root: Path | None = None) -> dict[str, list[dict[str, Any]]]:
    path = (root or client_apps_dir()) / INDEX_FILENAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        logger.warning("client app index %s unreadable: %s", path, exc)
        return {}
    if not isinstance(data, dict):
        return {}
    return {
        str(platform): [e for e in entries if isinstance(e, dict)]
        for platform, entries in data.items()
        if isinstance(entries, list)
    }


def _write_index(root: Path, index: dict[str, list[dict[str, Any]]]) -> None:
    root.mkdir(parents=True, exist_ok=True)
    tmp = root / (INDEX_FILENAME + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(index, handle, indent=2, sort_keys=True)
        handle.flush()
        os.fsync(handle.fileno())
    tmp.replace(root / INDEX_FILENAME)


def latest_apps(root: Path | None = None) -> dict[str, dict[str, Any]]:
    base = root or client_apps_dir()
    result: dict[str, dict[str, Any]] = {}
    for platform, entries in load_index(base).items():
        for entry in entries:
            if _entry_file(base, platform, entry) is not None:
                result[platform] = entry
                break
    return result


def installer_file(
    platform: str, filename: str, root: Path | None = None
) -> tuple[Path, dict[str, Any]] | None:
    base = root or client_apps_dir()
    for entry in load_index(base).get(platform, []):
        if entry.get("filename") == filename:
            path = _entry_file(base, platform, entry)
            if path is not None:
                return path, entry
    return None


def _entry_path(base: Path, platform: str, entry: dict[str, Any]) -> Path | None:
    sha = str(entry.get("sha256", ""))
    filename = str(entry.get("filename", ""))
    if len(sha) != 64 or not filename or "/" in filename or "\\" in filename:
        return None
    return base / platform / sha[:16] / filename


def _entry_file(base: Path, platform: str, entry: dict[str, Any]) -> Path | None:
    path = _entry_path(base, platform, entry)
    if path is None:
        return None
    try:
        actual = path.stat().st_size
    except OSError:
        return None
    if not path.is_file():
        return None
    expected = entry.get("size")
    if isinstance(expected, int) and not isinstance(expected, bool):
        if actual != expected:
            logger.warning(
                "client app %s: size %d on disk, index says %d - treating as missing",
                path,
                actual,
                expected,
            )
            return None
    return path


def signature_file(
    platform: str, filename: str, root: Path | None = None
) -> Path | None:
    found = installer_file(platform, filename, root)
    if found is None:
        return None
    path = found[0].with_name(found[0].name + SIGNATURE_SUFFIX)
    return path if path.is_file() else None


def has_signature(
    platform: str, entry: dict[str, Any], root: Path | None = None
) -> bool:
    path = _entry_path(root or client_apps_dir(), platform, entry)
    return path is not None and path.with_name(path.name + SIGNATURE_SUFFIX).is_file()


def pick_client_apps(
    apps: list[ClientApp], router_version: str
) -> dict[str, ClientApp]:
    from api.updates.planner import _parse_version

    mine = _parse_version(router_version)
    chosen: dict[str, ClientApp] = {}
    for app in apps:
        if app.min_router_version and _parse_version(app.min_router_version) > mine:
            continue
        best = chosen.get(app.platform)
        if best is None or _parse_version(app.version) > _parse_version(best.version):
            chosen[app.platform] = app
    return chosen


def _entry_for(app: ClientApp) -> dict[str, Any]:
    return {
        "platform": app.platform,
        "version": app.version,
        "filename": app.filename,
        "sha256": app.sha256,
        "size": app.size,
        "signer_fingerprint": app.signer_fingerprint,
        "released": app.released,
        "notes_i18n": dict(app.notes_i18n),
        "fetched_at": datetime.now(UTC).isoformat(),
    }


def _write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    tmp.replace(path)


async def _relay_signature(client: UpdateClient, app: ClientApp, base: Path) -> None:
    fetch = getattr(client, "fetch_client_app_signature", None)
    if fetch is None:
        return
    destination = (
        base / app.platform / app.sha256[:16] / (app.filename + SIGNATURE_SUFFIX)
    )
    try:
        data = await fetch(app)
        await asyncio.to_thread(_write_atomic, destination, data)
    except Exception as exc:  # noqa: BLE001
        logger.info(
            "client app %s %s: release signature not relayed: %s",
            app.platform,
            app.version,
            exc,
        )


def _prune(base: Path, platform: str, keep: list[dict[str, Any]]) -> None:
    keep_dirs = {str(e.get("sha256", ""))[:16] for e in keep}
    platform_dir = base / platform
    if not platform_dir.is_dir():
        return
    for child in platform_dir.iterdir():
        if child.is_dir() and child.name not in keep_dirs:
            shutil.rmtree(child, ignore_errors=True)


def _prune_unindexed(base: Path, index: dict[str, list[dict[str, Any]]]) -> None:
    if not index or not base.is_dir():
        return
    for child in base.iterdir():
        if not child.is_dir():
            continue
        if child.name in index:
            _prune(base, child.name, index[child.name])
        else:
            shutil.rmtree(child, ignore_errors=True)


async def sync_client_apps(
    client: UpdateClient, manifest: Manifest, router_version: str
) -> dict[str, str]:
    if not client_apps_enabled():
        return {}
    base = client_apps_dir()
    max_bytes = client_app_max_bytes()
    outcomes: dict[str, str] = {}
    async with _sync_lock:
        index = await asyncio.to_thread(load_index, base)
        for platform, app in pick_client_apps(
            manifest.valid_client_apps(), router_version
        ).items():
            entries = index.get(platform, [])
            if entries and entries[0].get("sha256") == app.sha256:
                if _entry_file(base, platform, entries[0]) is not None:
                    await _relay_signature(client, app, base)
                    outcomes[platform] = "current"
                    continue
            destination = base / platform / app.sha256[:16] / app.filename
            try:
                await asyncio.to_thread(
                    destination.parent.mkdir, parents=True, exist_ok=True
                )
                await client.download_client_app(app, destination, max_bytes)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "client app %s %s not fetched: %s", platform, app.version, exc
                )
                outcomes[platform] = f"failed: {exc}"
                continue
            await _relay_signature(client, app, base)
            kept = [_entry_for(app)] + [
                e for e in entries if e.get("sha256") != app.sha256
            ]
            index[platform] = kept[:KEEP_VERSIONS]
            await asyncio.to_thread(_write_index, base, index)
            await asyncio.to_thread(_prune, base, platform, index[platform])
            logger.info(
                "client app %s %s fetched (%d bytes)",
                platform,
                app.version,
                app.size,
            )
            outcomes[platform] = f"fetched {app.version}"
        await asyncio.to_thread(_prune_unindexed, base, index)
    return outcomes
