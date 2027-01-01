from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..core.config import _get_system_value
from ..infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)

_DIR_DEFAULT = "/var/lib/gadnet/updates/filter-lists"
_LISTS_DEFAULT = (
    "easylist,easyprivacy,ubo-filters,ubo-privacy,ubo-quick-fixes,ubo-unbreak,"
    "adguard-mobile,pl-ads,pl-anti-adblock,pl-annoyances,fanboy-cookies"
)
RESOURCES_ID = "ubo-resources"
LIST_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
_MIN_RULES = 10


@dataclass(frozen=True)
class FilterListSpec:

    id: str
    url: str
    kind: str
    license: str


CATALOG: dict[str, FilterListSpec] = {
    spec.id: spec
    for spec in (
        FilterListSpec(
            "easylist",
            "https://easylist.to/easylist/easylist.txt",
            "ads",
            "GPL-3.0-or-later OR CC-BY-SA-3.0",
        ),
        FilterListSpec(
            "easyprivacy",
            "https://easylist.to/easylist/easyprivacy.txt",
            "privacy",
            "GPL-3.0-or-later OR CC-BY-SA-3.0",
        ),
        FilterListSpec(
            "ubo-filters",
            "https://ublockorigin.github.io/uAssets/filters/filters.txt",
            "ads",
            "GPL-3.0",
        ),
        FilterListSpec(
            "ubo-privacy",
            "https://ublockorigin.github.io/uAssets/filters/privacy.txt",
            "privacy",
            "GPL-3.0",
        ),
        FilterListSpec(
            "ubo-quick-fixes",
            "https://ublockorigin.github.io/uAssets/filters/quick-fixes.txt",
            "anti_adblock",
            "GPL-3.0",
        ),
        FilterListSpec(
            "ubo-unbreak",
            "https://ublockorigin.github.io/uAssets/filters/unbreak.txt",
            "unbreak",
            "GPL-3.0",
        ),
        FilterListSpec(
            "adguard-mobile",
            "https://filters.adtidy.org/extension/ublock/filters/11.txt",
            "ads",
            "GPL-3.0",
        ),
        FilterListSpec(
            "pl-ads",
            "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/"
            "polish-adblock-filters/adblock.txt",
            "ads",
            "CC-BY-NC-SA-4.0",
        ),
        FilterListSpec(
            "pl-anti-adblock",
            "https://raw.githubusercontent.com/olegwukr/polish-privacy-filters/"
            "master/anti-adblock.txt",
            "anti_adblock",
            "CC-BY-NC-SA-4.0",
        ),
        FilterListSpec(
            "pl-annoyances",
            "https://raw.githubusercontent.com/FiltersHeroes/PolishAnnoyanceFilters/"
            "master/PPB.txt",
            "cookies",
            "CC-BY-NC-SA-4.0",
        ),
        FilterListSpec(
            RESOURCES_ID,
            "https://raw.githubusercontent.com/ghostery/adblocker/master/packages/"
            "adblocker/assets/ublock-origin/resources.json",
            "resources",
            "GPL-3.0",
        ),
        FilterListSpec(
            "fanboy-cookies",
            "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt",
            "cookies",
            "GPL-3.0-or-later OR CC-BY-SA-3.0",
        ),
    )
}


def system_conf_list_ids() -> list[str]:
    raw = str(_get_system_value("BROWSER_CONTENT_FILTER_LISTS", _LISTS_DEFAULT))
    ids: list[str] = []
    for item in raw.split(","):
        list_id = item.strip().lower()
        if not list_id or list_id in ids or list_id == RESOURCES_ID:
            continue
        if list_id not in CATALOG:
            logger.warning(
                "BROWSER_CONTENT_FILTER_LISTS: unknown list %r skipped", list_id
            )
            continue
        ids.append(list_id)
    return ids


async def _defaults() -> Any:
    from ..network.dns_filter.manager import dns_filter_manager

    return (await dns_filter_manager.get_settings()).content_blocking


async def blocking_in_use() -> bool:
    if (await _defaults()).enabled:
        return True
    try:
        from ..network.dns_filter.category_manager import category_manager

        for policy in await category_manager.list_policies():
            cb = getattr(policy, "content_blocking", None)
            if policy.enabled and cb is not None and cb.enabled:
                return True
    except Exception as e:
        logger.debug("filter lists: policies unavailable: %s", e)
    return False


async def configured_list_ids() -> list[str]:
    if not await blocking_in_use():
        return []
    ids = [i for i in (await _defaults()).lists if i in CATALOG and i != RESOURCES_ID]
    if ids:
        ids.append(RESOURCES_ID)
    return ids


def lists_dir() -> Path:
    return Path(str(_get_system_value("BROWSER_FILTER_LISTS_DIR", _DIR_DEFAULT)))


def refresh_hours() -> int:
    try:
        value = int(_get_system_value("BROWSER_FILTER_LISTS_REFRESH_HOURS", 12, int))
    except (TypeError, ValueError):
        value = 12
    return max(1, min(value, 7 * 24))


def max_list_bytes() -> int:
    try:
        value = int(
            _get_system_value("BROWSER_FILTER_LIST_MAX_BYTES", 8 * 1024 * 1024, int)
        )
    except (TypeError, ValueError):
        value = 8 * 1024 * 1024
    return max(64 * 1024, min(value, 64 * 1024 * 1024))


def _index_path() -> Path:
    return lists_dir() / "index.json"


def read_index(*, strict: bool = False) -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(_index_path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        if strict:
            raise
        return {}
    if strict and (
        not isinstance(data, dict)
        or any(not isinstance(row, dict) for row in data.values())
    ):
        raise ValueError("Invalid browser filter list index")
    return data if isinstance(data, dict) else {}


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def list_path(list_id: str) -> Path:
    if not LIST_ID_RE.match(list_id):
        raise ValueError("bad list id")
    return lists_dir() / f"{list_id}.txt"


def public_index(list_ids: list[str], *, strict: bool = False) -> dict[str, Any]:
    stored = read_index(strict=True) if strict else read_index()
    rows = []
    if list_ids:
        for list_id in list_ids:
            meta = stored.get(list_id)
            if not meta or (strict and not meta.get("sha256")):
                continue
            if not list_path(list_id).is_file():
                continue
            rows.append(
                {
                    "id": list_id,
                    "kind": CATALOG[list_id].kind,
                    "sha256": meta.get("sha256", ""),
                    "size": int(meta.get("size", 0)),
                    "updated_at": meta.get("updated_at", ""),
                }
            )
    digest = hashlib.sha256(
        json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return {"version": digest[:32], "lists": rows}


def validate_resources(body: bytes) -> str | None:
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return "not_json"
    if not isinstance(data, dict):
        return "not_resources"
    scriptlets, redirects = data.get("scriptlets"), data.get("redirects")
    if not isinstance(scriptlets, list) or not isinstance(redirects, list):
        return "not_resources"
    if len(scriptlets) < _MIN_RULES or len(redirects) < _MIN_RULES:
        return "too_few_rules"
    return None


def validate_list_text(body: bytes) -> str | None:
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return "not_utf8"
    head = text.lstrip("﻿ \t\r\n")[:512].lower()
    if head.startswith("<") or "<html" in head:
        return "html"
    rules = 0
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith(("!", "#", "[")):
            rules += 1
            if rules >= _MIN_RULES:
                return None
    return "too_few_rules"


_refresh_lock: asyncio.Lock | None = None


async def _fetch(session: Any, spec: FilterListSpec, meta: dict[str, Any]) -> str:
    import aiohttp

    headers = {}
    if meta.get("etag"):
        headers["If-None-Match"] = meta["etag"]
    if meta.get("last_modified"):
        headers["If-Modified-Since"] = meta["last_modified"]
    limit = max_list_bytes()
    try:
        async with session.get(spec.url, headers=headers, allow_redirects=True) as resp:
            if resp.status == 304 and list_path(spec.id).is_file():
                meta["checked_at"] = int(time.time())
                return "unchanged"
            if resp.status != 200:
                return f"http_{resp.status}"
            chunks: list[bytes] = []
            size = 0
            async for chunk in resp.content.iter_chunked(64 * 1024):
                size += len(chunk)
                if size > limit:
                    return "too_large"
                chunks.append(chunk)
            body = b"".join(chunks)
            etag = resp.headers.get("ETag", "")
            last_modified = resp.headers.get("Last-Modified", "")
    except (aiohttp.ClientError, TimeoutError) as exc:
        return f"error_{type(exc).__name__}"
    reason = (
        validate_resources(body)
        if spec.kind == "resources"
        else validate_list_text(body)
    )
    if reason:
        return reason
    sha = hashlib.sha256(body).hexdigest()
    now = int(time.time())
    if sha != meta.get("sha256") or not list_path(spec.id).is_file():
        await asyncio.to_thread(_write_atomic, list_path(spec.id), body)
        meta["updated_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    meta.update(
        {
            "sha256": sha,
            "size": len(body),
            "etag": etag,
            "last_modified": last_modified,
            "checked_at": now,
        }
    )
    return "updated"


async def refresh_filter_lists(force: bool = False) -> dict[str, str]:
    global _refresh_lock
    wanted = await configured_list_ids()
    if not wanted:
        return {}
    from ..core.admin_state import is_admin_configured

    if not await is_admin_configured():
        return {}
    if _refresh_lock is None:
        _refresh_lock = asyncio.Lock()
    if _refresh_lock.locked():
        return {}
    async with _refresh_lock:
        import aiohttp

        index = await asyncio.to_thread(read_index)
        min_age = 0 if force else refresh_hours() * 3600 - 600
        outcomes: dict[str, str] = {}
        timeout = aiohttp.ClientTimeout(total=120, sock_connect=15, sock_read=30)
        async with aiohttp.ClientSession(
            timeout=timeout, headers={"User-Agent": "GADNET-Router/1.0 (filter lists)"}
        ) as session:
            for list_id in wanted:
                meta = dict(index.get(list_id) or {})
                fresh = int(time.time()) - int(meta.get("checked_at", 0)) < min_age
                if fresh and list_path(list_id).is_file():
                    outcomes[list_id] = "fresh"
                    continue
                outcome = await _fetch(session, CATALOG[list_id], meta)
                outcomes[list_id] = outcome
                if outcome in ("updated", "unchanged"):
                    index[list_id] = meta
        payload = json.dumps(index, indent=1, sort_keys=True).encode()
        await asyncio.to_thread(_write_atomic, _index_path(), payload)
        failed = {
            k: v
            for k, v in outcomes.items()
            if v not in ("updated", "unchanged", "fresh")
        }
        if failed:
            logger.warning("Browser filter lists: %d failed: %s", len(failed), failed)
        else:
            logger.info("Browser filter lists refreshed: %s", outcomes)
        return outcomes
