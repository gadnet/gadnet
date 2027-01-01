from __future__ import annotations

import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

CATALOG_PATH = Path(__file__).resolve().parents[2] / "data" / "games_vod_services.json"
MAX_SERVICES = 64
_SERVICE_ID = re.compile(r"^[a-z][a-z0-9-]{0,47}$")
_SHARED_ROOTS = frozenset(
    {
        "com",
        "net",
        "org",
        "pl",
        "amazonaws.com",
        "cloudfront.net",
        "akamaized.net",
        "akamaihd.net",
        "akamai.net",
        "edgesuite.net",
        "fastly.net",
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "microsoft.com",
        "live.com",
        "apple.com",
        "amazon.com",
    }
)


def profile_id(service_id: str) -> str:
    return hashlib.sha256(f"games-vod:{service_id}".encode()).hexdigest()[:16]


@lru_cache(maxsize=1)
def _read_catalog(stamp: tuple[int, int]) -> dict[str, Any]:
    del stamp
    doc = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    services = doc["services"]
    if not isinstance(services, list) or len(services) > 96:
        raise ValueError("Invalid Games/VOD catalog size")
    indexed = {}
    for item in services:
        sid = item["id"]
        if not _SERVICE_ID.fullmatch(sid) or sid in indexed:
            raise ValueError(f"Invalid or duplicate service: {sid}")
        if item["category"] not in ("gaming", "vod", "system"):
            raise ValueError(f"Invalid service category: {sid}")
        domains = tuple(item["domains"])
        if not domains or len(domains) > 256:
            raise ValueError(f"Invalid service destinations: {sid}")
        for domain in domains:
            if domain in _SHARED_ROOTS or not re.fullmatch(
                r"(?=.{3,253}$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,63}", domain
            ):
                raise ValueError(f"Unsafe catalog destination: {domain}")
        indexed[sid] = item
    for item in services:
        if any(dep not in indexed for dep in item.get("requires", [])):
            raise ValueError(f"Unknown dependency: {item['id']}")
    return {**doc, "index": indexed}


def catalog() -> dict[str, Any]:
    stat = CATALOG_PATH.stat()
    return _read_catalog((stat.st_mtime_ns, stat.st_size))


def validate_services(services: list[str]) -> list[str]:
    selected = list(dict.fromkeys(services))
    if len(selected) > MAX_SERVICES:
        raise ValueError("Too many selected services")
    index = catalog()["index"]
    for sid in selected:
        if sid not in index or index[sid]["category"] == "system":
            raise ValueError(f"Unknown Games/VOD service: {sid}")
    return selected


def choices() -> dict[str, Any]:
    doc = catalog()
    return {
        "version": doc["version"],
        "reviewed_at": doc["reviewed_at"],
        "profile_names": {
            profile_id(item["id"]): item["name"] for item in doc["services"]
        },
        "services": [
            {key: item[key] for key in ("id", "name", "category", "description")}
            for item in doc["services"]
            if item["category"] != "system"
        ],
    }


@lru_cache(maxsize=256)
def _selected_service_ids(
    stamp: tuple[int, int], selected: tuple[str, ...]
) -> tuple[str, ...]:
    doc = _read_catalog(stamp)
    index = doc["index"]
    resolved: set[str] = set()

    def visit(sid: str) -> None:
        if sid in resolved or sid not in index:
            return
        resolved.add(sid)
        for dependency in index[sid].get("requires", []):
            visit(dependency)

    for sid in selected:
        if sid in index and index[sid]["category"] != "system":
            visit(sid)
    return tuple(sorted(resolved))


def selected_service_ids(selected: list[str]) -> tuple[str, ...]:
    stat = CATALOG_PATH.stat()
    return _selected_service_ids(
        (stat.st_mtime_ns, stat.st_size), tuple(sorted(set(selected)))
    )


def selected_profile_ids(selected: list[str]) -> tuple[str, ...]:
    return tuple(profile_id(sid) for sid in selected_service_ids(selected))


def selected_profiles(selected: list[str]) -> dict[str, Any]:
    from .models import InternetProfile

    index = catalog()["index"]
    return {
        profile_id(sid): InternetProfile(
            profile_id=profile_id(sid),
            name=index[sid]["name"],
            description=index[sid]["description"],
            domains=index[sid]["domains"],
            ports=index[sid]["ports"],
        )
        for sid in selected_service_ids(selected)
    }
