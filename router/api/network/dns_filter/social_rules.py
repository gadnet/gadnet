#!/usr/bin/env python3

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from ...core.config import _get_system_value
from ...infrastructure.logging.logger_factory import get_module_logger
from .entry_types import SOCIAL_PLATFORMS

_logger = get_module_logger(__name__)

BUNDLED_RULES_PATH = Path(__file__).resolve().parent.parent.parent / (
    "data/social_site_rules.json"
)
PLATFORMS: tuple[str, ...] = ("youtube", *SOCIAL_PLATFORMS)

_MAX_HOSTS = 8
_MAX_PATHS = 8
_MAX_ITEMS = 8
_MAX_SELECTOR = 1000
_HOST_RE = re.compile(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9/_.@*{}-]{0,127}$")
_KEY_RE = re.compile(r"^[a-z]{0,8}[:@]?\{h\}$")
_ATTR_RE = re.compile(r"^[a-z][a-z-]{0,39}$")
_SEGMENT_RE = re.compile(r"^[a-z0-9._-]{1,40}$")
_MAX_SITE_PATHS = 64
_SELECTOR_FORBIDDEN = set("{}<>\\`")


class RulesError(ValueError):
    pass


def _str_list(value: Any, limit: int, check: re.Pattern[str], what: str) -> list[str]:
    if not isinstance(value, list) or not 0 < len(value) <= limit:
        raise RulesError(f"{what}: 1..{limit} entries expected")
    out = []
    for item in value:
        if not isinstance(item, str) or not check.match(item):
            raise RulesError(f"{what}: bad entry {item!r}")
        out.append(item)
    return out


def _selector(value: Any, what: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > _MAX_SELECTOR
        or any(c in _SELECTOR_FORBIDDEN for c in value)
    ):
        raise RulesError(f"{what}: bad selector")
    return value.strip()


def _attr(value: Any, what: str) -> str:
    attr = "href" if value is None else value
    if not isinstance(attr, str) or not _ATTR_RE.match(attr):
        raise RulesError(f"{what}: bad attribute {value!r}")
    return attr


def _profile_path(raw: Any, what: str) -> dict[str, str]:
    if not isinstance(raw, dict) or not isinstance(raw.get("path"), str):
        raise RulesError(f"{what}: path expected")
    path = raw["path"]
    if not _PATH_RE.match(path) or "*" in path:
        raise RulesError(f"{what}: bad path {path!r}")
    if "param" in raw:
        param = raw["param"]
        if not isinstance(param, str) or not _ATTR_RE.match(param) or "{h}" in path:
            raise RulesError(f"{what}: bad param")
        return {"path": path, "param": param}
    if path.count("{h}") != 1 or path.count("{") != 1:
        raise RulesError(f"{what}: one {{h}} expected in {path!r}")
    key = raw.get("key", "{h}")
    if not isinstance(key, str) or not _KEY_RE.match(key):
        raise RulesError(f"{what}: bad key {key!r}")
    return {"path": path, "key": key}


def _platform(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("platform") not in PLATFORMS:
        raise RulesError(f"unknown platform in {raw!r:.80}")
    name = raw["platform"]
    out: dict[str, Any] = {
        "platform": name,
        "hosts": _str_list(raw.get("hosts"), _MAX_HOSTS, _HOST_RE, f"{name}.hosts"),
    }
    paths = raw.get("profile_paths")
    if not isinstance(paths, list) or not 0 < len(paths) <= _MAX_PATHS:
        raise RulesError(f"{name}.profile_paths: 1..{_MAX_PATHS} entries expected")
    out["profile_paths"] = [_profile_path(p, f"{name}.profile_paths") for p in paths]
    site_paths = raw.get("site_paths", [])
    out["site_paths"] = (
        _str_list(site_paths, _MAX_SITE_PATHS, _SEGMENT_RE, f"{name}.site_paths")
        if site_paths
        else []
    )

    owners = raw.get("page_owner", [])
    if not isinstance(owners, list) or len(owners) > _MAX_ITEMS:
        raise RulesError(f"{name}.page_owner: list expected")
    out["page_owner"] = [
        {
            "paths": _str_list(
                o.get("paths"), _MAX_PATHS, _PATH_RE, f"{name}.page_owner"
            ),
            "selector": _selector(o.get("selector"), f"{name}.page_owner"),
            "attr": _attr(o.get("attr"), f"{name}.page_owner"),
        }
        for o in owners
        if isinstance(o, dict)
    ]

    items = raw.get("items", [])
    if not isinstance(items, list) or len(items) > _MAX_ITEMS:
        raise RulesError(f"{name}.items: list expected")
    parsed_items = []
    for item in items:
        if not isinstance(item, dict):
            raise RulesError(f"{name}.items: object expected")
        entry = {
            "container": _selector(item.get("container"), f"{name}.items"),
            "attr": _attr(item.get("attr"), f"{name}.items"),
        }
        if item.get("author") is not None:
            entry["author"] = _selector(item.get("author"), f"{name}.items")
        parsed_items.append(entry)
    out["items"] = parsed_items
    return out


def parse_rules(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise RulesError("object expected")
    version = data.get("rules_version")
    if not isinstance(version, int) or version < 1:
        raise RulesError("rules_version expected")
    raw_platforms = data.get("platforms")
    if not isinstance(raw_platforms, list) or not raw_platforms:
        raise RulesError("platforms expected")
    platforms = [_platform(p) for p in raw_platforms]
    names = [p["platform"] for p in platforms]
    if len(set(names)) != len(names):
        raise RulesError("a platform is listed twice")
    return {"rules_version": version, "platforms": platforms}


_cached: tuple[str, float, dict[str, Any]] | None = None


def load_social_rules() -> dict[str, Any] | None:
    global _cached
    candidates: list[tuple[Path, str]] = []
    configured = str(_get_system_value("SOCIAL_SITE_RULES_PATH", "") or "").strip()
    if configured:
        candidates.append((Path(configured), "operator"))
    candidates.append((BUNDLED_RULES_PATH, "bundled"))
    for path, source in candidates:
        try:
            mtime = path.stat().st_mtime
        except OSError:
            if source == "operator":
                _logger.debug("social rules %s not present, using bundled", path)
            continue
        if _cached and _cached[0] == str(path) and _cached[1] == mtime:
            return _cached[2]
        try:
            rules = parse_rules(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError) as exc:
            _logger.warning("social rules %s rejected: %s", path, exc)
            continue
        _cached = (str(path), mtime, rules)
        return rules
    return None


__all__ = [
    "BUNDLED_RULES_PATH",
    "PLATFORMS",
    "RulesError",
    "load_social_rules",
    "parse_rules",
]
