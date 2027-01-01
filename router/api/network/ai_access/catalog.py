from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from ...infrastructure.logging.logger_factory import get_module_logger

_logger = get_module_logger(__name__)

BUNDLED_CATALOG_PATH = Path(__file__).resolve().parent.parent.parent / (
    "data/ai_services.json"
)


class CatalogError(ValueError):
    pass


_MAX_CONTROLS = 8
_MAX_ITEMS = 32
_MAX_TEXT = 200
_PARAM_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_PATH_RE = re.compile(r"^/[A-Za-z0-9/_.~-]{0,127}$")


@dataclass(frozen=True)
class PageControl:

    host_pattern: str
    paths: tuple[str, ...] = ()
    set_params: tuple[tuple[str, str], ...] = ()
    unless_params: tuple[str, ...] = ()
    block_params: tuple[tuple[str, tuple[str, ...]], ...] = ()
    block_paths: tuple[str, ...] = ()
    hide_selectors: tuple[str, ...] = ()

    def to_json(self) -> dict:
        return {
            "host_pattern": self.host_pattern,
            "paths": list(self.paths),
            "set_params": dict(self.set_params),
            "unless_params": list(self.unless_params),
            "block_params": {k: list(v) for k, v in self.block_params},
            "block_paths": list(self.block_paths),
            "hide_selectors": list(self.hide_selectors),
        }


@dataclass(frozen=True)
class AIService:

    service_id: str
    name: str
    vendor: str
    group: str
    domains: tuple[str, ...]
    note: str = ""
    page_controls: tuple[PageControl, ...] = ()
    launch_url: str = ""

    @property
    def launch_host(self) -> str:
        return (urlsplit(self.launch_url).hostname or "") if self.launch_url else ""

    @property
    def in_page(self) -> bool:
        return not self.domains


@dataclass(frozen=True)
class AICatalog:

    version: str
    groups: dict[str, str]
    services: tuple[AIService, ...]
    source: str = "bundled"
    _by_id: dict[str, AIService] = field(default_factory=dict, compare=False)

    def get(self, service_id: str) -> AIService | None:
        return self._by_id.get(service_id)

    def page_service_ids(self) -> set[str]:
        return {s.service_id for s in self.services if s.in_page}

    def all_domains(self) -> set[str]:
        return {d for s in self.services for d in s.domains}

    def domains_of(self, service_ids: list[str]) -> set[str]:
        out: set[str] = set()
        for sid in service_ids:
            svc = self._by_id.get(sid)
            if svc:
                out.update(svc.domains)
        return out

    def classify(self, qname: str) -> str | None:
        index = _suffix_index(self)
        labels = qname.lower().rstrip(".").split(".")
        for i in range(len(labels) - 1):
            sid = index.get(".".join(labels[i:]))
            if sid:
                return sid
        return None


_SUFFIX_CACHE: dict[int, dict[str, str]] = {}


def _suffix_index(catalog: AICatalog) -> dict[str, str]:
    key = id(catalog)
    index = _SUFFIX_CACHE.get(key)
    if index is None:
        index = {d: s.service_id for s in catalog.services for d in s.domains}
        _SUFFIX_CACHE.clear()
        _SUFFIX_CACHE[key] = index
    return index


def _covers(parent: str, child: str) -> bool:
    return child == parent or child.endswith("." + parent)


def _str_list(
    sid: str, field_name: str, raw: object, pattern: re.Pattern[str] | None
) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > _MAX_ITEMS:
        raise CatalogError(
            f"{sid}: {field_name} must be a list of at most {_MAX_ITEMS}"
        )
    out: list[str] = []
    for item in raw:
        text = str(item).strip()
        if (
            not text
            or len(text) > _MAX_TEXT
            or (pattern and not pattern.fullmatch(text))
        ):
            raise CatalogError(f"{sid}: bad {field_name} entry {item!r}")
        if text not in out:
            out.append(text)
    return tuple(out)


def _parse_page_controls(sid: str, raw: object) -> tuple[PageControl, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list) or len(raw) > _MAX_CONTROLS:
        raise CatalogError(
            f"{sid}: page_controls must be a list of at most {_MAX_CONTROLS}"
        )
    controls: list[PageControl] = []
    for item in raw:
        if not isinstance(item, dict):
            raise CatalogError(f"{sid}: page control is not an object")
        pattern = str(item.get("host_pattern") or "")
        if not pattern or len(pattern) > _MAX_TEXT:
            raise CatalogError(f"{sid}: page control needs a host_pattern")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise CatalogError(f"{sid}: bad host_pattern: {exc}") from exc
        set_raw = item.get("set_params") or {}
        block_raw = item.get("block_params") or {}
        if not isinstance(set_raw, dict) or not isinstance(block_raw, dict):
            raise CatalogError(f"{sid}: set_params and block_params are objects")
        set_params: list[tuple[str, str]] = []
        for key, value in set_raw.items():
            if not _PARAM_RE.fullmatch(str(key)) or not _PARAM_RE.fullmatch(str(value)):
                raise CatalogError(f"{sid}: bad set_params entry {key!r}")
            set_params.append((str(key), str(value)))
        block_params: list[tuple[str, tuple[str, ...]]] = []
        for key, values in block_raw.items():
            if not _PARAM_RE.fullmatch(str(key)):
                raise CatalogError(f"{sid}: bad block_params name {key!r}")
            parsed = _str_list(sid, "block_params", values, _PARAM_RE)
            if not parsed:
                raise CatalogError(f"{sid}: block_params {key!r} names no value")
            block_params.append((str(key), parsed))
        control = PageControl(
            host_pattern=pattern,
            paths=_str_list(sid, "paths", item.get("paths"), _PATH_RE),
            set_params=tuple(sorted(set_params)),
            unless_params=_str_list(
                sid, "unless_params", item.get("unless_params"), _PARAM_RE
            ),
            block_params=tuple(sorted(block_params)),
            block_paths=_str_list(
                sid, "block_paths", item.get("block_paths"), _PATH_RE
            ),
            hide_selectors=_str_list(
                sid, "hide_selectors", item.get("hide_selectors"), None
            ),
        )
        if not (
            control.set_params
            or control.block_params
            or control.block_paths
            or control.hide_selectors
        ):
            raise CatalogError(f"{sid}: page control does nothing")
        controls.append(control)
    return tuple(controls)


def _parse_launch_url(sid: str, raw: object, domains: list[str]) -> str:
    if raw is None or raw == "":
        return ""
    text = str(raw).strip()
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise CatalogError(f"{sid}: bad launch_url: {exc}") from exc
    host = (parts.hostname or "").lower()
    if (
        len(text) > _MAX_TEXT
        or parts.scheme != "https"
        or not host
        or parts.username
        or parts.password
        or port
        or any(c.isspace() for c in text)
    ):
        raise CatalogError(f"{sid}: launch_url must be a plain https URL")
    if not any(_covers(d, host) for d in domains):
        raise CatalogError(f"{sid}: launch_url host {host} is not one of its domains")
    return text


def parse_catalog(raw: dict, source: str = "bundled") -> AICatalog:
    from ..dns_filter.entry_types import normalise_entries

    if not isinstance(raw, dict) or not isinstance(raw.get("services"), list):
        raise CatalogError("catalogue has no services list")
    groups = raw.get("groups") if isinstance(raw.get("groups"), dict) else {}
    services: list[AIService] = []
    seen_ids: set[str] = set()
    owner: dict[str, str] = {}
    for item in raw["services"]:
        if not isinstance(item, dict):
            raise CatalogError("service entry is not an object")
        sid = str(item.get("id") or "").strip().lower()
        if not sid or sid in seen_ids:
            raise CatalogError(f"missing or duplicate service id {sid!r}")
        domains, rejected = normalise_entries("domain", list(item.get("domains") or []))
        if rejected:
            raise CatalogError(f"{sid}: not domains: {rejected}")
        page_controls = _parse_page_controls(sid, item.get("page_controls"))
        if not domains and not page_controls:
            raise CatalogError(f"{sid}: no domains and no page controls")
        for d in domains:
            for other, other_sid in owner.items():
                if other_sid != sid and (_covers(other, d) or _covers(d, other)):
                    raise CatalogError(f"{sid}: {d} overlaps {other} of {other_sid}")
            owner[d] = sid
        seen_ids.add(sid)
        services.append(
            AIService(
                service_id=sid,
                name=str(item.get("name") or sid),
                vendor=str(item.get("vendor") or ""),
                group=str(item.get("group") or "assistant"),
                domains=tuple(sorted(domains)),
                note=str(item.get("note") or ""),
                page_controls=page_controls,
                launch_url=_parse_launch_url(sid, item.get("launch_url"), domains),
            )
        )
    services.sort(key=lambda s: (s.group, s.name.lower()))
    return AICatalog(
        version=str(raw.get("version") or ""),
        groups={str(k): str(v) for k, v in groups.items()},
        services=tuple(services),
        source=source,
        _by_id={s.service_id: s for s in services},
    )


_cached: tuple[str, float, AICatalog] | None = None


def _configured_path() -> str:
    try:
        from ...core.config import _get_system_value

        return str(_get_system_value("AI_ACCESS_CATALOG_PATH", "") or "")
    except Exception:
        return ""


def load_catalog() -> AICatalog:
    global _cached
    candidates: list[tuple[Path, str]] = []
    configured = _configured_path()
    if configured:
        candidates.append((Path(configured), "operator"))
    candidates.append((BUNDLED_CATALOG_PATH, "bundled"))
    for path, source in candidates:
        try:
            mtime = path.stat().st_mtime
        except OSError:
            if source == "operator":
                _logger.debug("AI catalogue %s not present, using bundled", path)
            continue
        if _cached and _cached[0] == str(path) and _cached[1] == mtime:
            return _cached[2]
        try:
            catalog = parse_catalog(
                json.loads(path.read_text(encoding="utf-8")), source=source
            )
        except (OSError, ValueError) as exc:
            _logger.warning("AI catalogue %s rejected: %s", path, exc)
            continue
        _cached = (str(path), mtime, catalog)
        return catalog
    raise CatalogError("no usable AI service catalogue")


__all__ = [
    "BUNDLED_CATALOG_PATH",
    "AICatalog",
    "AIService",
    "CatalogError",
    "PageControl",
    "load_catalog",
    "parse_catalog",
]
