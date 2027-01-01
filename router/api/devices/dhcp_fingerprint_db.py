#!/usr/bin/env python3

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger
from .identity import DEVICE_TYPE_ICONS

_logger = get_module_logger(__name__)

_DATA_PATH = Path(__file__).parent.parent / "data" / "dhcp_fingerprints.json"

VENDOR_CLASS_OVERRIDE_MARGIN = 0.2

ACCEPTED_DEVICE_TYPES: frozenset[str] = frozenset(DEVICE_TYPE_ICONS) - {"unknown"}

SOURCE_VENDOR_CLASS = "dhcp_vendor_class"
SOURCE_PARAM_LIST = "dhcp_param_list"
SOURCE_PARAM_LIST_PREFIX = "dhcp_param_list_prefix"
SOURCE_NMAP = "nmap"
SOURCE_USER_AGENT = "user_agent"

SOURCE_RANK: dict[str, int] = {
    SOURCE_NMAP: 4,
    SOURCE_USER_AGENT: 3,
    SOURCE_PARAM_LIST: 2,
    SOURCE_PARAM_LIST_PREFIX: 1,
    SOURCE_VENDOR_CLASS: 1,
}


@dataclass(frozen=True)
class DhcpFingerprintHint:

    os: str | None
    device_type: str | None
    brand: str | None
    confidence: float
    source: str


def _clean_param_list(value: str | None) -> str:
    if not value or not isinstance(value, str):
        return ""
    parts = [p.strip() for p in value.split(",")]
    return ",".join(p for p in parts if p.isdigit())


def _clean_vendor_class(value: str | None) -> str:
    if not value or not isinstance(value, str):
        return ""
    return value.strip().lower()


class DhcpFingerprintDatabase:

    def __init__(self, path: Path = _DATA_PATH) -> None:
        self._path = path
        self._loaded = False
        self.vendor_class_prefixes: dict[str, DhcpFingerprintHint] = {}
        self.param_lists: dict[str, DhcpFingerprintHint] = {}
        self.param_list_prefixes: dict[str, DhcpFingerprintHint] = {}
        self.vendor_os_expectations: dict[str, list[str]] = {}
        self.version: int | None = None

    def _ensure_loaded(self) -> None:
        if not self._loaded:
            self._load()

    def _load(self) -> None:
        self._loaded = True
        try:
            with open(self._path, encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            _logger.warning("DHCP fingerprint database missing: %s", self._path)
            return
        except (OSError, ValueError) as exc:
            _logger.warning(
                "DHCP fingerprint database unreadable (%s): %s", self._path, exc
            )
            return
        if not isinstance(data, Mapping):
            _logger.warning(
                "DHCP fingerprint database is not an object: %s", self._path
            )
            return

        meta = data.get("_metadata")
        if isinstance(meta, Mapping) and isinstance(meta.get("version"), int):
            self.version = meta["version"]

        self.vendor_class_prefixes = self._load_table(
            data.get("vendor_class_prefixes"), SOURCE_VENDOR_CLASS, _clean_vendor_class
        )
        self.param_lists = self._load_table(
            data.get("param_lists"), SOURCE_PARAM_LIST, _clean_param_list
        )
        self.param_list_prefixes = self._load_table(
            data.get("param_list_prefixes"), SOURCE_PARAM_LIST_PREFIX, _clean_param_list
        )
        self.vendor_os_expectations = {
            str(brand): [str(x) for x in families]
            for brand, families in (data.get("vendor_os_expectations") or {}).items()
            if not str(brand).startswith("_") and isinstance(families, list)
        }
        _logger.debug(
            "DHCP fingerprint database loaded: %d vendor classes, %d param lists, %d prefixes",
            len(self.vendor_class_prefixes),
            len(self.param_lists),
            len(self.param_list_prefixes),
        )

    @staticmethod
    def _load_table(raw: Any, source: str, normalise) -> dict[str, DhcpFingerprintHint]:
        table: dict[str, DhcpFingerprintHint] = {}
        if not isinstance(raw, Mapping):
            return table
        for key, entry in raw.items():
            if not isinstance(key, str) or key.startswith("_"):
                continue
            if not isinstance(entry, Mapping):
                _logger.warning(
                    "DHCP fingerprint entry %r is not an object; skipped", key
                )
                continue
            norm_key = normalise(key)
            if not norm_key:
                _logger.warning(
                    "DHCP fingerprint key %r normalises to empty; skipped", key
                )
                continue
            device_type = entry.get("device_type")
            if device_type is not None:
                if not isinstance(device_type, str):
                    device_type = None
                else:
                    device_type = device_type.strip().lower()
                    if device_type not in ACCEPTED_DEVICE_TYPES:
                        _logger.warning(
                            "DHCP fingerprint entry %r carries unknown device_type %r; skipped",
                            key,
                            device_type,
                        )
                        continue
            confidence_raw = entry.get("confidence", 0.5)
            try:
                confidence = float(confidence_raw)
            except (TypeError, ValueError):
                confidence = 0.5
            confidence = max(0.0, min(1.0, confidence))
            os_name = entry.get("os")
            brand = entry.get("brand")
            table[norm_key] = DhcpFingerprintHint(
                os=(
                    os_name.strip()
                    if isinstance(os_name, str) and os_name.strip()
                    else None
                ),
                device_type=device_type or None,
                brand=(
                    brand.strip() if isinstance(brand, str) and brand.strip() else None
                ),
                confidence=confidence,
                source=source,
            )
        return table

    def lookup(
        self, vendor_class: str | None, param_list: str | None
    ) -> DhcpFingerprintHint | None:
        self._ensure_loaded()
        params = _clean_param_list(param_list)
        vclass = _clean_vendor_class(vendor_class)

        if params and params in self.param_lists:
            exact = self.param_lists[params]
            by_class = self._best_vendor_class(vclass)
            if (
                by_class is not None
                and by_class.confidence
                >= exact.confidence + VENDOR_CLASS_OVERRIDE_MARGIN
            ):
                return by_class
            return exact

        best: DhcpFingerprintHint | None = None
        best_len = -1
        if vclass:
            for prefix, hint in self.vendor_class_prefixes.items():
                if vclass.startswith(prefix) and (
                    len(prefix) > best_len
                    or (
                        len(prefix) == best_len
                        and best
                        and hint.confidence > best.confidence
                    )
                ):
                    best, best_len = hint, len(prefix)
        if best is not None:
            return best

        if params:
            for prefix, hint in self.param_list_prefixes.items():
                if (params == prefix or params.startswith(prefix + ",")) and (
                    len(prefix) > best_len
                    or (
                        len(prefix) == best_len
                        and best
                        and hint.confidence > best.confidence
                    )
                ):
                    best, best_len = hint, len(prefix)
        return best

    def _best_vendor_class(self, vclass: str) -> DhcpFingerprintHint | None:
        best: DhcpFingerprintHint | None = None
        best_len = -1
        if not vclass:
            return None
        for prefix, hint in self.vendor_class_prefixes.items():
            if vclass.startswith(prefix) and (
                len(prefix) > best_len
                or (
                    len(prefix) == best_len
                    and best
                    and hint.confidence > best.confidence
                )
            ):
                best, best_len = hint, len(prefix)
        return best

    def reload(self) -> None:
        self.vendor_class_prefixes = {}
        self.param_lists = {}
        self.param_list_prefixes = {}
        self._load()


dhcp_fingerprint_db = DhcpFingerprintDatabase()


def lookup(
    vendor_class: str | None, param_list: str | None
) -> DhcpFingerprintHint | None:
    return dhcp_fingerprint_db.lookup(vendor_class, param_list)


def contradicts_vendor(vendor: str | None, os_name: str | None) -> bool:
    if not vendor or not os_name:
        return False
    dhcp_fingerprint_db._ensure_loaded()
    expected = dhcp_fingerprint_db.vendor_os_expectations.get(vendor)
    if not expected:
        return False
    haystack = os_name.casefold()
    return not any(family.casefold() in haystack for family in expected)


def apply_fingerprint_hints(record: dict[str, Any]) -> bool:
    fingerprint = record.get("fingerprint")
    if not isinstance(fingerprint, Mapping):
        return False
    hint = lookup(
        fingerprint.get("dhcp_vendor_class"), fingerprint.get("dhcp_param_list")
    )
    if hint is None:
        return False

    changed = False
    current_type = record.get("device_type")
    if hint.device_type and (not current_type or current_type == "unknown"):
        record["device_type"] = hint.device_type
        changed = True
    if hint.brand and not record.get("vendor"):
        record["vendor"] = hint.brand
        changed = True

    if hint.os:
        current_os = record.get("os")
        current_source = record.get("identity_source")
        current_rank = SOURCE_RANK.get(str(current_source), 0) if current_os else -1
        new_rank = SOURCE_RANK.get(hint.source, 0)
        if not current_os or new_rank > current_rank:
            if current_os != hint.os:
                record["os"] = hint.os
                changed = True
            if current_source != hint.source:
                record["identity_source"] = hint.source
                changed = True
            if record.get("identity_confidence") != hint.confidence:
                record["identity_confidence"] = hint.confidence
                changed = True
    elif changed and not record.get("identity_source"):
        record["identity_source"] = hint.source
        record["identity_confidence"] = hint.confidence
    return changed


__all__ = [
    "ACCEPTED_DEVICE_TYPES",
    "DhcpFingerprintDatabase",
    "DhcpFingerprintHint",
    "SOURCE_NMAP",
    "SOURCE_PARAM_LIST",
    "SOURCE_PARAM_LIST_PREFIX",
    "SOURCE_RANK",
    "SOURCE_VENDOR_CLASS",
    "apply_fingerprint_hints",
    "contradicts_vendor",
    "dhcp_fingerprint_db",
    "lookup",
]
