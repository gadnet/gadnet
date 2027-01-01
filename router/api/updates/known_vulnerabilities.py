from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger(__name__)

DISCLOSED_SEVERITIES: tuple[str, ...] = ("critical", "high")


@dataclass(frozen=True)
class KnownVulnerability:

    component: str
    version: str
    severity: str
    cves: tuple[str, ...]
    reasons: tuple[str, ...]


def _parse(raw: object) -> tuple[KnownVulnerability, ...]:
    if not isinstance(raw, dict):
        return ()
    out: list[KnownVulnerability] = []
    for item in raw.get("items") or []:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity", "")).lower()
        cves = tuple(str(c) for c in item.get("cves") or [] if c)
        if severity not in DISCLOSED_SEVERITIES or not cves:
            continue
        version = str(item.get("version", ""))
        out.append(
            KnownVulnerability(
                component=str(item.get("component", "")),
                version="" if version.upper() == "UNKNOWN" else version,
                severity=severity,
                cves=cves,
                reasons=tuple(str(r) for r in item.get("reasons") or [] if r),
            )
        )
    return tuple(out)


@lru_cache(maxsize=4)
def _load(path: str) -> tuple[KnownVulnerability, ...]:
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return ()
    except (OSError, ValueError) as exc:
        logger.warning(f"known-vulnerabilities manifest unreadable: {exc!r}")
        return ()
    return _parse(raw)


def load_known_vulnerabilities(
    path: str | None = None,
) -> tuple[KnownVulnerability, ...]:
    if path is None:
        from ..core.config import get_config

        path = get_config().updates.KNOWN_VULNS_PATH
    return _load(path)
