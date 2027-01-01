from __future__ import annotations

import json
import re
import time
from datetime import UTC, date, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from ..core.config import WPAgentConfig
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger
from .downloads import BadAnswerError, download, is_https, open_session

_logger = get_module_logger(__name__)

_KEY = "wp_agent:platform_versions"
_TTL_SECONDS = 30 * 86400
_RETRY_AFTER_SECONDS = 3600.0
_MAX_BYTES = 4 * 1024 * 1024
_SECURITY_TAG = "security"
_VERSION_RE = re.compile(r"\d+(?:\.\d+){1,3}")
_PHP_RE = re.compile(r"(\d+\.\d+)\.\d+")

CoreState = Literal["insecure", "outdated", "latest", "unknown"]
PhpState = Literal["supported", "ended", "unknown"]

_retry_after: dict[str, float] = {}


class PlatformVersions(BaseModel):

    model_config = ConfigDict(extra="ignore")

    core: dict[str, str] = Field(default_factory=dict)
    core_checked_at: float = 0
    php: dict[str, str] = Field(default_factory=dict)
    php_checked_at: float = 0
    php_fixes: dict[str, str] = Field(default_factory=dict)
    php_fixes_checked_at: float = 0

    def core_state(self, version: str | None) -> CoreState:
        state = self.core.get(version or "")
        if state in ("insecure", "outdated", "latest"):
            return state  # type: ignore[return-value]
        return "unknown"

    def latest_core(self) -> str:
        return next((v for v, s in self.core.items() if s == "latest"), "")

    def php_support(self, version: str | None) -> tuple[PhpState, str]:
        match = _PHP_RE.match(version or "")
        end = self.php.get(match.group(1), "") if match else ""
        if not end:
            return "unknown", ""
        over = date.fromisoformat(end) < datetime.now(UTC).date()
        return ("ended" if over else "supported"), end

    def php_missing_fix(self, version: str | None) -> str | None:
        match = _PHP_RE.match(version or "")
        if not match or not self.php_fixes:
            return None
        fixed = self.php_fixes.get(match.group(1), "")
        behind = fixed and _numbers(match.group(0)) < _numbers(fixed)
        return fixed if behind else ""


def _numbers(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def _json(body: bytes) -> Any:
    try:
        return json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise BadAnswerError("not_json") from exc


def read_core(body: bytes) -> dict[str, str]:
    data = _json(body)
    if not isinstance(data, dict):
        raise BadAnswerError("not_a_version_map")
    out = {
        str(version): state
        for version, state in data.items()
        if _VERSION_RE.fullmatch(str(version))
        and state in ("insecure", "outdated", "latest")
    }
    if "latest" not in out.values():
        raise BadAnswerError("no_latest_version")
    return out


def read_php(body: bytes) -> dict[str, str]:
    data = _json(body)
    out: dict[str, str] = {}
    for item in data if isinstance(data, list) else []:
        if not isinstance(item, dict) or not isinstance(item.get("eol"), str):
            continue
        try:
            end = date.fromisoformat(item["eol"])
        except ValueError:
            continue
        cycle = str(item.get("cycle", ""))
        if re.fullmatch(r"\d+\.\d+", cycle):
            out[cycle] = end.isoformat()
    if not out:
        raise BadAnswerError("no_release_lines")
    return out


def read_php_fixes(body: bytes) -> dict[str, str]:
    data = _json(body)
    out: dict[str, str] = {}
    for version, release in data.items() if isinstance(data, dict) else []:
        match = _PHP_RE.fullmatch(str(version))
        tags = release.get("tags") if isinstance(release, dict) else None
        if not match or not isinstance(tags, list) or _SECURITY_TAG not in tags:
            continue
        line = match.group(1)
        if line not in out or _numbers(version) > _numbers(out[line]):
            out[line] = version
    if not out:
        raise BadAnswerError("no_security_releases")
    return out


async def load() -> PlatformVersions:
    raw = await db.get(_KEY)
    try:
        if isinstance(raw, dict):
            return PlatformVersions.model_validate(raw)
        if raw:
            return PlatformVersions.model_validate_json(raw)
    except ValidationError as exc:
        _logger.warning("stored WordPress and PHP versions are unreadable: %s", exc)
    return PlatformVersions()


async def refresh() -> bool:
    import aiohttp

    cfg = WPAgentConfig()
    max_age = max(6, cfg.WP_AGENT_VULN_REFRESH_HOURS) * 3600
    known = await load()
    now_mono = time.monotonic()
    sources = [
        ("core", cfg.WP_AGENT_CORE_VERSIONS_URL, read_core),
        ("php", cfg.WP_AGENT_PHP_VERSIONS_URL, read_php),
        ("php_fixes", cfg.WP_AGENT_PHP_RELEASES_URL, read_php_fixes),
    ]
    due = [
        s
        for s in sources
        if s[1]
        and _retry_after.get(s[0], 0.0) <= now_mono
        and not 0 <= time.time() - getattr(known, f"{s[0]}_checked_at") < max_age
    ]
    if not due:
        return False
    changed = False
    async with open_session() as session:
        for name, url, read in due:
            try:
                if not is_https(url):
                    raise BadAnswerError("not_https")
                found = read(await download(session, url, _MAX_BYTES))
            except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as exc:
                _logger.warning(
                    "list of %s versions not refreshed: %s",
                    name,
                    str(exc) or type(exc).__name__,
                )
                _retry_after[name] = time.monotonic() + _RETRY_AFTER_SECONDS
                continue
            _retry_after.pop(name, None)
            setattr(known, name, found)
            setattr(known, f"{name}_checked_at", time.time())
            changed = True
    if changed:
        await db.set(_KEY, known.model_dump_json(), expire=_TTL_SECONDS, durable=False)
    return changed
