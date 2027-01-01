from __future__ import annotations

import asyncio
import html
import json
import re
import time
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from typing import Any, NamedTuple, get_args
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, ValidationError

from ..core.config import WPAgentConfig
from ..core.database import db
from ..infrastructure.logging.logger_factory import get_module_logger
from . import platform_versions, store
from .downloads import BadAnswerError, download, open_session
from .errors import WPAgentForbiddenError, WPAgentNotFoundError
from .host_settings import settings_of
from .models import (
    AgentAlertRecord,
    InventoryItem,
    Severity,
    SoftwareItem,
    SoftwareResponse,
    Vulnerability,
)

_logger = get_module_logger(__name__)

Announce = Callable[[str, str, Sequence[AgentAlertRecord]], Awaitable[None]]

CHECK_INTERVAL_SECONDS = 900
ALERT_REASON = "known_vulnerability"
CORE_ALERT_REASON = "insecure_wordpress"

_ENTRY_PREFIX = "wp_agent:vulndb:"
_STATUS_KEY = "wp_agent:vulndb_status"
_ENTRY_TTL_SECONDS = 30 * 86400
_REQUEST_SPACING_SECONDS = 1.0
_RETRY_AFTER_SECONDS = 3600.0
_GIVE_UP_AFTER = 3
_CONDITION_PREFIX = "vuln:"
_CORE_CONDITION = "vuln:core"
_RESOLVED_BY = "gadnet"

_SLUG_RE = re.compile(r"[a-z0-9](?:[a-z0-9._-]{0,98}[a-z0-9])?")
_VERSION_RE = re.compile(r"[0-9][0-9A-Za-z.+_-]{0,31}")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
_OPERATORS = frozenset({"lt", "le", "gt", "ge", "eq"})
_LINK_HOSTS = ("cve.org", "wpscan.com", "patchstack.com", "wordfence.com")
_SEVERITY_RANK = {name: n for n, name in enumerate(get_args(Severity))}


_FORMS = {
    "dev": 0,
    "alpha": 1,
    "a": 1,
    "beta": 2,
    "b": 2,
    "rc": 3,
    "#": 4,
    "pl": 5,
    "p": 5,
}


def _parts(version: str) -> list[str]:
    parts = re.findall(r"\d+|[a-z]+", version.lower())
    while len(parts) > 1 and parts[-1].isdigit() and int(parts[-1]) == 0:
        parts.pop()
    return parts


def _part_key(part: str) -> tuple[int, int]:
    if part.isdigit():
        return _FORMS["#"], int(part)
    return _FORMS.get(part, -1), 0


def compare_versions(a: str, b: str) -> int:
    left, right = _parts(a), _parts(b)
    for i in range(max(len(left), len(right))):
        x = _part_key(left[i]) if i < len(left) else (_FORMS["#"], -1)
        y = _part_key(right[i]) if i < len(right) else (_FORMS["#"], -1)
        if x != y:
            return -1 if x < y else 1
    return 0


AGENT_VERSION = "0.7.4"


def newer_agent(installed: str | None) -> str:
    if not installed or compare_versions(installed, AGENT_VERSION) >= 0:
        return ""
    return AGENT_VERSION


def _holds(installed: str, operator: str, bound: str) -> bool:
    order = compare_versions(installed, bound)
    return {
        "lt": order < 0,
        "le": order <= 0,
        "gt": order > 0,
        "ge": order >= 0,
        "eq": order == 0,
    }[operator]


class _Entry(BaseModel):

    model_config = ConfigDict(extra="ignore")

    vulnerability: Vulnerability
    min_version: str = ""
    min_operator: str = ""
    max_version: str = ""
    max_operator: str = ""
    unfixed: bool = False


class _Known(BaseModel):

    model_config = ConfigDict(extra="ignore")

    checked_at: float
    listed: bool
    closed: bool = False
    entries: list[_Entry] = []


def _text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    plain = html.unescape(re.sub(r"<[^>]{0,200}>", " ", value))
    return " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", plain).split())[:limit]


def _safe_link(value: Any) -> str:
    link = value if isinstance(value, str) and len(value) <= 400 else ""
    try:
        parts = urlsplit(link)
        host = (parts.hostname or "").lower()
    except ValueError:
        return ""
    known = any(host == h or host.endswith("." + h) for h in _LINK_HOSTS)
    if parts.scheme != "https" or not known or "@" in parts.netloc:
        return ""
    return link if link.isprintable() and " " not in link else ""


def _severity(impact: Any) -> tuple[Severity, float | None]:
    scores = []
    for name in ("cvss4", "cvss3", "cvss"):
        block = impact.get(name) if isinstance(impact, dict) else None
        try:
            scores.append(float(block["score"]) if isinstance(block, dict) else 0.0)
        except (KeyError, TypeError, ValueError):
            continue
    score = next((s for s in scores if 0 < s <= 10), None)
    if score is None:
        return "high", None
    if score >= 9:
        return "critical", score
    if score >= 7:
        return "high", score
    return ("medium" if score >= 4 else "low"), score


def _read_entry(raw: Any) -> _Entry:
    if not isinstance(raw, dict) or not isinstance(raw.get("operator"), dict):
        raise BadAnswerError("entry")
    sources = [s for s in raw.get("source") or [] if isinstance(s, dict)]
    cve = next(
        (str(s["id"]) for s in sources if _CVE_RE.fullmatch(str(s.get("id")))), ""
    )
    links = [_safe_link(s.get("link")) for s in sources]
    title = next(
        (
            t
            for s in sources
            if (t := _text(s.get("name"), 200)) and not _CVE_RE.fullmatch(t)
        ),
        _text(raw.get("name"), 200),
    )
    severity, score = _severity(raw.get("impact"))
    operator = raw["operator"]

    def bound(key: str) -> str:
        return str(operator.get(key) or "").strip()[:40]

    return _Entry(
        vulnerability=Vulnerability(
            uuid=_text(raw.get("uuid"), 80) or title,
            title=title or "-",
            cve=cve,
            link=(
                f"https://www.cve.org/CVERecord?id={cve}"
                if cve
                else next((link for link in links if link), "")
            ),
            severity=severity,
            score=score,
            published=min(
                (d for s in sources if (d := _text(s.get("date"), 10))), default=""
            ),
        ),
        min_version=bound("min_version"),
        min_operator=bound("min_operator").lower(),
        max_version=bound("max_version"),
        max_operator=bound("max_operator").lower(),
        unfixed=str(operator.get("unfixed")) == "1",
    )


def read_answer(body: bytes, now: float) -> _Known:
    try:
        answer = json.loads(body)
    except (ValueError, RecursionError) as exc:
        raise BadAnswerError("not_json") from exc
    if not isinstance(answer, dict) or answer.get("error") not in (0, "0"):
        raise BadAnswerError("error_flag")
    data = answer.get("data")
    if not isinstance(data, dict) or "vulnerability" not in data:
        raise BadAnswerError("no_data")
    raw = data["vulnerability"]
    if raw is not None and not isinstance(raw, list):
        raise BadAnswerError("vulnerability")
    return _Known(
        checked_at=now,
        listed=bool(data.get("name")) or bool(raw),
        closed=str(data.get("closed")) == "1",
        entries=[_read_entry(item) for item in raw or []],
    )


def _affects(entry: _Entry, version: str) -> bool | None:
    bounds = [
        (op, value)
        for op, value in (
            (entry.min_operator, entry.min_version),
            (entry.max_operator, entry.max_version),
        )
        if op or value
    ]
    if any(op not in _OPERATORS or not _VERSION_RE.fullmatch(v) for op, v in bounds):
        return None
    if not bounds and not entry.unfixed:
        return None
    return all(_holds(version, op, value) for op, value in bounds)


def _fix(hits: list[_Entry]) -> tuple[str, bool]:
    fixed, after = "", False
    for entry in hits:
        if entry.unfixed or entry.max_operator not in ("lt", "le"):
            return "", False
        order = compare_versions(entry.max_version, fixed) if fixed else 1
        inclusive = entry.max_operator == "le"
        if order > 0:
            fixed, after = entry.max_version, inclusive
        elif order == 0:
            after = after or inclusive
    return fixed, after


def judge(item: InventoryItem, known: _Known | None) -> SoftwareItem:
    result = SoftwareItem(
        site_id=item.site_id,
        kind=item.kind,
        slug=item.slug,
        version=item.version,
        state="pending",
    )
    if not _SLUG_RE.fullmatch(item.slug) or not _VERSION_RE.fullmatch(item.version):
        result.state = "not_checkable"
        return result
    if known is None:
        return result
    result.closed = known.closed
    if not known.listed:
        result.state = "not_listed"
        return result
    verdicts = [(entry, _affects(entry, item.version)) for entry in known.entries]
    hits = [entry for entry, affected in verdicts if affected]
    if not hits:
        unclear = any(affected is None for _, affected in verdicts)
        result.state = "unclear" if unclear else "clean"
        return result
    hits.sort(
        key=lambda e: (
            -_SEVERITY_RANK[e.vulnerability.severity],
            -(e.vulnerability.score or 0),
        )
    )
    result.state = "vulnerable"
    result.severity = hits[0].vulnerability.severity
    result.fixed_in, result.fixed_after = _fix(hits)
    result.vulnerabilities = [entry.vulnerability for entry in hits]
    return result


class _Name(NamedTuple):
    kind: str
    slug: str


async def _load_json(key: str) -> Any:
    raw = await db.get(key)
    if isinstance(raw, (str, bytes)):
        try:
            return json.loads(raw)
        except ValueError:
            return None
    return raw


async def _load_known(name: _Name) -> _Known | None:
    data = await _load_json(f"{_ENTRY_PREFIX}{name.kind}:{name.slug}")
    try:
        return _Known.model_validate(data) if isinstance(data, dict) else None
    except ValidationError:
        return None


async def _load_all(items: Sequence[InventoryItem]) -> dict[_Name, _Known | None]:
    names = {_Name(i.kind, i.slug) for i in items if _SLUG_RE.fullmatch(i.slug)}
    return {name: await _load_known(name) for name in names}


async def software_report(agent_id: str) -> SoftwareResponse:
    record = await store.get_agent(agent_id)
    enabled = bool(record and settings_of(record).vuln_check_enabled)
    inventory = await store.get_inventory(agent_id)
    if inventory is None or not enabled:
        return SoftwareResponse(
            agent_id=agent_id,
            enabled=enabled,
            inventory_at=inventory.received_at if inventory else None,
        )
    known = await _load_all(inventory.items)
    status = await _load_json(_STATUS_KEY)
    status = status if isinstance(status, dict) else {}
    items = [judge(i, known.get(_Name(i.kind, i.slug))) for i in inventory.items]
    items.sort(key=_order)
    return SoftwareResponse(
        agent_id=agent_id,
        enabled=True,
        inventory_at=inventory.received_at,
        omitted=inventory.omitted,
        checked_at=status.get("checked_at"),
        database_error=bool(status.get("error")),
        items=items,
    )


def _order(item: SoftwareItem) -> tuple[int, int, str]:
    rank = _SEVERITY_RANK[item.severity] if item.severity else -1
    return (0 if item.state == "vulnerable" else 1), -rank, item.slug


_check_lock = asyncio.Lock()
_retry_after: dict[_Name, float] = {}
_requested: asyncio.Task[None] | None = None
_again = False


def _api_base() -> str:
    base = WPAgentConfig().WP_AGENT_VULN_API_URL.strip().rstrip("/")
    try:
        parts = urlsplit(base)
        valid = parts.scheme == "https" and parts.hostname and not parts.query
    except ValueError:
        valid = False
    return base if valid and "@" not in base else ""


async def _due_names() -> list[_Name]:
    now = time.time()
    max_age = max(6, WPAgentConfig().WP_AGENT_VULN_REFRESH_HOURS) * 3600
    names: set[_Name] = set()
    for record in await store.list_agents():
        if not settings_of(record).vuln_check_enabled:
            continue
        inventory = await store.get_inventory(record.agent_id)
        if inventory is None or record.status == "revoked":
            continue
        names |= {
            _Name(i.kind, i.slug)
            for i in inventory.items
            if _SLUG_RE.fullmatch(i.slug) and _VERSION_RE.fullmatch(i.version)
        }
    due = []
    for name in sorted(names):
        if _retry_after.get(name, 0) > time.monotonic():
            continue
        known = await _load_known(name)
        if known is None or not 0 <= now - known.checked_at < max_age:
            due.append(name)
    return due


async def _refresh(names: list[_Name]) -> None:
    import aiohttp

    base = _api_base()
    if not base:
        _logger.warning("WP_AGENT_VULN_API_URL must be an https:// address")
        return
    limit = min(max(65536, WPAgentConfig().WP_AGENT_VULN_MAX_RESPONSE_BYTES), 2**24)
    failures = 0
    answered = False
    async with open_session() as session:
        for n, name in enumerate(names):
            if n:
                await asyncio.sleep(_REQUEST_SPACING_SECONDS)
            try:
                body = await download(
                    session, f"{base}/{name.kind}/{name.slug}/", limit
                )
                known = await asyncio.to_thread(read_answer, body, time.time())
            except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as exc:
                _logger.warning(
                    "vulnerability look-up of %s %s failed: %s",
                    name.kind,
                    name.slug,
                    str(exc) or type(exc).__name__,
                )
                _retry_after[name] = time.monotonic() + _RETRY_AFTER_SECONDS
                failures += 1
                if failures >= _GIVE_UP_AFTER:
                    break
                continue
            failures = 0
            answered = True
            _retry_after.pop(name, None)
            await db.set(
                f"{_ENTRY_PREFIX}{name.kind}:{name.slug}",
                known.model_dump_json(),
                expire=_ENTRY_TTL_SECONDS,
                durable=False,
            )
    await _note_status(answered, failed=failures > 0)


async def _note_status(answered: bool, *, failed: bool) -> None:
    status = await _load_json(_STATUS_KEY)
    checked_at = status.get("checked_at") if isinstance(status, dict) else None
    if answered:
        checked_at = datetime.now(UTC).isoformat(timespec="seconds")
    await db.set(
        _STATUS_KEY,
        json.dumps({"checked_at": checked_at, "error": failed}),
        durable=False,
    )


def _alert(
    edit: store.AgentEdit, item: SoftwareItem, condition: str, now_iso: str
) -> AgentAlertRecord:
    record = edit.record
    first = item.vulnerabilities[0]
    if not item.fixed_in:
        advice = "no fixed version is known"
    elif item.fixed_after:
        advice = f"update to a version newer than {item.fixed_in}"
    else:
        advice = f"update to {item.fixed_in}"
    fingerprint = "\n".join(sorted(v.uuid for v in item.vulnerabilities))
    names = ", ".join((v.cve or v.title) for v in item.vulnerabilities[:5])
    return AgentAlertRecord(
        event_id=edit.condition_event_id(condition, fingerprint),
        agent_id=record.agent_id,
        category="vuln",
        severity=item.severity or "high",
        summary=(
            f"Known vulnerability in {item.kind} {item.slug} {item.version} "
            f"on {record.label}: {advice} ({first.cve or first.title})"
        ),
        site_id=item.site_id,
        path=f"wp-content/{item.kind}s/{item.slug}/",
        reason=ALERT_REASON,
        diff_summary=f"{advice}; {len(item.vulnerabilities)} known: {names}",
        observed_at=now_iso,
        received_at=now_iso,
    )


def _core_alert(edit: store.AgentEdit, latest: str, now_iso: str) -> AgentAlertRecord:
    record = edit.record
    return AgentAlertRecord(
        event_id=edit.condition_event_id(_CORE_CONDITION, record.wp_version or ""),
        agent_id=record.agent_id,
        category="vuln",
        severity="high",
        summary=(
            f"WordPress {record.wp_version} on {record.label} has known security "
            f"holes: update to {latest}"
        ),
        reason=CORE_ALERT_REASON,
        diff_summary=f"installed {record.wp_version}, current {latest}",
        observed_at=now_iso,
        received_at=now_iso,
    )


async def _assess(agent_id: str, announce: Announce) -> int:
    now_iso = datetime.now(UTC).isoformat(timespec="seconds")
    async with store.edit_agent(agent_id) as edit:
        record = edit.record
        enabled = settings_of(record).vuln_check_enabled
        inventory = await store.get_inventory(agent_id) if enabled else None
        items = inventory.items if inventory else []
        known = await _load_all(items)
        judged = [judge(i, known.get(_Name(i.kind, i.slug))) for i in items]
        alerts: list[AgentAlertRecord] = []
        undecided: set[str] = set()
        if enabled:
            versions = await platform_versions.load()
            core = versions.core_state(record.wp_version)
            if core == "insecure":
                alerts.append(_core_alert(edit, versions.latest_core(), now_iso))
            elif core == "unknown":
                undecided.add(_CORE_CONDITION)
        for item in judged:
            condition = f"{_CONDITION_PREFIX}{item.site_id}:{item.kind}:{item.slug}"
            if item.state == "vulnerable":
                alerts.append(_alert(edit, item, condition, now_iso))
            elif item.state in ("pending", "unclear"):
                undecided.add(condition)
        current = {a.event_id for a in alerts}
        for kind in [k for k in record.conditions if k.startswith(_CONDITION_PREFIX)]:
            event_id = record.conditions[kind].event_id
            if event_id not in current:
                if kind in undecided:
                    current.add(event_id)
                else:
                    edit.clear_condition(kind)
        await edit.acknowledge(
            lambda a: a.get("category") == "vuln"
            and not a.get("acknowledged")
            and a.get("event_id") not in current,
            _RESOLVED_BY,
            now_iso,
        )
        accepted = await edit.add_alerts(alerts)
        record.vulnerable_count = (
            sum(1 for i in judged if i.state == "vulnerable")
            if inventory and any(i.state != "pending" for i in judged)
            else None
        )
        if record.status in ("online", "degraded"):
            await edit.settle_status()
        label = record.label
    await announce(agent_id, label, accepted)
    return len(accepted)


async def _assess_all(announce: Announce) -> int:
    found = 0
    for record in await store.list_agents():
        if record.status in ("pending", "revoked"):
            continue
        try:
            found += await _assess(record.agent_id, announce)
        except (WPAgentForbiddenError, WPAgentNotFoundError):
            continue
    return found


async def run_check(announce: Announce) -> int:
    cfg = WPAgentConfig()
    if not cfg.WP_AGENT_ENABLED:
        return 0
    async with _check_lock:
        found = await _assess_all(announce)
        enabled = any(
            settings_of(r).vuln_check_enabled and r.status != "revoked"
            for r in await store.list_agents()
        )
        due = await _due_names()
        newer = await platform_versions.refresh() if enabled else False
        if due:
            await _refresh(due)
        if due or newer:
            found += await _assess_all(announce)
        return found


def request_check(announce: Announce) -> None:
    global _requested, _again
    if _requested is not None and not _requested.done():
        _again = True
        return
    _requested = asyncio.create_task(_run_requested(announce))


async def _run_requested(announce: Announce) -> None:
    global _again
    while True:
        _again = False
        try:
            await run_check(announce)
        except Exception as exc:  # noqa: BLE001
            _logger.error("wp-agent vulnerability check failed: %s", exc)
        if not _again:
            return
