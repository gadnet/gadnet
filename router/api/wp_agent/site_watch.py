from __future__ import annotations

import asyncio
import socket
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from typing import Any, NamedTuple

from ..core.config import WPAgentConfig
from ..infrastructure.logging.logger_factory import get_module_logger
from . import store
from .errors import WPAgentForbiddenError, WPAgentNotFoundError
from .host_settings import settings_of
from .models import (
    AgentAlertRecord,
    SiteCheckState,
    SiteInfoResponse,
    WPAgentRecord,
)
from .site_info import inspect_site

_logger = get_module_logger(__name__)

Announce = Callable[[str, str, Sequence[AgentAlertRecord]], Awaitable[None]]

DOWN = "site_down"
CERTIFICATE = "site_certificate"
_REASONS = (DOWN, CERTIFICATE)
_RESOLVED_BY = "gadnet"
_AT_ONCE = 4

_failures: dict[tuple[str, str], int] = {}
_last_check: dict[str, tuple[str, SiteCheckState]] = {}
_check_lock = asyncio.Lock()


def last_site_check(agent_id: str) -> tuple[str | None, SiteCheckState]:
    return _last_check.get(agent_id, (None, ""))


class _Problem(NamedTuple):
    fingerprint: str
    text: str


def _static_connector(addresses: Sequence[str]) -> Any:
    import aiohttp

    class _StaticResolver(aiohttp.abc.AbstractResolver):
        async def resolve(
            self,
            host: str,
            port: int = 0,
            family: socket.AddressFamily = socket.AF_INET,
        ) -> list[aiohttp.abc.ResolveResult]:
            return [
                {
                    "hostname": host,
                    "host": addr,
                    "port": port,
                    "family": socket.AF_INET6 if ":" in addr else socket.AF_INET,
                    "proto": 0,
                    "flags": socket.AI_NUMERICHOST,
                }
                for addr in addresses
            ]

        async def close(self) -> None:
            pass

    return aiohttp.TCPConnector(resolver=_StaticResolver())


async def _answers(url: str, addresses: Sequence[str] = ()) -> _Problem | None:
    import aiohttp

    seconds = 3 * WPAgentConfig().WP_AGENT_SITE_CHECK_TIMEOUT_SECONDS
    connector = _static_connector(addresses) if addresses else None
    try:
        async with (
            aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=seconds),
                headers={"User-Agent": "GADNET"},
                trust_env=False,
                connector=connector,
            ) as session,
            session.get(url, allow_redirects=False, ssl=False) as resp,
        ):
            if resp.status < 500:
                return None
            return _Problem("down", f"the server answers with error {resp.status}")
    except TimeoutError:
        return _Problem("down", f"no answer within {seconds} seconds")
    except (aiohttp.ClientError, OSError, ValueError):
        return _Problem("down", "no connection")


def _certificate_problem(info: SiteInfoResponse, now: datetime) -> _Problem | None:
    cert = info.certificate
    if cert is None or cert.state == "unreachable" or not cert.not_after:
        return None
    end = datetime.fromisoformat(cert.not_after)
    if end <= now:
        return _Problem(f"expired:{cert.not_after}", f"expired on {end:%Y-%m-%d}")
    if cert.state == "untrusted":
        return _Problem(
            f"untrusted:{cert.problem}", f"browsers do not trust it: {cert.problem}"
        )
    if (end - now).days < WPAgentConfig().WP_AGENT_SITE_CERT_WARN_DAYS:
        return _Problem(f"ends:{cert.not_after}", f"ends on {end:%Y-%m-%d}")
    return None


async def _look(
    url: str, *, allow_private: bool = False
) -> tuple[dict[str, _Problem | None], SiteCheckState]:
    info = await inspect_site(url, allow_private=allow_private)
    if info.state in ("local", "no_address"):
        return dict.fromkeys(_REASONS), "local"
    if info.state == "unresolved":
        return {DOWN: _Problem("down", "its name is not found in DNS")}, "problem"
    found = {DOWN: await _answers(url, info.addresses)}
    if info.certificate is None or info.certificate.state != "unreachable":
        found[CERTIFICATE] = _certificate_problem(info, datetime.now(UTC))
    if any(found.values()):
        state: SiteCheckState = "problem"
    elif url.lower().startswith("http://"):
        state = "http_only"
    else:
        state = "ok"
    return found, state


def _alert(
    edit: store.AgentEdit, reason: str, problem: _Problem, now_iso: str
) -> AgentAlertRecord:
    record = edit.record
    what = "does not work" if reason == DOWN else "has a certificate problem"
    return AgentAlertRecord(
        event_id=edit.condition_event_id(reason, problem.fingerprint),
        agent_id=record.agent_id,
        category="site",
        severity="high",
        summary=f"The site {record.label} {what}: {problem.text}",
        reason=reason,
        diff_summary=problem.text,
        observed_at=now_iso,
        received_at=now_iso,
    )


async def _settle(
    agent_id: str, found: dict[str, _Problem | None], announce: Announce
) -> int:
    now_iso = datetime.now(UTC).isoformat(timespec="seconds")
    async with store.edit_agent(agent_id) as edit:
        record = edit.record
        alerts = [_alert(edit, r, p, now_iso) for r, p in found.items() if p]
        over = {r for r, p in found.items() if p is None}
        for reason in over:
            edit.clear_condition(reason)
        current = {a.event_id for a in alerts}
        await edit.acknowledge(
            lambda a: a.get("category") == "site"
            and not a.get("acknowledged")
            and a.get("reason") in found
            and a.get("event_id") not in current,
            _RESOLVED_BY,
            now_iso,
        )
        accepted = await edit.add_alerts(alerts)
        if record.status in ("online", "degraded"):
            await edit.settle_status()
        label = record.label
    await announce(agent_id, label, accepted)
    return len(accepted)


async def _internet_works() -> bool:
    from ..monitoring.internet_connectivity import check_internet_connectivity

    return bool((await check_internet_connectivity()).get("status") == "online")


def _is_watched(record: WPAgentRecord) -> bool:
    return (
        record.status not in ("pending", "revoked")
        and bool(record.site_url)
        and settings_of(record).site_check_enabled
    )


async def check_sites(announce: Announce) -> int:
    cfg = WPAgentConfig()
    if not cfg.WP_AGENT_ENABLED:
        return 0
    async with _check_lock:
        records = [r for r in await store.list_agents() if r.status != "revoked"]
        known = {r.agent_id for r in records}
        for key in [k for k in _failures if k[0] not in known]:
            del _failures[key]
        for agent_id in [k for k in _last_check if k not in known]:
            del _last_check[agent_id]
        gate = asyncio.Semaphore(_AT_ONCE)

        async def look(
            record: WPAgentRecord,
        ) -> tuple[dict[str, _Problem | None], SiteCheckState]:
            if not _is_watched(record):
                _last_check.pop(record.agent_id, None)
                return dict.fromkeys(_REASONS), ""
            async with gate:
                try:
                    return await _look(
                        record.site_url,
                        allow_private=record.transport_mode == "direct",
                    )
                except (
                    Exception
                ) as exc:  # noqa: BLE001
                    _logger.warning("site check of %s failed: %s", record.agent_id, exc)
                    return {}, ""

        results = await asyncio.gather(*(look(r) for r in records))
        online: bool | None = None
        if any(found.get(DOWN) is not None for found, _ in results):
            online = await _internet_works()
        now_iso = datetime.now(UTC).isoformat(timespec="seconds")
        new = 0
        for record, (found, state) in zip(records, results, strict=True):
            if state and not (found.get(DOWN) is not None and online is False):
                _last_check[record.agent_id] = (now_iso, state)
            settled: dict[str, _Problem | None] = {}
            for reason, problem in found.items():
                key = (record.agent_id, reason)
                if problem is None:
                    _failures.pop(key, None)
                    if reason in record.conditions:
                        settled[reason] = None
                    continue
                if reason == DOWN and online is False:
                    continue
                _failures[key] = _failures.get(key, 0) + 1
                if _failures[key] >= cfg.WP_AGENT_SITE_CHECK_FAILURES:
                    settled[reason] = problem
            if not settled:
                continue
            try:
                new += await _settle(record.agent_id, settled, announce)
            except (WPAgentForbiddenError, WPAgentNotFoundError):
                continue
        return new
