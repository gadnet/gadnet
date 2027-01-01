from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import NamedTuple, get_args

from ..core.config import WPAgentConfig
from . import platform_versions, store, vulnerabilities
from .models import (
    AgentAlertRecord,
    CheckState,
    OwaspCategory,
    OwaspFinding,
    OwaspId,
    OwaspResponse,
    SensorStatus,
    Severity,
    StoredPosture,
    WebActivity,
    WPAgentRecord,
)

_STALE_AFTER = timedelta(hours=49)
_ALERTS_READ = 1000
_RANK = {name: n for n, name in enumerate(get_args(Severity))}


class _Check(NamedTuple):
    category: OwaspId
    severity: Severity


SETTINGS: dict[str, _Check] = {
    "open_registration": _Check("A01", "high"),
    "file_editor": _Check("A02", "low"),
    "exposed_files": _Check("A02", "medium"),
    "public_logs": _Check("A02", "medium"),
    "admin_tools": _Check("A02", "high"),
    "world_writable": _Check("A02", "medium"),
    "config_readable": _Check("A02", "low"),
    "auto_updates": _Check("A03", "medium"),
    "secret_keys": _Check("A04", "high"),
    "site_https": _Check("A04", "high"),
    "password_hashes": _Check("A04", "low"),
    "admin_login": _Check("A07", "low"),
    "errors_shown": _Check("A10", "medium"),
}

_SENSORS: dict[OwaspId, tuple[str, ...]] = {
    "A01": ("database", "web_log"),
    "A05": ("processes", "web_log"),
    "A07": ("database", "web_log"),
    "A08": ("files",),
    "A10": ("web_log",),
}
_ALL_SENSORS = ("files", "live_files", "database", "processes", "web_log")

ALERTS: dict[str, OwaspId] = {
    "new_admin_user": "A01",
    "new_super_admin": "A01",
    "role_escalated_to_admin": "A01",
    "admin_removed": "A01",
    "super_admin_removed": "A01",
    "option_changed": "A02",
    "user_spike": "A07",
    "admin_password_changed": "A07",
    "admin_email_changed": "A07",
    "admin_activation_key_set": "A07",
    "admin_app_password_added": "A07",
    "db_state_missing": "A09",
    "password_guessing": "A07",
    "login_after_guessing": "A07",
    "sensitive_file_served": "A01",
    "uploaded_php_ran": "A01",
    "server_error_spike": "A10",
    "site_certificate": "A04",
}
_ALERT_KINDS: dict[str, OwaspId] = {
    "fim": "A08",
    "release": "A08",
    "db": "A01",
    "proc": "A05",
    "web": "A05",
    "vuln": "A03",
    "health": "A09",
    "offline": "A09",
    "seq_anomaly": "A09",
    "site": "A10",
}


def _check(
    code: str,
    state: CheckState,
    severity: Severity | None = None,
    detail: str = "",
    site_id: str | None = None,
    count: int = 1,
) -> OwaspFinding:
    return OwaspFinding(
        code=code,
        kind="check",
        state=state,
        severity=severity if state == "fail" else None,
        site_id=site_id,
        detail=detail,
        count=count,
    )


def _settings(posture: StoredPosture, now: datetime) -> dict[str, list[OwaspFinding]]:
    out: dict[str, list[OwaspFinding]] = {c: [] for c in get_args(OwaspId)}
    sites = {
        site_id: site
        for site_id, site in posture.sites.items()
        if now - datetime.fromisoformat(site.received_at) < _STALE_AFTER
    }
    for code, check in SETTINGS.items():
        if not sites:
            out[check.category].append(_check(code, "unknown"))
        for site_id, site in sites.items():
            item = next((i for i in site.items if i.check == code), None)
            out[check.category].append(
                _check(
                    code,
                    item.state if item else "unknown",
                    check.severity,
                    item.detail if item else "",
                    site_id,
                )
            )
    return out


def _sensor(sensors: list[SensorStatus], name: str) -> OwaspFinding:
    code = f"sensor_{name}"
    found = [s for s in sensors if s.name == name]
    bad = next((s for s in found if s.state != "ok"), None)
    if bad is not None:
        return _check(code, "unknown", detail=bad.detail or "", site_id=bad.site_id)
    return _check(code, "pass" if found else "unknown")


def _monitoring(record: WPAgentRecord) -> list[OwaspFinding]:
    out = [
        _check(
            "agent_reports",
            "pass" if record.status in ("online", "degraded") else "fail",
            "high",
        )
    ]
    for name in _ALL_SENSORS:
        finding = _sensor(record.sensors, name)
        if any(s.name == name and s.state == "error" for s in record.sensors):
            finding.state, finding.severity = "fail", "high"
        out.append(finding)
    return out


def _integrity(record: WPAgentRecord) -> list[OwaspFinding]:
    pinned = record.pinned_baseline_hash
    files: dict[bool | None, CheckState] = {True: "pass", False: "fail"}
    return [
        _check("official_files", files.get(record.release_ok, "unknown"), "medium"),
        _check(
            "approved_baseline",
            "pass" if pinned and pinned == record.latest_baseline_hash else "unknown",
        ),
    ]


def _php_fixes(
    record: WPAgentRecord, versions: platform_versions.PlatformVersions
) -> OwaspFinding:
    missing = versions.php_missing_fix(record.php_version)
    if missing is None:
        return _check("php_fixes", "unknown")
    if not missing:
        return _check("php_fixes", "pass")
    return _check(
        "php_fixes",
        "fail" if record.php_source == "own" else "unknown",
        "high",
        f"{record.php_version} -> {missing}",
    )


async def _supply_chain(record: WPAgentRecord) -> list[OwaspFinding]:
    versions = await platform_versions.load()
    core = versions.core_state(record.wp_version)
    latest = versions.latest_core()
    out = [
        _check(
            "wordpress_version",
            {"latest": "pass", "unknown": "unknown"}.get(core, "fail"),
            "high" if core == "insecure" else "low",
            f"{record.wp_version or '?'} -> {latest}" if latest else "",
        )
    ]
    php, until = versions.php_support(record.php_version)
    out.append(
        _check(
            "php_version",
            {"supported": "pass", "ended": "fail"}.get(php, "unknown"),
            "high" if record.php_source == "own" else "medium",
            f"{record.php_version}, {until}" if until else record.php_version or "",
        )
    )
    if php != "ended":
        out.append(_php_fixes(record, versions))
    report = await vulnerabilities.software_report(record.agent_id)
    states = [i.state for i in report.items]
    if not report.enabled or report.inventory_at is None or not states:
        out.append(_check("known_vulnerabilities", "unknown"))
        return out
    undecided = sum(1 for s in states if s not in ("clean", "vulnerable"))
    if vulnerable := states.count("vulnerable"):
        worst = max(
            (i.severity or "high" for i in report.items if i.state == "vulnerable"),
            key=_RANK.__getitem__,
        )
        out.append(_check("known_vulnerabilities", "fail", worst, count=vulnerable))
    if undecided:
        out.append(_check("software_not_checked", "unknown", count=undecided))
    elif not vulnerable:
        out.append(_check("known_vulnerabilities", "pass"))
    return out


def alert_code(alert: AgentAlertRecord) -> str:
    if alert.category == "release":
        return (
            "baseline_hash_changed"
            if alert.reason == "baseline_hash_changed"
            else "release_failed"
        )
    return alert.anomaly_type or alert.reason or alert.category


def _alerts(
    alerts: Iterable[AgentAlertRecord],
) -> dict[str, dict[str, OwaspFinding]]:
    out: dict[str, dict[str, OwaspFinding]] = {c: {} for c in get_args(OwaspId)}
    for alert in alerts:
        if alert.acknowledged or alert.severity == "low" or alert.category == "vuln":
            continue
        code = alert_code(alert)
        group = out[ALERTS.get(code) or _ALERT_KINDS[alert.category]]
        known = group.get(code)
        if known is None:
            group[code] = OwaspFinding(
                code=code,
                kind="alert",
                state="fail",
                severity=alert.severity,
                site_id=alert.site_id,
            )
            continue
        known.count += 1
        if _RANK[alert.severity] > _RANK[known.severity or "low"]:
            known.severity = alert.severity
    return out


def _judge(category: OwaspId, findings: list[OwaspFinding]) -> OwaspCategory:
    failed = [f for f in findings if f.state == "fail"]
    if category == "A06":
        return OwaspCategory(id=category, state="not_checkable", findings=findings)
    if any(f.severity in ("high", "critical") for f in failed):
        state = "problem"
    elif failed:
        state = "attention"
    elif all(f.state == "unknown" for f in findings):
        state = "unchecked"
    elif any(f.state == "unknown" for f in findings):
        state = "partial"
    else:
        state = "ok"
    order = {"fail": 0, "unknown": 1, "pass": 2}
    findings.sort(key=lambda f: (order[f.state], -_RANK.get(f.severity or "low", 0)))
    return OwaspCategory(id=category, state=state, findings=findings)


def _attempts(posture: StoredPosture, now: datetime) -> WebActivity | None:
    total: WebActivity | None = None
    for site in posture.sites.values():
        fresh = now - datetime.fromisoformat(site.received_at) < timedelta(hours=3)
        if site.web is None or not fresh:
            continue
        total = total or WebActivity(requests=0)
        total.requests += site.web.requests
        for kind, count in site.web.counts.items():
            total.counts[kind] = total.counts.get(kind, 0) + count
    return total


async def owasp_report(record: WPAgentRecord) -> OwaspResponse:
    now = datetime.now(UTC)
    posture = await store.get_posture(record.agent_id)
    received = max((s.received_at for s in posture.sites.values()), default=None)
    findings = _settings(posture, now)
    findings["A03"] += await _supply_chain(record)
    findings["A08"] += _integrity(record)
    findings["A09"] += _monitoring(record)
    for category, names in _SENSORS.items():
        findings[category] += [_sensor(record.sensors, name) for name in names]
    limit = min(_ALERTS_READ, WPAgentConfig().WP_AGENT_ALERT_HISTORY_MAX)
    _, alerts = await store.list_alerts(record.agent_id, limit=limit)
    for category, group in _alerts(alerts).items():
        findings[category] += group.values()
    if any(f.code == "release_failed" for f in findings["A08"]):
        findings["A08"] = [f for f in findings["A08"] if f.code != "official_files"]
    return OwaspResponse(
        agent_id=record.agent_id,
        posture_at=received,
        stale=received is not None
        and now - datetime.fromisoformat(received) >= _STALE_AFTER,
        categories=[_judge(c, findings[c]) for c in get_args(OwaspId)],
        attempts=_attempts(posture, now),
    )
