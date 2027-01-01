from __future__ import annotations

from datetime import UTC, datetime
from math import ceil
from typing import Any

from ..infrastructure.logging.logger_factory import get_module_logger
from . import persistent_services

_logger = get_module_logger(__name__)

VERDICT_EXPECTED = "expected"
VERDICT_CHECK = "check"
VERDICT_SUSPICIOUS = "suspicious"

_STRONG_SIGMA = 3.0
_DOMINANT_SHARE = 0.5
_DESTINATIONS_SHOWN = 3
_SIMILAR_SHARE = 0.5
_HABIT_DAYS = 2
_MAX_WINDOW_HOURS = 24

_CONTEXT_FEATURES = frozenset(
    {
        "hour",
        "day_of_week",
        "is_weekend",
        "is_night",
        "is_business_hours",
        "zone",
        "event_type",
        "source_ip_hash",
        "dest_ip_hash",
    }
)

_URGENT_RULES = frozenset(
    {"brute_force", "port_scan", "volumetric_flood", "admin_access_dropped"}
)
_URGENT_TYPES = frozenset({"tls_fingerprint_blocked"})

_KNOWN_SERVICES: tuple[tuple[str, str, str], ...] = (
    ("icloud.com", "iCloud", "cloud_storage"),
    ("icloud-content.com", "iCloud", "cloud_storage"),
    ("dropbox.com", "Dropbox", "cloud_storage"),
    ("dropboxapi.com", "Dropbox", "cloud_storage"),
    ("drive.google.com", "Google Drive", "cloud_storage"),
    ("googleusercontent.com", "Google", "cloud_storage"),
    ("googleapis.com", "Google", "cloud_storage"),
    ("photos.google.com", "Google Photos", "cloud_storage"),
    ("onedrive.live.com", "OneDrive", "cloud_storage"),
    ("onedrive.com", "OneDrive", "cloud_storage"),
    ("1drv.com", "OneDrive", "cloud_storage"),
    ("sharepoint.com", "OneDrive", "cloud_storage"),
    ("mega.nz", "MEGA", "cloud_storage"),
    ("mega.co.nz", "MEGA", "cloud_storage"),
    ("pcloud.com", "pCloud", "cloud_storage"),
    ("box.com", "Box", "cloud_storage"),
    ("wetransfer.com", "WeTransfer", "cloud_storage"),
    ("backblazeb2.com", "Backblaze", "backup"),
    ("backblaze.com", "Backblaze", "backup"),
    ("idrive.com", "IDrive", "backup"),
    ("crashplan.com", "CrashPlan", "backup"),
    ("synology.me", "Synology", "backup"),
    ("quickconnect.to", "Synology", "backup"),
    ("zoom.us", "Zoom", "video_call"),
    ("teams.microsoft.com", "Microsoft Teams", "video_call"),
    ("teams.live.com", "Microsoft Teams", "video_call"),
    ("skype.com", "Skype", "video_call"),
    ("meet.google.com", "Google Meet", "video_call"),
    ("webex.com", "Webex", "video_call"),
    ("discord.com", "Discord", "video_call"),
    ("discord.gg", "Discord", "video_call"),
    ("discord.media", "Discord", "video_call"),
    ("whatsapp.net", "WhatsApp", "video_call"),
    ("whatsapp.com", "WhatsApp", "video_call"),
    ("facetime.apple.com", "FaceTime", "video_call"),
    ("signal.org", "Signal", "video_call"),
    ("youtube.com", "YouTube", "video_upload"),
    ("googlevideo.com", "YouTube", "video_upload"),
    ("twitch.tv", "Twitch", "streaming"),
    ("live-video.net", "Twitch", "streaming"),
    ("contribute.live-video.net", "Twitch", "streaming"),
    ("amazonaws.com", "Amazon Web Services", "cloud_storage"),
    ("github.com", "GitHub", "developer"),
    ("githubusercontent.com", "GitHub", "developer"),
    ("gitlab.com", "GitLab", "developer"),
    ("docker.io", "Docker", "developer"),
)


def known_service(domain: str | None) -> dict[str, str] | None:
    name = (domain or "").strip().lower().rstrip(".")
    if not name:
        return None
    for suffix, label, kind in _KNOWN_SERVICES:
        if name == suffix or name.endswith("." + suffix):
            return {"name": label, "kind": kind}
    return None


def _parse_time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        moment = value
    elif isinstance(value, str) and value:
        try:
            moment = datetime.fromisoformat(value)
        except ValueError:
            return None
    else:
        return None
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _signal(metadata: dict[str, Any]) -> dict[str, Any] | None:
    score = metadata.get("anomaly_score")
    threshold = metadata.get("score_threshold")
    high_cut = metadata.get("high_severity_cut")
    if not isinstance(score, (int, float)) or not isinstance(threshold, (int, float)):
        return None
    out: dict[str, Any] = {"score": round(float(score), 3), "threshold": threshold}
    band = (
        threshold - high_cut
        if isinstance(high_cut, (int, float)) and threshold > high_cut
        else None
    )
    if band:
        depth = (threshold - score) / band
        out["strength"] = (
            "strong" if depth >= 1 else "clear" if depth >= 0.5 else "weak"
        )
    return out


def _deviations(metadata: dict[str, Any]) -> list[dict[str, Any]]:
    event = metadata.get("event") or {}
    rows = []
    for entry in metadata.get("feature_evidence") or ():
        if not isinstance(entry, dict):
            continue
        feature = entry.get("feature")
        if feature == "value":
            feature = event.get("metric_name") or feature
        if not isinstance(feature, str) or feature in _CONTEXT_FEATURES:
            continue
        sigma = entry.get("sigma")
        rows.append(
            {
                "feature": feature,
                "observed": entry.get("observed"),
                "usual": entry.get("baseline_mean"),
                "sigma": sigma if isinstance(sigma, (int, float)) else None,
                "strong": isinstance(sigma, (int, float)) and sigma >= _STRONG_SIGMA,
            }
        )
    return rows


def _is_upload(metadata: dict[str, Any], deviations: list[dict[str, Any]]) -> bool:
    if "internet_upload" in (metadata.get("confirmed_traffic_patterns") or ()):
        return True
    if (metadata.get("tier1") or {}).get("rule") == "exfiltration_shape":
        return True
    return any("upload" in row["feature"] and row["strong"] for row in deviations)


def _is_serious_upload(alert: Any) -> bool:
    rule = ((alert.metadata or {}).get("tier1") or {}).get("rule")
    severity = str(getattr(alert.severity, "value", alert.severity)).lower()
    return rule == "exfiltration_shape" and severity in ("high", "critical")


def _alert_is_urgent(alert: Any) -> bool:
    rule = ((alert.metadata or {}).get("tier1") or {}).get("rule")
    severity = getattr(alert.severity, "value", alert.severity)
    return (
        rule in _URGENT_RULES
        or getattr(alert, "type", None) in _URGENT_TYPES
        or getattr(getattr(alert, "type", None), "value", None) in _URGENT_TYPES
        or severity == "critical"
    )


def is_urgent(alert: Any) -> bool:
    metadata = alert.metadata or {}
    return (
        _alert_is_urgent(alert)
        or bool(metadata.get("tier1_confirmation"))
        or bool((metadata.get("enforcement") or {}).get("applied"))
    )


def _same_device(alert: Any, mac: str, ip: str) -> bool:
    subject = (alert.metadata or {}).get("subject") or {}
    other_mac = str(subject.get("mac") or "").lower()
    if mac and other_mac:
        return other_mac == mac
    return bool(ip) and subject.get("ip") == ip


async def _other_urgent_alerts(alert: Any, mac: str, ip: str) -> int:
    if not mac and not ip:
        return 0
    from .anomaly_detector import anomaly_detector

    try:
        open_alerts = await anomaly_detector.get_active_alerts()
    except Exception as exc:  # noqa: BLE001
        _logger.debug("alert review: open alerts unavailable: %s", exc)
        return 0
    return sum(
        1
        for other in open_alerts
        if other.id != alert.id
        and _same_device(other, mac, ip)
        and _alert_is_urgent(other)
    )


async def _upload_destinations(mac: str, hours: int) -> dict[str, Any] | None:
    from ..network.traffic_accounting.aggregator import (
        traffic_destinations_aggregator,
    )

    try:
        result = await traffic_destinations_aggregator.summarize(
            [mac],
            hours=hours,
            classes=("internet",),
            limit=_DESTINATIONS_SHOWN * 2,
            direction="upload",
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug("alert review: traffic read failed: %s", exc)
        return None
    items = [i for i in result.get("items") or () if i.get("bytes_out")]
    if not items:
        return None
    ranked_total = sum(int(i["bytes_out"]) for i in items) or 1
    destinations = []
    for item in items[:_DESTINATIONS_SHOWN]:
        domain = item.get("domain")
        service = known_service(domain)
        code = item.get("country_code")
        destinations.append(
            {
                "name": domain or item.get("ip") or "",
                "ip": item.get("ip"),
                "service": service["name"] if service else None,
                "service_kind": service["kind"] if service else None,
                "country_code": code if code and code != "XX" else None,
                "share": round(int(item["bytes_out"]) / ranked_total, 2),
            }
        )
    return {
        "hours": hours,
        "bytes_out": int((result.get("summary") or {}).get("total_bytes_out") or 0),
        "items": destinations,
    }


async def _signed_in(
    mac: str, first: datetime | None, last: datetime | None
) -> dict[str, Any] | None:
    if not mac or first is None or last is None:
        return None
    from ..admin.routes._timeline_query import sign_ins_between
    from ..core.config import get_config

    lookback = int(get_config().security.SESSION_ABSOLUTE_TIMEOUT_SECONDS)
    try:
        found = await sign_ins_between(
            mac,
            int((first.timestamp() - lookback) * 1e9),
            int(last.timestamp() * 1e9),
        )
    except Exception as exc:  # noqa: BLE001
        _logger.debug("alert review: sign-ins unavailable: %s", exc)
        return None
    if not found:
        return None
    return {
        "count": len(found),
        "last_at": found[-1].get("timestamp"),
        "actor": found[-1].get("actor"),
    }


async def _seen_before(
    mac: str, first: datetime | None, last: datetime | None, now: datetime
) -> dict[str, Any] | None:
    if not mac or first is None or last is None:
        return None
    from ..core.config import get_config
    from ..network.traffic_accounting.history import hourly_internet_upload

    days = int(get_config().monitoring.TRAFFIC_ACCT_HISTORY_DAYS) or 3
    hours = await hourly_internet_upload(mac, days=days, now=now)
    lo, hi = int(first.timestamp()) // 3600 - 1, int(last.timestamp()) // 3600 + 1
    peak = max((v for h, v in hours.items() if lo <= h <= hi), default=0)
    earlier = {h: v for h, v in hours.items() if h < lo}
    if not peak or not earlier:
        return None
    with_data = {h // 24 for h, v in earlier.items() if v}
    similar = {h // 24 for h, v in earlier.items() if v >= peak * _SIMILAR_SHARE}
    return {"days": len(similar), "of": len(with_data)}


async def _trusts(alert: Any, destination: dict[str, Any]) -> bool:
    from .alert_exceptions import list_exceptions, trusted_destinations

    try:
        trusted = trusted_destinations(await list_exceptions(), alert)
    except Exception as exc:  # noqa: BLE001
        _logger.debug("alert review: exceptions unavailable: %s", exc)
        return False
    name = str(destination["name"]).lower().rstrip(".")
    return str(destination.get("ip") or "").lower() in trusted or any(
        name == entry or name.endswith("." + entry) for entry in trusted
    )


def _window_hours(first: datetime | None, now: datetime) -> int:
    if first is None:
        return 1
    span = max(0.0, (now - first).total_seconds()) / 3600
    return max(1, min(_MAX_WINDOW_HOURS, ceil(span) + 1))


def _decide(facts: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    reasons: list[dict[str, Any]] = []
    if facts["corroborated"]:
        reasons.append({"code": "rules_agree"})
    if facts["other_urgent_alerts"]:
        reasons.append({"code": "other_alerts", "count": facts["other_urgent_alerts"]})
    if facts["enforced"]:
        reasons.append({"code": "router_acted"})

    top = (facts.get("destinations") or {}).get("items") or []
    leader = top[0] if top else None
    explained = bool(
        leader and leader["service"] and leader["share"] >= _DOMINANT_SHARE
    )
    trusted = bool(
        leader and facts.get("trusted") and leader["share"] >= _DOMINANT_SHARE
    )
    unfamiliar = facts.get("unfamiliar_country")
    seen = facts.get("seen_before")
    habit = bool(seen and seen["days"] >= _HABIT_DAYS)
    signed_in = facts.get("signed_in")
    if signed_in:
        reasons.append({"code": "signed_in", **signed_in})
    if seen:
        reasons.append({"code": "seen_before" if habit else "first_time", **seen})
    if trusted and leader is not None:
        reasons.append(
            {
                "code": "trusted_destination",
                "name": leader["name"],
                "share": leader["share"],
            }
        )
    elif explained and leader is not None:
        reasons.append(
            {
                "code": "known_service",
                "service": leader["service"],
                "kind": leader["service_kind"],
                "share": leader["share"],
            }
        )
    elif leader is not None:
        reasons.append(
            {
                "code": "unknown_destination",
                "name": leader["name"],
                "share": leader["share"],
            }
        )
    session = facts.get("session_service")
    if session:
        reasons.append({"code": "persistent_service", **session})
    if unfamiliar:
        reasons.append({"code": "unfamiliar_country", **unfamiliar})

    strong = [d for d in facts["deviations"] if d["strong"]]
    if len(strong) == 1:
        reasons.append({"code": "single_measure", "feature": strong[0]["feature"]})
    elif len(strong) > 1:
        reasons.append({"code": "several_measures", "count": len(strong)})
    strength = (facts.get("signal") or {}).get("strength")
    if strength:
        reasons.append({"code": f"signal_{strength}"})
    if facts["occurrences"] > 1 and facts["minutes"]:
        reasons.append(
            {
                "code": "sustained",
                "occurrences": facts["occurrences"],
                "minutes": facts["minutes"],
            }
        )

    if facts["corroborated"] or facts["other_urgent_alerts"] or facts["enforced"]:
        return VERDICT_SUSPICIOUS, reasons
    if trusted:
        return VERDICT_EXPECTED, reasons
    if session and session["sessions"] == 1:
        return VERDICT_EXPECTED, reasons
    if unfamiliar and not explained:
        return VERDICT_SUSPICIOUS, reasons
    if habit and not unfamiliar and strength != "strong":
        return VERDICT_EXPECTED, reasons
    if facts.get("serious_upload"):
        return VERDICT_CHECK, reasons
    if explained and not unfamiliar and strength != "strong":
        return VERDICT_EXPECTED, reasons
    if signed_in and len(strong) <= 1 and not unfamiliar and strength != "strong":
        return VERDICT_EXPECTED, reasons
    if len(strong) <= 1 and strength == "weak" and not unfamiliar and leader is None:
        return VERDICT_EXPECTED, reasons
    return VERDICT_CHECK, reasons


async def _session_service(metadata: dict[str, Any]) -> dict[str, Any] | None:
    if (metadata.get("tier1") or {}).get("rule") != persistent_services.RULE:
        return None
    event = metadata.get("event") or {}
    service = metadata.get("destination_service")
    if not service:
        try:
            service = await persistent_services.identify(event)
        except Exception as exc:  # noqa: BLE001
            _logger.debug("alert review: service lookup failed: %s", exc)
    if not service:
        return None
    return {**service, "sessions": int(event.get("novel_sessions") or 1)}


async def review_alert(alert: Any, *, now: datetime | None = None) -> dict[str, Any]:
    now = now or datetime.now(UTC)
    metadata = alert.metadata or {}
    subject = metadata.get("subject") or {}
    mac = str(subject.get("mac") or "").lower()
    ip = str(subject.get("ip") or "")
    first = _parse_time(metadata.get("first_detected_at")) or _parse_time(
        alert.detected_at
    )
    last = _parse_time(metadata.get("last_detected_at")) or _parse_time(
        alert.detected_at
    )
    deviations = _deviations(metadata)
    country = metadata.get("destination_country") or {}
    facts: dict[str, Any] = {
        "subject": {
            "kind": subject.get("kind") or ("device" if mac or ip else "router"),
            "label": subject.get("label"),
            "mac": mac or None,
            "zone": subject.get("zone"),
        },
        "source": alert.source,
        "signal": _signal(metadata),
        "deviations": deviations,
        "occurrences": int(metadata.get("occurrences") or 1),
        "minutes": (
            round((last - first).total_seconds() / 60) if first and last else 0
        ),
        "corroborated": bool(metadata.get("tier1_confirmation")),
        "serious_upload": _is_serious_upload(alert),
        "enforced": bool((metadata.get("enforcement") or {}).get("applied")),
        "other_urgent_alerts": await _other_urgent_alerts(alert, mac, ip),
        "unfamiliar_country": (
            {
                "country_code": country.get("destination_country_code"),
                "share": country.get("upload_share"),
            }
            if country.get("destination_country_code")
            else None
        ),
        "destinations": (
            await _upload_destinations(mac, _window_hours(first, now))
            if mac and _is_upload(metadata, deviations)
            else None
        ),
        "session_service": await _session_service(metadata),
        "signed_in": await _signed_in(mac, first, last),
        "seen_before": (
            await _seen_before(mac, first, last, now)
            if _is_upload(metadata, deviations)
            else None
        ),
    }
    top = (facts["destinations"] or {}).get("items") or []
    facts["trusted"] = bool(top) and await _trusts(alert, top[0])
    verdict, reasons = _decide(facts)
    return {
        "alert_id": alert.id,
        "verdict": verdict,
        "needed_attention": verdict != VERDICT_EXPECTED,
        "reasons": reasons,
        "facts": facts,
        "reviewed_at": now.isoformat(),
    }
