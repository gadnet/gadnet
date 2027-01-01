from __future__ import annotations

import hashlib
import json
import math
from typing import TYPE_CHECKING, Any

from ..i18n import _
from .volumetric import DEVICE_DESTINATION_MEASURES, DEVICE_DESTINATION_SCOPES

if TYPE_CHECKING:
    from .anomaly_detector import AnomalyAlert

_DESTINATION_FEATURES = {
    f"{scope}_{measure}"
    for scope in DEVICE_DESTINATION_SCOPES
    for measure in DEVICE_DESTINATION_MEASURES
}


def _text(value: Any, limit: int = 180) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join("".join(c if c.isprintable() else " " for c in value).split())[
        :limit
    ]


def _number(value: Any) -> str | None:
    if (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    ):
        return f"{value:.4g}"
    return None


def _mapping(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def evidence_summary(alert: AnomalyAlert) -> str:
    md = alert.metadata or {}
    evidence = md.get("feature_evidence")
    parts = []
    if isinstance(evidence, list):
        for entry in evidence[:3]:
            entry = _mapping(entry)
            if entry.get("feature") not in _DESTINATION_FEATURES | {
                "bandwidth",
                "connections",
                "packet_loss",
                "latency",
                "value",
                "duration",
                "connections_per_second",
                "download_rate_mibps",
                "upload_rate_mibps",
            }:
                continue
            observed, baseline = _number(entry.get("observed")), _number(
                entry.get("baseline_mean")
            )
            feature = _text(entry.get("feature"), 50).replace("_", " ")
            if feature and observed is not None and baseline is not None:
                parts.append(
                    _("%(feature)s: %(observed)s, usual average %(baseline)s")
                    % {"feature": feature, "observed": observed, "baseline": baseline}
                )
        if parts:
            return _("Statistical anomaly — %(details)s") % {
                "details": "; ".join(parts)
            }
    tier1 = _mapping(md.get("tier1"))
    summary = _text(tier1.get("summary"), 320)
    if summary:
        return summary
    observed, threshold = _number(tier1.get("observed")), _number(
        tier1.get("threshold")
    )
    if observed is not None and threshold is not None:
        metric = _text(tier1.get("metric"), 60).replace("_", " ") or _("activity")
        return _("%(metric)s: %(observed)s; threshold %(threshold)s") % {
            "metric": metric,
            "observed": observed,
            "threshold": threshold,
        }
    event = _mapping(md.get("event"))
    measurements = []
    for metric in (
        "connections",
        "unique_ports",
        "failed_logins",
        "upload_rate",
        "bandwidth",
        "packet_loss",
        "latency",
    ):
        value = _number(event.get(metric))
        if value is not None:
            measurements.append(f"{metric.replace('_', ' ')}: {value}")
    if measurements:
        return _("Observed activity — %(details)s") % {
            "details": "; ".join(measurements[:3])
        }
    return _text(alert.description, 320) or _(
        "Detection details unavailable; open Anomalies to review the event"
    )


async def device_label(alert: AnomalyAlert, mac: str | None, ip: str | None) -> str:
    from ..devices.identity import resolve_identity, resolve_identity_by_ip

    md = alert.metadata or {}
    subject, event = _mapping(md.get("subject")), _mapping(md.get("event"))
    name = _text(subject.get("hostname") or event.get("hostname"), 90)
    mac = (
        mac or subject.get("mac") or event.get("source_mac") or event.get("mac_address")
    )
    ip = ip or subject.get("ip") or event.get("source_ip") or event.get("ip_address")
    hostname = ""
    try:
        identity = (
            await resolve_identity(mac)
            if mac
            else await resolve_identity_by_ip(ip) if ip else None
        )
        if identity:
            if identity.name_source not in {"mac_fallback", "unnamed"} or not name:
                name = _text(identity.name, 90)
            hostname = _text(identity.hostname, 90)
            ip = ip or identity.ip
            mac = mac or identity.mac
    except Exception:
        pass
    fields = [name or _("Unknown device")]
    if hostname and hostname != name:
        fields.append(_("host %(host)s") % {"host": hostname})
    fields.append(_("IP %(ip)s") % {"ip": _text(ip, 45)} if ip else _("IP unavailable"))
    if mac:
        fields.append(f"MAC {_text(mac, 24)}")
    return ", ".join(fields)


def notification_key(
    alert: AnomalyAlert,
    reason: str,
    mac: str | None,
    ip: str | None,
    domain: str | None = None,
) -> str:
    md = alert.metadata or {}
    event, tier1 = _mapping(md.get("event")), _mapping(md.get("tier1"))
    evidence = md.get("feature_evidence")
    drivers = md.get("feature_drivers") or (
        [e.get("feature") for e in evidence if isinstance(e, dict)]
        if isinstance(evidence, list)
        else []
    )
    finding = [
        str(alert.type),
        str(alert.severity),
        alert.source,
        reason,
        (mac or ip or domain or alert.id).lower(),
        domain,
        event.get("event_type"),
        event.get("metric_name"),
        tier1.get("rule"),
        tier1.get("metric"),
        sorted(str(d) for d in drivers) if isinstance(drivers, list) else [],
    ]
    digest = hashlib.sha256(json.dumps(finding, sort_keys=True).encode()).hexdigest()[
        :24
    ]
    return f"ips:finding:{digest}"
