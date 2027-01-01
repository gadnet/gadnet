from __future__ import annotations

import copy
import json
import re
import threading
import unicodedata
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

ROOT = Path(__file__).resolve().parents[2]
MOCK_DIR = ROOT / "router/api/static/mock"

OWNER_BY_MAC: dict[str, str] = {
    "AA:BB:CC:DD:EE:01": "admin",
    "AA:BB:CC:DD:EE:09": "admin",
    "AA:BB:CC:DD:EE:02": "jkowalski",
    "AA:BB:CC:DD:EE:07": "jkowalski",
    "AA:BB:CC:DD:EE:10": "anowak",
    "AA:BB:CC:DD:EE:16": "anowak",
    "AA:BB:CC:DD:EE:11": "mwisniewski",
    "AA:BB:CC:DD:EE:13": "kzielinska",
    "AA:BB:CC:DD:EE:04": "guest_default",
    "AA:BB:CC:DD:EE:18": "guest_default",
    "AA:BB:CC:DD:EE:15": "contractor_ext",
}

ZONE_SUBNET_PREFIX: dict[str, str] = {
    "admin": "192.168.5",
    "trusted": "192.168.1",
    "guest": "192.168.2",
    "iot": "192.168.3",
    "dmz": "192.168.4",
    "isolation": "192.168.6",
    "quarantine": "192.168.7",
    "infrastructure": "10.0.0",
}

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")

PREVIEW_WIFI_PASSWORDS: dict[str, str] = {
    "wifi-iot": "SmartHome-2026!",
    "wifi-guest": "Goscie-Dom-4821",
    "wifi-dmz": "Dmz-Access-9042",
}


def _escape_wifi_qr(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace(";", "\\;")
        .replace(",", "\\,")
        .replace(":", "\\:")
        .replace('"', '\\"')
    )


def _derive_hostname(name: str, mac: str) -> str:
    cleaned = str(name or "").replace("ł", "l").replace("Ł", "L")
    folded = (
        unicodedata.normalize("NFKD", cleaned)
        .encode("ascii", "ignore")
        .decode("ascii")
        .lower()
    )
    slug = re.sub(r"[^a-z0-9]+", "-", folded).strip("-")
    if not slug:
        mac_tail = re.sub(r"[^a-f0-9]", "", str(mac or "").lower())[-6:] or "device"
        slug = f"host-{mac_tail}"
    return f"{slug[:48]}.lan"


def _load_mock(name: str) -> dict[str, Any]:
    return json.loads((MOCK_DIR / f"{name}.json").read_bytes())


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _normalize_zone_id(raw: str | None) -> str | None:
    if raw is None:
        return None
    val = str(raw).strip()
    if not val:
        return None
    val = val.removeprefix("zone-")
    if val == "isolated":
        val = "isolation"
    return val


def _is_schedule_active_now(schedule: dict[str, Any] | None) -> bool:
    if not schedule or not isinstance(schedule, dict):
        return False
    tz_name = (
        str(schedule.get("timezone") or "Europe/Warsaw").strip() or "Europe/Warsaw"
    )
    try:
        tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        tz = UTC
    now_local = datetime.now(tz)
    weekdays = [
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
        "sunday",
    ]
    day_key = weekdays[now_local.weekday()]
    now_hhmm = now_local.strftime("%H:%M")

    if isinstance(schedule.get("days"), list):
        day_short = day_key[:3]
        days = {str(d).lower() for d in schedule["days"]}
        if day_key not in days and day_short not in days:
            return False
        start = str(schedule.get("start") or "")
        end = str(schedule.get("end") or "")
        if not start or not end:
            return False
        return (
            start <= now_hhmm <= end
            if start <= end
            else (now_hhmm >= start or now_hhmm <= end)
        )

    slots = schedule.get(day_key)
    if not isinstance(slots, list):
        return False
    for slot in slots:
        if not isinstance(slot, dict):
            continue
        start = str(slot.get("start") or "")
        end = str(slot.get("end") or "")
        if start and end and start <= now_hhmm <= end:
            return True
    return False


def normalize_mac(value: str | None) -> str:
    raw = str(value or "").strip().replace("-", ":").upper()
    if not _MAC_RE.match(raw.lower()):
        raise ValueError("Invalid MAC address")
    return raw


def sanitize_domain(raw_input: str | None) -> str:
    text = str(raw_input or "").strip().lower()
    if not text:
        raise ValueError("Domain cannot be empty")
    if "://" in text or "/" in text:
        parsed = urlparse(text if "://" in text else f"https://{text}")
        text = parsed.hostname or ""
    else:
        text = text.split(":")[0]
    text = text.strip(".")
    if text.startswith("www.") and text.count(".") >= 2:
        text = text[4:]
    if not text or len(text) > 253 or "." not in text:
        raise ValueError("Enter a valid domain name (e.g. tiktok.com)")
    labels = text.split(".")
    if any(not _DOMAIN_LABEL_RE.match(label) for label in labels):
        raise ValueError("Domain contains invalid characters")
    return text


def _default_guardian_requests() -> list[dict[str, Any]]:
    return [
        {
            "request_id": "req-001",
            "username": "kzielinska",
            "target_type": "domain",
            "target": "YouTube",
            "domain": "youtube.com",
            "reason": "Materiały wideo do projektu szkolnego",
            "status": "pending",
            "created_at": "2026-12-15T17:40:00Z",
        },
        {
            "request_id": "req-002",
            "username": "anowak",
            "target_type": "domain",
            "target": "Spotify",
            "domain": "spotify.com",
            "reason": "Muzyka w tle podczas pracy przy biurku",
            "status": "pending",
            "created_at": "2026-12-15T18:05:00Z",
        },
    ]


CATALOG_SOURCES = {
    "adguard-dns-filter": (
        "AdGuard DNS filter",
        "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
    ),
    "kadhosts": (
        "KADhosts - Polish scams",
        "https://raw.githubusercontent.com/FiltersHeroes/KADhosts/master/KADhosts.txt",
    ),
    "cert-pl-warnings": (
        "CERT Polska warning list",
        "https://hole.cert.pl/domains/v2/domains.txt",
    ),
}


def _default_anomaly_alerts(devices: list[dict[str, Any]]) -> list[dict[str, Any]]:
    macs = [d["mac_address"] for d in devices[:2]]
    now = datetime.now(UTC)
    samples: list[tuple[str, str, dict[str, Any], dict[str, Any]]] = [
        (
            "high",
            "tier1_critical",
            {"rule": "port_scan", "metric": "unique_ports", "observed": 42.0},
            {"kind": "device", "mac": macs[0], "label": macs[0]},
        ),
        (
            "medium",
            "tier1",
            {
                "rule": "new_destination_long_session",
                "metric": "session_minutes",
                "observed": 95.0,
            },
            {"kind": "device", "mac": macs[1], "label": macs[1]},
        ),
        (
            "medium",
            "tier1",
            {
                "rule": "new_destination_long_session",
                "metric": "session_minutes",
                "observed": 130.0,
            },
            {"kind": "device", "mac": macs[1], "label": macs[1]},
        ),
        ("medium", "tier2_ml", {}, {"kind": "router", "label": "router"}),
    ]
    alerts = [
        {
            "id": f"preview-event-{i}",
            "type": "network_anomaly",
            "severity": severity,
            "confidence": 0.9,
            "description": "Preview event",
            "detected_at": (now - timedelta(minutes=20 * (i + 1))).isoformat(),
            "source": source,
            "metadata": {"tier1": tier1, "subject": subject, "event": {}},
            "resolved": False,
            "resolved_at": None,
        }
        for i, (severity, source, tier1, subject) in enumerate(samples)
    ]
    first = now - timedelta(hours=22, minutes=40)
    alerts.append(
        {
            "id": "preview-event-upload",
            "type": "traffic_spike",
            "severity": "medium",
            "confidence": 0.0,
            "description": "ML outlier (score -0.07, alerts below 0.00): Internet upload 37.43 Mb/s vs usual 0.03 Mb/s (deviation 480.0)",
            "detected_at": (now - timedelta(hours=22)).isoformat(),
            "source": "tier2_ml",
            "metadata": {
                "level": "info",
                "level_reason": "expected",
                "subject": {"kind": "device", "mac": macs[0], "label": macs[0]},
                "event": {"event_type": "device_traffic"},
                "anomaly_score": -0.07,
                "score_threshold": 0.0,
                "high_severity_cut": -0.2,
                "confirmed_traffic_patterns": ["internet_upload"],
                "feature_evidence": [
                    {
                        "feature": "internet_upload_rate_mibps",
                        "observed": 4.4622,
                        "baseline_mean": 0.0036,
                        "sigma": 480.0,
                    },
                    {
                        "feature": "local_upload_rate_mibps",
                        "observed": 0.0,
                        "baseline_mean": 0.0,
                        "sigma": 1.4,
                    },
                    {
                        "feature": "local_connections_per_second",
                        "observed": 0.0,
                        "baseline_mean": 0.23,
                        "sigma": 0.6,
                    },
                ],
                "occurrences": 9,
                "first_detected_at": first.isoformat(),
                "last_detected_at": (now - timedelta(hours=22)).isoformat(),
            },
            "resolved": False,
            "resolved_at": None,
        }
    )
    return alerts


_HISTORY_RANGES = {
    "1h": (3600, 900),
    "24h": (86400, 900),
    "7d": (7 * 86400, 3600),
    "30d": (30 * 86400, 4 * 3600),
}


def preview_traffic_history(
    mac: str, range_key: str, alerts: list[dict[str, Any]]
) -> dict[str, Any]:
    import math

    span, step = _HISTORY_RANGES.get(range_key, _HISTORY_RANGES["24h"])
    now = datetime.now(UTC)
    start = int(now.timestamp()) - span
    burst_at = now - timedelta(hours=22, minutes=20)
    points = []
    for ts in range(start - start % step, int(now.timestamp()) + 1, step):
        at = datetime.fromtimestamp(ts, UTC)
        hour = at.hour + at.minute / 60
        evening = (
            max(0.0, math.sin((hour - 15) / 9 * math.pi)) if 15 <= hour <= 24 else 0.05
        )
        down = int(evening * 2.4e6 * step / 8)
        up = int(evening * 0.05e6 * step / 8)
        if abs((at - burst_at).total_seconds()) < 1800 + step / 2:
            up += int(37e6 * min(step, 2400) / 8)
        points.append(
            {
                "start": at.isoformat(),
                "internet_out": up,
                "internet_in": down,
                "local_out": 0,
                "local_in": 0,
            }
        )
    marks = [
        {
            "id": a["id"],
            "first": a["metadata"].get("first_detected_at") or a["detected_at"],
            "last": a["metadata"].get("last_detected_at") or a["detected_at"],
            "severity": a["severity"],
        }
        for a in alerts
        if str((a.get("metadata") or {}).get("subject", {}).get("mac", "")).lower()
        == mac
    ]
    sign_in = now - timedelta(hours=23, minutes=5)
    return {
        "device_id": mac,
        "range": range_key,
        "step_seconds": step,
        "since": datetime.fromtimestamp(start, UTC).isoformat(),
        "until": now.isoformat(),
        "points": points,
        "history_days": 30,
        "first_data_at": points[0]["start"] if points else None,
        "enabled": True,
        "alerts": marks,
        "sign_ins": (
            [
                {
                    "at": sign_in.isoformat(),
                    "actor": "admin",
                    "event_type": "session_created",
                }
            ]
            if sign_in.timestamp() >= start
            else []
        ),
    }


def preview_alert_review(alert: dict[str, Any]) -> dict[str, Any]:
    md = alert.get("metadata") or {}
    rule = (md.get("tier1") or {}).get("rule")
    facts: dict[str, Any] = {}
    if alert.get("id") == "preview-event-upload":
        verdict = "expected"
        reasons = [
            {
                "code": "known_service",
                "service": "Google Drive",
                "kind": "cloud_storage",
                "share": 0.87,
            },
            {"code": "single_measure", "feature": "internet_upload_rate_mibps"},
            {"code": "signal_weak"},
            {"code": "signed_in", "count": 1, "last_at": None, "actor": "admin"},
            {"code": "first_time", "days": 0, "of": 6},
            {"code": "sustained", "occurrences": 9, "minutes": 40},
        ]
    elif rule == "port_scan":
        verdict = "suspicious"
        reasons = [{"code": "rules_agree"}, {"code": "signal_strong"}]
    elif rule == "new_destination_long_session":
        verdict = "check"
        reasons = [
            {"code": "unknown_destination", "name": "203.0.113.40", "share": 1.0}
        ]
        facts = {
            "destinations": {
                "items": [{"name": "203.0.113.40", "ip": "203.0.113.40", "share": 1.0}]
            }
        }
    else:
        verdict = "check"
        reasons = [{"code": "signal_clear"}]
    return {
        "alert_id": alert["id"],
        "verdict": verdict,
        "needed_attention": verdict != "expected",
        "reasons": reasons,
        "facts": facts,
        "reviewed_at": datetime.now(UTC).isoformat(),
    }


class LocalPreviewStore:

    setup_wifi = False
    registration = "approved"
    uplink = "online"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.reset()

    def reset(self) -> dict[str, Any]:
        with self._lock:
            self._dashboard = _load_mock("dashboard-stats")
            self._devices_doc = _load_mock("devices")
            self._users_doc = _load_mock("users")
            self._zones_doc = _load_mock("zone-labels")
            self._dns_doc = _load_mock("dns-filter")
            self._dns_settings: dict[str, Any] = {
                "safe_search_zones": [],
                "safe_search_device_uuids": [],
                "safe_search_usernames": [],
                "safe_search_roles": [],
                "safe_search_router_wide": False,
                "safe_search_youtube_strict": False,
            }
            self._ai_rules: list[dict[str, Any]] = []
            self._dns_stats_doc = _load_mock("dns-stats")
            self._traffic_doc = _load_mock("traffic-destinations")
            self._access_doc = _load_mock("internet-access")
            self._wifi_doc = _load_mock("wifi-config")
            self._wifi_stations_doc = _load_mock("wifi-stations")
            self._metrics_doc = _load_mock("metrics-history")
            self._audit_doc = _load_mock("audit-logs")
            self._sessions_doc = _load_mock("active-sessions")
            self._session_policies_doc = _load_mock("session-policies")
            self._conn_rules_doc = _load_mock("connection-rules")
            self._credentials_doc = _load_mock("credentials")

            for device in self._devices_doc.get("devices", []):
                device["is_online"] = bool(device.get("online", False))
                device["blocked"] = bool(
                    device.get("blocked", device.get("status") == "blocked")
                )
                mac = str(device.get("mac_address", "")).upper()
                if not device.get("hostname"):
                    device["hostname"] = _derive_hostname(
                        str(device.get("name") or ""), mac
                    )
                if mac in OWNER_BY_MAC and not device.get("owner"):
                    device["owner"] = OWNER_BY_MAC[mac]

            for zone in self._zones_doc.get("zones", []):
                access = zone.get("inter_zone_access")
                if isinstance(access, list):
                    zone["inter_zone_access"] = {
                        ("isolation" if peer == "isolated" else peer): True
                        for peer in access
                    }

            for dom in self._dns_doc.get("domains", []):
                norm_z = _normalize_zone_id(dom.get("zone_id"))
                if norm_z:
                    dom["zone_id"] = norm_z
                    dom.setdefault("scope", "zone")
                    dom.setdefault("target", norm_z)
                else:
                    dom.setdefault("scope", "global")
                    dom.setdefault("target", None)

            for asgn in self._dns_doc.get("list_assignments", []):
                norm_z = _normalize_zone_id(asgn.get("zone_id"))
                if norm_z:
                    asgn["zone_id"] = norm_z
                    if asgn.get("scope") == "zone":
                        asgn["target"] = norm_z

            self._seed_dns_lists()

            for crule in self._dns_doc.get("conditional_rules", []):
                if isinstance(crule.get("zone_ids"), list):
                    crule["zone_ids"] = [
                        z
                        for z in (
                            _normalize_zone_id(item) for item in crule["zone_ids"]
                        )
                        if z
                    ]

            for act in self._dns_doc.get("conditional_activations", []):
                if act.get("zone_id"):
                    act["zone_id"] = _normalize_zone_id(act.get("zone_id"))

            self._guardian_requests: list[dict[str, Any]] = _default_guardian_requests()
            self._read_notifications: set[str] = set()

            self._alert_exceptions: list[dict[str, Any]] = []
            self._anomaly_alerts = _default_anomaly_alerts(
                self._devices_doc.get("devices", [])
            )
            self._dashboard["admin_device"]["pending_devices"] = []
            sec = self._dashboard.setdefault("security_summary", {})
            sec.setdefault("anomaly_available", True)
            sec.setdefault("metrics_available", True)
            sec.setdefault("anomaly_severity", {"critical": 0, "high": 0, "warning": 1})
            sec.setdefault("ml_drift_detected", False)
            sec.setdefault("ml_model_age_hours", 4.2)
            sec.setdefault("ml_drift_psi", 0.041)

            self._dashboard.setdefault(
                "ai_summary",
                {
                    "enabled": True,
                    "default_mode": "allow",
                    "rule_count": 4,
                    "queries_today": 148,
                    "blocked_today": 12,
                    "top_services": [
                        {"id": "chatgpt", "name": "ChatGPT", "queries": 84},
                        {"id": "claude", "name": "Claude", "queries": 42},
                        {"id": "gemini", "name": "Gemini", "queries": 22},
                    ],
                },
            )
            self._recompute_aggregates()
            return {"ok": True}

    def _seed_dns_lists(self) -> None:
        zones = [z.get("zone_id") or z.get("id") for z in self._zones_doc["zones"]]
        cert = self._new_source(
            name="CERT Polska warning list",
            url="https://hole.cert.pl/domains/v2/domains.txt",
            catalog_id="cert-pl-warnings",
            domain_count=132068,
        )
        adult = self._new_source(
            name="HaGeZi NSFW",
            url="https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/nsfw-onlydomains.txt",
            domain_count=100855,
        )
        self._dns_sources = [cert, adult]
        self._zone_dns = {
            zid: {
                "zone_id": zid,
                "enabled_sources": [cert["source_id"]]
                + ([adult["source_id"]] if _normalize_zone_id(zid) == "guest" else []),
                "whitelist_enabled": True,
                "blacklist_enabled": True,
                "override_mode": "merge",
            }
            for zid in zones
        }
        social = {
            "list_id": str(uuid.uuid4()),
            "name": "Home Hub: social media",
            "list_type": "blacklist",
            "domains": ["tiktok.com", "instagram.com", "facebook.com"],
        }
        self._named_lists = [social]
        kept = []
        for item in self._dns_doc.get("list_assignments", []):
            if item.get("list_id") == "social-block":
                kept.append(
                    {
                        **item,
                        "assignment_id": str(uuid.uuid4()),
                        "list_id": social["list_id"],
                        "source_id": None,
                    }
                )
        self._dns_doc["list_assignments"] = kept

    @staticmethod
    def _new_source(
        name: str, url: str, catalog_id: str | None = None, domain_count: int = 0
    ) -> dict[str, Any]:
        return {
            "source_id": str(uuid.uuid4()),
            "name": name,
            "url": url,
            "catalog_id": catalog_id,
            "list_type": "blacklist",
            "enabled": True,
            "domain_count": domain_count,
            "last_error": None,
        }

    def list_dns_sources(self) -> dict[str, Any]:
        with self._lock:
            rows = copy.deepcopy(self._dns_sources)
            for src in self._dns_sources:
                if src["enabled"] and not src["domain_count"]:
                    src["domain_count"] = 50000
            return {"success": True, "sources": rows, "total": len(rows)}

    def create_dns_source(
        self, payload: dict[str, Any], catalog_id: str | None = None
    ) -> dict[str, Any]:
        with self._lock:
            src = self._new_source(
                str(payload["name"]), str(payload["url"]), catalog_id
            )
            self._dns_sources.append(src)
            for cfg in self._zone_dns.values():
                cfg["enabled_sources"].append(src["source_id"])
            return {"success": True, "source": copy.deepcopy(src)}

    def update_dns_source(
        self, source_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        with self._lock:
            for src in self._dns_sources:
                if src["source_id"] == source_id:
                    src.update(payload)
                    return {"success": True, "source": copy.deepcopy(src)}
            raise LookupError("Source not found")

    def get_dns_catalog(self) -> dict[str, Any]:
        with self._lock:
            installed = {s["catalog_id"] for s in self._dns_sources}
            return {
                "success": True,
                "available": True,
                "sources": [
                    {"id": cid, "name": name, "url": url, "installed": cid in installed}
                    for cid, (name, url) in CATALOG_SOURCES.items()
                ],
            }

    def install_catalog_source(self, catalog_id: str) -> dict[str, Any]:
        if catalog_id not in CATALOG_SOURCES:
            raise LookupError("Catalogue source not found")
        name, url = CATALOG_SOURCES[catalog_id]
        created = self.create_dns_source({"name": name, "url": url}, catalog_id)
        return {"success": True, "source_id": created["source"]["source_id"]}

    def list_named_lists(self) -> dict[str, Any]:
        with self._lock:
            return {"success": True, "lists": copy.deepcopy(self._named_lists)}

    def create_named_list(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            row = {"list_id": str(uuid.uuid4()), **payload}
            self._named_lists.append(row)
            return {"success": True, "list": copy.deepcopy(row)}

    def network_diagnostics(self) -> dict[str, Any]:
        down = self.uplink != "online"
        return {
            "internet": {
                "status": "offline" if down else "online",
                "dns_ok": not down,
                "https_ok": not down,
            },
            "interfaces": [
                {"name": "eth0", "wan": True, "is_up": self.uplink != "cable"}
            ],
            "gateways": (
                []
                if self.uplink in {"cable", "address"}
                else [{"interface": "eth0", "address": "192.168.8.1", "metric": 0}]
            ),
            "dns_servers": ["127.0.0.1"],
        }

    def lookup_domain(self, domain: str, device: str | None) -> dict[str, Any]:
        with self._lock:
            names = {".".join(domain.split(".")[i:]) for i in range(domain.count("."))}
            dev = self._find_device(device or "") or {}
            hit: dict[str, Any] = {"blocked": False, "whitelisted": False}
            rules = [
                (a.get("scope"), a.get("target"), a.get("action"), row["domains"])
                for a in self._dns_doc.get("list_assignments", [])
                for row in self._named_lists
                if a.get("list_id") == row["list_id"]
            ] + [
                (
                    d.get("scope") or "global",
                    d.get("target") or d.get("zone_id"),
                    "allow" if d.get("list_type") == "whitelist" else "block",
                    [d["domain"]],
                )
                for d in self._dns_doc.get("domains", [])
            ]
            mine = {
                "global": None,
                "user": dev.get("owner"),
                "device": dev.get("mac_address"),
                "zone": dev.get("zone"),
            }
            for scope, target, action, domains in rules:
                if scope not in mine or (scope != "global" and target != mine[scope]):
                    continue
                if names & set(domains):
                    hit = {
                        "blocked": action != "allow",
                        "whitelisted": action == "allow",
                        "source": f"{scope}:{target}",
                    }
                    break
            return {"success": True, "result": {"domain": domain, **hit}}

    def update_named_list(
        self, list_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        with self._lock:
            for row in self._named_lists:
                if row["list_id"] == list_id:
                    row.update(payload)
                    return {"success": True, "list": copy.deepcopy(row)}
            raise LookupError("List not found")

    def delete_named_list(self, list_id: str) -> dict[str, Any]:
        with self._lock:
            kept = [r for r in self._named_lists if r["list_id"] != list_id]
            if len(kept) == len(self._named_lists):
                raise LookupError("List not found")
            self._named_lists = kept
            self._dns_doc["list_assignments"] = [
                a
                for a in self._dns_doc.get("list_assignments", [])
                if a.get("list_id") != list_id
            ]
            return {"success": True}

    def zone_dns_config(
        self, zone_id: str, payload: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        with self._lock:
            if zone_id not in self._zone_dns:
                raise LookupError(f"Zone '{zone_id}' not found")
            cfg = self._zone_dns[zone_id]
            cfg.update(payload or {})
            return {
                "success": True,
                "zone_id": zone_id,
                "config": copy.deepcopy(cfg),
            }

    def _find_device(self, mac: str) -> dict[str, Any] | None:
        target = mac.upper()
        for dev in self._devices_doc.get("devices", []):
            if str(dev.get("mac_address", "")).upper() == target:
                return dev
        return None

    def _find_zone(self, zone_id: str) -> dict[str, Any] | None:
        for zone in self._zones_doc.get("zones", []):
            if zone.get("zone_id") == zone_id or zone.get("id") == zone_id:
                return zone
        return None

    def _find_user(self, username: str) -> dict[str, Any] | None:
        for user in self._users_doc.get("users", []):
            if user.get("username") == username:
                return user
        return None

    def _next_ip_for_zone(self, zone_id: str) -> str:
        prefix = ZONE_SUBNET_PREFIX.get(zone_id, "192.168.1")
        used = {
            str(dev.get("ip_address", ""))
            for dev in self._devices_doc.get("devices", [])
        }
        for host in range(110, 250):
            candidate = f"{prefix}.{host}"
            if candidate not in used:
                return candidate
        return f"{prefix}.251"

    def _generate_mac(self) -> str:
        existing = {
            str(d.get("mac_address", "")).upper()
            for d in self._devices_doc.get("devices", [])
        }
        for suffix in range(30, 250):
            candidate = f"AA:BB:CC:DD:EE:{suffix:02X}"
            if candidate not in existing:
                return candidate
        return (
            f"AA:BB:CC:DD:{uuid.uuid4().hex[:2].upper()}:{uuid.uuid4().hex[:2].upper()}"
        )

    def _append_event(
        self,
        event_type: str,
        title: str,
        details: str,
        severity: str = "info",
        username: str | None = None,
        device_name: str | None = None,
        mac: str | None = None,
    ) -> None:
        ts = _now_iso()
        log_entry = {
            "event_id": f"preview-{uuid.uuid4().hex[:8]}",
            "event_type": event_type,
            "severity": "medium" if severity == "warning" else "low",
            "username": username,
            "ip_address": "192.168.5.2",
            "timestamp": ts,
            "description": f"{title}: {details}" if details else title,
            "details": {
                "summary": f"{title}: {details}" if details else title,
                "device": device_name,
                "mac": mac,
            },
            "record_kind": "admin_action",
            "outcome": "success",
        }
        self._audit_doc.setdefault("logs", []).insert(0, log_entry)
        self._audit_doc["logs"] = self._audit_doc["logs"][:100]

        recent_entry = {
            "time": ts,
            "timestamp": ts,
            "event": title,
            "event_type": title,
            "device": device_name,
            "user": username,
            "details": details,
            "message": f"{title}: {details}" if details else title,
            "severity": severity,
        }
        self._dashboard.setdefault("recent_activity", []).insert(0, recent_entry)
        self._dashboard["recent_activity"] = self._dashboard["recent_activity"][:20]

    def _recompute_aggregates(self) -> None:
        devices = self._devices_doc.get("devices", [])
        zones = self._zones_doc.get("zones", [])
        users = self._users_doc.get("users", [])
        rules = self._access_doc.get("rules", [])

        zone_counts: dict[str, int] = {
            (z.get("zone_id") or z.get("id")): 0 for z in zones
        }
        user_counts: dict[str, int] = {
            u["username"]: 0 for u in users if "username" in u
        }
        online_count = 0
        for dev in devices:
            if dev.get("online") and not dev.get("blocked"):
                online_count += 1
            z = dev.get("zone") or "trusted"
            zone_counts[z] = zone_counts.get(z, 0) + 1
            owner = dev.get("owner")
            if owner:
                user_counts[owner] = user_counts.get(owner, 0) + 1

        total = len(devices)
        stats = self._dashboard.setdefault("device_stats", {})
        self._dashboard.setdefault("security_summary", {})["anomaly_active"] = sum(
            a["metadata"].get("level") != "info" for a in self._anomaly_alerts
        )
        stats["total_devices"] = total
        stats["online_devices"] = online_count
        stats["offline_devices"] = max(0, total - online_count)
        stats["devices_by_zone"] = {k: v for k, v in zone_counts.items() if v > 0}
        stats["all_devices_by_zone"] = dict(zone_counts)

        for zone in zones:
            zid = zone.get("zone_id") or zone.get("id")
            zone["device_count"] = zone_counts.get(zid, 0)
            matching = [
                r
                for r in rules
                if r.get("scope") == "zone"
                and r.get("target") == zid
                and r.get("enabled")
            ]
            if matching:
                latest = matching[-1]
                has_sched = bool(latest.get("schedule"))
                mode = latest.get("mode")
                if mode == "block_all" and not has_sched:
                    state = "off"
                elif mode == "allowlist":
                    state = "allowlist"
                else:
                    state = "on"
                zone["internet_access"] = state != "off"
                zone["internet_effective"] = {
                    "state": state,
                    "rule_id": latest.get("rule_id"),
                    "rule_active": state != "on",
                    "scheduled": has_sched,
                }
            else:
                default_off = zid in {"quarantine", "isolation"}
                zone["internet_access"] = not default_off
                zone["internet_effective"] = {
                    "state": "off" if default_off else "on",
                    "rule_id": None,
                    "rule_active": False,
                    "scheduled": False,
                }

        for user in users:
            uname = user.get("username", "")
            user["devices_count"] = user_counts.get(uname, 0)
            user_rules = [
                r
                for r in rules
                if r.get("scope") == "user"
                and r.get("target") == uname
                and r.get("enabled")
            ]
            paused = any(
                r.get("mode") == "block_all"
                and (
                    not r.get("schedule") or _is_schedule_active_now(r.get("schedule"))
                )
                for r in user_rules
            )
            scheduled = any(bool(r.get("schedule")) for r in user_rules)
            user["internet_paused"] = paused
            user["has_schedule"] = scheduled

        nets = self._wifi_doc.get("networks", [])
        self._dashboard["wifi_config"] = {
            "networks": [
                {
                    "id": n.get("id"),
                    "ssid": n.get("ssid"),
                    "zone": n.get("zone"),
                    "security": n.get("security_mode", "WPA2"),
                    "band": n.get("band", "dual"),
                    "clients": n.get("status", {}).get("connected_clients", 0),
                    "active": bool(n.get("status", {}).get("active", True)),
                }
                for n in nets
            ],
            "total_clients": sum(
                n.get("status", {}).get("connected_clients", 0)
                for n in nets
                if n.get("status", {}).get("active", True)
            ),
        }

        pending_guardian = [
            r for r in self._guardian_requests if r.get("status") == "pending"
        ]
        quarantined = [d for d in devices if d.get("zone") == "quarantine"]
        qa = self._dashboard.setdefault("quick_actions", {})
        qa["pending_approvals"] = len(quarantined) + len(pending_guardian)

        attention_items: list[dict[str, Any]] = []
        if pending_guardian:
            first = pending_guardian[0]
            attention_items.append(
                {
                    "id": "guardian_requests",
                    "severity": "warning",
                    "href": "/admin/users#guardian",
                    "params": {
                        "count": len(pending_guardian),
                        "username": first["username"],
                        "target": first["domain"],
                    },
                }
            )
        for cert in self._dashboard.get("crypto_summary", {}).get(
            "cert_expiry_soon", []
        ):
            if cert.get("days", 999) <= 14:
                attention_items.append(
                    {
                        "id": "cert_expiring",
                        "severity": "warning",
                        "href": "/admin/certificates",
                        "params": {"name": cert["name"], "days": cert["days"]},
                    }
                )
        self._dashboard["attention"] = {
            "items": attention_items,
            "sources": {
                "updates": "ok",
                "dns_filter": "ok",
                "service_guard": "ok",
                "backups": "ok",
                "hardware": "ok",
                "guardian": "ok",
                "ips": "ok",
                "certificates": "ok",
                "ports": "ok",
            },
            "checked_at": datetime.now(UTC).timestamp(),
        }

    def get_dashboard(self) -> dict[str, Any]:
        with self._lock:
            payload = copy.deepcopy(self._dashboard)
            payload["_meta"] = {"generated_at": _now_iso(), "preview": True}
            return payload

    def get_devices(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._devices_doc)

    def get_zones(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._zones_doc)

    def get_users(self, search: str = "") -> dict[str, Any]:
        with self._lock:
            payload = copy.deepcopy(self._users_doc)
            if search:
                needle = search.casefold()
                payload["users"] = [
                    u
                    for u in payload["users"]
                    if needle in str(u.get("username", "")).casefold()
                    or needle in str(u.get("display_name", "")).casefold()
                ]
            return payload

    def get_dns_filter(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._dns_doc)

    def get_internet_access(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._access_doc)

    def get_guardian_requests(self, status: str | None = None) -> dict[str, Any]:
        with self._lock:
            rows = self._guardian_requests
            if status:
                rows = [r for r in rows if r.get("status") == status]
            return {"requests": copy.deepcopy(rows)}

    def get_wifi_doc(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._wifi_doc)

    def get_wifi_config(self) -> dict[str, Any]:
        with self._lock:
            nets = self._wifi_doc.get("networks") or []
            main = next(
                (n for n in nets if n.get("zone") == "trusted"),
                nets[0] if nets else None,
            )
            if not main:
                return {"configured": False, "message": "WiFi not configured yet"}
            return {
                "configured": not self.setup_wifi,
                "config": {
                    "ssid": "test" if self.setup_wifi else main.get("ssid"),
                    "password": "********",
                    "band": main.get("band"),
                    "channel": main.get("channel"),
                    "security_mode": main.get("security_mode"),
                    "hidden": bool(main.get("hidden")),
                },
            }

    def get_wifi_status(self) -> dict[str, Any]:
        cfg = self.get_wifi_config()
        return {
            "success": True,
            "status": {
                "service_active": True,
                "service_state": "started",
                "mode": "setup_ap" if self.setup_wifi else "production",
                "config_exists": True,
                "ssid": (
                    "GadNet-Setup-PREVIEW"
                    if self.setup_wifi
                    else (cfg.get("config") or {}).get("ssid")
                ),
            },
        }

    def get_wifi_stations(self) -> dict[str, Any]:
        with self._lock:
            doc = copy.deepcopy(self._wifi_stations_doc)
        doc.setdefault("success", True)
        doc["count"] = len(doc.get("stations") or [])
        return doc

    def get_wifi_password(self) -> dict[str, Any]:
        with self._lock:
            nets = self._wifi_doc.get("networks") or []
            main = next(
                (n for n in nets if n.get("zone") == "trusted"), nets[0] if nets else {}
            )
            return {"password": main.get("password") or "preview-wifi-password"}

    def get_wifi_qr_code(self) -> dict[str, Any]:
        cfg = self.get_wifi_config().get("config") or {}
        password = self.get_wifi_password()["password"]
        payload = f"WIFI:T:WPA;S:{cfg.get('ssid', '')};P:{password};;"
        try:
            import base64
            import io

            import qrcode

            buf = io.BytesIO()
            qrcode.make(payload).save(buf, format="PNG")
            image = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()
        except ImportError:
            image = ""
        return {"qr_image": image, "ssid": cfg.get("ssid", ""), "password": None}

    def get_users_router_shape(self, search: str = "") -> dict[str, Any]:
        payload = self.get_users(search)
        payload["users"] = [
            {
                "username": u.get("username"),
                "display_name": u.get("display_name"),
                "roles": u.get("roles") or ["user"],
                "policy_roles": u.get("policy_roles") or [],
                "is_active": u.get("status", "active") == "active",
                "credential_count": u.get("credential_count", 0),
                "created_at": u.get("created_at"),
                "last_login": u.get("last_login"),
            }
            for u in payload["users"]
        ]
        return payload

    def get_devices_router_shape(self) -> dict[str, Any]:
        doc = self.get_devices()
        rows = []
        for dev in doc.get("devices", []):
            row = {k: v for k, v in dev.items() if k not in {"online", "blocked"}}
            row["vendor"] = row.pop("manufacturer", None)
            row["is_online"] = bool(dev.get("online", dev.get("is_online", False)))
            if dev.get("blocked"):
                row["zone"] = "isolation"
            rows.append(row)
        total = len(rows)
        return {
            "devices": rows,
            "count": total,
            "total": total,
            "offset": 0,
            "limit": 1000,
            "has_more": False,
        }

    def get_metrics_history(self, series: str | None = None) -> dict[str, Any]:
        with self._lock:
            payload = copy.deepcopy(self._metrics_doc)
            points = [pt for pts in payload.get("series", {}).values() for pt in pts]
            if points:
                now_ts = int(datetime.now(UTC).timestamp())
                shift = now_ts - max(pt["t"] for pt in points)
                for pt in points:
                    pt["t"] += shift
            if series:
                requested = [s.strip() for s in str(series).split(",") if s.strip()]
                raw_series = payload.get("series", {})
                payload["series"] = {
                    name: raw_series.get(name, []) for name in requested
                }
            return payload

    def get_dns_stats(self, hours: int = 24, top_n: int = 10) -> dict[str, Any]:
        with self._lock:
            payload = copy.deepcopy(self._dns_stats_doc)
            timeline = payload.get("timeline", [])
            if timeline:
                now_ts = int(datetime.now(UTC).timestamp())
                shift = now_ts - max(pt["t"] for pt in timeline)
                for pt in timeline:
                    pt["t"] += shift
            dns_summary = self._dashboard.get("dns_summary", {})
            queries = int(dns_summary.get("queries_24h", payload.get("queries_24h", 0)))
            blocked = int(dns_summary.get("blocked_24h", payload.get("blocked_24h", 0)))
            allowed = max(0, queries - blocked)
            payload["window_hours"] = hours
            payload["qps"] = dns_summary.get("qps", payload.get("qps", 0))
            payload["queries_24h"] = queries
            payload["queries"] = queries
            payload["blocked_24h"] = blocked
            payload["blocked"] = blocked
            payload["allowed_24h"] = allowed
            payload["allowed"] = allowed
            payload["block_rate"] = (
                round((blocked / queries) * 100, 1) if queries > 0 else 0.0
            )
            if dns_summary.get("top_blocked"):
                payload["top_blocked"] = copy.deepcopy(
                    dns_summary["top_blocked"][:top_n]
                )
            return payload

    def get_traffic_destinations(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._traffic_doc)

    def get_audit_logs(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._audit_doc)

    def get_active_sessions(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._sessions_doc)

    def get_session_policies(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._session_policies_doc)

    def get_connection_rules(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._conn_rules_doc)

    _CONN_RULE_ACTIONS = {
        "allow_communication": "allow",
        "block_communication": "block",
        "log_only": "log",
    }

    def create_connection_rule(self, body: dict[str, Any]) -> dict[str, Any]:
        from_dev = str(body.get("from_device") or "").strip().upper()
        to_dev = str(body.get("to_device") or "").strip().upper()
        rule_type = str(body.get("rule_type") or "")
        if not from_dev or not to_dev or from_dev == to_dev:
            raise ValueError("Pick two different devices")
        if rule_type not in self._CONN_RULE_ACTIONS:
            raise ValueError(f"Unknown rule type: {rule_type}")
        direction = str(body.get("direction") or "bidirectional")
        if direction not in {"bidirectional", "from_to"}:
            raise ValueError(f"Unknown direction: {direction}")
        ports = [int(p) for p in body.get("ports") or [] if 0 < int(p) < 65536]
        with self._lock:
            rules = self._conn_rules_doc
            rule = {
                "rule_id": f"rule-{uuid.uuid4().hex[:8]}",
                "rule_type": rule_type,
                "effective_action": self._CONN_RULE_ACTIONS[rule_type],
                "from_device": from_dev,
                "to_device": to_dev,
                "direction": direction,
                "ports": ports,
                "protocols": list(body.get("protocols") or ["tcp"]),
                "priority": max((int(r.get("priority") or 0) for r in rules), default=0)
                + 10,
                "active": True,
                "enforced": True,
                "unresolved_peers": [],
                "temporary": False,
                "expires_at": None,
                "created_by": "admin",
                "created_at": _now_iso(),
            }
            rules.append(rule)
            self._append_event(
                "connection_rule_created",
                "Dodano regułę połączeń",
                f"{from_dev} / {to_dev}",
            )
            return copy.deepcopy(rule)

    def delete_connection_rule(self, rule_id: str) -> dict[str, Any]:
        with self._lock:
            kept = [r for r in self._conn_rules_doc if r.get("rule_id") != rule_id]
            if len(kept) == len(self._conn_rules_doc):
                raise LookupError(f"Connection rule not found: {rule_id}")
            self._conn_rules_doc[:] = kept
            self._append_event(
                "connection_rule_deleted", "Usunięto regułę połączeń", rule_id
            )
            return {"success": True, "rule_id": rule_id}

    def get_anomaly_alerts(self) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self._anomaly_alerts)

    def traffic_history(self, mac: str, range_key: str) -> dict[str, Any]:
        with self._lock:
            return preview_traffic_history(mac.lower(), range_key, self._anomaly_alerts)

    def review_anomaly_alert(self, alert_id: str) -> dict[str, Any]:
        with self._lock:
            alert = next(a for a in self._anomaly_alerts if a["id"] == alert_id)
            return preview_alert_review(alert)

    def resolve_anomaly_alert(self, alert_id: str) -> dict[str, Any]:
        with self._lock:
            left = [a for a in self._anomaly_alerts if a["id"] != alert_id]
            if len(left) == len(self._anomaly_alerts):
                raise KeyError(alert_id)
            self._anomaly_alerts = left
            self._recompute_aggregates()
            return {"success": True}

    def get_alert_exceptions(self) -> dict[str, Any]:
        with self._lock:
            return {"exceptions": copy.deepcopy(self._alert_exceptions)}

    def add_alert_exception(
        self, alert_id: str, body: dict[str, Any]
    ) -> dict[str, Any]:
        with self._lock:
            alert = next((a for a in self._anomaly_alerts if a["id"] == alert_id), None)
            if alert is None:
                raise KeyError(alert_id)
            subject = alert["metadata"]["subject"]
            days = body.get("days")
            now = datetime.now(UTC)
            record = {
                "id": uuid.uuid4().hex,
                "kind": body["kind"],
                "subject": (subject.get("mac") or "router").lower(),
                "label": subject.get("label") or "",
                "signals": [(alert["metadata"].get("tier1") or {}).get("rule") or ""],
                "destination": body.get("destination"),
                "until": (now + timedelta(days=days)).isoformat() if days else None,
                "created_at": now.isoformat(),
                "created_by": "admin",
            }
            self._alert_exceptions.insert(0, record)
            return copy.deepcopy(record)

    def remove_alert_exception(self, exception_id: str) -> dict[str, Any]:
        with self._lock:
            left = [r for r in self._alert_exceptions if r["id"] != exception_id]
            if len(left) == len(self._alert_exceptions):
                raise KeyError(exception_id)
            self._alert_exceptions = left
            return {"success": True}

    def get_credentials(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self._credentials_doc)

    def _resolve_activity_target(self, ev: dict[str, Any]) -> dict[str, Any]:
        devices = self._devices_doc.get("devices", [])
        mac_hint = str(ev.get("mac") or ev.get("mac_address") or "").strip().lower()
        source_ip = str(ev.get("source") or ev.get("ip_address") or "").strip()
        dev_name = str(ev.get("device") or "").strip().lower()
        for dev in devices:
            if mac_hint and str(dev.get("mac_address") or "").lower() == mac_hint:
                return {
                    "type": "device",
                    "id": dev["mac_address"],
                    "label_pl": "Profil urządzenia →",
                    "label_en": "Device profile →",
                }
            if source_ip and dev.get("ip_address") == source_ip:
                return {
                    "type": "device",
                    "id": dev["mac_address"],
                    "label_pl": "Profil urządzenia →",
                    "label_en": "Device profile →",
                }
            if dev_name and dev_name in str(dev.get("name") or "").lower():
                return {
                    "type": "device",
                    "id": dev["mac_address"],
                    "label_pl": "Profil urządzenia →",
                    "label_en": "Device profile →",
                }

        user_hint = str(ev.get("user") or ev.get("username") or "").strip()
        if user_hint and self._find_user(user_hint):
            return {
                "type": "user",
                "id": user_hint,
                "label_pl": "Profil domownika →",
                "label_en": "Person profile →",
            }

        combined = " ".join(
            str(ev.get(k) or "") for k in ("event", "event_type", "details", "message")
        ).lower()
        if any(
            w in combined
            for w in ("domen", "domain", "dns", "zagroż", "threat", "blok")
        ):
            return {
                "type": "view",
                "id": "stats",
                "anchor": "hub-stats-top-domains",
                "label_pl": "Zablokowane domeny →",
                "label_en": "Blocked domains →",
            }
        return {
            "type": "view",
            "id": "stats",
            "anchor": "hub-audit-title",
            "label_pl": "Zobacz w dzienniku →",
            "label_en": "View in log →",
        }

    def get_notifications(self) -> dict[str, Any]:
        with self._lock:
            items: list[dict[str, Any]] = []
            for dev in self._devices_doc.get("devices", []):
                if dev.get("zone") == "quarantine":
                    nid = f"quarantine:{dev['mac_address']}"
                    items.append(
                        {
                            "id": nid,
                            "category": "decision",
                            "kind": "quarantine_device",
                            "severity": "warning",
                            "title_pl": f"Nieznane urządzenie: {dev.get('name') or dev['mac_address']}",
                            "title_en": f"Unknown device: {dev.get('name') or dev['mac_address']}",
                            "summary_pl": f"Czeka w kwarantannie ({dev.get('ip_address', '—')}). Wybierz strefę lub zablokuj.",
                            "summary_en": f"Waiting in quarantine ({dev.get('ip_address', '—')}). Assign a zone or block.",
                            "mac_address": dev["mac_address"],
                            "device_name": dev.get("name") or dev["mac_address"],
                            "ip_address": dev.get("ip_address"),
                            "timestamp": dev.get("first_seen") or _now_iso(),
                            "read": nid in self._read_notifications,
                            "detail_target": {
                                "type": "device",
                                "id": dev["mac_address"],
                                "label_pl": "Szczegóły urządzenia →",
                                "label_en": "Device details →",
                            },
                        }
                    )

            for req in self._guardian_requests:
                if req.get("status") != "pending":
                    continue
                nid = f"guardian:{req['request_id']}"
                owner = self._find_user(req["username"])
                display = owner.get("display_name") if owner else req["username"]
                items.append(
                    {
                        "id": nid,
                        "category": "decision",
                        "kind": "guardian_request",
                        "severity": "warning",
                        "title_pl": f"{display} prosi o dostęp do {req['domain']}",
                        "title_en": f"{display} requests access to {req['domain']}",
                        "summary_pl": req.get("reason")
                        or "Prośba o czasowe odblokowanie strony.",
                        "summary_en": req.get("reason")
                        or "Request to temporarily allow this site.",
                        "request_id": req["request_id"],
                        "username": req["username"],
                        "domain": req["domain"],
                        "timestamp": req.get("created_at") or _now_iso(),
                        "read": nid in self._read_notifications,
                        "detail_target": {
                            "type": "user",
                            "id": req["username"],
                            "label_pl": "Profil domownika →",
                            "label_en": "Person profile →",
                        },
                    }
                )

            for svc_key, svc_val in (
                self._dashboard.get("health_checks", {}).get("checks", {}).items()
            ):
                if isinstance(svc_val, dict) and svc_val.get("status") not in {
                    None,
                    "healthy",
                }:
                    nid = f"health:{svc_key}"
                    items.append(
                        {
                            "id": nid,
                            "category": "security",
                            "kind": "service_degraded",
                            "severity": "warning",
                            "title_pl": f"Usługa wymaga uwagi: {svc_key}",
                            "title_en": f"Service needs attention: {svc_key}",
                            "summary_pl": svc_val.get("message")
                            or svc_val.get("reason")
                            or "Sprawdź stan usługi w Statystykach.",
                            "summary_en": svc_val.get("message")
                            or svc_val.get("reason")
                            or "Check service status in Statistics.",
                            "timestamp": _now_iso(),
                            "read": nid in self._read_notifications,
                            "detail_target": {
                                "type": "view",
                                "id": "stats",
                                "anchor": "hub-stats-services",
                                "label_pl": "Stan usług →",
                                "label_en": "Service health →",
                            },
                        }
                    )

            for cert in self._dashboard.get("crypto_summary", {}).get(
                "cert_expiry_soon", []
            ):
                if cert.get("days", 999) <= 14:
                    nid = f"cert:{cert['name']}"
                    items.append(
                        {
                            "id": nid,
                            "category": "security",
                            "kind": "cert_expiring",
                            "severity": "info",
                            "title_pl": f"Certyfikat {cert['name']} wygasa za {cert['days']} dni",
                            "title_en": f"Certificate {cert['name']} expires in {cert['days']} days",
                            "summary_pl": "Możesz go odnowić w narzędziach certyfikatów PKI.",
                            "summary_en": "Renew it in the PKI certificates tool.",
                            "timestamp": _now_iso(),
                            "read": nid in self._read_notifications,
                            "detail_target": {
                                "type": "advanced",
                                "id": "certyfikat",
                                "label_pl": "Certyfikaty PKI →",
                                "label_en": "PKI certificates →",
                            },
                        }
                    )

            for idx, ev in enumerate(self._dashboard.get("recent_activity", [])[:6]):
                sev = ev.get("severity", "info")
                cat = "security" if sev in {"warning", "critical"} else "info"
                nid = f"activity:{ev.get('timestamp', '')}:{idx}"
                items.append(
                    {
                        "id": nid,
                        "category": cat,
                        "kind": "activity",
                        "severity": sev,
                        "title_pl": ev.get("event")
                        or ev.get("event_type")
                        or "Zdarzenie",
                        "title_en": ev.get("event") or ev.get("event_type") or "Event",
                        "summary_pl": ev.get("details") or ev.get("message") or "",
                        "summary_en": ev.get("details") or ev.get("message") or "",
                        "timestamp": ev.get("timestamp") or _now_iso(),
                        "read": nid in self._read_notifications,
                        "detail_target": self._resolve_activity_target(ev),
                    }
                )

            urgent_count = sum(1 for item in items if item["category"] == "decision")
            unread_count = sum(1 for item in items if not item["read"])
            return {
                "items": items,
                "urgent_count": urgent_count,
                "unread_count": unread_count,
            }

    def get_timeline(
        self, kind: str, entity_id: str, limit: int = 12
    ) -> dict[str, Any]:
        with self._lock:
            entries: list[dict[str, Any]] = []
            eid = str(entity_id or "").strip()
            eid_lower = eid.lower()

            if kind == "user":
                user = self._find_user(eid)
                if not user:
                    raise LookupError(f"User not found: {eid}")
                owned = [
                    d
                    for d in self._devices_doc.get("devices", [])
                    if d.get("owner") == eid
                ]
                owned_names = {
                    str(d.get("name") or "").lower() for d in owned if d.get("name")
                }
                owned_macs = {
                    str(d.get("mac_address") or "").lower()
                    for d in owned
                    if d.get("mac_address")
                }

                for log in self._audit_doc.get("logs", []):
                    details = (
                        log.get("details")
                        if isinstance(log.get("details"), dict)
                        else {}
                    )
                    mac = str(details.get("mac") or "").lower()
                    if log.get("username") == eid or (mac and mac in owned_macs):
                        entries.append(
                            {
                                "timestamp": log.get("timestamp") or _now_iso(),
                                "title": log.get("description")
                                or details.get("summary")
                                or str(log.get("event_type") or "Zdarzenie"),
                                "detail": log.get("ip_address")
                                or details.get("device")
                                or "",
                                "severity": (
                                    "warning"
                                    if log.get("severity")
                                    in {"medium", "high", "critical"}
                                    else "info"
                                ),
                                "kind": log.get("record_kind") or "audit",
                            }
                        )

                for ev in self._dashboard.get("recent_activity", []):
                    dev_name = str(ev.get("device") or "").lower()
                    if ev.get("user") == eid or (dev_name and dev_name in owned_names):
                        entries.append(
                            {
                                "timestamp": ev.get("timestamp")
                                or ev.get("time")
                                or _now_iso(),
                                "title": ev.get("event")
                                or ev.get("event_type")
                                or "Aktywność",
                                "detail": ev.get("details") or ev.get("device") or "",
                                "severity": ev.get("severity") or "info",
                                "kind": "activity",
                            }
                        )

                for req in self._guardian_requests:
                    if req.get("username") == eid:
                        entries.append(
                            {
                                "timestamp": req.get("resolved_at")
                                or req.get("created_at")
                                or _now_iso(),
                                "title": f"Prośba o dostęp do {req.get('domain')}",
                                "detail": f"Status: {req.get('status')} · {req.get('reason') or ''}".strip(
                                    " ·"
                                ),
                                "severity": (
                                    "warning"
                                    if req.get("status") == "pending"
                                    else "info"
                                ),
                                "kind": "guardian",
                            }
                        )

                for sess in self._sessions_doc.get("active_sessions", []):
                    if sess.get("username") == eid:
                        entries.append(
                            {
                                "timestamp": sess.get("last_heartbeat")
                                or sess.get("login_time")
                                or _now_iso(),
                                "title": f"Sesja: {sess.get('device_name') or sess.get('ip_address')}",
                                "detail": f"IP {sess.get('ip_address') or '—'} · strefa {sess.get('zone') or '—'}",
                                "severity": "info",
                                "kind": "session",
                            }
                        )

                if len(entries) < 3:
                    if user.get("last_login"):
                        entries.append(
                            {
                                "timestamp": user["last_login"],
                                "title": "Ostatnie logowanie do sieci",
                                "detail": user.get("email") or eid,
                                "severity": "info",
                                "kind": "auth",
                            }
                        )
                    for d in owned[:2]:
                        if d.get("last_seen"):
                            entries.append(
                                {
                                    "timestamp": d["last_seen"],
                                    "title": f"Aktywność urządzenia: {d.get('name') or d.get('mac_address')}",
                                    "detail": f"Strefa {d.get('zone')} · {d.get('ip_address') or ''}",
                                    "severity": "info",
                                    "kind": "device",
                                }
                            )
                    if user.get("created_at"):
                        entries.append(
                            {
                                "timestamp": user["created_at"],
                                "title": "Utworzono profil domownika",
                                "detail": user.get("display_name") or eid,
                                "severity": "info",
                                "kind": "account",
                            }
                        )

            elif kind == "device":
                norm = normalize_mac(eid)
                dev = self._find_device(norm)
                if not dev:
                    raise LookupError(f"Device not found: {norm}")
                dev_name = str(dev.get("name") or "").lower()
                for log in self._audit_doc.get("logs", []):
                    details = (
                        log.get("details")
                        if isinstance(log.get("details"), dict)
                        else {}
                    )
                    if str(details.get("mac") or "").upper() == norm or log.get(
                        "ip_address"
                    ) == dev.get("ip_address"):
                        entries.append(
                            {
                                "timestamp": log.get("timestamp") or _now_iso(),
                                "title": log.get("description")
                                or details.get("summary")
                                or str(log.get("event_type") or "Zdarzenie"),
                                "detail": f"IP {log.get('ip_address') or dev.get('ip_address') or '—'}",
                                "severity": (
                                    "warning"
                                    if log.get("severity")
                                    in {"medium", "high", "critical"}
                                    else "info"
                                ),
                                "kind": log.get("record_kind") or "audit",
                            }
                        )
                for ev in self._dashboard.get("recent_activity", []):
                    if dev_name and str(ev.get("device") or "").lower() == dev_name:
                        entries.append(
                            {
                                "timestamp": ev.get("timestamp")
                                or ev.get("time")
                                or _now_iso(),
                                "title": ev.get("event")
                                or ev.get("event_type")
                                or "Aktywność",
                                "detail": ev.get("details") or "",
                                "severity": ev.get("severity") or "info",
                                "kind": "activity",
                            }
                        )
                if len(entries) < 3:
                    if dev.get("last_seen"):
                        entries.append(
                            {
                                "timestamp": dev["last_seen"],
                                "title": "Ostatnio widziane w sieci",
                                "detail": f"Strefa {dev.get('zone')} · {dev.get('ip_address') or '—'}",
                                "severity": "info",
                                "kind": "device",
                            }
                        )
                    if dev.get("first_seen"):
                        entries.append(
                            {
                                "timestamp": dev["first_seen"],
                                "title": "Pierwsze wykrycie urządzenia",
                                "detail": f"{dev.get('manufacturer') or ''} {dev.get('model') or ''}".strip()
                                or norm,
                                "severity": "info",
                                "kind": "device",
                            }
                        )

            elif kind == "zone":
                zone = self._find_zone(eid)
                if not zone:
                    raise LookupError(f"Zone not found: {eid}")
                zone_devs = [
                    d
                    for d in self._devices_doc.get("devices", [])
                    if d.get("zone") == eid
                ]
                zone_macs = {str(d.get("mac_address") or "").upper() for d in zone_devs}
                for log in self._audit_doc.get("logs", []):
                    details = (
                        log.get("details")
                        if isinstance(log.get("details"), dict)
                        else {}
                    )
                    if (
                        str(details.get("zone") or "").lower() == eid_lower
                        or str(details.get("mac") or "").upper() in zone_macs
                    ):
                        entries.append(
                            {
                                "timestamp": log.get("timestamp") or _now_iso(),
                                "title": log.get("description")
                                or details.get("summary")
                                or str(log.get("event_type") or "Zdarzenie"),
                                "detail": details.get("device")
                                or log.get("ip_address")
                                or "",
                                "severity": (
                                    "warning"
                                    if log.get("severity")
                                    in {"medium", "high", "critical"}
                                    else "info"
                                ),
                                "kind": log.get("record_kind") or "audit",
                            }
                        )
                if len(entries) < 3:
                    for d in zone_devs[:3]:
                        if d.get("last_seen"):
                            entries.append(
                                {
                                    "timestamp": d["last_seen"],
                                    "title": f"Aktywność: {d.get('name') or d.get('mac_address')}",
                                    "detail": f"IP {d.get('ip_address') or '—'}",
                                    "severity": "info",
                                    "kind": "device",
                                }
                            )
            else:
                raise ValueError(f"Unsupported timeline kind: {kind}")

            seen: set[tuple[str, str]] = set()
            deduped: list[dict[str, Any]] = []
            for item in entries:
                key = (str(item.get("timestamp")), str(item.get("title")))
                if key in seen:
                    continue
                seen.add(key)
                deduped.append(item)
            deduped.sort(key=lambda x: str(x.get("timestamp") or ""), reverse=True)
            return {"entries": deduped[: max(1, min(limit, 50))]}

    def authorize_device(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            zone = str(payload.get("zone") or "trusted").strip()
            if not self._find_zone(zone):
                raise ValueError(f"Unknown zone: {zone}")
            name = str(payload.get("name") or "").strip()
            owner = (
                str(payload.get("owner") or payload.get("owner_username") or "").strip()
                or None
            )
            device_type = str(payload.get("device_type") or "laptop").strip()
            conn_type = str(payload.get("connection_type") or "wifi").strip()
            manufacturer = (
                str(payload.get("manufacturer") or "").strip() or "Home Device"
            )

            raw_mac = payload.get("mac_address")
            if raw_mac:
                mac = normalize_mac(str(raw_mac))
                existing = self._find_device(mac)
            else:
                mac = self._generate_mac()
                existing = None

            if existing is not None:
                if name:
                    existing["name"] = name
                existing["zone"] = zone
                existing["owner"] = owner
                if device_type and existing.get("device_type") == "unknown":
                    existing["device_type"] = device_type
                existing["blocked"] = False
                existing["online"] = True
                existing["is_online"] = True
                existing["status"] = "connected"
                existing["ip_address"] = self._next_ip_for_zone(zone)
                existing["last_seen"] = _now_iso()
                device = existing
                self._append_event(
                    "device_authorized",
                    "Zatwierdzono urządzenie",
                    f"{device['name']} → strefa {zone}",
                    severity="info",
                    device_name=device["name"],
                    mac=mac,
                )
            else:
                if not name:
                    raise ValueError("Device name is required")
                device = {
                    "mac_address": mac,
                    "device_uuid": f"dev-uuid-{uuid.uuid4().hex[:6]}",
                    "name": name,
                    "hostname": str(payload.get("hostname") or "").strip()
                    or _derive_hostname(name, mac),
                    "device_type": device_type,
                    "zone": zone,
                    "owner": owner,
                    "online": True,
                    "is_online": True,
                    "blocked": False,
                    "status": "connected",
                    "ip_address": str(payload.get("ip_address") or "").strip()
                    or self._next_ip_for_zone(zone),
                    "connection_type": conn_type,
                    "tags": ["added-in-hub"],
                    "first_seen": _now_iso(),
                    "last_seen": _now_iso(),
                    "manufacturer": manufacturer,
                    "model": str(payload.get("model") or "").strip(),
                }
                self._devices_doc.setdefault("devices", []).insert(0, device)
                self._append_event(
                    "device_added",
                    "Dodano nowe urządzenie",
                    f"{name} ({zone})",
                    severity="info",
                    device_name=name,
                    mac=mac,
                )

            self._recompute_aggregates()
            return {"success": True, "device": copy.deepcopy(device)}

    def block_device(
        self,
        mac: str,
        blocked: bool = True,
        reason: str = "manual",
        duration: str = "permanent",
    ) -> dict[str, Any]:
        with self._lock:
            norm = normalize_mac(mac)
            dev = self._find_device(norm)
            if not dev:
                raise LookupError(f"Device not found: {norm}")
            dev["blocked"] = bool(blocked)
            if blocked:
                if dev.get("zone") != "isolation":
                    dev["previous_zone"] = dev.get("zone")
                dev["zone"] = "isolation"
                dev["online"] = False
                dev["is_online"] = False
                dev["status"] = "blocked"
                dev["block_reason"] = reason
                dev["block_duration"] = duration
                self._append_event(
                    "device_blocked",
                    "Zablokowano urządzenie",
                    f"{dev.get('name') or norm} ({duration})",
                    severity="warning",
                    device_name=dev.get("name"),
                    mac=norm,
                )
            else:
                dev["online"] = True
                dev["is_online"] = True
                dev["status"] = "connected"
                dev.pop("block_reason", None)
                dev.pop("block_duration", None)
                self._append_event(
                    "device_unblocked",
                    "Odblokowano urządzenie",
                    f"{dev.get('name') or norm}",
                    severity="info",
                    device_name=dev.get("name"),
                    mac=norm,
                )
            self._recompute_aggregates()
            return {"success": True, "device": copy.deepcopy(dev)}

    def assign_zone(self, mac: str, zone_id: str) -> dict[str, Any]:
        with self._lock:
            norm = normalize_mac(mac)
            dev = self._find_device(norm)
            if not dev:
                raise LookupError(f"Device not found: {norm}")
            zone = self._find_zone(zone_id)
            if not zone:
                raise ValueError(f"Unknown zone: {zone_id}")
            previous_zone = dev.get("zone")
            dev["zone"] = zone_id
            if previous_zone != zone_id:
                dev["ip_address"] = self._next_ip_for_zone(zone_id)
            if zone_id not in {"quarantine", "isolation"} and dev.get("blocked"):
                dev["blocked"] = False
                dev["online"] = True
                dev["is_online"] = True
                dev["status"] = "connected"
            self._append_event(
                "device_zone_changed",
                "Przeniesiono do strefy",
                f"{dev.get('name') or norm}: {previous_zone} → {zone.get('zone_name') or zone_id}",
                severity="info",
                device_name=dev.get("name"),
                mac=norm,
            )
            self._recompute_aggregates()
            return {
                "success": True,
                "previous_zone": previous_zone,
                "device": copy.deepcopy(dev),
            }

    def update_device_owner(self, mac: str, owner: str | None) -> dict[str, Any]:
        with self._lock:
            norm = normalize_mac(mac)
            dev = self._find_device(norm)
            if not dev:
                raise LookupError(f"Device not found: {norm}")
            cleaned = str(owner or "").strip() or None
            if cleaned and not self._find_user(cleaned):
                raise ValueError(f"Unknown user: {cleaned}")
            dev["owner"] = cleaned
            self._append_event(
                "device_owner_changed",
                "Zmieniono właściciela",
                f"{dev.get('name') or norm} → {cleaned or 'Brak'}",
                severity="info",
                device_name=dev.get("name"),
                mac=norm,
            )
            self._recompute_aggregates()
            return {"success": True, "device": copy.deepcopy(dev)}

    def update_device_name(self, mac: str, name: str) -> dict[str, Any]:
        with self._lock:
            norm = normalize_mac(mac)
            dev = self._find_device(norm)
            if not dev:
                raise LookupError(f"Device not found: {norm}")
            cleaned = str(name or "").strip()
            if not cleaned:
                raise ValueError("Device name cannot be empty")
            dev["name"] = cleaned
            self._append_event(
                "device_renamed",
                "Zmieniono nazwę urządzenia",
                cleaned,
                severity="info",
                device_name=cleaned,
                mac=norm,
            )
            self._recompute_aggregates()
            return {"success": True, "device": copy.deepcopy(dev)}

    def create_user(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            display_name = str(payload.get("display_name") or "").strip()
            if not display_name:
                raise ValueError("Display name is required")
            preset = str(payload.get("preset") or "member").strip()
            raw_username = str(payload.get("username") or "").strip().lower()
            if not raw_username:
                slug = re.sub(r"[^a-z0-9]", "", display_name.lower())[:14] or "domownik"
                candidate = slug
                idx = 2
                while self._find_user(candidate):
                    candidate = f"{slug}{idx}"
                    idx += 1
                username = candidate
            else:
                username = re.sub(r"[^a-z0-9_.-]", "", raw_username)
                if not username or self._find_user(username):
                    raise ValueError("Invalid or duplicate username")

            roles_by_preset = {
                "child": ["user", "child"],
                "guest": ["guest"],
                "member": ["user"],
                "admin": ["admin", "user"],
            }
            roles = payload.get("roles") or roles_by_preset.get(preset, ["user"])
            policy_roles = [str(r) for r in payload.get("policy_roles") or []]
            if "child" in policy_roles:
                preset = "child"
            elif "assisted" in policy_roles:
                preset = "assisted"
            user = {
                "id": f"user-{uuid.uuid4().hex[:6]}",
                "username": username,
                "display_name": display_name,
                "email": str(payload.get("email") or "").strip()
                or f"{username}@dom.gadnet.local",
                "roles": list(roles),
                "policy_roles": policy_roles,
                "preset": preset,
                "status": "active",
                "created_at": _now_iso(),
                "last_login": None,
                "devices_count": 0,
                "sessions_count": 0,
                "mfa_enabled": bool(payload.get("mfa_enabled", preset != "guest")),
            }
            self._users_doc.setdefault("users", []).insert(0, user)

            if payload.get("night_schedule"):
                self._access_doc.setdefault("rules", []).append(
                    {
                        "rule_id": f"rule-{uuid.uuid4().hex[:8]}",
                        "scope": "user",
                        "target": username,
                        "mode": "block_all",
                        "profiles": [],
                        "recipe_id": "night_quiet",
                        "schedule": {
                            "monday": [
                                {"start": "21:30", "end": "23:59"},
                                {"start": "00:00", "end": "06:30"},
                            ],
                            "tuesday": [
                                {"start": "21:30", "end": "23:59"},
                                {"start": "00:00", "end": "06:30"},
                            ],
                            "wednesday": [
                                {"start": "21:30", "end": "23:59"},
                                {"start": "00:00", "end": "06:30"},
                            ],
                            "thursday": [
                                {"start": "21:30", "end": "23:59"},
                                {"start": "00:00", "end": "06:30"},
                            ],
                            "friday": [
                                {"start": "22:30", "end": "23:59"},
                                {"start": "00:00", "end": "07:30"},
                            ],
                            "saturday": [
                                {"start": "22:30", "end": "23:59"},
                                {"start": "00:00", "end": "07:30"},
                            ],
                            "sunday": [
                                {"start": "21:30", "end": "23:59"},
                                {"start": "00:00", "end": "06:30"},
                            ],
                            "timezone": "Europe/Warsaw",
                        },
                        "learn": False,
                        "note": f"Cisza nocna dla: {display_name}",
                        "enabled": True,
                    }
                )

            self._append_event(
                "user_created",
                "Dodano domownika",
                f"{display_name} ({preset})",
                severity="info",
                username=username,
            )
            self._recompute_aggregates()
            return {"success": True, "user": copy.deepcopy(user)}

    def enrol_link(self, username: str) -> dict[str, Any]:
        expires_at = datetime.now(UTC) + timedelta(hours=1)
        token = "preview-only"
        return {
            "success": True,
            "message": f"Enrolment link issued for '{username}'",
            "setup_url": f"https://gadnet.lan/enrol/{token}",
            "enrol_url": f"https://gadnet.lan/enrol/{token}",
            "enrol_guided_url": f"http://onboarding.gadnet.lan/?enrol={token}",
            "enrol_expires_at": expires_at.isoformat(),
        }

    def toggle_user_status(self, username: str, enabled: bool) -> dict[str, Any]:
        with self._lock:
            user = self._find_user(username)
            if not user:
                raise LookupError(f"User not found: {username}")
            user["status"] = "active" if enabled else "disabled"
            self._append_event(
                "user_status_changed",
                "Zmieniono status osoby",
                f"{user.get('display_name')} → {'Aktywne' if enabled else 'Wyłączone'}",
                severity="info",
                username=username,
            )
            self._recompute_aggregates()
            return {"success": True, "user": copy.deepcopy(user)}

    def patch_user(self, username: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            user = self._find_user(username)
            if not user:
                raise LookupError(f"User not found: {username}")
            roles_by_preset = {
                "child": ["user", "child"],
                "guest": ["guest"],
                "member": ["user"],
                "admin": ["admin", "user"],
            }
            if "display_name" in payload and payload["display_name"] is not None:
                cleaned = str(payload["display_name"]).strip()
                if not cleaned:
                    raise ValueError("Display name cannot be empty")
                user["display_name"] = cleaned
            if "email" in payload:
                user["email"] = str(payload["email"] or "").strip() or None
            if "status" in payload and payload["status"] in {"active", "disabled"}:
                user["status"] = payload["status"]
            if "mfa_enabled" in payload:
                user["mfa_enabled"] = bool(payload["mfa_enabled"])
            if "preset" in payload and payload["preset"] in roles_by_preset:
                user["preset"] = payload["preset"]
                user["roles"] = list(roles_by_preset[payload["preset"]])
            elif "roles" in payload and isinstance(payload["roles"], list):
                user["roles"] = list(payload["roles"])
            if isinstance(payload.get("policy_roles"), list):
                user["policy_roles"] = [str(r) for r in payload["policy_roles"]]
                user["preset"] = (
                    "child"
                    if "child" in user["policy_roles"]
                    else "assisted" if "assisted" in user["policy_roles"] else "member"
                )

            self._append_event(
                "user_updated",
                "Zaktualizowano profil domownika",
                f"{user.get('display_name') or username}",
                severity="info",
                username=username,
            )
            self._recompute_aggregates()
            return {"success": True, "user": copy.deepcopy(user)}

    def update_zone(self, zone_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            zone = self._find_zone(zone_id)
            if not zone:
                raise LookupError(f"Zone not found: {zone_id}")
            new_name = payload.get("zone_name", payload.get("name"))
            if new_name is not None:
                cleaned = str(new_name).strip()
                if not cleaned:
                    raise ValueError("Zone name cannot be empty")
                zone["name"] = cleaned
                zone["zone_name"] = cleaned
            if "description" in payload and payload["description"] is not None:
                zone["description"] = str(payload["description"]).strip()
            if "upload_bandwidth_limit_mbps" in payload:
                zone["upload_bandwidth_limit_mbps"] = payload[
                    "upload_bandwidth_limit_mbps"
                ]
            if "bandwidth_limit_mbps" in payload:
                raw_bw = payload["bandwidth_limit_mbps"]
                if raw_bw in (None, "", 0, "0"):
                    zone["bandwidth_limit_mbps"] = None
                else:
                    bw = int(raw_bw)
                    if bw < 1 or bw > 10_000:
                        raise ValueError(
                            "Bandwidth limit must be between 1 and 10000 Mbps"
                        )
                    zone["bandwidth_limit_mbps"] = bw
            self._append_event(
                "zone_updated",
                "Zmieniono ustawienia strefy",
                f"{zone.get('zone_name') or zone_id}",
                severity="info",
            )
            self._recompute_aggregates()
            return {"success": True, "zone": copy.deepcopy(zone)}

    def add_blocked_domain(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            domain = sanitize_domain(payload.get("domain"))
            list_type = str(payload.get("list_type") or "blacklist").strip()
            if list_type not in {"blacklist", "whitelist"}:
                raise ValueError("list_type must be blacklist or whitelist")
            raw_scope = str(payload.get("scope") or "").strip()
            raw_target = payload.get("target")
            raw_zone = payload.get("zone_id")
            raw_user = payload.get("username")

            if ":" in raw_scope:
                scope, inline_target = raw_scope.split(":", 1)
                raw_target = raw_target or inline_target
            elif raw_scope:
                scope = raw_scope
            elif raw_user:
                scope = "user"
            elif raw_zone:
                scope = "zone"
            else:
                scope = "global"

            if scope == "zone":
                target = _normalize_zone_id(str(raw_target or raw_zone or ""))
                zone_id = target
                username = None
            elif scope == "user":
                target = str(raw_target or raw_user or "").strip() or None
                zone_id = None
                username = target
            else:
                scope = "global"
                target = None
                zone_id = None
                username = None

            entry = {
                "domain_id": f"dom-{uuid.uuid4().hex[:6]}",
                "domain": domain,
                "list_type": list_type,
                "scope": scope,
                "zone_id": zone_id,
                "username": username,
                "target": target,
                "comment": str(
                    payload.get("comment") or "Dodano w panelu domowym"
                ).strip(),
                "created_at": _now_iso(),
            }
            self._dns_doc.setdefault("domains", []).insert(0, entry)
            if list_type == "blacklist":
                dns_summary = self._dashboard.setdefault("dns_summary", {})
                dns_summary["blocked_24h"] = int(dns_summary.get("blocked_24h", 0)) + 1
                top = dns_summary.setdefault("top_blocked", [])
                if not any(t.get("domain") == domain for t in top):
                    top.insert(0, {"domain": domain, "count": 1})
            self._append_event(
                "dns_domain_rule",
                (
                    "Zablokowano stronę"
                    if list_type == "blacklist"
                    else "Dodano wyjątek strony"
                ),
                f"{domain} ({target or 'cały dom'})",
                severity="info",
            )
            self._recompute_aggregates()
            return {"success": True, "domain": copy.deepcopy(entry)}

    def delete_blocked_domain(self, domain_id: str) -> dict[str, Any]:
        with self._lock:
            domains = self._dns_doc.get("domains", [])
            removed = None
            remaining = []
            for item in domains:
                if (
                    item.get("domain_id") == domain_id
                    or item.get("domain") == domain_id
                ):
                    removed = item
                else:
                    remaining.append(item)
            if not removed:
                raise LookupError(f"Domain rule not found: {domain_id}")
            self._dns_doc["domains"] = remaining
            self._append_event(
                "dns_domain_removed",
                "Usunięto regułę strony",
                removed["domain"],
                severity="info",
            )
            self._recompute_aggregates()
            return {"success": True, "removed": removed}

    def upsert_list_assignment(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            named = str(payload.get("list_id") or "")
            source = str(payload.get("source_id") or "")
            if bool(named) == bool(source):
                raise ValueError("Set exactly one of list_id (named list) or source_id")
            known = {row["list_id"] for row in self._named_lists} | {
                row["source_id"] for row in self._dns_sources
            }
            list_id = named or source
            if list_id not in known:
                raise ValueError(f"List not found: {list_id}")
            scope = str(payload.get("scope") or "global").strip()
            raw_target = payload.get("target")
            raw_zone = payload.get("zone_id")
            raw_user = payload.get("username")
            raw_device = payload.get("device_uuid")
            if scope == "zone":
                target = _normalize_zone_id(str(raw_target or raw_zone or ""))
                zone_id = target
            elif scope == "user":
                target = str(raw_target or raw_user or "").strip() or None
                zone_id = None
            elif scope == "device":
                target = str(raw_target or raw_device or "").strip() or None
                zone_id = None
            else:
                scope = "global"
                target = None
                zone_id = None
            enabled = bool(payload.get("enabled", True))
            scope_desc = "cały dom" if scope == "global" else f"{scope}:{target}"
            assignments = self._dns_doc.setdefault("list_assignments", [])
            for item in assignments:
                existing_target = (
                    _normalize_zone_id(item.get("target") or item.get("zone_id"))
                    if item.get("scope") == "zone"
                    else (
                        item.get("target")
                        or item.get("username")
                        or item.get("device_uuid")
                        or item.get("zone_id")
                    )
                )
                if (
                    list_id in (item.get("list_id"), item.get("source_id"))
                    and item.get("scope") == scope
                    and existing_target == target
                ):
                    item["enabled"] = enabled
                    item["target"] = target
                    item["zone_id"] = zone_id
                    if scope == "user":
                        item["username"] = target
                    elif scope == "device":
                        item["device_uuid"] = target
                    self._append_event(
                        "dns_category_toggled",
                        "Zmieniono filtr kategorii",
                        f"{list_id} ({scope_desc}) → {'Włączony' if enabled else 'Wyłączony'}",
                    )
                    self._recompute_aggregates()
                    return {"success": True, "assignment": copy.deepcopy(item)}

            created = {
                "assignment_id": f"asgn-{uuid.uuid4().hex[:6]}",
                "list_id": named or None,
                "source_id": source or None,
                "scope": scope,
                "zone_id": zone_id,
                "username": target if scope == "user" else None,
                "device_uuid": target if scope == "device" else None,
                "target": target,
                "action": str(payload.get("action") or "block"),
                "priority": int(payload.get("priority") or 10),
                "enabled": enabled,
            }
            assignments.append(created)
            self._append_event(
                "dns_category_enabled",
                "Włączono filtr kategorii",
                f"{list_id} ({scope_desc})",
            )
            self._recompute_aggregates()
            return {"success": True, "assignment": copy.deepcopy(created)}

    def delete_list_assignment(self, assignment_id: str) -> dict[str, Any]:
        with self._lock:
            assignments = self._dns_doc.get("list_assignments", [])
            new_list = [
                a for a in assignments if a.get("assignment_id") != assignment_id
            ]
            if len(new_list) == len(assignments):
                raise LookupError(f"Assignment not found: {assignment_id}")
            self._dns_doc["list_assignments"] = new_list
            self._recompute_aggregates()
            return {"success": True}

    def dns_settings(self, changes: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            self._dns_settings.update(changes or {})
            return {"success": True, "settings": copy.deepcopy(self._dns_settings)}

    def ai_access(self) -> dict[str, Any]:
        with self._lock:
            return {"success": True, "rules": copy.deepcopy(self._ai_rules)}

    def put_ai_rule(self, payload: dict[str, Any]) -> dict[str, Any]:
        key = (payload["scope"], payload.get("target"))
        with self._lock:
            rule = {"rule_id": uuid.uuid4().hex[:16], "schedule": None, **payload}
            self._ai_rules = [
                r for r in self._ai_rules if (r["scope"], r.get("target")) != key
            ] + [rule]
            return {"success": True, "rule": copy.deepcopy(rule)}

    def delete_ai_rule(self, rule_id: str) -> dict[str, Any]:
        with self._lock:
            kept = [r for r in self._ai_rules if r["rule_id"] != rule_id]
            if len(kept) == len(self._ai_rules):
                raise LookupError(f"Rule not found: {rule_id}")
            self._ai_rules = kept
            return {"success": True}

    def create_banking_rule(self, scope: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            rule = {
                "rule_id": str(uuid.uuid4()),
                "name": "Banking Protection",
                "trigger_domains": ["mbank.pl"],
                "blocked_domains": ["anydesk.com"],
                "timeout_minutes": 30,
                "enabled": True,
                "usernames": list(scope.get("usernames") or []),
                "device_ids": list(scope.get("device_ids") or []),
            }
            self._dns_doc.setdefault("conditional_rules", []).append(rule)
            return {"success": True, "rule": copy.deepcopy(rule)}

    def create_access_profile(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            profile = {"profile_id": uuid.uuid4().hex[:16], **payload}
            self._access_doc.setdefault("profiles", []).append(profile)
            return {"success": True, "profile": copy.deepcopy(profile)}

    def update_conditional_rule(
        self, rule_id: str, changes: dict[str, Any]
    ) -> dict[str, Any]:
        with self._lock:
            for rule in self._dns_doc.get("conditional_rules", []):
                if rule.get("rule_id") == rule_id:
                    for field in ("enabled", "usernames", "device_ids"):
                        if field in changes:
                            rule[field] = changes[field]
                    enabled = rule.get("enabled")
                    rule["updated_at"] = _now_iso()
                    self._append_event(
                        "conditional_rule_toggled",
                        "Zmieniono ochronę kontekstową",
                        f"{rule.get('name')} → {'Włączona' if enabled else 'Wyłączona'}",
                    )
                    self._recompute_aggregates()
                    return {"success": True, "rule": copy.deepcopy(rule)}
            raise LookupError(f"Conditional rule not found: {rule_id}")

    def upsert_internet_rule(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            scope = str(payload.get("scope") or "").strip()
            target = str(payload.get("target") or "").strip()
            mode = str(payload.get("mode") or "block_all").strip()
            if scope not in {"zone", "role", "user", "device"} or not target:
                raise ValueError("scope and target are required")
            if scope == "device":
                target = target.lower()
            if mode not in {"block_all", "allowlist", "allow_all", "games_vod"}:
                raise ValueError(f"Invalid mode: {mode}")

            profiles = list(payload.get("profiles") or [])
            services = list(payload.get("services") or [])
            if mode in {"allowlist", "games_vod"} and not (profiles or services):
                raise ValueError(
                    "Choose at least one profile, or block the internet instead."
                )

            rules = self._access_doc.setdefault("rules", [])
            existing = None
            for item in rules:
                item_target = (
                    str(item.get("target") or "").lower()
                    if item.get("scope") == "device"
                    else item.get("target")
                )
                if item.get("scope") == scope and item_target == target:
                    existing = item
                    break

            if existing is not None:
                existing["scope"] = scope
                existing["target"] = target
                existing["mode"] = mode
                existing["enabled"] = bool(payload.get("enabled", True))
                existing["learn"] = bool(
                    payload.get("learn", existing.get("learn", False))
                )
                existing["profiles"] = (
                    profiles if mode in {"allowlist", "games_vod"} else []
                )
                existing["services"] = services if mode == "games_vod" else []
                existing["schedule"] = payload.get("schedule")
                existing["note"] = str(payload.get("note") or "").strip()[:200]
                rule = existing
            else:
                rule = {
                    "rule_id": uuid.uuid4().hex[:16],
                    "scope": scope,
                    "target": target,
                    "mode": mode,
                    "profiles": profiles if mode in {"allowlist", "games_vod"} else [],
                    "services": services if mode == "games_vod" else [],
                    "schedule": payload.get("schedule"),
                    "learn": bool(payload.get("learn", False)),
                    "note": str(payload.get("note") or "").strip()[:200],
                    "enabled": bool(payload.get("enabled", True)),
                }
                rules.insert(0, rule)

            self._append_event(
                "internet_rule_saved",
                "Zaktualizowano politykę dostępu",
                f"{rule.get('note') or mode} ({scope}: {target})",
            )
            self._recompute_aggregates()
            return {"success": True, "rule": copy.deepcopy(rule)}

    def delete_internet_rule(self, rule_id: str) -> dict[str, Any]:
        with self._lock:
            rules = self._access_doc.get("rules", [])
            removed = None
            kept = []
            for item in rules:
                if item.get("rule_id") == rule_id:
                    removed = item
                else:
                    kept.append(item)
            if not removed:
                raise LookupError(f"Rule not found: {rule_id}")
            self._access_doc["rules"] = kept
            self._append_event(
                "internet_rule_deleted",
                "Usunięto politykę dostępu",
                removed.get("note") or removed.get("target") or rule_id,
            )
            self._recompute_aggregates()
            return {"success": True}

    def resolve_guardian_request(
        self,
        request_id: str,
        decision: str,
        duration_minutes: int | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            req = next(
                (
                    r
                    for r in self._guardian_requests
                    if r.get("request_id") == request_id
                ),
                None,
            )
            if not req:
                raise LookupError(f"Request not found: {request_id}")
            if decision not in {"approved", "denied"}:
                raise ValueError("Invalid decision")
            req["status"] = decision
            req["resolved_at"] = _now_iso()
            req["duration_minutes"] = duration_minutes

            if decision == "approved":
                duration_label = (
                    f"{duration_minutes} min" if duration_minutes else "na stałe"
                )
                self._dns_doc.setdefault("domains", []).insert(
                    0,
                    {
                        "domain_id": f"dom-{uuid.uuid4().hex[:6]}",
                        "domain": req["domain"],
                        "list_type": "whitelist",
                        "scope": "user",
                        "zone_id": None,
                        "target": req["username"],
                        "comment": f"Zatwierdzono prośbę ({duration_label})",
                        "created_at": _now_iso(),
                    },
                )
                self._append_event(
                    "guardian_approved",
                    "Zatwierdzono prośbę o dostęp",
                    f"{req['username']} → {req['domain']} ({duration_label})",
                    username=req["username"],
                )
            else:
                self._append_event(
                    "guardian_denied",
                    "Odrzucono prośbę o dostęp",
                    f"{req['username']} → {req['domain']}",
                    username=req["username"],
                )
            self._recompute_aggregates()
            return {"success": True, "request": copy.deepcopy(req)}

    def _find_wifi_network(self, network_ref: str) -> dict[str, Any]:
        nets = self._wifi_doc.get("networks", [])
        if network_ref.isdigit():
            idx = int(network_ref)
            if 0 <= idx < len(nets):
                return nets[idx]
        for net in nets:
            if net.get("id") == network_ref or net.get("ssid") == network_ref:
                return net
        raise LookupError(f"Wi-Fi network not found: {network_ref}")

    def get_wifi_share(self, network_ref: str) -> dict[str, Any]:
        with self._lock:
            net = self._find_wifi_network(network_ref)
            ssid = str(net.get("ssid") or "GADNET-WiFi")
            sec = str(net.get("security_mode") or "wpa2").lower()
            if "enterprise" in sec:
                return {
                    "success": True,
                    "network": copy.deepcopy(net),
                    "has_password": False,
                    "password": None,
                    "wifi_qr_payload": None,
                    "auth_note": "Sieć Enterprise (802.1X) — logowanie indywidualnym kontem lub certyfikatem.",
                }
            net_id = str(net.get("id") or "")
            password = PREVIEW_WIFI_PASSWORDS.get(net_id, f"Gadnet-{ssid}-2026")
            qr_auth = "nopass" if sec == "open" else "WPA"
            hidden_flag = "true" if net.get("hidden") else "false"
            payload = (
                f"WIFI:T:{qr_auth};S:{_escape_wifi_qr(ssid)};"
                f"P:{_escape_wifi_qr(password)};H:{hidden_flag};;"
            )
            return {
                "success": True,
                "network": copy.deepcopy(net),
                "has_password": True,
                "password": password,
                "wifi_qr_payload": payload,
                "auth_note": None,
            }

    def toggle_wifi_network(self, network_ref: str) -> dict[str, Any]:
        with self._lock:
            target = self._find_wifi_network(network_ref)
            status = target.setdefault("status", {})
            active = not bool(status.get("active", True))
            status["active"] = active
            self._append_event(
                "wifi_toggled",
                "Zmieniono stan sieci Wi-Fi",
                f"{target.get('ssid')} → {'Włączona' if active else 'Wyłączona'}",
            )
            self._recompute_aggregates()
            return {"success": True, "network": copy.deepcopy(target)}

    def mark_notifications_read(
        self, ids: list[str] | None = None, mark_all: bool = False
    ) -> dict[str, Any]:
        if mark_all:
            current = self.get_notifications()
            with self._lock:
                for item in current["items"]:
                    self._read_notifications.add(item["id"])
        else:
            with self._lock:
                for nid in ids or []:
                    self._read_notifications.add(str(nid))
        return self.get_notifications()
