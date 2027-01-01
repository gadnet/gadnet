import gettext
import importlib.util
import json
import mimetypes
import re
import sys
from datetime import UTC, datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from jinja2 import (
    ChoiceLoader,
    DictLoader,
    Environment,
    FileSystemLoader,
    select_autoescape,
)

ROOT = Path(__file__).resolve().parents[2]
settings_spec = importlib.util.spec_from_file_location(
    "gadnet_preview_settings", ROOT / "router/api/detection/settings.py"
)
assert settings_spec is not None and settings_spec.loader is not None
settings_module = importlib.util.module_from_spec(settings_spec)
sys.modules[settings_spec.name] = settings_module
settings_spec.loader.exec_module(settings_module)
DetectionSettings = settings_module.DetectionSettings

STRINGS = json.loads(
    (Path(__file__).parent / "translations.json").read_text(encoding="utf-8")
)
catalog = gettext.GNUTranslations(
    (ROOT / "router/locale/pl/LC_MESSAGES/messages.mo").open("rb")
)


def translate(text):
    return STRINGS.get(text, catalog.gettext(text))


js_translations = {}
for file in ["anomaly-page.js"]:
    source = (ROOT / "router/api/static/js" / file).read_text(encoding="utf-8")
    for key, fallback in re.findall(r"_\(\s*'([^']+)'\s*,\s*'([^']+)'", source):
        js_translations[key] = translate(fallback)
base = """<!doctype html><html lang="pl" data-theme="dark"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{% block title %}{% endblock %}</title>
<link rel="stylesheet" href="/static/css/design-system.css"><link rel="stylesheet" href="/static/css/framework.css"><link rel="stylesheet" href="/static/css/main.css"><link rel="stylesheet" href="/static/css/admin-pages.css"><link rel="stylesheet" href="/static/css/monitoring-pages.css">
<style>body{margin:0;background:var(--page-bg);color:var(--text-primary);font-family:Inter,system-ui,sans-serif}.preview-header{height:64px;padding:0 36px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--border-primary);background:var(--bg-secondary)}.preview-brand{font-weight:750;letter-spacing:.15em}.preview-badge{font-size:12px;color:var(--text-secondary)}.preview-banner{padding:9px 36px;background:var(--bg-secondary);color:var(--color-gadnet-400);font-size:12px}.main-content{padding:32px!important}.preview-header small{color:var(--text-secondary);margin-left:28px;font-weight:400;letter-spacing:0}.btn{min-height:40px;cursor:pointer}.btn:disabled{opacity:.45;cursor:default}.card{background:var(--bg-secondary);border:1px solid var(--border-primary);border-radius:14px;padding:24px}.description{color:var(--text-secondary);line-height:1.6}.stat-card{background:var(--bg-secondary);border:1px solid var(--border-primary)}.stat-label{color:var(--text-secondary);font-size:13px}.stat-value{font-size:25px;font-weight:650}.admin-table{width:100%;border-collapse:collapse}.admin-table th{text-align:left;color:var(--text-secondary);font-size:11px;text-transform:uppercase;letter-spacing:.07em;padding:12px}.admin-table td{border-top:1px solid var(--border-primary);padding:14px;font-size:13px}.badge{padding:5px 9px;border-radius:6px;font-size:11px;background:var(--bg-tertiary)}.badge-orange,.badge-yellow,.badge-amber{background:#493a1c;color:#ffd888}.badge-red{background:#492630;color:#ffadb6}.table-responsive{overflow:auto}#preview-toast{position:fixed;bottom:24px;right:24px;max-width:420px;background:var(--bg-secondary);border:1px solid var(--border-primary);border-radius:10px;padding:18px;z-index:1000}@media(max-width:700px){.main-content{padding:16px!important}.preview-header{padding:0 16px}.preview-header small{display:none}.preview-banner{padding:8px 16px}}</style></head><body><header class="preview-header"><div class="preview-brand">GADNET<small>Panel administracyjny / Ochrona sieci</small></div><span class="preview-badge">Podgląd lokalny</span></header><div class="preview-banner">Wersja do oceny · przykładowe zdarzenia · zmiany ustawień działają wyłącznie w tym podglądzie</div><main>{% block content %}{% endblock %}</main><div id="preview-toast" hidden role="status"></div><script src="/preview-client.js"></script>{% block scripts %}{% endblock %}</body></html>"""
env = Environment(
    loader=ChoiceLoader(
        [
            DictLoader(
                {
                    "base.html": base,
                    "partials/page_freshness.html": "<span class='description'>Podgląd nowego układu</span>",
                }
            ),
            FileSystemLoader(ROOT / "router/api/templates"),
        ]
    ),
    autoescape=select_autoescape(),
)
env.globals["_"] = translate

config = DetectionSettings().model_dump()
now = datetime.now(UTC)
alerts = []
for index, (name, metric, observed, rule, count) in enumerate(
    [
        ("Telefon", "connections", 48, "zscore_outlier", 6),
        ("Laptop", "upload_rate", 5.1, "exfiltration_shape", 12),
        ("router", "cpu_usage", 0.985, "threshold_breach", 3),
        ("router", "connections", 139, "zscore_outlier", 9),
    ]
):
    stamp = (now - timedelta(minutes=4 + index * 8)).isoformat()
    resource = metric == "cpu_usage"
    alerts.append(
        {
            "id": f"preview-{index}",
            "type": "performance_degradation" if resource else "network_anomaly",
            "severity": "high" if resource else "medium",
            "confidence": 0.03,
            "description": "Przykładowy incydent do oceny układu",
            "detected_at": stamp,
            "source": (
                "tier1_advisory"
                if rule == "exfiltration_shape"
                else "tier1_critical" if resource else "tier2_ml"
            ),
            "resolved": False,
            "metadata": {
                "subject": {
                    "kind": "router" if name == "router" else "device",
                    "label": name,
                    "hostname": name if name != "router" else None,
                },
                "event": {
                    "event_type": "metric" if name == "router" else "device_traffic",
                    "metric_name": metric,
                    "value": observed,
                    "upload_rate": observed if rule == "exfiltration_shape" else 0,
                    "interval_seconds": 15,
                },
                "tier1": {
                    "rule": rule,
                    "metric": metric,
                    "observed": observed,
                    "threshold": 0.98 if resource else 3,
                    "summary": "Surowy wynik reguły do analizy technicznej",
                    "detail": {"baseline_mean": 1.23, "sample_count": 100},
                },
                "occurrences": count,
                "first_detected_at": stamp,
                "anomaly_score": -0.03,
                "score_threshold": 0,
                "enforcement": {
                    "applied": False,
                    "mode": "dry_run",
                    "reason": "advisory_signal",
                },
            },
        }
    )
stats = {
    "total_alerts": 4,
    "active_alerts": 4,
    "resolved_alerts": 0,
    "ml_enabled": True,
    "model_trained": True,
    "model_samples_seen": 897455,
    "model_age_hours": 0.5,
    "model_stale": False,
    "model_last_update": (now - timedelta(minutes=30)).isoformat(),
    "model_drift_psi": 0.015,
    "model_drift_detected": False,
    "model_score_p50": 0.052,
    "model_score_p95": 0.17,
    "feedback_rate": 0,
    "feedback_false_positives": 0,
    "tier2_anomalies": 3,
    "tier2_normal": 3215,
    "severity_distribution": {"medium": 3, "high": 1},
    "type_distribution": {"network_anomaly": 3, "performance_degradation": 1},
    "system_status": "running",
}
ips = {
    "enforcement_mode": "dry_run",
    "auto_types": [],
    "auto_critical": False,
    "auto_expire_hours": 1,
    "require_tier_agreement": True,
    "portscan_detection_enabled": True,
    "bruteforce_detection_enabled": True,
    "portscan_allow_sources": [],
    "known_anomaly_types": ["network_anomaly", "security_threat"],
}

ips.update(
    {
        "enforcement_zones": ["*"],
        "zone_options": [
            {"id": "iot", "name": "IoT"},
            {"id": "trusted", "name": "Zaufane"},
            {"id": "guest", "name": "Goście"},
            {"id": "isolation", "name": "Izolacja"},
            {"id": "admin", "name": "Administrator"},
        ],
    }
)


class Handler(BaseHTTPRequestHandler):
    def send(self, data, content_type="application/json; charset=utf-8", status=200):
        body = (
            data
            if isinstance(data, bytes)
            else json.dumps(data, ensure_ascii=False).encode("utf-8")
        )
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ("/", "/admin/anomaly"):
            return self.send(
                env.get_template("anomaly.html")
                .render(asset_version="local", csrf_token="preview-only")
                .encode(),
                "text/html; charset=utf-8",
            )
        if path == "/preview-client.js":
            client = """window.t=k=>(TRANSLATIONS)[k]||k;window.APIClient={get:p=>request('GET',p),post:(p,b)=>request('POST',p,b),put:(p,b)=>request('PUT',p,b)};async function request(m,p,b){const r=await fetch(p,{method:m,headers:{'Content-Type':'application/json'},body:b?JSON.stringify(b):undefined});const d=await r.json();if(!r.ok)throw Error(typeof d.detail==='string'?d.detail:JSON.stringify(d.detail));return d;}function toast(m){const n=document.getElementById('preview-toast');n.textContent=m;n.hidden=false;setTimeout(()=>n.hidden=true,6000);}window.Toast={success:toast,error:toast,info:toast};""".replace(
                "TRANSLATIONS", json.dumps(js_translations, ensure_ascii=False)
            )
            return self.send(client.encode(), "text/javascript; charset=utf-8")
        if path.startswith("/static/"):
            target = (ROOT / "router/api" / path.lstrip("/")).resolve()
            if (
                not target.is_relative_to((ROOT / "router/api/static").resolve())
                or not target.is_file()
            ):
                return self.send({"detail": "Not found"}, status=404)
            return self.send(
                target.read_bytes(),
                mimetypes.guess_type(target.name)[0] or "application/octet-stream",
            )
        responses = {
            "/admin/api/anomaly/settings": {
                "settings": config,
                "application_status": "applied",
            },
            "/admin/api/anomaly/alerts": [a for a in alerts if not a["resolved"]],
            "/admin/api/anomaly/stats": stats,
            "/admin/api/anomaly/ips/config": ips,
            "/admin/api/anomaly/ips/blocked": {"blocked": []},
        }
        return (
            self.send(responses[path])
            if path in responses
            else self.send({"detail": "Not found"}, status=404)
        )

    def do_PUT(self):
        global config
        if self.headers.get("Origin") not in (
            None,
            "http://127.0.0.1:8765",
            "http://localhost:8765",
        ):
            return self.send({"detail": "Invalid origin"}, status=403)
        try:
            payload = json.loads(
                self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 16384))
            )
            path = urlsplit(self.path).path
            if path == "/admin/api/anomaly/settings":
                config = DetectionSettings.model_validate(payload).model_dump()
                return self.send(
                    {
                        "success": True,
                        "settings": config,
                        "application_status": "applied",
                    }
                )
            if path == "/admin/api/anomaly/ips/config":
                ips.update(payload)
                return self.send({"success": True, "config": ips})
        except (ValueError, TypeError) as exc:
            return self.send({"detail": str(exc)}, status=422)
        return self.send({"detail": "Not found"}, status=404)

    def do_POST(self):
        path = urlsplit(self.path).path
        if path.endswith("/resolve"):
            for a in alerts:
                if a["id"] == path.split("/")[-2]:
                    a["resolved"] = True
            stats["active_alerts"] = sum(not a["resolved"] for a in alerts)
            return self.send({"success": True})
        if path.endswith("/feedback"):
            return self.send({"success": True})
        if path.endswith("/training/baseline"):
            return self.send(
                {
                    "success": True,
                    "retrained": False,
                    "message": "Podgląd lokalny: trening nie jest uruchamiany na routerze.",
                }
            )
        return self.send({"detail": "Not found"}, status=404)


if __name__ == "__main__":
    print("Local preview: http://127.0.0.1:8765/admin/anomaly", flush=True)
    ThreadingHTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
