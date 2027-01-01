"""Serve the admin dashboard with local stateful sample data on loopback."""

from __future__ import annotations

import argparse
import gettext
import json
import re
import sys
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from time import sleep
from typing import Any, ClassVar
from urllib.parse import parse_qs, unquote, urlsplit

from jinja2 import Environment, FileSystemLoader, select_autoescape

ROOT = Path(__file__).resolve().parents[2]
PREVIEW = Path(__file__).resolve().parent
if str(PREVIEW) not in sys.path:
    sys.path.insert(0, str(PREVIEW))

import preview_federation  # noqa: E402
from preview_assistant import PreviewAssistant  # noqa: E402
from preview_settings import SettingsPreview  # noqa: E402
from preview_state import LocalPreviewStore  # noqa: E402

DEMO = "/dev/dashboard-preview/"
CONTRACT_FILE = PREVIEW / "api-contract.json"
PREVIEW_ONLY_ROUTES = {("POST", "/preview/reset"), ("GET", "/events")}


def _load_contract() -> list[tuple[re.Pattern[str], str, dict[str, Any]]]:
    if not CONTRACT_FILE.exists():
        return []
    routes = json.loads(CONTRACT_FILE.read_text(encoding="utf-8"))["routes"]
    compiled = []
    for template, methods in routes.items():
        pattern = re.compile(
            "^" + re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(template)) + "$"
        )
        compiled.append((pattern, template, methods))
    compiled.sort(key=lambda item: (item[1].count("{"), -len(item[1])))
    return compiled


CONTRACT = _load_contract()


def contract_error(
    method: str, path: str, query: dict[str, list[str]], body: Any
) -> str | None:
    if not CONTRACT or (method, path) in PREVIEW_ONLY_ROUTES:
        return None
    matches = [(t, m) for pattern, t, m in CONTRACT if pattern.match(path)]
    if not matches:
        return f"{method} /admin/api{path} does not exist on the router"
    template, methods = next(((t, m) for t, m in matches if method in m), matches[0])
    spec = methods.get(method)
    if spec is None:
        return f"{method} is not allowed on /admin/api{template}"
    unknown_query = sorted(set(query) - set(spec.get("query") or []))
    if unknown_query:
        return f"unknown query parameter(s) for {template}: {', '.join(unknown_query)}"
    contract = spec.get("body")
    if not isinstance(body, dict) or not body:
        missing = (contract or {}).get("required") or []
        return f"missing required field(s): {', '.join(missing)}" if missing else None
    if contract is None:
        return f"{template} takes no JSON body"
    if contract.get("open"):
        return None
    fields = contract.get("fields") or {}
    unknown = sorted(set(body) - set(fields))
    if unknown:
        return f"field(s) not in the router model for {template}: {', '.join(unknown)}"
    missing = [f for f in contract.get("required") or [] if f not in body]
    if missing:
        return f"missing required field(s): {', '.join(missing)}"
    for name, rules in fields.items():
        allowed = rules.get("enum")
        if allowed is not None and name in body and body[name] is not None:
            if body[name] not in allowed:
                return f"{name}={body[name]!r} is not one of {allowed}"
    return None


STATIC = ROOT / "router/api/static"
MAX_BODY_BYTES = 262_144


def fixture(name: str) -> dict:
    return json.loads((STATIC / "mock" / f"{name}.json").read_bytes())


def create_templates(language: str) -> Environment:
    locale_dir = ROOT / "router/locale"
    if not locale_dir.exists():
        locale_dir = ROOT / "locale"
    catalog = gettext.translation("messages", locale_dir, [language], fallback=True)
    preview_copy = (
        json.loads((PREVIEW / "dashboard-copy.pl.json").read_bytes())
        if language == "pl"
        else {}
    )
    templates = Environment(
        loader=FileSystemLoader([PREVIEW, ROOT / "router/api/templates"]),
        autoescape=select_autoescape(),
    )
    templates.globals.update(
        _=catalog.gettext,
        gettext=catalog.gettext,
        ngettext=catalog.ngettext,
        preview_text=lambda message: preview_copy.get(message, message),
        current_locale=lambda: language,
        system_hostname=lambda: "gadnet.lan",
        system_timezone=lambda: "Europe/Warsaw",
        dev_mock_data_enabled=lambda: True,
        ui_perf_config=lambda: {
            "dataBulkWarmEnabled": False,
            "dataPrefetchEnabled": False,
        },
    )
    return templates


class PreviewHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


class PreviewHandler(SimpleHTTPRequestHandler):
    templates: Environment
    federation_empty = False
    voice_enabled: bool = False
    settings = SettingsPreview()
    store: LocalPreviewStore = LocalPreviewStore()
    _assistants: ClassVar[dict[int, PreviewAssistant]] = {}

    @property
    def assistant(self) -> PreviewAssistant:
        key = id(self.store)
        if key not in self._assistants:
            self._assistants[key] = PreviewAssistant(self.store)
        return self._assistants[key]

    def __init__(
        self, *args: object, directory: str | None = None, **kwargs: object
    ) -> None:
        super().__init__(*args, directory=directory or str(ROOT), **kwargs)

    def _respond(
        self,
        status: HTTPStatus,
        body: bytes,
        content_type: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, payload: dict, status: HTTPStatus = HTTPStatus.OK) -> None:
        self._respond(status, json.dumps(payload).encode(), "application/json")

    def _read_json_body(self) -> dict:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return {}
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length < 0 or length > MAX_BODY_BYTES:
            raise ValueError("Payload size out of allowed bounds")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        if not raw:
            return {}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Expected JSON object")
        return data

    def _stream(self) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command == "HEAD":
            return
        try:
            self.wfile.write(b"event: connected\ndata: {}\n\n")
            while True:
                sleep(12)
                self.wfile.write(b": keepalive\n\n")
        except (BrokenPipeError, ConnectionResetError):
            return

    def _api_get(self, path: str, query: dict[str, list[str]]) -> None:
        problem = contract_error("GET", path, query, None)
        if problem:
            self._json({"detail": f"Contract: {problem}"}, HTTPStatus.NOT_FOUND)
            return
        if path == "/events":
            self._stream()
            return
        if path == "/federation":
            self._json(
                preview_federation.federation_status(PreviewHandler.federation_empty)
            )
            return
        if (answer := self.settings.get(path)) is not None:
            self._json(answer)
            return
        if path in {"/dashboard", "/dashboard/aggregated"}:
            self._json(self.store.get_dashboard())
            return
        if path == "/devices":
            self._json(self.store.get_devices_router_shape())
            return
        if path == "/zones":
            self._json(self.store.get_zones())
            return
        if path == "/users":
            search = query.get("search", [""])[0]
            self._json(self.store.get_users_router_shape(search=search))
            return
        if path in {"/dns-filter", "/dns-filter/domains"}:
            dns_data = self.store.get_dns_filter()
            if path == "/dns-filter/domains":
                self._json({"domains": dns_data.get("domains", [])})
            else:
                self._json(dns_data)
            return
        if path == "/internet-access":
            self._json(self.store.get_internet_access())
            return
        if path == "/guardian/requests":
            status_filter = query.get("status", [None])[0]
            self._json(self.store.get_guardian_requests(status=status_filter))
            return
        if path == "/notifications":
            self._json(self.store.get_notifications())
            return
        if path == "/wifi/config":
            self._json(self.store.get_wifi_config())
            return
        if path == "/updates/status":
            reg = {"status": self.store.registration, "fingerprint": "7b36" * 16}
            self._json(
                {
                    "enabled": True,
                    "enrollment": reg,
                    "in_flight": False,
                    "versions": {"backend": "0.1.81"},
                    "pending": None,
                    "last_success_at": "2026-12-19T03:10:00+00:00",
                    "last_check_error": None,
                }
            )
            return
        if path == "/maintenance/backup/status":
            self._json(
                {
                    "available": True,
                    "nightly": {"ok": True, "at": 1797735600, "detail": ""},
                    "running": False,
                    "progress": None,
                    "run_error": None,
                    "restore_test": None,
                    "offsite_configured": False,
                }
            )
            return
        if path == "/settings/network-diagnostics":
            self._json(self.store.network_diagnostics())
            return
        if path == "/dns-filter/lookup":
            self._json(
                self.store.lookup_domain(
                    query.get("domain", [""])[0],
                    query.get("device_uuid", [None])[0],
                )
            )
            return
        if path == "/network/switches/overview":
            seen = {
                "mac": "6C:4C:BC:00:00:30",
                "name": "TP-Link TL-SG105E",
                "ip": None,
                "router_port": "eth1",
                "ports": 5,
                "connected": False,
                "vlan_capable": True,
            }
            self._json(
                {
                    "vlan_mode": False,
                    "auto_sync": False,
                    "reconnecting": False,
                    "zones": [],
                    "switches": [],
                    "observed_switches": [seen],
                }
            )
            return
        if path == "/wifi/status":
            self._json(self.store.get_wifi_status())
            return
        if path == "/wifi/stations":
            self._json(self.store.get_wifi_stations())
            return
        if path == "/wifi/password":
            self._json(self.store.get_wifi_password())
            return
        if path == "/wifi/qr-code":
            self._json(self.store.get_wifi_qr_code())
            return
        if path.startswith("/wifi/networks/") and path.endswith("/share"):
            net_id = unquote(path[len("/wifi/networks/") : -len("/share")])
            try:
                self._json(self.store.get_wifi_share(net_id))
            except LookupError as exc:
                self._json({"detail": str(exc)}, HTTPStatus.NOT_FOUND)
            return
        if path == "/metrics/history":
            series_param = query.get("series", [None])[0]
            self._json(self.store.get_metrics_history(series=series_param))
            return
        if path == "/dns/stats":
            try:
                hours = int(query.get("hours", ["24"])[0])
                top_n = int(query.get("top_n", ["10"])[0])
            except ValueError:
                self._json(
                    {"detail": "Invalid query parameter"},
                    HTTPStatus.UNPROCESSABLE_ENTITY,
                )
                return
            self._json(self.store.get_dns_stats(hours=hours, top_n=top_n))
            return
        if path == "/traffic-destinations":
            self._json(self.store.get_traffic_destinations())
            return
        if path == "/dns-filter/settings":
            self._json(self.store.dns_settings())
            return
        if path == "/ai-access":
            self._json(self.store.ai_access())
            return
        if path == "/dns-filter/sources":
            self._json(self.store.list_dns_sources())
            return
        if path == "/dns-filter/lists":
            self._json(self.store.list_named_lists())
            return
        if path == "/dns-filter/catalog":
            self._json(self.store.get_dns_catalog())
            return
        if path.startswith("/dns-filter/zones/") and path.count("/") == 3:
            try:
                self._json(self.store.zone_dns_config(path.rsplit("/", 1)[1]))
            except LookupError as exc:
                self._json({"detail": str(exc)}, HTTPStatus.NOT_FOUND)
            return
        if path == "/dns-filter/list-assignments":
            self._json(
                {
                    "success": True,
                    "assignments": self.store.get_dns_filter().get(
                        "list_assignments", []
                    ),
                }
            )
            return
        if path == "/dns-filter/conditional/rules":
            self._json(
                {
                    "success": True,
                    "rules": self.store.get_dns_filter().get("conditional_rules", []),
                }
            )
            return
        if path == "/dns-filter/conditional/activations":
            self._json(
                {
                    "success": True,
                    "activations": self.store.get_dns_filter().get(
                        "conditional_activations", []
                    ),
                }
            )
            return
        if path == "/traffic-destinations/history":
            self._json(
                self.store.traffic_history(
                    query.get("device_mac", [""])[0], query.get("range", ["24h"])[0]
                )
            )
            return
        if path == "/anomaly/exceptions":
            self._json(self.store.get_alert_exceptions())
            return
        if path == "/anomaly/alerts":
            self._json(self.store.get_anomaly_alerts())
            return
        if path.startswith("/anomaly/alerts/") and path.endswith("/review"):
            alert_id = unquote(path[len("/anomaly/alerts/") : -len("/review")])
            try:
                self._json(self.store.review_anomaly_alert(alert_id))
            except StopIteration:
                self._json({"detail": "Alert not found"}, HTTPStatus.NOT_FOUND)
            return
        if path == "/audit/logs":
            self._json(self.store.get_audit_logs())
            return
        if path == "/session-policies/active-sessions":
            self._json(self.store.get_active_sessions())
            return
        if path == "/session-policies":
            self._json(self.store.get_session_policies())
            return
        if path == "/network-map/connections":
            self._json(self.store.get_connection_rules())
            return
        if path == "/webauthn/credentials":
            self._json(self.store.get_credentials())
            return
        if path == "/network-map/search":
            self._json({"devices": self.store.get_devices()["devices"]})
            return
        if path.startswith("/timeline/"):
            parts = path[len("/timeline/") :].split("/", 1)
            if len(parts) == 2 and parts[0] and parts[1]:
                try:
                    limit = int(query.get("limit", ["12"])[0])
                    self._json(
                        self.store.get_timeline(
                            parts[0], unquote(parts[1]), limit=limit
                        )
                    )
                except LookupError as exc:
                    self._json({"detail": str(exc)}, HTTPStatus.NOT_FOUND)
                except ValueError as exc:
                    self._json({"detail": str(exc)}, HTTPStatus.BAD_REQUEST)
                return

        payloads = {
            "/devices/admin-device-info": lambda: {
                "admin_device": self.store.get_devices()["devices"][0],
                "pending_devices": [],
            },
            "/session-user": lambda: {"user": self.store.get_dashboard()["user"]},
            "/session-policies/stats": lambda: self.store.get_dashboard()[
                "session_stats"
            ],
            "/system/readiness": lambda: {"ready": True},
            "/dns-filter/policies": lambda: {
                "policies": self.store.get_dns_filter().get("policies", [])
            },
            "/dns-filter/policy-assignments": lambda: {
                "assignments": self.store.get_dns_filter().get("list_assignments", [])
            },
            "/dns-filter/effective-policy": lambda: {"effective_policy": None},
            "/certificates/expiration/status": lambda: {"certificates": []},
            "/security-news/sources": lambda: {
                "owner": "admin",
                "packages": {
                    "polish": [
                        {
                            "id": "cert",
                            "name": "CERT Polska",
                            "icon": "CP",
                            "url": "https://cert.pl/feed",
                        },
                        {
                            "id": "z3s",
                            "name": "Zaufana Trzecia Strona",
                            "icon": "Z3",
                            "url": "https://zaufanatrzeciastrona.pl/feed",
                        },
                        {
                            "id": "niebezpiecznik",
                            "name": "Niebezpiecznik",
                            "icon": "NB",
                            "url": "https://niebezpiecznik.pl/feed",
                        },
                    ],
                    "english": [
                        {
                            "id": "bleeping",
                            "name": "BleepingComputer",
                            "icon": "BC",
                            "url": "https://www.bleepingcomputer.com/feed/",
                        },
                        {
                            "id": "thn",
                            "name": "The Hacker News",
                            "icon": "HN",
                            "url": "https://feeds.feedburner.com/TheHackersNews",
                        },
                    ],
                },
            },
            "/security-news/feed": lambda: {
                "fetched_at": "2026-11-29T00:15:00Z",
                "stale": False,
                "items": [
                    {
                        "title": "Nowa fala kampanii phishingowych wykorzystujacych klonowanie glosu AI",
                        "url": "https://cert.pl/posts/2026/11/ai-voice-phishing",
                        "date": "2026-11-28",
                    },
                    {
                        "title": "Wdrozenie hybrydowego ML-KEM-768 w domowych sieciach Zero Trust",
                        "url": "https://zaufanatrzeciastrona.pl/post/pqc-ml-kem-768",
                        "date": "2026-11-27",
                    },
                    {
                        "title": "Bezpieczna izolacja urzadzen Smart Home i kamer IP w strefach VLAN",
                        "url": "https://niebezpiecznik.pl/post/izolacja-iot-vlan",
                        "date": "2026-11-26",
                    },
                ],
            },
            "/shells": lambda: {"shells": {}},
            "/voice/status": lambda: {
                "enabled": self.voice_enabled,
                "stt_ready": False,
            },
            "/voice/history": lambda: {"history": []},
        }
        if path in payloads:
            self._json(payloads[path]())
        else:
            self._json(
                {"detail": "Unavailable in the local dashboard preview."},
                HTTPStatus.NOT_FOUND,
            )

    def _api_mutate(
        self, method: str, path: str, query: dict[str, list[str]] | None = None
    ) -> None:
        query = query or {}
        try:
            body = self._read_json_body() if method in {"POST", "PUT", "PATCH"} else {}
        except (ValueError, json.JSONDecodeError) as exc:
            self._json({"detail": str(exc)}, HTTPStatus.BAD_REQUEST)
            return
        problem = contract_error(method, path, query, body)
        if problem:
            self._json(
                {"detail": f"Contract: {problem}"}, HTTPStatus.UNPROCESSABLE_ENTITY
            )
            return

        if (answer := self.settings.change(method, path, body)) is not None:
            self._json(answer)
            return
        try:
            if (
                method == "POST"
                and path.startswith("/anomaly/alerts/")
                and path.endswith("/resolve")
            ):
                alert_id = unquote(path[len("/anomaly/alerts/") : -len("/resolve")])
                self._json(self.store.resolve_anomaly_alert(alert_id))
                return
            if (
                method == "POST"
                and path.startswith("/anomaly/alerts/")
                and path.endswith("/exception")
            ):
                alert_id = unquote(path[len("/anomaly/alerts/") : -len("/exception")])
                self._json(self.store.add_alert_exception(alert_id, body))
                return
            if method == "DELETE" and path.startswith("/anomaly/exceptions/"):
                self._json(self.store.remove_alert_exception(path.rsplit("/", 1)[1]))
                return
            if (
                method == "POST"
                and path.startswith("/anomaly/alerts/")
                and path.endswith("/feedback")
            ):
                alert_id = unquote(path[len("/anomaly/alerts/") : -len("/feedback")])
                self._json(
                    {
                        "success": True,
                        "alert_id": alert_id,
                        "classification": str(body.get("classification")),
                    }
                )
                return
            if method == "POST" and path == "/devices/authorize":
                self._json(self.store.authorize_device(body), HTTPStatus.CREATED)
                return
            if method == "POST" and path == "/devices/block":
                self._json(
                    self.store.block_device(
                        str(body["mac_address"]),
                        blocked=True,
                        reason=str(body["reason"]),
                        duration=str(body["duration"]),
                    )
                )
                return
            if method == "POST" and path == "/devices/revoke":
                mac = body.get("mac_address") or body.get("mac") or ""
                self._json(self.store.block_device(mac, blocked=True, reason="revoked"))
                return
            if (
                method == "POST"
                and path.startswith("/devices/")
                and path.endswith("/assign-zone")
            ):
                mac = unquote(path[len("/devices/") : -len("/assign-zone")])
                zone_id = str(body["zone_id"])
                self._json(self.store.assign_zone(mac, zone_id))
                return
            if (
                method == "PUT"
                and path.startswith("/devices/")
                and path.endswith("/owner")
            ):
                mac = unquote(path[len("/devices/") : -len("/owner")])
                self._json(self.store.update_device_owner(mac, body.get("username")))
                return
            if (
                method == "PUT"
                and path.startswith("/devices/")
                and path.endswith("/name")
            ):
                mac = unquote(path[len("/devices/") : -len("/name")])
                self._json(
                    self.store.update_device_name(mac, str(query.get("name", [""])[0]))
                )
                return
            if method == "POST" and path == "/users":
                self._json(self.store.create_user(body), HTTPStatus.CREATED)
                return
            if (
                method == "POST"
                and path.startswith("/users/")
                and (path.endswith("/disable") or path.endswith("/enable"))
            ):
                enabled = path.endswith("/enable")
                suffix = "/enable" if enabled else "/disable"
                username = unquote(path[len("/users/") : -len(suffix)])
                self._json(self.store.toggle_user_status(username, enabled=enabled))
                return
            if (
                method == "POST"
                and path.startswith("/users/")
                and path.endswith("/enrol-link")
            ):
                username = unquote(path[len("/users/") : -len("/enrol-link")])
                self._json(self.store.enrol_link(username))
                return
            if method == "PATCH" and path.startswith("/users/"):
                username = unquote(path[len("/users/") :])
                self._json(self.store.patch_user(username, body))
                return
            if method == "PUT" and path.startswith("/zones/"):
                zone_id = unquote(path[len("/zones/") :])
                self._json(self.store.update_zone(zone_id, body))
                return
            if method == "POST" and path == "/dns-filter/domains":
                self._json(self.store.add_blocked_domain(body), HTTPStatus.CREATED)
                return
            if method == "DELETE" and path.startswith("/dns-filter/domains/"):
                domain_id = unquote(path[len("/dns-filter/domains/") :])
                self._json(self.store.delete_blocked_domain(domain_id))
                return
            if method == "PUT" and path == "/dns-filter/settings":
                self._json(self.store.dns_settings(body))
                return
            if method == "POST" and path == "/dns-filter/apply-all":
                self._json({"success": True}, HTTPStatus.ACCEPTED)
                return
            if method == "PUT" and path == "/ai-access/rules":
                self._json(self.store.put_ai_rule(body))
                return
            if method == "DELETE" and path.startswith("/ai-access/rules/"):
                self._json(self.store.delete_ai_rule(path.rsplit("/", 1)[1]))
                return
            if method == "POST" and path == "/dns-filter/sources":
                self._json(self.store.create_dns_source(body), HTTPStatus.CREATED)
                return
            if method == "PUT" and path.startswith("/dns-filter/sources/"):
                source_id = path.rsplit("/", 1)[1]
                self._json(self.store.update_dns_source(source_id, body))
                return
            if method == "POST" and path == "/dns-filter/lists":
                self._json(self.store.create_named_list(body), HTTPStatus.CREATED)
                return
            if path.startswith("/dns-filter/lists/") and method in {"PUT", "DELETE"}:
                list_id = path.rsplit("/", 1)[1]
                self._json(
                    self.store.update_named_list(list_id, body)
                    if method == "PUT"
                    else self.store.delete_named_list(list_id)
                )
                return
            if method == "POST" and path == "/dns-filter/catalog/refresh":
                self._json(self.store.get_dns_catalog())
                return
            if (
                method == "POST"
                and path.startswith("/dns-filter/catalog/sources/")
                and path.endswith("/install")
            ):
                catalog_id = path.split("/")[4]
                self._json(
                    self.store.install_catalog_source(catalog_id), HTTPStatus.CREATED
                )
                return
            if (
                method == "PUT"
                and path.startswith("/dns-filter/zones/")
                and path.count("/") == 3
            ):
                zone_id = path.rsplit("/", 1)[1]
                self._json(self.store.zone_dns_config(zone_id, body))
                return
            if method == "POST" and path == "/dns-filter/list-assignments":
                self._json(self.store.upsert_list_assignment(body))
                return
            if method == "DELETE" and path.startswith("/dns-filter/list-assignments/"):
                assignment_id = unquote(path[len("/dns-filter/list-assignments/") :])
                self._json(self.store.delete_list_assignment(assignment_id))
                return
            if method == "PUT" and (
                path.startswith("/dns-filter/conditional-rules/")
                or path.startswith("/dns-filter/conditional/rules/")
            ):
                prefix = (
                    "/dns-filter/conditional/rules/"
                    if path.startswith("/dns-filter/conditional/rules/")
                    else "/dns-filter/conditional-rules/"
                )
                rule_id = unquote(path[len(prefix) :])
                self._json(self.store.update_conditional_rule(rule_id, body))
                return
            if (
                method == "POST"
                and path == "/dns-filter/conditional/from-preset/banking_protection"
            ):
                self._json(self.store.create_banking_rule(body), HTTPStatus.CREATED)
                return
            if method == "POST" and path == "/internet-access/profiles":
                self._json(self.store.create_access_profile(body), HTTPStatus.CREATED)
                return
            if method == "PUT" and path == "/internet-access/rules":
                self._json(self.store.upsert_internet_rule(body))
                return
            if method == "POST" and path.startswith("/voice/assistant/"):
                if not self.voice_enabled:
                    raise ValueError("Assistant is disabled")
                step = path.removeprefix("/voice/assistant/")
                handlers = {
                    "plan": self.assistant.plan,
                    "confirm": self.assistant.confirm,
                    "cancel": self.assistant.cancel,
                }
                if step in handlers:
                    self._json(handlers[step](body))
                    return
            if method == "POST" and path == "/network-map/connection-rules":
                self._json(self.store.create_connection_rule(body), HTTPStatus.CREATED)
                return
            if method == "DELETE" and path.startswith("/network-map/connection-rules/"):
                rule_id = unquote(path[len("/network-map/connection-rules/") :])
                self._json(self.store.delete_connection_rule(rule_id))
                return
            if method == "DELETE" and path.startswith("/internet-access/rules/"):
                rule_id = unquote(path[len("/internet-access/rules/") :])
                self._json(self.store.delete_internet_rule(rule_id))
                return
            if (
                method == "POST"
                and path.startswith("/guardian/requests/")
                and (path.endswith("/approve") or path.endswith("/deny"))
            ):
                decision = "approved" if path.endswith("/approve") else "denied"
                suffix = "/approve" if decision == "approved" else "/deny"
                req_id = unquote(path[len("/guardian/requests/") : -len(suffix)])
                duration = (
                    body.get("minutes")
                    if body.get("minutes") is not None
                    else body.get("duration_minutes")
                )
                self._json(
                    self.store.resolve_guardian_request(
                        req_id,
                        decision=decision,
                        duration_minutes=int(duration) if duration else None,
                    )
                )
                return
            if (
                method == "POST"
                and path.startswith("/wifi/networks/")
                and path.endswith("/toggle")
            ):
                net_ref = unquote(path[len("/wifi/networks/") : -len("/toggle")])
                self._json(self.store.toggle_wifi_network(net_ref))
                return
            if method == "POST" and path == "/notifications/read":
                self._json(
                    self.store.mark_notifications_read(
                        ids=body.get("ids"), mark_all=bool(body.get("all", False))
                    )
                )
                return
            if method == "POST" and path == "/preview/reset":
                self.store.reset()
                self.settings.reset()
                self._json({"success": True})
                return
        except ValueError as exc:
            self._json({"detail": str(exc)}, HTTPStatus.BAD_REQUEST)
            return
        except LookupError as exc:
            self._json({"detail": str(exc)}, HTTPStatus.NOT_FOUND)
            return

        self._json(
            {"detail": "Endpoint not supported in local dashboard preview."},
            HTTPStatus.NOT_FOUND,
        )

    def _static(self, folder: Path, relative: str) -> None:
        asset = (folder / relative).resolve()
        if asset.is_relative_to(folder) and asset.is_file():
            self._respond(
                HTTPStatus.OK, asset.read_bytes(), self.guess_type(str(asset))
            )
        else:
            self.send_error(HTTPStatus.NOT_FOUND)

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        path = unquote(url.path)
        if path in {"/", "/auth/login"}:
            query = parse_qs(url.query)
            target = query.get("redirect", ["/admin?view=hub"])[0]
            if not target.startswith("/admin"):
                target = "/admin?view=hub"
            self._respond(HTTPStatus.FOUND, b"", "text/plain", {"Location": target})
        elif path in {"/admin", "/admin/"}:
            view = parse_qs(url.query).get("view", ["hub"])[0]
            template = {
                "hub": "admin_dashboard_hub.html",
                "local": "dashboard-local.html",
                "original": "admin_dashboard.html",
                "classic": "admin_dashboard.html",
                "live-layout": "admin_dashboard.html",
                "alternative": "admin_dashboard_aura.html",
                "2027": "admin_dashboard_aura.html",
                "router-layout": "admin_dashboard_aura.html",
            }.get(view, "admin_dashboard_hub.html")
            csrf_value = "local-preview-csrf-token-0000"
            versions = (
                self.store.get_dashboard()["system_info"]["versions"]
                if view == "router-layout"
                else {}
            )
            page = self.templates.get_template(template).render(
                current_page="dashboard",
                breadcrumb="Dashboard",
                voice_assistant_enabled=self.voice_enabled,
                aura_live=view == "router-layout",
                hub_preview=template == "admin_dashboard_hub.html",
                backend_version=versions.get("app_version"),
                frontend_version=versions.get("frontend_version"),
                host_versions=versions,
                csrf_token=csrf_value,
                asset_version="local-preview",
                wifi=(
                    self.store.get_wifi_doc()
                    if template != "admin_dashboard.html"
                    else None
                ),
            )
            self._respond(
                HTTPStatus.OK,
                page.encode(),
                "text/html; charset=utf-8",
                {
                    "Content-Security-Policy": "connect-src 'self'; worker-src 'none'; form-action 'self'",
                    "Set-Cookie": f"csrf_token={csrf_value}; Path=/; SameSite=Lax",
                },
            )
        elif path == "/admin/federation":
            PreviewHandler.federation_empty = "empty" in parse_qs(url.query).get(
                "fed", []
            )
            csrf_value = "local-preview-csrf-token-0000"
            page = self.templates.get_template("admin_federation.html").render(
                current_page="federation",
                breadcrumb="Router identity and fleets",
                csrf_token=csrf_value,
                csp_nonce=None,
                asset_version="local-preview",
            )
            self._respond(
                HTTPStatus.OK,
                page.encode(),
                "text/html; charset=utf-8",
                {"Set-Cookie": f"csrf_token={csrf_value}; Path=/; SameSite=Lax"},
            )
        elif path == "/admin/agent-preview":
            dark = parse_qs(url.query).get("theme", [""])[0] == "cosmos"
            page = self.templates.get_template("dashboard-agent.html").render(
                dark=dark, voice_assistant_enabled=True, asset_version="local-preview"
            )
            self._respond(
                HTTPStatus.OK,
                page.encode(),
                "text/html; charset=utf-8",
                {
                    "Content-Security-Policy": "connect-src 'self'; form-action 'self'; frame-ancestors 'self'",
                },
            )
        elif path.startswith("/admin/api/"):
            self._api_get(path.removeprefix("/admin/api"), parse_qs(url.query))
        elif path in {"/auth/csrf-token", "/auth/session-config"}:
            self._json(
                {"csrf_token": "local-preview-csrf-token-0000"}
                if path.endswith("csrf-token")
                else {}
            )
        elif path == "/api/me":
            self._json(self.store.get_dashboard()["user"])
        elif path.startswith("/static/"):
            self._static(STATIC, path.removeprefix("/static/"))
        elif path.startswith("/api/static/"):
            self._static(STATIC, path.removeprefix("/api/static/"))
        elif path in {
            DEMO,
            DEMO + "index.html",
            DEMO + "preview.js",
            DEMO + "policies.js",
            DEMO + "dashboard-local.css",
            DEMO + "dashboard-local.js",
            DEMO + "dashboard-views.css",
            DEMO + "dashboard-views.js",
            DEMO + "dashboard-alternative.js",
            DEMO + "dashboard-agent.css",
            DEMO + "dashboard-agent.js",
            DEMO + "mascot-lab.html",
            DEMO + "mascot-lab.js",
        }:
            self._static(PREVIEW, path.removeprefix(DEMO) or "index.html")
        elif (
            path.startswith("/admin/")
            and self.headers.get("X-Requested-With") == "GadnetAdminRouter"
        ):
            self._respond(HTTPStatus.NO_CONTENT, b"", "text/plain")
        else:
            self.send_error(
                HTTPStatus.NOT_FOUND, "Only /admin is available in this preview"
            )

    do_HEAD = do_GET

    def do_POST(self) -> None:
        path = unquote(urlsplit(self.path).path)
        if self.command == "POST" and path in {
            "/auth/refresh",
            "/auth/logout",
            "/admin/api/rum",
            "/admin/api/wake-prewarm",
        }:
            self._json({"expires_in": 3600, "ok": True})
            return
        if path.startswith("/admin/api/"):
            self._api_mutate(
                self.command,
                path.removeprefix("/admin/api"),
                parse_qs(urlsplit(self.path).query),
            )
            return
        self._json(
            {"detail": "Router changes are disabled in the local preview."},
            HTTPStatus.METHOD_NOT_ALLOWED,
        )

    do_PUT = do_PATCH = do_DELETE = do_POST


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8767)
    parser.add_argument("--lang", choices=("pl", "en"), default="pl")
    parser.add_argument(
        "--voice", action="store_true", help="show the voice assistant controls"
    )
    parser.add_argument(
        "--setup-wifi",
        action="store_true",
        help="show a router still broadcasting its setup network",
    )
    parser.add_argument(
        "--registration",
        choices=("approved", "pending", "disconnected", "rejected", "error"),
        default="approved",
        help="state of this router's update-server registration",
    )
    parser.add_argument(
        "--uplink",
        choices=("online", "cable", "address", "provider"),
        default="online",
        help="what the internet test reports",
    )
    args = parser.parse_args()
    PreviewHandler.store.uplink = args.uplink
    PreviewHandler.store.setup_wifi = args.setup_wifi
    PreviewHandler.store.registration = args.registration
    PreviewHandler.templates = create_templates(args.lang)
    PreviewHandler.voice_enabled = args.voice
    with PreviewHTTPServer(("127.0.0.1", args.port), PreviewHandler) as server:
        print(f"Dashboard preview: http://127.0.0.1:{args.port}/admin", flush=True)
        server.serve_forever()
