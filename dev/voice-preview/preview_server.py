#!/usr/bin/env python3

from __future__ import annotations

import asyncio
import json
import mimetypes
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from api.core.startup_state import StartupPhase, get_startup_state_manager
from api.i18n.translator import init_i18n

init_i18n()
_startup_manager = get_startup_state_manager()
_startup_manager.set_phase(StartupPhase.ENV_LOADING)
_startup_manager.set_phase(StartupPhase.ENV_LOADED)
_startup_manager.set_phase(StartupPhase.CONFIG_INITIALIZING)
_startup_manager.set_phase(StartupPhase.CONFIG_READY)

from api.admin.voice.dispatcher import VoiceDispatcher
from api.admin.voice.engine import VoiceEngine
from api.admin.voice.grammar import ParsedVoiceCommand, VoiceAction
from api.admin.voice.tts import piper_tts

PORT = 8765

ROUTER_STATE = {
    "devices": [
        {
            "name": "Konsola Xbox",
            "mac": "AA:BB:CC:11:22:33",
            "ip": "192.168.1.105",
            "zone": "lan",
            "owner": "tomek",
            "status": "active",
        },
        {
            "name": "Telefon Macka",
            "mac": "AA:BB:CC:44:55:66",
            "ip": "192.168.1.106",
            "zone": "lan",
            "owner": "maciek",
            "status": "active",
        },
        {
            "name": "Laptop Dell - Praca",
            "mac": "AA:BB:CC:77:88:99",
            "ip": "192.168.1.107",
            "zone": "lan",
            "owner": "michal",
            "status": "active",
        },
        {
            "name": "Telewizor Salon",
            "mac": "AA:BB:CC:AA:BB:CC",
            "ip": "192.168.1.108",
            "zone": "iot",
            "owner": "dom",
            "status": "active",
        },
        {
            "name": "Tablet Kasia",
            "mac": "AA:BB:CC:DD:EE:01",
            "ip": "192.168.1.109",
            "zone": "lan",
            "owner": "kasia",
            "status": "active",
        },
    ],
    "users": [
        {
            "username": "admin",
            "full_name": "Administrator",
            "role": "admin",
            "status": "active",
        },
        {
            "username": "kasia",
            "full_name": "Kasia Kowalska",
            "role": "user",
            "status": "active",
        },
        {
            "username": "tomek",
            "full_name": "Tomasz",
            "role": "user",
            "status": "active",
        },
        {
            "username": "maciek",
            "full_name": "Maciek (Mlody)",
            "role": "user",
            "status": "active",
        },
    ],
    "zones": ["lan", "iot", "guest", "isolation"],
    "categories": ["youtube", "tiktok", "facebook", "gaming", "adult", "ads"],
    "policies": ["default", "strict", "full_protection"],
}

VOICE_HISTORY: list[dict[str, Any]] = []

_engine = VoiceEngine()
_dispatcher = VoiceDispatcher()


class PreviewHandler(BaseHTTPRequestHandler):

    def do_GET(self) -> None:
        if self.path == "/" or self.path == "/index.html":
            self._serve_html()
        elif self.path == "/api/router-state":
            self._send_json(ROUTER_STATE)
        elif self.path == "/api/piper-voices":
            self._send_json(piper_tts.list_available_voices())
        elif self.path == "/api/history":
            self._send_json({"history": VOICE_HISTORY})
        elif self.path.startswith("/static/"):
            self._serve_static()
        else:
            self.send_error(404, "Not Found")

    def do_POST(self) -> None:
        if self.path == "/api/parse":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length)
            try:
                data = json.loads(body.decode("utf-8"))
            except Exception:
                self._send_json({"error": "Invalid JSON"}, status=400)
                return

            raw_prompt = data.get("prompt", "")
            has_auth = data.get("has_windows_hello", True)
            voice_id = data.get("voice_id", "darkman")

            result = self._process_command(raw_prompt, has_auth, voice_id)
            self._send_json(result)
        elif self.path == "/api/history/clear":
            VOICE_HISTORY.clear()
            loop = asyncio.new_event_loop()
            try:
                loop.run_until_complete(
                    _dispatcher._safe_log_audit(
                        action="history_cleared",
                        admin="admin",
                        details={
                            "cleared_by": "admin",
                            "channel": "voice_assistant_ui",
                        },
                    )
                )
            except Exception:
                pass
            finally:
                loop.close()
            self._send_json(
                {"success": True, "message": "Historia poleceń została wyczyszczona."}
            )
        elif self.path == "/api/tts":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length)
            try:
                data = json.loads(body.decode("utf-8")) if body else {}
            except Exception:
                data = {}
            text = data.get("text", "Dzień dobry, asystent routera GADNET gotowy.")
            voice_id = data.get("voice_id", "darkman")
            wav = piper_tts.synthesize_wav(text, voice_id=voice_id)
            self.send_response(200)
            self.send_header("Content-Type", "audio/wav")
            self.send_header("Content-Length", str(len(wav)))
            self.end_headers()
            self.wfile.write(wav)
        else:
            self.send_error(404, "Not Found")

    def _serve_static(self) -> None:
        clean_path = self.path.split("?")[0].lstrip("/")
        file_path = (ROOT / "router/api" / clean_path).resolve()
        if file_path.exists() and file_path.is_file():
            mime, _ = mimetypes.guess_type(str(file_path))
            mime = mime or "application/octet-stream"
            data = file_path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "public, max-age=3600")
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_error(404, "Static file not found")

    def _process_command(
        self, raw_prompt: str, has_auth: bool, voice_id: str = "darkman"
    ) -> dict[str, Any]:
        sanitized = _engine.sanitize_prompt(raw_prompt)
        if not sanitized:
            return {"success": False, "message": "Pusty komunikat"}

        if not has_auth:
            return {
                "success": False,
                "step": "auth",
                "error": "Odrzucono: Brak autoryzacji biometrycznej Windows Hello / Passkey (403 Forbidden).",
                "sanitized_prompt": sanitized,
            }

        parsed = _engine.parse_command(sanitized)
        if not parsed:
            is_fem = voice_id == "gosia"
            friendly_speech = (
                "Nie zrozumiałam tego polecenia. Spróbuj powiedzieć na przykład: Zablokuj konsolę na godzinę, albo: Sprawdź status sieci."
                if is_fem
                else "Nie zrozumiałem tego polecenia. Spróbuj powiedzieć na przykład: Zablokuj konsolę na godzinę, albo: Sprawdź status sieci."
            )
            audio_b64 = None
            if piper_tts.is_ready():
                try:
                    audio_b64 = piper_tts.synthesize_base64(
                        friendly_speech, voice_id=voice_id
                    )
                except Exception:
                    pass

            history_item = {
                "id": str(len(VOICE_HISTORY) + 1),
                "timestamp": time.strftime("%H:%M:%S"),
                "prompt": raw_prompt,
                "action": "unrecognized",
                "success": False,
                "speech_text": friendly_speech,
                "voice_id": voice_id,
            }
            VOICE_HISTORY.insert(0, history_item)
            if len(VOICE_HISTORY) > 10:
                VOICE_HISTORY.pop()

            audit_loop = asyncio.new_event_loop()
            try:
                audit_loop.run_until_complete(
                    _dispatcher._safe_log_audit(
                        action="unrecognized_command",
                        admin="admin",
                        details={"prompt": raw_prompt, "sanitized": sanitized},
                    )
                )
            except Exception:
                pass
            finally:
                audit_loop.close()

            return {
                "success": False,
                "step": "parsing",
                "error": "Nie zrozumiałem polecenia",
                "friendly_hint": "Spróbuj powiedzieć np.: 'Zablokuj konsolę na godzinę', 'Odetnij internet młodemu na 30 minut' lub 'Sprawdź status sieci'.",
                "response_message": friendly_speech,
                "tts_speech_text": friendly_speech,
                "audio_base64": audio_b64,
                "history": VOICE_HISTORY,
                "sanitized_prompt": sanitized,
            }

        resolution = self._resolve_entities(parsed)

        loop = asyncio.new_event_loop()
        try:
            exec_res = loop.run_until_complete(
                _dispatcher.dispatch(
                    parsed,
                    admin_username="admin",
                )
            )
        finally:
            loop.close()

        execution_details = self._build_router_execution(parsed, resolution)

        audio_b64 = None
        if piper_tts.is_ready() and exec_res.speech_text:
            audio_b64 = piper_tts.synthesize_base64(
                exec_res.speech_text, voice_id=voice_id
            )

        history_item = {
            "id": str(len(VOICE_HISTORY) + 1),
            "timestamp": time.strftime("%H:%M:%S"),
            "prompt": raw_prompt,
            "action": parsed.action.value,
            "success": exec_res.success,
            "speech_text": exec_res.speech_text,
            "voice_id": voice_id,
        }
        VOICE_HISTORY.insert(0, history_item)
        if len(VOICE_HISTORY) > 10:
            VOICE_HISTORY.pop()

        return {
            "success": exec_res.success,
            "raw_prompt": raw_prompt,
            "sanitized_prompt": sanitized,
            "windows_hello_verified": True,
            "engine_mode": (
                "PL/EN command parser with optional Qwen inference"
                if _engine.is_available()
                else "PL/EN command parser"
            ),
            "model_path": str(_engine.model_path),
            "parsed_json": parsed.model_dump(),
            "entity_resolution": resolution,
            "router_execution": execution_details,
            "response_message": exec_res.message,
            "tts_speech_text": exec_res.speech_text,
            "audio_base64": audio_b64,
            "history": VOICE_HISTORY,
            "piper_ready": piper_tts.is_ready(),
        }

    def _resolve_entities(self, cmd: ParsedVoiceCommand) -> dict[str, Any]:
        res: dict[str, Any] = {
            "target_raw": cmd.target,
            "matched_device": None,
            "matched_user": None,
            "matched_zone": cmd.zone,
        }

        if not cmd.target:
            return res

        low = cmd.target.lower()

        if "mlod" in low:
            res["matched_user"] = next(
                (u for u in ROUTER_STATE["users"] if u["username"] == "maciek"), None
            )
            res["matched_device"] = next(
                (d for d in ROUTER_STATE["devices"] if d["owner"] == "maciek"), None
            )
            return res

        for d in ROUTER_STATE["devices"]:
            if low in d["name"].lower() or low in d["owner"].lower() or low in d["ip"]:
                res["matched_device"] = d
                break

        for u in ROUTER_STATE["users"]:
            if low in u["username"].lower() or low in u["full_name"].lower():
                res["matched_user"] = u
                break

        return res

    def _build_router_execution(
        self, cmd: ParsedVoiceCommand, resolution: dict[str, Any]
    ) -> dict[str, Any]:
        match cmd.action:
            case VoiceAction.BLOCK_DEVICE:
                dev = resolution.get("matched_device")
                mac = dev["mac"] if dev else "AA:BB:CC:XX:YY:ZZ"
                return {
                    "api_endpoint": "POST /admin/api/devices/block",
                    "payload": {
                        "mac_address": mac,
                        "reason": "Voice block",
                        "duration_minutes": cmd.duration_minutes,
                    },
                    "firewall_nftables": f"nft add rule inet gadnet_filter zone_isolation ether saddr {mac} drop",
                    "audit_event": f"voice_block_device target={mac} duration={cmd.duration_minutes}",
                }
            case VoiceAction.UNBLOCK_DEVICE:
                dev = resolution.get("matched_device")
                mac = dev["mac"] if dev else "AA:BB:CC:XX:YY:ZZ"
                return {
                    "api_endpoint": "POST /admin/api/devices/unblock",
                    "payload": {"mac_address": mac},
                    "firewall_nftables": f"nft delete rule inet gadnet_filter ... ether saddr {mac}",
                    "audit_event": f"voice_unblock_device target={mac}",
                }
            case VoiceAction.BLOCK_USER:
                usr = resolution.get("matched_user")
                uname = usr["username"] if usr else (cmd.target or "user")
                return {
                    "api_endpoint": f"POST /admin/api/users/{uname}/disable",
                    "payload": {"status": "disabled"},
                    "actions": [
                        "revoke_all_sessions",
                        "withdraw_certificates",
                        "disable_login",
                    ],
                    "audit_event": f"voice_block_user target={uname}",
                }
            case VoiceAction.UNBLOCK_USER:
                usr = resolution.get("matched_user")
                uname = usr["username"] if usr else (cmd.target or "user")
                return {
                    "api_endpoint": f"POST /admin/api/users/{uname}/enable",
                    "payload": {"status": "active"},
                    "audit_event": f"voice_unblock_user target={uname}",
                }
            case VoiceAction.MOVE_DEVICE_ZONE:
                dev = resolution.get("matched_device")
                mac = dev["mac"] if dev else "AA:BB:CC:XX:YY:ZZ"
                zone = cmd.zone or "iot"
                return {
                    "api_endpoint": f"POST /admin/api/devices/{mac}/assign-zone",
                    "payload": {"zone_id": zone},
                    "network_action": f"Reassign VLAN and DHCP pool to zone '{zone}'",
                    "audit_event": f"voice_move_device_zone target={mac} zone={zone}",
                }
            case VoiceAction.BLOCK_DNS_CATEGORY:
                return {
                    "api_endpoint": "POST /admin/api/dns_categories",
                    "payload": {
                        "category": cmd.category,
                        "target": cmd.target,
                        "duration": cmd.duration_minutes,
                    },
                    "dnsmasq_action": f"Inject local NXDOMAIN / block filter for category '{cmd.category}'",
                    "audit_event": f"voice_block_dns_category cat={cmd.category} duration={cmd.duration_minutes}",
                }
            case _:
                return {
                    "api_endpoint": f"POST /admin/api/voice/{cmd.action.value}",
                    "audit_event": f"voice_{cmd.action.value}",
                }

    def _send_json(self, data: dict[str, Any], status: int = 200) -> None:
        blob = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(blob)))
        self.end_headers()
        self.wfile.write(blob)

    def _serve_html(self) -> None:
        try:
            from .dashboard_html import DASHBOARD_HTML
        except ImportError:
            from dashboard_html import DASHBOARD_HTML
        html = DASHBOARD_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="pl" data-theme="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>GADNET - Zero Trust Network Router | Asystent Glosowy</title>
    
    <!-- Exact GADNET Official Stylesheets -->
    <link rel="stylesheet" href="/static/css/design-system.css">
    <link rel="stylesheet" href="/static/css/admin-header.css">
    <link rel="stylesheet" href="/static/css/admin-pages.css">

    <style>
        :root {
            --bg-page: #0f172a;
            --bg-card: #1e293b;
            --border-card: #334155;
            --primary-accent: #38bdf8;
            --primary-hover: #0ea5e9;
            --text-main: #f8fafc;
            --text-secondary: #94a3b8;
            --code-surface: #0b1120;
            --color-success: #22c55e;
            --color-warning: #f59e0b;
            --color-danger: #ef4444;
        }
        body {
            background-color: var(--bg-page);
            color: var(--text-main);
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
            margin: 0;
            padding: 0;
            min-height: 100vh;
        }

        /* Top Navigation Header matching admin.gadnet */
        .gadnet-topbar {
            background: #1e293b;
            border-bottom: 1px solid var(--border-card);
            padding: 12px 28px;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        .gadnet-brand {
            display: flex;
            align-items: center;
            gap: 14px;
            text-decoration: none;
            color: inherit;
        }
        .gadnet-brand img {
            width: 40px;
            height: 40px;
            border-radius: 8px;
        }
        .gadnet-brand-title {
            font-size: 1.25rem;
            font-weight: 700;
            letter-spacing: -0.02em;
            color: #ffffff;
        }
        .gadnet-brand-sub {
            font-size: 0.78rem;
            color: var(--primary-accent);
            text-transform: uppercase;
            font-weight: 600;
            letter-spacing: 0.05em;
        }
        .gadnet-status-strip {
            display: flex;
            align-items: center;
            gap: 16px;
        }
        .gadnet-badge {
            background: rgba(56, 189, 248, 0.15);
            color: var(--primary-accent);
            border: 1px solid rgba(56, 189, 248, 0.3);
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 0.8rem;
            font-weight: 600;
            display: inline-flex;
            align-items: center;
            gap: 6px;
        }
        .badge-green {
            background: rgba(34, 197, 94, 0.15);
            color: var(--color-success);
            border-color: rgba(34, 197, 94, 0.3);
        }

        /* Main Content Layout */
        .page-content {
            max-width: 1380px;
            margin: 24px auto;
            padding: 0 24px;
        }
        .page-header-row {
            margin-bottom: 24px;
        }
        .page-title {
            font-size: 1.55rem;
            font-weight: 700;
            color: #ffffff;
            margin-bottom: 6px;
        }
        .page-subtitle {
            font-size: 0.95rem;
            color: var(--text-secondary);
        }

        .layout-grid {
            display: grid;
            grid-template-columns: 1.05fr 0.95fr;
            gap: 24px;
        }
        @media (max-width: 980px) {
            .layout-grid { grid-template-columns: 1fr; }
        }

        /* GADNET Card System */
        .g-card {
            background: var(--bg-card);
            border: 1px solid var(--border-card);
            border-radius: 12px;
            margin-bottom: 24px;
            overflow: hidden;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.25);
        }
        .g-card-header {
            padding: 16px 20px;
            border-bottom: 1px solid var(--border-card);
            background: rgba(15, 23, 42, 0.4);
            display: flex;
            align-items: center;
            justify-content: space-between;
        }
        .g-card-title {
            font-size: 1.05rem;
            font-weight: 600;
            color: #ffffff;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .g-card-body {
            padding: 20px;
        }

        /* Input Controls */
        .input-bar {
            display: flex;
            gap: 10px;
            margin-bottom: 16px;
        }
        .g-input {
            flex: 1;
            background: var(--code-surface);
            border: 1px solid var(--border-card);
            border-radius: 8px;
            padding: 12px 16px;
            color: #ffffff;
            font-size: 1rem;
            outline: none;
            transition: border-color 0.15s;
        }
        .g-input:focus {
            border-color: var(--primary-accent);
        }
        .g-btn {
            background: #2563eb;
            color: #ffffff;
            border: none;
            padding: 11px 18px;
            border-radius: 8px;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.15s;
            display: inline-flex;
            align-items: center;
            gap: 8px;
            font-size: 0.95rem;
        }
        .g-btn:hover { background: #1d4ed8; }
        .g-btn-mic {
            background: #dc2626;
        }
        .g-btn-mic:hover { background: #b91c1c; }
        .g-btn-outline {
            background: transparent;
            border: 1px solid var(--border-card);
            color: #cbd5e1;
        }
        .g-btn-outline:hover {
            border-color: var(--primary-accent);
            color: #ffffff;
        }

        /* Brave Notice Box */
        .notice-banner {
            background: rgba(245, 158, 11, 0.1);
            border: 1px solid rgba(245, 158, 11, 0.3);
            border-radius: 8px;
            padding: 10px 14px;
            margin-bottom: 16px;
            font-size: 0.88rem;
            color: #fcd34d;
            display: flex;
            align-items: center;
            gap: 10px;
        }

        /* Quick Chips */
        .chip-container {
            display: flex;
            flex-wrap: wrap;
            gap: 8px;
            margin-bottom: 12px;
        }
        .g-chip {
            background: #334155;
            color: #e2e8f0;
            font-size: 0.84rem;
            padding: 6px 12px;
            border-radius: 18px;
            cursor: pointer;
            border: 1px solid transparent;
            transition: all 0.15s;
        }
        .g-chip:hover {
            border-color: var(--primary-accent);
            background: #475569;
        }

        /* Tables matching admin pages */
        .g-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 0.88rem;
        }
        .g-table th {
            background: rgba(15, 23, 42, 0.6);
            color: var(--text-secondary);
            font-weight: 600;
            text-align: left;
            padding: 10px 12px;
            border-bottom: 1px solid var(--border-card);
        }
        .g-table td {
            padding: 10px 12px;
            border-bottom: 1px solid var(--border-card);
            color: #e2e8f0;
        }
        .g-table tr:hover td {
            background: rgba(255, 255, 255, 0.02);
        }

        /* Code Blocks & Pipeline */
        pre.g-code {
            background: var(--code-surface);
            padding: 14px;
            border-radius: 8px;
            overflow-x: auto;
            font-family: "JetBrains Mono", Consolas, monospace;
            font-size: 0.88rem;
            color: #38bdf8;
            border: 1px solid #1e293b;
            margin: 0;
        }
        .pipe-stage {
            margin-bottom: 16px;
            border-left: 3px solid var(--primary-accent);
            padding-left: 14px;
        }
        .pipe-label {
            font-size: 0.8rem;
            text-transform: uppercase;
            color: var(--text-secondary);
            font-weight: 700;
            letter-spacing: 0.04em;
            margin-bottom: 4px;
        }

        /* TTS Audio Controls Bar */
        .tts-bar {
            background: rgba(15, 23, 42, 0.4);
            border: 1px solid var(--border-card);
            border-radius: 8px;
            padding: 10px 14px;
            margin-top: 14px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            flex-wrap: wrap;
            font-size: 0.85rem;
        }
        .tts-select {
            background: var(--code-surface);
            color: #ffffff;
            border: 1px solid var(--border-card);
            border-radius: 6px;
            padding: 4px 8px;
            font-size: 0.85rem;
        }

        /* Interactive Voice Modal (Holds until stopped) */
        .voice-modal-overlay {
            display: none;
            position: fixed;
            top: 0; left: 0; right: 0; bottom: 0;
            background: rgba(15, 23, 42, 0.85);
            backdrop-filter: blur(8px);
            z-index: 9999;
            align-items: center;
            justify-content: center;
        }
        .voice-modal-overlay.active {
            display: flex;
        }
        .voice-dialog {
            background: #1e293b;
            border: 2px solid var(--primary-accent);
            border-radius: 16px;
            padding: 32px 36px;
            max-width: 620px;
            width: 90%;
            text-align: center;
            box-shadow: 0 25px 50px -12px rgba(0, 0, 0, 0.7);
        }
        .pulse-mic-icon {
            width: 80px; height: 80px;
            border-radius: 50%;
            background: radial-gradient(circle, #ef4444 0%, #b91c1c 100%);
            margin: 0 auto 16px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 2.4rem;
            color: #ffffff;
            animation: pulseWave 1.4s infinite;
        }
        @keyframes pulseWave {
            0% { box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.8); }
            70% { box-shadow: 0 0 0 24px rgba(239, 68, 68, 0); }
            100% { box-shadow: 0 0 0 0 rgba(239, 68, 68, 0); }
        }
        .realtime-text-box {
            background: var(--code-surface);
            border: 1px solid var(--border-card);
            border-radius: 10px;
            padding: 16px;
            min-height: 70px;
            margin: 16px 0;
            font-size: 1.25rem;
            color: #ffffff;
            display: flex;
            align-items: center;
            justify-content: center;
            text-align: center;
        }
    </style>
</head>
<body>
    <!-- GADNET Admin Topbar -->
    <header class="gadnet-topbar">
        <a href="/" class="gadnet-brand">
            <img src="/static/images/gadnet-logo.png" alt="GADNET Logo" onerror="this.src='/static/manifest.json'">
            <div>
                <div class="gadnet-brand-title">GADNET</div>
                <div class="gadnet-brand-sub">Zero Trust Network Router</div>
            </div>
        </a>
        <div class="gadnet-status-strip">
            <span class="gadnet-badge" id="engineStatusBadge">Silnik: Inicjalizacja...</span>
            <span class="gadnet-badge badge-green">Router: Online (Alpine Linux)</span>
        </div>
    </header>

    <main class="page-content">
        <div class="page-header-row">
            <h1 class="page-title">Asystent Glosowy - Laboratorium Testowe</h1>
            <p class="page-subtitle">Testowanie rozpoznawania mowy, gramatyki GBNF modelu Qwen oraz weryfikacji biometrycznej Windows Hello</p>
        </div>

        <div class="layout-grid">
            <!-- Left Column: Voice Input & Router State -->
            <div>
                <div class="g-card">
                    <div class="g-card-header">
                        <div class="g-card-title">
                            <span>🎙️</span> Panel Wydawania Polecen
                        </div>
                        <div>
                            <label style="display: inline-flex; align-items: center; gap: 8px; font-size: 0.85rem; cursor: pointer;">
                                <input type="checkbox" id="authCheck" checked>
                                <strong>Windows Hello (Passkey)</strong>
                            </label>
                        </div>
                    </div>
                    <div class="g-card-body">
                        <!-- Notice about Brave / Web Speech API -->
                        <div class="notice-banner" id="browserNotice">
                            <span>💡</span>
                            <div>
                                <strong>Wskazowka:</strong> W przegladarce Brave domyslnie blokowane jest Web Speech API Google. Mozesz mowic przez mikrofon, wpisac tekst lub kliknac przyciski szybkiego testu ponizej.
                            </div>
                        </div>

                        <div class="input-bar">
                            <input type="text" id="promptInput" class="g-input" placeholder="Wypowiedz lub wpisz polecenie, np. Zablokuj YouTube mlodemu na 2 godziny">
                            <button class="g-btn g-btn-mic" id="startVoiceBtn">🎤 Mow</button>
                            <button class="g-btn" id="sendBtn">Wyslij</button>
                            <button class="g-btn g-btn-outline" id="clearBtn" title="Wyczysc pole">✕</button>
                        </div>

                        <div style="font-size: 0.85rem; color: var(--text-secondary); margin-bottom: 8px;">Szybkie testy (kliknij polecenie, aby sprawdzic przeplyw):</div>
                        <div class="chip-container">
                            <span class="g-chip" onclick="executeChip('Zablokuj YouTube mlodemu na 2 godziny')">🚫 YouTube mlodemu (2h)</span>
                            <span class="g-chip" onclick="executeChip('Zablokuj urzadzenie konsola na 60 minut')">🎮 Zablokuj konsole</span>
                            <span class="g-chip" onclick="executeChip('Odblokuj urzadzenie konsola')">✅ Odblokuj konsole</span>
                            <span class="g-chip" onclick="executeChip('Zablokuj uzytkownika Kasia')">👤 Zablokuj uzytkownika Kasia</span>
                            <span class="g-chip" onclick="executeChip('Odblokuj uzytkownika Kasia')">👤 Odblokuj uzytkownika Kasia</span>
                            <span class="g-chip" onclick="executeChip('Przenies urzadzenie telewizor do strefy iot')">🔄 Telewizor do IoT</span>
                            <span class="g-chip" onclick="executeChip('Odetnij internet dla tomek na 30 minut')">🌐 Pauza internetu (Tomek)</span>
                            <span class="g-chip" onclick="executeChip('Wlacz pelne spektrum ochrony sieci')">🛡️ Pelne spektrum ochrony</span>
                            <span class="g-chip" onclick="executeChip('Podaj status sieci i alerty')">ℹ️ Status sieci</span>
                        </div>

                        <!-- Neural Piper TTS vs Browser TTS Bar -->
                        <div class="tts-bar" style="flex-direction: column; align-items: stretch; gap: 10px;">
                            <div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px;">
                                <div style="display: flex; align-items: center; gap: 10px;">
                                    <label style="display: flex; align-items: center; gap: 8px; cursor: pointer; color: var(--primary-accent); font-weight: 600;">
                                        <input type="checkbox" id="usePiperTts" checked>
                                        <span>⚡ Głos AI GADNET (Piper Neural TTS - na routerze)</span>
                                    </label>
                                    <span class="gadnet-badge badge-green" id="piperBadge">3 Głosy PL</span>
                                </div>
                                <div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap;">
                                    <div style="display: flex; align-items: center; gap: 6px;">
                                        <span style="font-size: 0.85rem; color: #cbd5e1;">Głos:</span>
                                        <select id="piperVoiceSelect" class="tts-select" style="min-width: 175px;">
                                            <option value="gosia" selected>Gosia (Żeński - Asystent)</option>
                                            <option value="darkman">Darkman (Męski - Radiowy)</option>
                                            <option value="mc_speech">MC Speech (Męski - Dynamiczny)</option>
                                        </select>
                                    </div>
                                    <label style="display: flex; align-items: center; gap: 6px; cursor: pointer;">
                                        <input type="checkbox" id="ttsMute"> Wycisz lektora
                                    </label>
                                    <button class="g-btn g-btn-outline" style="padding: 4px 10px; font-size: 0.8rem;" id="testTtsBtn">🔊 Przetestuj głos</button>
                                </div>
                            </div>

                            <!-- Router Audio Player for Piper -->
                            <div id="piperAudioContainer" style="display: none; background: rgba(15, 23, 42, 0.7); padding: 10px; border-radius: 6px; border: 1px solid var(--border-card);">
                                <div style="font-size: 0.82rem; color: #38bdf8; margin-bottom: 6px; display: flex; align-items: center; justify-content: space-between;">
                                    <span>🎧 Odtwarzacz audio z routera GADNET (WAV 22kHz, 16-bit PCM):</span>
                                    <span id="audioSizeLabel" style="color: var(--text-secondary); font-size: 0.78rem;"></span>
                                </div>
                                <audio id="piperAudioPlayer" controls style="width: 100%; height: 36px;"></audio>
                            </div>

                            <!-- Fallback Browser Voice Selector -->
                            <div id="browserVoiceRow" style="display: none; align-items: center; gap: 8px; font-size: 0.85rem; color: var(--text-secondary);">
                                <span>Glos przegladarki (Fallback):</span>
                                <select id="voiceSelect" class="tts-select">
                                    <option value="">Ladowanie glosow...</option>
                                </select>
                            </div>
                        </div>
                    </div>
                </div>

                <!-- Router Database State -->
                <div class="g-card">
                    <div class="g-card-header">
                        <div class="g-card-title">
                            <span>📡</span> Baza Urzadzen i Uzytkownikow Routera (admin.gadnet)
                        </div>
                    </div>
                    <div class="g-card-body" style="padding: 0;">
                        <table class="g-table" id="devicesTable">
                            <thead>
                                <tr>
                                    <th>Urzadzenie</th>
                                    <th>Adres MAC</th>
                                    <th>Adres IP</th>
                                    <th>Strefa</th>
                                    <th>Wlasciciel</th>
                                </tr>
                            </thead>
                            <tbody></tbody>
                        </table>
                    </div>
                </div>
            </div>

            <!-- Right Column: Deep Inspection Pipeline -->
            <div>
                <div class="g-card">
                    <div class="g-card-header">
                        <div class="g-card-title">
                            <span>⚙️</span> Analiza Przekazania i Parsowania (Pipeline)
                        </div>
                        <span id="execBadge" class="gadnet-badge">Gotowy</span>
                    </div>
                    <div class="g-card-body">
                        <div class="pipe-stage">
                            <div class="pipe-label">1. Zabezpieczony Prompt Wejsciowy (Sanityzacja)</div>
                            <div id="sanitizedText" style="color: #ffffff; font-weight: 600;">Oczekiwanie na polecenie...</div>
                        </div>

                        <div class="pipe-stage">
                            <div class="pipe-label">2. Wynik Parsowania Modelu Qwen (Struktura JSON)</div>
                            <pre class="g-code" id="jsonResult">// Sparsowany format JSON z gramatyki GBNF pojawi sie tutaj</pre>
                        </div>

                        <div class="pipe-stage">
                            <div class="pipe-label">3. Mapowanie Encji w Bazie Routera (Entity Resolution)</div>
                            <pre class="g-code" id="entityResult">// Translacja nazw potocznych na MAC / User / Zone</pre>
                        </div>

                        <div class="pipe-stage">
                            <div class="pipe-label">4. Realizacja w Systemie Routera (API & Firewall Dispatcher)</div>
                            <pre class="g-code" id="dispatcherResult">// Endpoint API gadnet, reguly nftables, wpis w audycie</pre>
                        </div>

                        <div class="pipe-stage">
                            <div class="pipe-label">5. Informacja Zwrotna dla Administratora</div>
                            <div id="responseBox" style="background: rgba(56, 189, 248, 0.1); border: 1px solid rgba(56, 189, 248, 0.25); border-radius: 8px; padding: 12px; color: var(--primary-accent); font-weight: 500;">
                                Brak aktywnej operacji.
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    </main>

    <!-- Voice Recording Dialog Overlay -->
    <div class="voice-modal-overlay" id="voiceModalOverlay">
        <div class="voice-dialog">
            <div class="pulse-mic-icon">🎙️</div>
            <h2 style="font-size: 1.4rem; color: #ffffff; margin-bottom: 6px;" id="voiceModalTitle">Nasluchiwanie glosu...</h2>
            <p style="color: var(--text-secondary); font-size: 0.92rem; margin-bottom: 12px;" id="voiceModalSubtitle">
                Mow teraz do mikrofonu. Kliknij ponizej, gdy skonczysz mowic.
            </p>

            <div class="realtime-text-box" id="liveTranscriptionBox">
                <span style="color: #64748b;">Mow teraz... (np. Zablokuj YouTube mlodemu)</span>
            </div>

            <div style="display: flex; justify-content: center; gap: 12px; margin-top: 20px;">
                <button class="g-btn" style="background: #22c55e;" id="stopAndSubmitBtn">⏹️ Zakoncz i wyslij</button>
                <button class="g-btn g-btn-outline" id="cancelVoiceBtn">Anuluj</button>
            </div>
        </div>
    </div>

    <script>
        // Phonetic Polish/English Normalizer for TTS
        // Strips technical debug parentheticals, converts mixed tech acronyms / brand names
        // and guarantees proper Polish diacritics for clean, natural speech synthesis
        function phoneticPolishNormalize(text) {
            if (!text) return "";

            // 1. Strip parenthetical technical details (e.g. "(przeniesiono do strefy isolation i nalozono regule DROP)")
            let clean = text.replace(/\([^)]*\)/g, '').trim();

            // 2. Map English brand names and technical terms to phonetic Polish
            // Prevents Polish TTS from spelling out letters (e.g. "Igrek-o-u-t-u-b-e" or "Iks-be-o-iks")
            clean = clean
                // Polish declension of YouTube
                .replace(/\bna\s+youtube\b/gi, 'na Jutubie')
                .replace(/\bserwis\s+youtube\b/gi, 'serwis Jutub')
                .replace(/\byoutube(?:'a|a)?\b/gi, 'Jutuba')
                .replace(/\byoutube\b/gi, 'Jutuba')
                .replace(/\bjutjub\b/gi, 'Jutuba')
                // Polish declension of Xbox
                .replace(/\bkonsol[aę]\s+(?:xbox|iks\s*boks)\b/gi, 'konsolę')
                .replace(/\b(?:konsola\s+)?xbox(?:'a|a)?\b/gi, 'Iksboksa')
                .replace(/\bxbox\b/gi, 'Iksboks')
                // Other services & acronyms
                .replace(/\btiktok(?:'a|a)?\b/gi, 'Tiktoka')
                .replace(/\bfacebook(?:'a|a)?\b/gi, 'Fejsbuka')
                .replace(/\bnetflix(?:'a|a)?\b/gi, 'Netfliksa')
                .replace(/\bspotify\b/gi, 'Spotifaj')
                .replace(/\bplaystation\b/gi, 'Plejstejszyn')
                .replace(/\biot\b/gi, 'urządzeń inteligentnych')
                .replace(/\bisolation\b/gi, 'kwarantanny')
                .replace(/\bdrop\b/gi, 'odrzucono')
                .replace(/\bvlan\b/gi, 'wilan')
                .replace(/\bmac\b/gi, 'adres sprzętowy')
                .replace(/\bip\b/gi, 'aj-pi')
                .replace(/\bdns\b/gi, 'de-en-es');

            // 3. Spoken time durations
            clean = clean
                .replace(/\b120 minut\b/gi, 'dwie godziny')
                .replace(/\b60 minut\b/gi, 'godzinę')
                .replace(/\b30 minut\b/gi, 'pół godziny');

            // 4. Ensure proper Polish diacritics for natural TTS pronunciation
            clean = clean
                .replace(/\burzadzenie\b/gi, 'urządzenie')
                .replace(/\burzadzenia\b/gi, 'urządzenia')
                .replace(/\buzytkownik\b/gi, 'użytkownik')
                .replace(/\buzytkownika\b/gi, 'użytkownika')
                .replace(/\buzytkownicy\b/gi, 'użytkownicy')
                .replace(/\bkategorie\b/gi, 'kategorię')
                .replace(/\bdostep\b/gi, 'dostęp')
                .replace(/\bpol godziny\b/gi, 'pół godziny')
                .replace(/\bgodzine\b/gi, 'godzinę')
                .replace(/\bnalozono\b/gi, 'nałożono')
                .replace(/\bregule\b/gi, 'regułę')
                .replace(/\bpelne\b/gi, 'pełne')
                .replace(/\bpelny\b/gi, 'pełny')
                .replace(/\bwlaczono\b/gi, 'włączono')
                .replace(/\bprzywrocono\b/gi, 'przywrócono')
                .replace(/\bzostalo\b/gi, 'zostało')
                .replace(/\bdzialaja\b/gi, 'działają')
                .replace(/\balertow\b/gi, 'alertów')
                .replace(/\bswieza\b/gi, 'świeża')
                .replace(/\bnieudalo\b/gi, 'nie udało')
                .replace(/\bsprobuj\b/gi, 'spróbuj')
                .replace(/\bpolaczenia\b/gi, 'połączenia')
                .replace(/\bblad\b/gi, 'błąd')
                .replace(/\bbezpieczenstwa\b/gi, 'bezpieczeństwa');

            return clean;
        }

        // Voice Selector loader
        function loadTtsVoices() {
            if (!('speechSynthesis' in window)) return;
            const voices = window.speechSynthesis.getVoices();
            const select = document.getElementById('voiceSelect');
            select.innerHTML = '';

            const polishVoices = voices.filter(v => v.lang.startsWith('pl'));
            const otherVoices = voices.filter(v => !v.lang.startsWith('pl'));

            if (polishVoices.length === 0) {
                const opt = document.createElement('option');
                opt.value = "";
                opt.textContent = "Domyslny glos systemowy";
                select.appendChild(opt);
            } else {
                polishVoices.forEach(v => {
                    const opt = document.createElement('option');
                    opt.value = v.name;
                    opt.textContent = `${v.name} (${v.lang})`;
                    select.appendChild(opt);
                });
            }

            // Fallback general voices
            otherVoices.slice(0, 3).forEach(v => {
                const opt = document.createElement('option');
                opt.value = v.name;
                opt.textContent = `${v.name} (${v.lang})`;
                select.appendChild(opt);
            });
        }

        if ('speechSynthesis' in window) {
            window.speechSynthesis.onvoiceschanged = loadTtsVoices;
            loadTtsVoices();
        }

        function speakNormalized(text) {
            if (!('speechSynthesis' in window)) return;
            if (document.getElementById('ttsMute').checked) return;

            window.speechSynthesis.cancel();
            const normalized = phoneticPolishNormalize(text);
            const utter = new SpeechSynthesisUtterance(normalized);
            utter.lang = 'pl-PL';
            utter.rate = 1.05;

            const selectedName = document.getElementById('voiceSelect').value;
            if (selectedName) {
                const voice = window.speechSynthesis.getVoices().find(v => v.name === selectedName);
                if (voice) utter.voice = voice;
            }
            window.speechSynthesis.speak(utter);
        }

        function playResponseAudio(audioBase64, textFallback) {
            if (document.getElementById('ttsMute').checked) return;

            const usePiper = document.getElementById('usePiperTts').checked;
            const player = document.getElementById('piperAudioPlayer');
            const container = document.getElementById('piperAudioContainer');

            if (usePiper && audioBase64) {
                const audioUrl = "data:audio/wav;base64," + audioBase64;
                player.src = audioUrl;
                container.style.display = "block";
                const sizeKb = Math.round(audioBase64.length * 0.75 / 1024);
                document.getElementById('audioSizeLabel').textContent = `${sizeKb} KB (WAV)`;
                player.play().catch(e => {
                    console.warn("Audio autoplay blocked by browser policy:", e);
                });
            } else if (textFallback) {
                speakNormalized(textFallback);
            }
        }

        document.getElementById('testTtsBtn').addEventListener('click', async () => {
            const piperVoice = document.getElementById('piperVoiceSelect') ? document.getElementById('piperVoiceSelect').value : 'gosia';
            const sampleText = (piperVoice === 'gosia')
                ? "Zablokowałam Jutuba oraz Iksboksa Tomka na godzinę."
                : "Zablokowałem Jutuba oraz Iksboksa Tomka na godzinę.";
            const usePiper = document.getElementById('usePiperTts').checked;
            if (usePiper) {
                try {
                    const res = await fetch('/api/tts', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ text: sampleText, voice_id: piperVoice })
                    });
                    const blob = await res.blob();
                    const audioUrl = URL.createObjectURL(blob);
                    const player = document.getElementById('piperAudioPlayer');
                    player.src = audioUrl;
                    document.getElementById('piperAudioContainer').style.display = 'block';
                    document.getElementById('audioSizeLabel').textContent = `${Math.round(blob.size / 1024)} KB (WAV) | Głos: ${piperVoice}`;
                    player.play();
                } catch (e) {
                    console.error("Piper TTS error:", e);
                    speakNormalized(sampleText);
                }
            } else {
                speakNormalized(sampleText);
            }
        });

        document.getElementById('usePiperTts').addEventListener('change', (e) => {
            const browserRow = document.getElementById('browserVoiceRow');
            if (e.target.checked) {
                browserRow.style.display = 'none';
            } else {
                browserRow.style.display = 'flex';
            }
        });

        // Load Router State from DB
        async function loadRouterState() {
            try {
                const res = await fetch('/api/router-state');
                const data = await res.json();
                
                const dBody = document.querySelector('#devicesTable tbody');
                dBody.innerHTML = data.devices.map(d => `
                    <tr>
                        <td><strong>${d.name}</strong></td>
                        <td><code>${d.mac}</code></td>
                        <td>${d.ip}</td>
                        <td><span class="gadnet-badge">${d.zone}</span></td>
                        <td>${d.owner}</td>
                    </tr>
                `).join('');
            } catch (e) {
                console.error("Failed to load router state", e);
            }
        }

        // Execution logic
        async function sendCommand() {
            const prompt = document.getElementById('promptInput').value.trim();
            if (!prompt) return;

            const hasAuth = document.getElementById('authCheck').checked;

            document.getElementById('execBadge').textContent = "Przetwarzanie...";
            document.getElementById('sanitizedText').textContent = "Sanityzacja i weryfikacja...";
            document.getElementById('jsonResult').textContent = "Wywolywanie modelu Qwen...";
            document.getElementById('entityResult').textContent = "Wyszukiwanie powiazan...";
            document.getElementById('dispatcherResult').textContent = "Przygotowywanie akcji routera...";
            document.getElementById('responseBox').textContent = "Wykonywanie...";

            const piperVoice = document.getElementById('piperVoiceSelect') ? document.getElementById('piperVoiceSelect').value : 'gosia';

            try {
                const res = await fetch('/api/parse', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ prompt: prompt, has_windows_hello: hasAuth, voice_id: piperVoice })
                });
                const data = await res.json();

                if (!data.success) {
                    document.getElementById('execBadge').textContent = "Odrzucono";
                    document.getElementById('execBadge').className = "gadnet-badge";
                    document.getElementById('execBadge').style.borderColor = "#ef4444";
                    document.getElementById('execBadge').style.color = "#ef4444";

                    document.getElementById('sanitizedText').textContent = data.sanitized_prompt || prompt;
                    document.getElementById('jsonResult').textContent = "// Blad: " + (data.error || "Niepowodzenie");
                    document.getElementById('entityResult').textContent = "// Brak translacji";
                    document.getElementById('dispatcherResult').textContent = "// Brak wykonania na routerze";
                    document.getElementById('responseBox').innerHTML = `<span style="color: #ef4444;">⚠️ ${data.error}</span>`;
                    speakNormalized(data.error);
                    return;
                }

                document.getElementById('engineStatusBadge').textContent = "Model: " + data.engine_mode;
                document.getElementById('execBadge').textContent = "Wykonano pomyslnie";
                document.getElementById('execBadge').className = "gadnet-badge badge-green";

                document.getElementById('sanitizedText').textContent = `"${data.sanitized_prompt}" (Dlugosc: ${data.sanitized_prompt.length} znakow)`;
                document.getElementById('jsonResult').textContent = JSON.stringify(data.parsed_json, null, 2);
                document.getElementById('entityResult').textContent = JSON.stringify(data.entity_resolution, null, 2);
                document.getElementById('dispatcherResult').textContent = JSON.stringify(data.router_execution, null, 2);
                document.getElementById('responseBox').innerHTML = `✅ <strong>${data.response_message}</strong>`;

                playResponseAudio(data.audio_base64, data.tts_speech_text || data.response_message);
            } catch (err) {
                document.getElementById('responseBox').innerHTML = `<span style="color: #ef4444;">Blad polaczenia z API: ${err.message}</span>`;
            }
        }

        function executeChip(commandText) {
            document.getElementById('promptInput').value = commandText;
            sendCommand();
        }

        document.getElementById('sendBtn').addEventListener('click', sendCommand);
        document.getElementById('promptInput').addEventListener('keydown', e => {
            if (e.key === 'Enter') sendCommand();
        });
        document.getElementById('clearBtn').addEventListener('click', () => {
            document.getElementById('promptInput').value = '';
            document.getElementById('promptInput').focus();
        });

        // Speech Recognition with Explicit Push-to-Talk Modal (Fixes Brave and premature closing)
        const startBtn = document.getElementById('startVoiceBtn');
        const modal = document.getElementById('voiceModalOverlay');
        const liveBox = document.getElementById('liveTranscriptionBox');
        const stopBtn = document.getElementById('stopAndSubmitBtn');
        const cancelBtn = document.getElementById('cancelVoiceBtn');

        const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
        let recognition = null;
        let isRecording = false;
        let currentSpokenText = '';

        if (SpeechRecognition) {
            recognition = new SpeechRecognition();
            recognition.lang = 'pl-PL';
            recognition.continuous = true; // Stay alive while user speaks
            recognition.interimResults = true;

            recognition.onstart = () => {
                isRecording = true;
                currentSpokenText = '';
                document.getElementById('promptInput').value = ''; // Clean old command
                liveBox.innerHTML = '<span style="color: #64748b;">Mow teraz... (slychac mikrofon)</span>';
            };

            recognition.onresult = (event) => {
                let interim = '';
                let final = '';
                for (let i = event.resultIndex; i < event.results.length; ++i) {
                    if (event.results[i].isFinal) {
                        final += event.results[i][0].transcript;
                    } else {
                        interim += event.results[i][0].transcript;
                    }
                }
                const full = (final + ' ' + interim).trim();
                if (full) {
                    currentSpokenText = full;
                    liveBox.innerHTML = `<strong>${full}</strong>`;
                    document.getElementById('promptInput').value = full;
                }
            };

            recognition.onerror = (e) => {
                console.warn("Speech recognition error:", e.error);
                if (e.error === 'not-allowed' || e.error === 'service-not-allowed') {
                    liveBox.innerHTML = `<span style="color: #ef4444;">Mikrofon zablokowany przez przegladarke (np. w Brave wylaczone uslugi mowy Google). Uzyj kafelkow testowych lub wpisz tekst.</span>`;
                }
            };

            recognition.onend = () => {
                isRecording = false;
            };
        }

        startBtn.addEventListener('click', () => {
            // Reset state
            document.getElementById('promptInput').value = '';
            currentSpokenText = '';
            liveBox.innerHTML = '<span style="color: #64748b;">Mow teraz do mikrofonu...</span>';
            modal.classList.add('active');

            if (recognition) {
                try {
                    recognition.start();
                } catch (e) {
                    console.log("Recognition start info:", e);
                }
            } else {
                liveBox.innerHTML = '<span style="color: #ef4444;">Przegladarka nie udostepnia Web Speech API. Wpisz polecenie recznie lub kliknij gotowy kafelek.</span>';
            }
        });

        stopBtn.addEventListener('click', () => {
            modal.classList.remove('active');
            if (recognition && isRecording) {
                try { recognition.stop(); } catch (e) {}
            }
            if (currentSpokenText.trim()) {
                document.getElementById('promptInput').value = currentSpokenText.trim();
                sendCommand();
            }
        });

        cancelBtn.addEventListener('click', () => {
            modal.classList.remove('active');
            if (recognition && isRecording) {
                try { recognition.abort(); } catch (e) {}
            }
            currentSpokenText = '';
            document.getElementById('promptInput').value = '';
        });

        loadRouterState();
    </script>
</body>
</html>
"""


def run_server() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", PORT), PreviewHandler)
    print(
        f"=== GADNET Voice Assistant Preview Server running on http://127.0.0.1:{PORT} ==="
    )
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server()
