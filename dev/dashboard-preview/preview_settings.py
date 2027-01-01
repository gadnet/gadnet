from __future__ import annotations

import copy
from datetime import UTC, datetime, timedelta
from typing import Any

_DEVICES = [
    ("aa:bb:cc:10:20:30", "Drukarka w salonie", "iot"),
    ("aa:bb:cc:dd:ee:08", "Telewizor", "iot"),
    ("aa:bb:cc:dd:ee:20", "Kamera na podwórku", "iot"),
    ("aa:bb:cc:dd:ee:21", "NAS", "trusted"),
    ("aa:bb:cc:dd:ee:22", "Telefon Oli", "trusted"),
]
_ROLES = {
    "/printing/devices": ("printer_target", "printer_consumer"),
    "/smart-home/devices": ("cast_receiver", "cast_discoverer"),
    "/cameras/devices": ("camera_target", "camera_recorder"),
}


class SettingsPreview:

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.values: dict[str, Any] = {
            "UI_LANGUAGE": "pl",
            "VOICE_ASSISTANT_ENABLED": False,
        }
        self.printing = "disabled"
        self.cameras = "disabled"
        self.casting = True
        self.roles: dict[str, dict[str, dict[str, bool]]] = {
            path: {mac: dict.fromkeys(keys, False) for mac, _, _ in _DEVICES}
            for path, keys in _ROLES.items()
        }
        self.roles["/smart-home/devices"]["aa:bb:cc:dd:ee:08"]["cast_receiver"] = True
        self.wan: dict[str, Any] = {"mode": "dhcp", "vlan_id": None, "pppoe_mtu": 1492}
        self.wan_switch: dict[str, Any] | None = None
        self.remote: dict[str, Any] = {
            "enabled": False,
            "endpoint": "",
            "listen_port": 51821,
            "address": "10.77.0.1/24",
            "mtu": 1380,
        }
        self.peers: list[dict[str, Any]] = []
        self.pending: dict[str, Any] | None = None
        self.power: dict[str, Any] = {"phase": "idle", "ready_to_power_off": False}

    def _sheet_devices(self, path: str) -> dict[str, Any]:
        return {
            "devices": [
                {
                    "device_mac": mac,
                    "device_name": name,
                    "zone_id": zone,
                    "is_active": True,
                    **self.roles[path][mac],
                }
                for mac, name, zone in _DEVICES
            ]
        }

    def _remote_server(self) -> dict[str, Any]:
        return {
            "plan": {"settings": self.remote, "peers": self.peers},
            "pending": self.pending,
            "handshakes": {},
        }

    def get(self, path: str) -> Any:
        if path in _ROLES:
            return self._sheet_devices(path)
        if path.startswith("/settings/") and path.split("/")[2] in {
            "interface",
            "voice_assistant",
        }:
            return {
                "fields": [
                    {"key": key, "current_value": value}
                    for key, value in self.values.items()
                ]
            }
        now = datetime.now(UTC)
        answers: dict[str, Any] = {
            "/printing/status": {"mode": self.printing},
            "/cameras/status": {"mode": self.cameras},
            "/smart-home/status": {"master_enabled": self.casting},
            "/ports": {
                "wan": "eth0",
                "ports": [{"name": "eth0", "role": "wan"}],
                "wan_config": self.wan,
                "pppoe_available": True,
                "wan_switch": self.wan_switch,
                "failover": {"settings": {"enabled": False}},
            },
            "/remote-network": {
                "server_available": True,
                "server": self._remote_server(),
                "ddns": {"config": {"hostname": "dom.duckdns.org"}},
                "devices": [
                    {"device_mac": mac, "label": name} for mac, name, _ in _DEVICES
                ],
            },
            "/push-protection/subscriptions": [
                {
                    "sub_id": "sample",
                    "user_agent": "Mozilla/5.0 (Linux; Android 15) Chrome/140",
                    "last_delivery_at": (now - timedelta(hours=3)).isoformat(),
                }
            ],
            "/credentials": {
                "credentials": [
                    {
                        "credential_id": "sample-1",
                        "device_name": "Telefon administratora",
                        "last_used": (now - timedelta(hours=1)).isoformat(),
                    }
                ]
            },
            "/webauthn/enrol-devices": {
                "devices": [
                    {"mac": _DEVICES[3][0], "name": "Laptop", "eligible": True},
                    {
                        "mac": _DEVICES[4][0],
                        "name": "Telefon Oli",
                        "eligible": False,
                        "reason": "not_admin_zone",
                    },
                ],
                "ttl_seconds": 600,
            },
            "/admin/escrow/status": {"escrowed": False},
            "/verify-admin-access": {"username": "admin"},
            "/system/control/status": self.power,
        }
        return copy.deepcopy(answers.get(path))

    def change(self, method: str, path: str, body: dict[str, Any]) -> Any:
        ok = {"success": True, "message": ""}
        for base in _ROLES:
            if method == "PUT" and path.startswith(f"{base}/"):
                self.roles[base][path.split("/")[3]].update(body)
                return ok
        if method == "PUT" and path in {
            "/settings/interface",
            "/settings/voice_assistant",
        }:
            self.values.update(body["values"])
            return ok
        if path.startswith("/remote-network/changes/"):
            if path.endswith("/undo"):
                self.peers = self.peers[:-1]
            self.pending = None
            return {"success": True, "server": self._remote_server()}
        if method == "DELETE" and path.startswith("/remote-network/peers/"):
            self.peers = [
                p for p in self.peers if p["id"] != path.rsplit("/", maxsplit=1)[-1]
            ]
            return ok
        handler = {
            ("POST", "/printing/mode"): lambda: setattr(self, "printing", body["mode"]),
            ("POST", "/cameras/mode"): lambda: setattr(self, "cameras", body["mode"]),
            ("POST", "/smart-home/reflector/toggle"): lambda: setattr(
                self, "casting", body["enabled"]
            ),
            ("POST", "/system/control"): lambda: setattr(
                self, "power", {"phase": "powering_off", "ready_to_power_off": True}
            ),
            ("POST", "/system/control/restart-app"): lambda: None,
            ("POST", "/maintenance/backup/run"): lambda: None,
            ("POST", "/updates/check"): lambda: None,
            ("PUT", "/wifi/config"): lambda: None,
        }.get((method, path))
        if handler:
            handler()
            return ok
        return self._change_with_answer(method, path, body)

    def _change_with_answer(self, method: str, path: str, body: dict[str, Any]) -> Any:
        if (method, path) == ("PUT", "/ports/wan/config"):
            self.wan.update({k: v for k, v in body.items() if k != "pppoe_password"})
            self.wan_switch = {"waiting": True, "confirmed": False, "finished": False}
            return {"applied": False, "wan_switch": self.wan_switch}
        if (method, path) == ("POST", "/ports/wan-switch/confirm"):
            self.wan_switch = {"finished": True, "result": "ok"}
            return {"wan_switch": self.wan_switch}
        if (method, path) == ("PUT", "/remote-network/server"):
            self.pending = {"nonce": "0" * 32} if body.get("enabled") else None
            self.remote.update(body)
            return {"success": True, "server": self._remote_server()}
        if (method, path) == ("POST", "/admin/generate-recovery-seed"):
            words = "las most dom rzeka okno lampa krzak morze zegar kot pole wiatr"
            return {"data": {"seed_words": words.split()}}
        if (method, path) == ("POST", "/webauthn/device-enrol-link"):
            expires = datetime.now(UTC) + timedelta(minutes=10)
            return {
                "enrol_guided_url": "http://gadnet.lan/enrol?code=SAMPLE",
                "expires_at": expires.isoformat(),
                "device_name": "Laptop",
            }
        return None
