from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
import uuid
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
PREVIEW_DIR = ROOT / "dev/dashboard-preview"
ROUTER_API = PREVIEW_DIR.parents[1] / "router" / "api"
HUB_TEMPLATE = ROUTER_API / "templates" / "admin_dashboard_hub.html"
HUB_STATIC = ROUTER_API / "static"
if str(PREVIEW_DIR) not in sys.path:
    sys.path.insert(0, str(PREVIEW_DIR))

from preview_server import PreviewHandler, create_templates  # noqa: E402
from preview_state import LocalPreviewStore, sanitize_domain  # noqa: E402


class _SilentPreviewHandler(PreviewHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


@pytest.fixture
def preview_server():
    class Handler(_SilentPreviewHandler):
        templates = create_templates("pl")
        voice_enabled = False
        store = LocalPreviewStore()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        yield f"http://127.0.0.1:{port}", Handler.store
    finally:
        server.shutdown()
        server.server_close()


def _http(
    base_url: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
) -> tuple[int, str, bytes]:
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(
        f"{base_url}{path}", data=data, method=method, headers=headers
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("Content-Type", ""), exc.read()


def _json_req(
    base_url: str,
    method: str,
    path: str,
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    status, _, raw = _http(base_url, method, path, body)
    return status, json.loads(raw.decode("utf-8"))


def test_sanitize_domain_strips_urls_and_rejects_invalid() -> None:
    assert sanitize_domain("https://www.tiktok.com/@user/video") == "tiktok.com"
    assert sanitize_domain("YouTube.com:443") == "youtube.com"
    with pytest.raises(ValueError):
        sanitize_domain("")
    with pytest.raises(ValueError):
        sanitize_domain("notadomain")


def test_hub_default_and_backwards_compatible_views(preview_server) -> None:
    base_url, _ = preview_server

    status, ctype, raw = _http(base_url, "GET", "/admin")
    html = raw.decode("utf-8")
    assert status == 200
    assert "text/html" in ctype
    assert "GADNET · Centrum Domu" in html
    assert "hub-zone-board" in html

    for view in ("alternative", "local", "router-layout"):
        st, _, body = _http(base_url, "GET", f"/admin?view={view}")
        assert st == 200
        assert len(body) > 500

    for asset in (
        "css/dashboard-hub.css",
        "js/dashboard-hub-charts.js",
        "js/dashboard-hub-wizards.js",
        "js/dashboard-hub-mascot.js",
        "js/dashboard-hub.js",
    ):
        st, _, body = _http(base_url, "GET", f"/static/{asset}")
        assert st == 200
        assert len(body) > 100

    en_tpl = create_templates("en").get_template("admin_dashboard_hub.html").render()
    assert "GADNET · Home Hub" in en_tpl


def _device_row(base_url: str, mac: str) -> dict[str, Any]:
    st, doc = _json_req(base_url, "GET", "/admin/api/devices?limit=1000")
    assert st == 200
    return next(d for d in doc["devices"] if d["mac_address"] == mac)


def test_device_authorize_block_move_owner_and_rename(preview_server) -> None:
    base_url, _ = preview_server
    mac = "AA:BB:CC:DD:EE:19"

    st, _ = _json_req(
        base_url,
        "POST",
        "/admin/api/devices/authorize",
        {"name": "iPad Zosi", "zone": "trusted"},
    )
    assert st == 422
    st, created = _json_req(
        base_url,
        "POST",
        "/admin/api/devices/authorize",
        {"mac_address": mac, "zone": "trusted", "owner_username": "kzielinska"},
    )
    assert st == 201
    assert _device_row(base_url, mac)["zone"] == "trusted"

    st, _ = _json_req(
        base_url, "POST", f"/admin/api/devices/{mac}/assign-zone", {"zone": "iot"}
    )
    assert st == 422
    st, _ = _json_req(
        base_url,
        "POST",
        f"/admin/api/devices/{mac}/assign-zone",
        {"device_mac": mac, "device_name": "iPad", "zone_id": "iot"},
    )
    assert st == 200
    assert _device_row(base_url, mac)["zone"] == "iot"

    st, _ = _json_req(
        base_url, "PUT", f"/admin/api/devices/{mac}/name", {"name": "Tablet Salon"}
    )
    assert st == 422
    st, _ = _json_req(
        base_url, "PUT", f"/admin/api/devices/{mac}/name?name=Tablet%20Salon"
    )
    assert st == 200
    assert _device_row(base_url, mac)["name"] == "Tablet Salon"

    st, _ = _json_req(
        base_url, "PUT", f"/admin/api/devices/{mac}/owner", {"owner": "jkowalski"}
    )
    assert st == 422
    st, _ = _json_req(
        base_url, "PUT", f"/admin/api/devices/{mac}/owner", {"username": "jkowalski"}
    )
    assert st == 200
    assert _device_row(base_url, mac)["owner"] == "jkowalski"

    st, _ = _json_req(
        base_url,
        "POST",
        "/admin/api/devices/block",
        {"mac_address": mac, "blocked": True},
    )
    assert st == 422
    st, _ = _json_req(
        base_url,
        "POST",
        "/admin/api/devices/block",
        {"mac_address": mac, "reason": "policy", "duration": "30m"},
    )
    assert st == 422
    st, _ = _json_req(
        base_url,
        "POST",
        "/admin/api/devices/block",
        {"mac_address": mac, "reason": "policy", "duration": "1h"},
    )
    assert st == 200
    row = _device_row(base_url, mac)
    assert row["zone"] == "isolation"
    assert "blocked" not in row and "online" not in row and "is_online" in row

    st, _ = _json_req(
        base_url,
        "POST",
        f"/admin/api/devices/{mac}/assign-zone",
        {"device_mac": mac, "device_name": "Tablet Salon", "zone_id": "iot"},
    )
    assert st == 200
    assert _device_row(base_url, mac)["zone"] == "iot"
    _json_req(base_url, "POST", "/admin/api/preview/reset", {})


def test_quarantine_guardian_users_rules_and_reset(preview_server) -> None:
    base_url, _ = preview_server

    st, pending = _json_req(
        base_url, "GET", "/admin/api/guardian/requests?status=pending"
    )
    assert st == 200
    assert len(pending["requests"]) >= 2

    st, g1 = _json_req(
        base_url,
        "POST",
        "/admin/api/guardian/requests/req-001/approve",
        {"minutes": 60},
    )
    assert st == 200
    assert g1["request"]["status"] == "approved"
    st, g2 = _json_req(
        base_url, "POST", "/admin/api/guardian/requests/req-002/deny", {}
    )
    assert st == 200
    assert g2["request"]["status"] == "denied"
    st, pending_after = _json_req(
        base_url, "GET", "/admin/api/guardian/requests?status=pending"
    )
    assert pending_after["requests"] == []

    st, _ = _json_req(
        base_url,
        "POST",
        "/admin/api/users",
        {"display_name": "Zosia", "preset": "child"},
    )
    assert st == 422
    st, user_res = _json_req(
        base_url,
        "POST",
        "/admin/api/users",
        {
            "username": "zosia-kowalska",
            "display_name": "Zosia Kowalska",
            "roles": ["user"],
            "policy_roles": ["child"],
        },
    )
    assert st == 201
    assert user_res["user"]["policy_roles"] == ["child"]

    st, rule_res = _json_req(
        base_url,
        "PUT",
        "/admin/api/internet-access/rules",
        {
            "scope": "user",
            "target": "zosia-kowalska",
            "mode": "block_all",
            "enabled": True,
        },
    )
    assert st == 200
    st, _ = _json_req(
        base_url,
        "DELETE",
        f"/admin/api/internet-access/rules/{rule_res['rule']['rule_id']}",
    )
    assert st == 200

    st, dom_res = _json_req(
        base_url,
        "POST",
        "/admin/api/dns-filter/domains",
        {"domain": "https://www.tiktok.com/explore", "list_type": "blacklist"},
    )
    assert st == 201
    assert dom_res["domain"]["domain"] == "tiktok.com"
    st, _ = _json_req(
        base_url,
        "DELETE",
        f"/admin/api/dns-filter/domains/{dom_res['domain']['domain_id']}",
    )
    assert st == 200

    for path in (
        "/admin/api/notifications",
        "/admin/api/wifi/networks/wifi-guest/share",
    ):
        st, _ = _json_req(base_url, "GET", path)
        assert st == 404, path
    st, _ = _json_req(base_url, "POST", "/admin/api/notifications/read", {"all": True})
    assert st == 422

    st, _ = _json_req(base_url, "POST", "/admin/api/preview/reset", {})
    assert st == 200
    st, reset_pending = _json_req(
        base_url, "GET", "/admin/api/guardian/requests?status=pending"
    )
    assert len(reset_pending["requests"]) >= 2


def test_hub_layout_and_el_regression_guards() -> None:
    html = (HUB_TEMPLATE).read_text(encoding="utf-8")
    assert "hub-brand-name" not in html

    css = (HUB_STATIC / "css" / "dashboard-hub.css").read_text(encoding="utf-8")
    assert "[hidden] { display: none !important; }" in css
    assert "--aura-accent-btn:" in css
    assert "--aura-accent-border:" in css
    assert "--aura-on-accent: var(--color-on-action);" in css
    assert ".hub-context-menu" in css
    assert ".hub-notif-meta" in css

    for js_name in ("dashboard-hub.js", "dashboard-hub-wizards.js"):
        src = (HUB_STATIC / "js" / js_name).read_text(encoding="utf-8")
        assert "child instanceof Node" in src

    hub_js = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")
    assert "hub-context-menu" in hub_js
    assert "hub-timeline-list" in hub_js
    assert "#d2473a" in hub_js
    assert "#4470d6" in hub_js
    assert "secondaryPoints" in hub_js

    assert "hub-hud-icon" in html
    assert "window.GADNET_TIMEZONE" in html
    assert "/static/js/core/format.js" in html
    assert "GadnetFormat" in hub_js
    assert "hub-timeline-head" in hub_js
    assert "hub-timeline-meta" not in hub_js
    assert "syncUrl" in hub_js
    assert "popstate" in hub_js
    assert "application/x-gadnet-mac" in hub_js
    assert "col.contains(e.relatedTarget)" in hub_js
    assert "hub-btn-danger-quiet" in hub_js
    assert "hub-zone-drop-hint" in hub_js
    assert ".hub-timeline-item" in css
    assert ".hub-btn-danger-quiet" in css
    assert ".hub-zone-drop-hint" in css
    assert ".hub-cat-scope-bar" in css
    assert ".hub-device-group" in css
    assert "hub-cat-scope" in html
    assert "gadnet-logo-192x192.webp" in html
    assert (
        'rel="icon" type="image/webp" href="/static/images/gadnet-logo.webp"'
        not in html
    )
    assert "hub-cond-toggles" in html
    assert "DEVICE_TYPE_GROUPS" in hub_js
    assert "hub-device-group" in hub_js
    assert "hub-cat-impact" in hub_js
    assert "renderWifiShareSheet" in hub_js
    assert "hub-wifi-mini-row" in hub_js
    assert "/static/js/qrcode.min.js" in html
    assert ".hub-wifi-qr-frame" in css
    assert "--aura-bg-wash: none;" in css
    light = _hub_theme_tokens("light")
    assert light["--aura-bg"] == "#ffffff"
    assert light["--aura-surface-soft"] == "#ffffff"
    assert light["--aura-danger-soft"] == "#ffffff"
    assert "--aura-track-bg:" in css
    assert "--aura-neon:" in css
    assert ".hub-kicker::before" in css
    assert "border-left: 2px" not in css
    assert "border-left: 3px" not in css

    charts_js = (HUB_STATIC / "js" / "dashboard-hub-charts.js").read_text(
        encoding="utf-8"
    )
    assert "'stroke-width': '5'" not in charts_js
    assert "'stroke-width': '5.5'" not in charts_js
    assert "hub-kpi-shield-details" in html
    assert ".hub-shield-top-row" in css
    assert "openNotificationDetail" in hub_js
    assert "edit-rule" in hub_js

    wizards_js = (HUB_STATIC / "js" / "dashboard-hub-wizards.js").read_text(
        encoding="utf-8"
    )
    assert "renderEditRuleWizard" in wizards_js
    assert "formatScheduleSummary" in wizards_js


def test_hub_timeline_and_profile_editing(preview_server: tuple[str, object]) -> None:
    base_url, _ = preview_server

    for kind, eid in (
        ("user", "kzielinska"),
        ("device", "AA:BB:CC:DD:EE:02"),
        ("zone", "trusted"),
    ):
        st, tl = _json_req(base_url, "GET", f"/admin/api/timeline/{kind}/{eid}?limit=6")
        assert st == 200
        assert isinstance(tl.get("entries"), list)
        assert len(tl["entries"]) >= 1
        assert "title" in tl["entries"][0]

    st, user_res = _json_req(
        base_url,
        "PATCH",
        "/admin/api/users/kzielinska",
        {"display_name": "Kasia Zielinska", "policy_roles": ["child"]},
    )
    assert st == 200
    assert user_res["user"]["display_name"] == "Kasia Zielinska"
    assert user_res["user"]["policy_roles"] == ["child"]

    st, zone_res = _json_req(
        base_url,
        "PUT",
        "/admin/api/zones/guest",
        {"zone_name": "Strefa Gości", "bandwidth_limit_mbps": 50},
    )
    assert st == 200
    assert zone_res["zone"]["zone_name"] == "Strefa Gości"
    assert zone_res["zone"]["bandwidth_limit_mbps"] == 50

    st, _ = _json_req(base_url, "POST", "/admin/api/preview/reset", {})
    assert st == 200


def test_connection_rule_create_flip_and_delete(
    preview_server: tuple[str, object],
) -> None:
    base_url, _ = preview_server
    st, rule = _json_req(
        base_url,
        "POST",
        "/admin/api/network-map/connection-rules",
        {
            "from_device": "aa:bb:cc:dd:ee:03",
            "to_device": "AA:BB:CC:DD:EE:07",
            "rule_type": "block_communication",
            "direction": "from_to",
            "ports": [554],
        },
    )
    assert st == 201
    assert rule["effective_action"] == "block"
    assert rule["from_device"] == "AA:BB:CC:DD:EE:03"
    assert rule["ports"] == [554]

    st, err = _json_req(
        base_url,
        "POST",
        "/admin/api/network-map/connection-rules",
        {
            "from_device": "AA:BB:CC:DD:EE:03",
            "to_device": "AA:BB:CC:DD:EE:03",
            "rule_type": "allow_communication",
        },
    )
    assert st == 400
    assert "different" in err["detail"]

    st, _ = _json_req(
        base_url, "DELETE", f"/admin/api/network-map/connection-rules/{rule['rule_id']}"
    )
    assert st == 200
    st, rules = _json_req(base_url, "GET", "/admin/api/network-map/connections")
    assert all(r["rule_id"] != rule["rule_id"] for r in rules)
    st, _ = _json_req(
        base_url, "DELETE", "/admin/api/network-map/connection-rules/missing"
    )
    assert st == 404


def test_start_mascot_assets_are_served(preview_server: tuple[str, object]) -> None:
    base_url, _ = preview_server
    status, _, raw = _http(base_url, "GET", "/admin?view=hub")
    assert status == 200
    assert 'data-mascot-base="/static/images/mascot"' in raw.decode("utf-8")
    module = (HUB_STATIC / "js" / "dashboard-hub-mascot.js").read_text("utf-8")
    parts = []
    for name, prefix in (("PARTS", ""), ("PERCH_PARTS", "perch-")):
        listed = module.split(f"const {name} = [")[1].split("]")[0]
        found = re.findall(r"'([a-z-]+)'", listed)
        assert "body" in found and "pupil-near" in found
        parts += [prefix + part for part in found]
    for part in parts:
        status, ctype, png = _http(
            base_url, "GET", f"/static/images/mascot/chameleon-{part}.png"
        )
        assert status == 200
        assert "image/png" in ctype
        assert png[:8] == b"\x89PNG\r\n\x1a\n"


def test_preview_assistant_plan_confirm_and_cancel() -> None:
    class Handler(_SilentPreviewHandler):
        templates = create_templates("pl")
        voice_enabled = True
        store = LocalPreviewStore()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    conv = "3f1b2c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"
    try:
        st, res = _json_req(
            base,
            "POST",
            "/admin/api/voice/assistant/plan",
            {"prompt": "jaki jest stan sieci", "conversation_id": conv},
        )
        assert st == 200 and res["success"] and "Internet" in res["message"]

        st, res = _json_req(
            base,
            "POST",
            "/admin/api/voice/assistant/plan",
            {"prompt": "zablokuj kamera parking", "conversation_id": conv},
        )
        assert st == 200 and res["requires_confirmation"] and res["steps"]
        token = res["confirmation_token"]

        st, _ = _json_req(
            base,
            "POST",
            "/admin/api/voice/assistant/confirm",
            {"confirmation_token": token, "conversation_id": str(uuid.uuid4())},
        )
        assert st == 404
        st, res = _json_req(
            base,
            "POST",
            "/admin/api/voice/assistant/confirm",
            {"confirmation_token": token, "conversation_id": conv},
        )
        assert st == 200 and res["success"]
        parking = [
            d
            for d in Handler.store.get_devices()["devices"]
            if d["name"] == "Kamera Parking"
        ]
        assert parking and parking[0]["blocked"] is True

        st, _ = _json_req(
            base,
            "POST",
            "/admin/api/voice/assistant/cancel",
            {"confirmation_token": token, "conversation_id": conv},
        )
        assert st == 404
        st, _ = _json_req(
            base,
            "POST",
            "/admin/api/voice/assistant/plan",
            {"prompt": "stan", "conversation_id": "not-a-uuid"},
        )
        assert st == 400
    finally:
        server.shutdown()
        server.server_close()


def test_preview_assistant_disabled_without_voice(
    preview_server: tuple[str, object],
) -> None:
    base_url, _ = preview_server
    st, res = _json_req(
        base_url,
        "POST",
        "/admin/api/voice/assistant/plan",
        {"prompt": "stan", "conversation_id": "3f1b2c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"},
    )
    assert st == 400
    assert "disabled" in res["detail"]


def test_scoped_category_assignments(preview_server: tuple[str, object]) -> None:
    base_url, _ = preview_server
    st, _ = _json_req(
        base_url,
        "POST",
        "/admin/api/dns-filter/list-assignments",
        {"list_id": "malware-block", "scope": "all", "action": "block"},
    )
    assert st in (400, 422)
    _, lists = _json_req(base_url, "GET", "/admin/api/dns-filter/lists")
    social_id = lists["lists"][0]["list_id"]

    st, _ = _json_req(
        base_url,
        "POST",
        "/admin/api/dns-filter/list-assignments",
        {
            "list_id": social_id,
            "scope": "zone",
            "action": "block",
            "zone_id": "guest",
            "target": "guest",
        },
    )
    assert st == 422
    st, _ = _json_req(
        base_url,
        "POST",
        "/admin/api/dns-filter/list-assignments",
        {"list_id": social_id, "scope": "global", "action": "block"},
    )
    assert st == 422

    st, zone_asgn = _json_req(
        base_url,
        "POST",
        "/admin/api/dns-filter/list-assignments",
        {
            "list_id": social_id,
            "scope": "zone",
            "action": "block",
            "zone_id": "guest",
            "enabled": True,
        },
    )
    assert st == 200
    assert zone_asgn["assignment"]["scope"] == "zone"
    assert zone_asgn["assignment"]["zone_id"] == "guest"

    st, user_asgn = _json_req(
        base_url,
        "POST",
        "/admin/api/dns-filter/list-assignments",
        {
            "list_id": social_id,
            "scope": "user",
            "action": "block",
            "username": "kzielinska",
            "enabled": True,
        },
    )
    assert st == 200
    assert user_asgn["assignment"]["scope"] == "user"
    assert user_asgn["assignment"]["zone_id"] is None

    st, asgns = _json_req(base_url, "GET", "/admin/api/dns-filter/list-assignments")
    assert st == 200
    social = [a for a in asgns["assignments"] if a["list_id"] == social_id]
    assert any(a["scope"] == "zone" and a.get("zone_id") == "guest" for a in social)
    assert any(a["scope"] == "user" for a in social)

    st, _ = _json_req(base_url, "POST", "/admin/api/preview/reset", {})
    assert st == 200


def test_shield_is_set_per_person(preview_server: tuple[str, object]) -> None:
    base_url, _ = preview_server
    path = "/admin/api/dns-filter/conditional"
    _, listed = _json_req(base_url, "GET", f"{path}/rules")
    rule_id = listed["rules"][0]["rule_id"]
    st, res = _json_req(
        base_url,
        "PUT",
        f"{path}/rules/{rule_id}",
        {"enabled": True, "usernames": ["anowak"], "device_ids": []},
    )
    assert st == 200
    assert res["rule"]["usernames"] == ["anowak"]
    st, res = _json_req(
        base_url,
        "POST",
        f"{path}/from-preset/banking_protection",
        {"usernames": ["jkowalski"], "device_ids": []},
    )
    assert st == 201
    assert res["rule"]["usernames"] == ["jkowalski"]
    _json_req(base_url, "POST", "/admin/api/preview/reset", {})

    js = (ROOT / "router/api/static/js/dashboard-hub.js").read_text(encoding="utf-8")
    assert ": { enabled: false });" in js
    assert "On for the whole home" not in js


def test_wifi_share_qr_and_password(preview_server: tuple[str, object]) -> None:
    base_url, _ = preview_server
    st, cfg = _json_req(base_url, "GET", "/admin/api/wifi/config")
    assert st == 200
    assert cfg["configured"] is True
    assert set(cfg) <= {"configured", "config", "message"}
    assert cfg["config"]["ssid"]

    st, pw = _json_req(base_url, "GET", "/admin/api/wifi/password")
    assert st == 200
    assert pw["password"]

    st, qr = _json_req(base_url, "GET", "/admin/api/wifi/qr-code")
    assert st == 200
    assert qr["ssid"] == cfg["config"]["ssid"]
    assert qr["qr_image"].startswith("data:image/png;base64,")

    st, stations = _json_req(base_url, "GET", "/admin/api/wifi/stations")
    assert st == 200
    assert stations["count"] == len(stations["stations"])


def _hub_theme_tokens(theme: str) -> dict[str, str]:
    import re

    css_dir = HUB_STATIC / "css"
    design = (css_dir / "design-system.css").read_text(encoding="utf-8")
    contract = design[design.index("Palette and contrast contract") :]

    def block(selector: str) -> dict[str, str]:
        match = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", contract)
        assert match, selector
        return dict(re.findall(r"(--[\w-]+):\s*([^;]+);", match.group(1)))

    values = block(":root")
    if theme == "dark":
        values.update(block('[data-theme="dark"]'))
    hub = (css_dir / "dashboard-hub.css").read_text(encoding="utf-8")
    aliases = re.search(r":root\s*\{([^}]*)\}", hub).group(1)
    values.update(re.findall(r"(--aura-[\w-]+):\s*([^;]+);", aliases))

    def resolve(name: str) -> str:
        value = values[name].strip()
        while value.startswith("var("):
            value = values[re.match(r"var\((--[\w-]+)", value).group(1)].strip()
        return value

    return {name: resolve(name) for name in values if name.startswith("--aura-")}


def _contrast(c1: str, c2: str) -> float:
    def rel_lum(hex_color: str) -> float:
        h = hex_color.lstrip("#")
        channels = []
        for i in (0, 2, 4):
            c = int(h[i : i + 2], 16) / 255.0
            channels.append(c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4)
        return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]

    l1, l2 = sorted((rel_lum(c1), rel_lum(c2)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_hub_theme_wcag_aa_contrast(theme: str) -> None:
    tokens = _hub_theme_tokens(theme)
    pairs = [
        ("--aura-ink", "--aura-canvas"),
        ("--aura-ink", "--aura-surface"),
        ("--aura-muted", "--aura-surface"),
        ("--aura-muted", "--aura-surface-soft"),
        ("--aura-on-accent", "--aura-accent-btn"),
        ("--aura-accent-text", "--aura-surface"),
        ("--aura-accent-text", "--aura-accent-soft"),
        ("--aura-ok", "--aura-ok-soft"),
        ("--aura-on-accent", "--aura-ok-btn-bg"),
        ("--aura-amber", "--aura-amber-soft"),
        ("--aura-danger", "--aura-danger-soft"),
        ("--aura-danger-btn-ink", "--aura-danger-btn-bg"),
        ("--aura-info", "--aura-info-soft"),
        ("--aura-purple", "--aura-purple-soft"),
    ]
    for fg, bg in pairs:
        ratio = _contrast(tokens[fg], tokens[bg])
        assert ratio >= 4.5, f"{theme}: {fg} on {bg} is {ratio:.2f}:1"


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_hub_tracks_stand_out_from_their_panels(theme: str) -> None:
    tokens = _hub_theme_tokens(theme)
    for panel in ("--aura-surface", "--aura-surface-soft"):
        assert _contrast(tokens["--aura-track-bg"], tokens[panel]) >= 1.6, panel


def test_api_contract_matches_router_openapi() -> None:
    pytest.importorskip("fastapi")
    sys.path.insert(0, str(PREVIEW_DIR))
    import export_api_contract

    fresh = export_api_contract.render(export_api_contract.build_contract())
    saved = (PREVIEW_DIR / "api-contract.json").read_text(encoding="utf-8")
    assert saved == fresh, (
        "dev/dashboard-preview/api-contract.json is stale: run "
        "python dev/dashboard-preview/export_api_contract.py"
    )


def test_hub_only_calls_router_routes() -> None:
    import json as _json
    import re as _re

    contract = _json.loads(
        (PREVIEW_DIR / "api-contract.json").read_text(encoding="utf-8")
    )
    templates = [
        _re.compile("^" + _re.sub(r"\\\{[^}]+\\\}", "[^/]+", _re.escape(t)) + "$")
        for t in contract["routes"]
    ]
    sources = "".join(
        (HUB_STATIC / "js" / name).read_text(encoding="utf-8")
        for name in (
            "dashboard-hub.js",
            "dashboard-hub-wizards.js",
            "dashboard-hub-settings.js",
            "dashboard-hub-guide.js",
        )
    )
    calls = _re.findall(
        r"api\.(?:get|post|put|patch|del)\(\s*[`'\"]([^`'\"]+)", sources
    )
    calls += _re.findall(r"runAssistant\('([^']+)'", sources)
    assert calls
    for raw in calls:
        path = _re.sub(r"\$\{[^}]*\}", "SAMPLE", raw).split("?")[0]
        if path in {"/preview/reset"}:
            continue
        assert any(
            t.match(path) for t in templates
        ), f"hub calls {raw} which the router does not serve"


def test_preview_handler_survives_missing_cwd(
    preview_server: tuple[str, object], monkeypatch: object
) -> None:
    import os

    base_url, _ = preview_server

    def _broken_getcwd() -> str:
        raise FileNotFoundError(2, "No such file or directory")

    monkeypatch.setattr(os, "getcwd", _broken_getcwd)
    status, _, body = _http(base_url, "GET", "/admin?view=hub")
    assert status == 200
    assert b"dashboard-hub" in body


def test_edit_internet_access_rule_in_place(preview_server: tuple[str, object]) -> None:
    import re

    router_dir = str(ROOT / "router")
    if router_dir not in sys.path:
        sys.path.insert(0, router_dir)
    from api.network.internet_access.models import InternetRule, InternetRuleInput

    base_url, _ = preview_server

    st, before = _json_req(base_url, "GET", "/admin/api/internet-access")
    assert st == 200
    initial_count = len(before["rules"])
    first_rule = before["rules"][0]
    rid = first_rule["rule_id"]

    new_sched = {
        "monday": [
            {"start": "00:00", "end": "06:30"},
            {"start": "21:30", "end": "23:59"},
        ],
        "tuesday": [
            {"start": "00:00", "end": "06:30"},
            {"start": "21:30", "end": "23:59"},
        ],
        "wednesday": [],
        "thursday": [],
        "friday": [],
        "saturday": [],
        "sunday": [],
        "timezone": "Europe/Warsaw",
    }
    same_target_payload = {
        "scope": first_rule["scope"],
        "target": first_rule["target"],
        "mode": "block_all",
        "profiles": [],
        "services": [],
        "schedule": new_sched,
        "learn": bool(first_rule.get("learn", False)),
        "enabled": False,
        "note": "Zaktualizowana reguła testowa",
    }
    validated_in = InternetRuleInput(**same_target_payload)
    assert validated_in.note == "Zaktualizowana reguła testowa"

    st, res = _json_req(
        base_url, "PUT", "/admin/api/internet-access/rules", same_target_payload
    )
    assert st == 200
    assert res["rule"]["rule_id"] == rid
    assert res["rule"]["note"] == "Zaktualizowana reguła testowa"
    assert res["rule"]["enabled"] is False
    assert res["rule"]["schedule"]["monday"] == new_sched["monday"]
    InternetRule(**res["rule"])

    st, after = _json_req(base_url, "GET", "/admin/api/internet-access")
    assert st == 200
    assert len(after["rules"]) == initial_count

    retarget_payload = {
        "scope": "zone",
        "target": "guest",
        "mode": "block_all",
        "profiles": [],
        "services": [],
        "schedule": new_sched,
        "learn": False,
        "enabled": True,
        "note": "Przeniesiona do Gości",
    }
    InternetRuleInput(**retarget_payload)
    st, retarget_res = _json_req(
        base_url, "PUT", "/admin/api/internet-access/rules", retarget_payload
    )
    assert st == 200
    assert re.fullmatch(r"[0-9a-f]{16}", retarget_res["rule"]["rule_id"])
    st, _ = _json_req(base_url, "DELETE", f"/admin/api/internet-access/rules/{rid}")
    assert st == 200

    st, _ = _json_req(
        base_url,
        "PUT",
        "/admin/api/internet-access/rules",
        {
            "scope": "user",
            "target": "kzielinska",
            "mode": "allowlist",
            "profiles": [],
            "services": [],
            "schedule": None,
            "learn": False,
            "enabled": True,
            "note": "Invalid empty allowlist",
        },
    )
    assert st == 400

    st, _ = _json_req(base_url, "POST", "/admin/api/preview/reset", {})
    assert st == 200


def test_production_parity_endpoints_and_normalization(
    preview_server: tuple[str, object],
) -> None:
    from datetime import UTC, datetime, timedelta
    from zoneinfo import ZoneInfo

    base_url, _ = preview_server

    st, dns_stats = _json_req(base_url, "GET", "/admin/api/dns/stats?top_n=5&hours=24")
    assert st == 200
    assert len(dns_stats.get("timeline", [])) >= 2
    assert len(dns_stats.get("blocked_by_list", [])) >= 1
    assert dns_stats["blocked_24h"] >= 1

    st, metrics = _json_req(
        base_url, "GET", "/admin/api/metrics/history?series=cpu_temp,threats_blocked"
    )
    assert st == 200
    assert set(metrics["series"].keys()) == {"cpu_temp", "threats_blocked"}
    assert len(metrics["series"]["threats_blocked"]) >= 2

    st, traffic = _json_req(base_url, "GET", "/admin/api/traffic-destinations")
    assert st == 200
    assert len(traffic.get("items", [])) >= 1

    st, asgns = _json_req(base_url, "GET", "/admin/api/dns-filter/list-assignments")
    assert st == 200
    assert any(a.get("zone_id") == "guest" for a in asgns["assignments"])
    assert not any(
        str(a.get("zone_id") or "").startswith("zone-") for a in asgns["assignments"]
    )

    st, dns_doc = _json_req(base_url, "GET", "/admin/api/dns-filter/domains")
    assert st == 200
    assert not any(
        str(d.get("zone_id") or "").startswith("zone-") for d in dns_doc["domains"]
    )

    st, conds = _json_req(base_url, "GET", "/admin/api/dns-filter/conditional/rules")
    assert st == 200
    assert len(conds["rules"]) >= 1
    first_cond_id = conds["rules"][0]["rule_id"]
    st, toggled_cond = _json_req(
        base_url,
        "PUT",
        f"/admin/api/dns-filter/conditional/rules/{first_cond_id}",
        {"enabled": False},
    )
    assert st == 200
    assert toggled_cond["rule"]["enabled"] is False

    st, user_dom = _json_req(
        base_url,
        "POST",
        "/admin/api/dns-filter/domains",
        {"domain": "tiktok.com", "list_type": "blacklist", "zone_id": "guest"},
    )
    assert st == 201
    assert user_dom["domain"]["zone_id"] == "guest"
    st, _ = _json_req(
        base_url,
        "DELETE",
        f"/admin/api/dns-filter/domains/{user_dom['domain']['domain_id']}",
    )
    assert st == 200

    st, g_res = _json_req(
        base_url,
        "POST",
        "/admin/api/guardian/requests/req-001/approve",
        {"minutes": 60},
    )
    assert st == 200
    assert g_res["request"]["status"] == "approved"
    assert g_res["request"]["duration_minutes"] == 60

    now_warsaw = datetime.now(ZoneInfo("Europe/Warsaw"))
    end_warsaw = now_warsaw + timedelta(minutes=30)
    weekdays = [
        "monday",
        "tuesday",
        "wednesday",
        "thursday",
        "friday",
        "saturday",
        "sunday",
    ]
    sched = {d: [] for d in weekdays}
    sched["timezone"] = "Europe/Warsaw"
    s_day = weekdays[now_warsaw.weekday()]
    e_day = weekdays[end_warsaw.weekday()]
    s_hm = now_warsaw.strftime("%H:%M")
    e_hm = end_warsaw.strftime("%H:%M")
    if s_day == e_day and s_hm <= e_hm:
        sched[s_day] = [{"start": s_hm, "end": e_hm}]
    else:
        sched[s_day] = [{"start": s_hm, "end": "23:59"}]
        sched[e_day] = [{"start": "00:00", "end": e_hm}]

    st, _ = _json_req(
        base_url,
        "PUT",
        "/admin/api/internet-access/rules",
        {
            "scope": "user",
            "target": "anowak",
            "mode": "block_all",
            "profiles": [],
            "services": [],
            "schedule": sched,
            "learn": False,
            "enabled": True,
            "note": f"Pauza do {e_hm}",
        },
    )
    assert st == 200
    st, access = _json_req(base_url, "GET", "/admin/api/internet-access")
    assert any(
        r.get("target") == "anowak" and r.get("schedule") for r in access["rules"]
    )

    st, _ = _json_req(base_url, "POST", "/admin/api/preview/reset", {})
    assert st == 200


def test_hub_production_template_render_omits_preview_chrome() -> None:
    html = (
        create_templates("pl")
        .get_template("admin_dashboard_hub.html")
        .render(
            hub_preview=False,
            csp_nonce="test-csp-nonce-123",
            csrf_token="prod-csrf-abc",
        )
    )
    assert 'data-hub-preview="false"' in html
    assert 'nonce="test-csp-nonce-123"' in html
    assert "prod-csrf-abc" in html
    assert "hub-preview-footer" not in html
    assert "hub-reset-demo" not in html
    assert "/static/css/dashboard-hub.css" in html
    assert "/static/js/dashboard-hub.js" in html

    en_html = (
        create_templates("en")
        .get_template("admin_dashboard_hub.html")
        .render(
            hub_preview=False,
        )
    )
    assert 'data-hub-view="home"' in en_html
    assert "<span>Zones</span>" in en_html


def test_hub_2027_quiet_bento_and_intent_guards() -> None:
    import re

    emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
    for path in (
        HUB_TEMPLATE,
        HUB_STATIC / "js" / "dashboard-hub.js",
        HUB_STATIC / "js" / "dashboard-hub-wizards.js",
        HUB_STATIC / "js" / "dashboard-hub-settings.js",
        HUB_STATIC / "js" / "dashboard-hub-guide.js",
        HUB_STATIC / "js" / "dashboard-hub-charts.js",
        HUB_STATIC / "js" / "dashboard-hub-mascot.js",
    ):
        fname = path.name
        src = path.read_text(encoding="utf-8")
        assert not emoji_re.search(src), f"Unexpected Unicode emoji found in {fname}"

    html = (HUB_TEMPLATE).read_text(encoding="utf-8")
    for token in (
        "data-hub-density",
        "hub-density-toggle",
        "hub-density-seg",
        "hub-ambient-bar",
        "hub-expert-telemetry-bar",
        "hub-home-guided",
        "hub-home-goals",
        "hub-home-stage",
        "hub-hud-timeline-card",
        "hub-start-hud-timeline",
        "hub-quick-more",
        "hub-intent-chips",
        "hub-inline-answer",
        "hub-scenes-row",
        "hub-bento-grid",
    ):
        assert token in html, f"Missing {token} in dashboard-hub.html"

    hub_js = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")
    for token in (
        "renderDayTimeline24h",
        "renderHomeGuidedView",
        "renderActivityHudTimeline",
        "renderInlineAccessDebugger",
        "bonus30MinutesToday",
        "saveRuleScheduleHours",
        "hub-system-zones-dock",
        "hub-dev-host",
        "renderAmbientBar",
        "applyDensity",
        "formatConditionalRuleMeta",
        "svgIcon",
    ):
        assert token in hub_js, f"Missing {token} in dashboard-hub.js"

    charts_js = (HUB_STATIC / "js" / "dashboard-hub-charts.js").read_text(
        encoding="utf-8"
    )
    for token in (
        "child instanceof Node",
        "renderDayTimeline24h",
        "renderActivityHudTimeline",
        "hub-day-handle",
        "hub-day-time-input",
        "hub-hud-single-readout",
    ):
        assert token in charts_js, f"Missing {token} in dashboard-hub-charts.js"

    css = (HUB_STATIC / "css" / "dashboard-hub.css").read_text(encoding="utf-8")
    for token in (
        "--aura-canvas",
        ".hub-bento-grid",
        ".hub-day-timeline",
        ".hub-day-handle",
        ".hub-day-time-input",
        ".hub-hud-rail",
        ".hub-hud-single-readout",
        ".hub-quick-more",
        ".hub-ambient-bar",
        ".hub-system-zones-dock",
        ".hub-guided-grid",
        ".hub-guided-tile",
        ".hub-guided-stage",
        ".hub-expert-block",
        ".hub-home-only",
    ):
        assert token in css, f"Missing {token} in dashboard-hub.css"


def test_preview_devices_include_hostname(preview_server: tuple[str, object]) -> None:
    base_url, _ = preview_server
    st, data = _json_req(base_url, "GET", "/admin/api/devices")
    assert st == 200
    assert data["devices"]
    for dev in data["devices"]:
        assert isinstance(dev.get("hostname"), str) and dev["hostname"].endswith(".lan")


def test_advanced_modules_list_every_panel_page_with_settings_first() -> None:
    script = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")
    block = script.split("const ADVANCED_TOOLS = [", 1)[1].split("\n    ];", 1)[0]
    modules = re.findall(r"href: '([^']+)'", block)
    header = (HUB_TEMPLATE.parent / "partials" / "admin_header.html").read_text(
        encoding="utf-8"
    )
    pages = set(re.findall(r'<a href="(/admin/[a-z-]+)" class="sidebar-link', header))
    assert pages
    assert pages <= set(modules)
    assert len(modules) == len(set(modules))
    assert modules[0] == "/admin/settings"

    settings = (HUB_TEMPLATE.parent / "admin_settings.html").read_text(encoding="utf-8")
    tabs = set(re.findall(r'data-settings-tab="([a-z]+)"', settings)) - {"general"}
    assert tabs == {m.split("#")[1] for m in modules if "#" in m}

    icons = re.findall(r"href: '[^']+', icon: '([a-z-]+)' \}", block)
    assert len(icons) == len(modules)
    for name in icons:
        assert (HUB_STATIC / "images" / "icons" / "24" / f"{name}.png").is_file(), name
    assert "pill(`${item.href}" not in script


def test_hub_reports_the_temporary_setup_network(preview_server) -> None:
    base_url, store = preview_server
    st, live = _json_req(base_url, "GET", "/admin/api/wifi/status")
    assert st == 200
    assert live["status"]["mode"] == "production"

    store.setup_wifi = True
    _, live = _json_req(base_url, "GET", "/admin/api/wifi/status")
    _, cfg = _json_req(base_url, "GET", "/admin/api/wifi/config")
    assert live["status"]["mode"] == "setup_ap"
    assert cfg["configured"] is False

    hub_js = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")
    assert "api.get('/wifi/status')" in hub_js
    assert hub_js.count("setupWifiText()") >= 7


_HUB_EVENTS_PRELUDE = (
    "const window = globalThis;"
    f"require({json.dumps((HUB_STATIC / 'js' / 'dashboard-hub-events.js').as_posix())});"
)


def _run_hub_js(start: str, end: str, prelude: str, expression: str) -> str:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    script = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")
    begin = script.index(start)
    body = script[begin : script.index(end, begin)]
    out = subprocess.run(
        [node, "-e", f"{prelude}\n{body}\nconsole.log({expression});"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=30,
    )
    return out.stdout.strip()


ONLINE = {"status": "online", "checked_at": 1}
OFFLINE = {"status": "offline", "checked_at": 1}


@pytest.mark.parametrize(
    ("net", "probe", "startup", "expected"),
    [
        (ONLINE, None, False, "online"),
        (ONLINE, None, True, "online"),
        (OFFLINE, None, False, "checking"),
        ({"status": "unknown", "unavailable": True}, None, False, "checking"),
        ({}, None, False, "checking"),
        (OFFLINE, "offline", False, "offline"),
        (ONLINE, "offline", False, "offline"),
        (OFFLINE, "online", False, "online"),
        ({"status": "unknown", "unavailable": True}, "online", False, "online"),
        (OFFLINE, "offline", True, "checking"),
        (ONLINE, "unknown", False, "online"),
    ],
)
def test_hub_reports_offline_only_after_a_direct_test(
    net: dict[str, Any], probe: str | None, startup: bool, expected: str
) -> None:
    state = {
        "dashboard": {"internet_connectivity": net},
        "startupUntil": 32503680000000 if startup else 0,
    }
    prelude = f"const state = {json.dumps(state)};"
    if probe:
        prelude += f"state.wanProbe = {{status: {json.dumps(probe)}, at: Date.now()}};"
    result = _run_hub_js(
        "    const isStartingUp = ",
        "    function getHealthSummary()",
        prelude,
        "wanState()",
    )
    assert result == expected


@pytest.mark.parametrize(
    ("raw", "code", "expected"),
    [
        ("dns_source_create", "dns_source_create", "List of blocked websites added"),
        ("", "ssh_login", "Someone signed in to the router system (SSH)"),
        (
            "smart_home:knobs_updated",
            "",
            "Smart home devices: a change was saved",
        ),
        ("Printer moved by Anna", "device_move", "Printer moved by Anna"),
    ],
)
def test_hub_event_titles_say_what_happened(raw: str, code: str, expected: str) -> None:
    result = _run_hub_js(
        "    const hubEvents = window.GadnetHubEvents;",
        "    // What a household admin should read",
        "const tr = (pl, en) => en;" + _HUB_EVENTS_PRELUDE,
        f"humanEventTitle({json.dumps(raw)}, {json.dumps(code)})",
    )
    assert result == expected


def test_hub_names_no_fixture_ids() -> None:
    fixture_ids = {"cond-001", "cond-002", "cond-003"}
    access = json.loads(
        (HUB_STATIC / "mock" / "internet-access.json").read_text(encoding="utf-8")
    )
    fixture_ids |= {p["profile_id"] for p in access["profiles"]}
    for name in (
        "dashboard-hub.js",
        "dashboard-hub-wizards.js",
        "dashboard-hub-guide.js",
    ):
        script = (HUB_STATIC / "js" / name).read_text(encoding="utf-8")
        assert not [i for i in fixture_ids if i in script], name


def test_hub_category_switches_name_real_router_lists() -> None:
    script = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")
    assert not re.findall(r"'(?:social|ads|adult|gambling|malware)-block'", script)
    block = script.split("const QUICK_CATEGORIES = [", 1)[1].split("\n    ];", 1)[0]
    assert block.count("sources: [") + block.count("list: {") == 5
    formats = set(re.findall(r"format: '([a-z0-9_]+)'", block))
    categories = set(re.findall(r", category: '([a-z]+)'", block))
    contract = json.loads(
        (PREVIEW_DIR / "api-contract.json").read_text(encoding="utf-8")
    )["routes"]["/dns-filter/sources"]["POST"]["body"]["fields"]
    assert formats and formats <= set(contract["format"]["enum"])
    assert categories and categories <= set(contract["category"]["enum"])


@pytest.mark.parametrize(
    ("updates", "expected"),
    [
        ({"enabled": True, "enrollment": {"status": "pending"}}, "pending"),
        ({"enabled": True, "enrollment": {"status": "disconnected"}}, "disconnected"),
        ({"enabled": True, "enrollment": {"status": "approved"}}, "undefined"),
        ({"enabled": False, "enrollment": {"status": "disconnected"}}, "undefined"),
        (None, "undefined"),
    ],
)
def test_hub_says_when_the_router_gets_no_updates(
    updates: dict[str, Any] | None, expected: str
) -> None:
    result = _run_hub_js(
        "    function updateServerText() {",
        "    // Opens Router health",
        f"const tr = (pl, en) => en; const state = {json.dumps({'updates': updates})};",
        "String(updateServerText()?.status)",
    )
    assert result == expected


def test_hub_calls_a_single_network_just_wifi() -> None:
    prelude = (
        "const tr = (pl, en) => en; const normalizeZoneId = v => v;"
        "const zoneLabel = z => ({trusted: 'Household', guest: 'Guests'})[z];"
        "const one = [{ssid: 'My guest house', zone: 'trusted'}];"
        "const two = [...one, {ssid: 'Visitors', zone: 'guest'}];"
    )

    def evaluate(expression: str) -> Any:
        out = _run_hub_js(
            "    function wifiWording(nets) {",
            "    const CACHE_SCOPE",
            prelude,
            f"JSON.stringify({expression})",
        )
        return json.loads(out)

    assert evaluate("[wifiWording(one).title, wifiWording(one).guest]") == [
        "Wi-Fi",
        None,
    ]
    assert evaluate("wifiWording(one).rowName(one[0])") == "My guest house"
    assert evaluate(
        "[wifiWording(two).title, wifiWording(two).desc, wifiWording(two).guest.ssid]"
    ) == ["Wi-Fi networks", "My guest house · Visitors", "Visitors"]
    assert evaluate("wifiWording(two).rowName(two[1])") == "Visitors (Guests)"


def test_hub_reads_accounts_and_devices_as_the_router_sends_them() -> None:
    prelude = "const normalizeZoneId = v => v;"

    def evaluate(expression: str) -> Any:
        out = _run_hub_js(
            "    function normalizeDevice(d) {",
            "    // internet_paused / has_schedule",
            prelude,
            f"JSON.stringify({expression})",
        )
        return json.loads(out)

    assert evaluate("normalizeUser({username: 'admin', is_active: true}).status") == (
        "active"
    )
    assert evaluate("normalizeUser({is_active: false}).status") == "disabled"
    admin_pc = {
        "mac_address": "00:E0:4C:00:00:01",
        "hostname": "unknown",
        "vendor": "Realtek",
        "zone": "admin",
        "status": "connected",
        "is_online": True,
        "owner": None,
        "username": "admin",
    }
    row = evaluate(f"normalizeDevice({json.dumps(admin_pc)})")
    assert (row["name"], row["owner"], row["online"]) == ("Realtek", "admin", True)
    assert row["awaiting"] is False and row["blocked"] is False
    for zone, awaiting in (("admin", False), ("trusted", False), ("isolation", True)):
        seen = {**admin_pc, "zone": zone, "status": "discovered"}
        row = evaluate(f"normalizeDevice({json.dumps(seen)})")
        assert row["awaiting"] is awaiting and row["blocked"] is False


def test_hub_lists_a_recognised_switch_without_a_lease() -> None:

    def rows(devices: str, overview: dict[str, Any]) -> Any:
        out = _run_hub_js(
            "    function withSwitches(devices, overview) {",
            "    // What the switch can do",
            "",
            f"JSON.stringify(withSwitches({devices}, {json.dumps(overview)}))",
        )
        return json.loads(out)

    seen = {
        "mac": "6C:4C:BC:00:00:30",
        "name": "TP-Link TL-SG105E",
        "ip": None,
        "router_port": "eth1",
        "ports": 5,
        "connected": False,
    }
    (row,) = rows("[]", {"observed_switches": [seen]})
    assert (row["name"], row["device_type"]) == ("TP-Link TL-SG105E", "switch")
    assert row["switch"]["vlan"] is True and row["online"] is True
    assert row["awaiting"] is False and row["blocked"] is False

    leased = {"mac_address": "6c:4c:bc:00:00:30", "zone": "isolation"}
    (row,) = rows(json.dumps([leased]), {"observed_switches": [seen]})
    assert row["zone"] == "isolation" and row["switch"]["vlan"] is True
    assert "switch_only" not in row

    unknown = {**seen, "ports": None, "name": "LLDP switch"}
    (row,) = rows("[]", {"observed_switches": [unknown]})
    assert row["switch"]["vlan"] is None
    assert rows('[{"mac_address": "x", "switch_only": true}]', {}) == []


def test_zone_board_keeps_devices_whose_zone_has_no_column() -> None:
    devices = [
        {"name": "laptop", "zone": "admin"},
        {"name": "switch", "zone": "infrastructure"},
    ]
    zones = [{"zone_id": "zone-admin"}, {"zone_id": "trusted"}]
    out = _run_hub_js(
        "    function devicesWithoutColumn(devices, zones) {",
        "    function buildStrayColumn(devices) {",
        "const normalizeZoneId = v => String(v || '').replace(/^zone-/, '');",
        f"JSON.stringify(devicesWithoutColumn({json.dumps(devices)}, {json.dumps(zones)}))",
    )
    assert [d["name"] for d in json.loads(out)] == ["switch"]


def test_hub_never_appends_a_bare_null() -> None:
    for name in (
        "dashboard-hub.js",
        "dashboard-hub-wizards.js",
        "dashboard-hub-guide.js",
    ):
        script = (HUB_STATIC / "js" / name).read_text(encoding="utf-8")
        for match in re.finditer(r"\.(?:append|prepend|replaceChildren)\(", script):
            depth, pos, top = 1, match.end(), ""
            while depth and pos < len(script):
                char = script[pos]
                depth += (char in "([{") - (char in ")]}")
                top += char if depth == 1 else ""
                pos += 1
            line = script.count("\n", 0, match.start()) + 1
            assert not re.search(r":\s*null\b", top), f"{name}:{line}"


def test_hub_chameleon_speaks_up_about_real_changes_only() -> None:
    prelude = (
        "const tr = (pl, en) => en; const openGoal = () => {};"
        "const snap = (ids, broken, wan) => ({broken, wan,"
        " waiting: new Map(ids.map(id => [id, {id, title_en: id}]))});"
    )

    def news(was: str, now: str) -> Any:
        out = _run_hub_js(
            "    function changeNews(was, now) {",
            "    function noticeChanges() {",
            prelude,
            f"JSON.stringify(changeNews({was}, {now})?.text ?? null)",
        )
        return json.loads(out)

    calm = "snap([], 0, 'online')"
    assert news(calm, calm) is None
    assert news(calm, "snap(['New phone'], 0, 'online')") == "Something new! New phone."
    assert "went down" in news(calm, "snap([], 0, 'offline')")
    assert news("snap([], 0, 'offline')", calm) == "The internet is back!"
    assert "services work again" in news("snap([], 2, 'online')", calm)
    assert "All sorted" in news("snap(['a'], 0, 'online')", calm)


_SITE_RULE_PRELUDE = """
const tr = (pl) => pl;
const enc = encodeURIComponent;
const lists = [], assignments = [], calls = [];
const api = {
    get: async path => path.startsWith('/dns-filter/lists') ? { lists: structuredClone(lists) } : { assignments: structuredClone(assignments) },
    post: async (path, body) => {
        calls.push(['POST', path, body]);
        if (path === '/dns-filter/lists') { const list = { list_id: 'l' + lists.length, ...body }; lists.push(list); return { list }; }
        if (path === '/dns-filter/list-assignments') assignments.push(body);
        return { domain: body };
    },
    put: async (path, body) => { calls.push(['PUT', path, body]); const list = lists.find(l => path.endsWith(l.list_id)); Object.assign(list, body); return { list }; },
    del: async path => { calls.push(['DELETE', path]); lists.splice(lists.findIndex(l => path.endsWith(l.list_id)), 1); },
};
"""


def _run_site_rules(body: str) -> dict:
    script = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")
    begin = script.index("        async addSiteRule(")
    methods = script[
        begin : script.index("        setPersonEnabled(username, enabled)")
    ]
    start = script.index("    const cleanDomain =")
    helpers = script[start : script.index("    // Who a rule really covers", start)]
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    program = (
        f"{_SITE_RULE_PRELUDE}\n{helpers}\nconst hubApi = {{\n{methods}\n}};\n"
        f"(async () => {{ {body} }})();"
    )
    done = subprocess.run(
        [node, "-e", program],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=30,
    )
    return json.loads(done.stdout)


@pytest.mark.parametrize("scope", ["user:kasia", "device:AA:BB:CC:00:11:22"])
def test_hub_site_rule_for_one_person_or_device_touches_nobody_else(scope: str) -> None:
    result = _run_site_rules(f"""
        await hubApi.addSiteRule('https://www.TikTok.com/foryou', 'blacklist', '{scope}');
        await hubApi.addSiteRule('roblox.com', 'blacklist', '{scope}');
        const before = personalSiteRules(lists, assignments);
        await hubApi.addSiteRule('tiktok.com', 'whitelist', '{scope}');
        const after = personalSiteRules(lists, assignments);
        for (const rule of after) await hubApi.removeSiteRule(rule);
        console.log(JSON.stringify({{ calls, assignments, before, after, left: lists.length }}));
    """)
    kind, target = scope.split(":", 1)
    assert not [c for c in result["calls"] if c[1] == "/dns-filter/domains"]
    assert {a["scope"] for a in result["assignments"]} == {kind}
    field = "username" if kind == "user" else "device_uuid"
    assert {a[field] for a in result["assignments"]} == {target}
    assert [r["domain"] for r in result["before"]] == ["tiktok.com", "roblox.com"]
    assert {(r["domain"], r["list_type"]) for r in result["after"]} == {
        ("roblox.com", "blacklist"),
        ("tiktok.com", "whitelist"),
    }
    assert result["left"] == 0


@pytest.mark.parametrize("scope", ["", "?", "user:", "unknown:x", "undefined"])
def test_hub_site_rule_without_a_known_target_is_refused(scope: str) -> None:
    result = _run_site_rules(f"""
        let refused = false;
        await hubApi.addSiteRule('tiktok.com', 'blacklist', '{scope}').catch(() => {{ refused = true; }});
        console.log(JSON.stringify({{ refused, calls }}));
    """)
    assert result == {"refused": True, "calls": []}


def test_hub_site_rule_for_home_and_zone_stays_a_domain_rule() -> None:
    result = _run_site_rules("""
        await hubApi.addSiteRule('tiktok.com', 'blacklist', 'global:');
        await hubApi.addSiteRule('tiktok.com', 'blacklist', 'zone:guest');
        console.log(JSON.stringify(calls));
    """)
    assert [(c[1], c[2].get("zone_id")) for c in result] == [
        ("/dns-filter/domains", None),
        ("/dns-filter/domains", "guest"),
    ]


_DIAG_PRELUDE = """
const tr = (pl) => pl;
const btn = (label) => label;
const deviceByMac = mac => state.devices.find(d => d.mac_address === mac);
const ownerLabel = u => u, zoneLabel = z => z;
const siteRuleScopeText = () => 'zakres', lookupReason = () => 'powód';
const cleanDomain = v => String(v || '').trim().toLowerCase();
const scheduleActiveNow = () => false, normalizeZoneId = z => z;
const state = {
    users: [{ username: 'kasia', display_name: 'Kasia' }],
    devices: [{ mac_address: 'aa:bb:cc:00:11:22', name: 'Telefon', owner: 'kasia', zone: 'trusted', is_authorized: true, status: 'online' }],
    zones: [], dns: { domains: [], sources: [], list_assignments: [] }, access: { rules: [], profiles: [] }, dnsStats: {},
};
"""


@pytest.mark.parametrize(
    ("lookup", "expected", "blocked"),
    [
        ("{ error: true }", "Nie udało się sprawdzić filtra", False),
        ("undefined", "Nie udało się sprawdzić filtra", False),
        ("{ result: { blocked: true, source: 'source:x' } }", "blokuje ads.com", True),
        ("{ result: { blocked: false } }", "nie blokuje ads.com", False),
    ],
)
def test_hub_site_check_repeats_the_router_answer(
    lookup: str, expected: str, blocked: bool
) -> None:
    out = _run_hub_js(
        "    function internetRuleInForce(",
        "    function lookupReason(",
        _DIAG_PRELUDE,
        "JSON.stringify(evaluateAccessDiagnostics("
        f"'device:aa:bb:cc:00:11:22', 'ads.com', {lookup}, () => {{}}).steps)",
    )
    steps = json.loads(out)
    text = " ".join(step["text"] for step in steps)
    assert expected in text
    if "Nie udało" in expected:
        assert "nie blokuje" not in text
    assert any(step["ok"] is False for step in steps) is blocked


@pytest.mark.parametrize(
    ("rules", "winner"),
    [
        ([], None),
        ([("zone", "trusted", "block_all", None)], "zone"),
        ([("device", "AA:BB:CC:00:11:22", "block_all", None)], "device"),
        ([("role", "child", "block_all", None)], "role"),
        ([("role", "assisted", "block_all", None)], None),
        ([("user", "kasia", "block_all", {"monday": []})], None),
        (
            [
                ("device", "aa:bb:cc:00:11:22", "block_all", {"monday": []}),
                ("zone", "trusted", "allowlist", None),
            ],
            "zone",
        ),
        (
            [
                ("zone", "trusted", "block_all", None),
                ("user", "kasia", "block_all", None),
                ("device", "aa:bb:cc:00:11:22", "allow_all", None),
            ],
            "device",
        ),
    ],
)
def test_hub_diagnosis_follows_the_rule_in_force(rules: list, winner) -> None:
    payload = json.dumps(
        [
            {"rule_id": str(i), "scope": s, "target": t, "mode": m, "schedule": h}
            for i, (s, t, m, h) in enumerate(rules)
        ]
    )
    out = _run_hub_js(
        "    function internetRuleInForce(",
        "    function lookupReason(",
        _DIAG_PRELUDE
        + f"state.access.rules = {payload}; state.users[0].policy_roles = ['child'];",
        "JSON.stringify([internetRuleInForce(state.users[0], state.devices[0], 'trusted'),"
        " evaluateAccessDiagnostics('device:aa:bb:cc:00:11:22', '', null, () => {})])",
    )
    rule, result = json.loads(out)
    assert (rule or {}).get("scope") == winner
    stopped = bool(rule) and rule["mode"] != "allow_all"
    assert any(step["ok"] is False for step in result["steps"]) is stopped
    assert ("Otwórz zasadę" in result["fixes"]) is stopped


@pytest.mark.parametrize(
    ("device", "expected"),
    [
        ("{}", "Router niczego mu nie blokuje"),
        ("{ online: false }", "nie widzi teraz"),
        ("{ awaiting: true, zone: 'quarantine' }", "czeka na Twoją zgodę"),
        ("{ blocked: true }", "zablokowane ręcznie"),
    ],
)
def test_hub_device_check_says_why_it_does_not_work(device: str, expected: str) -> None:
    out = _run_hub_js(
        "    function internetRuleInForce(",
        "    function buildDeviceCheck(",
        _DIAG_PRELUDE.replace("lookupReason = () => 'powód'", "svgIcon = () => ''")
        + "state.devices[0].online = true;",
        (
            f"JSON.stringify(deviceVerdict({{ ...state.devices[0], ...{device} }}, () => {{}}).steps)"
            if device == "{}"
            else f"(Object.assign(state.devices[0], {device}), JSON.stringify(deviceVerdict(state.devices[0], () => {{}}).steps))"
        ),
    )
    text = " ".join(step["text"] for step in json.loads(out))
    assert expected in text
    assert ("niczego mu nie blokuje" in text) is (device == "{}")


def test_hub_trouble_tile_offers_every_choice_it_names() -> None:
    script = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")
    assert "Internet, strona albo jedno urządzenie" in script
    for mode in ("internet", "site", "device"):
        assert f"choice('{mode}'," in script


@pytest.mark.parametrize(
    ("payload", "status"),
    [
        ("null", "unknown"),
        ("{ internet: { status: 'unknown' } }", "unknown"),
        ("{ internet: { status: 'online' } }", "online"),
        (
            "{ internet: { status: 'offline' }, interfaces: [{ wan: true, is_up: false }], gateways: [] }",
            "cable",
        ),
        (
            "{ internet: { status: 'offline' }, interfaces: [{ wan: true, is_up: true }], gateways: [] }",
            "address",
        ),
        ("{ internet: { status: 'offline' }, gateways: [{}] }", "provider"),
        ("{ internet: { status: 'degraded' }, gateways: [{}] }", "degraded"),
    ],
)
def test_hub_internet_check_names_the_likely_cause(payload: str, status: str) -> None:
    out = _run_hub_js(
        "    function internetVerdict(",
        "    function buildInternetCheck(",
        _DIAG_PRELUDE,
        f"JSON.stringify(internetVerdict({payload}))",
    )
    result = json.loads(out)
    assert result["status"] == status
    assert all(step["text"] for step in result["steps"])


def _run_guide(expression: str) -> Any:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    script = (HUB_STATIC / "js" / "dashboard-hub-guide.js").read_text(encoding="utf-8")
    done = subprocess.run(
        [node, "-e", "eval(require('fs').readFileSync(0, 'utf8'))"],
        input=(
            f"const window = {{}};\n{script}\nconst g = window.GadnetHubGuide;\n"
            f"console.log(JSON.stringify({expression}));"
        ),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=30,
    )
    return json.loads(done.stdout)


_PAGE_TEMPLATES = {
    "/admin/settings": "admin_settings.html",
    "/admin/wifi": "wifi.html",
    "/admin/dns-filter": "dns_filter.html",
    "/admin/users": "users.html",
    "/admin/devices": "devices.html",
    "/admin/certificates": "admin_certificates.html",
    "/admin/push-protection": "push_protection.html",
}


def _setting_sheets() -> set[str]:
    src = (HUB_STATIC / "js" / "dashboard-hub-settings.js").read_text(encoding="utf-8")
    return set(re.findall(r"^            '([a-z-]+)': \{ kicker", src, re.MULTILINE))


def test_router_settings_open_in_the_side_sheet() -> None:
    hub = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")
    start = hub.index("    function buildRouterSettings() {")
    body = hub[start : hub.index("    function buildInternetCheck() {", start)]
    assert "/admin/" not in body
    used = set(re.findall(r"\), '([a-z-]+)'\)", body))
    assert used == _setting_sheets()
    assert len(used) == 15


def test_hub_settings_sheets_change_only_what_was_confirmed() -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    out = subprocess.run(
        [node, str(ROOT / "tests/js/hub_settings_sheets_harness.cjs")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert out.returncode == 0, out.stderr


def test_every_chameleon_topic_is_bilingual_and_leads_somewhere_real() -> None:
    from preview_server import ROOT as _ROOT

    templates = _ROOT / "router" / "api" / "templates"
    hub = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")
    guide = (HUB_STATIC / "js" / "dashboard-hub-guide.js").read_text(encoding="utf-8")
    pwa = (_ROOT / "router" / "api" / "admin" / "pwa.py").read_text(encoding="utf-8")
    sections = (
        _ROOT / "router" / "api" / "admin" / "routes" / "settings_schema.py"
    ).read_text(encoding="utf-8")
    sheets = _setting_sheets()
    topics = _run_guide("g.HOME_TOPICS")
    assert len({t["id"] for t in topics}) == len(topics) >= 40
    places = []
    for topic in topics:
        assert len(topic["title"]) == 2 and all(topic["title"]), topic["id"]
        assert topic["say"], topic["id"]
        if topic.get("quick"):
            assert f"id: '{topic['quick']}'" in hub
            continue
        assert len(topic["answer"]) == 2 and all(topic["answer"]), topic["id"]
        for action in topic["actions"]:
            assert len(action["label"]) == 2 and all(action["label"]), topic["id"]
            places.append(action["go"])
    places += [{"href": h} for h in re.findall(r"'(/admin/[a-z-]+#[a-z_-]+)'\)", hub)]
    for go in places:
        if href := go.get("href"):
            page, _, anchor = href.partition("#")
            assert f'"{page.removeprefix("/admin")}"' in pwa, href
            if not anchor:
                continue
            if section := re.fullmatch(r"settings-section-(\w+)", anchor):
                assert section[1] in sections, href
            else:
                markup = (templates / _PAGE_TEMPLATES[page]).read_text(encoding="utf-8")
                assert f'id="{anchor}"' in markup or re.search(
                    rf'data-[a-z-]*tab="{anchor}"', markup
                ), href
        elif view := go.get("view"):
            assert f"'{view}'" in hub
        elif goal := go.get("goal"):
            assert f"goalId === '{goal}'" in hub, goal
        elif wizard := go.get("wizard"):
            assert f"entry.id === '{wizard}'" in hub or wizard in sheets, wizard
        elif quick := go.get("quick"):
            assert quick in {t.get("quick") for t in topics}
        else:
            assert go.get("diagnose") in {"internet", "site", "device"}, go
    assert "api." not in guide.replace("/api/", "")


_HOUSEHOLD_QUESTIONS = {
    "wifi-change": (
        "jak zmienić hasło do wifi|chcę zmienić hasło do wifi|gdzie zmienić hasło Wi-Fi|"
        "jak zmienić nazwę wifi|jak zmienic haslo do wi-fi|how do I change the wifi password"
    ),
    "wifi-show": "pokaż hasło do wifi|jakie jest hasło do wifi|pokaż kod qr do wifi",
    "wifi-guest": "jak podłączyć gościa do wifi|jak włączyć wifi dla gości",
    "wifi-weak": "słaby zasięg wifi",
    "internet-down": (
        "nie działa internet|dlaczego nie działa internet|czy internet działa|"
        "the internet is not working|net nie działa|nie mam neta|internet się rwie"
    ),
    "internet-slow": "internet wolno działa|sprawdź prędkość internetu",
    "block-site": "jak zablokować stronę",
    "unblock-site": "jak odblokować stronę|jak dodać wyjątek dla strony",
    "bedtime": "jak wyłączyć internet dziecku na noc|ustaw ciszę nocną",
    "limit": (
        "jak ograniczyć czas w internecie dziecku|wyłącz internet dzieciom|"
        "przerwa rodzinna|pauza dla dziecka|przerwa na obiad"
    ),
    "parental": "jak włączyć kontrolę rodzicielską|kontrola rodzicielska",
    "add-device": (
        "jak dodać nowe urządzenie|jak zatwierdzić urządzenie|"
        "chcę wpuścić nowe urządzenie|how do I add a device"
    ),
    "add-person": "jak dodać domownika|jak dodać dziecko",
    "block-device": "jak zablokować urządzenie",
    "rename-device": "jak zmienić nazwę urządzenia",
    "online": "jakie urządzenia są w sieci|kto jest w sieci|kto korzysta z wifi",
    "unknown-device": "czy jest jakieś nieznane urządzenie",
    "safe": "czy moja sieć jest bezpieczna|czy ktoś się włamał",
    "malware": "jak włączyć ochronę przed wirusami|czy router ma antywirusa",
    "ads": "jak zablokować reklamy|zablokuj reklamy|zablokuj reklamy na youtube",
    "adult": "jak zablokować strony dla dorosłych",
    "updates": (
        "jak zaktualizować router|czy są aktualizacje|"
        "jak włączyć automatyczne aktualizacje|how do I update the router"
    ),
    "restart": (
        "jak uruchomić ponownie router|uruchom ponownie router|zrestartuj router|"
        "how do I restart the router"
    ),
    "power-off": "wyłącz router",
    "backup": "jak zrobić kopię zapasową|zrób kopię zapasową",
    "factory-reset": "przywróć ustawienia fabryczne",
    "printer": "jak dodać drukarkę|drukarka nie działa",
    "remote": "jak połączyć się z domem z telefonu|jak włączyć vpn",
    "notifications": "jak włączyć powiadomienia na telefonie|jak włączyć powiadomienia",
    "language": "jak zmienić język",
    "admin-key": "jak zmienić hasło administratora|jak dodać klucz dostępu|zgubiłem klucz",
    "timezone": "jak zmienić strefę czasową",
    "settings": "gdzie są ustawienia",
    "zones": "co to jest strefa",
    "quarantine": "co to jest kwarantanna",
    "vlan-dns": "co to jest vlan|co to jest dns",
    "help": "co potrafisz|pomoc",
    "casting": "jak podłączyć chromecast",
    "camera": "jak podłączyć kamerę",
    "open-port": "jak otworzyć port",
    "static-ip": "jak ustawić stały adres ip",
    "lost-phone": "zgubiłem telefon",
    "blocked": "co zablokowałeś dzisiaj",
    "usage": "kto pobiera najwięcej",
    "study": "tryb nauki",
    "banking": "włącz tarczę bankową",
    "assistant": "jak wyłączyć asystenta",
    "site-broken": "dlaczego strona nie działa|kto zablokował stronę",
    "wifi-down": (
        "wifi nie działa|telefon nie łączy się z wifi|telefon ciągle rozłącza wifi"
    ),
    "wifi-radio": "jak ukryć wifi|zmień kanał wifi|hide wifi",
    "device-down": "dziecko nie ma internetu|telefon nie ma internetu",
    "resume": "jak wznowić internet",
    "bonus": "daj dziecku 30 minut więcej",
    "social": "jak zablokować media społecznościowe",
    "games": "jak zablokować gry",
    "gambling": "zablokuj hazard",
    "ai-services": "zablokuj chatgpt",
    "safesearch": "bezpieczne wyszukiwanie|youtube kids",
    "block-leaks": "blokada nie działa",
    "child-activity": "co robi moje dziecko w internecie|historia przeglądania",
    "requests": "prośba dziecka o odblokowanie",
    "move-device": "przenieś urządzenie",
    "remove-person": "usuń domownika|jak usunąć osobę",
    "person-role": "jak zmienić rolę dziecka",
    "member-login": "jak domownik się loguje",
    "browser": "zainstaluj przeglądarkę gadnet",
    "login-trouble": "nie mogę się zalogować|odzyskaj dostęp|reset password",
    "second-admin": "dodaj drugiego administratora",
    "sessions": "kto jest zalogowany|who is logged in",
    "remote-scam": "ktoś dzwoni i każe zainstalować anydesk",
    "countries": "zablokuj kraj|geo blocking",
    "provider": "zmiana dostawcy internetu|pppoe",
    "tv-console": "jak podłączyć telewizor",
    "switch": "podłączyć switch",
    "health": "temperatura routera",
    "version": "jaka wersja routera",
    "theme": "ciemny motyw",
    "expert": "tryb ekspert",
    "map": "mapa sieci",
    "stats": "pokaż statystyki",
    "alerts": "dostałem alert co to znaczy",
    "message": "jak wysłać wiadomość do domownika",
    "personal-data": "usuń moje dane|rodo",
    "cert-warning": "ostrzeżenie o certyfikacie",
    "ip-address": "jaki mam adres ip",
    "dns-server": "zmień dns",
    "hello": "dzień dobry",
    "thanks": "dziękuję",
    "chameleon-colors": "dlaczego kameleon jest żółty|co oznacza kolor kameleona",
    "connection-rules": "telewizor nie widzi serwera nas|połączenia między strefami",
    "wifi-off": "jak wyłączyć wifi|jak wyłączyć wifi na noc",
    "manage-rules": "jak usunąć regułę|jak wyłączyć regułę",
    "zero-trust": "co to jest zero trust",
    "member-portal": "gdzie jest strona domowników",
}


def test_chameleon_answers_household_questions_without_ai() -> None:
    expected = {
        question: topic
        for topic, questions in _HOUSEHOLD_QUESTIONS.items()
        for question in questions.split("|")
    }
    asked = json.dumps(list(expected), ensure_ascii=False)
    found = _run_guide(
        f"{asked}.map(q => [q, g.matchTopics(q)[0]?.topic.id, g.matchTopics(q)[0]?.cover, g.siteToBlock(q)])"
    )
    wrong = [(q, t) for q, t, _, _ in found if t != expected[q]]
    assert not wrong
    assert not [(q, cover) for q, _, cover, _ in found if cover < 0.6]
    assert not [q for q, _, _, site in found if site]


def test_chameleon_leaves_precise_questions_to_the_assistant() -> None:
    asked = json.dumps(
        [
            "jaki jest adres WAN",
            "czy Kasia ma włączoną ochronę przed wirusami na laptopie",
            "przenieś telewizor do strefy gości",
            "wstrzymaj internet Kasi na godzinę",
            "ile urządzeń jest w strefie IoT",
            "jaki kanał ma wifi",
        ],
        ensure_ascii=False,
    )
    covers = _run_guide(f"{asked}.map(q => g.matchTopics(q)[0]?.cover || 0)")
    assert max(covers) < 0.6
    nearest = _run_guide(
        "['jaki kanał ma wifi', 'wyłącz wifi', 'jak upiec chleb'].map(q => g.nearestTopics(q).map(t => t.id))"
    )
    assert "wifi-radio" in nearest[0]
    assert nearest[1] and all("wifi" in topic for topic in nearest[1])
    assert nearest[2] == ["help"]


def test_chameleon_checks_a_website_that_does_not_work() -> None:
    asked = [
        "youtube nie działa",
        "facebook się nie ładuje",
        "nie otwiera mi się allegro.pl",
        "zablokuj youtube",
        "internet nie działa",
    ]
    found = _run_guide(
        f"{json.dumps(asked, ensure_ascii=False)}.map(q => g.siteNotWorking(q))"
    )
    assert found == ["youtube.com", "facebook.com", "allegro.pl", None, None]


def test_chameleon_reads_the_site_and_the_person_to_block() -> None:
    asked = [
        "jak zablokować tiktoka",
        "zablokuj youtube dziecku",
        "zablokuj youtuba dziecku",
        "zablokuj tik toka",
        "zablokuj fejsa",
        "zablokuj https://www.allegro.pl/oferty Kasi",
        "how do I block tiktok",
        "odblokuj youtube",
        "kto zablokował youtube",
        "zablokuj urządzenie laptop",
    ]
    found = _run_guide(f"{json.dumps(asked, ensure_ascii=False)}.map(g.siteToBlock)")
    assert found == [
        {"domain": "tiktok.com", "rest": ""},
        {"domain": "youtube.com", "rest": "dziecku"},
        {"domain": "youtube.com", "rest": "dziecku"},
        {"domain": "tiktok.com", "rest": ""},
        {"domain": "facebook.com", "rest": ""},
        {"domain": "allegro.pl", "rest": "kasi"},
        {"domain": "tiktok.com", "rest": ""},
        None,
        None,
        None,
    ]


def test_chameleon_reads_the_site_to_unblock() -> None:
    asked = [
        "odblokuj tiktoka",
        "odblokuj youtuba Kasi",
        "unblock allegro.pl",
        "dodaj wyjątek dla youtube",
        "zablokuj tiktoka",
    ]
    found = _run_guide(f"{json.dumps(asked, ensure_ascii=False)}.map(g.siteToUnblock)")
    assert found == [
        {"domain": "tiktok.com", "rest": ""},
        {"domain": "youtube.com", "rest": "kasi"},
        {"domain": "allegro.pl", "rest": ""},
        {"domain": "youtube.com", "rest": ""},
        None,
    ]


def test_hub_friendly_health_messages_cover_all_services() -> None:
    services = [
        "security_monitor",
        "unbound",
        "unbound_resolver",
        "firewall",
        "wifi",
        "dnsmasq",
        "redis",
        "bridges",
    ]
    prelude = "const tr = (pl) => pl;"
    out = _run_hub_js(
        "    function friendlyHealthMessage(",
        "    const isStudyProfile =",
        prelude,
        f"JSON.stringify({json.dumps(services)}.map(k => [k, friendlyHealthMessage(k, 'SENTINEL')]))",
    )
    rows = dict(json.loads(out))
    for key in services:
        assert "SENTINEL" not in rows[key], key
        assert "Zaawansowane → Zasilanie" not in rows[key], key


def test_hub_goal_remark_explains_the_map() -> None:
    prelude = (
        "const tr = (pl) => pl; const getHealthSummary = () => ({ degradedChecks: [] });"
        "const welcomeGreeting = () => 'GREETING';"
    )
    out = _run_hub_js(
        "    function goalRemark(goalId) {",
        "    function loadWebAuthn()",
        prelude,
        "JSON.stringify(goalRemark('map'))",
    )
    remark = json.loads(out)
    assert remark != "GREETING"
    assert "Mapa" in remark


def test_hub_welcome_lines_match_status_and_gate_kids_tips() -> None:
    prelude = """
    const tr = (pl) => pl;
    const plForm = (n, one) => one;
    const NEWS_TTL_MS = 600000;
    const hubNews = { item: null };
    const CHAMELEON_FACTS = [['fact', 'fact']];
    const getHealthSummary = () => ({ degradedChecks: [], wanOffline: false, anomalies: 2 });
    const setupWifiText = () => null;
    const updateServerText = () => ({ full: 'Brak połączenia z serwerem aktualizacji.' });
    const serviceName = k => k;
    const serviceLevel = () => 'decision';
    const friendlyHealthMessage = k => k;
    const showServiceFix = () => {};
    const openDiagnose = () => {};
    const openWifiSettings = () => {};
    const openPanelPage = () => {};
    const showNetworkEvents = () => {};
    const openNotificationDetail = () => {};
    const switchView = () => {};
    const openSheet = () => {};
    const malwareOff = () => false;
    const busiestDevice = () => null;
    const wifiWording = () => ({ guest: { status: { active: false } } });
    const resolveUserPreset = u => u.preset;
    const isStudyProfile = () => false;
    const state = {
        homeReady: true,
        notifications: { items: [] },
        users: [{ username: 'anna', preset: 'adult' }],
        access: { rules: [] },
        dashboard: { dns_summary: {} },
        devices: [],
        wifi: { networks: [] },
        updates: { pending: true },
        backup: { nightly: { ok: false } },
    };
    """
    out = _run_hub_js(
        "    function welcomeLines(",
        "    let welcomeTimer =",
        prelude,
        "JSON.stringify(welcomeLines({ urgent: 0, onSelect: () => {} }).map(l => l.text))",
    )
    texts = json.loads(out)
    assert any("serwerem aktualizacji" in t for t in texts)
    assert any("nietypowe zdarzenie" in t for t in texts)
    assert any("kopia zapasowa" in t for t in texts)
    assert any("nowa wersja systemu" in t for t in texts)
    assert not any("ciszę nocną" in t for t in texts)
    assert not any("tryb nauki" in t for t in texts)
    assert any("Włącz im osobne Wi-Fi" in t for t in texts)


def test_mascot_blink_skips_stroked_and_perch_wave_wags() -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    script = (HUB_STATIC / "js" / "dashboard-hub-mascot.js").read_text(encoding="utf-8")
    harness = r"""
    const makeClasses = () => {
        const set = new Set();
        return {
            add: (...c) => c.forEach(x => set.add(x)),
            remove: (...c) => c.forEach(x => set.delete(x)),
            contains: c => set.has(c),
            toggle: (c, v) => (v ? set.add(c) : set.delete(c)),
            _set: set,
        };
    };
    const makeEl = (tag, cls = '') => {
        const classes = makeClasses();
        cls.split(/\s+/).filter(Boolean).forEach(c => classes.add(c));
        const node = {
            tagName: tag.toUpperCase(),
            classList: classes,
            get className() { return [...classes._set].join(' '); },
            set className(val) {
                classes._set.clear();
                String(val || '').split(/\s+/).filter(Boolean).forEach(c => classes.add(c));
            },
            dataset: {},
            style: { setProperty() {}, removeProperty() {}, getPropertyValue() { return ''; } },
            isConnected: true,
            offsetParent: {},
            offsetWidth: 100,
            children: [],
            setAttribute() {},
            append(...xs) { this.children.push(...xs); },
            addEventListener() {},
            querySelector() { return null; },
            closest() { return null; },
            getBoundingClientRect() { return { left: 0, top: 0, right: 100, bottom: 100, width: 100, height: 100 }; },
        };
        return node;
    };
    const window = {
        matchMedia: () => ({ matches: false, addEventListener() {} }),
        addEventListener() {},
    };
    const document = {
        currentScript: { src: 'http://localhost/static/js/dashboard-hub-mascot.js?v=1' },
        body: { dataset: { mascotBase: '/m' } },
        documentElement: { addEventListener() {} },
        createElement: makeEl,
    };
    const location = { href: 'http://localhost/admin' };
    class Image { addEventListener() {} }
    const requestAnimationFrame = () => 1;
    const cancelAnimationFrame = () => {};
    const performance = { now: () => 0 };
    const Node = function() {};
    const sessionStorage = { getItem: () => '1', setItem() {} };
    eval(require('fs').readFileSync(0, 'utf8'));
    const M = window.GadnetHubMascot;
    const perch = M.build('perch');
    perch.classList.add('is-stroked');
    M.blink();
    const blinkedWhileStroked = perch.classList.contains('is-blinking');
    M.wave();
    const perchWagged = perch.classList.contains('is-wagging');
    const perchWaved = perch.classList.contains('is-waving');
    console.log(JSON.stringify({ blinkedWhileStroked, perchWagged, perchWaved }));
    """
    done = subprocess.run(
        [node, "-e", harness],
        input=script,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=30,
    )
    assert json.loads(done.stdout) == {
        "blinkedWhileStroked": False,
        "perchWagged": True,
        "perchWaved": False,
    }


@pytest.mark.parametrize(
    ("backup", "expected"),
    [
        ("null", "Sprawdzam"),
        ("false", "Nie udało się odczytać"),
        ("{ running: true }", "właśnie się tworzy"),
        ("{ nightly: { ok: true, at: 1 } }", "Ostatnia kopia: T"),
        ("{ nightly: { ok: false } }", "się nie udała"),
        ("{ nightly: { ok: true }, run_error: 'x' }", "się nie udała"),
        ("{ nightly: null }", "Nie ma jeszcze"),
    ],
)
def test_hub_backup_sentence_never_hides_a_failure(backup: str, expected: str) -> None:
    out = _run_hub_js(
        "    function backupSummary(",
        "    // One sentence and one button that opens",
        "const tr = pl => pl; const formatDateTimeShort = () => 'T';",
        f"backupSummary({backup}).text",
    )
    assert expected in out


def test_hub_sheets_choose_who_safe_search_and_ai_limits_apply_to() -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    out = subprocess.run(
        [node, str(ROOT / "tests/js/hub_target_sheets_harness.cjs")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert out.returncode == 0, out.stderr


def test_hub_explains_network_events_and_closes_them() -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    out = subprocess.run(
        [node, str(ROOT / "tests/js/hub_network_events_harness.cjs")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )
    assert out.returncode == 0, out.stderr


def test_preview_count_matches_the_open_event_list(preview_server) -> None:
    base_url, _ = preview_server
    _, alerts = _json_req(base_url, "GET", "/admin/api/anomaly/alerts?limit=500")
    st, _ = _json_req(
        base_url, "POST", f"/admin/api/anomaly/alerts/{alerts[0]['id']}/resolve"
    )
    assert st == 200
    _, left = _json_req(base_url, "GET", "/admin/api/anomaly/alerts?limit=500")
    assert [a["id"] for a in left] == [a["id"] for a in alerts[1:]]


def test_preview_stores_safe_search_and_ai_rules(preview_server) -> None:
    base_url, _ = preview_server
    st, _ = _json_req(
        base_url,
        "PUT",
        "/admin/api/dns-filter/settings",
        {"safe_search_device_uuids": ["aa:00:00:00:00:02"]},
    )
    assert st == 200
    _, doc = _json_req(base_url, "GET", "/admin/api/dns-filter/settings")
    assert doc["settings"]["safe_search_device_uuids"] == ["aa:00:00:00:00:02"]
    rule = {"scope": "all", "target": None, "mode": "block_all", "enabled": True}
    for _ in range(2):
        st, _ = _json_req(base_url, "PUT", "/admin/api/ai-access/rules", rule)
        assert st == 200
    _, doc = _json_req(base_url, "GET", "/admin/api/ai-access")
    assert [r["mode"] for r in doc["rules"]] == ["block_all"]


def test_hub_keeps_the_session_alive_like_every_other_page() -> None:
    render = create_templates("pl").get_template("admin_dashboard_hub.html").render
    live = render(hub_preview=False)
    assert 'data-admin-session="true"' in live
    order = ["catalog.js", "i18n.js", "shared-auth.js", "lock-screen.js", "hub.js"]
    assert [live.index(name) for name in order] == sorted(map(live.index, order))
    assert "shared-auth.js" not in render(hub_preview=True)


@pytest.mark.parametrize(
    ("answers", "recover", "expected"),
    [
        ([[401, {}], [200, {"ok": 1}]], True, ["ok", 2, None]),
        (
            [[403, {"login_url": "/auth/login"}], [200, {"ok": 1}]],
            True,
            ["ok", 2, None],
        ),
        (
            [[401, {}]],
            False,
            [
                "expired",
                1,
                "/auth/login?reason=session_expired&redirect=%2Fadmin%3Fview%3Dhub",
            ],
        ),
        ([[401, {}]], "indeterminate", ["busy", 1, None]),
        (
            [[401, {}], [401, {}]],
            True,
            [
                "expired",
                2,
                "/auth/login?reason=session_expired&redirect=%2Fadmin%3Fview%3Dhub",
            ],
        ),
        ([[403, {"detail": "no"}]], True, ["no", 1, None]),
        (
            [[401, {"detail": {"step_up_required": True, "message": "verify"}}]],
            True,
            ["verify", 1, None],
        ),
    ],
)
def test_hub_renews_the_session_before_asking_to_sign_in(
    answers: list, recover: Any, expected: list
) -> None:
    prelude = f"""
    const answers = {json.dumps(answers)}; let calls = 0, went = null;
    const isPreview = false, csrfToken = () => '';
    const tr = (pl, en) => en.startsWith('Your session') ? 'expired' : en.startsWith('The router') ? 'busy' : en;
    const window = {{
        location: {{ origin: 'https://r', pathname: '/admin', search: '?view=hub', assign: u => {{ went = u.replace('https://r', ''); }} }},
        SharedAuthService: {{ getInstance: () => ({{ recoverSession: async () => {json.dumps(recover)} }}) }},
    }};
    const fetch = async () => {{ const [status, body] = answers[calls++]; return {{ status, ok: status === 200, json: async () => body }}; }};
    """
    out = _run_hub_js(
        "    // The session ended: renew it",
        "    const api = {",
        prelude,
        "(request('GET', '/x').then(() => 'ok', e => e.message)"
        ".then(r => console.log(JSON.stringify([r, calls, went]))), '')",
    )
    assert json.loads(out.splitlines()[-1]) == expected


def test_mascot_hover_does_not_tickle_swing_and_supports_look_target() -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    script = (HUB_STATIC / "js" / "dashboard-hub-mascot.js").read_text(encoding="utf-8")
    css = (HUB_STATIC / "css" / "dashboard-hub.css").read_text(encoding="utf-8")

    assert "rotate: calc(var(--lean, 0) * 3deg)" not in css
    assert ".hub-mascot.is-hovered .hub-mascot-rig" in css
    assert "animation-play-state: paused;" in css

    harness = r"""
    const listeners = {};
    const makeClasses = () => {
        const set = new Set();
        return {
            add: (...c) => c.forEach(x => set.add(x)),
            remove: (...c) => c.forEach(x => set.delete(x)),
            contains: c => set.has(c),
            toggle: (c, v) => (v ? set.add(c) : set.delete(c)),
            _set: set,
        };
    };
    class Node {}
    class Element extends Node {}
    const makeEl = (tag, cls = '') => {
        const classes = makeClasses();
        cls.split(/\s+/).filter(Boolean).forEach(c => classes.add(c));
        const node = new Element();
        Object.assign(node, {
            tagName: tag.toUpperCase(),
            classList: classes,
            dataset: {},
            style: { setProperty() {}, removeProperty() {}, getPropertyValue() { return ''; } },
            isConnected: true,
            offsetParent: {},
            offsetWidth: 100,
            children: [],
            setAttribute() {},
            append(...xs) { this.children.push(...xs); },
            addEventListener() {},
            querySelector() { return null; },
            closest() { return null; },
            contains(other) { return other === this || this.children.includes(other); },
            getBoundingClientRect() { return { left: 0, top: 0, right: 200, bottom: 200, width: 200, height: 200 }; },
        });
        return node;
    };
    const rafQueue = [];
    const window = {
        matchMedia: () => ({ matches: false, addEventListener() {} }),
        addEventListener(type, fn) { (listeners[type] ||= []).push(fn); },
    };
    const document = {
        currentScript: { src: 'http://localhost/static/js/dashboard-hub-mascot.js?v=1' },
        body: { dataset: { mascotBase: '/m' } },
        documentElement: { addEventListener() {} },
        createElement: makeEl,
    };
    const location = { href: 'http://localhost/admin' };
    class Image { addEventListener() {} }
    const requestAnimationFrame = fn => { rafQueue.push(fn); return rafQueue.length; };
    const cancelAnimationFrame = () => {};
    let nowMs = 1000;
    const performance = { now: () => nowMs };
    const sessionStorage = { getItem: () => '1', setItem() {} };
    eval(require('fs').readFileSync(0, 'utf8'));
    const M = window.GadnetHubMascot;
    const stand = M.build('stand');
    // Move pointer repeatedly over the belly region (fx=0.45, fy=0.72).
    for (const y of [120, 150, 180, 120, 180]) {
        nowMs += 50;
        for (const fn of listeners.pointermove || []) {
            fn({ clientX: 90, clientY: y, target: stand, pointerType: 'mouse' });
        }
        const batch = rafQueue.splice(0);
        for (const cb of batch) cb(nowMs);
    }
    const tickledOnHover = stand.classList.contains('is-tickled');
    M.react('belly');
    const tickledOnExplicitCall = stand.classList.contains('is-tickled');
    const target = makeEl('button');
    M.setLookTarget(target);
    M.setLookTarget(null);
    console.log(JSON.stringify({ tickledOnHover, tickledOnExplicitCall, hasLookTarget: typeof M.setLookTarget === 'function' }));
    process.exit(0);
    """
    done = subprocess.run(
        [node, "-e", harness],
        input=script,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=30,
    )
    assert json.loads(done.stdout) == {
        "tickledOnHover": False,
        "tickledOnExplicitCall": True,
        "hasLookTarget": True,
    }


def test_hub_ui_hints_are_bilingual_and_match_template_keys() -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    guide = (HUB_STATIC / "js" / "dashboard-hub-guide.js").read_text(encoding="utf-8")
    html = HUB_TEMPLATE.read_text(encoding="utf-8")
    html_keys = sorted(set(re.findall(r'data-hub-hint="([^"]+)"', html)))
    assert html_keys
    js_keys = set()
    for name in (
        "dashboard-hub.js",
        "dashboard-hub-wizards.js",
        "dashboard-hub-settings.js",
    ):
        source = (HUB_STATIC / "js" / name).read_text(encoding="utf-8")
        js_keys |= set(re.findall(r"hubHint = '([a-z-]+:[a-z_-]+)'", source))
        js_keys |= set(re.findall(r"hinted\([\s\S]*?, '([a-z-]+:[a-z_-]+)'\)", source))
    assert js_keys

    done = subprocess.run(
        [
            node,
            "-e",
            "const window={};eval(require('fs').readFileSync(0,'utf8'));"
            "const g=window.GadnetHubGuide;"
            "console.log(JSON.stringify({keys:Object.keys(g.UI_HINTS),entries:g.UI_HINTS,"
            "samplePl:g.getUiHint('goal:decisions',true),sampleEn:g.getUiHint('goal:decisions',false),"
            "resolved:Object.fromEntries(Object.keys(g.UI_HINTS).map(k=>[k,[g.getUiHint(k,true),g.getUiHint(k,false)]]))}));",
        ],
        input=guide,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=30,
    )
    data = json.loads(done.stdout)
    hints = data["entries"]
    assert data["samplePl"]["title"] and data["samplePl"]["body"]
    assert data["sampleEn"]["title"] and data["sampleEn"]["body"]
    for key in html_keys:
        assert key in hints, f"Template references missing UI hint key: {key}"
    for key in sorted(js_keys):
        assert key in hints, f"Script references missing UI hint key: {key}"
    for key, val in hints.items():
        for field in ("title", "body"):
            pair = val[field]
            assert len(pair) == 2 and all(
                isinstance(s, str) and s.strip() for s in pair
            ), f"{key}.{field}"
    for key, (pl, en) in data["resolved"].items():
        for field in ("title", "body", "todo", "how"):
            assert pl[field].strip() and en[field].strip(), f"{key}.{field}"
        assert pl["todo"] != en["todo"], f"{key}.todo is not translated"


def test_hub_basic_view_fixes() -> None:
    html = HUB_TEMPLATE.read_text(encoding="utf-8")
    hub_js = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")
    wizards_js = (HUB_STATIC / "js" / "dashboard-hub-wizards.js").read_text(
        encoding="utf-8"
    )

    assert 'id="hub-home-stage" role="tabpanel"' in html
    assert 'id="hub-guide-dock"' in html
    assert 'id="hub-guide-hints-toggle"' in html
    assert 'id="hub-home-refresh-btn"' in html
    assert 'id="hub-home-freshness"' in html
    assert "strefa z innymi uprawnieniami" in html

    assert (
        "if (rule.learn) actions.append(pill(tr('Tylko podgląd', 'Preview only')"
        in hub_js
    )
    assert "if (rule.learn) actions.append(pill(tr('Tryb nauki'" not in hub_js
    assert "tarczą DNS" not in wizards_js

    assert "byId('hub-home-headline')" in hub_js
    assert "homeDot.dataset.state = 'danger'" in hub_js

    assert not re.search(r"\.innerHTML\s*=", hub_js)


def test_hub_bubbles_have_fixed_height_and_welcome_pagination() -> None:
    html = HUB_TEMPLATE.read_text(encoding="utf-8")
    css = (HUB_STATIC / "css" / "dashboard-hub.css").read_text(encoding="utf-8")
    hub_js = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")

    assert "height: 168px;" in css
    assert css.count("height: 156px;") >= 2
    assert "-webkit-line-clamp: 3" not in css
    assert ".hub-welcome-progress" in css
    assert ".hub-welcome-page-btn" in css
    assert ".hub-welcome-page-count" in css
    assert ".hub-welcome-countdown" in css
    assert ".hub-welcome-auto-btn" in css
    assert ".hub-perch-bubble-foot" in css

    for el_id in (
        "hub-guided-tip-prev",
        "hub-guided-tip-next",
        "hub-guided-tip-count",
        "hub-guide-dock-prev",
        "hub-guide-dock-next",
        "hub-guide-dock-count",
    ):
        assert el_id in html
        assert el_id in hub_js

    for cls in (
        "hub-welcome-progress",
        "hub-welcome-progress-bar",
        "hub-welcome-pager",
        "hub-welcome-page-btn",
        "hub-welcome-page-count",
        "hub-welcome-countdown",
        "hub-welcome-auto-btn",
    ):
        assert cls in hub_js
    assert "gadnet-hub-welcome-auto" in hub_js
    assert "Następna za" in hub_js
    assert "setProgressPct" in hub_js
    assert "isWrap" in hub_js
    assert "CONTEXT_HINT_KEYS" in hub_js
    assert "clearPendingHint" in hub_js
    assert "lastContextKey" in hub_js
    assert "matches(':focus-visible')" in hub_js
    assert "syncGuideDock(true)" in hub_js
    assert (
        "control: tr('Zatrzymaj lub ogranicz internet', 'Pause or limit internet')"
        in hub_js
    )
    assert 'id="hub-guide-dock-kicker"></span>' in html
    assert 'id="hub-guided-live-tip-kicker"></span>' in html


def test_hub_hints_paginate_wait_for_data_and_answer_touch() -> None:
    hub_js = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")
    html = HUB_TEMPLATE.read_text(encoding="utf-8")

    assert "function paginateHint(box, hint)" in hub_js
    assert "probe.remove();" in hub_js
    assert "Co zrobić:" in hub_js and "Jak to działa:" in hub_js
    assert "closest('[data-hint-surface]')" in hub_js
    assert 'data-hint-surface="guided"' in html and 'data-hint-surface="dock"' in html
    assert 'id="hub-guided-live-tip" aria-live' not in html
    assert "aria-describedby" in hub_js and "hub-hint-sr" in hub_js
    assert "LONG_PRESS_MS = 500" in hub_js
    assert "e.stopImmediatePropagation();" in hub_js
    assert "state.homeReady = true;" in hub_js
    assert "HOME_READY_FALLBACK_MS" in hub_js
    assert "if (headlineEl && ready)" in hub_js
    assert "const jump = wasLoading || (first.kind === 'alert'" in hub_js
    assert "if (!hintKeyVisible(key)) continue;" in hub_js
    css = (HUB_STATIC / "css" / "dashboard-hub.css").read_text(encoding="utf-8")
    assert "html { scrollbar-gutter: stable; }" in css
    assert "standIn: true" in hub_js
    assert "dots.hidden = lines.length > WELCOME_MAX_DOTS;" in hub_js
    assert "autoBtn.style.visibility" in hub_js and "autoBtn.hidden" not in hub_js
    assert "sublineEl.offsetHeight > room" in hub_js
    assert "'updates'," in hub_js.split("const CACHED_KEYS")[1].split("];")[0]
    assert "trusted: ['Strefa domowa', 'Home zone'," in hub_js
    assert "Wpuść do Domowników" not in hub_js


def test_hub_chameleon_shares_the_title_card_outside_start() -> None:
    html = HUB_TEMPLATE.read_text(encoding="utf-8")
    hub_js = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")

    for view in ("home", "rules", "stats"):
        section = html.split(f'id="hub-view-{view}"')[1].split("</section>")[0]
        assert section.count("hub-view-head-text") == 1, view
    assert 'class="hub-home-only hub-guide-dock"' in html
    assert "placeGuideDock(dock);" in hub_js
    assert ".hub-view-head`" in hub_js


def _audit_event_codes() -> set[str]:
    codes: set[str] = set()
    for path in (ROOT / "router" / "api").rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        if "event_type" not in source:
            continue
        for node in ast.walk(ast.parse(source)):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "attr", getattr(node.func, "id", ""))
            if not re.search(r"audit|log_security_event|enqueue_security", name):
                continue
            codes |= {
                kw.value.value
                for kw in node.keywords
                if kw.arg == "event_type"
                and isinstance(kw.value, ast.Constant)
                and isinstance(kw.value.value, str)
            }
    return codes


def test_hub_events_describe_every_audit_code_in_plain_words() -> None:
    codes = sorted(_audit_event_codes())
    assert len(codes) > 200
    data = json.loads(
        _run_hub_js(
            "    const hubEvents = window.GadnetHubEvents;",
            "    const EVENT_TITLE_RULES",
            _HUB_EVENTS_PRELUDE,
            f"JSON.stringify({json.dumps(codes)}.map(c => [c, hubEvents.describe(c)]))",
        )
    )
    for code, info in data:
        assert info, code
        assert info["kind"] in "SCBWFAI", code
        for pl, en in (info["title"], info["meaning"]):
            assert pl.strip() and en.strip() and pl != en, code
            assert "_" not in pl + en, code


_ACTIVITY_PRELUDE = _HUB_EVENTS_PRELUDE + """
const tr = (pl, en) => en;
const zoneLabel = z => `Zone ${z}`;
const resolveEventDeviceMac = () => null;
const humanEventTitle = text => text;
const row = (event_type, extra = {}) => ({
    event_id: `${event_type}-${extra.timestamp}`, event_type, severity: 'medium',
    record_kind: 'security_event', username: 'admin', timestamp: '2026-12-25T10:00:00Z', ...extra,
});
"""


def _activity(audit: str, dashboard: str = "[]") -> list[dict]:
    return json.loads(
        _run_hub_js(
            "    const hubEvents = window.GadnetHubEvents;",
            "    const EVENT_TITLE_RULES",
            _ACTIVITY_PRELUDE
            + f"const state = {{audit: {audit}, dashboard: {{recent_activity: {dashboard}}}}};"
            + _hub_slice(
                "    function activityEvents() {", "    function activityBadge("
            ),
            "JSON.stringify(mergeRepeats(activityEvents()))",
        )
    )


def _hub_slice(start: str, end: str) -> str:
    script = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")
    begin = script.index(start)
    return script[begin : script.index(end, begin)]


def test_hub_activity_sorts_real_router_rows_into_the_filters() -> None:
    events = _activity(
        "[row('zone_created'), row('auth_failure', {timestamp: '2026-12-25T09:00:00Z'}),"
        " row('dhcp_lease_issued', {timestamp: '2026-12-25T08:00:00Z'})]"
    )
    assert [e["sort"] for e in events] == ["C", "W", "A"]
    assert events[0]["title"] == "Zone created"


def test_hub_activity_merges_repeats_and_the_dashboard_copy() -> None:
    events = _activity(
        "[row('auth_failure'), row('auth_failure', {timestamp: '2026-12-25T09:58:00Z'})]",
        "[{event_id: 'auth_failure-2026-12-25T10:00:00Z', event_type: 'auth_failure',"
        " timestamp: '2026-12-25T10:00:00Z', username: 'admin', count: 2}]",
    )
    assert len(events) == 1
    assert events[0]["count"] == 2
    assert events[0]["firstTimestamp"] == "2026-12-25T09:58:00Z"


def test_hub_activity_links_to_the_full_log() -> None:
    html = HUB_TEMPLATE.read_text(encoding="utf-8")
    section = html.split('id="hub-audit-title"')[1].split("</section>")[0]
    assert 'href="/admin/audit-logs"' in section
    url = _run_hub_js(
        "    const hubEvents = window.GadnetHubEvents;",
        "    const EVENT_TITLE_RULES",
        _HUB_EVENTS_PRELUDE,
        "hubEvents.logUrl('ssh_login', '2026-12-25T10:00:30Z')",
    )
    assert url.startswith("/admin/audit-logs?event=ssh_login&from=2026-12-25T10")


@pytest.mark.parametrize(
    ("actions", "kind"),
    [
        ("{move_to_isolation: 'ok', drop_rule: 'rule-1'}", "B"),
        ("{move_to_isolation: 'ok', drop_rule: 'error:nft'}", "W"),
        ("{move_to_isolation: 'error:X', drop_rule: 'rule-1'}", "W"),
        ("{move_to_isolation: 'ok', drop_rule: 'disabled', rollback: 'ok'}", "W"),
        ("null", "W"),
    ],
)
def test_hub_activity_says_stopped_only_when_the_block_worked(
    actions: str, kind: str
) -> None:
    events = _activity(
        f"[row('threat_enforcement_applied', {{details: {{actions: {actions}}}}})]"
    )
    assert events[0]["sort"] == kind


_LIVE_PRELUDE = """
let now = 1e6; Date.now = () => now;
const reads = [], drawn = [], sources = [], on = {}, timers = [], ticks = [];
globalThis.setTimeout = (fn, ms) => { timers.push([fn, ms]); return timers.length; };
globalThis.setInterval = fn => ticks.push(fn);
globalThis.document = { hidden: false, activeElement: null, addEventListener: (n, fn) => { on[n] = fn; } };
globalThis.window = { addEventListener: (n, fn) => { on[n] = fn; }, EventSource: class {
    constructor(url) { this.url = url; this.on = {}; sources.push(this); }
    addEventListener(n, fn) { this.on[n] = fn; }
} };
const cmdDialog = { open: false };
let sheetHidden = 'true';
const byId = () => ({ getAttribute: () => sheetHidden });
const CRITICAL_KEYS = new Set();
const refreshSpecs = () => [['audit'], ['trafficDestinations']];
const settleSpecs = async specs => { reads.push(specs.map(([k]) => k).join()); return { byKey: { audit: {} }, failed: [] }; };
const applyResults = () => {}, saveCachedState = () => {};
const publish = () => drawn.push(now);
const settle = () => new Promise(r => setImmediate(r));
"""


def _run_live(steps: str) -> dict:
    return json.loads(
        _run_hub_js(
            "    // --- Data kept fresh in the background ---",
            "    window.addEventListener('pagehide'",
            _LIVE_PRELUDE,
            "''); (async () => {" + steps + "})(",
        )
    )


def test_hub_listens_to_the_named_events_the_router_sends() -> None:
    out = _run_live(
        "connectEvents(); const s = sources[0]; s.on.audit_event(); s.on.device_added();"
        "timers[0][0](); await settle();"
        "console.log(JSON.stringify({url: s.url, timers: timers.length, wait: timers[0][1], reads, drawn: drawn.length}))"
    )
    channels = set(out["url"].split("channels=")[1].split(","))
    source = (ROUTER_API / "admin/routes/websocket.py").read_text(encoding="utf-8")
    allowed = source.split("ALLOWED_CHANNELS: frozenset[str]")[1].split("\n)")[0]
    assert channels <= set(re.findall(r'"([a-z]+)"', allowed))
    assert "audit" in channels
    assert out["timers"] == 1 and out["wait"] >= 1500
    assert out["reads"] == ["audit"]
    assert out["drawn"] == 1


def test_hub_reads_again_by_itself_but_not_under_an_open_window() -> None:
    out = _run_live(
        "const tick = async ms => { now += ms; ticks[0](); await settle(); };"
        "await tick(30000); const early = reads.length;"
        "await tick(31000); const due = reads.length;"
        "sheetHidden = 'false'; await tick(61000); const sheet = reads.length;"
        "sheetHidden = 'true'; document.hidden = true; await tick(61000); const hidden = reads.length;"
        "document.hidden = false; on.visibilitychange(); await settle();"
        "console.log(JSON.stringify({early, due, sheet, hidden, back: reads.length}))"
    )
    assert out == {"early": 0, "due": 1, "sheet": 1, "hidden": 1, "back": 2}


@pytest.mark.parametrize(
    ("tag", "label", "note"),
    [
        ("gadnet-src-f999e7dc-3e79", "Ads & trackers", "List: AdGuard DNS filter"),
        (
            "gadnet-src-f999e7dc-3e79-as-block",
            "Ads & trackers",
            "List: AdGuard DNS filter",
        ),
        ("gadnet-src-mine", "Other blocking lists", "List: My list"),
        ("gadnet-src-gone", "Other blocking lists", "A list no longer in the settings"),
        ("gadnet-zone-kids", "Websites you blocked", "Zone: kids"),
        ("gadnet-user-anna", "Websites you blocked", "Person: Anna"),
        ("gadnet-device-aabbccddeeff", "Websites you blocked", "Device: Tablet"),
        ("gadnet-phishing", "Scams & malware", None),
        ("gadnet-something-new", "Other blocking lists", ""),
    ],
)
def test_hub_block_reasons_never_show_a_list_id(
    tag: str, label: str, note: str | None
) -> None:
    info = json.loads(
        _run_hub_js(
            "    const QUICK_CATEGORIES = [",
            "    async function loadZoneDnsConfigs() {",
            "const tr = (pl, en) => en; const zoneLabel = z => z;"
            "const macKey = m => m.toLowerCase(); const ownerLabel = () => 'Anna';"
            "const state = {users: [{username: 'anna'}],"
            " devices: [{mac_address: 'AA:BB:CC:DD:EE:FF', name: 'Tablet'}], dns: {sources: ["
            "{source_id: 'f999e7dc-3e79', name: 'AdGuard DNS filter', category: 'custom',"
            " catalog_id: 'adguard-dns-filter'},"
            "{source_id: 'mine', name: 'My list', category: 'custom', url: 'x'}]}};",
            f"JSON.stringify(blockListInfo({json.dumps(tag)}))",
        )
    )
    assert info["label"] == label
    if note is not None:
        assert info["note"] == note
    assert "gadnet-" not in info["label"] + info["note"]


def test_hub_internet_use_names_services_not_addresses() -> None:
    items = [
        {"ip": "203.0.113.61", "domain": None, "class": "internet"},
        {"ip": "172.66.171.139", "domain": "172.66.171.139", "class": "internet"},
        {"ip": "104.20.39.210", "domain": "a104-20-39-210.deploy.x.net"},
        {"ip": "151.101.130.132", "domain": "cdn.fastly.net"},
        {"ip": "1.2.3.4", "domain": "rr3.googlevideo.com", "class": "internet"},
        {"ip": "1.2.3.5", "domain": "www.youtube.com", "class": "internet"},
        {"ip": "1.2.3.6", "domain": "www.wp.pl", "class": "internet"},
        {"ip": "192.168.1.5", "domain": "nas.lan", "class": "local"},
    ]
    state = {
        "devices": [{"mac_address": "AA:BB:CC:DD:EE:FF", "name": "Tablet"}],
        "trafficDestinations": {
            "items": items,
            "top_talkers": [
                {"device_id": "aa:bb:cc:dd:ee:ff", "total_bytes": 10},
                {"device_id": "ip:192.168.1.7", "total_bytes": 5},
                {"device_id": "x", "total_bytes": 0},
            ],
        },
    }
    out = json.loads(
        _run_hub_js(
            "    // Several names of one service, as people call it.",
            "    const USE_COLORS = [",
            "const tr = (pl, en) => en; const macKey = m => m.toLowerCase();"
            f"const state = {json.dumps(state)};",
            "JSON.stringify({s: topServices(), u: internetUsers().map(u => u.name)})",
        )
    )
    assert out["s"] == {"names": ["YouTube", "wp.pl"], "unnamed": 4}
    assert out["u"] == ["Tablet", "Unknown device"]


def test_hub_reads_internet_traffic_of_the_stated_period() -> None:
    script = (HUB_STATIC / "js" / "dashboard-hub.js").read_text(encoding="utf-8")
    assert "/traffic-destinations?types=internet&hours=24" in script
    html = HUB_TEMPLATE.read_text(encoding="utf-8")
    for host, link in (
        ("hub-stats-internet-use", "/admin/traffic-destinations"),
        ("hub-stats-ai-use", "/admin/ai-access"),
    ):
        card = html.split(f'id="{host}"')[0].rsplit("<article", 1)[1]
        assert f'href="{link}"' in card
