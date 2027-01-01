from __future__ import annotations

import json
import re
import sys
import threading
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
PREVIEW_DIR = ROOT / "dev/dashboard-preview"
JS = ROOT / "router/api/static/js/admin-federation.js"
if str(PREVIEW_DIR) not in sys.path:
    sys.path.insert(0, str(PREVIEW_DIR))

import preview_federation  # noqa: E402
from preview_server import PreviewHandler, create_templates  # noqa: E402
from preview_state import LocalPreviewStore  # noqa: E402


def _render(language: str = "en") -> str:
    return (
        create_templates(language)
        .get_template("admin_federation.html")
        .render(current_page="federation", csrf_token="t", asset_version="test")
    )


def test_every_element_the_script_looks_up_is_on_the_page() -> None:
    html = _render()
    ids = set(re.findall(r'\bid="([^"]+)"', html))
    wanted = set(re.findall(r"\$\('([a-z0-9-]+)'\)", JS.read_text(encoding="utf-8")))
    assert wanted, "no lookups found in admin-federation.js"
    assert sorted(wanted - ids) == []


STEPS = {
    "overview": ["fed-map-title"],
    "identity": ["fed-router-title"],
    "connect": ["fed-verify-title", "fed-answer-title"],
    "terms": ["fed-routers-title", "fed-terms-title", "fed-offer-in-title"],
    "services": ["fed-links-title", "fed-calls-title"],
    "fleets": ["fed-join-title", "fed-passports-title", "fed-fleets-title"],
}


def _panels(html: str) -> dict[str, str]:
    found = re.findall(
        r'<section class="federation-step" id="fed-step-([a-z]+)"([^>]*)>(.*?)\n    </section>',
        html,
        re.DOTALL,
    )
    return {name: attrs + body for name, attrs, body in found}


def test_steps_in_order_each_card_in_its_own_step() -> None:
    html = _render()
    tabs = re.findall(r'role="tab"[^>]*data-step="([a-z]+)"', html)
    assert tabs == list(STEPS)
    panels = _panels(html)
    assert list(panels) == list(STEPS)
    for step, titles in STEPS.items():
        for title in titles:
            assert f'id="{title}"' in panels[step], (step, title)
    assert 'id="fed-request-btn"' in panels["fleets"]
    assert 'id="fed-request-btn"' not in panels["identity"]


def test_only_the_first_step_shows_before_the_script_runs() -> None:
    panels = _panels(_render())
    visible = [
        name
        for name, body in panels.items()
        if " hidden>" not in body.split("\n", 1)[0] + ">"
    ]
    assert visible == ["overview"]


def test_back_and_next_buttons_point_at_real_steps() -> None:
    html = _render()
    targets = re.findall(r'data-goto="([a-z]+)"', html)
    assert targets and set(targets) <= set(STEPS)
    panels = _panels(html)
    order = list(STEPS)
    for i, step in enumerate(order):
        goes = re.findall(r'data-goto="([a-z]+)"', panels[step])
        expected = ([order[i - 1]] if i else []) + (
            [order[i + 1]] if i + 1 < len(order) else []
        )
        assert goes == expected, step


def test_map_strings_are_translated_in_polish() -> None:
    html = _render("pl")
    assert "Mapa połączeń" in html
    i18n = json.loads(
        re.search(r'id="fed-i18n"[^>]*>(.*?)</script>', html, re.DOTALL).group(1)
    )
    assert i18n["map_share"] == "Udostępniasz"
    assert i18n["map_use"] == "Korzystasz"
    assert "{zones}" in i18n["map_zones"]


def test_help_names_the_fingerprint_length_the_server_checks() -> None:
    from api.federation.service import CONFIRM_TAIL_CHARS

    html = _render()
    assert f"last {CONFIRM_TAIL_CHARS} characters of the fingerprint" in html
    assert "last 16 characters" not in html


def test_preview_mock_has_what_the_map_reads() -> None:
    data = preview_federation.federation_status()
    zone_ids = {z["id"] for z in data["zones"]}
    routes = data["transport"]["gateway"]["routes"]
    for router in data["trusted_routers"]:
        assert set(router["allowed_zones"]) <= zone_ids
        for svc in router["received"]["services"]:
            assert any(
                r["partner"] == router["fingerprint"] and r["service"] == svc["id"]
                for r in routes
            )
    assert preview_federation.federation_status(empty=True)["trusted_routers"] == []


class _Silent(PreviewHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


@pytest.fixture
def preview_url():
    class Handler(_Silent):
        templates = create_templates("en")
        voice_enabled = False
        store = LocalPreviewStore()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def test_preview_serves_the_page_and_switches_to_the_empty_state(
    preview_url: str,
) -> None:
    def get(path: str) -> bytes:
        with urllib.request.urlopen(preview_url + path, timeout=10) as answer:
            assert answer.status == 200
            return answer.read()

    assert b'id="fed-map"' in get("/admin/federation")
    assert len(json.loads(get("/admin/api/federation"))["trusted_routers"]) == 2
    get("/admin/federation?fed=empty")
    assert json.loads(get("/admin/api/federation"))["trusted_routers"] == []
