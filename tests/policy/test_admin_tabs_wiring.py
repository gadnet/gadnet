from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

JS = Path("router/api/static/js")
TPL = Path("router/api/templates")


def _read(rel: Path) -> str:
    if not rel.exists():
        pytest.skip(f"{rel} missing")
    return rel.read_text(encoding="utf-8")


def test_admin_tab_lists_use_the_shared_styles() -> None:
    for template in TPL.glob("*.html"):
        source = _read(template)
        if "partials/admin_header.html" not in source:
            continue
        for match in re.finditer(r'<[^>]+\brole="tablist"[^>]*>', source):
            tag = match[0]
            classes = re.search(r'\bclass="([^"]*)"', tag)
            if (
                template.name == "admin_dashboard_aura.html"
                and classes
                and classes[1] == "aura-dock"
            ):
                continue
            if (
                template.name == "admin_federation.html"
                and classes
                and classes[1] == "federation-stepper__list"
            ):
                continue
            assert classes and "tab-nav" in classes[1].split(), template
            assert re.search(
                r'<div class="card card-glass tabs-container"(?:\s[^>]*)?>\s*$',
                source[: match.start()],
            ), template
        for tag in re.findall(r'<button\b[^>]+\brole="tab"[^>]*>', source):
            classes = re.search(r'\bclass="([^"]*)"', tag)
            if (
                template.name == "admin_dashboard_aura.html"
                and classes
                and "aura-dock-item" in classes[1].split()
                and 'data-aura-view="' in tag
            ):
                continue
            if (
                template.name == "admin_federation.html"
                and classes
                and classes[1] == "federation-stepper__tab"
                and 'data-step="' in tag
            ):
                continue
            assert classes and {"tab-btn", "sub-tab-btn"}.intersection(
                classes[1].split()
            ), template


def test_setup_status_route_exists() -> None:
    from api.core.startup_state import StartupPhase, get_startup_state_manager

    manager = get_startup_state_manager()
    for phase in (
        StartupPhase.ENV_LOADING,
        StartupPhase.ENV_LOADED,
        StartupPhase.CONFIG_INITIALIZING,
        StartupPhase.CONFIG_READY,
    ):
        try:
            manager.set_phase(phase)
        except Exception:
            pass

    from api.app_factory import create_app

    app = create_app()
    from api.core.route_inventory import route_paths

    paths = route_paths(app)

    assert "/admin/api/setup/status/{setup_id}" in paths


def test_setup_page_polls_the_route_that_exists() -> None:
    page = _read(JS / "setup-page.js")
    assert "/admin/api/setup/status/" in page


def test_failed_poll_reschedules_instead_of_giving_up() -> None:
    page = _read(JS / "setup-page.js")

    catch_block = page[
        page.index("} catch (error) {", page.index("const checkStatus")) :
    ]
    catch_block = catch_block[: catch_block.index("};")]

    assert "scheduleNext()" in catch_block, "a failed poll must schedule the next one"


def test_backoff_is_shared_by_both_paths() -> None:
    page = _read(JS / "setup-page.js")
    assert (
        page.count("scheduleNext()") >= 2
    ), "success and failure must share the schedule"
    assert "const scheduleNext = () =>" in page


@pytest.mark.asyncio
async def test_setup_status_returns_completed_at_the_top_level(monkeypatch) -> None:
    from api.admin import pwa

    class _FakeSetupManager:
        async def get_setup_status(self, setup_id):
            return {
                "setup_id": setup_id,
                "device_info": {"name": "phone"},
                "expires_at": "2026-09-02T12:00:00+00:00",
                "completed": True,
                "is_expired": False,
            }

    monkeypatch.setattr(pwa, "setup_manager", _FakeSetupManager())

    response = await pwa.get_setup_completion_status("a" * 32)
    body = json.loads(response.body)

    assert body["completed"] is True
    assert body["is_expired"] is False
    assert "device_info" not in body


@pytest.mark.asyncio
async def test_setup_status_404s_for_an_unknown_id(monkeypatch) -> None:
    from api.admin import pwa

    class _EmptySetupManager:
        async def get_setup_status(self, setup_id):
            return None

    monkeypatch.setattr(pwa, "setup_manager", _EmptySetupManager())

    response = await pwa.get_setup_completion_status("b" * 32)

    assert response.status_code == 404
    assert json.loads(response.body)["completed"] is False


def _route_page_map() -> dict[str, str]:
    router = _read(JS / "admin-router.js")
    block = router[router.index("ROUTE_PAGE_MAP = {") : router.index("};")]
    return dict(re.findall(r"'(/admin[^']*)':\s*'([a-z-]+)'", block))


def test_session_policies_is_in_the_spa_route_map() -> None:
    assert _route_page_map().get("/admin/session-policies") == "session-policies"


def test_every_bootstrap_key_in_the_route_map_is_unique() -> None:
    values = list(_route_page_map().values())
    duplicates = {v for v in values if values.count(v) > 1}
    assert duplicates <= {"dashboard"}, f"page key reused across routes: {duplicates}"


def test_session_policies_page_registers_its_own_key() -> None:
    page = _read(JS / "session-policy-manager.js")
    assert "registerPageBootstrap('session-policies'" in page
    assert "registerPageBootstrap('sessions'" not in page


def test_template_and_route_agree_on_the_page_identifier() -> None:
    template = _read(TPL / "session_policy_manager.html")
    assert "{% set current_page = 'session-policies' %}" in template

    pwa = Path("router/api/admin/pwa.py").read_text(encoding="utf-8")
    block = pwa[pwa.index('name="session_policy_manager.html"') :][:600]
    assert '"current_page": "session-policies"' in block


def test_every_spa_route_has_a_registrant() -> None:
    registered = set()
    for js_file in JS.rglob("*.js"):
        body = js_file.read_text(encoding="utf-8", errors="replace")
        registered.update(re.findall(r"registerPageBootstrap\(\s*'([a-z-]+)'", body))
        for const in re.findall(
            r"""(?:const|let|var)\s+[A-Z_]*PAGE[A-Z_]*\s*=\s*['"]([a-z-]+)['"]""", body
        ):
            if "registerPageBootstrap" in body:
                registered.add(const)

    missing = sorted(set(_route_page_map().values()) - registered)
    assert not missing, f"SPA routes with no registerPageBootstrap: {missing}"


@pytest.mark.parametrize(
    ("js_name", "refresher"),
    [
        ("printing.js", "refreshDevices"),
        ("smart-home.js", "refreshDevices"),
    ],
)
def test_device_table_refresher_is_reachable(js_name: str, refresher: str) -> None:
    body = _read(JS / js_name)
    definition = len(re.findall(rf"function {refresher}\b", body))
    assert definition == 1, f"{js_name}: expected one {refresher} definition"

    calls = [
        m
        for m in re.finditer(rf"(?<!function ){refresher}\s*\(", body)
        if "function " not in body[max(0, m.start() - 9) : m.start()]
    ]
    assert calls, f"{js_name}: {refresher}() is defined but never called"


@pytest.mark.parametrize(
    ("js_name", "endpoint"),
    [
        ("printing.js", "/printing/devices"),
        ("smart-home.js", "/smart-home/devices"),
    ],
)
def test_capability_table_asks_for_candidates(js_name: str, endpoint: str) -> None:
    body = _read(JS / js_name)
    assert f"{endpoint}?candidates=true" in body, (
        f"{js_name}: {endpoint} must be fetched with candidates=true, "
        "otherwise a device with no flag never appears and cannot get one"
    )
