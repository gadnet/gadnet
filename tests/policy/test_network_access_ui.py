from __future__ import annotations

from pathlib import Path

import pytest

TPL = Path("router/api/templates")
JS = Path("router/api/static/js")


def _read(path: Path) -> str:
    if not path.exists():
        pytest.skip(f"{path} missing")
    return path.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def controller() -> str:
    return _read(JS / "network-access-page.js")


def test_route_is_registered() -> None:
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
    from api.core.route_inventory import route_paths

    paths = route_paths(create_app())
    assert "/admin/network-access" in paths


def test_page_is_wired_and_reachable() -> None:
    router = _read(JS / "admin-router.js")
    block = router[router.index("ROUTE_PAGE_MAP = {") : router.index("};")]
    assert "'/admin/network-access': 'network-access'" in block

    header = _read(TPL / "partials/admin_header.html")
    assert '<a href="/admin/network-access"' in header

    controller = _read(JS / "network-access-page.js")
    assert "registerPageBootstrap('network-access'" in controller


def test_all_five_operations_are_wired(controller: str) -> None:
    assert "'/networks'" in controller
    assert "'/toggle'" in controller or "/toggle'" in controller
    assert "method: 'DELETE'" in controller
    assert "method: 'PUT'" in controller
    assert "'/test'" in controller


def test_removal_confirms_because_it_can_lock_you_out(controller: str) -> None:
    remove = controller[controller.index("async function removeNetwork") :]
    remove = remove[: remove.index("async function setStaticConfig")]
    assert "window.confirm" in remove
    assert "netaccess.confirmRemove" in remove


def test_disabling_the_static_fallback_confirms_but_enabling_does_not() -> None:
    controller = _read(JS / "network-access-page.js")
    block = controller[controller.index("async function setStaticConfig") :]
    block = block[: block.index("async function testIp")]
    assert "if (!enabled)" in block
    assert "window.confirm" in block


def test_rejected_toggle_is_reverted(controller: str) -> None:
    block = controller[controller.index("async function setStaticConfig") :]
    block = block[: block.index("async function testIp")]
    assert "event.target.checked = true" in block


def test_system_networks_offer_no_delete_button(controller: str) -> None:
    assert "if (!net.is_system)" in controller


def test_cidr_is_not_url_encoded(controller: str) -> None:
    assert "encodeURIComponent" not in controller
    assert "'/networks/' + net.cidr" in controller


def test_test_tool_reports_which_rule_decided(controller: str) -> None:
    block = controller[controller.index("async function testIp") :]
    assert "matched_network" in block
    assert "result.source" in block
    assert "netaccess.noMatch" in block


def test_test_tool_precedes_the_editing_controls() -> None:
    template = _read(TPL / "network_access.html")
    assert template.index("netaccess-test-form") < template.index("netaccess-add-form")


def test_values_reach_the_dom_as_text(controller: str) -> None:
    assert "innerHTML" not in controller


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("API Network Access", "Dostęp sieciowy do API"),
        ("Add network", "Dodaj sieć"),
    ],
)
def test_polish_copy_exists(source: str, expected: str) -> None:
    import gettext

    try:
        translations = gettext.translation(
            "messages", localedir="router/locale", languages=["pl"]
        )
    except FileNotFoundError:  # pragma: no cover
        pytest.skip("compiled pl catalog missing")

    assert translations.gettext(source) == expected
