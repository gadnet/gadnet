from __future__ import annotations

import re
from pathlib import Path

import pytest

TPL = Path("router/api/templates")
JS = Path("router/api/static/js")


def _read(path: Path) -> str:
    if not path.exists():
        pytest.skip(f"{path} missing")
    return path.read_text(encoding="utf-8")


def test_privacy_route_is_registered() -> None:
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
    assert "/admin/privacy" in paths


def test_privacy_page_is_wired_into_the_spa() -> None:
    router = _read(JS / "admin-router.js")
    block = router[router.index("ROUTE_PAGE_MAP = {") : router.index("};")]
    assert "'/admin/privacy': 'privacy'" in block

    controller = _read(JS / "privacy-page.js")
    assert "registerPageBootstrap('privacy'" in controller


def test_privacy_page_is_in_the_sidebar() -> None:
    header = _read(TPL / "partials/admin_header.html")
    assert '<a href="/admin/privacy"' in header


def test_privacy_page_calls_both_rights() -> None:
    controller = _read(JS / "privacy-page.js")
    assert "/gdpr/export" in controller
    assert "/gdpr/erase" in controller


def test_erasure_is_gated_behind_a_resolved_subject() -> None:
    template = _read(TPL / "privacy.html")
    erase_section = template[template.index('id="privacy-erase"') :][:200]
    assert "hidden" in erase_section

    controller = _read(JS / "privacy-page.js")
    assert "if (!lastSubject) return;" in controller
    reveal = controller[controller.index("function renderExport") :]
    reveal = reveal[: reveal.index("function downloadExport")]
    assert "privacy-erase" in reveal


def test_erasure_asks_for_confirmation() -> None:
    controller = _read(JS / "privacy-page.js")
    erase = controller[controller.index("async function erase()") :]
    erase = erase[: erase.index("function renderReceipt")]
    assert "window.confirm" in erase


def test_retained_categories_are_surfaced() -> None:
    controller = _read(JS / "privacy-page.js")
    assert "retained_categories" in controller
    assert "legal_basis" in controller


def test_record_values_are_never_injected_as_markup() -> None:
    controller = _read(JS / "privacy-page.js")
    assert "innerHTML" not in controller


def test_lookup_panel_exists_on_the_dns_page() -> None:
    template = _read(TPL / "dns_filter.html")
    assert 'id="dns-lookup-form"' in template
    assert 'id="dns-lookup-result"' in template


def test_lookup_calls_the_endpoint() -> None:
    controller = _read(JS / "dns-filter.js")
    assert "/lookup?" in controller
    assert "_lookupDomain" in controller


def test_lookup_reports_the_matching_source() -> None:
    controller = _read(JS / "dns-filter.js")
    render = controller[controller.index("_renderLookupResult(result") :]
    render = render[: render.index("_bindNavAndToolbarEvents")]
    assert "result.source" in render
    assert "device_override" in render


def test_lookup_respects_the_rate_limit() -> None:
    controller = _read(JS / "dns-filter.js")
    assert "429" in controller
    assert "Retry-After" in controller
    assert "_disableLookupFor" in controller


def test_verdict_is_not_colour_alone() -> None:
    controller = _read(JS / "dns-filter.js")
    assert "dnsFilter.lookup.blocked" in controller
    assert "dnsFilter.lookup.allowed" in controller


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("Privacy", "Prywatność"),
        ("Erase subject data", "Usuń dane osoby"),
        ("Why is this domain blocked?", "Dlaczego ta domena jest zablokowana?"),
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


def test_no_unwrapped_copy_on_the_privacy_page() -> None:
    src = _read(TPL / "privacy.html")
    src = re.sub(r"{#.*?#}", "", src, flags=re.DOTALL)
    hits = []
    for match in re.finditer(r">\s*([A-Za-z][A-Za-z0-9 ,.'’!?/&()+:%-]{2,})\s*<", src):
        context = src[max(0, match.start() - 140) : match.end()]
        if "_(" in context or "{{" in context or "{%" in context:
            continue
        hits.append(match.group(1).strip())
    assert not hits, f"untranslatable strings on privacy.html: {hits[:10]}"
