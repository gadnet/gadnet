from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[2]
_CSS = _ROOT / "router/api" / "static" / "css" / "setup-portal.css"
_THEME_JS = _ROOT / "router/api" / "static" / "js" / "theme-manager.js"
_TEMPLATES = _ROOT / "router/api" / "templates"

_STANDALONE_PORTAL_TEMPLATES = (
    "http_captive_portal.html",
    "captive_portal.html",
    "setup_certificate.html",
    "mobile_certificate_setup.html",
    "emergency_recovery.html",
    "admin_not_ready.html",
    "device_pending_approval.html",
    "onboarding.html",
    "service_restarting.html",
    "install_ca.html",
    "verify_pin.html",
    "member_login.html",
    "member_enrol.html",
    "member_home.html",
    "browser_pair.html",
    "faq.html",
    "security_optin.html",
    "setup_error.html",
)


def _css() -> str:
    return _CSS.read_text(encoding="utf-8")


def _block(css: str, selector_line: str) -> str:
    start = css.index(selector_line)
    body_start = css.index("{", start) + 1
    return css[body_start : css.index("}", body_start)]


def test_root_is_dark_and_names_its_scheme():
    css = _css()
    root = _block(css, ':root,\n[data-theme="dark"] {')
    assert "--portal-bg: var(--portal-bg-dark);" in root
    assert "--portal-text: var(--portal-text-primary-dark);" in root
    assert "color-scheme: dark;" in root


def test_light_is_an_explicit_choice():
    css = _css()
    light = _block(css, '[data-theme="light"] {')
    assert "--portal-bg: var(--portal-bg-light);" in light
    assert "color-scheme: light;" in light


def test_the_os_preference_is_not_consulted():
    assert "prefers-color-scheme" not in _css()


def test_no_rule_is_scoped_to_an_explicit_dark_attribute():
    offenders = [
        line.strip()
        for line in _css().splitlines()
        if '[data-theme="dark"] .' in line or '[data-theme="dark"] #' in line
    ]
    assert offenders == [], offenders


def test_portal_palette_matches_the_admin_palette_contract():
    css = _css()
    admin = (_ROOT / "router/api/static/css/admin-interactions.css").read_text(
        encoding="utf-8"
    )
    design = (_ROOT / "router/api/static/css/design-system.css").read_text(
        encoding="utf-8"
    )
    contract = design[design.index("Palette and contrast contract") :]
    dark = contract[contract.index('[data-theme="dark"]') :]
    for portal, neutral, token in (
        ("portal-bg-dark", "color-neutral-50", "bg-primary"),
        ("portal-container-dark", "color-neutral-100", "bg-secondary"),
        ("portal-input-bg", "color-neutral-200", "bg-tertiary"),
    ):
        colour = re.search(r"--" + portal + r": (#[0-9a-f]+);", css).group(1)
        assert f"--{neutral}: var(--{token});" in admin
        assert re.search(r"--" + token + r":\s*" + colour + ";", dark), token
    assert "--portal-bg-light: #ffffff;" in css
    assert "--portal-page-bg: var(--portal-bg-dark);" in css
    assert "--page-bg: #222222;" in design
    assert "--portal-page-bg: var(--portal-bg-light);" in css
    assert "linear-gradient(135deg, #0f172a" not in css + design
    assert "--portal-bg-dark-deep" not in css


def test_portal_fills_under_white_labels_use_the_action_colour():
    css = _css()
    for rule in re.findall(r"\{[^}]*\}", css):
        if re.search(r"color:\s*(#fff\b|#ffffff|white)", rule):
            assert "background: var(--portal-primary)" not in rule, rule


def test_theme_manager_always_names_the_effective_theme():
    js = _THEME_JS.read_text(encoding="utf-8")
    assert "documentElement.setAttribute(this.THEME_ATTRIBUTE, effectiveTheme);" in js
    assert "if (effectiveTheme === this.themes.DARK) {" not in js
    assert "this.getStoredTheme() || this.themes.DARK" in js


def test_standalone_portal_templates_declare_their_scheme():
    missing = []
    for name in _STANDALONE_PORTAL_TEMPLATES:
        src = (_TEMPLATES / name).read_text(encoding="utf-8")
        if 'name="color-scheme" content="dark light"' not in src:
            missing.append(name)
        if not re.search(r'name="theme-color" content="#0f172a"', src):
            missing.append(f"{name} (theme-color)")
    assert missing == [], missing


def test_link_fallback_is_dark_too():
    src = (_TEMPLATES / "http_captive_portal.html").read_text(encoding="utf-8")
    assert "background: #0f172a; color: #fafafa;" in src
    assert "#111827" not in src
