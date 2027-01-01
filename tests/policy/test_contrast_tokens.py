from __future__ import annotations

import re
from pathlib import Path

_CSS_DIR = Path(__file__).resolve().parents[2] / "router/api" / "static" / "css"
_CSS = (_CSS_DIR / "design-system.css").read_text(encoding="utf-8")
_CONTRACT = _CSS[_CSS.index("Palette and contrast contract") :]

_SURFACES = {
    "light": ("#ffffff", "#ffffff", "#e3e3e3"),
    "dark": ("#222222", "#2b2b2b", "#333333"),
}
_TONES = ("green", "yellow", "orange", "red", "blue", "purple", "teal", "gray")


def _block(selector: str) -> dict[str, str]:
    match = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", _CONTRACT)
    assert match, f"no {selector} block in the contrast contract"
    return dict(re.findall(r"(--[\w-]+):\s*(#[0-9a-fA-F]{6})\s*;", match.group(1)))


def _tokens(theme: str) -> dict[str, str]:
    values = _block(":root")
    if theme == "dark":
        values.update(_block('[data-theme="dark"]'))
    return values


def _rgb(value: str) -> tuple[float, float, float]:
    return tuple(int(value[i : i + 2], 16) for i in (1, 3, 5))  # type: ignore[return-value]


def _mix(top: str, bottom: str, alpha: float) -> str:
    t, b = _rgb(top), _rgb(bottom)
    return "#" + "".join(
        f"{round(x * alpha + y * (1 - alpha)):02x}" for x, y in zip(t, b, strict=True)
    )


def _ratio(a: str, b: str) -> float:
    def lum(value: str) -> float:
        def channel(c: float) -> float:
            c /= 255
            return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

        r, g, b_ = (channel(c) for c in _rgb(value))
        return 0.2126 * r + 0.7152 * g + 0.0722 * b_

    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def test_tones_read_on_page_surfaces_and_their_own_tint() -> None:
    for theme, surfaces in _SURFACES.items():
        tokens = _tokens(theme)
        for tone in _TONES:
            colour = tokens[f"--tone-{tone}"]
            for surface in surfaces:
                for bg in (surface, _mix(colour, surface, 0.18)):
                    assert _ratio(colour, bg) >= 4.5, (theme, tone, bg)


def test_text_greys_read_on_every_surface() -> None:
    for theme, surfaces in _SURFACES.items():
        tokens = _tokens(theme)
        for name in (
            "--color-neutral-400",
            "--color-neutral-500",
            "--placeholder-color",
        ):
            for surface in surfaces:
                assert _ratio(tokens[name], surface) >= 4.5, (theme, name, surface)


def test_action_fill_carries_white_labels() -> None:
    tokens = _tokens("light")
    for name in ("--color-action", "--color-action-hover"):
        assert _ratio(tokens[name], tokens["--color-on-action"]) >= 4.5, name


def test_control_border_is_a_visible_boundary() -> None:
    for theme, surfaces in _SURFACES.items():
        border = _tokens(theme)["--control-border"]
        for surface in surfaces[:2]:
            assert _ratio(border, surface) >= 3, (theme, surface)


def test_empty_tracks_stand_out_from_every_surface() -> None:
    for theme, surfaces in _SURFACES.items():
        tokens = _tokens(theme)
        track = tokens["--track"]
        for surface in (*surfaces, tokens["--surface-soft"]):
            assert _ratio(track, surface) >= 1.6, (theme, surface)


def test_palette_surfaces_are_the_ones_measured() -> None:
    for theme, surfaces in _SURFACES.items():
        tokens = _tokens(theme)
        assert (
            tokens["--bg-primary"],
            tokens["--bg-secondary"],
            tokens["--bg-tertiary"],
        ) == surfaces, theme


def test_status_and_accent_read_on_their_surfaces() -> None:
    for theme, surfaces in _SURFACES.items():
        tokens = _tokens(theme)
        for fg, bg in (
            ("--text-primary", "--bg-primary"),
            ("--text-secondary", "--surface"),
            ("--text-secondary", "--surface-soft"),
            ("--accent", "--surface"),
            ("--accent", "--accent-soft"),
            ("--ok", "--ok-soft"),
            ("--warn", "--warn-soft"),
            ("--danger", "--danger-soft"),
            ("--violet", "--violet-soft"),
        ):
            assert _ratio(tokens[fg], tokens[bg]) >= 4.5, (theme, fg, bg)
        for fill in ("--color-action", "--color-action-hover"):
            assert _ratio(tokens[fill], tokens["--color-on-action"]) >= 4.5, (
                theme,
                fill,
            )


def test_top_bar_and_active_tab_carry_their_text() -> None:
    tokens = _tokens("light")
    assert _ratio(tokens["--plate-ink"], tokens["--plate"]) >= 4.5
    assert _ratio(tokens["--plate-dim"], tokens["--plate"]) >= 4.5
    for theme in _SURFACES:
        t = _tokens(theme)
        assert _ratio(t["--plate-active-ink"], t["--plate-active-bg"]) >= 4.5, theme


def test_os_dark_fallback_is_an_exact_copy_of_the_dark_theme() -> None:
    dark = re.search(r'\[data-theme="dark"\]\s*\{([^}]*)\}', _CONTRACT).group(1)
    media = re.search(
        r'@media \(prefers-color-scheme: dark\)\s*\{\s*:root:not\(\[data-theme="light"\]\)\s*\{([^}]*)\}',
        _CONTRACT,
    ).group(1)

    def decls(block: str) -> list[str]:
        return [line.strip() for line in block.splitlines() if line.strip()]

    assert decls(dark) == decls(media)


def test_palette_is_defined_only_in_the_contract() -> None:
    hub = (_CSS_DIR / "dashboard-hub.css").read_text(encoding="utf-8")
    head = hub.split("*, *::before, *::after", 1)[0]
    assert not re.search(r"--aura-[\w-]+:\s*#", head)


def test_legacy_brand_and_bento_tokens_alias_the_contract() -> None:
    root = re.search(r":root\s*\{([^}]*)\}", _CONTRACT)
    assert root
    body = root.group(1)
    for name, role in (
        ("--color-gadnet-500", "--color-action"),
        ("--bento-accent", "--accent"),
        ("--bento-danger", "--danger"),
        ("--bento-success", "--ok"),
    ):
        assert re.search(
            re.escape(name) + r":\s*var\(" + re.escape(role) + r"\)", body
        ), name


def test_page_text_never_uses_a_fill_token() -> None:
    fill = re.compile(
        r"(?<![-\w])color\s*:\s*var\(--(?:color-gadnet|color-primary|primary-blue|"
        r"color-action|color-interactive-primary)\b"
    )
    skip = {"design-system.css", "lucide-icons.css"}
    offenders = [
        f"{path.name}:{css.count(chr(10), 0, m.start()) + 1}"
        for path in sorted(_CSS_DIR.glob("*.css"))
        if path.name not in skip
        for css in [path.read_text(encoding="utf-8")]
        for m in fill.finditer(css)
    ]
    assert offenders == [], offenders


def test_data_marks_do_not_use_the_button_fill() -> None:
    mark = re.compile(
        r"bar|meter|dot|progress|swatch|segment|gauge|stack", re.IGNORECASE
    )
    skip = {
        "design-system.css",
        "dashboard-hub.css",
        "setup-portal.css",
        "lucide-icons.css",
    }
    offenders = []
    for path in sorted(_CSS_DIR.glob("*.css")):
        if path.name in skip:
            continue
        css = path.read_text(encoding="utf-8")
        for rule in re.finditer(r"([^{}]+)\{([^{}]*)\}", css):
            selector, body = rule.group(1), rule.group(2)
            if (
                re.search(r"background(?:-color)?\s*:\s*var\(--color-action\)", body)
                and mark.search(selector)
                and not re.search(
                    r"btn|button|(?<![-\w])color\s*:", selector + body, re.IGNORECASE
                )
            ):
                offenders.append(f"{path.name}: {selector.strip()[-60:]}")
    assert offenders == [], offenders


def test_no_page_stylesheet_redefines_contract_colours() -> None:
    names = (
        "ok|warn|danger|accent|accent-soft|accent-border|text-primary|text-secondary|"
        "text-muted|bg-primary|bg-secondary|bg-tertiary|surface|border-primary|"
        "border-secondary|color-action|color-on-action|page-bg|track"
    )
    decl = re.compile(r"(?:^|[;{\s])--(?:" + names + r")\s*:", re.MULTILINE)
    skip = {"design-system.css", "setup-portal.css", "lucide-icons.css"}
    offenders = [
        path.name
        for path in sorted(_CSS_DIR.glob("*.css"))
        if path.name not in skip and decl.search(path.read_text(encoding="utf-8"))
    ]
    assert offenders == [], offenders


def test_side_sheets_take_every_colour_from_the_contract() -> None:
    css = (_CSS_DIR / "admin-config-sheets.css").read_text(encoding="utf-8")
    tokens = dict(re.findall(r"(--config-[a-z-]+):\s*([^;]+);", css))
    neutral = {"--config-width", "--config-motion", "--config-backdrop"}
    for name, value in tokens.items():
        if name not in neutral:
            assert "var(--" in value, f"{name}: {value}"
    assert not re.search(r"#[0-9a-fA-F]{6}\b", css)
