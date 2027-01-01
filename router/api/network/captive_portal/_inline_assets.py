#!/usr/bin/env python3

from pathlib import Path

from ...infrastructure.logging.logger_factory import get_module_logger

logger = get_module_logger(__name__)

PORTAL_CSS_PATH = (
    Path(__file__).parent.parent.parent / "static" / "css" / "setup-portal.css"
)
PORTAL_COPY_JS_PATH = (
    Path(__file__).parent.parent.parent / "static" / "js" / "shared" / "portal-copy.js"
)


def _read_portal_css() -> str:
    try:
        css = PORTAL_CSS_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        logger.error(
            f"Portal CSS not readable at {PORTAL_CSS_PATH} ({exc}) — the setup "
            "page falls back to <link rel=stylesheet>, which is exactly the "
            "path that renders unstyled when /static is unreachable."
        )
        return ""
    if "</style" in css.lower():
        logger.error(
            f"Portal CSS at {PORTAL_CSS_PATH} contains a closing style tag — "
            "refusing to inline it; falling back to <link rel=stylesheet>."
        )
        return ""
    return css


PORTAL_CSS = _read_portal_css()


def _read_portal_copy_js() -> str:
    try:
        js = PORTAL_COPY_JS_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        logger.error(
            f"Portal copy helper not readable at {PORTAL_COPY_JS_PATH} ({exc}) - "
            "the sandbox card ships without its Copy button; the address stays "
            "selectable by hand."
        )
        return ""
    if "</script" in js.lower():
        logger.error(
            f"Portal copy helper at {PORTAL_COPY_JS_PATH} contains a closing "
            "script tag - refusing to inline it."
        )
        return ""
    return js


PORTAL_COPY_JS = _read_portal_copy_js()
