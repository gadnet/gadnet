#!/usr/bin/env python3

from pathlib import Path

from .translator import (
    AVAILABLE_LANGUAGES,
    DEFAULT_LANGUAGE,
    N_,
    _,
    get_available_languages,
    get_configured_language,
    get_current_language,
    get_translator,
    gettext,
    gettext_noop,
    init_i18n,
    ngettext,
    set_language,
)


def register_jinja_globals(templates) -> None:
    from api.version import BACKEND_VERSION, FRONTEND_VERSION

    env = templates.env
    env.globals["current_locale"] = get_current_language
    env.globals.setdefault("_", gettext)
    env.globals.setdefault("gettext", gettext)
    env.globals.setdefault("ngettext", ngettext)
    from .js_catalog import setup_i18n_catalog

    env.globals["setup_i18n_catalog"] = setup_i18n_catalog
    env.globals["backend_version"] = BACKEND_VERSION
    env.globals["frontend_version"] = FRONTEND_VERSION


def _compute_asset_version() -> str:
    from api.version import FRONTEND_VERSION

    try:
        static_dir = Path(__file__).resolve().parent.parent / "static"
        max_mtime = 0
        for pattern in (
            "js/**/*.js",
            "css/**/*.css",
            "data/i18n/**/*.json",
            "data/i18n/**/*.js",
        ):
            for path in static_dir.glob(pattern):
                try:
                    mtime = int(path.stat().st_mtime)
                except OSError:
                    continue
                max_mtime = max(max_mtime, mtime)
        if max_mtime == 0:
            return FRONTEND_VERSION
        return f"{FRONTEND_VERSION}-{max_mtime}"
    except Exception:
        return FRONTEND_VERSION


_ASSET_VERSION = _compute_asset_version()


class _DynamicAssetVersion:

    def __str__(self) -> str:
        import time

        return str(int(time.time() * 1000))

    def __html__(self) -> str:
        return self.__str__()


_DEV_ASSET_VERSION_PROXY = _DynamicAssetVersion()


def register_asset_version(templates) -> None:
    from api.core.config import IS_DEVELOPMENT, IS_WINDOWS

    if IS_DEVELOPMENT or IS_WINDOWS:
        templates.env.globals["asset_version"] = _DEV_ASSET_VERSION_PROXY
        templates.env.auto_reload = True
    else:
        templates.env.globals["asset_version"] = _ASSET_VERSION


__all__ = [
    "AVAILABLE_LANGUAGES",
    "DEFAULT_LANGUAGE",
    "N_",
    "_",
    "get_available_languages",
    "get_configured_language",
    "get_current_language",
    "get_translator",
    "gettext",
    "gettext_noop",
    "init_i18n",
    "ngettext",
    "register_asset_version",
    "register_jinja_globals",
    "set_language",
]
