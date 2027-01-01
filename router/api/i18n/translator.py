#!/usr/bin/env python3

import gettext as gettext_module
from contextvars import ContextVar
from pathlib import Path

from api.project_paths import PROJECT_ROOT

from ..infrastructure.logging.logger_factory import get_module_logger

LOCALE_DIR = PROJECT_ROOT / "router/locale"
if not LOCALE_DIR.is_dir():
    LOCALE_DIR = PROJECT_ROOT / "locale"
BUNDLED_LOCALE_DIR = Path(__file__).parent.parent / ".gadnet-locale"
DOMAIN = "messages"

_current_language: ContextVar[str | None] = ContextVar("current_language", default=None)

_translations: dict[str, gettext_module.NullTranslations] = {}

DEFAULT_LANGUAGE = "en"
AVAILABLE_LANGUAGES = ["en", "pl"]

_warned_invalid_language: str | None = None


def init_i18n() -> None:
    logger = get_module_logger(__name__)

    for lang in AVAILABLE_LANGUAGES:
        languages = [lang]
        bundled = gettext_module.find(
            DOMAIN, localedir=str(BUNDLED_LOCALE_DIR), languages=languages
        )
        locale_dir = BUNDLED_LOCALE_DIR if bundled else LOCALE_DIR
        try:
            translation = gettext_module.translation(
                DOMAIN,
                localedir=str(locale_dir),
                languages=languages,
                fallback=(lang == DEFAULT_LANGUAGE),
            )
            _translations[lang] = translation
            logger.info(f"Loaded translation for language: {lang} from {locale_dir}")
        except FileNotFoundError:
            _translations[lang] = gettext_module.NullTranslations()
            if lang == DEFAULT_LANGUAGE:
                logger.warning(f"No translation file found for {lang}, using fallback")
            else:
                logger.info(
                    f"Translation file not found for {lang}, using NullTranslations fallback"
                )

    logger.info(f"i18n initialized with languages: {list(_translations.keys())}")


def get_translator(language: str | None = None) -> gettext_module.NullTranslations:
    if language is None:
        language = get_current_language()

    if language not in _translations:
        get_module_logger(__name__).warning(
            f"Translation for '{language}' not available, using default"
        )
        language = DEFAULT_LANGUAGE

    translator = _translations.get(language) or _translations.get(DEFAULT_LANGUAGE)
    if translator is not None:
        return translator

    return gettext_module.NullTranslations()


def get_configured_language() -> str:
    global _warned_invalid_language
    try:
        from ..core.config import _get_system_value

        raw = _get_system_value("UI_LANGUAGE", DEFAULT_LANGUAGE)
    except Exception:
        return DEFAULT_LANGUAGE
    language = str(raw or DEFAULT_LANGUAGE).strip().lower()
    if language in AVAILABLE_LANGUAGES:
        return language
    if _warned_invalid_language != language:
        _warned_invalid_language = language
        get_module_logger(__name__).warning(
            f"UI_LANGUAGE={language!r} is not one of {AVAILABLE_LANGUAGES}, "
            f"using {DEFAULT_LANGUAGE!r}"
        )
    return DEFAULT_LANGUAGE


def set_language(language: str) -> None:
    if language in AVAILABLE_LANGUAGES:
        _current_language.set(language)
    else:
        get_module_logger(__name__).warning(
            f"Language '{language}' not available, keeping current: {get_current_language()}"
        )


def get_current_language() -> str:
    return _current_language.get() or get_configured_language()


def get_available_languages() -> list[str]:
    return AVAILABLE_LANGUAGES.copy()


def gettext(message: str) -> str:
    translator = get_translator()
    return translator.gettext(message)


_ = gettext


def gettext_noop(message: str) -> str:
    return message


N_ = gettext_noop


def ngettext(singular: str, plural: str, n: int) -> str:
    translator = get_translator()
    return translator.ngettext(singular, plural, n)
