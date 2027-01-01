from __future__ import annotations

import threading
from collections.abc import Callable, Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from api.core import config as core_config
from api.i18n import (
    get_configured_language,
    get_current_language,
    set_language,
    translator,
)


@pytest.fixture
def ui_language(
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[Callable[[str | None], None]]:
    def _set(value: str | None) -> None:
        if value is None:
            monkeypatch.delitem(core_config.SYSTEM_CONFIG, "UI_LANGUAGE", raising=False)
        else:
            monkeypatch.setitem(core_config.SYSTEM_CONFIG, "UI_LANGUAGE", value)

    token = translator._current_language.set(None)
    yield _set
    translator._current_language.reset(token)


def test_default_is_english(ui_language) -> None:
    ui_language(None)
    assert get_current_language() == "en"


def test_configured_polish_is_used(ui_language) -> None:
    ui_language("pl")
    assert get_configured_language() == "pl"
    assert get_current_language() == "pl"


def test_value_is_normalised(ui_language) -> None:
    ui_language(" PL ")
    assert get_current_language() == "pl"


def test_unknown_value_falls_back_to_english(ui_language) -> None:
    ui_language("de")
    assert get_current_language() == "en"


def test_change_takes_effect_without_restart(ui_language) -> None:
    ui_language("en")
    assert get_current_language() == "en"
    ui_language("pl")
    assert get_current_language() == "pl"


def test_fresh_thread_follows_the_setting(ui_language) -> None:
    ui_language("pl")
    seen: list[str] = []
    t = threading.Thread(target=lambda: seen.append(get_current_language()))
    t.start()
    t.join()
    assert seen == ["pl"]


def test_test_override_wins_for_its_context_only(ui_language) -> None:
    ui_language("en")
    set_language("pl")
    assert get_current_language() == "pl"
    seen: list[str] = []
    t = threading.Thread(target=lambda: seen.append(get_current_language()))
    t.start()
    t.join()
    assert seen == ["en"]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"headers": {"Accept-Language": "en-US,en;q=0.9"}},
        {"params": {"lang": "en"}},
        {"cookies": {"language": "en"}},
    ],
)
def test_browser_hints_are_ignored(ui_language, kwargs) -> None:
    ui_language("pl")
    app = FastAPI()

    @app.get("/lang")
    async def lang() -> dict[str, str]:
        return {"lang": get_current_language()}

    r = TestClient(app).get("/lang", **kwargs)
    assert r.json() == {"lang": "pl"}
    assert "language" not in r.cookies


def test_factory_registers_no_language_middleware() -> None:
    from api.startup import middleware_config

    assert not hasattr(middleware_config, "_configure_i18n")
