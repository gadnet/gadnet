#!/usr/bin/env python3

from __future__ import annotations

import logging

import pytest

from api.i18n import translator as translator_module


@pytest.fixture
def empty_catalogs(monkeypatch):
    monkeypatch.setattr(translator_module, "_translations", {})


def test_get_translator_degrades_to_english_with_no_catalogs(empty_catalogs):
    translator = translator_module.get_translator()
    assert translator.gettext("Why am I seeing this?") == "Why am I seeing this?"


def test_gettext_survives_an_unloaded_catalog(empty_catalogs):
    assert translator_module.gettext("Dismiss") == "Dismiss"
    assert translator_module.ngettext("1 file", "{n} files", 2) == "{n} files"


def test_notification_actions_survive_an_unloaded_catalog(empty_catalogs):
    from api.infrastructure.notifications import push_worker

    actions = push_worker._notification_actions({"url": "/admin/push-protection"})

    assert [a["action"] for a in actions] == ["view", "dismiss"]
    assert all(a["title"] for a in actions)


def test_bootstrap_environment_loads_the_catalogs(monkeypatch):
    from api.core import database, process_bootstrap, process_identity, startup_state

    monkeypatch.setattr(
        startup_state, "get_phase", lambda: startup_state.StartupPhase.CONFIG_READY
    )
    monkeypatch.setattr(process_identity, "set_process_role", lambda _role: None)
    monkeypatch.setattr(database, "get_db", lambda: object())
    monkeypatch.setattr(database, "set_db", lambda _db: None)
    monkeypatch.setattr(translator_module, "_translations", {})

    process_bootstrap.bootstrap_environment(
        "gadnet-worker-test", logging.getLogger("test")
    )

    assert translator_module.DEFAULT_LANGUAGE in translator_module._translations
