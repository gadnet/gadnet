from gettext import NullTranslations, translation
from pathlib import Path
from types import SimpleNamespace

import pytest

from api import i18n
from api.admin.voice.assistant_actions import prepare
from api.admin.voice.command_intent import quick_plan_request
from api.admin.voice.status_reads import read_status
from api.core import config
from api.infrastructure.notifications import alert_catalog


@pytest.fixture(scope="module")
def polish_translator():
    locale_dir = Path(__file__).resolve().parents[2] / "router/locale"
    return translation("messages", localedir=locale_dir, languages=["pl"])


@pytest.fixture
def polish(monkeypatch, polish_translator):
    monkeypatch.setattr(
        i18n,
        "get_translator",
        lambda language: polish_translator if language == "pl" else NullTranslations(),
    )
    return polish_translator


@pytest.mark.parametrize("alert", alert_catalog.ALERTS, ids=lambda alert: alert.id)
@pytest.mark.parametrize("language", ["en", "pl"])
def test_recognizes_every_catalog_label(alert, language, polish):
    if language == "pl":
        label = polish.gettext(alert.label)
        assert label != alert.label
        prompt = f"Sprawdź poziom alertu {label}"
    else:
        prompt = f"Check alert level for {alert.label}"
    command = quick_plan_request(prompt, "admin")
    assert command.operation == "get_admin_alert_settings"
    assert command.target == alert.id


@pytest.mark.parametrize(
    ("prompt", "target"),
    [
        ("Czy dostanę alert po nieudanym logowaniu SSH?", "ssh_login_failures"),
        (
            "Czy dostanę powiadomienie o nieudanym logowaniu przez SSH?",
            "ssh_login_failures",
        ),
        ("Is the SSH sign-in alert enabled?", "ssh_login"),
        ("Czy alert o nowej aktualizacji jest wyciszony?", "update_available"),
        ("Check alert level for an unknown alarm", None),
    ],
)
def test_alert_phrasing(prompt, target, polish):
    command = quick_plan_request(prompt, "admin")
    if target is None:
        assert command is None
    else:
        assert command.operation == "get_admin_alert_settings"
        assert command.target == target


@pytest.mark.asyncio
async def test_alert_target_survives_plan_preparation(polish):
    plan = quick_plan_request(
        "Check alert level for SSH sign-in; check network status", "admin"
    )
    step = await prepare(
        plan.steps[0], None, {}, None, SimpleNamespace(username="admin")
    )
    assert step.operation == "get_admin_alert_settings"
    assert step.params["target"] == "ssh_login"


@pytest.mark.asyncio
async def test_single_alert_reads_saved_level_and_distinguishes_ssh_failure(
    monkeypatch, polish
):
    settings = {"ADMIN_ALERT_SSH_LOGIN": "off"}
    monkeypatch.setattr(alert_catalog, "_cache", None)
    monkeypatch.setattr(config, "_load_system_conf", lambda: dict(settings))

    muted = await read_status("get_admin_alert_settings", "pl", target="ssh_login")
    assert muted.success and muted.details == {
        "alert_id": "ssh_login",
        "level": "off",
        "locked": False,
    }
    assert "Logowanie SSH" in muted.message and "wyciszony" in muted.message

    settings["ADMIN_ALERT_SSH_LOGIN"] = "info"
    alert_catalog.invalidate_cache()
    enabled = await read_status("get_admin_alert_settings", "en", target="ssh_login")
    assert enabled.success and enabled.details["level"] == "info"
    assert "Delivery remains unverified" in enabled.message

    settings.clear()
    alert_catalog.invalidate_cache()
    unavailable = await read_status(
        "get_admin_alert_settings", "en", target="ssh_login"
    )
    assert not unavailable.success and unavailable.details["level"] is None
    locked = await read_status(
        "get_admin_alert_settings", "en", target="emergency_recovery"
    )
    assert (
        locked.success
        and locked.details["level"] == "alert"
        and locked.details["locked"]
    )
    failed_ssh = await read_status(
        "get_admin_alert_settings", "pl", target="ssh_login_failures"
    )
    assert failed_ssh.success
    assert failed_ssh.details == {
        "event_type": "ssh_login_failures",
        "catalogued": False,
    }
    assert "dzienniku audytu" in failed_ssh.message
