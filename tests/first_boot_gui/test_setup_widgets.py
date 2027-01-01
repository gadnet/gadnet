import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "router/system/first-boot"))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PyQt6")
from config_gui import SetupWindow
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QFontDatabase
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication, QDialog, QPushButton
from setup_config import ConfigError, ConfigStore


@pytest.fixture(scope="module")
def app():
    app = QApplication.instance() or QApplication([])
    if os.name == "nt":
        QFontDatabase.addApplicationFont("C:/Windows/Fonts/segoeui.ttf")
    return app


@pytest.fixture
def window(tmp_path, app):
    content = (ROOT / "config/system.conf").read_text(encoding="utf-8")
    for name in ("primary", "fallback", "factory"):
        (tmp_path / name).write_text(content, encoding="utf-8")
    store = ConfigStore(
        tmp_path / "primary", tmp_path / "fallback", tmp_path / "factory"
    )
    window = SetupWindow(store)
    window.resize(1024, 720)
    window.show()
    app.processEvents()
    yield window
    window.allow_close = True
    window.close()
    app.processEvents()


def test_mouse_navigates_all_six_cards(window, app):
    for i, button in enumerate(window.navigation):
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        app.processEvents()
        assert window.stack.currentIndex() == i
        assert window.menu_button.isVisible()
    assert (
        window.menu_button.mapTo(window, window.menu_button.rect().center()).x() < 210
    )


def test_keyboard_edits_goes_back_and_tabs(window, app):
    window.show_page(1)
    field = window.widgets["GADNET_HOSTNAME"]
    field.setFocus()
    field.selectAll()
    QTest.keyClicks(field, "house.lan")
    assert window.draft["GADNET_HOSTNAME"] == "house.lan"
    QTest.keyClick(field, Qt.Key.Key_Tab)
    assert QApplication.focusWidget() is not field
    QTest.keyClick(QApplication.focusWidget(), Qt.Key.Key_Escape)
    assert window.page == 0


def test_invalid_hostname_keeps_current_card(window):
    window.show_page(1)
    window.widgets["GADNET_HOSTNAME"].setText("wrong.local")
    window.advance()
    assert window.page == 1
    assert window.message.isVisible()
    assert QApplication.focusWidget() == window.widgets["GADNET_HOSTNAME"]


def dismiss_dialog(result):
    dialog = QApplication.activeModalWidget()
    assert isinstance(dialog, QDialog)
    dialog.done(result)


def test_menu_keyboard_escape_restores_focus(window, app):
    window.menu_button.setFocus()
    QTimer.singleShot(
        10, lambda: QTest.keyClick(QApplication.activePopupWidget(), Qt.Key.Key_Escape)
    )
    window.open_menu()
    app.processEvents()
    assert not QApplication.activePopupWidget()
    assert QApplication.focusWidget() == window.menu_button


def test_dialog_mouse_cancels_draft(window):
    window.widgets["GADNET_HOSTNAME"].setText("house.lan")

    def click():
        dialog = QApplication.activeModalWidget()
        button = next(
            b for b in dialog.findChildren(QPushButton) if b.text() == "Cancel changes"
        )
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)

    QTimer.singleShot(10, click)
    window.ask("cancel")
    assert window.draft == window.store.saved


def test_dialog_escape_keeps_draft(window):
    window.widgets["GADNET_HOSTNAME"].setText("house.lan")
    QTimer.singleShot(
        10, lambda: QTest.keyClick(QApplication.activeModalWidget(), Qt.Key.Key_Escape)
    )
    window.ask("reset")
    assert window.draft["GADNET_HOSTNAME"] == "house.lan"


def test_finish_pauses_and_resume_works(window, monkeypatch):
    results = []
    monkeypatch.setattr(window, "finish", results.append)
    QTimer.singleShot(10, lambda: dismiss_dialog(2))
    window.ask("exit")
    assert window.content.currentIndex() == 1
    assert results == []
    QTest.mouseClick(window.resume, Qt.MouseButton.LeftButton)
    assert window.content.currentIndex() == 0


def test_stage1_requires_confirmation_and_successful_save(window, monkeypatch):
    results = []
    monkeypatch.setattr(window, "finish", results.append)
    window.show_page(5)
    window.advance()
    assert results == []
    window.confirmed.setChecked(True)
    monkeypatch.setattr(
        window.store,
        "save",
        lambda _: (_ for _ in ()).throw(ConfigError("Storage unavailable")),
    )
    window.advance()
    assert results == []
    assert "Could not save" in window.message.text()


@pytest.mark.parametrize("action,code", [("restart", 10), ("shutdown", 11)])
def test_device_actions_need_dialog_confirmation(window, monkeypatch, action, code):
    results = []
    monkeypatch.setattr(window, "finish", results.append)
    QTimer.singleShot(10, lambda: dismiss_dialog(0))
    window.ask(action)
    assert results == []
    QTimer.singleShot(10, lambda: dismiss_dialog(2))
    window.ask(action)
    assert results == [code]


def test_restore_defaults_only_changes_draft(window):
    window.widgets["GADNET_HOSTNAME"].setText("house.lan")
    assert window.save()
    saved = window.store.paths[0].read_bytes()
    QTimer.singleShot(10, lambda: dismiss_dialog(2))
    window.ask("reset")
    assert (
        window.draft["GADNET_HOSTNAME"]
        == window.store.factory.values()["GADNET_HOSTNAME"]
    )
    assert window.store.saved["GADNET_HOSTNAME"] == "house.lan"
    assert window.store.paths[0].read_bytes() == saved


def test_successful_approval_writes_settings_before_stage1(window, monkeypatch):
    results = []
    window.widgets["GADNET_HOSTNAME"].setText("house.lan")
    monkeypatch.setattr(window, "finish", results.append)
    window.show_page(5)
    window.confirmed.setChecked(True)
    window.advance()
    assert results == [0]
    assert window.store.saved["GADNET_HOSTNAME"] == "house.lan"
    assert window.store.paths[0].read_bytes() == window.store.paths[1].read_bytes()


def test_language_change_rebuild_preserves_draft(window, app):
    window.widgets["GADNET_HOSTNAME"].setText("house.lan")
    language = window.widgets["UI_LANGUAGE"]
    language.setCurrentIndex(language.findData("pl"))
    app.processEvents()
    assert window.widgets["GADNET_HOSTNAME"].text() == "house.lan"
    assert window.navigation[5].text().endswith("Podsumowanie")


def fake_net(root, wired=(), wireless=()):
    net = root / "net"
    for name in wired:
        (net / name).mkdir(parents=True)
    for name in wireless:
        (net / name / "wireless").mkdir(parents=True)
    return net


def test_board_without_radio_can_still_save(window, tmp_path, monkeypatch):
    monkeypatch.setattr(SetupWindow, "NET", fake_net(tmp_path, wired=["eth0"]))
    assert window.draft["WLAN_INTERFACE"] == "wlan0"
    assert window.check()


def test_absent_radio_choice_is_refused_when_another_exists(
    window, tmp_path, monkeypatch
):
    net = fake_net(tmp_path, wired=["eth0"], wireless=["wlan1"])
    monkeypatch.setattr(SetupWindow, "NET", net)
    assert not window.check()
    assert window.message.text().startswith("WLAN_INTERFACE")


def test_radio_that_appears_later_is_offered(window, tmp_path, monkeypatch, app):
    net = fake_net(tmp_path, wired=["eth0"])
    monkeypatch.setattr(SetupWindow, "NET", net)
    window.build()
    combo = window.widgets["WLAN_INTERFACE"]
    assert combo.count() == 1 and "wlan0" in combo.itemText(0)
    (net / "wlan0" / "wireless").mkdir(parents=True)
    window.build()
    app.processEvents()
    assert window.widgets["WLAN_INTERFACE"].itemData(0) == "wlan0"
    assert window.check()


def test_timezone_is_chosen_on_the_start_card_next_to_language(window, app):
    zone = window.widgets["TIMEZONE"]
    assert window.stack.widget(0).isAncestorOf(zone)
    assert window.draft["TIMEZONE"] == "Europe/Warsaw"
    assert "TIMEZONE" not in {s.key for s, _ in window.advanced_groups}
    zone.setCurrentIndex(zone.findText("America/New_York"))
    app.processEvents()
    assert window.draft["TIMEZONE"] == "America/New_York"
    assert window.clock.text().startswith("Time in this zone:")
    assert window.check(["UI_LANGUAGE", "TIMEZONE"])


def test_typed_unknown_timezone_keeps_the_start_card(window, app):
    window.show_page(0)
    zone = window.widgets["TIMEZONE"]
    zone.setEditText("Mars/Olympus")
    app.processEvents()
    assert window.clock.text() == "Unknown time zone."
    window.advance()
    assert window.page == 0
    assert window.message.text().startswith("TIMEZONE")


def test_timezone_search_matches_part_of_the_name(window):
    completer = window.widgets["TIMEZONE"].completer()
    completer.setCompletionPrefix("warsaw")
    assert completer.currentCompletion() == "Europe/Warsaw"
