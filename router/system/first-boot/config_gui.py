"""Local Qt Widgets setup on LinuxFB: no browser, desktop, or network listener."""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import zoneinfo
from datetime import datetime
from pathlib import Path

from PyQt6.QtCore import QPoint, Qt, QTimer
from PyQt6.QtGui import QCloseEvent, QColor, QIcon, QPainter, QPen, QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QCompleter,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMenu,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from setup_config import ConfigError, ConfigStore, timezones, validate

ROOT = Path(__file__).resolve().parents[3]
LOCALE_DIR = ROOT / "router/locale"
if not LOCALE_DIR.is_dir():
    LOCALE_DIR = ROOT / "locale"
LOGO_PATH = ROOT / "router/api/static/images/gadnet-logo.png"
if not LOGO_PATH.is_file():
    LOGO_PATH = ROOT / "api/static/images/gadnet-logo.png"
log = logging.getLogger("config-gui")

FIELDS = {
    "UI_LANGUAGE": ("Interface language", "Choose the language of the router's pages."),
    "TIMEZONE": (
        "Time zone",
        "Used for the clock, schedules and logs. Type a city to search, such as Warsaw.",
    ),
    "GADNET_HOSTNAME": (
        "Router name",
        "Use at least two labels, such as home.lan. Do not use .local.",
    ),
    "WIFI_COUNTRY": (
        "Wi-Fi country",
        "Determines the radio channels permitted in your country.",
    ),
    "CERT_SUBJECT_ORGANIZATION": (
        "Certificate organization",
        "Certificate details, separate from the Wi-Fi network name.",
    ),
    "WAN_INTERFACE": (
        "Internet port (WAN)",
        "Choose the wired port connected to the Internet. Automatic detection is available.",
    ),
    "ROUTER_IP": ("Router address", "The gateway address used by devices at home."),
    "ROUTER_SUBNET": (
        "Home subnet",
        "The router address and DHCP pools must belong to this subnet.",
    ),
    "SETUP_LAN_DHCP_START": (
        "First setup DHCP address",
        "The first address offered during initial setup.",
    ),
    "SETUP_LAN_DHCP_END": (
        "Last setup DHCP address",
        "The last address offered during initial setup.",
    ),
    "LAN_DHCP_START": (
        "First LAN DHCP address",
        "The first address in the plain LAN pool.",
    ),
    "LAN_DHCP_END": (
        "Last LAN DHCP address",
        "The last address in the plain LAN pool.",
    ),
    "BRIDGE_LAN": ("LAN bridge", "Internal setting. Read only."),
    "WLAN_INTERFACE": ("Wi-Fi adapter", "Choose an adapter present on this device."),
    "WIFI_DEFAULT_CHANNEL_WIDTH": (
        "Channel width",
        "Automatic uses the default for the selected band.",
    ),
    "AP_ISOLATION": (
        "Isolate Wi-Fi devices",
        "Routes traffic between devices through the router's rules.",
    ),
    "WIFI_80211AX_ENABLED": (
        "Wi-Fi 6 when supported",
        "Automatic enables Wi-Fi 6 only when the hardware supports it.",
    ),
    "WIFI_WPA3_SAE_AP_ENABLED": (
        "WPA3 access point",
        "Keep disabled for the built-in Raspberry Pi radio. Requires a compatible external adapter.",
    ),
    "WIFI_DFS_AP_ENABLED": (
        "DFS radio channels",
        "Keep disabled for the built-in radio. Requires radar-detection support.",
    ),
    "ADMIN_CLIENT_CERT_VALIDITY_DAYS": (
        "Administrator certificate validity (days)",
        "From 30 to 825 days.",
    ),
    "LBU_COMMIT_TIMEOUT": (
        "Persistent save timeout (seconds)",
        "Increase for a slow storage card or large overlay.",
    ),
    "STAGE1_RESTART_COUNTDOWN": (
        "Restart countdown (seconds)",
        "Zero restarts immediately after the final save.",
    ),
}
PAGES = [
    (
        "Start",
        "Configure your router",
        "Check the settings before the first initialization.",
        ["UI_LANGUAGE", "TIMEZONE"],
    ),
    (
        "Router",
        "Router name and country",
        "Choose how the router will be addressed at home.",
        ["GADNET_HOSTNAME", "WIFI_COUNTRY", "CERT_SUBJECT_ORGANIZATION"],
    ),
    (
        "Network",
        "Home network",
        "Choose the Internet port and check the address pools.",
        [
            "WAN_INTERFACE",
            "ROUTER_IP",
            "ROUTER_SUBNET",
            "SETUP_LAN_DHCP_START",
            "SETUP_LAN_DHCP_END",
            "LAN_DHCP_START",
            "LAN_DHCP_END",
            "BRIDGE_LAN",
        ],
    ),
    (
        "Wi-Fi",
        "Wi-Fi settings",
        "Choose the adapter and wireless operating settings.",
        [
            "WLAN_INTERFACE",
            "WIFI_DEFAULT_CHANNEL_WIDTH",
            "AP_ISOLATION",
            "WIFI_80211AX_ENABLED",
            "WIFI_WPA3_SAE_AP_ENABLED",
            "WIFI_DFS_AP_ENABLED",
        ],
    ),
    (
        "Advanced",
        "Advanced settings",
        "Change these only if your configuration requires it.",
        [],
    ),
    (
        "Review",
        "Review before starting",
        "Initialization begins only after the configuration has been saved successfully.",
        [],
    ),
]
STYLE = """
QWidget { background: #0f172a; color: #edf1f6; font: 14px 'DejaVu Sans'; }
QWidget#header, QWidget#sidebar, QWidget#hints { background: #171717; }
QLabel { background: transparent; }
QLabel[small="true"] { color: #b0bbc9; font-size: 12px; }
QLabel[heading="true"] { font-size: 22px; font-weight: 500; }
QLabel#message { color: #fca5a5; padding: 10px 0; }
QPushButton { background: #182133; border: 1px solid #303b4b; border-radius: 7px; padding: 10px 14px; }
QPushButton:hover { background: #20303b; }
QPushButton:focus, QLineEdit:focus, QComboBox:focus, QCheckBox:focus { border: 2px solid #70d5db; }
QPushButton:disabled { color: #78818d; }
QPushButton[nav="true"] { background: transparent; border: 0; text-align: left; font-size: 13px; }
QPushButton[nav="true"][active="true"] { background: #153037; color: #70d5db; }
QPushButton[primary="true"] { background: qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 #0c7e84,stop:1 #09696e); }
QPushButton#menu { background: transparent; border: 0; text-align: left; }
QPushButton#menu:focus { border: 2px solid #70d5db; }
QLineEdit, QComboBox { background: #172131; border: 1px solid #303b4b; border-radius: 6px; padding: 10px; }
QComboBox QAbstractItemView { background: #182133; selection-background-color: #153037; }
QCheckBox { padding: 10px 0; background: transparent; }
QScrollArea, QScrollArea > QWidget > QWidget { border: 0; }
QTableWidget { background: #0f172a; border: 0; gridline-color: #303b4b; }
QHeaderView::section { background: #182133; color: #b0bbc9; border: 0; padding: 8px; }
QMenu { background: #182133; border: 1px solid #303b4b; padding: 8px; }
QMenu::item { padding: 12px 16px; }
QMenu::item:selected { background: #153037; }
QMenu::item:disabled { color: #78818d; }
QDialog { background: #182133; }
"""


def label(text: str, small: bool = False) -> QLabel:
    widget = QLabel(text)
    widget.setWordWrap(True)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setProperty("small", small)
    return widget


class SetupWindow(QWidget):
    NET = Path("/sys/class/net")

    def __init__(self, store: ConfigStore, preview: bool = False):
        super().__init__()
        self.store = store
        self.preview = preview
        self.draft = store.saved.copy()
        self.page = 0
        self.allow_close = False
        self.widgets: dict[str, QWidget] = {}
        self.translations = json.loads(
            (LOCALE_DIR / "pl/setup-gui.json").read_text(encoding="utf-8")
        )
        self.interfaces: list[str] = []
        self.build()

    @classmethod
    def detect_interfaces(cls) -> list[str]:
        net = cls.NET
        return (
            sorted(p.name for p in net.iterdir() if p.name != "lo")
            if net.exists()
            else []
        )

    def wireless(self) -> list[str]:
        return [x for x in self.interfaces if (self.NET / x / "wireless").exists()]

    def t(self, source: str) -> str:
        return (
            self.translations.get(source, source)
            if self.draft.get("UI_LANGUAGE") == "pl"
            else source
        )

    def build(self) -> None:
        if self.layout():
            old = self.layout().takeAt(0)
            if old and old.widget():
                old.widget().deleteLater()
        else:
            self.setLayout(QVBoxLayout())
            self.layout().setContentsMargins(0, 0, 0, 0)
        self.widgets = {}
        self.interfaces = self.detect_interfaces()
        container = QWidget()
        self.layout().addWidget(container)
        outer = QVBoxLayout(container)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        header = QWidget(objectName="header")
        row = QHBoxLayout(header)
        row.setContentsMargins(26, 18, 26, 18)
        logo = QLabel()
        logo.setPixmap(
            QPixmap(str(LOGO_PATH)).scaled(
                88,
                50,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
        )
        logo.setAccessibleName("GADNET")
        row.addWidget(logo)
        row.addWidget(
            label(
                self.t("First initialization")
                + "\n"
                + self.t("Raspberry Pi configuration")
            )
        )
        row.addStretch()
        row.addWidget(
            label(
                (
                    self.t("Local configuration")
                    if not self.preview
                    else self.t("Preview — no device changes")
                ),
                True,
            )
        )
        outer.addWidget(header)
        body = QHBoxLayout()
        body.setSpacing(0)
        sidebar = QWidget(objectName="sidebar")
        sidebar.setFixedWidth(210)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(14, 22, 14, 20)
        self.navigation = []
        for i, (name, _, _, _) in enumerate(PAGES):
            button = self.button(
                f"{i+1:02d}   {self.t(name)}",
                lambda checked=False, n=i: self.show_page(n),
            )
            button.setProperty("nav", True)
            side.addWidget(button)
            self.navigation.append(button)
        side.addSpacing(24)
        side.addWidget(label(self.t("Monitor · keyboard · mouse"), True))
        side.addStretch()
        self.menu_button = self.button(self.t("Menu"), self.open_menu)
        icon = QPixmap(18, 18)
        icon.fill(Qt.GlobalColor.transparent)
        painter = QPainter(icon)
        painter.setPen(QPen(QColor("#b0bbc9"), 1.5))
        for y in (4, 9, 14):
            painter.drawLine(2, y, 16, y)
        painter.end()
        self.menu_button.setIcon(QIcon(icon))
        self.menu_button.setObjectName("menu")
        self.menu_button.setAccessibleName(self.t("Configuration and device menu"))
        side.addWidget(self.menu_button)
        body.addWidget(sidebar)
        self.content = QStackedWidget()
        normal = QWidget()
        normal_layout = QVBoxLayout(normal)
        normal_layout.setContentsMargins(26, 26, 26, 22)
        self.stack = QStackedWidget()
        self.basic_keys = {key for _, _, _, keys in PAGES for key in keys}
        for n, (_, title, intro, keys) in enumerate(PAGES):
            panel = QWidget()
            layout = QVBoxLayout(panel)
            layout.setContentsMargins(0, 0, 0, 0)
            layout.addWidget(label(self.t("Before Stage 1"), True))
            heading = label(self.t(title))
            heading.setProperty("heading", True)
            layout.addWidget(heading)
            layout.addWidget(label(self.t(intro), True))
            layout.addSpacing(16)
            if n == 4:
                self.advanced(layout)
            elif n == 5:
                self.review = QTableWidget(0, 3)
                self.review.setHorizontalHeaderLabels(
                    [self.t("Setting"), self.t("Value"), self.t("Status")]
                )
                self.review.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
                self.review.verticalHeader().hide()
                self.review.horizontalHeader().setStretchLastSection(True)
                self.review.setAccessibleName(self.t("Settings to save"))
                layout.addWidget(self.review)
                self.confirmed = QCheckBox(
                    self.t(
                        "I have checked the settings and want to begin initialization."
                    )
                )
                layout.addWidget(self.confirmed)
            else:
                form_panel = QWidget()
                forms = QVBoxLayout(form_panel)
                forms.setContentsMargins(0, 0, 0, 0)
                for key in keys:
                    if key in self.store.document.settings:
                        self.add_field(forms, key, readonly=key == "BRIDGE_LAN")
                if n == 0 and "TIMEZONE" in self.widgets:
                    self.clock = label("", True)
                    forms.addWidget(self.clock)
                    self.update_clock()
                if n == 0:
                    forms.addWidget(
                        label(
                            self.t(
                                "Recommended settings are loaded. You can adjust them on the next pages."
                            )
                        )
                    )
                    forms.addWidget(
                        label(
                            self.t(
                                "Changes remain a draft until saved. You can cancel changes or pause configuration."
                            ),
                            True,
                        )
                    )
                if n == 1:
                    self.address = label(
                        "https://admin." + self.draft.get("GADNET_HOSTNAME", ""), True
                    )
                    forms.addWidget(self.address)
                if n == 3 and not self.wireless():
                    forms.addWidget(
                        label(
                            self.t(
                                "No Wi-Fi adapter was detected. Initialization continues without Wi-Fi; the router uses its wired ports."
                            )
                        )
                    )
                if n == 3:
                    forms.addWidget(
                        label(
                            self.t(
                                "The Wi-Fi network name and password are configured later. This page prepares the radio before Stage 1."
                            ),
                            True,
                        )
                    )
                forms.addStretch()
                layout.addWidget(self.scroll(form_panel))
            self.stack.addWidget(panel)
        normal_layout.addWidget(self.stack)
        self.message = label("")
        self.message.setObjectName("message")
        self.message.hide()
        normal_layout.addWidget(self.message)
        buttons = QHBoxLayout()
        self.back = self.button(self.t("Back"), lambda: self.show_page(self.page - 1))
        buttons.addWidget(self.back)
        buttons.addStretch()
        self.save_button = self.button(self.t("Save settings"), self.save)
        buttons.addWidget(self.save_button)
        self.next = self.button(self.t("Next →"), self.advance, primary=True)
        buttons.addWidget(self.next)
        normal_layout.addLayout(buttons)
        self.content.addWidget(normal)
        paused = QWidget()
        paused_layout = QVBoxLayout(paused)
        paused_layout.setContentsMargins(35, 35, 35, 35)
        paused_layout.addWidget(label(self.t("Configuration paused")))
        paused_layout.addWidget(
            label(
                self.t(
                    "Stage 1 has not started. You can return to the saved settings at any time."
                ),
                True,
            )
        )
        self.resume = self.button(
            self.t("Return to configuration"), self.resume_setup, primary=True
        )
        paused_layout.addWidget(self.resume)
        paused_layout.addStretch()
        self.content.addWidget(paused)
        body.addWidget(self.content, 1)
        outer.addLayout(body, 1)
        self.hints = label(
            self.t(
                "Tab: next field · Shift+Tab: previous · Enter: confirm · Space: select · Esc: back"
            ),
            True,
        )
        self.hints.setObjectName("hints")
        self.hints.setContentsMargins(26, 13, 26, 13)
        outer.addWidget(self.hints)
        self.show_page(self.page, focus=False)
        self.setStyleSheet(STYLE)

    def button(self, text, callback, primary=False):
        button = QPushButton(text)
        button.setMinimumHeight(44)
        button.setProperty("primary", primary)
        button.clicked.connect(callback)
        return button

    @staticmethod
    def scroll(widget):
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setWidget(widget)
        return area

    def add_field(self, layout, key, readonly=False):
        setting = self.store.document.settings[key]
        title, help_text = FIELDS.get(
            key, (key.replace("_", " ").title(), setting.help)
        )
        caption = label(self.t(title))
        layout.addWidget(caption)
        options = {
            "UI_LANGUAGE": [(self.t("English"), "en"), (self.t("Polish"), "pl")],
            "WIFI_COUNTRY": [
                (self.t("Poland (PL)"), "PL"),
                (self.t("Germany (DE)"), "DE"),
                (self.t("Czechia (CZ)"), "CZ"),
                (self.t("United Kingdom (GB)"), "GB"),
            ],
            "WAN_INTERFACE": [(self.t("Automatic detection"), "")]
            + [(x, x) for x in self.interfaces if x not in self.wireless()],
            "WLAN_INTERFACE": [(x, x) for x in self.wireless()]
            or [
                (
                    self.t("No Wi-Fi adapter detected")
                    + f" ({self.draft['WLAN_INTERFACE']})",
                    self.draft["WLAN_INTERFACE"],
                )
            ],
            "WIFI_DEFAULT_CHANNEL_WIDTH": [
                (self.t("Automatic"), "auto"),
                ("20 MHz", "20"),
                ("40 MHz", "40"),
                ("80 MHz", "80"),
            ],
            "WIFI_80211AX_ENABLED": [
                (self.t("When supported"), "auto"),
                (self.t("Disabled"), "false"),
            ],
        }
        if key == "TIMEZONE" and not readonly:
            widget = QComboBox()
            widget.setEditable(True)
            widget.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
            zones = timezones()
            if self.draft[key] not in zones:
                zones.append(self.draft[key])
            widget.addItems(zones)
            completer = QCompleter(zones, widget)
            completer.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
            completer.setFilterMode(Qt.MatchFlag.MatchContains)
            widget.setCompleter(completer)
            widget.setCurrentText(self.draft[key])
            widget.currentTextChanged.connect(
                lambda text, k=key: self.changed(k, text.strip())
            )
            widget.lineEdit().returnPressed.connect(self.advance)
        elif key in options and not readonly:
            widget = QComboBox()
            choices = options[key].copy()
            if self.draft[key] not in [v for _, v in choices]:
                choices.append((self.draft[key], self.draft[key]))
            for text, data in choices:
                widget.addItem(text, data)
            widget.setCurrentIndex(widget.findData(self.draft[key]))
            widget.currentIndexChanged.connect(
                lambda _i, k=key, w=widget: self.changed(k, w.currentData())
            )
        elif setting.value in ("true", "false"):
            widget = QCheckBox(self.t("Enabled"))
            widget.setChecked(self.draft[key] == "true")
            widget.toggled.connect(
                lambda checked, k=key: self.changed(k, "true" if checked else "false")
            )
        else:
            widget = QLineEdit(self.draft[key])
            widget.setReadOnly(readonly or setting.readonly)
            widget.textChanged.connect(lambda text, k=key: self.changed(k, text))
            widget.returnPressed.connect(self.advance)
        widget.setEnabled(not setting.readonly or readonly)
        if readonly and isinstance(widget, QLineEdit):
            widget.setReadOnly(True)
        widget.setAccessibleName(self.t(title))
        widget.setMinimumHeight(44)
        widget.setAccessibleDescription(self.t(help_text))
        widget.setObjectName(key)
        caption.setBuddy(widget)
        widget.setToolTip(self.t(help_text))
        layout.addWidget(widget)
        layout.addWidget(label(self.t(help_text), True))
        layout.addSpacing(8)
        self.widgets[key] = widget

    def advanced(self, layout):
        self.search = QLineEdit()
        self.search.setPlaceholderText(self.t("Find a setting"))
        self.search.setAccessibleName(self.t("Find a setting"))
        layout.addWidget(self.search)
        panel = QWidget()
        forms = QVBoxLayout(panel)
        forms.setContentsMargins(0, 0, 0, 0)
        self.advanced_groups = []
        for setting in self.store.document.settings.values():
            if setting.key in self.basic_keys or setting.readonly:
                continue
            group = QWidget()
            group_layout = QVBoxLayout(group)
            group_layout.setContentsMargins(0, 6, 0, 6)
            self.add_field(group_layout, setting.key)
            group_layout.addWidget(label(setting.section + " · " + setting.key, True))
            forms.addWidget(group)
            self.advanced_groups.append((setting, group))
        forms.addStretch()
        self.advanced_scroll = self.scroll(panel)
        layout.addWidget(self.advanced_scroll)
        self.search.textChanged.connect(self.filter_advanced)

    def filter_advanced(self, text):
        for setting, group in self.advanced_groups:
            title = self.t(
                FIELDS.get(setting.key, (setting.key.replace("_", " ").title(), ""))[0]
            )
            group.setVisible(
                text.casefold()
                in (title + setting.key + setting.help + setting.section).casefold()
            )

    def changed(self, key, value):
        self.draft[key] = value
        if hasattr(self, "confirmed"):
            self.confirmed.setChecked(False)
        if key == "GADNET_HOSTNAME" and hasattr(self, "address"):
            self.address.setText("https://admin." + value)
        if key == "UI_LANGUAGE" and hasattr(self, "content"):
            QTimer.singleShot(0, self.build)
        if key == "TIMEZONE":
            self.update_clock()

    def update_clock(self):
        if not hasattr(self, "clock"):
            return
        try:
            now = datetime.now(zoneinfo.ZoneInfo(self.draft.get("TIMEZONE", "")))
        except (zoneinfo.ZoneInfoNotFoundError, ValueError):
            self.clock.setText(self.t("Unknown time zone."))
            return
        self.clock.setText(
            self.t("Time in this zone: {time}").format(time=now.strftime("%H:%M"))
        )

    def show_page(self, n, focus=True):
        self.page = max(0, min(5, n))
        self.stack.setCurrentIndex(self.page)
        self.back.setEnabled(self.page > 0)
        self.save_button.setVisible(self.page == 5)
        self.next.setText(
            self.t("Save and begin Stage 1") if self.page == 5 else self.t("Next →")
        )
        for i, button in enumerate(self.navigation):
            button.setProperty("active", i == self.page)
            button.style().unpolish(button)
            button.style().polish(button)
        self.message.hide()
        if self.page == 5:
            self.update_review()
        if focus:
            keys = PAGES[self.page][3]
            if keys:
                self.widgets[keys[0]].setFocus()
            elif self.page == 4:
                self.search.setFocus()
            else:
                self.confirmed.setFocus()

    def update_review(self):
        keys = [k for k in self.draft if k in self.widgets]
        self.review.setRowCount(len(keys))
        for row, key in enumerate(keys):
            name = self.t(FIELDS.get(key, (key.replace("_", " ").title(), ""))[0])
            value = self.draft[key]
            status = self.t("Changed") if value != self.store.saved.get(key) else ""
            for col, text in enumerate((name, value, status)):
                self.review.setItem(row, col, QTableWidgetItem(text))
        self.review.resizeColumnToContents(0)
        self.review.setColumnWidth(1, 240)

    def check(self, keys=None):
        errors = validate(self.draft, self.store.document)
        self.interfaces = self.detect_interfaces()
        wireless = self.wireless()
        wan = self.draft.get("WAN_INTERFACE")
        if self.interfaces and wan and wan not in self.interfaces:
            errors["WAN_INTERFACE"] = "Choose an adapter present on this device."
        if wireless and self.draft.get("WLAN_INTERFACE") not in wireless:
            errors["WLAN_INTERFACE"] = "Choose an adapter present on this device."
        if keys is not None:
            errors = {key: error for key, error in errors.items() if key in keys}
        if not errors:
            return True
        key = next(iter(errors))
        page = next((i for i, (_, _, _, keys) in enumerate(PAGES) if key in keys), 4)
        self.show_page(page, focus=False)
        if page == 4:
            self.search.clear()
        self.message.setText(key + ": " + self.t(errors[key]))
        self.message.show()
        if key in self.widgets:
            self.widgets[key].setFocus()
            if page == 4:
                self.advanced_scroll.ensureWidgetVisible(self.widgets[key])
        return False

    def save(self):
        if not self.check():
            return False
        try:
            if not self.preview:
                self.store.save(self.draft)
            else:
                self.store.saved = self.draft.copy()
            self.draft = self.store.saved.copy()
            self.message.setText(
                self.t("Settings saved. Initialization has not started.")
            )
            self.message.show()
            return True
        except (OSError, ConfigError) as exc:
            log.exception("Configuration save failed")
            self.message.setText(
                self.t("Could not save settings. Initialization remains paused.")
                + "\n"
                + str(exc)
            )
            self.message.show()
            return False

    def advance(self):
        if self.page < 5:
            keys = PAGES[self.page][3] if self.page < 4 else None
            if self.check(keys):
                self.show_page(self.page + 1)
        elif not self.confirmed.isChecked():
            self.message.setText(self.t("Confirm that you have checked the settings."))
            self.message.show()
            self.confirmed.setFocus()
        elif self.save():
            self.finish(0)

    def open_menu(self):
        menu = QMenu(self)
        self.active_menu = menu
        menu.addAction(self.t("Cancel changes"), lambda: self.ask("cancel"))
        menu.actions()[-1].setEnabled(self.draft != self.store.saved)
        menu.addAction(self.t("Restore defaults"), lambda: self.ask("reset"))
        menu.addAction(self.t("Finish configuration"), lambda: self.ask("exit"))
        menu.addSeparator()
        menu.addAction(self.t("Restart device"), lambda: self.ask("restart"))
        menu.addAction(self.t("Shut down device"), lambda: self.ask("shutdown"))
        position = self.menu_button.mapToGlobal(self.menu_button.rect().topLeft())
        menu.exec(position - QPoint(0, menu.sizeHint().height()))
        self.activateWindow()
        self.menu_button.setFocus()

    def ask(self, action):
        content = {
            "cancel": (
                "Cancel unsaved changes?",
                "Restore the last saved settings and stay in the editor.",
                "Cancel changes",
            ),
            "reset": (
                "Restore the default settings?",
                "Only the form values will change. This does not erase device data or perform a factory reset.",
                "Restore defaults",
            ),
            "exit": (
                "Finish configuration?",
                "Stage 1 will remain paused. Save your changes or discard them and return later.",
                "Finish without saving",
            ),
            "restart": (
                "Restart the device?",
                "After restarting, the editor will open with the last saved settings.",
                "Restart without saving",
            ),
            "shutdown": (
                "Shut down the device?",
                "Disconnect power only after the system has finished shutting down.",
                "Shut down without saving",
            ),
        }
        title, description, discard_text = content[action]
        dialog = QDialog(self)
        dialog.setWindowTitle(self.t(title))
        dialog.setMinimumWidth(460)
        layout = QVBoxLayout(dialog)
        layout.addWidget(label(self.t(title)))
        layout.addWidget(label(self.t(description), True))
        stay = self.button(self.t("Return to configuration"), dialog.reject)
        layout.addWidget(stay)
        discard = self.button(self.t(discard_text), lambda: dialog.done(2))
        layout.addWidget(discard)
        if action in ("exit", "restart", "shutdown") and self.draft != self.store.saved:
            layout.addWidget(
                self.button(
                    self.t("Save and continue"), lambda: dialog.done(3), primary=True
                )
            )
        stay.setDefault(True)
        stay.setFocus()
        result = dialog.exec()
        if result not in (2, 3):
            return
        if result == 3 and not self.save():
            return
        if action == "reset":
            self.draft.update(
                {
                    key: value
                    for key, value in self.store.factory.values().items()
                    if key in self.widgets
                    and not self.store.document.settings[key].readonly
                }
            )
            self.build()
        elif action == "cancel":
            self.draft = self.store.saved.copy()
            self.build()
        elif action == "exit":
            self.draft = self.store.saved.copy()
            self.build()
            self.content.setCurrentIndex(1)
            self.resume.setFocus()
        else:
            self.finish(10 if action == "restart" else 11)

    def resume_setup(self):
        self.content.setCurrentIndex(0)
        self.show_page(self.page)

    def finish(self, code):
        if self.preview:
            self.message.setText(self.t("Preview — no device changes"))
            self.message.show()
            return
        self.allow_close = True
        QApplication.instance().exit(code)

    def keyPressEvent(self, event):
        if event.key() == Qt.Key.Key_Escape:
            if self.page > 0 and self.content.currentIndex() == 0:
                self.show_page(self.page - 1)
            else:
                self.ask("exit")
            event.accept()
        else:
            super().keyPressEvent(event)

    def closeEvent(self, event: QCloseEvent):
        if self.allow_close:
            event.accept()
        else:
            event.ignore()
            self.ask("exit")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--conf", type=Path, required=True)
    parser.add_argument("--fallback-conf", type=Path, required=True)
    parser.add_argument("--factory-conf", type=Path, required=True)
    parser.add_argument("--windowed", action="store_true")
    parser.add_argument("--preview", action="store_true")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    app = QApplication(sys.argv[:1])
    app.setApplicationName("GADNET Setup")
    store = ConfigStore(
        args.conf, args.fallback_conf, args.factory_conf, read_only=args.preview
    )
    window = SetupWindow(store, args.preview)
    window.resize(1024, 720)
    window.show() if args.windowed else window.showFullScreen()
    timer = QTimer()
    timer.timeout.connect(lambda: None)
    timer.start(250)
    signal.signal(signal.SIGTERM, lambda *_: app.exit(1))
    signal.signal(signal.SIGINT, lambda *_: app.exit(1))
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
