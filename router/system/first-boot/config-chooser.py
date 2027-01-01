#!/usr/bin/env python3

__version__ = "1.0.0"

__all__ = [
    "BaseScreen",
    "Blank",
    "ChoiceScreen",
    "Comment",
    "ConfLine",
    "ConfigChooserApp",
    "EditorScreen",
    "Export",
    "KeyboardInput",
    "SectionHeader",
    "SystemConfParser",
    "main",
]

import argparse
import atexit
import contextlib
import io
import logging
import os
import re
import signal
import sys
import textwrap
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import IO, Any, Self

log = logging.getLogger("config-chooser")

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress_bar import ProgressBar
    from rich.table import Table
    from rich.text import Text
except ImportError:
    log.critical("Rich not available, exiting")
    sys.exit(1)

from tui_common import (
    COL_BAR_BG,
    COL_BORDER,
    COL_DIM,
    COL_HIGHLIGHT,
    COL_TEAL,
    COL_TEXT,
    COL_YELLOW,
    PANEL_PAD_BAR,
    PANEL_PAD_BLOCK,
    detect_terminal_size,
    flush_frame,
    render_footer,
    render_header,
)

try:
    import select
    import termios
    import tty

    HAS_TERMIOS = True
except ImportError:
    HAS_TERMIOS = False

DEFAULT_CONF_PATH = "/opt/gadnet/config/system.conf"
DEFAULT_FALLBACK_CONF = "/etc/gadnet/system.conf"
DEFAULT_TTY = "/dev/tty1"
DEFAULT_TIMEOUT = 30

DESCRIPTION_MAX_LINES = 3

HIDDEN_SECTIONS = frozenset(
    s.upper()
    for s in [
        "BUILD CONFIGURATION",
        "LBU OVERLAY CONFIGURATION",
        "PATH CONFIGURATION",
        "EVENT SYSTEM CONFIGURATION",
        "EVENT SYSTEM CONFIGURATION (NEW)",
        "TERMINAL OUTPUT COLORS",
        "TERMINAL OUTPUT COLORS - DISABLED FOR CLEAN LOGS",
    ]
)

READONLY_KEYS = frozenset(
    {
        "EXPECTED_WAN_INTERFACE",
        "REDIS_CONF",
        "REDIS_DATA_DIR",
        "REDIS_LOG_FILE",
        "REDIS_PID_FILE",
        "REDIS_USER",
        "REDIS_GROUP",
    }
)

KEY_UP = "up"
KEY_DOWN = "down"
KEY_LEFT = "left"
KEY_RIGHT = "right"
KEY_ENTER = "enter"
KEY_ESC = "esc"
KEY_TAB = "tab"
KEY_BACKSPACE = "backspace"
KEY_PAGEUP = "pageup"
KEY_PAGEDOWN = "pagedown"
KEY_HOME = "home"
KEY_END = "end"

_BYTE_BS = 8
_BYTE_TAB = 9
_BYTE_LF = 10
_BYTE_CR = 13
_BYTE_ESC = 27
_BYTE_SPACE = 32
_BYTE_DEL = 127
_CSI_BRACKET = ord("[")
_CSI_PARAM_LO = ord("0")
_CSI_PARAM_HI = ord("?")
_CSI_FINAL_LO = 0x40
_CSI_FINAL_HI = 0x7E
_CSI_TILDE = ord("~")

_CSI_KEY_MAP: dict[int, str] = {
    ord("A"): KEY_UP,
    ord("B"): KEY_DOWN,
    ord("C"): KEY_RIGHT,
    ord("D"): KEY_LEFT,
    ord("H"): KEY_HOME,
    ord("F"): KEY_END,
}

_CSI_TILDE_MAP: dict[str, str] = {
    "5": KEY_PAGEUP,
    "6": KEY_PAGEDOWN,
    "1": KEY_HOME,
    "4": KEY_END,
}


class ValueType(StrEnum):

    IPV4 = "ipv4"
    CIDR = "cidr"
    PORT = "port"
    BOOLEAN = "boolean"
    INTEGER = "integer"
    FLOAT = "float"
    INTERFACE = "interface"
    PATH = "path"
    STRING = "string"


@dataclass(slots=True)
class ConfLine:

    raw: str


@dataclass(slots=True)
class SectionHeader(ConfLine):

    name: str = ""


@dataclass(slots=True)
class Comment(ConfLine):

    text: str = ""


@dataclass(slots=True)
class Export(ConfLine):

    key: str = ""
    value: str = ""
    modified_value: str | None = None
    section: str = ""
    description: str = ""
    readonly: bool = False


@dataclass(slots=True)
class Blank(ConfLine):
    pass


@dataclass(slots=True)
class EditorField:

    export: Export
    label: str = ""
    value_type: ValueType = ValueType.STRING


@dataclass(slots=True)
class EditorSection:

    name: str
    fields: list[EditorField] = field(default_factory=list)


_RE_SECTION_BOUNDARY = re.compile(r"^#\s*={10,}\s*$")
_RE_SECTION_NAME = re.compile(r"^#\s+(.+?)\s*$")
_RE_EXPORT = re.compile(
    r'^(?:export\s+)?([A-Z_][A-Z0-9_]*)=(".*?"|\'.*?\'|[^\s#]*)(\s*#.*)?$'
)
_RE_SHELL_EXPANSION = re.compile(r"\$\(|\$\{[^}]*:-\$\(")
_RE_COMMENT_DIVIDER = re.compile(r"^[-=]{5,}$")
_RE_COMMENT_PSEUDO_HEADER = re.compile(r"^={3,}\s*(.+?)\s*={3,}$")

_RE_IPV4 = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


_EXPLICIT_TYPE_MAP: dict[str, ValueType] = {
    "REDIS_APPENDONLY": ValueType.BOOLEAN,
    "REDIS_PROTECTED_MODE": ValueType.BOOLEAN,
    "REDIS_IO_THREADS_DO_READS": ValueType.BOOLEAN,
    "REDIS_LAZYFREE_LAZY_EVICTION": ValueType.BOOLEAN,
    "REDIS_LAZYFREE_LAZY_EXPIRE": ValueType.BOOLEAN,
    "REDIS_DAEMONIZE": ValueType.BOOLEAN,
    "DNSSEC_PERMISSIVE": ValueType.BOOLEAN,
    "DNS_PREFETCH": ValueType.BOOLEAN,
    "DNS_SERVE_STALE": ValueType.BOOLEAN,
    "REDIS_HOST": ValueType.IPV4,
    "UNBOUND_HOST": ValueType.IPV4,
    "ROUTER_IP": ValueType.IPV4,
    "SETUP_AP_IP": ValueType.IPV4,
    "REDIS_VM_OVERCOMMIT": ValueType.INTEGER,
    "REDIS_IO_THREADS": ValueType.INTEGER,
    "REDIS_DATABASES": ValueType.INTEGER,
    "REDIS_MAXCLIENTS": ValueType.INTEGER,
    "REDIS_DATABASE": ValueType.INTEGER,
    "NETWORK_MODE": ValueType.STRING,
    "REDIS_LOGLEVEL": ValueType.STRING,
    "REDIS_SUPERVISED": ValueType.STRING,
    "REDIS_APPENDFSYNC": ValueType.STRING,
    "REDIS_MAXMEMORY": ValueType.STRING,
    "REDIS_MAXMEMORY_POLICY": ValueType.STRING,
    "IMAGE_SIZE": ValueType.STRING,
    "BOOT_PARTITION_SIZE": ValueType.STRING,
}


_SUFFIX_TYPE_TABLE: list[tuple[tuple[str, ...], ValueType]] = [
    (("_ENABLED",), ValueType.BOOLEAN),
    (("_SUBNET",), ValueType.CIDR),
    (
        (
            "_IP",
            "_GATEWAY",
            "_PRIMARY",
            "_SECONDARY",
            "_DHCP_START",
            "_DHCP_END",
            "_IP_START",
            "_IP_END",
        ),
        ValueType.IPV4,
    ),
    (("_PORT",), ValueType.PORT),
    (("_INTERFACE", "_INTERFACES", "_BRIDGE"), ValueType.INTERFACE),
    (("_DIR", "_FILE", "_CONF", "_PATH", "_CONFIG"), ValueType.PATH),
    (("_INTERVAL", "_DELAY"), ValueType.FLOAT),
    (
        (
            "_TIMEOUT",
            "_RETRIES",
            "_COUNT",
            "_MINUTES",
            "_LENGTH",
            "_ATTEMPTS",
            "_LIMIT",
            "_THRESHOLD",
            "_SAMPLES",
            "_BACKLOG",
            "_MAX_LEN",
            "_SIZE_MB",
            "_TTL",
            "_INTERVAL_MINUTES",
        ),
        ValueType.INTEGER,
    ),
]

_BOOLEAN_KEYS = frozenset({"KEEP_TEMP_FILES", "ENABLE_PROFILING"})


def infer_value_type(key: str) -> ValueType:
    k = key.upper()

    if k in _EXPLICIT_TYPE_MAP:
        return _EXPLICIT_TYPE_MAP[k]

    if k.startswith(("PASSWORD_REQUIRE_", "DEBUG", "VERBOSE")) or k in _BOOLEAN_KEYS:
        return ValueType.BOOLEAN

    for suffixes, vtype in _SUFFIX_TYPE_TABLE:
        if k.endswith(suffixes):
            if vtype == ValueType.FLOAT and "MINUTE" in k:
                continue
            return vtype

    if "_DNS_" in k and not k.endswith("_SERVERS"):
        return ValueType.IPV4
    if k.startswith("DOT_") and k.endswith("_SERVER"):
        return ValueType.IPV4
    if k.startswith("BRIDGE_"):
        return ValueType.INTERFACE

    return ValueType.STRING


_IPV4_OCTET_MAX = 255
_CIDR_PREFIX_MAX = 32
_PORT_MAX = 65535
_IFACE_NAME_MAX = 15


def _validate_ipv4(value: str) -> str | None:
    m = _RE_IPV4.match(value)
    if not m:
        return "Invalid IPv4 format (e.g., 192.168.1.1)"
    if any(int(g) > _IPV4_OCTET_MAX for g in m.groups()):
        return "IPv4 octets must be 0-255"
    return None


def _validate_cidr(value: str) -> str | None:
    parts = value.split("/")
    if len(parts) != 2:
        return "CIDR format: IP/prefix (e.g., 192.168.1.0/24)"
    ip_err = _validate_ipv4(parts[0])
    if ip_err:
        return ip_err
    try:
        prefix = int(parts[1])
        if not 0 <= prefix <= _CIDR_PREFIX_MAX:
            return "CIDR prefix must be 0-32"
    except ValueError:
        return "CIDR prefix must be a number"
    return None


def _validate_port(value: str) -> str | None:
    try:
        p = int(value)
        if not 1 <= p <= _PORT_MAX:
            return "Port must be 1-65535"
    except ValueError:
        return "Port must be a number"
    return None


def _validate_boolean(value: str) -> str | None:
    if value.lower() not in ("true", "false", "yes", "no", "0", "1"):
        return "Expected: true/false/yes/no"
    return None


def _validate_integer(value: str) -> str | None:
    try:
        int(value)
    except ValueError:
        return "Must be an integer"
    return None


def _validate_float(value: str) -> str | None:
    try:
        float(value)
    except ValueError:
        return "Must be a number"
    return None


def _validate_interface(value: str) -> str | None:
    if len(value) > _IFACE_NAME_MAX:
        return "Interface name max 15 chars"
    if not re.match(r"^[a-zA-Z0-9._-]+$", value):
        return "Only alphanumeric, dots, hyphens, underscores"
    return None


def _validate_path(value: str) -> str | None:
    if not value.startswith("/") and not value.startswith("$"):
        return "Path should start with / or $"
    return None


_VALIDATORS: dict[ValueType, Callable[[str], str | None]] = {
    ValueType.IPV4: _validate_ipv4,
    ValueType.CIDR: _validate_cidr,
    ValueType.PORT: _validate_port,
    ValueType.BOOLEAN: _validate_boolean,
    ValueType.INTEGER: _validate_integer,
    ValueType.FLOAT: _validate_float,
    ValueType.INTERFACE: _validate_interface,
    ValueType.PATH: _validate_path,
}


def validate_value(value: str, vtype: ValueType) -> str | None:
    if not value:
        return None
    validator = _VALIDATORS.get(vtype)
    return validator(value) if validator else None


_TYPE_HINTS: dict[str, str] = {
    ValueType.IPV4: "IPv4 address",
    ValueType.CIDR: "IP/prefix (CIDR)",
    ValueType.PORT: "1-65535",
    ValueType.BOOLEAN: "true/false",
    ValueType.INTEGER: "integer",
    ValueType.FLOAT: "number",
    ValueType.INTERFACE: "interface name",
    ValueType.PATH: "absolute path",
}


class SystemConfParser:

    def __init__(self) -> None:
        self.lines: list[ConfLine] = []
        self.sections: list[EditorSection] = []

    def parse(self, path: str) -> bool:
        try:
            content = Path(path).read_text(encoding="utf-8")
        except OSError:
            log.exception("Cannot read %s", path)
            return False

        self.lines = []
        raw_lines = content.splitlines()
        current_section = ""
        pending_comments: list[str] = []
        i = 0

        while i < len(raw_lines):
            raw = raw_lines[i]
            stripped = raw.strip()

            if _RE_SECTION_BOUNDARY.match(stripped) and i + 2 < len(raw_lines):
                name_line = raw_lines[i + 1].strip()
                next_boundary = raw_lines[i + 2].strip()
                name_match = _RE_SECTION_NAME.match(name_line)
                if name_match and _RE_SECTION_BOUNDARY.match(next_boundary):
                    section_name = name_match.group(1).strip()
                    combined_raw = (
                        raw + "\n" + raw_lines[i + 1] + "\n" + raw_lines[i + 2]
                    )
                    self.lines.append(
                        SectionHeader(raw=combined_raw, name=section_name)
                    )
                    current_section = section_name
                    pending_comments = []
                    i += 3
                    continue

            if not stripped:
                self.lines.append(Blank(raw=raw))
                if pending_comments:
                    pending_comments = []
                i += 1
                continue

            export_match = _RE_EXPORT.match(stripped)
            if export_match:
                key = export_match.group(1)
                raw_value = export_match.group(2)
                if (raw_value.startswith('"') and raw_value.endswith('"')) or (
                    raw_value.startswith("'") and raw_value.endswith("'")
                ):
                    value = raw_value[1:-1]
                else:
                    value = raw_value

                desc = " ".join(pending_comments).strip() if pending_comments else ""
                pending_comments = []

                is_readonly = key in READONLY_KEYS or bool(
                    _RE_SHELL_EXPANSION.search(value)
                )

                export = Export(
                    raw=raw,
                    key=key,
                    value=value,
                    section=current_section,
                    description=desc,
                    readonly=is_readonly,
                )
                self.lines.append(export)
                i += 1
                continue

            if stripped.startswith("#"):
                comment_text = stripped.lstrip("#").strip()
                self.lines.append(Comment(raw=raw, text=comment_text))
                if comment_text:
                    if not _RE_COMMENT_DIVIDER.match(comment_text):
                        pseudo = _RE_COMMENT_PSEUDO_HEADER.match(comment_text)
                        pending_comments.append(
                            pseudo.group(1) if pseudo else comment_text
                        )
                i += 1
                continue

            self.lines.append(ConfLine(raw=raw))
            i += 1

        self._build_editor_sections()
        return True

    def _build_editor_sections(self) -> None:
        self.sections = []
        current_section: EditorSection | None = None

        for line in self.lines:
            if isinstance(line, SectionHeader):
                if self._is_hidden_section(line.name):
                    current_section = None
                else:
                    current_section = EditorSection(name=line.name)
                    self.sections.append(current_section)
            elif isinstance(line, Export) and current_section is not None:
                current_section.fields.append(
                    EditorField(
                        export=line,
                        label="",
                        value_type=infer_value_type(line.key),
                    )
                )

        for section in self.sections:
            section.fields = self._deduplicate_fields(section.fields)
            self._assign_section_labels(section)

    @staticmethod
    def _deduplicate_fields(fields: list[EditorField]) -> list[EditorField]:
        seen: dict[str, int] = {}
        for i, f in enumerate(fields):
            seen[f.export.key] = i
        return [f for i, f in enumerate(fields) if seen[f.export.key] == i]

    @staticmethod
    def _assign_section_labels(section: EditorSection) -> None:
        stripped = [
            SystemConfParser._key_to_label(f.export.key) for f in section.fields
        ]
        counts: dict[str, int] = {}
        for s in stripped:
            counts[s] = counts.get(s, 0) + 1
        for i, f in enumerate(section.fields):
            if counts[stripped[i]] > 1:
                f.label = f.export.key.replace("_", " ").title()
            else:
                f.label = stripped[i]

    @staticmethod
    def _is_hidden_section(section_name: str) -> bool:
        return section_name.upper() in HIDDEN_SECTIONS

    _STRIP_PREFIXES = (
        "GADNET_",
        "DEFAULT_",
        "REDIS_",
        "FLAT_",
        "IPV6_",
        "DNS_",
        "DOT_",
        "DOH_",
        "RPZ_",
        "UNBOUND_",
        "DNSSEC_",
        "USB_HAT_",
        "NTP_",
    )

    @staticmethod
    def _key_to_label(key: str) -> str:
        label = key
        if key.startswith(SystemConfParser._STRIP_PREFIXES):
            for prefix in SystemConfParser._STRIP_PREFIXES:
                if key.startswith(prefix) and len(key) > len(prefix):
                    label = key[len(prefix) :]
                    break

        return label.replace("_", " ").title()

    def serialize(self) -> str:
        output: list[str] = []
        for line in self.lines:
            if isinstance(line, SectionHeader):
                output.append(line.raw)
            elif isinstance(line, Export) and line.modified_value is not None:
                new_value = line.modified_value
                prefix = "export " if line.raw.strip().startswith("export ") else ""
                inline_comment = ""
                ic_match = re.search(r"\s+#\s+.*$", line.raw)
                if ic_match:
                    before_comment = line.raw[: ic_match.start()]
                    if before_comment.count('"') % 2 == 0:
                        inline_comment = ic_match.group()
                output.append(f'{prefix}{line.key}="{new_value}"{inline_comment}')
            else:
                output.append(line.raw)
        return "\n".join(output) + "\n"

    def get_all_exports(self) -> list[Export]:
        return [line for line in self.lines if isinstance(line, Export)]

    def has_modifications(self) -> bool:
        return any(
            isinstance(line, Export) and line.modified_value is not None
            for line in self.lines
        )


class KeyboardInput:

    def __init__(self, tty_path: str = DEFAULT_TTY) -> None:
        self.tty_path = tty_path
        self._fd: int | None = None
        self._old_settings: list[Any] | None = None
        self._file: IO | None = None

    def open(self) -> bool:
        if not HAS_TERMIOS:
            return False
        try:
            self._file = Path(self.tty_path).open(encoding="utf-8")  # noqa: SIM115
            self._fd = self._file.fileno()
            self._old_settings = termios.tcgetattr(self._fd)
            tty.setraw(self._fd)
        except (OSError, termios.error) as e:
            log.warning("Cannot open TTY %s for input: %s", self.tty_path, e)
            self._fd = None
            return False
        else:
            return True

    def close(self) -> None:
        if self._fd is not None and self._old_settings is not None:
            with contextlib.suppress(termios.error, OSError):
                termios.tcsetattr(self._fd, termios.TCSADRAIN, self._old_settings)
        if self._file is not None:
            with contextlib.suppress(OSError):
                self._file.close()
        self._fd = None
        self._old_settings = None
        self._file = None

    def __enter__(self) -> Self:
        if not self.open():
            msg = f"Cannot open TTY {self.tty_path} for keyboard input"
            raise OSError(msg)
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _read_byte(self) -> int | None:
        try:
            data = os.read(self._fd, 1)
        except OSError:
            return None
        return data[0] if data else None

    def read_key(self, timeout_secs: float = 0.1) -> str | None:
        if self._fd is None:
            return None

        try:
            ready, _, _ = select.select([self._fd], [], [], timeout_secs)
        except (ValueError, OSError):
            return None

        if not ready:
            return None

        b = self._read_byte()
        if b is None:
            return None

        if b in (_BYTE_CR, _BYTE_LF):
            return KEY_ENTER
        if b == _BYTE_TAB:
            return KEY_TAB
        if b in (_BYTE_DEL, _BYTE_BS):
            return KEY_BACKSPACE
        if b == _BYTE_ESC:
            return self._read_escape_sequence()
        if _BYTE_SPACE <= b < _BYTE_DEL:
            return chr(b)

        return None

    def _read_escape_sequence(self) -> str:
        try:
            ready, _, _ = select.select([self._fd], [], [], 0.05)
        except (ValueError, OSError):
            return KEY_ESC

        if not ready:
            return KEY_ESC

        b2 = self._read_byte()
        if b2 is None or b2 != _CSI_BRACKET:
            return KEY_ESC

        b3 = self._read_byte()
        if b3 is None:
            return KEY_ESC

        mapped = _CSI_KEY_MAP.get(b3)
        if mapped:
            return mapped

        if _CSI_PARAM_LO <= b3 <= _CSI_PARAM_HI:
            param = chr(b3)
            while True:
                bn = self._read_byte()
                if bn is None:
                    return KEY_ESC
                if _CSI_FINAL_LO <= bn <= _CSI_FINAL_HI:
                    if bn == _CSI_TILDE:
                        return _CSI_TILDE_MAP.get(param, KEY_ESC)
                    return KEY_ESC
                param += chr(bn)

        return KEY_ESC


class BaseScreen:

    def __init__(self, console: Console, keyboard: KeyboardInput) -> None:
        self.console = console
        self.keyboard = keyboard
        self._scroll_offset = 0
        self._buffer = io.StringIO()
        self._buffer_console = Console(
            file=self._buffer,
            force_terminal=True,
            color_system="256",
            width=console.width,
        )

    def _reset_buffer(self) -> None:
        self._buffer.seek(0)
        self._buffer.truncate(0)

    def _flush(self) -> None:
        flush_frame(self._buffer, self.console)

    @staticmethod
    def _compute_visible_rows(
        term_height: int, chrome_lines: int, max_rows: int, min_rows: int = 4
    ) -> int:
        return min(max_rows, max(min_rows, term_height - chrome_lines))

    def _scroll(self, delta: int, total_items: int, visible_rows: int) -> None:
        max_offset = max(0, total_items - visible_rows)
        self._scroll_offset = max(0, min(max_offset, self._scroll_offset + delta))


class ChoiceScreen(BaseScreen):

    def __init__(
        self,
        console: Console,
        keyboard: KeyboardInput,
        timeout_secs: int = DEFAULT_TIMEOUT,
    ) -> None:
        super().__init__(console, keyboard)
        self.timeout_secs = timeout_secs
        self._selected = 0

    def run(self) -> str:
        start_time = time.monotonic()
        last_drawn_remaining = -1
        last_drawn_selected = -1

        while True:
            elapsed = time.monotonic() - start_time
            remaining = max(0, int(self.timeout_secs - elapsed))

            if remaining <= 0:
                return "standard"

            if (
                remaining != last_drawn_remaining
                or self._selected != last_drawn_selected
            ):
                self._render(remaining)
                last_drawn_remaining = remaining
                last_drawn_selected = self._selected

            key = self.keyboard.read_key(timeout_secs=0.5)
            if key is None:
                continue

            if key in (KEY_UP, "1"):
                self._selected = 0
            elif key in (KEY_DOWN, "2"):
                self._selected = 1
            elif key == KEY_ENTER:
                return "standard" if self._selected == 0 else "custom"
            elif key in (KEY_ESC, "q", "Q"):
                return "standard"

    @staticmethod
    def _render_option(
        text: Text,
        number: int,
        label: str,
        desc: str,
        *,
        selected: bool,
    ) -> None:
        if selected:
            text.append(f"  \u25b6 [{number}] {label}\n", style="bold white")
            text.append(f"        {desc}\n", style=COL_TEXT)
        else:
            text.append(f"    [{number}] {label}\n", style=COL_DIM)
            text.append(f"        {desc}\n", style=COL_DIM)

    def _render(self, remaining: int) -> None:
        self._reset_buffer()
        con = self._buffer_console
        width = con.width

        render_header(con, width, "First Boot Configuration")

        choice_content = Text()

        self._render_option(
            choice_content,
            1,
            "Standard Settings",
            "Use defaults. Recommended for most users.",
            selected=self._selected == 0,
        )
        self._render_option(
            choice_content,
            2,
            "Custom Settings",
            "Review and edit system.conf before installation.",
            selected=self._selected == 1,
        )

        choice_content.append("\n")
        choice_content.append("  Mode: ", style=COL_DIM)
        if self._selected == 0:
            choice_content.append("Standard", style="bold white")
            choice_content.append(
                "  \u2014  Install with default settings\n", style=COL_TEXT
            )
        else:
            choice_content.append("Custom", style="bold white")
            choice_content.append(
                "  \u2014  Edit system.conf before install\n", style=COL_TEXT
            )
        choice_content.append(f"  Timeout: {remaining:>2}s", style=COL_DIM)
        choice_content.append(
            "    Auto-selects Standard when timer expires\n", style=COL_DIM
        )

        con.print(
            Panel(
                choice_content,
                title=f"[{COL_TEAL}]Select Configuration Mode[/]",
                border_style=COL_BORDER,
                width=width,
                padding=PANEL_PAD_BLOCK,
            )
        )

        pct = (
            min(100, int((remaining / self.timeout_secs) * 100))
            if self.timeout_secs > 0
            else 0
        )
        bar = ProgressBar(
            total=100,
            completed=pct,
            width=width - 8,
            style=COL_BAR_BG,
            complete_style=COL_TEAL,
            finished_style=COL_TEAL,
        )
        con.print(
            Panel(bar, border_style=COL_BORDER, width=width, padding=PANEL_PAD_BAR)
        )

        hints = Text()
        hints.append("[\u2191\u2193]  Navigate options\n", style=COL_DIM)
        hints.append("[Enter]  Confirm selection\n", style=COL_DIM)
        hints.append("[Esc]  Use Standard defaults\n", style=COL_DIM)
        render_footer(con, width, hints)

        self._flush()


class EditorScreen(BaseScreen):

    _CHROME_LINES = 12
    _MAX_VISIBLE_ROWS = 12

    def __init__(
        self,
        console: Console,
        keyboard: KeyboardInput,
        sections: list[EditorSection],
        term_height: int = 24,
    ) -> None:
        super().__init__(console, keyboard)
        self.sections = sections
        self.term_height = term_height
        self._base_visible_rows = self._compute_visible_rows(
            term_height, self._CHROME_LINES, self._MAX_VISIBLE_ROWS, min_rows=6
        )
        self._cursor = 0
        self._scroll_offset = 0
        self._editing = False
        self._edit_buffer = ""
        self._edit_cursor = 0
        self._flat_fields: list[EditorField | str] = []
        self._validation_error: str | None = None
        self._cached_validation_buffer: str = ""
        self._cached_validation_error: str | None = None
        self._field_index_map: dict[int, int] = {}
        self._build_flat_list()

    def _build_flat_list(self) -> None:
        old_len = len(self._flat_fields)
        self._flat_fields = []
        for section in self.sections:
            if section.fields:
                self._flat_fields.append(section.name)
                for f in section.fields:
                    self._flat_fields.append(f)

        self._field_index_map = {}
        idx = 0
        for i, item in enumerate(self._flat_fields):
            if isinstance(item, EditorField):
                idx += 1
                self._field_index_map[i] = idx
        self._total_fields = idx

        if old_len == 0:
            self._cursor = 0
            self._skip_to_field(1)
        else:
            self._cursor = max(0, min(self._cursor, len(self._flat_fields) - 1))
            self._skip_to_field(1)

    def _get_field_index(self) -> int:
        return self._field_index_map.get(self._cursor, 0)

    def _skip_to_field(self, direction: int) -> None:
        while 0 <= self._cursor < len(self._flat_fields):
            item = self._flat_fields[self._cursor]
            if isinstance(item, EditorField):
                return
            self._cursor += direction
        self._cursor = max(0, min(self._cursor, len(self._flat_fields) - 1))

    def run(self) -> str:
        self._ensure_cursor_visible()
        self._render()

        while True:
            key = self.keyboard.read_key(timeout_secs=0.5)
            if key is None:
                continue

            if self._editing:
                self._handle_edit_key(key)
            else:
                result = self._handle_nav_key(key)
                if result:
                    return result

            self._ensure_cursor_visible()
            self._render()

    def _handle_nav_key(self, key: str) -> str | None:
        match key:
            case "up":
                self._move_cursor(-1)
            case "down":
                self._move_cursor(1)
            case "pageup":
                self._move_cursor(-self._base_visible_rows // 2)
            case "pagedown":
                self._move_cursor(self._base_visible_rows // 2)
            case "home":
                self._cursor = 0
                self._skip_to_field(1)
            case "end":
                self._cursor = len(self._flat_fields) - 1
                self._skip_to_field(-1)
            case "tab":
                self._jump_to_next_section()
            case "enter":
                self._start_editing()
            case "s" | "S":
                return "review"
            case "esc" | "q" | "Q":
                return "discard"
        return None

    def _handle_edit_key(self, key: str) -> None:
        match key:
            case "enter":
                self._confirm_edit()
            case "esc":
                self._cancel_edit()
            case "backspace":
                if self._edit_cursor > 0:
                    self._edit_buffer = (
                        self._edit_buffer[: self._edit_cursor - 1]
                        + self._edit_buffer[self._edit_cursor :]
                    )
                    self._edit_cursor -= 1
            case "left":
                if self._edit_cursor > 0:
                    self._edit_cursor -= 1
            case "right":
                if self._edit_cursor < len(self._edit_buffer):
                    self._edit_cursor += 1
            case "home":
                self._edit_cursor = 0
            case "end":
                self._edit_cursor = len(self._edit_buffer)
            case ch if len(ch) == 1 and _BYTE_SPACE <= ord(ch) < _BYTE_DEL:
                self._edit_buffer = (
                    self._edit_buffer[: self._edit_cursor]
                    + ch
                    + self._edit_buffer[self._edit_cursor :]
                )
                self._edit_cursor += 1

    def _move_cursor(self, delta: int) -> None:
        new_pos = self._cursor + delta
        new_pos = max(0, min(new_pos, len(self._flat_fields) - 1))

        if new_pos == self._cursor:
            return

        self._cursor = new_pos
        direction = 1 if delta > 0 else -1
        self._skip_to_field(direction)

    def _jump_to_next_section(self) -> None:
        found_current_section = False
        for i in range(self._cursor + 1, len(self._flat_fields)):
            item = self._flat_fields[i]
            if isinstance(item, str):
                found_current_section = True
            elif found_current_section and isinstance(item, EditorField):
                self._cursor = i
                return

    def _start_editing(self) -> None:
        item = self._flat_fields[self._cursor]
        if not isinstance(item, EditorField):
            return
        if item.export.readonly:
            return
        self._editing = True
        current_value = (
            item.export.modified_value
            if item.export.modified_value is not None
            else item.export.value
        )
        self._edit_buffer = current_value
        self._edit_cursor = len(self._edit_buffer)

    def _get_cached_validation(self, item: EditorField) -> str | None:
        if self._edit_buffer != self._cached_validation_buffer:
            self._cached_validation_buffer = self._edit_buffer
            self._cached_validation_error = validate_value(
                self._edit_buffer, item.value_type
            )
        return self._cached_validation_error

    def _confirm_edit(self) -> None:
        item = self._flat_fields[self._cursor]
        if isinstance(item, EditorField):
            error = self._get_cached_validation(item)
            if error:
                self._validation_error = error
                return
            self._validation_error = None
            if self._edit_buffer != item.export.value:
                item.export.modified_value = self._edit_buffer
            else:
                item.export.modified_value = None
        self._editing = False

    def _cancel_edit(self) -> None:
        self._editing = False
        self._validation_error = None
        self._cached_validation_buffer = ""
        self._cached_validation_error = None

    def _effective_visible_rows(self) -> int:
        candidate = self._flat_fields[
            self._scroll_offset : self._scroll_offset + self._base_visible_rows
        ]
        extra = sum(
            1
            for i, item in enumerate(candidate)
            if isinstance(item, EditorField)
            and item.export.modified_value is not None
            and not (self._scroll_offset + i == self._cursor and self._editing)
        )
        return max(4, self._base_visible_rows - extra)

    def _ensure_cursor_visible(self) -> None:
        if self._cursor < self._scroll_offset:
            self._scroll_offset = self._cursor
        else:
            effective = self._effective_visible_rows()
            if self._cursor >= self._scroll_offset + effective:
                self._scroll_offset = self._cursor - effective + 1

    def _build_table(self, width: int, label_width: int, value_width: int) -> Table:
        table = Table(
            show_header=False,
            show_edge=False,
            show_lines=False,
            padding=(0, 1),
            expand=True,
            box=None,
        )
        table.add_column("label", width=label_width, no_wrap=True)
        table.add_column("sep", width=1, no_wrap=True)
        table.add_column("value", min_width=value_width)

        budget = self._base_visible_rows
        visible_items: list[EditorField | str] = []
        used_rows = 0
        for item in self._flat_fields[self._scroll_offset :]:
            cost = 1
            if (
                isinstance(item, EditorField)
                and item.export.modified_value is not None
                and not (
                    self._scroll_offset + len(visible_items) == self._cursor
                    and self._editing
                )
            ):
                cost = 2
            if used_rows + cost > budget and visible_items:
                break
            visible_items.append(item)
            used_rows += cost

        for rel_idx, item in enumerate(visible_items):
            abs_idx = self._scroll_offset + rel_idx
            is_selected = abs_idx == self._cursor

            if isinstance(item, str):
                table.add_row(
                    Text(f" {item}"),
                    Text(""),
                    Text(""),
                    style=f"bold white on {COL_HIGHLIGHT}",
                )
            elif isinstance(item, EditorField):
                self._add_field_row(
                    table,
                    item,
                    is_selected=is_selected,
                    value_width=value_width,
                )

        return table

    def _add_field_row(
        self,
        table: Table,
        item: EditorField,
        *,
        is_selected: bool,
        value_width: int,
    ) -> None:
        label = Text()
        value_text = Text()
        sep = Text("\u2502", style=COL_BORDER)

        current_value = (
            item.export.modified_value
            if item.export.modified_value is not None
            else item.export.value
        )
        is_modified = item.export.modified_value is not None

        if is_selected:
            gutter = ("\u25b6 ", f"bold {COL_TEAL}")
        elif is_modified:
            gutter = ("\u2022 ", COL_YELLOW)
        elif item.export.readonly:
            gutter = ("\u25cb ", COL_DIM)
        else:
            gutter = ("  ", COL_TEXT)

        if is_selected and self._editing:
            label.append(gutter[0], style=gutter[1])
            label.append(item.label, style=f"bold {COL_TEAL}")
            before = self._edit_buffer[: self._edit_cursor]
            after = self._edit_buffer[self._edit_cursor :]
            value_text.append(before, style="bold white")
            value_text.append("\u2588", style=f"bold {COL_TEAL}")
            value_text.append(after, style="bold white")
        elif is_selected:
            label.append(gutter[0], style=gutter[1])
            label.append(item.label, style="bold white")
            if item.export.readonly:
                value_text.append(current_value[:value_width], style=COL_DIM)
                value_text.append(" (read-only)", style=COL_DIM)
            else:
                style = f"bold {COL_YELLOW}" if is_modified else "bold white"
                value_text.append(current_value[:value_width], style=style)
                value_text.append(" \u25c0", style=f"bold {COL_TEAL}")
        else:
            label.append(gutter[0], style=gutter[1])
            label.append(item.label, style=COL_TEXT)
            if item.export.readonly:
                value_text.append(current_value[:value_width], style=COL_DIM)
                value_text.append(" (auto)", style=COL_DIM)
            else:
                style = COL_YELLOW if is_modified else COL_TEXT
                value_text.append(current_value[:value_width], style=style)

        table.add_row(label, sep, value_text)

        if is_modified and not (is_selected and self._editing):
            orig_text = Text(
                f"  was: {item.export.value[:value_width - 8]}",
                style=COL_DIM,
            )
            table.add_row(Text(""), Text(""), orig_text)

    def _build_scroll_subtitle(self) -> str:
        total_items = len(self._flat_fields)
        field_idx = self._get_field_index()
        scroll_sub = f"Field {field_idx}/{self._total_fields}"
        if total_items > self._base_visible_rows:
            scroll_pct = int(
                (self._scroll_offset / max(1, total_items - self._base_visible_rows))
                * 100
            )
            scroll_sub += f"  \u2502  \u2191\u2193 Scroll ({scroll_pct}%)"
        return scroll_sub

    def _build_footer(self, width: int) -> Text:
        footer = Text()
        if self._editing:
            footer.append(
                "[Enter] Confirm  [Esc] Cancel  [\u2190\u2192] Move cursor",
                style=COL_DIM,
            )
        else:
            footer.append(
                "[Enter] Edit  [Esc/Q] Back  [S] Save  [Tab] Section  [\u2191\u2193] Navigate",
                style=COL_DIM,
            )

        sel_item = self._flat_fields[self._cursor] if self._flat_fields else None

        if self._editing and isinstance(sel_item, EditorField):
            rt_error = self._get_cached_validation(sel_item)
            if rt_error:
                footer.append(f"\n\u26a0 {rt_error}", style=f"bold {COL_YELLOW}")
            else:
                hint = _TYPE_HINTS.get(sel_item.value_type, "")
                if hint:
                    footer.append(f"\nExpected: {hint}", style=COL_DIM)

        if (
            not self._editing
            and isinstance(sel_item, EditorField)
            and sel_item.export.description
        ):
            wrapped = textwrap.wrap(
                sel_item.export.description,
                width=max(20, width - 6),
                max_lines=DESCRIPTION_MAX_LINES,
                placeholder=" ...",
            )
            for desc_line in wrapped:
                footer.append(f"\n{desc_line}", style=COL_DIM)

        return footer

    def _render(self) -> None:
        self._reset_buffer()
        con = self._buffer_console
        width = con.width
        label_width = min(28, width // 3)
        value_width = width - label_width - 11

        mod_count = sum(
            1
            for item in self._flat_fields
            if isinstance(item, EditorField) and item.export.modified_value is not None
        )
        subtitle = "System Configuration"
        if mod_count > 0:
            subtitle += f" \u00b7 {mod_count} modified"
        render_header(con, width, subtitle)

        table = self._build_table(width, label_width, value_width)
        scroll_sub = self._build_scroll_subtitle()
        con.print(
            Panel(
                table,
                title=f"[{COL_TEAL}]Settings[/]",
                subtitle=f"[{COL_DIM}]{scroll_sub}[/]",
                border_style=COL_BORDER,
                width=width,
                padding=PANEL_PAD_BLOCK,
            )
        )

        footer = self._build_footer(width)
        render_footer(con, width, footer)

        self._flush()


class DiffScreen(BaseScreen):

    _CHROME_LINES = 13
    _MAX_VISIBLE_ROWS = 12

    def __init__(
        self,
        console: Console,
        keyboard: KeyboardInput,
        sections: list[EditorSection],
        term_height: int = 24,
    ) -> None:
        super().__init__(console, keyboard)
        self.sections = sections
        self._visible_rows = self._compute_visible_rows(
            term_height, self._CHROME_LINES, self._MAX_VISIBLE_ROWS
        )
        self._scroll_offset = 0
        self._modifications: list[tuple[str, str, str, str]] = []
        self._build_modifications()

    def _build_modifications(self) -> None:
        self._modifications = []
        for section in self.sections:
            for f in section.fields:
                if f.export.modified_value is not None:
                    self._modifications.append(
                        (
                            section.name,
                            f.export.key,
                            f.export.value,
                            f.export.modified_value,
                        )
                    )

    def run(self) -> str:
        n = len(self._modifications)
        self._render()
        while True:
            key = self.keyboard.read_key(timeout_secs=0.5)
            if key is None:
                continue
            match key:
                case "s" | "S":
                    return "confirm"
                case "esc" | "q" | "Q":
                    return "back"
                case "r" | "R":
                    return "reset"
                case "up":
                    self._scroll(-1, n, self._visible_rows)
                case "down":
                    self._scroll(1, n, self._visible_rows)
                case "pageup":
                    self._scroll(-self._visible_rows // 2, n, self._visible_rows)
                case "pagedown":
                    self._scroll(self._visible_rows // 2, n, self._visible_rows)
            self._render()

    def _render(self) -> None:
        self._reset_buffer()
        con = self._buffer_console
        width = con.width

        n = len(self._modifications)
        render_header(con, width, f"Review Changes \u00b7 {n} modification(s)")

        key_width = min(30, width // 3)
        val_width = max(10, (width - key_width - 10) // 2)
        table = Table(
            show_header=True,
            show_edge=False,
            box=None,
            padding=(0, 1),
            expand=True,
        )
        table.add_column("Setting", width=key_width, style=COL_TEXT, no_wrap=True)
        table.add_column("Original", width=val_width, style=COL_DIM)
        table.add_column("New Value", width=val_width, style=f"bold {COL_YELLOW}")

        visible = self._modifications[
            self._scroll_offset : self._scroll_offset + self._visible_rows
        ]
        current_section = ""
        for section, key, old, new in visible:
            if section != current_section:
                current_section = section
                section_text = Text(f"\u2500 {section}", style=f"bold {COL_TEAL}")
                table.add_row(section_text, Text(""), Text(""))
            table.add_row(
                Text(key, style=COL_TEXT),
                Text(old[:val_width], style=COL_DIM),
                Text(new[:val_width], style=f"bold {COL_YELLOW}"),
            )

        con.print(
            Panel(
                table,
                title=f"[{COL_TEAL}]Changes[/]",
                border_style=COL_BORDER,
                width=width,
                padding=PANEL_PAD_BLOCK,
            )
        )

        footer = Text()
        footer.append(
            "[S] Confirm Save  [Esc] Back to Editor  [R] Reset All",
            style=COL_DIM,
        )
        if len(self._modifications) > self._visible_rows:
            footer.append(
                "\n[\u2191\u2193] Scroll  [\u21df\u21de] Page",
                style=COL_DIM,
            )
        render_footer(con, width, footer)

        self._flush()


class ConfigChooserApp:

    def __init__(
        self,
        conf_path: str = DEFAULT_CONF_PATH,
        fallback_conf: str = DEFAULT_FALLBACK_CONF,
        tty_path: str = DEFAULT_TTY,
        timeout_secs: int = DEFAULT_TIMEOUT,
    ) -> None:
        self.conf_path = conf_path
        self.fallback_conf = fallback_conf
        self.tty_path = tty_path
        self.timeout_secs = timeout_secs
        self.parser = SystemConfParser()
        self.console: Console | None = None
        self.keyboard: KeyboardInput | None = None

    def run(self) -> int:
        if not self.parser.parse(self.conf_path):
            log.error("Failed to parse %s, skipping config chooser", self.conf_path)
            return 0

        if not self.parser.sections:
            log.warning("No editable sections found, skipping")
            return 0

        with contextlib.ExitStack() as cleanup:
            try:
                tty_file: IO[str] = Path(self.tty_path).open(  # noqa: SIM115
                    "w", encoding="utf-8"
                )
                cleanup.callback(tty_file.close)
            except OSError:
                tty_file = sys.stdout

            term_width, term_height = detect_terminal_size(tty_file)
            self.term_height = max(20, term_height)

            try:
                self.console = Console(
                    file=tty_file,
                    force_terminal=True,
                    color_system="256",
                    width=term_width,
                )
            except (OSError, ValueError) as e:
                log.warning("Cannot create console on %s: %s", self.tty_path, e)
                return 0

            self.keyboard = KeyboardInput(self.tty_path)
            if not self.keyboard.open():
                log.warning("Cannot open keyboard input, using standard settings")
                return 0
            cleanup.callback(self.keyboard.close)

            def _atexit_restore() -> None:
                if self.keyboard is not None:
                    self.keyboard.close()
                with contextlib.suppress(OSError, ValueError):
                    tty_file.write("\033[?25h\033[3J\033[2J\033[H")
                    tty_file.flush()

            atexit.register(_atexit_restore)
            cleanup.callback(lambda: atexit.unregister(_atexit_restore))

            tty_file.write("\033[?25l\033[3J\033[2J\033[H")
            tty_file.flush()
            cleanup.callback(
                lambda: (
                    tty_file.write("\033[?25h\033[3J\033[2J\033[H"),
                    tty_file.flush(),
                )
            )

            return self._run_loop()

    def _run_loop(self) -> int:
        assert self.console is not None
        assert self.keyboard is not None

        while True:
            choice = ChoiceScreen(self.console, self.keyboard, self.timeout_secs).run()

            if choice == "standard":
                return 0

            editor = EditorScreen(
                self.console,
                self.keyboard,
                self.parser.sections,
                term_height=self.term_height,
            )

            while True:
                result = editor.run()

                if result == "review":
                    if not self.parser.has_modifications():
                        continue

                    diff = DiffScreen(
                        self.console,
                        self.keyboard,
                        self.parser.sections,
                        term_height=self.term_height,
                    )
                    diff_result = diff.run()

                    if diff_result == "confirm":
                        if not self._save():
                            log.error("Failed to save config, proceeding with defaults")
                        return 0
                    if diff_result == "reset":
                        self._reset_all_modifications()
                        break
                    continue
                break

    def _reset_all_modifications(self) -> None:
        for line in self.parser.lines:
            if isinstance(line, Export):
                line.modified_value = None

    def _save(self) -> bool:
        content = self.parser.serialize()

        if not self._atomic_write(self.conf_path, content):
            return False

        fallback_parent = Path(self.fallback_conf).parent
        if fallback_parent.is_dir():
            self._atomic_write(self.fallback_conf, content)

        return True

    @staticmethod
    def _atomic_write(path: str, content: str) -> bool:
        target = Path(path)
        tmp = target.with_suffix(f".tmp.{os.getpid()}")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)

            with tmp.open("w", encoding="utf-8") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())

            tmp.replace(target)
        except OSError:
            log.exception("Failed to write %s", path)
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)
            return False
        else:
            return True


def _signal_handler(_signum: int, _frame: object) -> None:
    sys.exit(0)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="GADNET Config Chooser - Standard/Custom settings before first boot"
    )
    parser.add_argument(
        "--conf",
        default=DEFAULT_CONF_PATH,
        help="Path to system.conf (default: %(default)s)",
    )
    parser.add_argument(
        "--fallback-conf",
        default=DEFAULT_FALLBACK_CONF,
        help="Fallback conf path (default: %(default)s)",
    )
    parser.add_argument(
        "--tty",
        default=DEFAULT_TTY,
        help="TTY device for display and input (default: %(default)s)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help="Auto-select Standard after N seconds (default: %(default)s)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(name)s: %(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    if "TERM" not in os.environ:
        os.environ["TERM"] = "linux"

    signal.signal(signal.SIGTERM, _signal_handler)
    signal.signal(signal.SIGINT, _signal_handler)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, _signal_handler)

    app = ConfigChooserApp(
        conf_path=args.conf,
        fallback_conf=args.fallback_conf,
        tty_path=args.tty,
        timeout_secs=args.timeout,
    )
    sys.exit(app.run())


if __name__ == "__main__":
    main()
