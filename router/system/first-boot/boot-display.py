#!/usr/bin/env python3

__version__ = "1.0.0"

__all__ = [
    "FIFO_PATH",
    "PID_PATH",
    "PIN_DEFAULT_VALIDITY_SECS",
    "PIN_FILE",
    "FifoListener",
    "RichBootDisplay",
    "disable_console_blanking",
    "main",
    "parse_message",
    "read_pin_file",
    "resolve_setup_urls",
]

import argparse
import collections
import datetime
import errno
import io
import logging
import os
import re
import select
import signal
import sys
import time
from pathlib import Path
from typing import IO, Any

log = logging.getLogger("boot-display")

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
    COL_GREEN,
    COL_RED,
    COL_TEAL,
    COL_TEXT,
    COL_YELLOW,
    PANEL_PAD_BAR,
    PANEL_PAD_BLOCK,
    detect_terminal_size,
    flush_frame,
    render_header,
)

try:
    import qrcode
except ImportError:
    qrcode = None

FIFO_PATH = "/run/gadnet/boot-display.fifo"
PID_PATH = "/run/gadnet/boot-display.pid"
PIN_FILE = "/etc/gadnet/setup-pin.txt"
ACTIVE_SENTINEL_PATH = "/run/gadnet/boot-display.active"
ADMIN_REGISTERED_SENTINEL = "/run/gadnet/admin-registered"

SINK_PATH = "/run/gadnet/boot-display.sink"

PIN_DEFAULT_VALIDITY_SECS = 90
MAX_LIFETIME_SECS = 1800

TTY_REOPEN_AFTER_FAILURES = 3

NARROW_TERMINAL_THRESHOLD = 60

_RE_LOG_LEVEL = re.compile(r"\[(ERROR|WARN|INFO)\]")
_RE_TIMESTAMP = re.compile(r"(\[[^\]]*\]\s*)")


def _system_conf_paths() -> list[Path]:
    return [
        Path("/etc/gadnet/system.conf"),
        Path("/opt/gadnet/config/system.conf"),
        Path(__file__).resolve().parent.parent.parent.parent / "config" / "system.conf",
    ]


def _read_system_conf_keys(
    keys: set[str],
    config_paths: list[str | os.PathLike[str]] | None = None,
) -> dict[str, str]:
    found: dict[str, str] = {}
    candidates = (
        [Path(p) for p in config_paths]
        if config_paths is not None
        else _system_conf_paths()
    )
    for config_path in candidates:
        try:
            if not config_path.exists():
                continue
            with config_path.open(encoding="utf-8") as f:
                for raw in f:
                    line = raw.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    key, value = line.split("=", 1)
                    key = key.strip().removeprefix("export ").strip()
                    if key not in keys:
                        continue
                    value = value.strip()
                    if value.startswith(('"', "'")):
                        quote = value[0]
                        end = value.find(quote, 1)
                        value = value[1:end] if end != -1 else value[1:]
                    else:
                        comment = value.find(" #")
                        if comment != -1:
                            value = value[:comment].strip()
                    found[key] = value
        except OSError:
            continue
        break
    return found


def resolve_setup_urls(
    config_paths: list[str | os.PathLike[str]] | None = None,
) -> tuple[str, str, str]:
    values = _read_system_conf_keys(
        {
            "GADNET_HOSTNAME",
            "CAPTIVE_PORTAL_HTTP_PORT",
            "SETUP_AP_MODE",
            "ROUTER_IP",
            "SETUP_AP_IP",
        },
        config_paths=config_paths,
    )
    hostname = values.get("GADNET_HOSTNAME") or "gadnet.lan"
    port_raw = values.get("CAPTIVE_PORTAL_HTTP_PORT") or "80"
    setup_ap_mode = (values.get("SETUP_AP_MODE") or "bridged").strip().lower()
    router_ip = values.get("ROUTER_IP") or "192.168.1.1"
    setup_ap_ip = values.get("SETUP_AP_IP") or "192.168.100.1"

    port_suffix = ""
    try:
        port = int(port_raw)
        if 1 <= port <= 65535 and port != 80:
            port_suffix = f":{port}"
    except ValueError:
        pass

    portal_ip = setup_ap_ip if setup_ap_mode == "isolated" else router_ip
    setup_url = f"http://setup.{hostname}{port_suffix}"
    setup_fallback_url = f"http://{portal_ip}{port_suffix}" if portal_ip else ""
    admin_host = f"admin.{hostname}"
    return setup_url, setup_fallback_url, admin_host


class RichBootDisplay:

    MAX_TERMINAL_LINES = 12

    def __init__(self, tty_path: str = "/dev/tty1") -> None:
        self.tty_path = tty_path
        self._tty_write_failures = 0
        self._reopen_failures = 0
        self.tty_file: IO[str]
        try:
            self.tty_file = open(tty_path, "w", encoding="utf-8")
        except OSError as exc:
            log.error(
                "Cannot open %s (errno %s: %s) — falling back to stdout; "
                "the boot display will NOT be visible on the console",
                tty_path,
                exc.errno,
                exc.strerror,
            )
            self.tty_file = sys.stdout
        self._record_sink()

        try:
            term_width, _ = detect_terminal_size(self.tty_file)

            self.console = Console(
                file=self.tty_file,
                force_terminal=True,
                color_system="256",
                width=term_width,
            )
        except Exception:
            if self.tty_file is not sys.stdout:
                self.tty_file.close()
            raise

        self.terminal_lines: collections.deque[str] = collections.deque(
            maxlen=self.MAX_TERMINAL_LINES
        )
        self.stage = 1
        self.phase = 0
        self.total_phases = 1
        self.phase_status = ""
        self.phase_desc = ""
        self.mode = "progress"
        self.wifi_ssid = ""
        self.wifi_password = ""
        self.setup_url, self.setup_fallback_url, self.admin_host = resolve_setup_urls()
        self.pin = ""
        self.pin_expires_at = 0.0
        self.pin_validity_secs = PIN_DEFAULT_VALIDITY_SECS
        self.admin_registered_at: float = 0.0
        self.admin_registered_countdown: int = 10
        self.error_code: str = ""
        self.error_phase: str = ""
        self.error_reason: str = ""
        self._qr_cache: Text | None = None
        self._qr_cache_key: tuple[str, str] = ("", "")
        self._spinner_frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
        self._spinner_idx = 0
        self._boot_start_time = time.monotonic()

        self._buffer = io.StringIO()
        self._buffer_console = Console(
            file=self._buffer,
            force_terminal=True,
            color_system="256",
            width=term_width,
        )

    def _record_sink(self) -> None:
        sink = "stdout" if self.tty_file is sys.stdout else self.tty_path
        try:
            Path(SINK_PATH).write_text(sink + "\n")
        except OSError:
            pass

    def _reopen_tty(self) -> bool:
        try:
            new_tty_file = open(self.tty_path, "w", encoding="utf-8")
        except OSError as exc:
            if self._reopen_failures == 0:
                log.error(
                    "Re-open of %s failed (errno %s: %s) — display stays blank, "
                    "retrying quietly",
                    self.tty_path,
                    exc.errno,
                    exc.strerror,
                )
            self._reopen_failures += 1
            return False

        try:
            if self.tty_file is not sys.stdout:
                self.tty_file.close()
        except (OSError, ValueError):
            pass
        self.tty_file = new_tty_file

        try:
            term_width, _ = detect_terminal_size(self.tty_file)
            self.console = Console(
                file=self.tty_file,
                force_terminal=True,
                color_system="256",
                width=term_width,
            )
            self._buffer_console = Console(
                file=self._buffer,
                force_terminal=True,
                color_system="256",
                width=term_width,
            )
        except Exception:
            if self._reopen_failures == 0:
                log.error("Rebuilding console after re-open failed", exc_info=True)
            self._reopen_failures += 1
            return False

        self._record_sink()
        self._reopen_failures = 0
        log.warning(
            "Re-opened %s after %d failed writes",
            self.tty_path,
            self._tty_write_failures,
        )
        return True

    def add_terminal_line(self, text: str) -> None:
        self.terminal_lines.append(text)

    def update_progress(
        self, stage: int, phase: int, total: int, status: str, desc: str
    ) -> None:
        self.stage = stage
        self.phase = phase
        self.total_phases = max(total, 1)
        self.phase_status = status
        self.phase_desc = desc

    def set_wifi_mode(self, ssid: str, password: str) -> None:
        self.mode = "wifi"
        self.wifi_ssid = ssid
        self.wifi_password = password

    def set_admin_registered_mode(self, countdown_secs: int = 15) -> None:
        self.mode = "admin_registered"
        self.admin_registered_at = time.monotonic()
        self.admin_registered_countdown = countdown_secs

    def set_error_mode(self, code: str, phase: str, reason: str) -> None:
        self.mode = "error"
        self.error_code = code
        self.error_phase = phase
        self.error_reason = reason

    def update_pin(
        self,
        pin: str,
        expires_at: float,
        validity_secs: int = PIN_DEFAULT_VALIDITY_SECS,
    ) -> None:
        self.pin = pin
        self.pin_expires_at = expires_at
        self.pin_validity_secs = validity_secs

    def render(self, hard: bool = False) -> None:
        self._spinner_idx = (self._spinner_idx + 1) % len(self._spinner_frames)
        try:
            if hard:
                self.tty_file.write("\033[?25l")
                self.tty_file.flush()
            self._buffer.seek(0)
            self._buffer.truncate(0)
            if self.mode == "progress":
                self._render_progress()
            elif self.mode == "admin_registered":
                self._render_admin_registered()
            elif self.mode == "error":
                self._render_error()
            else:
                self._render_wifi()
            flush_frame(self._buffer, self.console)
        except (OSError, ValueError) as exc:
            self._tty_write_failures += 1
            if self._tty_write_failures == 1:
                log.error(
                    "TTY write to %s failed (%s: %s)",
                    self.tty_path,
                    type(exc).__name__,
                    exc,
                )
            if self._tty_write_failures >= TTY_REOPEN_AFTER_FAILURES:
                self._reopen_tty()
                self._tty_write_failures = 0
        else:
            self._tty_write_failures = 0

    def _render_progress(self) -> None:
        con = self._buffer_console
        width = con.width

        if self.stage == 0:
            render_header(con, width, "System Booting...")
        else:
            render_header(con, width, f"Stage {self.stage}/2")

        phase_grid = self._build_phase_grid()
        if self.stage == 0:
            stage_title = "SYSTEM BOOT"
        else:
            stage_title = f"STAGE {self.stage} · {'SYSTEM SETUP' if self.stage == 1 else 'SERVICE SETUP'}"
        grid_panel = Panel(
            phase_grid,
            title=f"[bold {COL_TEAL}]{stage_title}[/]",
            border_style=COL_BORDER,
            width=width,
            padding=PANEL_PAD_BLOCK,
        )
        con.print(grid_panel)

        pct = self._calculate_progress_pct()
        bar = ProgressBar(
            total=100,
            completed=pct,
            width=width - 8,
            style=COL_BAR_BG,
            complete_style=COL_TEAL,
            finished_style=COL_TEAL,
        )

        detail_panel = self._build_detail_panel(pct)
        con.print(detail_panel)
        con.print(
            Panel(bar, border_style=COL_BORDER, width=width, padding=PANEL_PAD_BAR)
        )

        if self.terminal_lines:
            log_panel = self._build_activity_log_panel()
            con.print(log_panel)

    _STATUS_LABELS = {
        "starting": "Starting",
        "in_progress": "In Progress",
        "completed": "Completed",
    }

    def _calculate_progress_pct(self) -> int:
        if not self.total_phases:
            return 0
        if self.phase_status == "completed":
            return min(100, max(0, int(self.phase / self.total_phases * 100)))
        return max(0, int((self.phase - 1) / self.total_phases * 100))

    def _build_detail_panel(self, pct: int) -> Panel:
        width = self._buffer_console.width
        desc_text = self.phase_desc or "Initializing..."
        status_text = self._STATUS_LABELS.get(
            self.phase_status, self.phase_status or "In Progress"
        )
        spinner = self._spinner_frames[self._spinner_idx]
        elapsed = int(time.monotonic() - self._boot_start_time)
        elapsed_str = f"{elapsed // 60}:{elapsed % 60:02d}"

        if self.stage == 0:
            stage_name = "SYSTEM BOOT"
        else:
            stage_name = "SYSTEM SETUP" if self.stage == 1 else "SERVICE SETUP"

        detail_content = Text()
        if self.stage == 0:
            detail_content.append("  System Booting...\n", style=COL_DIM)
        else:
            detail_content.append(
                f"  Stage {self.stage}/2 · {stage_name}\n", style=COL_DIM
            )
        detail_content.append(f"  {spinner} ", style=f"bold {COL_TEAL}")
        detail_content.append(f"{desc_text}\n", style=COL_TEXT)
        detail_content.append(f"  Status: {status_text}", style=COL_TEXT)
        detail_content.append(f"    \u23f1 {elapsed_str}", style=COL_DIM)
        detail_content.append(f"  {pct:>3}%\n", style=f"bold {COL_TEAL}")

        phase_title = f"Phase {self.phase} of {self.total_phases}"
        return Panel(
            detail_content,
            title=f"[{COL_TEAL}]{phase_title}[/]",
            border_style=COL_BORDER,
            width=width,
            padding=PANEL_PAD_BLOCK,
        )

    def _build_phase_grid(self) -> Table:
        cols_per_row = 4
        items = []
        for i in range(1, self.total_phases + 1):
            if i < self.phase:
                marker = f"[bold {COL_TEAL}]✓[/] [{COL_DIM}]Phase {i:<2}[/]"
            elif i == self.phase:
                marker = f"[bold white]►[/] [white]Phase {i:<2}[/]"
            else:
                marker = f"[{COL_DIM}]○ Phase {i:<2}[/]"
            items.append(Text.from_markup(marker))

        table = Table(
            show_header=False,
            show_edge=False,
            show_lines=False,
            padding=(0, 2),
            expand=True,
        )
        for _ in range(cols_per_row):
            table.add_column(min_width=14, justify="center")

        row = []
        for item in items:
            row.append(item)
            if len(row) == cols_per_row:
                table.add_row(*row)
                row = []
        if row:
            while len(row) < cols_per_row:
                row.append(Text(""))
            table.add_row(*row)

        return table

    def _build_activity_log_panel(self) -> Panel:
        width = self._buffer_console.width
        max_width = width - 6
        content = Text()
        for line in self.terminal_lines:
            styled = self._style_log_line(line, max_width)
            content.append_text(styled)
            content.append("\n")
        return Panel(
            content,
            title=f"[{COL_TEAL}]Recent Activity[/]",
            border_style=COL_BORDER,
            width=width,
            padding=PANEL_PAD_BLOCK,
        )

    @staticmethod
    def _style_log_line(line: str, max_width: int) -> Text:
        truncated = line[:max_width] if len(line) > max_width else line
        result = Text()

        level_match = _RE_LOG_LEVEL.search(truncated)
        level = level_match.group(1) if level_match else None

        ts_match = _RE_TIMESTAMP.match(truncated)
        if ts_match:
            ts_part = ts_match.group(1)
            rest = truncated[len(ts_part) :]
            result.append(ts_part, style=COL_DIM)
        else:
            rest = truncated

        if level == "ERROR":
            result.append(rest, style="bold red")
        elif level == "WARN":
            result.append(rest, style=f"bold {COL_YELLOW}")
        else:
            result.append(rest, style=COL_TEXT)

        return result

    def _render_wifi(self) -> None:
        con = self._buffer_console
        width = con.width

        self._generate_qr_rich()

        render_header(
            con,
            width,
            "",
            title="GADNET \u00b7 Setup Mode",
            extra_text="\n\n  Connect to GADNET Setup Network",
            extra_style=f"bold {COL_TEXT}",
        )
        con.print(self._build_wifi_credentials_panel(width))

        if self.pin:
            pin_panel, pin_bar = self._build_pin_panel()
            con.print(pin_panel)
            con.print(
                Panel(
                    pin_bar,
                    border_style=COL_BORDER,
                    width=width,
                    padding=PANEL_PAD_BAR,
                )
            )

    def _render_admin_registered(self) -> None:
        con = self._buffer_console
        width = con.width
        elapsed = time.monotonic() - self.admin_registered_at
        remaining = max(0, int(self.admin_registered_countdown - elapsed))

        render_header(
            con,
            width,
            "",
            title="GADNET \u00b7 Setup Complete",
            title_style=COL_GREEN,
            border_style=COL_GREEN,
            extra_text="\n\n  Admin Registered Successfully!",
            extra_style=f"bold {COL_GREEN}",
        )

        content = Text()
        content.append("  \u2713 Admin account created.\n", style=f"bold {COL_GREEN}")
        content.append(
            f"  Open {self.admin_host} to manage your router.\n\n", style=COL_TEXT
        )
        content.append(f"  Closing this display in {remaining}s...", style=COL_DIM)
        con.print(
            Panel(
                content,
                border_style=COL_GREEN,
                width=width,
                padding=PANEL_PAD_BLOCK,
            )
        )

        pct = (
            max(0, int((remaining / self.admin_registered_countdown) * 100))
            if self.admin_registered_countdown > 0
            else 0
        )
        bar = ProgressBar(
            total=100,
            completed=pct,
            width=width - 8,
            style=COL_BAR_BG,
            complete_style=COL_GREEN,
            finished_style=COL_GREEN,
        )
        con.print(
            Panel(bar, border_style=COL_GREEN, width=width, padding=PANEL_PAD_BAR)
        )

    def _render_error(self) -> None:
        con = self._buffer_console
        width = con.width

        render_header(
            con,
            width,
            "",
            title="GADNET · First-Boot Failed",
            title_style=COL_RED,
            border_style=COL_RED,
            extra_text=f"\n\n  {self.error_phase or 'First boot halted'}",
            extra_style=f"bold {COL_RED}",
        )

        content = Text()
        content.append("  ✗ ", style=f"bold {COL_RED}")
        content.append(self.error_code or "stage2_failed", style=f"bold {COL_TEXT}")
        content.append("\n\n", style=COL_TEXT)
        if self.error_reason:
            content.append(f"  {self.error_reason}\n\n", style=COL_TEXT)
        content.append("  Logs: /var/log/gadnet/fbs2.log\n", style=COL_DIM)
        content.append(
            "  Console: log in here, or on serial ttyAMA0 at 115200 8N1.\n",
            style=COL_DIM,
        )
        content.append(
            "  Collect: run  gadnet-dump  to copy the logs onto the SD card.\n",
            style=COL_DIM,
        )
        content.append(
            "  Recovery: reboot to retry; 3 failed attempts enter recovery mode.",
            style=COL_DIM,
        )
        con.print(
            Panel(
                content,
                border_style=COL_RED,
                width=width,
                padding=PANEL_PAD_BLOCK,
            )
        )

    def _build_wifi_credentials_panel(self, width: int) -> Panel:
        qr_rich = self._generate_qr_rich()

        wifi_content: Text | Table
        if width < NARROW_TERMINAL_THRESHOLD:
            wifi_content = self._build_wifi_stacked(qr_rich)
        else:
            wifi_content = self._build_wifi_side_by_side(qr_rich)

        return Panel(
            wifi_content,
            title=f"[{COL_TEAL}]WiFi Connection[/]",
            border_style=COL_BORDER,
            width=width,
            padding=PANEL_PAD_BLOCK,
        )

    def _build_wifi_side_by_side(self, qr_rich: Text | None) -> Table:
        table = Table(show_header=False, show_edge=False, box=None, padding=(0, 2))
        table.add_column("qr", no_wrap=True)
        table.add_column("info", ratio=1)

        if qr_rich is not None:
            left = qr_rich
        else:
            left = Text("[QR unavailable]", style=COL_DIM)

        right = Text()
        right.append("\n")
        right.append("Network:  ", style=COL_DIM)
        right.append(f"{self.wifi_ssid}\n", style="bold white")
        right.append("Password: ", style=COL_DIM)
        right.append(f"{self.wifi_password}\n", style=f"bold {COL_TEAL}")
        right.append("URL:      ", style=COL_DIM)
        right.append(f"{self.setup_url}\n", style="bold white")
        if self.setup_fallback_url:
            right.append(f"{self.setup_fallback_url}\n", style=COL_DIM)
        right.append("\n")
        right.append("Scan QR code or enter manually\n", style=COL_DIM)

        table.add_row(left, right)
        return table

    def _build_wifi_stacked(self, qr_rich: Text | None) -> Text:
        wifi_content = Text()
        if qr_rich is not None:
            wifi_content.append_text(qr_rich)
        else:
            wifi_content.append("  [QR unavailable]\n", style=COL_DIM)
        wifi_content.append("\n\n")
        wifi_content.append("  Network:  ", style=COL_DIM)
        wifi_content.append(f"{self.wifi_ssid}\n", style="bold white")
        wifi_content.append("  Password: ", style=COL_DIM)
        wifi_content.append(f"{self.wifi_password}\n", style=f"bold {COL_TEAL}")
        wifi_content.append("  URL:      ", style=COL_DIM)
        wifi_content.append(f"{self.setup_url}\n", style="bold white")
        if self.setup_fallback_url:
            wifi_content.append("            ", style=COL_DIM)
            wifi_content.append(f"{self.setup_fallback_url}\n", style=COL_DIM)
        wifi_content.append("\n")
        wifi_content.append("  Scan QR code or enter manually\n", style=COL_DIM)
        return wifi_content

    def _build_pin_panel(self) -> tuple[Panel, ProgressBar]:
        width = self._buffer_console.width
        formatted_pin = self.pin
        if len(formatted_pin) == 6:
            formatted_pin = f"{formatted_pin[:3]} {formatted_pin[3:]}"

        remaining = max(0, int(self.pin_expires_at - time.time()))
        validity = self.pin_validity_secs or PIN_DEFAULT_VALIDITY_SECS
        pin_pct = min(100, int((remaining / validity) * 100)) if remaining > 0 else 0

        pin_bar = ProgressBar(
            total=100,
            completed=pin_pct,
            width=width - 8,
            style=COL_BAR_BG,
            complete_style=COL_TEAL,
            finished_style=COL_TEAL,
        )

        pin_left = Text()
        pin_left.append("PIN: ", style=COL_DIM)
        pin_left.append(formatted_pin, style=f"bold {COL_YELLOW}")

        if remaining == 0:
            expires_text = Text("Refreshing...", style=COL_DIM)
        else:
            expires_text = Text(f"Expires in: {remaining:>2}s", style=COL_DIM)

        pin_layout = Table(
            show_header=False,
            show_edge=False,
            box=None,
            padding=(0, 0),
            expand=True,
        )
        pin_layout.add_column("pin", ratio=1, no_wrap=True)
        pin_layout.add_column("exp", justify="right", no_wrap=True)
        pin_layout.add_row(pin_left, expires_text)

        pin_panel = Panel(
            pin_layout,
            title=f"[{COL_TEAL}]Setup PIN[/]",
            border_style=COL_BORDER,
            width=width,
            padding=PANEL_PAD_BLOCK,
        )
        return pin_panel, pin_bar

    def _generate_qr_rich(self) -> Text | None:
        if qrcode is None:
            return None
        cache_key = (self.wifi_ssid, self.wifi_password)
        if cache_key == self._qr_cache_key:
            return self._qr_cache
        try:
            escaped_ssid = (
                self.wifi_ssid.replace("\\", "\\\\")
                .replace(";", "\\;")
                .replace(":", "\\:")
            )
            escaped_pw = (
                self.wifi_password.replace("\\", "\\\\")
                .replace(";", "\\;")
                .replace(":", "\\:")
            )
            wifi_str = f"WIFI:T:WPA;S:{escaped_ssid};P:{escaped_pw};;"

            qr = qrcode.QRCode(
                version=None,
                error_correction=qrcode.constants.ERROR_CORRECT_H,
                box_size=1,
                border=4,
            )
            qr.add_data(wifi_str)
            qr.make(fit=True)

            matrix = qr.get_matrix()
            result = Text()
            for r in range(0, len(matrix), 2):
                for c in range(len(matrix[0])):
                    top = matrix[r][c]
                    bot = matrix[r + 1][c] if r + 1 < len(matrix) else False
                    if top and bot:
                        result.append("▀", style="black on black")
                    elif top and not bot:
                        result.append("▀", style="black on white")
                    elif not top and bot:
                        result.append("▀", style="white on black")
                    else:
                        result.append("▀", style="white on white")
                result.append("\n")
            self._qr_cache = result
            self._qr_cache_key = cache_key
            return result
        except (ValueError, TypeError) as exc:
            log.warning("QR generation failed: invalid data (%s)", type(exc).__name__)
            return None
        except Exception as exc:
            log.warning(
                "QR generation failed: unexpected error (%s)", type(exc).__name__
            )
            return None

    def close(self, preserve_screen: bool = False) -> None:
        self._buffer.close()
        if self.tty_file is not sys.stdout:
            try:
                self.tty_file.write("\033[?25h")
                if not preserve_screen:
                    self.tty_file.write("\033[2J\033[H")
                else:
                    self.tty_file.write("\n\n")
                self.tty_file.flush()
            except (OSError, ValueError):
                pass
            try:
                self.tty_file.close()
            except (OSError, ValueError):
                pass


class FifoListener:

    def __init__(self, fifo_path: str = FIFO_PATH) -> None:
        self.fifo_path = fifo_path
        self._fd: int | None = None
        self._read_buf = ""

    def create(self) -> bool:
        old_umask = os.umask(0o117)
        try:
            try:
                os.mkfifo(self.fifo_path, 0o660)
            except FileExistsError:
                pass
            except OSError:
                return False
            try:
                os.chmod(self.fifo_path, 0o660)
            except OSError:
                pass
        finally:
            os.umask(old_umask)
        try:
            import grp

            gadnet_gid = grp.getgrnam("gadnet").gr_gid
            os.chown(self.fifo_path, 0, gadnet_gid)
        except (KeyError, OSError):
            pass
        self._fd = os.open(self.fifo_path, os.O_RDONLY | os.O_NONBLOCK)
        return True

    def read_messages(self, timeout: float = 0.1) -> list[str]:
        if self._fd is None:
            return []
        try:
            ready, _, _ = select.select([self._fd], [], [], timeout)
        except (ValueError, OSError):
            return []
        if not ready:
            return []
        try:
            data = os.read(self._fd, 65536)
        except OSError as e:
            if e.errno == errno.EAGAIN:
                return []
            return []
        if not data:
            self._reopen()
            return []
        self._read_buf += data.decode("utf-8", errors="replace")
        if "\n" not in self._read_buf:
            return []
        parts = self._read_buf.split("\n")
        self._read_buf = parts[-1]
        return [line for line in parts[:-1] if line]

    def _reopen(self) -> None:
        self._read_buf = ""
        try:
            if self._fd is not None:
                os.close(self._fd)
        except OSError:
            pass
        try:
            self._fd = os.open(self.fifo_path, os.O_RDONLY | os.O_NONBLOCK)
        except OSError:
            log.error("Failed to reopen FIFO %s — listener is now deaf", self.fifo_path)
            self._fd = None

    def close(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None

    def cleanup(self) -> None:
        self.close()
        try:
            os.unlink(self.fifo_path)
        except OSError:
            pass


def read_pin_file(
    pin_path: str = PIN_FILE,
) -> tuple[str | None, float, int]:
    try:
        lines = Path(pin_path).read_text().strip().split("\n")
        if len(lines) < 4:
            return None, 0, PIN_DEFAULT_VALIDITY_SECS
        pin = lines[0].strip()
        pin_digits = pin.replace(" ", "")
        if not re.match(r"^\d{4,8}$", pin_digits):
            return None, 0, PIN_DEFAULT_VALIDITY_SECS
        try:
            validity_secs = int(lines[2].strip())
        except (ValueError, IndexError):
            validity_secs = PIN_DEFAULT_VALIDITY_SECS
        expires_str = lines[3].strip()
        try:
            dt = datetime.datetime.fromisoformat(expires_str)
            expires_at = dt.timestamp()
        except (ValueError, AttributeError):
            expires_at = time.time() + validity_secs
        return pin, expires_at, validity_secs
    except OSError:
        return None, 0, PIN_DEFAULT_VALIDITY_SECS


def disable_console_blanking() -> None:
    try:
        Path("/sys/module/kernel/parameters/consoleblank").write_text("0")
    except OSError:
        pass
    try:
        with open("/dev/tty0", "w") as tty:
            tty.write("\033[9;0]")
            tty.write("\033[?25l")
    except OSError:
        pass


def parse_message(line: str | None) -> tuple[str | None, dict[str, Any] | None]:
    if not line:
        return None, None

    if line == "SHUTDOWN":
        return "SHUTDOWN", {}

    if line.startswith("MSG:"):
        return "MSG", {"text": line[4:]}

    if line.startswith("PROGRESS:"):
        parts = line[9:].split(":", 4)
        if len(parts) >= 5:
            try:
                return "PROGRESS", {
                    "stage": int(parts[0]),
                    "phase": int(parts[1]),
                    "total": int(parts[2]),
                    "status": parts[3],
                    "desc": parts[4],
                }
            except (ValueError, IndexError):
                pass
        return None, None

    if line.startswith("WIFI:"):
        parts = line[5:].split(":", 1)
        if len(parts) == 2:
            return "WIFI", {"ssid": parts[0], "password": parts[1]}
        return None, None

    if line == "ADMIN_REGISTERED":
        return "ADMIN_REGISTERED", {}

    if line.startswith("ERROR:"):
        parts = line[6:].split(":", 2)
        if len(parts) == 3:
            return "ERROR", {
                "code": parts[0],
                "phase": parts[1],
                "reason": parts[2],
            }
        return None, None

    return None, None


def main() -> None:
    parser = argparse.ArgumentParser(description="GADNET Boot Display daemon")
    parser.add_argument("--tty", default="/dev/tty1", help="TTY device path")
    parser.add_argument("--fifo-path", default=FIFO_PATH, help="FIFO pipe path")
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s: %(levelname)s: %(message)s",
        stream=sys.stderr,
    )

    if "TERM" not in os.environ:
        os.environ["TERM"] = "linux"

    running = True

    def _signal_handler(signum: int, frame: object) -> None:
        log.warning("Received signal %d, forcing exit", signum)
        try:
            display.close()
        except:
            pass
        sys.exit(1)

    signal.signal(signal.SIGTERM, _signal_handler)
    signal.signal(signal.SIGINT, _signal_handler)

    display = RichBootDisplay(tty_path=args.tty)
    fifo = FifoListener(fifo_path=args.fifo_path)

    disable_console_blanking()

    fifo_dir = os.path.dirname(args.fifo_path)
    os.makedirs(fifo_dir, mode=0o770, exist_ok=True)
    try:
        import grp

        gadnet_gid = grp.getgrnam("gadnet").gr_gid
        os.chown(fifo_dir, 0, gadnet_gid)
        os.chmod(fifo_dir, 0o770)
    except (KeyError, OSError):
        log.warning(
            "gadnet group unavailable; restricting %s to root-only (0o700)",
            fifo_dir,
        )
        try:
            os.chmod(fifo_dir, 0o700)
        except OSError:
            pass

    if not fifo.create():
        log.error("Failed to create FIFO, exiting")
        sys.exit(1)

    try:
        Path(PID_PATH).write_text(str(os.getpid()))
    except OSError:
        pass

    log.info(
        "GADNET Boot Display %s started (pid %d, sink %s)",
        __version__,
        os.getpid(),
        "stdout" if display.tty_file is sys.stdout else display.tty_path,
    )
    display.add_terminal_line("GADNET Boot Display started")
    display.render()

    pin_check_interval = 5.0
    last_pin_check = float("-inf")
    last_render_time = float("-inf")
    render_interval = 0.5
    last_hard_render_time = float("-inf")
    hard_render_interval = 5.0
    start_monotonic = time.monotonic()
    error_exit = False

    try:
        while running:
            messages = fifo.read_messages(timeout=0.3)
            needs_render = False

            for msg in messages:
                msg_type, data = parse_message(msg)
                if msg_type is None or data is None:
                    continue
                if msg_type == "SHUTDOWN":
                    if os.path.exists(ADMIN_REGISTERED_SENTINEL) or (
                        display.mode == "error"
                    ):
                        running = False
                        break
                    log.warning(
                        "SHUTDOWN received but admin not registered -- ignoring"
                    )
                elif msg_type == "MSG":
                    display.add_terminal_line(data["text"])
                    needs_render = True
                elif msg_type == "PROGRESS":
                    display.update_progress(
                        data["stage"],
                        data["phase"],
                        data["total"],
                        data["status"],
                        data["desc"],
                    )
                    needs_render = True
                elif msg_type == "WIFI":
                    display.set_wifi_mode(data["ssid"], data["password"])
                    needs_render = True
                elif msg_type == "ADMIN_REGISTERED":
                    display.set_admin_registered_mode(countdown_secs=15)
                    needs_render = True
                elif msg_type == "ERROR":
                    log.error(
                        "ERROR frame received: code=%s phase=%s reason=%s",
                        data["code"],
                        data["phase"],
                        data["reason"],
                    )
                    display.set_error_mode(data["code"], data["phase"], data["reason"])
                    needs_render = True
                    error_exit = True

            now = time.monotonic()
            local_remaining = display.pin_expires_at - time.time()
            effective_pin_interval = (
                1.0 if local_remaining <= 12 else pin_check_interval
            )
            if (
                display.mode == "wifi"
                and (now - last_pin_check) >= effective_pin_interval
            ):
                pin, expires_at, validity_secs = read_pin_file()
                if pin:
                    display.update_pin(pin, expires_at, validity_secs)
                    needs_render = True
                if os.path.exists(ADMIN_REGISTERED_SENTINEL):
                    log.info(
                        "Admin registered detected via sentinel file (FIFO fallback)"
                    )
                    display.set_admin_registered_mode(countdown_secs=15)
                    needs_render = True
                last_pin_check = now

            if display.mode == "admin_registered":
                if (
                    time.monotonic() - display.admin_registered_at
                ) >= display.admin_registered_countdown:
                    running = False

            if (time.monotonic() - start_monotonic) >= MAX_LIFETIME_SECS:
                if os.path.exists(ADMIN_REGISTERED_SENTINEL):
                    log.warning(
                        "Maximum lifetime reached (%ds) and admin registered, exiting",
                        MAX_LIFETIME_SECS,
                    )
                    running = False
                else:
                    elapsed = int(time.monotonic() - start_monotonic)
                    if elapsed % 300 < 1:
                        log.warning(
                            "Maximum lifetime reached (%ds) but admin NOT yet registered. Keeping display alive.",
                            MAX_LIFETIME_SECS,
                        )

            if (now - last_render_time) >= render_interval:
                needs_render = True

            hard_render = (now - last_hard_render_time) >= hard_render_interval

            if needs_render or hard_render:
                display.render(hard=hard_render)
                last_render_time = now
                if hard_render:
                    last_hard_render_time = now

            if error_exit:
                log.warning(
                    "Failure panel rendered; releasing %s so the getty login works",
                    display.tty_path,
                )
                running = False

    finally:
        display.close(preserve_screen=display.mode == "error")
        fifo.cleanup()
        try:
            os.unlink(PID_PATH)
        except OSError:
            pass
        for _sentinel in (ACTIVE_SENTINEL_PATH, ADMIN_REGISTERED_SENTINEL):
            try:
                os.unlink(_sentinel)
            except OSError:
                pass
        try:
            Path("/proc/sys/kernel/printk").write_text("3")
        except OSError:
            pass


if __name__ == "__main__":
    main()
