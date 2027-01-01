__version__ = "1.1.0"

__all__ = [
    "COL_BAR_BG",
    "COL_BORDER",
    "COL_DIM",
    "COL_GREEN",
    "COL_HIGHLIGHT",
    "COL_RED",
    "COL_TEAL",
    "COL_TEXT",
    "COL_YELLOW",
    "GADNET_LOGO",
    "PANEL_PAD_BAR",
    "PANEL_PAD_BLOCK",
    "detect_terminal_size",
    "flush_frame",
    "render_footer",
    "render_header",
]

import io
import logging
import os
import shutil
import sys
from pathlib import Path
from typing import IO

log = logging.getLogger("tui-common")

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.text import Text
except ImportError:
    log.critical("Rich not available, exiting")
    sys.exit(1)

COL_TEAL = "#119DA4"
COL_BORDER = "#2D2D44"
COL_TEXT = "#C8C8D0"
COL_DIM = "#666680"
COL_YELLOW = "#D4A843"
COL_BAR_BG = "#333333"
COL_GREEN = "#22C55E"
COL_HIGHLIGHT = "#1A3A3C"
COL_RED = "#EF4444"

PANEL_PAD_BLOCK: tuple[int, int] = (1, 1)
PANEL_PAD_BAR: tuple[int, int] = (0, 1)

GADNET_LOGO = "⟦  G · A · D · N · E · T  ⟧"


def render_header(
    con: Console,
    width: int,
    subtitle: str,
    *,
    title: str = "GADNET \u00b7 Zero Trust Network Router",
    title_style: str = COL_TEAL,
    border_style: str = COL_BORDER,
    extra_text: str | None = None,
    extra_style: str = "bold white",
    padding: tuple[int, int] = (1, 1),
) -> None:
    logo_text = Text(GADNET_LOGO, style=f"bold {COL_TEAL}", justify="center")
    if extra_text is not None:
        logo_text.append(extra_text, style=extra_style)
    con.print(
        Panel(
            logo_text,
            title=f"[bold {title_style}]{title}[/]",
            subtitle=f"[{COL_DIM}]{subtitle}[/]",
            border_style=border_style,
            width=width,
            padding=padding,
        )
    )


def render_footer(con: Console, width: int, footer: Text) -> None:
    con.print(
        Panel(
            footer,
            title=f"[{COL_TEAL}]Controls[/]",
            border_style=COL_BORDER,
            width=width,
            padding=PANEL_PAD_BAR,
        )
    )


def detect_terminal_size(tty_file: IO[str]) -> tuple[int, int]:
    try:
        ts = os.get_terminal_size(tty_file.fileno())
        return ts.columns, ts.lines
    except (OSError, AttributeError, ValueError):
        pass

    try:
        fb_size = Path("/sys/class/graphics/fb0/virtual_size").read_text().strip()
        parts = fb_size.split(",")
        width = int(parts[0]) // 8
        height = int(parts[1]) // 16 if len(parts) > 1 else 24
        return width, height
    except (OSError, ValueError, IndexError):
        pass

    sz = shutil.get_terminal_size((80, 24))
    return sz.columns, sz.lines


def flush_frame(buffer: io.StringIO, console: Console) -> None:
    frame = buffer.getvalue().replace("\n", "\033[K\n")
    console.file.write("\033[H" + frame + "\033[J")
    console.file.flush()
