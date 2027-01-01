from __future__ import annotations

import re

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*m")
_TAIL_LINES = 20


def _clean(text: str | None) -> list[str]:
    return [
        _ANSI_ESCAPE_RE.sub("", line).rstrip()
        for line in (text or "").splitlines()
        if line.strip()
    ]


def preflight_failure_lines(stdout: str | None, stderr: str | None) -> list[str]:
    out_lines = _clean(stdout)
    marker = next(
        (i for i, line in enumerate(out_lines) if line.strip() == "Failed checks:"),
        None,
    )
    if marker is not None:
        lines = out_lines[marker : marker + 1 + _TAIL_LINES]
    else:
        lines = out_lines[-_TAIL_LINES:]
    err_lines = _clean(stderr)
    if err_lines:
        lines.append("stderr:")
        lines.extend(err_lines[-_TAIL_LINES:])
    return lines
