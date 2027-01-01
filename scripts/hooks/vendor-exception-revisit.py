#!/usr/bin/env python3

from __future__ import annotations

import datetime as _dt
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TABLE_FILES = (
    REPO_ROOT / "docs" / "security" / "vendor-exceptions.md",
    REPO_ROOT / ".claude" / "rules" / "73-supply-chain-sbom.md",
    REPO_ROOT / "CLAUDE.md",
)

_ROW_RE = re.compile(
    r"^\|(?P<pin>[^|]+)\|(?P<site>[^|]+)\|(?P<form>[^|]+)\|(?P<rationale>[^|]+)\|(?P<revisit>[^|]+)\|"
)
_DATE_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")


def _parse_table(text: str) -> list[tuple[str, _dt.date]]:
    rows: list[tuple[str, _dt.date]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("|") or "---" in line:
            continue
        m = _ROW_RE.match(line)
        if not m:
            continue
        revisit_cell = m.group("revisit").strip()
        if revisit_cell.lower().startswith("revisit"):
            continue
        date_m = _DATE_RE.search(revisit_cell)
        if not date_m:
            continue
        try:
            revisit = _dt.date(
                int(date_m.group(1)), int(date_m.group(2)), int(date_m.group(3))
            )
        except ValueError:
            continue
        pin_label = m.group("pin").strip().strip("`")
        rows.append((pin_label, revisit))
    return rows


def main() -> int:
    rows: list = []
    for path in TABLE_FILES:
        if path.is_file():
            rows = _parse_table(path.read_text(encoding="utf-8"))
            if rows:
                break
    if not rows:
        print(
            "vendor-exception-revisit: no vendor-exception rows parsed from "
            f"{' or '.join(str(p.relative_to(REPO_ROOT)) for p in TABLE_FILES)} "
            "(table format may have drifted; expected '| pin | site | form | rationale | revisit-by |')",
            file=sys.stderr,
        )
        return 2

    today = _dt.date.today()
    overdue = [(pin, d) for pin, d in rows if today > d]
    if overdue:
        print(
            f"vendor-exception-revisit: {len(overdue)} pin(s) past revisit-by "
            f"(today is {today.isoformat()})",
            file=sys.stderr,
        )
        for pin, d in overdue:
            print(
                f"  {pin}: revisit-by {d.isoformat()} (today is {today.isoformat()})",
                file=sys.stderr,
            )
        print(
            "Action: renew the pin (bump revisit-by) or drop the exception "
            "if upstream now meets the requirement.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
