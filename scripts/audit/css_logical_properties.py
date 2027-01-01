"""F16.3 — migrate CSS physical properties to logical equivalents.

Reusable helper for GADNET audit Session 12.

Replaces CSS properties (only in property position, not in selectors or comments):
  margin-left   -> margin-inline-start
  margin-right  -> margin-inline-end
  padding-left  -> padding-inline-start
  padding-right -> padding-inline-end
  border-left   -> border-inline-start
  border-right  -> border-inline-end

Safe because GADNET is LTR-only; logical == physical for LTR.
Enables future RTL locale support without touching stylesheets again.

Usage:
  python scripts/audit/css_logical_properties.py --dry-run api/static/css/
  python scripts/audit/css_logical_properties.py --apply api/static/css/
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

_PROP_RE = re.compile(
    r"^(\s*)(margin|padding|border)-(left|right)(\s*:)",
    re.MULTILINE,
)

_SIDE_MAP = {"left": "start", "right": "end"}


def migrate_text(text: str) -> tuple[str, int]:
    count = 0

    def _repl(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        indent, prop, side, tail = (
            match.group(1),
            match.group(2),
            match.group(3),
            match.group(4),
        )
        return f"{indent}{prop}-inline-{_SIDE_MAP[side]}{tail}"

    return _PROP_RE.sub(_repl, text), count


def migrate_file(path: Path, apply: bool) -> int:
    original = path.read_text(encoding="utf-8")
    new, count = migrate_text(original)
    if count and apply and new != original:
        path.write_text(new, encoding="utf-8")
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="CSS file or directory")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Report only, no writes")
    mode.add_argument("--apply", action="store_true", help="Write changes to disk")
    args = parser.parse_args()

    root: Path = args.path
    if root.is_file():
        files = [root]
    elif root.is_dir():
        files = sorted(root.rglob("*.css"))
    else:
        print(f"error: {root} is neither file nor directory", file=sys.stderr)
        return 2

    total_changes = 0
    total_files_changed = 0
    for f in files:
        count = migrate_file(f, apply=args.apply)
        if count:
            total_files_changed += 1
            total_changes += count
            action = "WOULD CHANGE" if args.dry_run else "CHANGED"
            print(f"{action} {f}: {count} replacement(s)")

    mode_word = "dry-run" if args.dry_run else "apply"
    print(
        f"\n[{mode_word}] Files touched: {total_files_changed}, replacements: {total_changes}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
