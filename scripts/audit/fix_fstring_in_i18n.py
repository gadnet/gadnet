from __future__ import annotations

import re
import sys
from pathlib import Path

CALL_RE = re.compile(r'_\(\s*("(?:[^"\\]|\\.)*")\s*\)')
INTERP_RE = re.compile(r"\{[^{}]*\}")


def clean_literal(literal: str) -> str:
    body = literal[1:-1]
    cleaned = INTERP_RE.sub("", body)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    cleaned = re.sub(r"[:\-\s]+$", "", cleaned)
    cleaned = cleaned.strip()
    return '"' + cleaned.replace('"', '\\"') + '"'


def transform_text(text: str) -> tuple[str, int]:
    count = 0

    def _repl(m: re.Match[str]) -> str:
        literal = m.group(1)
        if "{" not in literal:
            return m.group(0)
        nonlocal count
        count += 1
        cleaned = clean_literal(literal)
        return f"_({cleaned})"

    return CALL_RE.sub(_repl, text), count


def main(paths: list[str]) -> int:
    total = 0
    for p in paths:
        path = Path(p)
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        new_text, changes = transform_text(text)
        if changes == 0:
            continue
        path.write_text(new_text, encoding="utf-8")
        total += changes
        print(f"EDIT  {path.as_posix()}  ({changes} changes)")
    print(f"\nTotal: {total}")
    return 0


if __name__ == "__main__":
    files = sys.argv[1:]
    if not files:
        print("Usage: fix_fstring_in_i18n.py <file.py> [...]")
        raise SystemExit(2)
    raise SystemExit(main(files))
