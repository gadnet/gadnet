#!/usr/bin/env python3

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

SUSPICIOUS = re.compile(r"redis.*set.*[^a-z0-9_:]")

SKIP_DIRS = {"__pycache__", ".venv", "venv", "node_modules", ".pytest_cache"}


def _iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            yield Path(dirpath) / fn


def main() -> int:
    root = Path(os.environ.get("REDIS_KEY_SCAN_DIR", "api"))
    if not root.is_dir():
        return 0

    hits: list[str] = []
    for path in _iter_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            if SUSPICIOUS.search(line):
                hits.append(f"{path}:{lineno}: {line.rstrip()}")

    if hits:
        print("Invalid Redis key patterns detected:", file=sys.stderr)
        for h in hits:
            print(f"  {h}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
