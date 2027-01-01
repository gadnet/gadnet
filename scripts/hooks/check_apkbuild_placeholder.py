#!/usr/bin/env python3

from __future__ import annotations

import re
import sys
from pathlib import Path

PLACEHOLDER_RE = re.compile(r"REPLACE_WITH_[A-Z0-9_]+")


def main(argv: list[str]) -> int:
    found = 0
    for raw in argv:
        path = Path(raw)
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for m in PLACEHOLDER_RE.finditer(content):
            line_no = content.count("\n", 0, m.start()) + 1
            print(
                f"{path}:{line_no}: placeholder {m.group(0)} — replace with "
                "a real upstream sha512sum (PGP-verify the tarball first). "
                "Closes audit-reports/doq-audit.md DOQ-HIGH-01.",
                file=sys.stderr,
            )
            found += 1
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
