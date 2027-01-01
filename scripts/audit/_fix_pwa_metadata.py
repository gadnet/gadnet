#!/usr/bin/env python3

from __future__ import annotations

import re
from pathlib import Path

TARGET = Path("C:/app/alpine/api/admin/pwa.py")
DECORATOR_RE = re.compile(r"^@\w+_router\.(get|post|put|delete|patch)\($")
BODY_MARKERS = (
    "return ",
    "raise ",
    "if ",
    "for ",
    "while ",
    "try:",
    "else:",
    "elif ",
    "finally:",
    "with ",
    "yield ",
    "pass",
    "continue",
    "break",
    "await ",
)


def find_decorator_close(lines: list[str], decorator_open: int) -> int | None:
    depth = 1
    for k in range(decorator_open + 1, min(decorator_open + 80, len(lines))):
        depth += lines[k].count("(") - lines[k].count(")")
        if depth == 0:
            return k
    return None


def classify(lines: list[str], idx: int) -> str:
    for j in range(idx - 1, max(idx - 60, -1), -1):
        s = lines[j].strip()
        if DECORATOR_RE.match(s):
            return "decorator"
        if s.startswith("async def ") or s.startswith("def "):
            return "body"
        if s.startswith(BODY_MARKERS):
            return "body"
        if s in ("}", "},"):
            return "body"
    return "body"


def main() -> int:
    src = TARGET.read_text(encoding="utf-8").splitlines(keepends=False)

    sites = [i for i, ln in enumerate(src) if ln == "    status_code=200,"]
    print(f"Found {len(sites)} status_code=200 lines")

    broken: list[int] = []
    correct: list[int] = []
    for i in sites:
        if classify(src, i) == "body":
            broken.append(i)
        else:
            correct.append(i)
    print(f"Broken: {len(broken)}, Correct: {len(correct)}")

    moves = []
    for i in sorted(broken, reverse=True):
        sc_line = src[i]
        if i + 1 < len(src) and src[i + 1].startswith("    summary="):
            sm_line = src[i + 1]
            del src[i : i + 2]
            moves.append((i, sc_line, sm_line))
        else:
            del src[i]
            moves.append((i, sc_line, None))

    inserted = 0
    failed = []
    for original_idx, sc_line, sm_line in moves:
        dec_open = None
        for j in range(min(original_idx - 1, len(src) - 1), -1, -1):
            s = src[j].strip()
            if DECORATOR_RE.match(s):
                dec_open = j
                break
            if s.startswith("async def ") or s.startswith("def "):
                continue
        if dec_open is None:
            failed.append(original_idx)
            continue
        dec_close = find_decorator_close(src, dec_open)
        if dec_close is None:
            failed.append(original_idx)
            continue
        insert_at = dec_close
        prev = src[insert_at - 1].rstrip()
        if prev and not prev.endswith(",") and not prev.endswith("("):
            src[insert_at - 1] = prev + ","
        insertion = []
        if sm_line is not None:
            insertion.append(sm_line)
        insertion.insert(0, sc_line)
        for ins in reversed(insertion):
            src.insert(insert_at, ins)
        inserted += 1

    print(f"Re-inserted {inserted} broken pairs into decorators")
    if failed:
        print(f"Failed to relocate {len(failed)} sites:")
        for f in failed:
            print(f"  original line ~{f}")

    TARGET.write_text("\n".join(src) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
