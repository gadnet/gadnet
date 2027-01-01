from __future__ import annotations

import os
import re
import sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else "api"

PATTERN = re.compile(
    r"HTTPException\s*\((?:[^()]|\([^()]*\))*?detail\s*=\s*([^,\n)]+)",
    re.DOTALL,
)


def looks_wrapped(arg: str) -> bool:
    arg = arg.strip()
    if arg.startswith("_(") or arg.startswith("gettext("):
        return True
    if re.fullmatch(r"[A-Z][A-Z_0-9]{3,}", arg):
        return True
    return False


def main() -> int:
    total = 0
    wrapped = 0
    needs: dict[str, int] = {}
    samples: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if not d.startswith(("__pycache__", "."))]
        for fn in filenames:
            if not fn.endswith(".py"):
                continue
            path = os.path.join(dirpath, fn)
            try:
                text = open(path, encoding="utf-8").read()
            except OSError:
                continue
            for match in PATTERN.finditer(text):
                total += 1
                arg = match.group(1)
                if looks_wrapped(arg):
                    wrapped += 1
                    continue
                needs[path] = needs.get(path, 0) + 1
                if len(samples) < 5:
                    samples.append((path, arg[:80]))
    print(f"Total HTTPException calls: {total}")
    print(f"Already-wrapped / sentinel constant: {wrapped}")
    print(f"Needs wrapping: {total - wrapped}")
    print(f"Files touched: {len(needs)}")
    print("\nTop files:")
    for path, count in sorted(needs.items(), key=lambda x: -x[1])[:25]:
        print(f"  {count:3d}  {path}")
    print("\nSample unwrapped:")
    for path, arg in samples:
        print(f"  {path}: {arg}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
