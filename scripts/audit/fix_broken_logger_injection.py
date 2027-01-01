from __future__ import annotations

import ast
import sys
from pathlib import Path


def find_injection(lines: list[str]) -> tuple[int, int] | None:
    for i, line in enumerate(lines):
        if line.startswith("# Module-level logger for F3.17 audit remediation"):
            end = i + 1
            while end < len(lines) and (
                "_audit_silent_logger" in lines[end]
                or lines[end].startswith(("import logging", ""))
            ):
                if lines[end].strip() == "" and "_audit_silent_logger" in "".join(
                    lines[i:end]
                ):
                    break
                if "_audit_silent_logger" in lines[end] or lines[end].startswith(
                    "import logging as"
                ):
                    end += 1
                else:
                    break
            return i, end
    return None


def post_import_line(text: str, module_path: str) -> int:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return -1
    last_import_end = 0
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            last_import_end = max(last_import_end, node.end_lineno or node.lineno)
    return last_import_end


def fix_one(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)
    found = find_injection(lines)
    if not found:
        return False
    start, end = found
    injection = lines[start:end]
    del lines[start:end]
    clean_text = "".join(lines)
    insert_at = post_import_line(clean_text, path.as_posix())
    if insert_at < 0:
        path.write_text("".join(lines), encoding="utf-8")
        return False
    lines[insert_at:insert_at] = ["\n", *injection]
    path.write_text("".join(lines), encoding="utf-8")
    return True


def main(paths: list[str]) -> int:
    fixed = 0
    for p in paths:
        path = Path(p)
        if not path.is_file():
            continue
        if fix_one(path):
            print(f"FIX   {path.as_posix()}")
            fixed += 1
    print(f"\nFixed: {fixed}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: fix_broken_logger_injection.py <file.py> [...]")
        raise SystemExit(2)
    raise SystemExit(main(sys.argv[1:]))
