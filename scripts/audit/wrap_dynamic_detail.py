from __future__ import annotations

import re
import sys
from pathlib import Path

REPLACEMENTS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"detail\s*=\s*str\s*\(\s*e\s*\)"),
        'detail=_("Internal server error")',
    ),
    (
        re.compile(r"detail\s*=\s*str\s*\(\s*err\s*\)"),
        'detail=_("Internal server error")',
    ),
    (
        re.compile(r"detail\s*=\s*str\s*\(\s*exc\s*\)"),
        'detail=_("Internal server error")',
    ),
    (
        re.compile(r"detail\s*=\s*str\s*\(\s*ex\s*\)"),
        'detail=_("Internal server error")',
    ),
    (
        re.compile(
            r'detail\s*=\s*result\s*\.\s*get\s*\(\s*["\']error["\'](?:\s*,\s*[^)]*)?\s*\)'
        ),
        'detail=_("Operation failed")',
    ),
    (
        re.compile(
            r'detail\s*=\s*result\s*\.\s*get\s*\(\s*["\']errors["\'](?:\s*,\s*[^)]*)?\s*\)'
        ),
        'detail=_("Operation failed")',
    ),
]

FSTRING_ERR_RE = re.compile(
    r"""detail\s*=\s*[fF]"(?P<body>[^"]*?)\s*[:\-]*\s*\{(?:e|err|exc|ex|error_message|err_msg)(?:!s)?\}\s*\.?\s*"(?=\s*[,\)])""",
    re.VERBOSE,
)
FSTRING_ERR_SINGLE_RE = re.compile(
    r"""detail\s*=\s*[fF]'(?P<body>[^']*?)\s*[:\-]*\s*\{(?:e|err|exc|ex|error_message|err_msg)(?:!s)?\}\s*\.?\s*'(?=\s*[,\)])""",
    re.VERBOSE,
)


def transform_text(text: str) -> tuple[str, int]:
    count = 0
    for pat, repl in REPLACEMENTS:
        new_text, n = pat.subn(repl, text)
        count += n
        text = new_text

    def _fstring_repl(m: re.Match[str]) -> str:
        body = m.group("body").rstrip(" :.-")
        if not body:
            body = "Operation failed"
        body_escaped = body.replace('"', '\\"')
        nonlocal count
        count += 1
        return f'detail=_("{body_escaped}")'

    text = FSTRING_ERR_RE.sub(_fstring_repl, text)
    text = FSTRING_ERR_SINGLE_RE.sub(_fstring_repl, text)
    return text, count


def ensure_import(text: str, module_path: str) -> str:
    if "from api.i18n import" in text or re.search(r"from \.+i18n import", text):
        return text
    lines = text.splitlines(keepends=True)
    insert_at = 0
    in_docstring = False
    docstring_char = ""
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not in_docstring and (
            stripped.startswith('"""') or stripped.startswith("'''")
        ):
            docstring_char = stripped[:3]
            if len(stripped) >= 6 and stripped.endswith(docstring_char):
                insert_at = i + 1
                continue
            in_docstring = True
            continue
        if in_docstring:
            if docstring_char in stripped:
                in_docstring = False
                insert_at = i + 1
            continue
        if stripped.startswith(("#!", "# ")):
            insert_at = i + 1
            continue
        if stripped.startswith("from __future__") or stripped.startswith(
            ("import ", "from ")
        ):
            insert_at = i + 1
            continue
        if stripped == "":
            continue
        break
    parts = module_path.replace("\\", "/").split("/")
    depth = len(parts) - 1 if parts and parts[0] == "api" else 0
    rel = {1: ".i18n", 2: "..i18n", 3: "...i18n", 4: "....i18n"}.get(depth, "api.i18n")
    lines.insert(insert_at, f"from {rel} import _\n")
    return "".join(lines)


def main(paths: list[str]) -> int:
    total = 0
    for p in paths:
        path = Path(p)
        if not path.is_file():
            continue
        rel = path.as_posix()
        if "api/" in rel:
            rel = rel[rel.index("api/") :]
        text = path.read_text(encoding="utf-8")
        new_text, changes = transform_text(text)
        if changes == 0:
            continue
        if (
            "_(" in new_text
            and "from api.i18n import _" not in new_text
            and not re.search(r"from \.+i18n import _", new_text)
        ):
            new_text = ensure_import(new_text, rel)
        path.write_text(new_text, encoding="utf-8")
        total += changes
        print(f"EDIT  {rel}  ({changes} changes)")
    print(f"\nTotal: {total}")
    return 0


if __name__ == "__main__":
    files = sys.argv[1:]
    if not files:
        print("Usage: wrap_dynamic_detail.py <file.py> [...]")
        raise SystemExit(2)
    raise SystemExit(main(files))
