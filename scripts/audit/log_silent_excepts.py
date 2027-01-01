from __future__ import annotations

import re
import sys
from pathlib import Path

PATTERN = re.compile(
    r"""
    (?P<indent>[ \t]+)
    except\s+(?P<exc>Exception)\s*:
    (?P<trailing_ex_comment>[ \t]*(?:\#[^\n]*)?)\n
    (?:(?P=indent)[ \t]+\#[^\n]*\n)*
    (?P=indent)[ \t]+
    pass
    (?P<trailing_pass_comment>[ \t]*(?:\#[^\n]*)?)
    (?=\n|$)
    """,
    re.VERBOSE,
)

LOGGER_CALL = (
    "{indent}except {exc} as _audit_exc:{trailing_ex_comment}\n"
    "{indent}    _audit_silent_logger.debug(\n"
    '{indent}        "Suppressed exception (F3.17 audit best-effort cleanup)",\n'
    "{indent}        exc_info=_audit_exc,\n"
    "{indent}    ){trailing_pass_comment}"
)


def transform_text(text: str) -> tuple[str, int]:
    count = 0

    def _repl(m: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return LOGGER_CALL.format(
            indent=m.group("indent"),
            exc=m.group("exc"),
            trailing_ex_comment=m.group("trailing_ex_comment") or "",
            trailing_pass_comment=m.group("trailing_pass_comment") or "",
        )

    new_text = PATTERN.sub(_repl, text)

    if count == 0:
        return new_text, 0

    if "_audit_silent_logger" in text:
        return new_text, count

    lines = new_text.splitlines(keepends=True)
    insert_at = 0
    in_docstring = False
    docstring_char = ""
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not in_docstring and stripped.startswith(('"""', "'''")):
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
        if stripped.startswith(("#!", "# ", "from __future__", "import ", "from ")):
            insert_at = i + 1
            continue
        if stripped == "":
            continue
        break

    has_factory_import = bool(re.search(r"from [.\w]+logger_factory import", new_text))
    has_get_module_logger_name = "get_module_logger" in new_text

    injection_lines: list[str] = []
    if not has_factory_import:
        pass
    injection_lines.append("\n")
    injection_lines.append(
        "# Module-level logger for F3.17 audit remediation (suppressed-exception traces).\n"
    )
    if has_get_module_logger_name:
        injection_lines.append("_audit_silent_logger = get_module_logger(__name__)\n")
    else:
        injection_lines.append("import logging as _audit_logging\n")
        injection_lines.append(
            "_audit_silent_logger = _audit_logging.getLogger(__name__)\n"
        )

    lines[insert_at:insert_at] = injection_lines
    return "".join(lines), count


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
        print("Usage: log_silent_excepts.py <file.py> [...]")
        raise SystemExit(2)
    raise SystemExit(main(files))
