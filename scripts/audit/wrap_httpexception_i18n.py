from __future__ import annotations

import re
import sys
from pathlib import Path

SKIP = {
    "api/auth/user_context/endpoints.py",
    "api/auth/emergency/endpoints.py",
    "api/admin/routes/recovery.py",
    "api/core/exceptions.py",
    "api/infrastructure/middleware/csrf/dependency.py",
    "api/admin/routes/_common.py",
}

LITERAL_RE = re.compile(
    r"""
    (?P<prefix>detail\s*=\s*)
    (?P<value>
        (?:                     # a single string literal
            r?f?"(?:[^"\\]|\\.)*"      # double-quoted
            |
            r?f?'(?:[^'\\]|\\.)*'      # single-quoted
        )
    )
    """,
    re.VERBOSE,
)

FSTRING_INTERP_RE = re.compile(r"\{([^{}:!]+)(?::[^{}]*)?\}")


def convert_fstring(literal: str) -> tuple[str, str] | None:
    match = re.fullmatch(r"[rR]?[fF]\"(.*)\"|[rR]?[fF]'(.*)'", literal, re.DOTALL)
    if not match:
        return None
    body = match.group(1) if match.group(1) is not None else match.group(2)

    mapping: dict[str, str] = {}
    seen_names: set[str] = set()
    bad = False

    def _sub(m: re.Match[str]) -> str:
        nonlocal bad
        expr = m.group(1).strip()
        if not re.fullmatch(r"[A-Za-z_][\w.]*", expr):
            bad = True
            return m.group(0)
        name = expr.replace(".", "_")
        base = name
        suffix = 2
        while name in seen_names and mapping.get(name) != expr:
            name = f"{base}_{suffix}"
            suffix += 1
        seen_names.add(name)
        mapping[name] = expr
        return f"%({name})s"

    rewritten = FSTRING_INTERP_RE.sub(_sub, body)
    if bad:
        return None
    rewritten_literal = '"' + rewritten.replace('"', '\\"') + '"'
    kwargs = "{" + ", ".join(f'"{k}": {v}' for k, v in mapping.items()) + "}"
    return rewritten_literal, kwargs


def transform_text(text: str) -> tuple[str, int]:
    changes = 0

    def _replace(m: re.Match[str]) -> str:
        nonlocal changes
        value = m.group("value")
        if value.lower().startswith(("r'", 'r"')):
            return m.group(0)
        if value.lower().startswith(("f'", 'f"')):
            conv = convert_fstring(value)
            if conv is None:
                return m.group(0)
            literal, kwargs = conv
            if kwargs == "{}":
                new_val = f"_({literal})"
            else:
                new_val = f"_({literal}) % {kwargs}"
            changes += 1
            return f"{m.group('prefix')}{new_val}"
        changes += 1
        return f"{m.group('prefix')}_({value})"

    new_text = LITERAL_RE.sub(_replace, text)
    return new_text, changes


def ensure_import(text: str, module_path: str) -> str:
    if (
        "from api.i18n import" in text
        or "from ..i18n import" in text
        or "from ...i18n import" in text
        or "from ....i18n import" in text
    ):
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
        if stripped.startswith("#!") or stripped.startswith("# "):
            insert_at = i + 1
            continue
        if stripped.startswith("from __future__"):
            insert_at = i + 1
            continue
        if stripped.startswith(("import ", "from ")):
            insert_at = i + 1
            continue
        if stripped == "":
            continue
        break

    parts = module_path.replace("\\", "/").split("/")
    if parts[0] == "api":
        depth = len(parts) - 1
        if depth == 1:
            rel = ".i18n"
        elif depth == 2:
            rel = "..i18n"
        elif depth == 3:
            rel = "...i18n"
        else:
            rel = "....i18n"
    else:
        rel = "api.i18n"
    import_line = f"from {rel} import _\n"
    lines.insert(insert_at, import_line)
    return "".join(lines)


def main(paths: list[str]) -> int:
    total_changes = 0
    for p in paths:
        path = Path(p)
        if not path.is_file():
            continue
        rel = path.as_posix()
        if "api/" in rel:
            rel = rel[rel.index("api/") :]
        if rel in SKIP:
            print(f"SKIP  {rel}")
            continue
        text = path.read_text(encoding="utf-8")
        new_text, changes = transform_text(text)
        if changes == 0:
            continue
        if (
            "_(" in new_text
            and "from api.i18n import _" not in new_text
            and "i18n import _" not in new_text
        ):
            new_text = ensure_import(new_text, rel)
        path.write_text(new_text, encoding="utf-8")
        total_changes += changes
        print(f"EDIT  {rel}  ({changes} changes)")
    print(f"\nTotal changes: {total_changes}")
    return 0


if __name__ == "__main__":
    files = sys.argv[1:]
    if not files:
        print("Usage: python wrap_httpexception_i18n.py <file.py> [...]")
        raise SystemExit(2)
    raise SystemExit(main(files))
