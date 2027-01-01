#!/usr/bin/env python3
"""AST-driven metadata applier — replacement for v1 (which used a flawed
upward-walk heuristic and corrupted pwa.py).

For a given target file substring, walks the file's AST to locate every
route function decorator (`@<name>_router.(get|post|put|delete|patch)`),
maps to the suggestion in `artifacts/contract_metadata_proposals.json`,
and inserts `status_code=` and `summary=` arguments by re-emitting the
decorator's source slice with the new kwargs appended before the closing
`)`. Idempotent: skips arguments already present.

Usage:
    python scripts/audit/_apply_metadata_v2.py <substring>
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PROPOSALS = REPO_ROOT / "artifacts" / "contract_metadata_proposals.json"
ROUTER_RE = re.compile(r"^\w+_router$")


def _has_kwarg(call: ast.Call, name: str) -> bool:
    return any(kw.arg == name for kw in call.keywords)


def _decorator_call(deco: ast.expr) -> ast.Call | None:
    if not isinstance(deco, ast.Call):
        return None
    f = deco.func
    if not isinstance(f, ast.Attribute):
        return None
    if not isinstance(f.value, ast.Name):
        return None
    if not ROUTER_RE.match(f.value.id):
        return None
    if f.attr not in {"get", "post", "put", "delete", "patch"}:
        return None
    return deco


def main(substring: str) -> int:
    proposals_doc = json.loads(PROPOSALS.read_text(encoding="utf-8"))
    matches = [
        p
        for p in proposals_doc["proposals"]
        if substring in p["file"].replace("\\", "/")
    ]
    if not matches:
        print(f"No proposals for substring: {substring}", file=sys.stderr)
        return 1

    file_rel = matches[0]["file"].replace("\\", "/")
    file_path = REPO_ROOT / file_rel.split("api/", 1)[-1]
    file_path = REPO_ROOT / "router/api" / file_rel.split("api/", 1)[-1]
    if not file_path.exists():
        file_path = Path(matches[0]["file"])
        if not file_path.exists():
            print(f"File not found: {matches[0]['file']}", file=sys.stderr)
            return 1
    print(f"Target: {file_path}")
    print(f"Candidate proposals: {len(matches)}")

    source = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source)

    by_name = {p["function"]: p for p in matches}

    edits = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        prop = by_name.get(node.name)
        if not prop:
            continue
        status_v = prop.get("suggested_status_code")
        summary_v = prop.get("suggested_summary")
        if status_v is None and summary_v is None:
            continue
        for deco in node.decorator_list:
            call = _decorator_call(deco)
            if call is None:
                continue
            need_status = status_v is not None and not _has_kwarg(call, "status_code")
            need_summary = summary_v is not None and not _has_kwarg(call, "summary")
            if not (need_status or need_summary):
                continue
            edits.append(
                (
                    call.end_lineno,
                    call.end_col_offset,
                    status_v if need_status else None,
                    summary_v if need_summary else None,
                    node.name,
                )
            )
            break

    print(f"Edits to apply: {len(edits)}")

    if not edits:
        return 0

    lines = source.splitlines(keepends=False)
    edits.sort(key=lambda e: (-e[0], -e[1]))
    for end_line, end_col, status_v, summary_v, fn_name in edits:
        target_line_idx = end_line - 1
        line = lines[target_line_idx]
        close_col = end_col - 1
        if close_col >= len(line) or line[close_col] != ")":
            close_col = line.rfind(")")
            if close_col == -1:
                print(f"  WARN: cannot locate `)` for {fn_name} at L{end_line}")
                continue
        before = line[:close_col].rstrip()
        after = line[close_col:]

        if before and not before.endswith(",") and not before.endswith("("):
            before = before + ","

        indent = "    "
        for j in range(target_line_idx - 1, max(target_line_idx - 30, -1), -1):
            ln = lines[j]
            stripped = ln.lstrip()
            if (
                "=" in stripped
                and stripped.rstrip().endswith(",")
                and (ln.startswith("    ") or ln.startswith("\t"))
            ):
                indent = ln[: len(ln) - len(stripped)]
                break

        additions = []
        if status_v is not None:
            additions.append(f"{indent}status_code={status_v},")
        if summary_v is not None:
            safe = summary_v.replace("\\", "\\\\").replace('"', '\\"')
            additions.append(f'{indent}summary="{safe}",')

        if line.strip() == ")":
            for ins in reversed(additions):
                lines.insert(target_line_idx, ins)
        else:
            new_block = [before] + additions + [")" + after[1:]]
            lines[target_line_idx] = new_block[0]
            for offset, extra in enumerate(new_block[1:], 1):
                lines.insert(target_line_idx + offset, extra)
        print(
            f"  + {fn_name} L{end_line}: added status_code={status_v is not None} summary={summary_v is not None}"
        )

    file_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
