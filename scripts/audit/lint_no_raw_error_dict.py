from __future__ import annotations

import ast
import sys
from pathlib import Path

ADMIN_ROOT = Path("router/api/admin")


def _is_raw_error_dict(node: ast.AST) -> bool:
    if not isinstance(node, ast.Dict):
        return False
    keys = {
        k.value
        for k in node.keys
        if isinstance(k, ast.Constant) and isinstance(k.value, str)
    }
    if "success" in keys:
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and k.value == "success":
                if isinstance(v, ast.Constant) and v.value is False:
                    return True
        return False
    if "error" in keys:
        return True
    return False


def _is_route_handler(fn: ast.AsyncFunctionDef | ast.FunctionDef) -> bool:
    for dec in fn.decorator_list:
        if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
            if dec.func.attr in ("get", "post", "put", "delete", "patch"):
                return True
    return False


def lint_file(path: Path) -> list[str]:
    src = path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return [f"{path}: SyntaxError: {e}"]

    violations: list[str] = []
    for fn in ast.walk(tree):
        if not isinstance(fn, ast.AsyncFunctionDef | ast.FunctionDef):
            continue
        if not _is_route_handler(fn):
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Return) and node.value is not None:
                if _is_raw_error_dict(node.value):
                    violations.append(
                        f"{path}:{node.lineno}: raw error dict in route '{fn.name}'"
                        " — convert to `raise HTTPValidationError(...)` or"
                        " `error_response(...)`."
                    )
    return violations


def main() -> int:
    if not ADMIN_ROOT.exists():
        print(f"ERR: {ADMIN_ROOT} not found", file=sys.stderr)
        return 1

    all_violations: list[str] = []
    files_scanned = 0
    for py in sorted(ADMIN_ROOT.rglob("*.py")):
        if py.name == "__init__.py":
            continue
        files_scanned += 1
        all_violations.extend(lint_file(py))

    if not all_violations:
        print(f"OK — no raw error dict returns in {files_scanned} admin file(s).")
        return 0

    print(f"FAIL — {len(all_violations)} raw error dict return(s):")
    for v in all_violations[:50]:
        print(f"  - {v}")
    if len(all_violations) > 50:
        print(f"  ... and {len(all_violations) - 50} more")
    return 1


if __name__ == "__main__":
    sys.exit(main())
