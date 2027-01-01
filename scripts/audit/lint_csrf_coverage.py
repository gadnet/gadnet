from __future__ import annotations

import ast
import sys
from pathlib import Path

ADMIN_ROOT = Path("router/api/admin")
STATE_CHANGING = {"post", "put", "delete", "patch"}


def _decorator_calls_router(call: ast.Call) -> tuple[str, str] | None:
    if not isinstance(call.func, ast.Attribute):
        return None
    verb = call.func.attr.lower()
    if verb not in STATE_CHANGING:
        return None
    target = call.func.value
    if not isinstance(target, ast.Name):
        return None
    return target.id, verb


_CSRF_DEP_NAMES = {"verify_csrf_token", "verify_csrf_token_state_changing"}


def _has_csrf_dep(args: ast.arguments) -> bool:
    for default in (*args.defaults, *args.kw_defaults):
        if default is None:
            continue
        if isinstance(default, ast.Call):
            f = default.func
            if isinstance(f, ast.Name) and f.id == "Depends":
                if default.args and isinstance(default.args[0], ast.Name):
                    if default.args[0].id in _CSRF_DEP_NAMES:
                        return True
                if default.args and isinstance(default.args[0], ast.Attribute):
                    if default.args[0].attr in _CSRF_DEP_NAMES:
                        return True
    return False


def _router_level_csrf(router_call: ast.Call) -> bool:
    for kw in router_call.keywords:
        if kw.arg != "dependencies":
            continue
        if isinstance(kw.value, ast.List):
            for elt in kw.value.elts:
                if isinstance(elt, ast.Call) and isinstance(elt.func, ast.Name):
                    if elt.func.id == "Depends" and elt.args:
                        target = elt.args[0]
                        if (
                            isinstance(target, ast.Name)
                            and target.id in _CSRF_DEP_NAMES
                        ):
                            return True
                        if (
                            isinstance(target, ast.Attribute)
                            and target.attr in _CSRF_DEP_NAMES
                        ):
                            return True
    return False


def _routers_with_csrf(tree: ast.AST) -> set[str]:
    matched: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if not isinstance(target, ast.Name):
                    continue
                value = node.value
                if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
                    if value.func.id == "APIRouter" and _router_level_csrf(value):
                        matched.add(target.id)
    return matched


def _has_exempt_comment(src: str, decorator_line: int) -> bool:
    lines = src.splitlines()
    idx = decorator_line - 2
    while idx >= 0:
        line = lines[idx].strip()
        if line == "":
            idx -= 1
            continue
        if line.startswith("#"):
            if "CSRF-EXEMPT" in line:
                return True
            idx -= 1
            continue
        break
    return False


def lint_file(path: Path) -> list[str]:
    src = path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return [f"{path}: SyntaxError: {e}"]

    csrf_protected_routers = _routers_with_csrf(tree)

    violations: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.AsyncFunctionDef | ast.FunctionDef):
            continue
        for dec in node.decorator_list:
            if not isinstance(dec, ast.Call):
                continue
            tup = _decorator_calls_router(dec)
            if tup is None:
                continue
            router_name, verb = tup
            if router_name in csrf_protected_routers:
                continue
            if _has_csrf_dep(node.args):
                continue
            if _has_exempt_comment(src, dec.lineno):
                continue
            violations.append(
                f"{path}:{node.lineno}: {verb.upper()} {node.name}"
                f" (router '{router_name}') has no Depends(verify_csrf_token)"
                " and no CSRF-EXEMPT comment."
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
        print(
            f"OK — every state-changing route in {files_scanned} admin file(s)"
            " has a CSRF dep, router-level CSRF, or CSRF-EXEMPT comment."
        )
        return 0

    print(
        f"FAIL — {len(all_violations)} CSRF coverage gap(s) across {files_scanned} files:"
    )
    for v in all_violations[:50]:
        print(f"  - {v}")
    if len(all_violations) > 50:
        print(f"  ... and {len(all_violations) - 50} more")
    return 1


if __name__ == "__main__":
    sys.exit(main())
