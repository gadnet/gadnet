from __future__ import annotations

import ast
import pathlib

import pytest

E2EE_PATHS: tuple[pathlib.Path, ...] = (
    pathlib.Path("router/api/messaging"),
    pathlib.Path("router/api/comms"),
    pathlib.Path("router/api/secure_messaging"),
)

FORBIDDEN_MODULES: frozenset[str] = frozenset(
    {
        "api.certificates.acme_client",
        "api.certificates.internal_ca",
    }
)


def _walk_imports(py_file: pathlib.Path) -> list[tuple[int, str]]:
    source = py_file.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(py_file))
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            found.append((node.lineno, node.module))
        elif isinstance(node, ast.Import):
            for alias in node.names:
                found.append((node.lineno, alias.name))
    return found


def test_no_acme_or_internal_ca_imported_in_e2ee_modules() -> None:
    violations: list[str] = []
    for root in E2EE_PATHS:
        if not root.exists():
            continue
        for py_file in root.rglob("*.py"):
            for line_no, module in _walk_imports(py_file):
                if module in FORBIDDEN_MODULES:
                    violations.append(f"{py_file}:{line_no} imports forbidden {module}")
    if violations:
        pytest.fail(
            "COMM-BOUND-01 violation — E2EE modules MUST NOT import "
            "transport-tier cert code:\n  - " + "\n  - ".join(violations)
        )
