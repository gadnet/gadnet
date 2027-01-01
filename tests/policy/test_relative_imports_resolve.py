from __future__ import annotations

import ast
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
API = REPO / "router/api"

KNOWN_MISSING_MODULES: dict[str, str] = {}


def _resolved_target(module_file: Path, node: ast.ImportFrom, root: Path) -> str:
    package = module_file.parent.relative_to(root).as_posix().replace("/", ".")
    parts = package.split(".")
    base = parts[: len(parts) - (node.level - 1)] if node.level > 1 else parts
    tail = node.module.split(".") if node.module else []
    return ".".join(base + tail)


def _is_module(dotted: str, root: Path) -> bool:
    path = root / Path(*dotted.split("."))
    return (path / "__init__.py").exists() or path.with_suffix(".py").exists()


def _collect_unresolved(
    root: Path = REPO, package: Path | None = None, waived: set[str] | None = None
) -> list[str]:
    waived = KNOWN_MISSING_MODULES.keys() if waived is None else waived
    package = package or API
    broken: list[str] = []
    for path in sorted(package.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom) or not node.level:
                continue
            target = _resolved_target(path, node, root)
            if target in waived or _is_module(target, root):
                continue
            broken.append(
                f"{path.relative_to(root).as_posix()}:{node.lineno}: "
                f"{'.' * node.level}{node.module or ''} -> {target}"
            )
    return broken


def test_no_relative_import_points_at_a_missing_module():
    broken = _collect_unresolved()
    assert not broken, (
        "Relative imports that cannot resolve (check the dot count against the "
        "module's own package):\n  " + "\n  ".join(broken)
    )


def test_every_waiver_is_still_needed():
    still_missing = [
        dotted for dotted in KNOWN_MISSING_MODULES if not _is_module(dotted, REPO)
    ]
    resolved_now = set(KNOWN_MISSING_MODULES) - set(still_missing)
    assert not resolved_now, (
        "These modules now exist — drop them from KNOWN_MISSING_MODULES so the "
        f"import is checked again: {sorted(resolved_now)}"
    )


def test_the_checker_catches_a_wrong_dot_count(tmp_path):
    pkg = tmp_path / "api" / "sub"
    pkg.mkdir(parents=True)
    (tmp_path / "api" / "__init__.py").write_text("")
    (pkg / "__init__.py").write_text("")
    (tmp_path / "api" / "real.py").write_text("VALUE = 1\n")
    (pkg / "caller.py").write_text("from .real import VALUE\n")
    (pkg / "good.py").write_text("from ..real import VALUE\n")

    broken = _collect_unresolved(root=tmp_path, package=tmp_path / "api", waived=set())

    assert any("caller.py" in entry and "api.sub.real" in entry for entry in broken)
    assert not any("good.py" in entry for entry in broken)


def test_waived_targets_are_skipped(tmp_path):
    pkg = tmp_path / "api"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "caller.py").write_text("from .nowhere import thing\n")

    assert _collect_unresolved(root=tmp_path, package=pkg, waived=set())
    assert not _collect_unresolved(root=tmp_path, package=pkg, waived={"api.nowhere"})
