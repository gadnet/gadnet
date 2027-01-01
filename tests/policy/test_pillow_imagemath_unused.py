import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SHIPPED = ("router", "scripts", "services", "image")


def _imports_imagemath(tree: ast.AST) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("PIL"):
            if node.module == "PIL.ImageMath" or any(
                a.name == "ImageMath" for a in node.names
            ):
                return True
        if isinstance(node, ast.Import) and any(
            a.name == "PIL.ImageMath" for a in node.names
        ):
            return True
        if isinstance(node, ast.Attribute) and node.attr == "ImageMath":
            return True
    return False


def test_no_shipped_code_uses_pillow_imagemath():
    offenders = []
    for top in SHIPPED:
        for path in (ROOT / top).rglob("*.py"):
            if "snapshots" in path.parts or ".venv" in str(path):
                continue
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"))
            except (SyntaxError, UnicodeDecodeError):
                continue
            if _imports_imagemath(tree):
                offenders.append(str(path.relative_to(ROOT)))
    assert (
        offenders == []
    ), "ImageMath is used; the Pillow waiver CVE-2026-137940 no longer holds"
