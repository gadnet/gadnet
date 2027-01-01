from __future__ import annotations

import ast
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


@dataclass
class Proposal:
    file: str
    line: int
    function: str
    method: str
    path: str
    has_tags: bool
    has_status_code: bool
    has_summary: bool
    suggested_tag: str | None
    suggested_status_code: int | None
    suggested_summary: str | None


def _infer_tag(router_prefix: str | None, file_path: Path) -> str:
    if router_prefix:
        parts = [p for p in router_prefix.strip("/").split("/") if p]
        if parts:
            return " ".join(
                p.replace("-", " ").replace("_", " ").title() for p in parts[-2:]
            )
    return file_path.stem.replace("-", " ").replace("_", " ").title()


def _infer_status_code(method: str) -> int:
    if method == "post":
        return 200
    if method == "delete":
        return 204
    return 200


def _infer_summary(func: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    docstring = ast.get_docstring(func)
    if docstring:
        first_line = docstring.strip().splitlines()[0].strip().rstrip(".")
        if first_line:
            return first_line
    name = func.name.replace("_", " ").strip()
    return name[:1].upper() + name[1:] if name else None


def _router_prefix(tree: ast.Module) -> str | None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id == "APIRouter":
                for kw in node.keywords:
                    if kw.arg == "prefix" and isinstance(kw.value, ast.Constant):
                        if isinstance(kw.value.value, str):
                            return kw.value.value
    return None


def _decorator_method_path(call: ast.Call) -> tuple[str, str] | None:
    func = call.func
    if not isinstance(func, ast.Attribute):
        return None
    method = func.attr.lower()
    if method not in HTTP_METHODS:
        return None
    if not call.args or not isinstance(call.args[0], ast.Constant):
        return None
    path = call.args[0].value
    if not isinstance(path, str):
        return None
    return method, path


def _decorator_kwargs(call: ast.Call) -> dict[str, ast.expr]:
    return {kw.arg: kw.value for kw in call.keywords if kw.arg}


def scan_file(file_path: Path) -> list[Proposal]:
    src = file_path.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(file_path))
    router_prefix = _router_prefix(tree)
    proposals: list[Proposal] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for deco in node.decorator_list:
            if not isinstance(deco, ast.Call):
                continue
            method_path = _decorator_method_path(deco)
            if not method_path:
                continue
            method, path = method_path
            kwargs = _decorator_kwargs(deco)
            has_tags = "tags" in kwargs
            has_status_code = "status_code" in kwargs
            has_summary = "summary" in kwargs
            if has_tags and has_status_code and has_summary:
                continue
            proposals.append(
                Proposal(
                    file=str(file_path),
                    line=deco.lineno,
                    function=node.name,
                    method=method,
                    path=path,
                    has_tags=has_tags,
                    has_status_code=has_status_code,
                    has_summary=has_summary,
                    suggested_tag=(
                        None if has_tags else _infer_tag(router_prefix, file_path)
                    ),
                    suggested_status_code=(
                        None if has_status_code else _infer_status_code(method)
                    ),
                    suggested_summary=None if has_summary else _infer_summary(node),
                )
            )
    return proposals


def main(argv: list[str]) -> int:
    default_targets = [
        Path("router/api/admin/routes/dns_filter.py"),
        Path("router/api/admin/pwa.py"),
    ]
    targets = [Path(p) for p in argv[1:]] if argv[1:] else default_targets
    out_path = Path("artifacts/contract_metadata_proposals.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    all_proposals: list[dict] = []
    for target in targets:
        if not target.exists():
            print(f"[skip] {target} does not exist", file=sys.stderr)
            continue
        proposals = scan_file(target)
        all_proposals.extend(asdict(p) for p in proposals)
        print(f"[scan] {target}: {len(proposals)} proposals")

    out_path.write_text(
        json.dumps(
            {
                "schemaVersion": 1,
                "generatedBy": "scripts/audit/contract_metadata_proposer.py",
                "totalProposals": len(all_proposals),
                "proposals": all_proposals,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    print(f"[ok]  wrote {len(all_proposals)} proposals to {out_path}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main(sys.argv))
