from __future__ import annotations

import re
from pathlib import Path

import pytest
from starlette.routing import Mount, compile_path

JS_ROOT = Path(__file__).resolve().parents[2] / "router/api" / "static" / "js"

_CONST_RE = re.compile(
    r"""(?:const|let|var|this\.)\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*['"`](/[^'"`$]*)['"`]"""
)
_LITERAL_RE = re.compile(r"""['"`](/admin/api/[^'"`\s]*)['"`]""")
_TEMPLATE_RE = re.compile(
    r"""\$\{(?:this\.)?([A-Za-z_]*API_BASE[A-Za-z_]*|apiBase)\}([^'"`\s?#]*)"""
)
_PLACEHOLDER_RE = re.compile(r"\$\{(?:this\.)?([A-Za-z_][A-Za-z0-9_.]*)?[^}]*\}")

NOT_ROUTES: set[str] = {
    "/admin/api/certificates/local",
}


def _normalise(path: str, consts: dict[str, str]) -> str | None:
    if path.count("${") != path.count("}"):
        return None

    def _fill(match: re.Match) -> str:
        name = match.group(1)
        if name in consts:
            return consts[name]
        start, end = match.span()
        whole_segment = path[start - 1 : start] == "/" and path[end : end + 1] in (
            "/",
            "",
            "?",
            "#",
        )
        return "x" if whole_segment else ""

    path = _PLACEHOLDER_RE.sub(_fill, path)
    path = path.split("?", 1)[0].split("#", 1)[0]
    return path.rstrip("/") or "/"


def _called_paths() -> dict[str, set[str]]:
    called: dict[str, set[str]] = {}
    for script in sorted(JS_ROOT.rglob("*.js")):
        if script.name.endswith(".min.js") or script.name == "mock-data-service.js":
            continue
        source = script.read_text(encoding="utf-8", errors="ignore")
        consts = {m.group(1): m.group(2) for m in _CONST_RE.finditer(source)}
        calls_source = _CONST_RE.sub("", source)
        found = {m.group(1) for m in _LITERAL_RE.finditer(calls_source)}
        for match in _TEMPLATE_RE.finditer(calls_source):
            base = consts.get(match.group(1))
            if base:
                found.add(base + match.group(2))
        for raw in found:
            path = _normalise(raw, consts)
            if path and path.startswith("/admin/api/") and path not in NOT_ROUTES:
                called.setdefault(path, set()).add(
                    script.relative_to(JS_ROOT).as_posix()
                )
    return called


def test_every_spelled_out_admin_api_path_has_a_route() -> None:
    from api.app_factory import create_app
    from api.core.route_inventory import iter_routes

    patterns = [
        compile_path(entry.path)[0]
        for entry in iter_routes(create_app())
        if not isinstance(entry.route, Mount) and entry.path
    ]
    if not any(rx.match("/admin/api/devices") for rx in patterns):
        pytest.skip("admin routers did not load in this environment")

    called = _called_paths()
    assert len(called) > 50, "the scan found almost nothing - the patterns broke"
    missing = {
        path: sorted(files)
        for path, files in called.items()
        if not any(rx.match(path) for rx in patterns)
    }
    assert not missing, f"page scripts call paths with no route: {missing}"
