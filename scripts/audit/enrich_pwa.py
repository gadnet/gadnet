from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

CONFIG: dict[int, tuple[str, str]] = {
    115: ("response_class=JSONResponse", "PUBLIC_RESPONSES"),
    151: ("response_class=Response", "PUBLIC_RESPONSES"),
    172: ("response_class=HTMLResponse", "AUTH_RESPONSES"),
    190: ("response_class=HTMLResponse", "AUTH_RESPONSES"),
    209: ("response_class=HTMLResponse", "ADMIN_RESPONSES"),
    228: ("response_class=HTMLResponse", "ADMIN_RESPONSES"),
    246: ("response_class=HTMLResponse", "ADMIN_RESPONSES"),
    265: ("response_class=HTMLResponse", "ADMIN_RESPONSES"),
    283: ("response_class=HTMLResponse", "ADMIN_RESPONSES"),
    302: ("response_class=HTMLResponse", "AUTH_RESPONSES"),
    320: ("response_class=HTMLResponse", "AUTH_RESPONSES"),
    338: ("response_class=HTMLResponse", "ADMIN_RESPONSES"),
    357: ("response_class=HTMLResponse", "ADMIN_RESPONSES"),
    375: ("response_class=HTMLResponse", "PUBLIC_RESPONSES"),
    461: ("response_model=dict", "PUBLIC_RESPONSES"),
    511: (
        "response_class=JSONResponse",
        "PUBLIC_RESPONSES",
    ),
    582: ("response_model=dict", "AUTH_RESPONSES"),
    750: ("response_model=dict", "AUTH_RESPONSES"),
    996: ("response_model=dict", "ADMIN_RESPONSES"),
    1012: ("response_model=dict", "PUBLIC_RESPONSES"),
    1117: ("response_model=dict", "ADMIN_RESPONSES"),
    1143: ("response_model=dict", "ADMIN_RESPONSES"),
    1179: ("response_model=dict", "PUBLIC_RESPONSES"),
    1289: ("response_model=dict", "AUTH_RESPONSES"),
    1302: ("response_model=dict", "AUTH_RESPONSES"),
    1335: ("response_model=dict", "AUTH_RESPONSES"),
    1371: ("response_model=dict", "AUTH_RESPONSES"),
    1391: ("response_model=dict", "AUTH_RESPONSES"),
    1429: ("response_model=dict", "AUTH_RESPONSES"),
    1522: ("response_model=dict", "AUTH_RESPONSES"),
    1644: ("response_model=dict", "ADMIN_RESPONSES"),
}

_DEC_RE = re.compile(
    r"^@(?P<router>\w+_router)\.(?P<method>get|post|put|delete|patch)\("
    r'(?P<quote>["\'])(?P<path>[^"\']+)(?P=quote)\)\s*$'
)


def _has_param(path: str) -> bool:
    return bool(re.search(r"\{[^}]+\}", path))


def _build(
    router: str,
    method: str,
    path: str,
    response_kwarg: str,
    responses_group: str,
) -> str:
    resp = responses_group
    if _has_param(path):
        resp += (
            ' | {404: {"model": ErrorEnvelope, "description": "Resource not found."}}'
        )
    return (
        f"@{router}.{method}(\n"
        f'    "{path}",\n'
        f"    {response_kwarg},\n"
        f"    responses={resp},\n"
        f")"
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("file", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    lines = args.file.read_text(encoding="utf-8").split("\n")
    out: list[str] = []
    expected = dict(CONFIG)
    matched = 0
    for idx, line in enumerate(lines):
        line_num = idx + 1
        match = _DEC_RE.match(line)
        if match and line_num in expected:
            cfg = expected.pop(line_num)
            response_kwarg, responses_group = cfg
            replaced = _build(
                router=match.group("router"),
                method=match.group("method"),
                path=match.group("path"),
                response_kwarg=response_kwarg,
                responses_group=responses_group,
            )
            out.append(replaced)
            matched += 1
        else:
            out.append(line)

    if expected:
        print("WARN: config lines not matched in file:", sorted(expected.keys()))

    if args.apply:
        args.file.write_text("\n".join(out), encoding="utf-8")
        print(f"Applied {matched}/{len(CONFIG)} decorators")
    else:
        print(f"Would apply {matched}/{len(CONFIG)} decorators")
    return 0


if __name__ == "__main__":
    sys.exit(main())
