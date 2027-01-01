#!/usr/bin/env python3

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCAN = REPO_ROOT / "artifacts" / "_route_scan_sweep_g_phase3.json"
PUBLIC_PATTERNS = [
    "captive_portal",
    "/docs.py",
    "/scep.py",
    "/i18n_routes.py",
    "/static_routes.py",
    "/app_factory.py",
    "/webpush.py",
]
ROUTER_RE = re.compile(r"^@\w+_router\.(get|post|put|delete|patch)\(")
ALT_ROUTER_RE = re.compile(r"^@\w+\.(get|post|put|delete|patch)\(")
JUSTIFICATION = {
    "ca_downloads.py": "Root CA distribution — first-boot clients have no session.",
    "_vendor_probes.py": "RFC 8908 / vendor captive-portal probe; OS expects unauth.",
    "portal.py": "Captive portal entry path; pre-admission devices have no session.",
    "pki_distribution.py": "Public PKI artifact distribution.",
    "docs.py": "Public OpenAPI docs.",
    "static_routes.py": "Static asset (favicon, root).",
    "i18n_routes.py": "Public language selection.",
    "scep.py": "SCEP enrolment endpoint — public by RFC 8894 §2.",
    "app_factory.py": "Service worker + Prometheus /metrics; public by design.",
    "webpush.py": "Web Push subscribe / VAPID; session-equivalent in body.",
}


def main() -> int:
    data = json.loads(SCAN.read_text(encoding="utf-8"))
    sites = [
        f
        for f in data["findings"]
        if "missing_user_session_dep" in f.get("gaps", [])
        and any(p in f["file"].replace("\\", "/") for p in PUBLIC_PATTERNS)
    ]
    by_file: dict[str, list[dict]] = {}
    for s in sites:
        by_file.setdefault(s["file"], []).append(s)

    print(f"Files to touch: {len(by_file)}, total routes: {len(sites)}")

    for file_path_str, file_sites in by_file.items():
        file_path = Path(file_path_str.replace("/", "\\"))
        if not file_path.exists():
            file_path = Path(file_path_str)
            if not file_path.exists():
                print(f"SKIP not found: {file_path_str}", file=sys.stderr)
                continue

        source = file_path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(source)
        except SyntaxError as e:
            print(f"SKIP parse error in {file_path}: {e}")
            continue

        deco_lines: dict[str, int] = {}
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for deco in node.decorator_list:
                if isinstance(deco, ast.Call):
                    deco_lines[node.name] = deco.lineno
                    break
                if isinstance(deco, ast.Attribute):
                    deco_lines[node.name] = deco.lineno
                    break

        lines = source.splitlines(keepends=False)
        targets = [
            (s["function"], deco_lines.get(s["function"]))
            for s in file_sites
            if s["function"] in deco_lines
        ]
        targets = [t for t in targets if t[1] is not None]
        targets.sort(key=lambda x: -x[1])

        applied = 0
        skipped = 0
        for fn_name, deco_line in targets:
            deco_idx = deco_line - 1
            anchor = deco_idx
            for j in range(deco_idx, max(deco_idx - 5, -1), -1):
                if lines[j].lstrip().startswith("@"):
                    anchor = j
                    break

            already = False
            for j in range(max(anchor - 6, 0), anchor):
                if "contract-audit:public" in lines[j]:
                    already = True
                    break
            if already:
                skipped += 1
                continue

            fname = file_path.name
            note = JUSTIFICATION.get(fname, "public-by-design")
            lines.insert(anchor, f"# contract-audit:public — {note}")
            applied += 1

        if applied:
            file_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"  {file_path.name}: +{applied} markers ({skipped} skipped)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
