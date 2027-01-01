#!/usr/bin/env python3

from __future__ import annotations

import json
import re
import sys
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

JS_GLOB = "router/api/static/js/**/*.js"
_PATTERN = re.compile(
    r"""(?P<lhs>[\w.\[\]"' ]+?)\.(?P<prop>innerHTML|outerHTML)\s*(?P<op>\+?=)\s*(?P<rhs>.+?)(?:;|$)""",
    re.MULTILINE,
)
_SAFE_RHS = re.compile(
    r"""^\s*(?:
        HTMLSecurity\.escapeHtml\s*\(  # explicit escape
        |""\s*$|''\s*$|``\s*$            # empty-string literal
        |"\s*"\s*$|'\s*'\s*$              # quoted empty
    )""",
    re.VERBOSE,
)

EXEMPT_DIRS = ("router/api/static/js/vendor/",)
EXEMPT_FILES = ("router/api/static/js/mock-data-service.js",)


def is_exempt(rel: str) -> bool:
    norm = rel.replace("\\", "/")
    return any(norm.startswith(p) for p in EXEMPT_DIRS) or norm in EXEMPT_FILES


def classify(prop: str, op: str, rhs: str) -> str:
    if prop == "outerHTML":
        return "unsafe"
    if op == "+=":
        return "unsafe"
    return "safe" if _SAFE_RHS.match(rhs) else "unsafe"


def scan(root: Path) -> tuple[list[dict], dict[str, dict[str, int]]]:
    rows: list[dict] = []
    totals: dict[str, dict[str, int]] = defaultdict(lambda: {"safe": 0, "unsafe": 0})
    for js in root.glob(JS_GLOB):
        rel = js.relative_to(root).as_posix()
        if is_exempt(rel):
            continue
        try:
            text = js.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for match in _PATTERN.finditer(text):
            rhs = match.group("rhs").strip()
            verdict = classify(match.group("prop"), match.group("op"), rhs)
            line_no = text.count("\n", 0, match.start()) + 1
            rows.append(
                {
                    "file": rel,
                    "line": line_no,
                    "lhs": match.group("lhs").strip(),
                    "prop": match.group("prop"),
                    "op": match.group("op"),
                    "rhs": rhs[:200],
                    "verdict": verdict,
                }
            )
            totals[rel][verdict] += 1
    return rows, dict(totals)


def write_report(
    rows: list[dict], totals: dict[str, dict[str, int]], out_dir: Path
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "innerHTML_report.json"
    md_path = out_dir / "innerHTML_summary.md"

    json_payload = {
        "generated_at": datetime.now(UTC).isoformat(),
        "anchor": "SEC-HIGH-02",
        "schema": "innerHTML-report/v1",
        "sites": rows,
        "per_file": totals,
        "totals": {
            "safe": sum(t["safe"] for t in totals.values()),
            "unsafe": sum(t["unsafe"] for t in totals.values()),
            "files": len(totals),
        },
    }
    json_path.write_text(
        json.dumps(json_payload, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    sorted_files = sorted(
        totals.items(), key=lambda kv: (-kv[1]["unsafe"], -kv[1]["safe"], kv[0])
    )
    md = ["# innerHTML inventory (SEC-HIGH-02)"]
    md.append("")
    md.append(f"Generated: {json_payload['generated_at']}")
    md.append(
        f"Totals: safe={json_payload['totals']['safe']} "
        f"unsafe={json_payload['totals']['unsafe']} "
        f"files={json_payload['totals']['files']}"
    )
    md.append("")
    md.append("| File | unsafe | safe |")
    md.append("|---|---:|---:|")
    for rel, t in sorted_files:
        if t["safe"] + t["unsafe"] == 0:
            continue
        md.append(f"| `{rel}` | {t['unsafe']} | {t['safe']} |")
    md.append("")
    md.append(
        "Verdict: every `unsafe` row must be migrated to a "
        "`HTMLSecurity.escapeHtml(...)` wrapper or rewritten via "
        "`appendChild()` with text nodes before SEC-HIGH-02 can be marked "
        "FIXED. The ESLint config at repo-root `eslint.config.js` gates "
        "new regressions; this script tracks the historical backlog."
    )
    md_path.write_text("\n".join(md) + "\n", encoding="utf-8")


def main() -> int:
    repo = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path.cwd()
    if not (repo / "router/api/static/js").is_dir():
        print(f"error: {repo}/router/api/static/js not found", file=sys.stderr)
        return 2
    rows, totals = scan(repo)
    out_dir = repo / "artifacts"
    write_report(rows, totals, out_dir)
    safe_total = sum(t["safe"] for t in totals.values())
    unsafe_total = sum(t["unsafe"] for t in totals.values())
    print(
        f"innerHTML inventory: safe={safe_total} unsafe={unsafe_total} "
        f"files={len(totals)} -> artifacts/innerHTML_report.json"
    )
    return 0 if unsafe_total == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
