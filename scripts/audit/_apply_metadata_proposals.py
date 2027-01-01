#!/usr/bin/env python3
"""Apply metadata-proposer suggestions in-place.

Targets one file at a time. For each route flagged in
`artifacts/contract_metadata_proposals.json` matching the target file,
inserts `status_code=` and `summary=` arguments into the decorator call
before the closing `)`, only when the suggestion is non-null and the
argument is not already present. Idempotent — re-runnable.

Usage:
    python scripts/audit/_apply_metadata_proposals.py <target_file_substring>

Examples:
    python scripts/audit/_apply_metadata_proposals.py admin/pwa.py
    python scripts/audit/_apply_metadata_proposals.py network/ui/network_map.py
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PROPOSALS = REPO_ROOT / "artifacts" / "contract_metadata_proposals.json"


def _norm(p: str) -> str:
    return p.replace("\\", "/")


def main(target: str) -> int:
    data = json.loads(PROPOSALS.read_text(encoding="utf-8"))
    proposals = [p for p in data["proposals"] if target in _norm(p["file"])]
    if not proposals:
        print(f"No proposals for target: {target}", file=sys.stderr)
        return 1

    file_path = Path(_norm(proposals[0]["file"]))
    if not file_path.is_absolute():
        file_path = REPO_ROOT / file_path
    if not file_path.exists():
        file_path = Path(_norm(proposals[0]["file"]))
        if not file_path.exists():
            print(f"File not found: {proposals[0]['file']}", file=sys.stderr)
            return 1

    print(f"Target file: {file_path}")
    print(f"Proposals to consider: {len(proposals)}")

    source = file_path.read_text(encoding="utf-8")
    lines = source.splitlines(keepends=True)

    proposals_sorted = sorted(proposals, key=lambda p: -p["line"])

    changed = 0
    for p in proposals_sorted:
        line_idx = p["line"] - 1
        status_v = p.get("suggested_status_code")
        summary_v = p.get("suggested_summary")
        if status_v is None and summary_v is None:
            continue

        close_idx = None
        for i in range(line_idx - 1, max(line_idx - 30, -1), -1):
            stripped = lines[i].strip()
            if stripped == ")" or stripped.endswith(")"):
                close_idx = i
                break
        if close_idx is None:
            continue

        open_idx = None
        paren_depth = 0
        for i in range(close_idx, -1, -1):
            paren_depth += lines[i].count(")") - lines[i].count("(")
            if paren_depth <= 0:
                open_idx = i
                break
        if open_idx is None:
            continue

        block_text = "".join(lines[open_idx : close_idx + 1])

        has_status = re.search(r"\bstatus_code\s*=", block_text) is not None
        has_summary = re.search(r"\bsummary\s*=", block_text) is not None

        insertions = []
        if status_v is not None and not has_status:
            insertions.append(f"    status_code={status_v},\n")
        if summary_v is not None and not has_summary:
            safe = summary_v.replace("\\", "\\\\").replace('"', '\\"')
            insertions.append(f'    summary="{safe}",\n')
        if not insertions:
            continue

        prev = lines[close_idx - 1].rstrip()
        if prev and not prev.endswith(",") and not prev.endswith("("):
            lines[close_idx - 1] = prev + ",\n"

        for ins in reversed(insertions):
            lines.insert(close_idx, ins)
        changed += 1
        print(f"  + line ~{p['line']} {p['function']}: added {len(insertions)} arg(s)")

    if changed:
        file_path.write_text("".join(lines), encoding="utf-8")
        print(f"\nApplied {changed} proposal(s) to {file_path}")
    else:
        print("\nNo changes applied (already-present or null suggestions).")
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(sys.argv[1]))
