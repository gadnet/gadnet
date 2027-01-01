#!/usr/bin/env python3
"""Delete versioned SBOM / CVE artefacts of releases older than the last N.

Every ``GADNET_VERSION`` bump leaves a fresh ``sbom-*-<v>.json`` / ``cve-<v>.json``
set in ``artifacts/`` and nothing ever removed the old one: by 0.1.26 the
directory held seven releases (~70 MB, mostly ``sbom-alpine-*``), and readers
that glob every version scanned stale releases as if they were current.

Kept: the current version and the ``--keep - 1`` releases below it, ordered as
versions (0.1.10 > 0.1.9), never lexically. A version newer than the current one
is never touched. When the current version has no artefact yet the run is a
no-op, so a failed generation can never leave the directory empty.
Unversioned files (``sbom-scan-baseline.json``, ``cve-autoheal-state.json``,
``README.md``) do not match the name pattern and are never touched.

Called at the end of ``generate_sbom_all`` (build) and ``sbom_regen_local.sh``.
Stdlib only.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sbom_history import archive as archive_history

DEFAULT_KEEP = 2

_ARTIFACT_RE = re.compile(
    r"^(?:sbom|sbom-alpine|sbom-python|sbom-pwa|sbom-condensed|cve)"
    r"-(?P<num>\d+(?:\.\d+)*)(?P<suffix>[-+][0-9A-Za-z.\-+]*)?"
    r"\.json(?:\.slhdsa\.sig)?$"
)
_VERSION_RE = re.compile(r"^(?P<num>\d+(?:\.\d+)*)(?P<suffix>[-+][0-9A-Za-z.\-+]*)?$")


def version_key(version: str) -> tuple[tuple[int, ...], int, str]:
    match = _VERSION_RE.match(version.strip())
    if not match:
        raise ValueError(f"not a version: {version!r}")
    num = tuple(int(part) for part in match.group("num").split("."))
    suffix = match.group("suffix") or ""
    return num, 0 if suffix else 1, suffix


def project_version(root: Path) -> str:
    env = os.environ.get("GADNET_VERSION", "").strip()
    if env:
        return env
    try:
        text = (root / "config" / "system.conf").read_text(encoding="utf-8")
    except OSError:
        return ""
    match = re.search(
        r'^\s*export\s+GADNET_VERSION\s*=\s*"([^"]*)"', text, re.MULTILINE
    )
    return match.group(1).strip() if match else ""


def plan_prune(artifacts: Path, current: str, keep: int) -> list[Path]:
    if keep < 1:
        raise ValueError("keep must be at least 1")
    current_key = version_key(current)
    by_version: dict[str, list[Path]] = {}
    for path in artifacts.iterdir():
        match = _ARTIFACT_RE.match(path.name)
        if match and path.is_file():
            version = match.group("num") + (match.group("suffix") or "")
            by_version.setdefault(version, []).append(path)
    if not any(version_key(v) == current_key for v in by_version):
        return []
    older_or_current = sorted(
        (v for v in by_version if version_key(v) <= current_key),
        key=version_key,
        reverse=True,
    )
    doomed = older_or_current[keep:]
    return sorted(p for v in doomed for p in by_version[v])


def main(argv: list[str] | None = None) -> int:
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--artifacts-dir", type=Path, default=root / "artifacts")
    parser.add_argument("--current-version", default="")
    parser.add_argument(
        "--keep",
        type=int,
        default=int(os.environ.get("SBOM_KEEP_VERSIONS", DEFAULT_KEEP)),
        help=f"releases to keep, current included (env SBOM_KEEP_VERSIONS, default {DEFAULT_KEEP})",
    )
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    current = args.current_version.strip() or project_version(root)
    if not current:
        print("sbom_prune: GADNET_VERSION unresolved; nothing pruned", file=sys.stderr)
        return 0
    if not args.artifacts_dir.is_dir():
        print(
            f"sbom_prune: {args.artifacts_dir} does not exist; nothing pruned",
            file=sys.stderr,
        )
        return 0
    try:
        doomed = plan_prune(args.artifacts_dir, current, args.keep)
    except ValueError as exc:
        print(f"sbom_prune: {exc}; nothing pruned", file=sys.stderr)
        return 0
    if not doomed:
        print(f"sbom_prune: nothing to prune (current {current}, keep {args.keep})")
        return 0
    verb = "would delete" if args.dry_run else "deleted"
    if not args.dry_run:
        try:
            archive_history(args.artifacts_dir)
        except (OSError, ValueError) as exc:
            print(f"sbom_prune: history preservation failed: {exc}", file=sys.stderr)
            return 1
    for path in doomed:
        if not args.dry_run:
            path.unlink()
        print(f"sbom_prune: {verb} {path.name}")
    print(
        f"sbom_prune: {verb} {len(doomed)} file(s); kept the newest {args.keep} release(s) <= {current}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
