#!/usr/bin/env python3
"""Sign one GADNET release into the update server's published tree.

Runs inside ``alpine:3.24`` (OpenSSL 3.5 for SLH-DSA), started by
``release/publishing/release-publish.sh`` with the update-server repository mounted at
the working directory and the signing key mounted read-only. It turns the
release notes JSON into a ``tools/publish_release.py`` argument LIST, so no
summary text ever passes through a shell - the Polish summary keeps its
diacritics and a quote in it cannot break the command.

Standard library only: the container has python3 and openssl, nothing else.

Release notes (``release/notes/<version>.json`` in the router repository)::

    {
      "kind": "security" | "feature",
      "summary": "One sentence, English, public.",
      "summary_pl": "Jedno zdanie po polsku.",
      "fix": ["unbound 1.25.2"],          # public: no CVE ids
      "min_from": "0.1.2",
      "reboot_required": true
    }
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
ALLOWED_KEYS = {"kind", "summary", "summary_pl", "fix", "min_from", "reboot_required"}


def load_notes(path: Path) -> dict:
    try:
        notes = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        sys.exit(f"release notes {path}: {exc}")
    if not isinstance(notes, dict):
        sys.exit(f"release notes {path}: top level must be an object")
    unknown = set(notes) - ALLOWED_KEYS
    if unknown:
        sys.exit(f"release notes {path}: unknown key(s) {sorted(unknown)}")
    if notes.get("kind") not in ("security", "feature"):
        sys.exit(f"release notes {path}: kind must be 'security' or 'feature'")
    for key in ("summary", "summary_pl"):
        value = notes.get(key)
        if not isinstance(value, str) or not value.strip():
            sys.exit(f"release notes {path}: {key} must be a non-empty string")
    fixes = notes.get("fix", [])
    if not isinstance(fixes, list) or not all(isinstance(f, str) for f in fixes):
        sys.exit(f"release notes {path}: fix must be a list of strings")
    leaked = [f for f in fixes if CVE_ID_RE.search(f)]
    if leaked:
        sys.exit(f"release notes {path}: fix entries must not name CVE ids: {leaked}")
    min_from = notes.get("min_from")
    if min_from is not None and not (
        isinstance(min_from, str) and VERSION_RE.match(min_from)
    ):
        sys.exit(f"release notes {path}: min_from must be a version string")
    if not isinstance(notes.get("reboot_required", False), bool):
        sys.exit(f"release notes {path}: reboot_required must be true or false")
    return notes


def build_argv(args: argparse.Namespace, notes: dict) -> list[str]:
    art = PurePosixPath(args.artifacts)
    v = args.version
    argv = [
        sys.executable,
        "tools/publish_release.py",
        "--releases-dir",
        args.releases_dir,
        "--channel",
        args.channel,
        "--version",
        v,
        "--kind",
        notes["kind"],
        "--bundle",
        args.bundle,
        "--cve-report",
        str(art / f"cve-{v}.json"),
        "--sbom",
        str(art / f"sbom-condensed-{v}.json"),
        "--sbom-full",
        str(art / f"sbom-python-{v}.json"),
        "--sbom-full",
        str(art / f"sbom-pwa-{v}.json"),
        "--summary",
        notes["summary"],
        "--summary-pl",
        notes["summary_pl"],
        "--requirements-sha256",
        args.requirements_sha256,
    ]
    if args.public_key:
        argv += ["--public-key", args.public_key]
    image = getattr(args, "image", "")
    bmap = getattr(args, "bmap", "")
    tools_dir = getattr(args, "tools_dir", "")
    if image:
        argv += ["--image", image]
        if bmap:
            argv += ["--bmap", bmap]
    system_info = getattr(args, "system_info", "")
    if system_info:
        argv += ["--system-info", system_info]
    if tools_dir:
        argv += ["--tools-dir", tools_dir]
    for fix in notes.get("fix", []):
        argv += ["--fix", fix]
    if notes.get("min_from"):
        argv += ["--min-from", notes["min_from"]]
    if notes.get("reboot_required"):
        argv.append("--reboot-required")
    return argv


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--notes", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--channel", required=True)
    p.add_argument("--bundle", required=True)
    p.add_argument("--artifacts", required=True)
    p.add_argument("--requirements-sha256", required=True)
    p.add_argument("--releases-dir", default="releases")
    p.add_argument("--public-key", default="")
    p.add_argument("--image", default="", help="full SD-card image (.img.gz)")
    p.add_argument("--bmap", default="", help="the image's block map")
    p.add_argument(
        "--system-info",
        default="",
        help="gadnet-system-<version>.json, with the payload beside it",
    )
    p.add_argument("--tools-dir", default="", help="GADNET Card Updater executables")
    p.add_argument(
        "--check-only",
        action="store_true",
        help="validate the notes and inputs, print the command, sign nothing",
    )
    args = p.parse_args()

    if not VERSION_RE.match(args.version):
        sys.exit(f"bad version {args.version!r}")
    if not re.fullmatch(r"[0-9a-f]{64}", args.requirements_sha256):
        sys.exit("requirements sha256 is not a hex digest")
    notes = load_notes(Path(args.notes))
    argv = build_argv(args, notes)
    missing = [
        a
        for a in (
            argv[argv.index(flag) + 1]
            for flag in ("--bundle", "--cve-report", "--sbom")
        )
        if not Path(a).is_file()
    ]
    missing += [
        argv[i + 1]
        for i, a in enumerate(argv)
        if a == "--sbom-full" and not Path(argv[i + 1]).is_file()
    ]
    missing += [
        p
        for p in (args.image, args.bmap, args.system_info)
        if p and not Path(p).is_file()
    ]
    if args.tools_dir and not Path(args.tools_dir).is_dir():
        missing.append(args.tools_dir)
    if missing:
        sys.exit(f"missing release input(s): {missing}")

    print("sign_release: " + " ".join(a if " " not in a else repr(a) for a in argv[1:]))
    if args.check_only:
        return 0
    return subprocess.run(argv, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
