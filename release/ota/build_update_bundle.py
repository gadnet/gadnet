#!/usr/bin/env python3
"""Build the signed-update bundle for one GADNET release.

Until 2026-09-23 there was no tool for this: the 0.1.1 bundle was a hand-run
`git archive` of api/ alone, so a release could not carry a fix to any script
root runs on the device (DF23-06). This builds the bundle the device applier
expects, deterministically, from a git ref - never from the working tree, so
nothing uncommitted, untracked or cached can ship.

Layout of the archive:

    api/...                    the app tree, swapped in whole on the device
    api/.gadnet-locale/...     compiled gettext catalogs used by the app
    api/.gadnet-scripts/...    OPTIONAL: /opt/gadnet/scripts as the image lays
                               it out, installed by the applier as an overlay
    api/.gadnet-config/system.conf
                               config/system.conf at the same ref. Never
                               installed as a file: the applier appends the
                               keys the device's /etc/gadnet/system.conf lacks
                               and leaves every existing value alone
    api/.gadnet-system/release.conf
                               the dependency lock this release needs and, with
                               --system-info, the digest of the system payload
                               (build_system_payload.py) that brings it. Root
                               reads both from here because the release key
                               signs this archive

The overlays sit inside api/ because older appliers require that layout.
The locale overlay follows the app tree on rollback. The release key signs
the whole archive, including the overlays.
The scripts layout mirrors
image/build-lib/gadnet-install.sh: the same excludes, and the
maintenance scripts copied into scripts/maintenance/ where Stage 1 and the
wrappers expect them.

Every member name is checked against the device's rule (update-state.sh
ust_tar_members_ok: [A-Za-z0-9._+@-] per path component) here, so a release
the device would refuse is refused on the workstation instead.

Signing and publishing stay with gadnet-strona/update-server/tools/
publish_release.py; this prints the values it needs.

Usage:
    python release/ota/build_update_bundle.py --version 0.1.2
    python release/ota/build_update_bundle.py --version 0.1.2 --ref v0.1.2 --no-scripts
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path, PurePosixPath

VERSION_PATTERN = re.compile(r"^[0-9]+(\.[0-9]+){0,3}(-[0-9A-Za-z.]+)?$")
NAME_COMPONENT = re.compile(r"^[A-Za-z0-9._+@-]+$")

OVERLAY_PREFIX = "api/.gadnet-scripts"
LOCALE_PREFIX = "api/.gadnet-locale"
SYSTEM_MEMBER = "api/.gadnet-system/release.conf"
LOCALE_CATALOG = re.compile(r"locale/([^/]+/LC_MESSAGES/messages\.mo)")
SYSTEM_CONF_MEMBER = "api/.gadnet-config/system.conf"
SYSTEM_CONF_SOURCE = "config/system.conf"

SCRIPTS_EXCLUDED_NAMES = frozenset(
    {"node_modules", "__pycache__", "development", "tests", "troubleshooting"}
)
SCRIPTS_EXCLUDED_PREFIXES = (
    "deployment/build-lib",
    "deployment/build",
    "deployment/.cache",
    "deployment/keys",
    "tools",
)


def _git(repo: Path, *args: str) -> bytes:
    result = subprocess.run(
        ["git", "-C", str(repo), *args], check=False, capture_output=True
    )
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise SystemExit(f"git {' '.join(args[:2])} failed: {message}")
    return result.stdout


def release_files(repo: Path, ref: str) -> dict[str, bytes]:
    names = (
        _git(
            repo,
            "ls-tree",
            "--name-only",
            ref,
            "--",
            "LICENSE",
            "NOTICE",
            "TRADEMARK.md",
            "SOURCE.md",
        )
        .decode()
        .splitlines()
    )
    files = {name: _git(repo, "show", f"{ref}:{name}") for name in names}
    if "SOURCE.md" in files:
        roots = (
            _git(
                repo,
                "ls-tree",
                "--name-only",
                ref,
                "--",
                *names,
                ".gitattributes",
                "README.md",
                "api",
                "router/api",
                "scripts",
                "image",
                "release/ota",
                "release/publishing",
                "release/server",
                "router/system",
                "dev/scripts",
                "config",
                "docs/faq",
                "docs/runbooks",
                "docs/third-party",
                "locale",
                "router/locale",
                "router/scripts/service",
                "router/scripts/network",
                "router/scripts/maintenance",
                "router/scripts/validation",
                "tools",
                "requirements.txt",
                "requirements.lock",
                "requirements-dev.txt",
                "babel.cfg",
            )
            .decode()
            .splitlines()
        )
        files["core-source.tar.gz"] = _git(
            repo,
            "archive",
            "--format=tar.gz",
            "--prefix=gadnet/",
            ref,
            "--",
            *roots,
            ":(exclude)scripts/lib/security-apk/*.apk",
            ":(exclude)scripts/tools/vps-logs",
            ":(exclude)scripts/audit",
            ":(exclude)scripts/claude-hooks",
            ":(exclude)scripts/dev",
        )
    return files


def _read_tree(repo: Path, ref: str) -> dict[str, bytes]:
    app_root = "api"
    if _git(repo, "ls-tree", "--name-only", ref, "--", "router/api"):
        app_root = "router/api"
    roots = [app_root, "scripts"]
    relocated_commands = {
        source: f"scripts/deployment/{PurePosixPath(source).name}"
        for source in (
            "image/tools/build-openssl-security-package.sh",
            "image/tools/build-python-security-package.sh",
            "image/tools/firmware-pin.sh",
            "release/server/build-update-server-image.sh",
            "release/server/prepare-update-system.sh",
            "tools/router-recovery/sd-reflash-keep-data.sh",
        )
    }
    relocated_commands["image/tools/validate-line-endings.sh"] = (
        "scripts/deployment/validation/validate-line-endings.sh"
    )
    runtime_paths = {
        **relocated_commands,
        "router/scripts/service": "scripts/service",
        "router/scripts/network": "scripts/network",
        "router/scripts/maintenance/runtime": "scripts/maintenance",
        "router/scripts/maintenance": "scripts/deployment/maintenance",
        "router/scripts/validation": "scripts/deployment/validation",
        "router/system/config-templates": "scripts/deployment/config-templates",
        "router/system/conf.d": "scripts/deployment/conf.d",
        "router/system/udev": "scripts/deployment/udev",
        "router/system/modules-load.d": "scripts/deployment/modules-load.d",
        "router/system/sysctl.d": "scripts/deployment/sysctl.d",
        "router/system/init.d": "scripts/deployment/init.d",
        "router/system/first-boot": "scripts/deployment/first-boot",
        "router/system/lbu-hooks": "scripts/deployment/lbu-hooks",
        "router/system/nftables": "scripts/deployment/nftables",
        "tools/router-recovery/windows": "scripts/deployment/recovery",
        "release/publishing/sign_release.py": "scripts/deployment/release/sign_release.py",
        "release/publishing/vps_install_release.sh": (
            "scripts/deployment/release/vps_install_release.sh"
        ),
    }
    existing = _git(repo, "ls-tree", "--name-only", ref, "--", *runtime_paths)
    relocated_sources = existing.decode().splitlines()
    roots.extend(relocated_sources)
    workstation_wrappers = {
        relocated_commands[source]
        for source in relocated_sources
        if source in relocated_commands
    }
    raw = _git(repo, "archive", "--format=tar", ref, *roots)
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        for member in tar.getmembers():
            if member.isfile() and member.name in workstation_wrappers:
                continue
            if member.isfile():
                handle = tar.extractfile(member)
                assert handle is not None
                name = member.name
                if app_root != "api" and name.startswith(app_root + "/"):
                    name = "api" + name.removeprefix(app_root)
                for source, target in runtime_paths.items():
                    if name == source or name.startswith(source + "/"):
                        name = target + name.removeprefix(source)
                        break
                if name in files:
                    raise SystemExit(f"duplicate deployment path: {name}")
                files[name] = handle.read()
            elif not member.isdir():
                raise SystemExit(
                    f"refusing {member.name}: links cannot ship (the device refuses them)"
                )
    for name, data in release_files(repo, ref).items():
        files[f"api/static/licenses/gadnet/{name}"] = data
    return files


def _api_members(files: dict[str, bytes]) -> dict[str, bytes]:
    out = {}
    for path, data in files.items():
        if not path.startswith("api/"):
            continue
        parts = PurePosixPath(path).parts
        if "__pycache__" in parts or path.endswith((".pyc", ".pyo")):
            continue
        out[path] = data
    return out


def _scripts_excluded(rel: str) -> bool:
    parts = PurePosixPath(rel).parts
    if SCRIPTS_EXCLUDED_NAMES.intersection(parts):
        return True
    return any(rel == p or rel.startswith(p + "/") for p in SCRIPTS_EXCLUDED_PREFIXES)


def _scripts_members(files: dict[str, bytes]) -> dict[str, bytes]:
    tree: dict[str, bytes] = {}
    for path, data in files.items():
        if not path.startswith("scripts/"):
            continue
        rel = path[len("scripts/") :]
        if _scripts_excluded(rel) or rel.endswith((".pyc", ".pyo")):
            continue
        tree[rel] = data

    def top_level_sh(prefix: str) -> dict[str, bytes]:
        found = {}
        for rel, data in tree.items():
            name = rel[len(prefix) :] if rel.startswith(prefix) else ""
            if name and "/" not in name and name.endswith(".sh"):
                found[name] = data
        return found

    from_deployment = top_level_sh("deployment/maintenance/")
    from_runtime = top_level_sh("maintenance/")
    for name, data in {**from_deployment, **from_runtime}.items():
        tree[f"maintenance/{name}"] = data

    return {f"{OVERLAY_PREFIX}/{rel}": data for rel, data in tree.items()}


def _release_keys_members(repo: Path, ref: str) -> dict[str, bytes]:
    members: dict[str, bytes] = {}
    target_prefix = f"{OVERLAY_PREFIX}/lib/release-keys"
    paths = (
        _git(
            repo,
            "ls-tree",
            "--name-only",
            ref,
            "--",
            "config/release-public-key-slhdsa.pem",
            "config/release-keys",
        )
        .decode()
        .splitlines()
    )
    if "config/release-public-key-slhdsa.pem" in paths:
        members[f"{target_prefix}/release-public-key-slhdsa.pem"] = _git(
            repo, "show", f"{ref}:config/release-public-key-slhdsa.pem"
        )
    if "config/release-keys" in paths:
        children = (
            _git(repo, "ls-tree", "--name-only", ref, "--", "config/release-keys/")
            .decode()
            .splitlines()
        )
        for child in children:
            name = PurePosixPath(child).name
            if (
                name == "keyset.json"
                or name == "keyset.json.slhdsa.sig"
                or name.endswith(".pem")
            ):
                members[f"{target_prefix}/{name}"] = _git(
                    repo, "show", f"{ref}:{child}"
                )
    return members


def _system_conf_member(repo: Path, ref: str) -> dict[str, bytes]:
    result = subprocess.run(
        ["git", "-C", str(repo), "show", f"{ref}:{SYSTEM_CONF_SOURCE}"],
        check=False,
        capture_output=True,
    )
    if result.returncode != 0:
        raise SystemExit(
            f"{SYSTEM_CONF_SOURCE} is missing at {ref}; an updated router could "
            "not learn the keys this release adds"
        )
    return {SYSTEM_CONF_MEMBER: result.stdout.replace(b"\r\n", b"\n")}


def _system_members(
    repo: Path, ref: str, version: str, info_path: Path | None
) -> dict[str, bytes]:
    lock = requirements_lock_digest(repo, ref)
    lines = [f"requirements_sha256={lock}"]
    if info_path is not None:
        info = json.loads(info_path.read_text("utf-8"))
        if info["version"] != version or info["requirements_sha256"] != lock:
            raise SystemExit(
                f"{info_path} was built for {info['version']} from another "
                "requirements.lock; rebuild the image from this commit"
            )
        lines += [
            f"schema={info['schema_version']}",
            f"system_sha256={info['sha256']}",
            f"python={info['python']}",
            f"arch={info['arch']}",
            f"unpacked_kb={info['unpacked_kb']}",
            *(f"package={spec}" for spec in info["packages"]),
        ]
    return {SYSTEM_MEMBER: ("\n".join(lines) + "\n").encode()}


def _locale_members(repo: Path, ref: str) -> dict[str, bytes]:
    members = {}
    locale_root = "locale"
    if _git(repo, "ls-tree", "--name-only", ref, "--", "router/locale"):
        locale_root = "router/locale"
    paths = _git(repo, "ls-tree", "-r", "--name-only", "-z", ref, "--", locale_root)
    for path in paths.decode(errors="surrogateescape").split("\0"):
        if match := LOCALE_CATALOG.fullmatch(path.removeprefix("router/")):
            members[f"{LOCALE_PREFIX}/{match[1]}"] = _git(repo, "show", f"{ref}:{path}")
    return members


def _check_names(members: dict[str, bytes]) -> None:
    bad = [
        path
        for path in members
        if not all(NAME_COMPONENT.match(part) for part in PurePosixPath(path).parts)
    ]
    if bad:
        listing = "\n  ".join(sorted(bad)[:20])
        raise SystemExit(
            "these names would be refused by the device "
            f"([A-Za-z0-9._+@-] per component):\n  {listing}"
        )


def _directories(paths: list[str]) -> list[str]:
    dirs = set()
    for path in paths:
        parent = PurePosixPath(path).parent
        while str(parent) not in (".", ""):
            dirs.add(str(parent))
            parent = parent.parent
    return sorted(dirs)


def build(members: dict[str, bytes], mtime: int) -> bytes:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        for directory in _directories(list(members)):
            info = tarfile.TarInfo(directory)
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            info.mtime = mtime
            tar.addfile(info)
        for path in sorted(members):
            data = members[path]
            info = tarfile.TarInfo(path)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = mtime
            tar.addfile(info, io.BytesIO(data))

    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=0) as gz:
        gz.write(tar_buf.getvalue())
    return gz_buf.getvalue()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--version", required=True, help="release version, e.g. 0.1.2")
    parser.add_argument("--ref", default="HEAD", help="git ref to build from")
    parser.add_argument("--repo", default=".", help="repository root")
    parser.add_argument("--output", default="out/packages", help="output directory")
    parser.add_argument(
        "--no-scripts",
        action="store_true",
        help="ship api/ only (no scripts overlay)",
    )
    parser.add_argument(
        "--system-info",
        type=Path,
        metavar="JSON",
        help="gadnet-system-<version>.json of the payload published beside this",
    )
    parser.add_argument(
        "--release-files-only",
        type=Path,
        metavar="DIR",
        help="install the same licenses and source archive in the factory image",
    )
    args = parser.parse_args(argv)

    if not VERSION_PATTERN.match(args.version):
        parser.error(f"--version {args.version!r} is not a release version")

    repo = Path(args.repo).resolve()
    ref = _git(repo, "rev-parse", "--verify", f"{args.ref}^{{commit}}").decode().strip()
    if args.release_files_only is not None:
        args.release_files_only.mkdir(parents=True, exist_ok=True)
        for name, data in release_files(repo, ref).items():
            (args.release_files_only / name).write_bytes(data)
        return 0
    files = _read_tree(repo, ref)
    members = _api_members(files)
    if "api/main.py" not in members:
        raise SystemExit(
            "api/main.py is missing at that ref; the device would refuse it"
        )
    if not args.no_scripts:
        members.update(_scripts_members(files))
        members.update(_release_keys_members(repo, ref))
    members.update(_locale_members(repo, ref))
    members.update(_system_conf_member(repo, ref))
    members.update(_system_members(repo, ref, args.version, args.system_info))
    _check_names(members)

    commit_time = int(_git(repo, "log", "-1", "--format=%ct", ref).strip())
    bundle = build(members, commit_time)

    out_dir = Path(args.output)
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"gadnet-{args.version}.tar.gz"
    out.write_bytes(bundle)

    lock_digest = requirements_lock_digest(repo, ref)
    legacy = hashlib.sha256(_git(repo, "show", f"{ref}:requirements.txt"))
    overlay = sum(1 for m in members if m.startswith(OVERLAY_PREFIX + "/"))
    print(f"bundle:              {out}")
    print(f"sha256:              {hashlib.sha256(bundle).hexdigest()}")
    print(f"size:                {len(bundle)}")
    print(f"files:               {len(members)} ({overlay} in the scripts overlay)")
    print(f"system.conf:         {SYSTEM_CONF_MEMBER} (keys merged on the device)")
    print(f"requirements_sha256: {lock_digest}  (sha256 of requirements.lock)")
    print(
        f"legacy txt digest:   {legacy.hexdigest()}  (requirements.txt - what "
        "routers whose planner predates 2026-09-24 compare against)"
    )
    print(
        "next: sign and publish with gadnet-strona/update-server/tools/"
        "publish_release.py (pass the requirements_sha256 above)"
    )
    return 0


def requirements_lock_digest(repo: Path, ref: str) -> str:
    return hashlib.sha256(_git(repo, "show", f"{ref}:requirements.lock")).hexdigest()


if __name__ == "__main__":
    sys.exit(main())
