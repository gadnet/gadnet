from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
FINALIZE = REPO / "image" / "build-lib" / "image-finalize.sh"


def _bash() -> str | None:
    if sys.platform == "win32":
        for base in filter(
            None, (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMW6432"))
        ):
            for rel in ("Git/bin/bash.exe", "Git/usr/bin/bash.exe"):
                candidate = Path(base) / rel
                if candidate.is_file():
                    return str(candidate)
        return None
    return shutil.which("bash")


BASH = _bash()
pytestmark = pytest.mark.skipif(BASH is None, reason="no usable bash on this host")

CHROOT_STUB = r"""#!/bin/sh
root="$1"; shift 3
case "$1" in
  info) cat "$root/installed" ;;
  fetch)
    shift
    # apk-tools 3 matches `fetch name=ver` only with --recursive (DF09-01).
    [ "$1" = "--recursive" ] || { echo "${2%%=*}: unable to select package"; exit 99; }
    shift
    [ "$1" = "--output" ] && { out="$root$2"; shift 2; }
    for spec in "$@"; do
      if grep -qx "${spec%%=*}" "$root/unresolvable" 2>/dev/null; then
        echo "ERROR: unavailable $spec"
        exit "${FETCH_FAILURE_RC:-1}"
      fi
    done
    for spec in "$@"; do : > "$out/${spec%%=*}-${spec#*=}.apk"; done ;;
esac
exit 0
"""


@pytest.mark.parametrize("fetch_failure_rc", [0, 1])
@pytest.mark.parametrize("missing_prefix", [0, 12])
@pytest.mark.parametrize("all_missing", [False, True])
def test_build_seeds_every_resolvable_installed_version(
    tmp_path: Path, fetch_failure_rc: int, missing_prefix: int, all_missing: bool
) -> None:
    root = tmp_path / "rootfs"
    root.mkdir()
    (root / "installed").write_text(
        "".join(f"aaa{i:02d}-1.0-r0\n" for i in range(missing_prefix))
        + "busybox-1.37.0-r12\nopenssl-3.5.1-r0\nlocal-unbound-1.25.1-r0\n",
        encoding="utf-8",
        newline="\n",
    )
    (root / "unresolvable").write_text(
        "".join(f"aaa{i:02d}\n" for i in range(missing_prefix))
        + "local-unbound\n"
        + ("busybox\nopenssl\n" if all_missing else ""),
        encoding="utf-8",
        newline="\n",
    )
    bindir = tmp_path / "bin"
    bindir.mkdir()
    stub = bindir / "chroot"
    stub.write_text(CHROOT_STUB, encoding="utf-8", newline="\n")
    stub.chmod(0o755)

    env = dict(
        os.environ,
        MOUNT_DIR=root.as_posix(),
        STUB_DIR=bindir.as_posix(),
        FETCH_FAILURE_RC=str(fetch_failure_rc),
    )
    script = (
        'PATH="$(cygpath -u "$STUB_DIR" 2>/dev/null || printf %s "$STUB_DIR"):$PATH"\n'
        'log() { echo "LOG $*"; }; warn() { echo "WARN $*"; }\n'
        "chown() { :; }\n"
        f"source '{FINALIZE.as_posix()}'\n"
        "seed_apk_rollback_material\n"
    )
    result = subprocess.run(
        [str(BASH), "-c", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
        env=env,
    )

    assert result.returncode == (1 if all_missing else 0), result.stdout + result.stderr
    repo = root / "var" / "lib" / "gadnet-update" / "apk" / "rollback"
    assert sorted(p.name for p in repo.iterdir()) == (
        []
        if all_missing
        else [
            "busybox-1.37.0-r12.apk",
            "openssl-3.5.1-r0.apk",
        ]
    )
    if all_missing:
        assert "refusing an unusable image" in result.stdout
    else:
        assert f"rollback material for 2/{3 + missing_prefix} packages" in result.stdout
        assert "local-unbound-1.25.1-r0" in result.stdout
    assert "ERROR: unavailable" in result.stdout
