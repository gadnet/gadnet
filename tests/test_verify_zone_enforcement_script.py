from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
from tests.posix_shell import path_without, posix_sh

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = _REPO_ROOT / "router/scripts/maintenance/gadnet-verify-zone-enforcement.sh"
_SKELETON = _REPO_ROOT / "router/system/nftables/gadnet.nft"

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX sh required")

_NFT = """#!/bin/sh
case "$*" in
  "list tables") cat "$FAKE/tables" ;;
  "list table inet gadnet") cat "$FAKE/forward" "$FAKE/input" ;;
  "list chain inet gadnet forward") cat "$FAKE/forward" ;;
  "list chain inet gadnet input") cat "$FAKE/input" ;;
  *) exit 1 ;;
esac
"""


def _dispatch(base: str) -> list[str]:
    prefix = f"add rule inet gadnet {base} jump "
    return [
        line[len(prefix) :].split()[0]
        for line in _SKELETON.read_text(encoding="utf-8").splitlines()
        if line.startswith(prefix)
    ]


def _listing(base: str, lines: list[str], policy: str = "drop") -> str:
    body = "\n".join(f"\t\t{line}" for line in lines)
    return (
        f"\tchain {base} {{\n"
        f"\t\ttype filter hook {base} priority filter; policy {policy};\n"
        f"{body}\n\t}}\n"
    )


def _run(
    tmp_path: Path,
    *,
    forward: list[str] | None = None,
    policy: str = "drop",
    tables: str = "table inet gadnet\n",
    grace: str = "0",
) -> subprocess.CompletedProcess:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "nft").write_text(_NFT, encoding="utf-8", newline="\n")
    (bindir / "nft").chmod(0o755)
    if forward is None:
        forward = [f"jump {name}" for name in _dispatch("forward")]
    (tmp_path / "forward").write_text(_listing("forward", forward, policy))
    (tmp_path / "input").write_text(
        _listing("input", [f"jump {name}" for name in _dispatch("input")])
    )
    (tmp_path / "tables").write_text(tables)
    env = dict(
        os.environ,
        PATH=f"{bindir}{os.pathsep}{os.environ['PATH']}",
        FAKE=str(tmp_path),
        NFT_SKELETON=str(_SKELETON),
        BOOT_GRACE_SECONDS=grace,
    )
    return subprocess.run(
        [*posix_sh(), str(_SCRIPT)],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


def test_the_skeleton_dispatch_passes(tmp_path):
    proc = _run(tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.mark.parametrize("base", ["GADNET_ZONE_DISPATCH", "MAC_IP_PINNING"])
def test_a_chain_nobody_jumps_to_is_a_failure(tmp_path, base):
    jumps = [f"jump {name}" for name in _dispatch("forward") if name != base]
    proc = _run(tmp_path, forward=jumps)
    assert proc.returncode == 1, proc.stdout
    assert "dispatch differs from the skeleton" in proc.stdout


def test_a_reordered_dispatch_is_a_failure(tmp_path):
    names = _dispatch("forward")
    names[-1], names[-2] = names[-2], names[-1]
    proc = _run(tmp_path, forward=[f"jump {name}" for name in names])
    assert proc.returncode == 1, proc.stdout


def test_an_accept_policy_is_a_failure(tmp_path):
    proc = _run(tmp_path, policy="accept")
    assert proc.returncode == 1
    assert "policy is not drop" in proc.stdout


def test_a_forgotten_boot_window_permit_is_a_failure(tmp_path):
    permit = (
        'iifname "br-lan" counter packets 1 bytes 60 accept '
        'comment "gadnet:post_admin:boot_window_permit"'
    )
    jumps = [f"jump {name}" for name in _dispatch("forward")]
    proc = _run(tmp_path, forward=[permit, *jumps])
    assert proc.returncode == 1, proc.stdout
    assert "boot-window permit still installed" in proc.stdout


def test_a_leftover_iptables_table_is_a_failure(tmp_path):
    proc = _run(tmp_path, tables="table inet gadnet\ntable ip filter\n")
    assert proc.returncode == 1
    assert "legacy iptables-nft tables are loaded" in proc.stdout


def test_a_missing_nft_is_not_a_pass():
    env = dict(os.environ, PATH=path_without("nft", os.environ["PATH"]))
    proc = subprocess.run(
        [*posix_sh(), str(_SCRIPT)], capture_output=True, text=True, env=env, timeout=60
    )
    assert proc.returncode == 2
    assert "UNDETERMINED" in proc.stdout
