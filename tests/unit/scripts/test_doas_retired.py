from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
SYNC = REPO / "scripts/deployment/sync-initd-from-gadnet-tree.sh"
SHIPPED = REPO / "scripts/deployment/doas.conf"
RETIRED = REPO / "scripts/deployment/doas-retired.conf"
LIB = REPO / "scripts/lib/doas-retired.sh"
OPERATOR = "permit persist admin as root"
BROAD = "permit nopass gadnet as root cmd "

posix_only = pytest.mark.skipif(
    os.name == "nt" or shutil.which("sh") is None, reason="POSIX sh required"
)


def _permits(path: Path) -> list[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return [line for line in lines if line.startswith("permit ")]


@pytest.fixture
def card(tmp_path: Path) -> dict[str, str]:
    old = [OPERATOR, *_permits(RETIRED)]
    old += [
        p for p in _permits(SHIPPED) if " gadnet as root" in p and " args " not in p
    ]
    (tmp_path / "doas.conf").write_text("\n".join(old) + "\n", encoding="utf-8")
    doas = tmp_path / "doas"
    doas.write_text('#!/bin/sh\n[ "$1" = "-C" ] && [ -f "$2" ]\n', encoding="utf-8")
    doas.chmod(0o755)
    (tmp_path / "updates").mkdir()
    return {
        **os.environ,
        "GADNET_HOME": str(REPO),
        "GADNET_DOAS_CONF": str(tmp_path / "doas.conf"),
        "GADNET_DOAS_BIN": str(doas),
        "UPDATE_STAGING_DIR": str(tmp_path / "updates"),
    }


def _sh(script: str, env: dict[str, str]) -> str:
    result = subprocess.run(
        ["sh", "-c", 'set -eu\nlog() { printf "%s\\n" "$*"; }\n' + script],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return result.stdout


def _sync(env: dict[str, str]) -> str:
    text = SYNC.read_text(encoding="utf-8")
    start = text.index('DOAS_CONF="${GADNET_DOAS_CONF:-/etc/doas.conf}"')
    return _sh(text[start : text.index("# Always log the summary", start)], env)


def _phase(env: dict[str, str], phase: str) -> None:
    state = Path(env["UPDATE_STAGING_DIR"]) / "state.json"
    state.write_text(f'{{\n  "phase": "{phase}",\n  "x": null\n}}\n', encoding="utf-8")


def test_retired_list_and_shipped_policy_do_not_overlap() -> None:
    retired = _permits(RETIRED)
    assert len(retired) == len(set(retired))
    assert not set(retired) & set(_permits(SHIPPED))
    accounts = (" gadnet as root cmd /", " gadnet-enforcer as root cmd /")
    assert all(any(name in line for name in accounts) for line in retired)
    for command in ("/sbin/iptables", "/sbin/rc-service", "/sbin/sysctl", "/sbin/lbu"):
        assert BROAD + command in retired


@posix_only
def test_old_permits_go_and_narrow_ones_replace_them(card: dict[str, str]) -> None:
    conf = Path(card["GADNET_DOAS_CONF"])
    _phase(card, "idle")
    _sync(card)
    after = _permits(conf)
    assert not set(after) & set(_permits(RETIRED))
    assert OPERATOR in after
    for args in (
        "/sbin/rc-update args add hostapd default",
        "/sbin/udevadm args settle --timeout=5",
    ):
        assert BROAD + args in after
    assert BROAD + "/opt/gadnet/scripts/security/gadnet-priv.sh" in after
    assert conf.stat().st_mode & 0o777 == 0o600
    saved = Path(f"{conf}.gadnet-retired")
    assert BROAD + "/sbin/tc" in _permits(saved)
    assert saved.stat().st_mode & 0o777 == 0o600

    text = conf.read_text(encoding="utf-8")
    _sync(card)
    assert conf.read_text(encoding="utf-8") == text
    assert not list(conf.parent.glob("*.gadnet-retire.*"))


@posix_only
@pytest.mark.parametrize(
    "phase",
    ["applying_swap", "restarting", "probing", "awaiting_commit", "rolling_back"],
)
def test_an_unfinished_update_keeps_the_old_permits(
    card: dict[str, str], phase: str
) -> None:
    _phase(card, phase)
    _sync(card)
    assert BROAD + "/sbin/tc" in _permits(Path(card["GADNET_DOAS_CONF"]))


@posix_only
def test_policy_is_kept_when_doas_rejects_it_or_the_operator_denies(
    card: dict[str, str],
) -> None:
    conf = Path(card["GADNET_DOAS_CONF"])
    before = conf.read_text(encoding="utf-8")
    good = Path(card["GADNET_DOAS_BIN"]).read_text(encoding="utf-8")
    Path(card["GADNET_DOAS_BIN"]).write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    _sync(card)
    assert conf.read_text(encoding="utf-8") == before

    Path(card["GADNET_DOAS_BIN"]).write_text(good, encoding="utf-8")
    denied = before + "deny gadnet as root cmd /sbin/reboot\n"
    conf.write_text(denied, encoding="utf-8")
    _sync(card)
    assert conf.read_text(encoding="utf-8") == denied


@posix_only
def test_rollback_restores_only_known_permits(card: dict[str, str]) -> None:
    conf = Path(card["GADNET_DOAS_CONF"])
    _sync(card)
    saved = Path(f"{conf}.gadnet-retired")
    planted = BROAD + "/bin/sh"
    saved.write_text(
        saved.read_text(encoding="utf-8") + planted + "\n", encoding="utf-8"
    )
    restore = (
        f'. "{LIB}"; doas_retired_restore "{conf}" "{RETIRED}" "{saved}" '
        f'"{card["GADNET_DOAS_BIN"]}"'
    )
    _sh(restore, card)
    restored = _permits(conf)
    expected = {p for p in _permits(RETIRED) if not p.endswith("/tcpdump")}
    assert expected <= set(restored)
    assert planted not in restored
    assert len(restored) == len(set(restored))
