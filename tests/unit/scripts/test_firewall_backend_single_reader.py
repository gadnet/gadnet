from __future__ import annotations

import re
import subprocess
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[3]
_SCRIPTS = _ROOT / "scripts"
_LIB = _SCRIPTS / "lib" / "nft-common.sh"
_BACKEND_PY = _ROOT / "router/api" / "network" / "netfilter" / "backend.py"
_SYSTEM_CONF = _ROOT / "config" / "system.conf"

_ENV_READ = re.compile(r"\$\{?FIREWALL_BACKEND(?![A-Za-z0-9_])")
_SED_PARSE = re.compile(r"sed\s+-n\b.*FIREWALL_BACKEND")
_CONF_VALUE = re.compile(r"_conf_value\s+FIREWALL_BACKEND(?![A-Za-z0-9_])")


def _shell_files() -> list[Path]:
    out = []
    tracked = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "scripts"], cwd=_ROOT
    )
    for name in tracked.decode("utf-8").split("\0"):
        if not name:
            continue
        p = _ROOT / name
        if not p.is_file() or p == _LIB or p.suffix in {".py", ".md", ".nft"}:
            continue
        if "node_modules" in p.parts or "__pycache__" in p.parts:
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if "FIREWALL_BACKEND" in text:
            out.append(p)
    return out


def test_no_script_defaults_a_missing_engine_to_iptables() -> None:
    bad = [
        str(p.relative_to(_ROOT))
        for p in _shell_files()
        if "FIREWALL_BACKEND:-iptables" in p.read_text(encoding="utf-8")
    ]
    assert not bad, f"':-iptables' default outside nft-common.sh: {bad}"


def test_no_private_parser_or_env_read_of_the_engine() -> None:
    bad = []
    for p in _shell_files():
        for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("#"):
                continue
            if (
                _ENV_READ.search(line)
                or _SED_PARSE.search(line)
                or _CONF_VALUE.search(line)
            ):
                bad.append(f"{p.relative_to(_ROOT)}:{n}: {line.strip()}")
    assert not bad, (
        "read the engine through scripts/lib/nft-common.sh firewall_backend, "
        "not a private parser:\n" + "\n".join(bad)
    )


def test_library_defaults_to_nftables_and_shares_the_marker_path() -> None:
    lib = _LIB.read_text(encoding="utf-8")
    m = re.search(r'^_FB_MARKER_DEFAULT="([^"]+)"', lib, re.MULTILINE)
    assert m, "nft-common.sh lost _FB_MARKER_DEFAULT"
    py = re.search(
        r'_MARKER_DEFAULT\s*=\s*"([^"]+)"', _BACKEND_PY.read_text(encoding="utf-8")
    )
    conf = re.search(
        r'^export FIREWALL_BACKEND_MARKER_PATH="([^"]+)"',
        _SYSTEM_CONF.read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    assert py and conf
    assert m.group(1) == py.group(1) == conf.group(1)
    body = lib.split("_fb_normalise_configured() {", 1)[1].split("\n}\n", 1)[0]
    assert body.strip().endswith("echo nftables")
    assert "echo iptables" not in body
