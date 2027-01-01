from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SITES = (
    "scripts/deployment/sync-initd-from-gadnet-tree.sh",
    "router/system/first-boot/lib/apps/users.sh",
    "router/system/init.d/gadnet-worker",
    "router/system/init.d/gadnet-enforcer",
    "router/system/init.d/gadnet-browser-gateway",
)
COMMAND = re.compile(r'adduser [^\n]*?-s /sbin/nologin "[^"\n]+"')
SHELL = shutil.which("sh") or shutil.which("bash")


@pytest.mark.skipif(SHELL is None, reason="needs a POSIX shell")
@pytest.mark.parametrize("site", SITES)
def test_split_account_is_created_without_touching_its_home(site: str) -> None:
    commands = COMMAND.findall((REPO / site).read_text(encoding="utf-8"))
    assert len(commands) == 1, f"{site}: expected one split-account adduser"
    script = "adduser() { printf '%s\\n' \"$@\"; }\n" + commands[0] + "\n"
    result = subprocess.run(
        [SHELL, "-s"],
        input=script.encode(),
        capture_output=True,
        check=True,
        timeout=20,
    )
    assert "-H" in result.stdout.decode().split("\n")
