from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
STAGE1 = REPO_ROOT / "router" / "system" / "first-boot" / "first-boot-stage1.sh"
PYTHON_APP = (
    REPO_ROOT / "router" / "system" / "first-boot" / "lib" / "apps" / "python-app.sh"
)

STAGE1_FLAG = "/etc/gadnet/.secrets-generated"


def test_stage1_declares_lbu_persistent_flag() -> None:
    text = STAGE1.read_text(encoding="utf-8", errors="replace")
    match = re.search(r'SECRETS_GENERATED_FLAG="([^"]+)"', text)
    assert match is not None, "SECRETS_GENERATED_FLAG not found in stage1"
    assert (
        match.group(1) == STAGE1_FLAG
    ), f"Stage 1 flag is {match.group(1)!r}, expected {STAGE1_FLAG!r} (LBU-persistent)"


def test_python_app_does_not_use_tmpfs_flag_path() -> None:
    text = PYTHON_APP.read_text(encoding="utf-8", errors="replace")
    assert "/var/lib/gadnet/.secrets-generated" not in text, (
        "python-app.sh still references /var/lib/gadnet/.secrets-generated "
        "(tmpfs; lost on reboot). Use ${SECRETS_GENERATED_FLAG} or "
        "/etc/gadnet/.secrets-generated."
    )


def test_python_app_uses_env_var_fallback_to_lbu_path() -> None:
    text = PYTHON_APP.read_text(encoding="utf-8", errors="replace")
    assert "SECRETS_GENERATED_FLAG:-/etc/gadnet/.secrets-generated" in text, (
        "python-app.sh must reference ${SECRETS_GENERATED_FLAG:-/etc/gadnet/"
        ".secrets-generated} so idempotency honors stage1's LBU-persistent flag."
    )
