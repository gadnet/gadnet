from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]

PROCESS_ENTRY_MODULES = ("api.browser.gateway", "api.worker", "api.enforcer")


@pytest.mark.parametrize("module", PROCESS_ENTRY_MODULES)
def test_entry_module_imports_without_bootstrap(module: str) -> None:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("ZT_", "GADNET_", "PYTEST"))
    }
    env["PYTHONPATH"] = str(REPO_ROOT)
    result = subprocess.run(
        [sys.executable, "-c", f"import {module}"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert "Environment not ready" not in result.stderr, result.stderr[-2000:]
    assert result.returncode == 0, result.stderr[-2000:]


SELF_BOOTSTRAPPING = frozenset({"api.main"})


def test_every_service_entry_point_is_checked() -> None:
    import re

    started: set[str] = set()
    for script in (REPO_ROOT / "router" / "system" / "init.d").iterdir():
        if script.is_file():
            text = script.read_text(encoding="utf-8", errors="replace")
            started.update(re.findall(r"-m\s+(api(?:\.[a-z_]+)+)", text))
    assert started, "no init.d script starts a Python module"
    missing = started - set(PROCESS_ENTRY_MODULES) - SELF_BOOTSTRAPPING
    assert not missing, f"add to PROCESS_ENTRY_MODULES: {sorted(missing)}"
