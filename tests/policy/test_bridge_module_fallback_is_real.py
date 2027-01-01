from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVICE_RECOVERY_SH = (
    REPO_ROOT
    / "router"
    / "system"
    / "first-boot"
    / "lib"
    / "services"
    / "service-recovery.sh"
)
LOAD_BRIDGE_MODULES = REPO_ROOT / "router" / "system" / "init.d" / "load-bridge-modules"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _function_body(text: str, name: str) -> str:
    start = text.index(f"{name}() {{")
    end = text.index("\n}\n", start) + len("\n}\n")
    return text[start:end]


def test_fallback_promise_is_backed_by_a_real_modprobe() -> None:
    text = _read(SERVICE_RECOVERY_SH)
    body = _function_body(text, "verify_and_start_module_services")

    promises = [
        line.strip()
        for line in body.splitlines()
        if re.search(r"fallback|directly", line, re.IGNORECASE)
        and line.strip().startswith("log ")
    ]
    assert promises, (
        "verify_and_start_module_services should still tell the operator when "
        "it is falling back to loading the modules by hand"
    )
    assert "modprobe_bridge_modules" in body, (
        "the function announces a manual-module-loading fallback but never "
        "calls one; that is the 2026-09-15 phase 6 abort. Promises in log "
        f"lines: {promises}"
    )
    assert "modprobe" in _function_body(
        text, "modprobe_bridge_modules"
    ), "modprobe_bridge_modules must actually run modprobe"


def test_module_presence_is_polled_not_sampled_once() -> None:
    text = _read(SERVICE_RECOVERY_SH)
    assert "wait_for_bridge_modules" in text, (
        "module presence must be polled with a budget, not sampled once - the "
        "stock `modules` service modprobes the same modules in parallel"
    )
    waiter = _function_body(text, "wait_for_bridge_modules")
    assert (
        "while" in waiter and "sleep" in waiter
    ), "wait_for_bridge_modules must actually loop with a delay"

    body = _function_body(text, "verify_and_start_module_services")
    assert "This indicates a race condition" not in body, (
        "a half-loaded /sys/module window is a transient of the parallel "
        "modprobe, not a fatal error - it must not abort the first boot"
    )


def test_load_bridge_modules_orders_after_the_stock_modules_service() -> None:
    text = _read(LOAD_BRIDGE_MODULES)
    depend = _function_body(text, "depend")
    assert re.search(r"^\s*after\s+.*\bmodules\b", depend, re.MULTILINE), (
        "load-bridge-modules must declare `after modules` so it does not "
        "modprobe bridge/br_netfilter in parallel with the stock service"
    )
    assert not re.search(r"^\s*need\s+.*\bmodules\b", depend, re.MULTILINE), (
        "`need modules` would tie this service's fate to modprobe -q results "
        "and break Stage 1, where the overlay does not exist yet"
    )
