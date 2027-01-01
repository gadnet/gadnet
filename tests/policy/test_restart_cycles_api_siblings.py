from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
INITD = REPO / "router" / "system" / "init.d"
RESTART = (REPO / "router" / "scripts" / "service" / "gadnet-restart.sh").read_text(
    encoding="utf-8"
)


def _siblings() -> list[str]:
    found = []
    for path in sorted(INITD.iterdir()):
        if path.name == "gadnet" or not path.is_file():
            continue
        body = path.read_text(encoding="utf-8", errors="replace")
        depend = re.search(r"depend\(\)\s*\{(.*?)\n\}", body, re.DOTALL)
        if (
            "supervise-daemon" in body
            and depend
            and re.search(r"^\s*after\b.*\bgadnet\b", depend.group(1), re.MULTILINE)
        ):
            found.append(path.name)
    return found


def test_sibling_set_is_known():
    assert set(_siblings()) >= {
        "gadnet-worker",
        "gadnet-enforcer",
        "gadnet-browser-gateway",
    }


def test_every_sibling_stops_before_and_starts_after_the_api():
    api_stop = RESTART.index("rc-service gadnet stop")
    api_start = RESTART.index("rc-service gadnet start")
    for svc in _siblings():
        stop = RESTART.find(f"rc-service {svc} stop")
        start = RESTART.find(f"rc-service {svc} start")
        assert stop != -1, f"{svc} is never stopped by the restart helper"
        assert start != -1, f"{svc} is never started by the restart helper"
        assert stop < api_stop, f"{svc} must stop before the API"
        assert start > api_start, f"{svc} must start after the API"


def test_sibling_starts_do_not_inherit_the_restart_lock():
    for svc in _siblings():
        line = next(
            ln for ln in RESTART.splitlines() if f"rc-service {svc} start" in ln
        )
        assert "9>&-" in line, f"{svc} would hold the restart lock for its life"
