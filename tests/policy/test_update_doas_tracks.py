from __future__ import annotations

import ast
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DOAS_CONF = REPO / "scripts" / "deployment" / "doas.conf"
API_DIR = REPO / "router/api"
APPLIER_BASENAME = "gadnet-update-apply.sh"


def _permitted_tracks() -> set[str]:
    tracks: set[str] = set()
    for line in DOAS_CONF.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or APPLIER_BASENAME not in stripped:
            continue
        if not stripped.startswith("permit"):
            continue
        match = re.search(rf"{re.escape(APPLIER_BASENAME)}\s+(\S+)", stripped)
        if match:
            tracks.add(match.group(1))
    return tracks


def _requested_tracks() -> dict[str, list[str]]:
    requested: dict[str, list[str]] = {}
    for path in API_DIR.rglob("*.py"):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError):
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = (
                func.attr
                if isinstance(func, ast.Attribute)
                else func.id if isinstance(func, ast.Name) else ""
            )
            if name != "spawn":
                continue
            for keyword in node.keywords:
                if keyword.arg == "track" and isinstance(keyword.value, ast.Constant):
                    value = keyword.value.value
                    if isinstance(value, str):
                        rel = path.relative_to(REPO).as_posix()
                        requested.setdefault(value, []).append(f"{rel}:{node.lineno}")
    return requested


def test_doas_permits_the_applier_at_all() -> None:
    assert _permitted_tracks(), (
        f"no doas permit found for {APPLIER_BASENAME} - the API cannot start an "
        f"update at all"
    )


def test_every_track_the_api_requests_is_permitted_by_doas() -> None:
    permitted = _permitted_tracks()
    requested = _requested_tracks()

    assert requested, (
        "no spawn(track=...) call sites found under api/ - this test has stopped "
        "checking anything; update the AST walk"
    )

    for track, sites in sorted(requested.items()):
        assert track in permitted, (
            f"api requests update track {track!r} at {', '.join(sites)}, but "
            f"doas.conf permits only {sorted(permitted)}. doas would refuse it, "
            f"and the refusal is invisible unless someone checks the exit code."
        )


def test_the_privileged_window_track_stays_out_of_the_api() -> None:
    assert "window" not in _requested_tracks(), (
        "the API asked for the `window` track. Use `app`; the apk path belongs "
        "to the root cron."
    )
