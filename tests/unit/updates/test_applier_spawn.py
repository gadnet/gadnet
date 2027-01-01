from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from api.updates import applier

pytestmark = pytest.mark.skipif(
    os.name == "nt" or shutil.which("sh") is None,
    reason="needs a POSIX shell to stand in for doas",
)


def _install_fake_doas(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str
) -> Path:
    fake_doas = tmp_path / "doas"
    fake_doas.write_text(body, encoding="utf-8")
    fake_doas.chmod(0o755)

    fake_applier = tmp_path / "gadnet-update-apply.sh"
    fake_applier.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_applier.chmod(0o755)

    monkeypatch.setattr(applier, "DOAS_PATH", str(fake_doas))
    monkeypatch.setattr(applier, "APPLIER_PATH", str(fake_applier))
    monkeypatch.setattr(applier, "SETSID_PATH", "/usr/bin/setsid")
    monkeypatch.setattr(applier.shutil, "which", lambda _name: None)
    return fake_applier


def test_a_refused_applier_raises_instead_of_reporting_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install_fake_doas(
        tmp_path,
        monkeypatch,
        "#!/bin/sh\necho 'doas: Operation not permitted' >&2\nexit 1\n",
    )

    with pytest.raises(applier.ApplyRefused) as excinfo:
        applier.spawn(tmp_path, track="app")

    message = str(excinfo.value)
    assert "Operation not permitted" in message
    assert "doas permit" in message
    assert "app" in message


def test_a_permitted_applier_returns_a_correlation_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install_fake_doas(tmp_path, monkeypatch, "#!/bin/sh\nexit 0\n")

    corr = applier.spawn(tmp_path, track="app", correlation_id="abc123")

    assert corr == "abc123"


@pytest.mark.parametrize(
    "payload",
    [
        '{"available":true,"version":"1.2.3"}',
        '{"available":true,"version":"../../etc"}',
        '{"available":true,"version":123}',
        "broken",
    ],
)
def test_local_rollback_status_validates_privileged_response(
    tmp_path, monkeypatch, payload
):
    _install_fake_doas(
        tmp_path, monkeypatch, "#!/bin/sh\nprintf '%s' '" + payload + "'\n"
    )
    status = applier.rollback_status()
    assert status["available"] is (payload == '{"available":true,"version":"1.2.3"}')


def test_manual_rollback_uses_fixed_detached_command(tmp_path, monkeypatch):
    args = tmp_path / "args"
    _install_fake_doas(
        tmp_path, monkeypatch, f'#!/bin/sh\nprintf "%s\\n" "$@" > "{args}"\n'
    )
    applier.spawn(tmp_path, track="rollback")
    assert args.read_text().splitlines()[-1] == "rollback"


def test_the_handoff_does_not_wait_for_the_detached_applier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / "forked"
    _install_fake_doas(
        tmp_path,
        monkeypatch,
        "#!/bin/sh\n" "sleep 30 &\n" f"touch '{marker.as_posix()}'\n" "exit 0\n",
    )

    monkeypatch.setattr(applier, "SPAWN_TIMEOUT_SECONDS", 10)

    started = time.monotonic()
    corr = applier.spawn(tmp_path, track="app")
    elapsed = time.monotonic() - started

    assert corr
    assert marker.exists(), "the stand-in never ran"
    assert elapsed < 10, (
        f"spawn took {elapsed:.1f}s - it waited for the detached child, which "
        f"is exactly what a pipe on stderr would cause"
    )


def test_an_unknown_track_is_rejected_before_any_process_starts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _explode(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("no process may be started for an unknown track")

    monkeypatch.setattr(subprocess, "Popen", _explode)

    with pytest.raises(ValueError):
        applier.spawn(tmp_path, track="definitely-not-a-track")


def test_a_missing_applier_is_named_as_such(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(applier, "APPLIER_PATH", str(tmp_path / "nope.sh"))

    with pytest.raises(applier.ApplyRefused) as excinfo:
        applier.spawn(tmp_path, track="app")

    assert "not installed" in str(excinfo.value)
