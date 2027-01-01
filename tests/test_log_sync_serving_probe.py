from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = _REPO_ROOT / "router" / "scripts" / "maintenance" / "gadnet-log-sync.sh"

_BASH = shutil.which("bash")
pytestmark = pytest.mark.skipif(
    _BASH is None or os.name == "nt",
    reason="bash required to execute the script",
)


def _run(
    tmp_path: Path,
    *,
    marker: bool,
    curl_body: str,
    filesystem: str = "tmpfs",
    flush_code: int = 0,
) -> tuple[str, Path]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    argv_log = tmp_path / "curl-argv.txt"

    curl = bindir / "curl"
    curl.write_text(
        '#!/bin/sh\nprintf "%s\n" "$*" >> "' + str(argv_log) + '"\n' + curl_body,
        encoding="utf-8",
        newline="\n",
    )
    curl.chmod(0o755)
    for name, body in {
        "pgrep": "exit 1",
        "sync": f"exit {flush_code}",
        "stat": f'if [ "$1" = -f ]; then echo {filesystem}; else exec /usr/bin/stat "$@"; fi',
    }.items():
        stub = bindir / name
        stub.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        stub.chmod(0o755)

    marker_path = tmp_path / "started-gadnet"
    if marker:
        marker_path.write_text("", encoding="utf-8")

    dest = tmp_path / "fatroot"
    (dest / ".gadnet-logs").mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    env["PATH"] = f"{bindir}{os.pathsep}{env['PATH']}"
    env["GADNET_OPENRC_STARTED_MARKER"] = str(marker_path)
    env["FAT_BOOT_MOUNT"] = str(dest)
    env["GADNET_PERSISTENT_LOGS"] = str(dest / ".gadnet-logs")
    env["GADNET_RAM_LOG_DIR"] = str(tmp_path / "ram-logs")
    env["GADNET_LOG_DIR"] = str(tmp_path / "app-logs")
    env["GADNET_LOG_SYNC_STATUS_DIR"] = str(tmp_path / "log-sync")
    (tmp_path / "ram-logs").mkdir()
    (tmp_path / "app-logs").mkdir()
    env["GADNET_PORT"] = "8443"

    proc = subprocess.run(
        [_BASH, str(_SCRIPT)],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )
    return proc.stdout + proc.stderr, argv_log


@pytest.mark.parametrize(
    ("filesystem", "flush_code", "outcome", "storage"),
    [
        ("msdos", 0, "copied", "persistent"),
        ("tmpfs", 0, "copied", "volatile"),
        ("msdos", 1, "failed", "persistent"),
    ],
)
def test_log_sync_publishes_final_result_and_retains_previous_copy(
    tmp_path, filesystem, flush_code, outcome, storage
):
    status = tmp_path / "log-sync" / "status"
    status.parent.mkdir()
    cached_success = "1764000000"
    status.write_text(f"1 {cached_success} copied persistent {cached_success}\n")
    _run(
        tmp_path,
        marker=False,
        curl_body="echo 200",
        filesystem=filesystem,
        flush_code=flush_code,
    )
    version, latest, actual, actual_storage, last = status.read_text().split()
    assert (version, actual, actual_storage) == ("1", outcome, storage)
    assert last == (
        latest if (outcome, storage) == ("copied", "persistent") else cached_success
    )
    assert status.stat().st_mode & 0o777 == 0o644
    assert [entry.name for entry in status.parent.iterdir()] == ["status"]


def test_probe_targets_ipv4_and_bounds_the_connect(tmp_path):
    _, argv_log = _run(tmp_path, marker=True, curl_body="echo 200\n")
    assert argv_log.exists(), "the script never invoked curl"
    argv = argv_log.read_text(encoding="utf-8")

    assert (
        "https://127.0.0.1:8443/readyz" in argv
    ), f"probe did not target the IPv4 literal; argv was: {argv!r}"
    assert (
        "localhost" not in argv
    ), "probe still uses the name 'localhost', which /etc/hosts also maps to ::1"
    assert (
        "--connect-timeout" in argv
    ), "no --connect-timeout: a dropped SYN burns the whole --max-time budget"


def test_serving_clears_the_boot_attempt_counter(tmp_path):
    out, _ = _run(tmp_path, marker=True, curl_body="echo 200\n")
    counter = tmp_path / "fatroot" / ".gadnet-logs" / ".full-boot-attempts"
    assert "not serving" not in out, f"probe reported not-serving on a 200: {out}"
    assert not counter.exists()


def test_seeded_counter_is_removed_when_serving(tmp_path):
    bindir_seed = tmp_path / "fatroot" / ".gadnet-logs"
    bindir_seed.mkdir(parents=True, exist_ok=True)
    counter = bindir_seed / ".full-boot-attempts"
    counter.write_text("4\n", encoding="utf-8")

    out, _ = _run(tmp_path, marker=True, curl_body="echo 200\n")
    assert "not serving" not in out
    assert not counter.exists(), (
        "a serving device kept its failed-boot counter; five reboots would "
        "promote a stale backup overlay"
    )


def test_non_200_is_reported_with_its_reason(tmp_path):
    out, _ = _run(tmp_path, marker=True, curl_body="echo 503\n")
    assert "not serving" in out
    assert "503" in out, f"reason not surfaced: {out}"


def test_missing_openrc_marker_is_distinguishable_from_a_failed_probe(tmp_path):
    out, argv_log = _run(tmp_path, marker=False, curl_body="echo 200\n")
    assert "not serving" in out
    assert (
        "OpenRC" in out
    ), f"a missing marker and a failed probe log the same line: {out}"
    assert not argv_log.exists(), "curl ran even though OpenRC reports gadnet stopped"


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__])
