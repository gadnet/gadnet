from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_HOOK = _REPO_ROOT / "router" / "scripts" / "network" / "dhcp-hook.sh"


def _bash() -> str | None:
    if sys.platform == "win32":
        for base in filter(
            None, (os.environ.get("PROGRAMFILES"), os.environ.get("PROGRAMW6432"))
        ):
            for rel in ("Git/usr/bin/bash.exe", "Git/bin/bash.exe"):
                candidate = Path(base) / rel
                if candidate.is_file():
                    return str(candidate)
        found = shutil.which("bash")
        if found and "system32" not in found.lower():
            return found
        return None
    return shutil.which("bash")


_BASH = _bash()
pytestmark = pytest.mark.skipif(
    _BASH is None, reason="bash required to execute the hook"
)


def _env(tmp_path: Path, curl_code: str) -> tuple[dict[str, str], Path, Path]:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    argv_log = tmp_path / "curl-argv.txt"
    curl = bindir / "curl"
    curl.write_text(
        "#!/bin/sh\n"
        "payload=''\n"
        'while [ $# -gt 0 ]; do case "$1" in -d) payload="$2"; shift ;; esac; shift; done\n'
        f'printf "%s\\n" "$payload" >> "{argv_log}"\n'
        f'printf "ok\\nHTTP_CODE:{curl_code}\\n"\n',
        encoding="utf-8",
        newline="\n",
    )
    curl.chmod(0o755)
    ip = bindir / "ip"
    ip.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")
    ip.chmod(0o755)
    sleep = bindir / "sleep"
    sleep.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")
    sleep.chmod(0o755)

    spool = tmp_path / "spool"
    env = dict(os.environ)
    env["PATH"] = f"{bindir}{os.pathsep}{env['PATH']}"
    env["DHCP_HOOK_SPOOL_DIR_OVERRIDE"] = str(spool)
    env["DHCP_HOOK_LOG_FILE"] = str(tmp_path / "dhcp-hook.log")
    env["DHCP_EVENT_SPOOL_MAX_AGE_SECONDS"] = "900"
    env["DNSMASQ_INTERFACE"] = "br-lan"
    env["GADNET_API_URL"] = "https://127.0.0.1:8443"
    return env, argv_log, spool


def _run(env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    assert _BASH is not None
    return subprocess.run(
        [_BASH, str(_HOOK), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )


def _payloads(argv_log: Path) -> list[str]:
    return (
        argv_log.read_text(encoding="utf-8").splitlines() if argv_log.exists() else []
    )


@pytest.mark.parametrize("curl_code", ["000", "503"])
def test_unacknowledged_event_is_spooled(tmp_path: Path, curl_code: str):
    env, argv_log, spool = _env(tmp_path, curl_code=curl_code)
    proc = _run(env, "add", "08:be:ac:00:53:87", "192.168.1.5", "BRAVO")
    assert proc.returncode == 0, proc.stderr
    files = sorted(spool.glob("*.json"))
    assert len(files) == 1, "the event must be spooled, not dropped"
    assert '"mac_address":"08:be:ac:00:53:87"' in files[0].read_text(encoding="utf-8")
    assert len(_payloads(argv_log)) == 4


def test_spool_is_replayed_before_the_live_event_then_emptied(tmp_path: Path):
    env, argv_log, spool = _env(tmp_path, curl_code="000")
    _run(env, "add", "08:be:ac:00:53:87", "192.168.1.5", "BRAVO")
    _run(env, "add", "56:6d:4d:11:22:33", "192.168.1.6", "phone")
    assert len(sorted(spool.glob("*.json"))) == 2
    argv_log.unlink()

    env_ok, _, _ = _env(tmp_path, curl_code="200")
    proc = _run(env_ok, "old", "08:be:ac:00:53:87", "192.168.1.5", "BRAVO")
    assert proc.returncode == 0, proc.stderr
    posted = _payloads(argv_log)
    assert len(posted) == 3, posted
    assert '"action":"add"' in posted[0] and "08:be:ac" in posted[0]
    assert '"action":"add"' in posted[1] and "56:6d:4d" in posted[1]
    assert '"action":"old"' in posted[2]
    assert list(spool.glob("*.json")) == []


def test_drain_replays_without_an_event(tmp_path: Path):
    env, argv_log, spool = _env(tmp_path, curl_code="000")
    _run(env, "add", "08:be:ac:00:53:87", "192.168.1.5", "BRAVO")
    (entry,) = spool.glob("*.json")
    original = json.loads(entry.read_text(encoding="utf-8"))
    if sys.platform == "linux":
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        assert re.fullmatch(rf"{boot_id}:[0-9]+\.[0-9]{{2}}", original["event_stamp"])
    assert all(json.loads(payload) == original for payload in _payloads(argv_log))
    argv_log.unlink()

    env_ok, _, _ = _env(tmp_path, curl_code="200")
    proc = _run(env_ok, "--drain")
    assert proc.returncode == 0, proc.stderr
    assert [json.loads(payload) for payload in _payloads(argv_log)] == [original]
    assert list(spool.glob("*.json")) == []


def test_stale_spool_entries_are_dropped_not_replayed(tmp_path: Path):
    env, argv_log, spool = _env(tmp_path, curl_code="000")
    _run(env, "add", "08:be:ac:00:53:87", "192.168.1.5", "BRAVO")
    (entry,) = spool.glob("*.json")
    old = time.time() - 2000
    os.utime(entry, (old, old))
    argv_log.unlink()

    env_ok, _, _ = _env(tmp_path, curl_code="200")
    _run(env_ok, "--drain")
    assert _payloads(argv_log) == [], "a 33-minute-old lease event was replayed"
    assert list(spool.glob("*.json")) == []


def test_replay_stops_at_the_first_refusal_and_keeps_order(tmp_path: Path):
    env, argv_log, spool = _env(tmp_path, curl_code="000")
    _run(env, "add", "08:be:ac:00:53:87", "192.168.1.5", "BRAVO")
    _run(env, "del", "08:be:ac:00:53:87", "192.168.1.5", "BRAVO")
    assert len(list(spool.glob("*.json"))) == 2
    _run(env, "--drain")
    assert (
        len(list(spool.glob("*.json"))) == 2
    ), "nothing may be dropped while the API is down"


def test_failed_connect_logs_curl_rc_not_a_glued_code(tmp_path: Path):
    env, _, _ = _env(tmp_path, curl_code="000")
    (tmp_path / "bin" / "curl").write_text(
        '#!/bin/sh\nprintf "\nHTTP_CODE:000"\nexit 7\n',
        encoding="utf-8",
        newline="\n",
    )
    proc = _run(env, "add", "08:be:ac:00:53:87", "192.168.1.5", "BRAVO")
    assert proc.returncode == 0, proc.stderr
    log = (tmp_path / "dhcp-hook.log").read_text(encoding="utf-8")
    assert "000ERROR" not in log
    assert "HTTP 000 (curl rc=7)" in log
