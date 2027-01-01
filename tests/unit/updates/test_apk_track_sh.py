from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import NamedTuple

import pytest

APK_SCRIPT = Path("router/scripts/maintenance/gadnet-apk-update.sh").resolve()

pytestmark = pytest.mark.skipif(
    shutil.which("sh") is None, reason="POSIX sh unavailable on this host"
)


def _sh(
    script: str,
    *,
    stdin: str = "",
    extra_path: Path | None = None,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["GADNET_APK_UPDATE_LIB_ONLY"] = "1"
    env.setdefault("APK_HEALTH_REDIS_CREDENTIALS", "/nonexistent/config.env")
    env.update(extra_env or {})
    if extra_path is not None:
        env["PATH"] = f"{extra_path.as_posix()}{os.pathsep}{env.get('PATH', '')}"

    body = f". '{APK_SCRIPT.as_posix()}'\n{script}\n"
    return subprocess.run(
        ["sh", "-c", body],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        env=env,
    )


def _candidates(simulate_output: str) -> str:
    result = _sh("parse_upgrade_candidates", stdin=simulate_output)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


APK2_OUTPUT = """(1/3) Upgrading busybox (1.36.1-r5 -> 1.36.1-r6)
(2/3) Upgrading openssl (3.5.0-r0 -> 3.5.1-r0)
(3/3) Upgrading unbound (1.25.1-r0 -> 1.25.2-r0)
OK: 512 MiB in 240 packages
"""

APK3_OUTPUT = """Upgrading busybox (1.36.1-r5 -> 1.36.1-r6)
Upgrading openssl (3.5.0-r0 -> 3.5.1-r0)
Upgrading unbound (1.25.1-r0 -> 1.25.2-r0)
OK: 512 MiB in 240 packages
"""


def test_parses_apk_tools_2x_output() -> None:
    assert _candidates(APK2_OUTPUT) == "busybox openssl unbound"


def test_parses_apk_tools_3x_output() -> None:
    assert _candidates(APK3_OUTPUT) == "busybox openssl unbound"


def test_quiet_night_yields_nothing() -> None:
    assert _candidates("OK: 512 MiB in 240 packages\n") == ""


def test_installs_are_not_mistaken_for_upgrades() -> None:
    assert _candidates("(1/1) Installing curl (8.5.0-r0)\nOK: 241 packages\n") == ""


def test_a_malformed_line_never_yields_an_empty_package_name() -> None:
    assert _candidates("Upgrading\n") == ""


def test_unparseable_output_is_distinguishable_from_a_quiet_night() -> None:
    assert _candidates("Upgrading\n") == ""
    noisy = _sh(
        "if printf '%s\\n' \"$(cat)\" | grep -qi upgrading; then echo BROKEN; "
        "else echo QUIET; fi",
        stdin="Upgrading\n",
    )
    assert noisy.stdout.strip() == "BROKEN"

    quiet = _sh(
        "if printf '%s\\n' \"$(cat)\" | grep -qi upgrading; then echo BROKEN; "
        "else echo QUIET; fi",
        stdin="OK: 240 packages\n",
    )
    assert quiet.stdout.strip() == "QUIET"


class FakeBin(NamedTuple):

    bindir: Path
    states: Path

    def set_running(self, *services: str) -> None:
        for existing in self.states.iterdir():
            existing.unlink()
        for svc in services:
            (self.states / svc).write_text("up\n", encoding="utf-8")


@pytest.fixture
def fake_bin(tmp_path: Path) -> FakeBin:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    states = tmp_path / "svc"
    states.mkdir()

    (bindir / "rc-service").write_text(
        "#!/bin/sh\n"
        '[ "$2" = "status" ] || exit 0\n'
        f'[ -f "{states.as_posix()}/$1" ] && exit 0\n'
        "exit 3\n",
        encoding="utf-8",
    )
    for name in ("wget", "nslookup", "logger"):
        (bindir / name).write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (bindir / "redis-cli").write_text("#!/bin/sh\necho PONG\n", encoding="utf-8")
    (bindir / "dig").write_text(
        "#!/bin/sh\necho ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1'\n",
        encoding="utf-8",
    )
    for entry in bindir.iterdir():
        entry.chmod(0o755)

    return FakeBin(bindir=bindir, states=states)


def test_gate_fails_when_a_service_that_was_running_is_now_down(
    fake_bin: FakeBin,
) -> None:
    fake_bin.set_running("redis", "gadnet")
    result = _sh(
        'composite_health_ok "unbound redis gadnet"; echo rc=$?',
        extra_path=fake_bin.bindir,
    )
    assert "rc=1" in result.stdout, result.stdout + result.stderr


def test_gate_passes_when_everything_that_was_running_still_is(
    fake_bin: FakeBin,
) -> None:
    fake_bin.set_running("unbound", "redis", "gadnet")
    result = _sh(
        'composite_health_ok "unbound redis gadnet"; echo rc=$?',
        extra_path=fake_bin.bindir,
    )
    assert "rc=0" in result.stdout, result.stdout + result.stderr


def test_a_service_that_was_already_down_is_not_held_against_the_upgrade(
    fake_bin: FakeBin,
) -> None:
    fake_bin.set_running("redis")
    result = _sh('composite_health_ok "redis"; echo rc=$?', extra_path=fake_bin.bindir)
    assert "rc=0" in result.stdout, result.stdout + result.stderr


def test_snapshot_reports_only_the_services_that_are_up(
    fake_bin: FakeBin,
) -> None:
    fake_bin.set_running("redis", "gadnet")
    result = _sh("running_services_snapshot; echo", extra_path=fake_bin.bindir)
    assert result.stdout.split() == ["redis", "gadnet"]


def test_have_local_apkindex_is_false_with_no_index_files(tmp_path: Path) -> None:
    empty = tmp_path / "cache"
    empty.mkdir()
    result = _sh(f"APK_INDEX_DIRS='{empty.as_posix()}' have_local_apkindex; echo rc=$?")
    assert "rc=1" in result.stdout, result.stdout + result.stderr


def test_have_local_apkindex_is_true_once_an_index_exists(tmp_path: Path) -> None:
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "APKINDEX.deadbeef.tar.gz").write_bytes(b"")
    result = _sh(f"APK_INDEX_DIRS='{cache.as_posix()}' have_local_apkindex; echo rc=$?")
    assert "rc=0" in result.stdout, result.stdout + result.stderr


def test_have_local_apkindex_checks_every_listed_dir(tmp_path: Path) -> None:
    first = tmp_path / "a"
    second = tmp_path / "b"
    first.mkdir()
    second.mkdir()
    (second / "APKINDEX.0123.tar.gz").write_bytes(b"")
    result = _sh(
        f"APK_INDEX_DIRS='{first.as_posix()} {second.as_posix()}' "
        "have_local_apkindex; echo rc=$?"
    )
    assert "rc=0" in result.stdout, result.stdout + result.stderr


def test_prefetch_fails_loudly_when_nothing_could_be_fetched(tmp_path: Path) -> None:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "apk").write_text(
        "#!/bin/sh\n"
        'case "$1" in\n'
        "  info) printf 'busybox-1.37.0-r12\\nopenssl-3.5.0-r0\\n' ;;\n"
        "  fetch) exit 1 ;;\n"
        "  index) exit 0 ;;\n"
        "esac\nexit 0\n",
        encoding="utf-8",
    )
    (bindir / "apk").chmod(0o755)
    repo = tmp_path / "rollback"
    state = tmp_path / "state.json"
    result = _sh(
        f"ROLLBACK_REPO='{repo.as_posix()}'; STATE_FILE='{state.as_posix()}'; "
        f"LOG='{(tmp_path / 'log').as_posix()}'; "
        'ust_set() { printf \'%s\\n\' "$3" > "$1"; }; '
        "prefetch_rollback_apks; echo rc=$?",
        extra_path=bindir,
    )
    assert "rc=1" in result.stdout, result.stdout + result.stderr
    assert "no rollback material for ANY" in (tmp_path / "log").read_text(
        encoding="utf-8"
    )
    assert "all 2 packages excluded" in state.read_text(encoding="utf-8")


@pytest.mark.parametrize("missing_prefix", [0, 12])
def test_prefetch_retries_zero_exit_batch_that_writes_no_archives(
    tmp_path: Path,
    missing_prefix: int,
) -> None:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "apk").write_text(
        "#!/bin/sh\n"
        'case "$1" in\n'
        "  info) printf '"
        + "".join(f"aaa{i:02d}-1.0-r0\\n" for i in range(missing_prefix))
        + "alpha-1.0-r0\\nbeta-2.0-r0\\n' ;;\n"
        "  fetch) shift; shift; shift; out=$1; shift\n"
        '    [ "$#" -eq 1 ] || exit 0\n'
        '    case "$1" in aaa*) exit 0 ;; esac\n'
        '    n=${1%%=*}; v=${1#*=}; printf archive > "$out/$n-$v.apk" ;;\n'
        "esac\nexit 0\n",
        encoding="utf-8",
    )
    (bindir / "apk").chmod(0o755)
    repo = tmp_path / "rollback"
    result = _sh(
        f"ROLLBACK_REPO='{repo.as_posix()}'; ROOT_DIR='{tmp_path.as_posix()}'; "
        f"LOG='{(tmp_path / 'log').as_posix()}'; "
        "prefetch_rollback_apks; echo rc=$?",
        extra_path=bindir,
    )
    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert (repo / "alpha-1.0-r0.apk").is_file()
    assert (repo / "beta-2.0-r0.apk").is_file()
    assert f"files=0/{2 + missing_prefix}" in (tmp_path / "log").read_text()


PASSWORD = "s3cr=t/with+symbols"


def _auth_redis_cli(bindir: Path, argv_log: Path) -> None:
    (bindir / "redis-cli").write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{argv_log.as_posix()}"\n'
        f'if [ "${{REDISCLI_AUTH:-}}" = "{PASSWORD}" ]; then echo PONG; exit 0; fi\n'
        'if [ -n "${REDISCLI_AUTH:-}" ]; then\n'
        "  echo 'WRONGPASS invalid username-password pair or user is disabled.'\n"
        "  exit 1\n"
        "fi\n"
        "echo 'NOAUTH Authentication required.'\n"
        "exit 1\n",
        encoding="utf-8",
    )
    (bindir / "redis-cli").chmod(0o755)


def test_gate_authenticates_to_redis_from_config_env(
    fake_bin: FakeBin, tmp_path: Path
) -> None:
    argv_log = tmp_path / "argv"
    _auth_redis_cli(fake_bin.bindir, argv_log)
    creds = tmp_path / "config.env"
    creds.write_text(
        f"REDIS_HOST=127.0.0.1\nZT_DB_REDIS_PASSWORD={PASSWORD}\r\n", encoding="utf-8"
    )
    fake_bin.set_running("redis")
    result = _sh(
        'composite_health_ok "redis"; echo rc=$?',
        extra_path=fake_bin.bindir,
        extra_env={"APK_HEALTH_REDIS_CREDENTIALS": creds.as_posix()},
    )
    assert "rc=0" in result.stdout, result.stdout + result.stderr
    assert PASSWORD not in argv_log.read_text(encoding="utf-8")


def test_gate_falls_back_to_redis_password_key(
    fake_bin: FakeBin, tmp_path: Path
) -> None:
    _auth_redis_cli(fake_bin.bindir, tmp_path / "argv")
    creds = tmp_path / "config.env"
    creds.write_text(f'REDIS_PASSWORD="{PASSWORD}"\n', encoding="utf-8")
    fake_bin.set_running("redis")
    result = _sh(
        'composite_health_ok "redis"; echo rc=$?',
        extra_path=fake_bin.bindir,
        extra_env={"APK_HEALTH_REDIS_CREDENTIALS": creds.as_posix()},
    )
    assert "rc=0" in result.stdout, result.stdout + result.stderr


def test_gate_fails_when_authenticated_ping_is_refused(
    fake_bin: FakeBin, tmp_path: Path
) -> None:
    _auth_redis_cli(fake_bin.bindir, tmp_path / "argv")
    creds = tmp_path / "config.env"
    creds.write_text("ZT_DB_REDIS_PASSWORD=not-the-password\n", encoding="utf-8")
    fake_bin.set_running("redis")
    log = tmp_path / "log"
    result = _sh(
        f"LOG='{log.as_posix()}'; composite_health_ok \"redis\"; echo rc=$?",
        extra_path=fake_bin.bindir,
        extra_env={"APK_HEALTH_REDIS_CREDENTIALS": creds.as_posix()},
    )
    assert "rc=1" in result.stdout, result.stdout + result.stderr
    assert "WRONGPASS" in log.read_text(encoding="utf-8")


def test_without_a_credential_noauth_still_counts_as_alive(
    fake_bin: FakeBin, tmp_path: Path
) -> None:
    _auth_redis_cli(fake_bin.bindir, tmp_path / "argv")
    fake_bin.set_running("redis")
    result = _sh('composite_health_ok "redis"; echo rc=$?', extra_path=fake_bin.bindir)
    assert "rc=0" in result.stdout, result.stdout + result.stderr


def test_without_a_credential_a_dead_redis_still_fails(fake_bin: FakeBin) -> None:
    (fake_bin.bindir / "redis-cli").write_text(
        "#!/bin/sh\n"
        "echo 'Could not connect to Redis at 127.0.0.1:6379: Connection refused'\n"
        "exit 1\n",
        encoding="utf-8",
    )
    fake_bin.set_running("redis")
    result = _sh('composite_health_ok "redis"; echo rc=$?', extra_path=fake_bin.bindir)
    assert "rc=1" in result.stdout, result.stdout + result.stderr


def test_gate_asks_unbound_on_its_own_port(fake_bin: FakeBin, tmp_path: Path) -> None:
    argv_log = tmp_path / "dig-argv"
    (fake_bin.bindir / "dig").write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{argv_log.as_posix()}"\n'
        "echo ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 7'\n",
        encoding="utf-8",
    )
    fake_bin.set_running("unbound")
    result = _sh(
        'composite_health_ok "unbound"; echo rc=$?',
        extra_path=fake_bin.bindir,
        extra_env={"UNBOUND_PORT": "5353", "UNBOUND_HOST": "127.0.0.1"},
    )
    assert "rc=0" in result.stdout, result.stdout + result.stderr
    argv = argv_log.read_text(encoding="utf-8")
    assert "@127.0.0.1" in argv
    assert "-p 5353" in argv
    assert "localhost" in argv


def test_gate_fails_when_unbound_does_not_answer_even_if_dnsmasq_does(
    fake_bin: FakeBin,
) -> None:
    (fake_bin.bindir / "dig").write_text(
        "#!/bin/sh\n"
        "echo ';; connection timed out; no servers could be reached'\n"
        "exit 9\n",
        encoding="utf-8",
    )
    fake_bin.set_running("unbound")
    result = _sh(
        'composite_health_ok "unbound"; echo rc=$?', extra_path=fake_bin.bindir
    )
    assert "rc=1" in result.stdout, result.stdout + result.stderr


def test_gate_fails_on_servfail_from_unbound(fake_bin: FakeBin) -> None:
    (fake_bin.bindir / "dig").write_text(
        "#!/bin/sh\n" "echo ';; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 7'\n",
        encoding="utf-8",
    )
    fake_bin.set_running("unbound")
    result = _sh(
        'composite_health_ok "unbound"; echo rc=$?', extra_path=fake_bin.bindir
    )
    assert "rc=1" in result.stdout, result.stdout + result.stderr


def test_rollback_pins_are_removed_from_world(tmp_path: Path) -> None:
    root = tmp_path / "root"
    world = tmp_path / "world"
    original = "alpine-base\nopenssl\nunbound\n"
    world.write_text(original, encoding="utf-8")

    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "apk").write_text(
        "#!/bin/sh\n"
        '[ "$1" = add ] || exit 0\n'
        "shift 4\n"
        f'printf "%s\\n" "$@" >> "{world.as_posix()}"\n',
        encoding="utf-8",
    )
    (bindir / "apk").chmod(0o755)

    env = {
        "UPDATE_ROOT_STAGING_DIR": root.as_posix(),
        "APK_WORLD_FILE": world.as_posix(),
    }
    result = _sh(
        'printf "libcrypto3-3.5.0-r0\\nopenssl-3.5.0-r0\\n" > "${APK_DIR}/before.list"\n'
        "snapshot_apk_world; echo snap=$?\n"
        'rollback_packages "openssl libcrypto3"; echo rb=$?\n'
        'cp "$APK_WORLD" "${APK_DIR}/world.pinned"\n'
        "restore_apk_world; echo restore=$?",
        extra_path=bindir,
        extra_env=env,
    )
    assert "snap=0" in result.stdout, result.stdout + result.stderr
    assert "rb=0" in result.stdout, result.stdout + result.stderr
    pinned = (root / "apk" / "world.pinned").read_text(encoding="utf-8")
    assert "openssl=3.5.0-r0" in pinned and "libcrypto3=3.5.0-r0" in pinned
    assert "restore=0" in result.stdout, result.stdout + result.stderr
    assert world.read_text(encoding="utf-8") == original


def test_restore_without_a_snapshot_says_so(tmp_path: Path) -> None:
    root = tmp_path / "root"
    world = tmp_path / "world"
    world.write_text("openssl=3.5.0-r0\n", encoding="utf-8")
    log = tmp_path / "log"
    result = _sh(
        f"LOG='{log.as_posix()}'; restore_apk_world; echo rc=$?",
        extra_env={
            "UPDATE_ROOT_STAGING_DIR": root.as_posix(),
            "APK_WORLD_FILE": world.as_posix(),
        },
    )
    assert "rc=1" in result.stdout, result.stdout + result.stderr
    assert "no world snapshot" in log.read_text(encoding="utf-8")


def _proc(root: Path, pid: int, comm: str, *maps: str) -> None:
    d = root / str(pid)
    d.mkdir(parents=True)
    (d / "comm").write_text(comm + "\n", encoding="utf-8")
    (d / "maps").write_text("\n".join(maps) + "\n", encoding="utf-8")


def test_stale_scan_names_holders_of_replaced_libraries(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    _proc(
        proc,
        101,
        "sshd",
        "7f00-7f10 r-xp 00000000 b3:02 1234   /usr/lib/libcrypto.so.3 (deleted)",
    )
    _proc(
        proc,
        102,
        "unbound",
        "7f00-7f10 r-xp 00000000 b3:02 99   /usr/sbin/unbound (deleted)",
    )
    _proc(
        proc,
        103,
        "gadnet",
        "7f00-7f10 r-xp 00000000 b3:02 55   /usr/lib/libssl.so.3",
    )
    result = _sh("deleted_maps_holders", extra_env={"APK_PROC_ROOT": proc.as_posix()})
    assert result.stdout.split() == ["sshd", "unbound"], result.stderr


def test_stale_scan_ignores_deleted_memory_no_upgrade_replaced(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    _proc(
        proc,
        201,
        "redis-server",
        "7f00-7f10 rw-s 00000000 00:01 3   /dev/zero (deleted)",
        "7f20-7f30 rw-s 00000000 00:01 4   /memfd:jit (deleted)",
        "7f40-7f50 rw-s 00000000 00:01 5   /tmp/ffiXXXX (deleted)",
    )
    result = _sh("deleted_maps_holders", extra_env={"APK_PROC_ROOT": proc.as_posix()})
    assert result.stdout.strip() == "", result.stdout


def test_restart_skips_services_not_installed_or_not_running(
    fake_bin: FakeBin, tmp_path: Path
) -> None:
    calls = tmp_path / "calls"
    (fake_bin.bindir / "rc-service").write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{calls.as_posix()}"\n'
        '[ "$2" = "status" ] || exit 0\n'
        f'[ -f "{fake_bin.states.as_posix()}/$1" ] && exit 0\n'
        "exit 3\n",
        encoding="utf-8",
    )
    initd = tmp_path / "init.d"
    initd.mkdir()
    for svc in ("unbound", "hostapd", "avahi-daemon"):
        (initd / svc).write_text("#!/sbin/openrc-run\n", encoding="utf-8")
        (initd / svc).chmod(0o755)
    fake_bin.set_running("unbound")
    result = _sh(
        f"LOG='{(tmp_path / 'log').as_posix()}'; "
        'restart_mapped_services "unbound hostapd avahi-daemon sshd" " avahi-daemon"; '
        "echo rc=$?",
        extra_path=fake_bin.bindir,
        extra_env={"APK_INITD_DIR": initd.as_posix()},
    )
    assert "rc=0" in result.stdout, result.stdout + result.stderr
    restarted = [
        line.split()[0]
        for line in calls.read_text(encoding="utf-8").splitlines()
        if line.endswith(" restart")
    ]
    assert restarted == ["unbound", "avahi-daemon"]
