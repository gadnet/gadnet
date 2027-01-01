from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
APK_SCRIPT = REPO / "router/scripts/maintenance/gadnet-apk-update.sh"
STATE_LIB = REPO / "scripts/lib/update-state.sh"

pytestmark = pytest.mark.skipif(
    shutil.which("sh") is None or os.name == "nt",
    reason="needs a POSIX sh and POSIX file modes",
)

BEFORE = "libcrypto3-3.5.0-r0\nopenssl-3.5.0-r0\nunbound-1.25.2-r0\n"
AFTER = "libcrypto3-3.5.1-r0\nopenssl-3.5.1-r0\nunbound-1.25.2-r0\n"
SIMULATE = (
    "Upgrading libcrypto3 (3.5.0-r0 -> 3.5.1-r0)\n"
    "Upgrading openssl (3.5.0-r0 -> 3.5.1-r0)\n"
    "OK: 512 MiB in 240 packages\n"
)
WORLD = "alpine-base\nopenssl\nunbound\n"

APK_STUB = r"""#!/bin/sh
S="$APK_STUB"
case "$1" in
  info) cat "$S/installed" ;;
  update|index) exit 0 ;;
  fetch)
    shift; rec=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --recursive|-R) rec=1; shift ;;
        --output) out="$2"; shift 2 ;;
        *) break ;;
      esac
    done
    # apk-tools 3: a plain `fetch name=ver` never matches (query.c strcmp()s
    # the bare name against the raw argument); only --recursive honours it.
    for spec in "$@"; do
      case "$spec" in *=*)
        [ "$rec" = 1 ] || { echo "${spec%%=*}: unable to select package (or its dependencies)"; exit 99; } ;;
      esac
    done
    for spec in "$@"; do
      n=${spec%%=*}; v=${spec#*=}
      : > "$out/$n-$v.apk"
    done ;;
  upgrade)
    case " $* " in
      *" --simulate "*) cat "$S/simulate" ;;
      *)
        [ -f "$S/upgrade_installs" ] && cp "$S/after" "$S/installed"
        exit "$(cat "$S/upgrade_rc" 2>/dev/null || echo 0)" ;;
    esac ;;
  add)
    shift 4
    printf '%s\n' "$@" >> "$APK_WORLD_FILE"
    rc=$(cat "$S/add_rc" 2>/dev/null || echo 0)
    [ "$rc" = 0 ] && cp "$S/before" "$S/installed"
    exit "$rc" ;;
esac
exit 0
"""


@dataclass
class Rig:
    tmp: Path
    env: dict[str, str]
    stub: Path
    world: Path
    proc: Path
    calls: Path

    def run(self) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["sh", APK_SCRIPT.as_posix()],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
            env=self.env,
        )

    def state(self) -> dict:
        return json.loads(
            (self.tmp / "staging" / "state.json").read_text(encoding="utf-8")
        )

    def log(self) -> str:
        return (self.tmp / "root" / "log" / "security-updates.log").read_text(
            encoding="utf-8"
        )

    def stale(self, pid: int, comm: str, mapping: str) -> None:
        d = self.proc / str(pid)
        d.mkdir(parents=True)
        (d / "comm").write_text(comm + "\n", encoding="utf-8")
        (d / "maps").write_text(
            f"7f00-7f10 r-xp 00000000 b3:02 1   {mapping}\n", encoding="utf-8"
        )


def _exe(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    stub = tmp_path / "apkstub"
    stub.mkdir()
    (stub / "installed").write_text(BEFORE, encoding="utf-8")
    (stub / "before").write_text(BEFORE, encoding="utf-8")
    (stub / "after").write_text(AFTER, encoding="utf-8")
    (stub / "simulate").write_text(SIMULATE, encoding="utf-8")
    (stub / "upgrade_installs").write_text("", encoding="utf-8")

    world = tmp_path / "world"
    world.write_text(WORLD, encoding="utf-8")

    home = tmp_path / "gadnet"
    (home / "scripts" / "lib").mkdir(parents=True)
    shutil.copy(STATE_LIB, home / "scripts" / "lib" / "update-state.sh")
    for p in (home / "scripts" / "lib", home / "scripts" / "lib" / "update-state.sh"):
        p.chmod(0o755)

    svc_states = tmp_path / "svc"
    svc_states.mkdir()
    for svc in ("unbound", "redis"):
        (svc_states / svc).write_text("up\n", encoding="utf-8")
    initd = tmp_path / "init.d"
    initd.mkdir()
    _exe(initd / "unbound", "#!/sbin/openrc-run\n")

    calls = tmp_path / "calls"
    _exe(bindir / "apk", APK_STUB)
    _exe(
        bindir / "rc-service",
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{calls.as_posix()}"\n'
        '[ "$2" = "status" ] || exit 0\n'
        f'[ -f "{svc_states.as_posix()}/$1" ] && exit 0\n'
        "exit 3\n",
    )
    _exe(
        bindir / "wget",
        f'#!/bin/sh\n[ -f "{stub.as_posix()}/unhealthy" ] && exit 4\nexit 0\n',
    )
    _exe(bindir / "redis-cli", "#!/bin/sh\necho PONG\n")
    _exe(bindir / "dig", "#!/bin/sh\necho ';; ->>HEADER<<- status: NOERROR'\n")
    for name in ("logger", "nslookup"):
        _exe(bindir / name, "#!/bin/sh\nexit 0\n")

    idx = tmp_path / "idx"
    idx.mkdir()
    (idx / "APKINDEX.00.tar.gz").write_bytes(b"")
    modules = tmp_path / "modules"
    (modules / os.uname().release).mkdir(parents=True)
    proc = tmp_path / "proc"
    proc.mkdir()

    env = dict(os.environ)
    env.pop("GADNET_APK_UPDATE_LIB_ONLY", None)
    env.update(
        {
            "PATH": f"{bindir.as_posix()}{os.pathsep}{env.get('PATH', '')}",
            "APK_STUB": stub.as_posix(),
            "GADNET_HOME": home.as_posix(),
            "UPDATE_STAGING_DIR": (tmp_path / "staging").as_posix(),
            "UPDATE_ROOT_STAGING_DIR": (tmp_path / "root").as_posix(),
            "APK_INDEX_DIRS": idx.as_posix(),
            "APK_WORLD_FILE": world.as_posix(),
            "APK_PROC_ROOT": proc.as_posix(),
            "APK_INITD_DIR": initd.as_posix(),
            "APK_MODULES_ROOT": modules.as_posix(),
            "APK_HEALTH_REDIS_CREDENTIALS": "/nonexistent/config.env",
            "APK_HEALTH_SERVICES": "unbound redis",
            "APK_RESTART_MAP": "openssl:unbound,sshd libcrypto3:unbound,sshd",
            "APK_REBOOT_REQUIRED_PACKAGES": "musl busybox",
            "UPDATE_AUTO_REBOOT": "false",
            "SECURITY_UPDATES_ENABLED": "true",
            "APK_BACKGROUND_UPGRADE": "true",
        }
    )
    return Rig(tmp=tmp_path, env=env, stub=stub, world=world, proc=proc, calls=calls)


def test_failed_upgrade_that_installed_nothing_is_not_no_updates(rig: Rig) -> None:
    (rig.stub / "upgrade_installs").unlink()
    (rig.stub / "upgrade_rc").write_text("1", encoding="utf-8")
    result = rig.run()
    assert result.returncode == 5, result.stdout + result.stderr
    state = rig.state()
    assert state["apk_last_result"] == "upgrade_failed"
    assert "exited 1" in state["apk_last_error"]
    assert "openssl" in state["apk_last_error"]


def test_by_default_the_night_only_reports_what_is_waiting(rig: Rig) -> None:
    del rig.env["APK_BACKGROUND_UPGRADE"]
    installed = (rig.stub / "installed").read_text(encoding="utf-8")
    result = rig.run()
    assert result.returncode == 0, result.stdout + result.stderr + rig.log()
    state = rig.state()
    assert state["apk_last_result"] == "available"
    assert "openssl" in state["apk_available"].split()
    assert state["apk_changed"] == ""
    assert (rig.stub / "installed").read_text(encoding="utf-8") == installed
    assert rig.world.read_text(encoding="utf-8") == WORLD
    assert list((rig.tmp / "root" / "apk" / "rollback").glob("*.apk"))
    calls = rig.calls.read_text(encoding="utf-8") if rig.calls.exists() else ""
    assert "restart" not in calls

    (rig.stub / "simulate").write_text("OK: 1 MiB\n", encoding="utf-8")
    assert rig.run().returncode == 0
    assert rig.state()["apk_last_result"] == "no_updates"
    assert rig.state()["apk_available"] == ""


def test_a_fix_the_release_brought_needs_no_mirror(rig: Rig) -> None:
    name = BEFORE.split(maxsplit=1)[0]
    own = Path(rig.env["GADNET_HOME"]) / "scripts" / "lib" / "security-apk"
    own.mkdir(mode=0o755)
    (own / f"{name}.apk").write_bytes(b"release copy")
    (own / f"{name}.apk").chmod(0o644)
    (own / "other-9-r9.apk").write_bytes(b"not installed")
    rig.run()
    kept = rig.tmp / "root" / "apk" / "rollback"
    assert (kept / f"{name}.apk").read_bytes() == b"release copy"
    assert not (kept / "other-9-r9.apk").exists()


def test_quiet_upgrade_race_is_still_no_updates(rig: Rig) -> None:
    (rig.stub / "upgrade_installs").unlink()
    result = rig.run()
    assert result.returncode == 0, result.stdout + result.stderr
    assert rig.state()["apk_last_result"] == "no_updates"


def test_successful_rollback_leaves_world_as_it_was(rig: Rig) -> None:
    (rig.stub / "unhealthy").write_text("", encoding="utf-8")
    apk = Path(rig.env["PATH"].split(os.pathsep)[0]) / "apk"
    apk.write_text(
        APK_STUB.replace(
            '[ "$rc" = 0 ] && cp "$S/before" "$S/installed"',
            '[ "$rc" = 0 ] && cp "$S/before" "$S/installed" && rm -f "$S/unhealthy"',
        ),
        encoding="utf-8",
    )
    result = rig.run()
    assert result.returncode == 1, result.stdout + result.stderr + rig.log()
    assert rig.state()["apk_last_result"] == "rolled_back"
    assert rig.world.read_text(encoding="utf-8") == WORLD
    assert "rollback version pins removed" in rig.log()


def test_failed_rollback_still_removes_the_pins_it_wrote(rig: Rig) -> None:
    (rig.stub / "unhealthy").write_text("", encoding="utf-8")
    (rig.stub / "add_rc").write_text("1", encoding="utf-8")
    result = rig.run()
    assert result.returncode == 3, result.stdout + result.stderr
    assert rig.state()["apk_last_result"] == "rollback_failed"
    assert rig.world.read_text(encoding="utf-8") == WORLD


def test_unmapped_process_on_old_libssl_requires_a_reboot(rig: Rig) -> None:
    rig.stale(4242, "gadnet-enforcer", "/usr/lib/libssl.so.3 (deleted)")
    result = rig.run()
    assert result.returncode == 0, result.stdout + result.stderr + rig.log()
    state = rig.state()
    assert state["apk_last_result"] == "ok"
    assert state["apk_reboot_required"] is True
    assert state["apk_stale_processes"] == "gadnet-enforcer"
    assert "still running on a replaced library: gadnet-enforcer" in rig.log()


def test_clean_upgrade_needs_no_reboot_and_skips_absent_services(rig: Rig) -> None:
    rig.stale(77, "redis-server", "/dev/zero (deleted)")
    result = rig.run()
    assert result.returncode == 0, result.stdout + result.stderr + rig.log()
    state = rig.state()
    assert state["apk_last_result"] == "ok"
    assert state["apk_reboot_required"] is False
    assert state["apk_stale_processes"] == ""
    assert state["apk_changed"].split() == ["libcrypto3", "openssl"]
    calls = rig.calls.read_text(encoding="utf-8").splitlines()
    assert "unbound restart" in calls
    assert "sshd restart" not in calls
    assert "sshd is not installed" in rig.log()


FETCH_BATCH_ABORT = r"""  fetch)
    shift; rec=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --recursive|-R) rec=1; shift ;;
        --output) out="$2"; shift 2 ;;
        *) break ;;
      esac
    done
    # apk-tools 3: a plain `fetch name=ver` never matches (query.c strcmp()s
    # the bare name against the raw argument); only --recursive honours it.
    for spec in "$@"; do
      case "$spec" in *=*)
        [ "$rec" = 1 ] || { echo "${spec%%=*}: unable to select package (or its dependencies)"; exit 99; } ;;
      esac
    done
    for spec in "$@"; do
      if grep -qx "${spec%%=*}" "$S/unresolvable" 2>/dev/null; then
        echo "ERROR: $spec: unable to select package" >&2
        exit 1
      fi
    done
    for spec in "$@"; do
      n=${spec%%=*}; v=${spec#*=}
      : > "$out/$n-$v.apk"
    done ;;
"""


def test_one_unresolvable_package_no_longer_costs_every_rollback(rig: Rig) -> None:
    before = BEFORE + "dropped-pkg-1.0-r0\n"
    (rig.stub / "installed").write_text(before, encoding="utf-8")
    (rig.stub / "before").write_text(before, encoding="utf-8")
    (rig.stub / "after").write_text(AFTER + "dropped-pkg-1.0-r0\n", encoding="utf-8")
    (rig.stub / "unresolvable").write_text("dropped-pkg\n", encoding="utf-8")
    apk = Path(rig.env["PATH"].split(os.pathsep)[0]) / "apk"
    start = APK_STUB.index("  fetch)")
    end = APK_STUB.index("  upgrade)")
    apk.write_text(
        APK_STUB[:start] + FETCH_BATCH_ABORT + APK_STUB[end:], encoding="utf-8"
    )

    result = rig.run()

    log = rig.log()
    assert result.returncode == 0, result.stdout + result.stderr + log
    assert rig.state()["apk_last_result"] == "ok", log
    assert "apk fetch (batch) failed" in log
    assert "ERROR: dropped-pkg=1.0-r0: unable to select package" in log
    assert "unresolvable: dropped-pkg=1.0-r0" in log
    assert "offline?" not in log
    rollback = rig.tmp / "root" / "apk" / "rollback"
    assert (rollback / "openssl-3.5.0-r0.apk").exists()
    assert not (rollback / "dropped-pkg-1.0-r0.apk").exists()


INDEX_UNUSABLE = r"""#!/bin/sh
S="$APK_STUB"
case "$1" in
  info) cat "$S/installed" ;;
  update) [ -f "$S/update_fails" ] && exit 1; : > "$S/updated" ;;
  index) exit 0 ;;
  policy) echo "$2 policy:" ;;
  fetch)
    shift; rec=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --recursive|-R) rec=1; shift ;;
        --output) out="$2"; shift 2 ;;
        *) break ;;
      esac
    done
    # apk-tools 3: a plain `fetch name=ver` never matches (query.c strcmp()s
    # the bare name against the raw argument); only --recursive honours it.
    for spec in "$@"; do
      case "$spec" in *=*)
        [ "$rec" = 1 ] || { echo "${spec%%=*}: unable to select package (or its dependencies)"; exit 99; } ;;
      esac
    done
    echo "$*" >> "$S/fetches"
    if [ ! -f "$S/updated" ]; then
      echo "ERROR: $1: unable to select package (or its dependencies)"
      exit 99
    fi
    for spec in "$@"; do
      n=${spec%%=*}; v=${spec#*=}
      : > "$out/$n-$v.apk"
    done ;;
  upgrade)
    case " $* " in
      *" --simulate "*) cat "$S/simulate" ;;
      *) cp "$S/after" "$S/installed" ;;
    esac ;;
esac
exit 0
"""


def _use_unusable_index(rig: Rig) -> None:
    apk = Path(rig.env["PATH"].split(os.pathsep)[0]) / "apk"
    apk.write_text(INDEX_UNUSABLE, encoding="utf-8")


def test_index_that_resolves_nothing_is_refreshed_and_retried(rig: Rig) -> None:
    _use_unusable_index(rig)

    result = rig.run()

    log = rig.log()
    assert result.returncode == 0, result.stdout + result.stderr + log
    assert "apk fetch resolved nothing from the local index" in log
    assert "APKINDEX.00.tar.gz" in log
    assert "apk policy libcrypto3: libcrypto3 policy:" in log
    assert "Index refreshed - retrying the fetch for 3 package(s)" in log
    assert "no rollback material for ANY" not in log
    rollback = rig.tmp / "root" / "apk" / "rollback"
    assert (rollback / "openssl-3.5.0-r0.apk").exists()
    assert rig.state()["apk_last_result"] == "ok", log


def test_per_package_fetch_checks_every_version_after_initial_refusals(
    rig: Rig,
) -> None:
    many = "".join(f"pkg{i:02d}-1.0-r0\n" for i in range(15))
    (rig.stub / "installed").write_text(many, encoding="utf-8")
    (rig.stub / "update_fails").write_text("", encoding="utf-8")
    _use_unusable_index(rig)

    result = rig.run()

    log = rig.log()
    assert result.returncode == 0, result.stdout + result.stderr + log
    fetches = (rig.stub / "fetches").read_text(encoding="utf-8").splitlines()
    assert len(fetches) == 16, fetches
    assert fetches[-1] == "pkg14=1.0-r0"
    assert "apk update failed - no retry" in log
    assert "no rollback material for ANY of the 15" in log


def _chown_recorder(rig: Rig) -> Path:
    log = rig.tmp / "chown-argv"
    _exe(
        Path(rig.env["PATH"].split(os.pathsep)[0]) / "chown",
        f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{log.as_posix()}"\nexit 0\n',
    )
    return log


def test_root_cron_creates_the_staging_dir_for_the_service(rig: Rig) -> None:
    argv = _chown_recorder(rig)

    rig.run()

    staging = rig.tmp / "staging"
    assert staging.is_dir()
    assert f"gadnet:gadnet {staging.as_posix()}" in argv.read_text(encoding="utf-8")


def test_a_symlinked_staging_dir_is_never_chowned(rig: Rig) -> None:
    argv = _chown_recorder(rig)
    target = rig.tmp / "elsewhere"
    target.mkdir()
    (rig.tmp / "staging").symlink_to(target, target_is_directory=True)

    rig.run()

    recorded = argv.read_text(encoding="utf-8") if argv.exists() else ""
    assert (rig.tmp / "staging").as_posix() not in recorded


def test_fetch_uses_recursive_because_apk3_ignores_plain_name_version(
    rig: Rig,
) -> None:
    result = rig.run()

    log = rig.log()
    assert result.returncode == 0, result.stdout + result.stderr + log
    assert "unable to select package" not in log
    assert "no rollback material" not in log
    rollback = rig.tmp / "root" / "apk" / "rollback"
    assert (rollback / "libcrypto3-3.5.0-r0.apk").exists()
