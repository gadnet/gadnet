from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_MAINT = _ROOT / "router" / "scripts" / "maintenance"
_OVERLAY_CHECK = _ROOT / "router" / "system" / "init.d" / "overlay-check"
_WRAPPER = _ROOT / "scripts" / "lib" / "lbu-commit-wrapper.sh"
_PRIV = _ROOT / "scripts" / "security" / "gadnet-priv.sh"
_SNAPSHOT_LIB = _ROOT / "scripts" / "lib" / "redis-snapshot.sh"
_SYSTEM_CONF = _ROOT / "config" / "system.conf"


@pytest.mark.parametrize(
    ("ssh", "s3", "expected"),
    [
        ("backup.example:/private-dir", "", "tier2=set, tier3=unset"),
        ("", "offsite:private-bucket", "tier2=unset, tier3=set"),
        (
            "backup.example:/private-dir",
            "offsite:private-bucket",
            "tier2=set, tier3=set",
        ),
    ],
)
def test_daily_warning_logs_only_destination_presence(tmp_path, ssh, s3, expected):
    shell = shutil.which("sh")
    if not shell:
        pytest.skip("POSIX shell unavailable")
    config = tmp_path / "system.conf"
    config.write_text(
        f'AUDIT_BACKUP_DESTINATION="{ssh}"\nAUDIT_BACKUP_S3_REMOTE="{s3}"\n',
        encoding="utf-8",
    )
    escrow = tmp_path / "escrow-completed"
    escrow.touch()
    result, record = _run_backup_warning(shell, tmp_path)
    assert expected in result.stdout
    assert "private-dir" not in result.stdout + result.stderr
    assert "private-bucket" not in result.stdout + result.stderr
    assert record == [
        "scheduled",
        "set" if ssh else "unset",
        "set" if s3 else "unset",
        "confirmed",
        "none",
    ]


def _run_backup_warning(shell, tmp_path, *arguments, home=None):
    status = tmp_path / "status-dir"
    script = (
        (_MAINT / "gadnet-backup-config-warn.sh")
        .read_text(encoding="utf-8")
        .replace("/etc/gadnet/system.conf", (tmp_path / "system.conf").as_posix())
        .replace(
            "/var/lib/gadnet/escrow-completed",
            (tmp_path / "escrow-completed").as_posix(),
        )
        .replace(
            "/var/lib/gadnet/audit-failover.jsonl",
            (tmp_path / "audit.jsonl").as_posix(),
        )
    )
    result = subprocess.run(
        [shell, "-s", "--", *arguments],
        env={
            "PATH": os.environ["PATH"],
            "BACKUP_WARN_STATUS_DIR": str(status),
            "GADNET_HOME": str(home or Path.cwd()),
            "AUDIT_FAILOVER_LIB": str(Path("scripts/lib/audit-failover.sh").resolve()),
        },
        input="logger() { printf '%s\\n' \"$*\"; }\n" + script,
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    path = status / ("manual-status" if arguments else "status")
    assert path.stat().st_mode & 0o777 == 0o644
    version, stamp, *record = path.read_text(encoding="ascii").split()
    assert version == "1" and int(stamp) > 0
    return result, record


@pytest.mark.parametrize(
    ("manual", "bad_config", "audit_blocked", "wanted"),
    [
        (True, False, False, ["manual", "unset", "unset", "unconfirmed", "skipped"]),
        (
            False,
            False,
            False,
            ["scheduled", "unset", "unset", "unconfirmed", "written"],
        ),
        (False, False, True, ["scheduled", "unset", "unset", "unconfirmed", "failed"]),
        (
            False,
            True,
            False,
            ["scheduled", "unknown", "unknown", "unconfirmed", "written"],
        ),
    ],
)
def test_daily_warning_distinguishes_audit_and_config_failures(
    tmp_path, manual, bad_config, audit_blocked, wanted
):
    shell = shutil.which("sh")
    if not shell:
        pytest.skip("POSIX shell unavailable")
    if bad_config:
        (tmp_path / "system.conf").write_text("X=1\n", encoding="ascii")
        library = tmp_path / "scripts" / "lib" / "load-system-conf.sh"
        library.parent.mkdir(parents=True)
        library.write_text("load_system_conf_file() { return 1; }\n", encoding="ascii")
    audit = tmp_path / "audit.jsonl"
    if audit_blocked:
        audit.mkdir()
    _, record = _run_backup_warning(
        shell,
        tmp_path,
        *(("--refresh-status",) if manual else ()),
        home=tmp_path if bad_config else None,
    )
    assert record == wanted
    if manual:
        assert not audit.exists()
    elif not audit_blocked:
        events = [
            json.loads(line)["event_type"]
            for line in audit.read_text(encoding="utf-8").splitlines()
        ]
        assert events == (
            ["backup_keys_not_escrowed"]
            if bad_config
            else ["backup_offsite_not_configured", "backup_keys_not_escrowed"]
        )


@pytest.mark.parametrize(("script", "tier"), [("remote", "ssh"), ("s3", "s3")])
def test_offsite_status_tracks_attempts_without_touching_a_busy_job(
    tmp_path, script, tier
):
    shell = shutil.which("sh")
    if not shell:
        pytest.skip("POSIX shell unavailable")
    config = tmp_path / "system.conf"
    config.touch()
    runtime = tmp_path / "runtime"
    backup = tmp_path / "script.sh"
    source = _MAINT / f"gadnet-redis-backup-{script}.sh"
    backup.write_text(
        source.read_text(encoding="utf-8")
        .replace("/etc/gadnet/system.conf", config.as_posix())
        .replace('LOCK_DIR="/run/gadnet-backup"', f'LOCK_DIR="{runtime.as_posix()}"'),
        encoding="utf-8",
    )
    secrets = tmp_path / "mock_input"
    secrets.touch()
    stage_library = tmp_path / "snapshots.sh"
    stage_library.write_text(
        'redis_snapshot_stage() { return "${STAGE_EXIT:-0}"; }\n'
        "redis_snapshot_seal() { BACKUP_SIGNED=no; }\n",
        encoding="utf-8",
    )
    binaries = tmp_path / "bin"
    binaries.mkdir()
    stubs = {
        "rsync": 'exit "${TRANSFER_EXIT:-0}"',
        "rclone": 'exit "${TRANSFER_EXIT:-0}"',
        "ssh": "exit 0",
        "redis-cli": "exit 0",
        "logger": "exit 0",
        "openssl": 'while [ "$1" != -out ]; do shift; done\n: > "$2"',
    }
    for command, body in stubs.items():
        stub = binaries / command
        stub.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        stub.chmod(0o700)

    status = tmp_path / "status"
    env = {
        "PATH": f"{binaries}{os.pathsep}{os.environ['PATH']}",
        "AUDIT_FAILOVER_LIB": str(Path("scripts/lib/audit-failover.sh").resolve()),
        "BACKUP_PYTHON": "sh",
        "BACKUP_STATUS_LIB": str(_ROOT / "scripts" / "lib" / "backup-status.sh"),
        "BACKUP_STATUS_DIR": str(status),
        "REDIS_SNAPSHOT_LIB": str(stage_library),
        "BACKUP_STAGING_DIR": str(tmp_path / "staging"),
        "REDIS_DATA_DIR": str(tmp_path),
        "REDIS_CONF": str(secrets),
        "AUDIT_BACKUP_DESTINATION": "backup.example:unused",
        "AUDIT_BACKUP_SSH_KEY": str(secrets),
        "AUDIT_BACKUP_KNOWN_HOSTS": str(secrets),
        "AUDIT_BACKUP_S3_REMOTE": "unused:bucket",
        "AUDIT_BACKUP_S3_RCLONE_CONFIG": str(secrets),
        "AUDIT_BACKUP_S3_RCLONE_KEY": str(secrets),
    }
    attempt = status / f"offsite-{tier}.json"
    success = status / f"offsite-{tier}-success.json"
    lock = runtime / f"redis-backup-{script}.lock"
    lock.mkdir(parents=True)

    def run(**settings):
        subprocess.run(
            [shell, str(backup)],
            env=env | settings,
            check=True,
            timeout=5,
            capture_output=True,
        )

    run()
    assert lock.is_dir() and not attempt.exists()
    lock.rmdir()
    run()
    prior_success = json.loads(success.read_text(encoding="utf-8"))
    assert prior_success["ok"] is True
    assert json.loads(attempt.read_text(encoding="utf-8"))["ok"] is True
    run(TRANSFER_EXIT="1")
    assert json.loads(attempt.read_text(encoding="utf-8"))["ok"] is False
    run(STAGE_EXIT="1")
    assert json.loads(attempt.read_text(encoding="utf-8"))["ok"] is False
    assert json.loads(success.read_text(encoding="utf-8")) == prior_success
    assert not lock.exists()


@pytest.mark.parametrize(
    ("have_key", "verify_exit", "scan_exit", "verification", "load", "passed"),
    [
        (True, 0, 0, "signed", "loaded", True),
        (False, 0, 0, "integrity_only", "loaded", True),
        (True, 2, 0, "failed", "not_checked", False),
        (True, 0, 1, "signed", "loaded", False),
    ],
)
def test_restore_smoketest_records_the_checks_that_ran(
    tmp_path, have_key, verify_exit, scan_exit, verification, load, passed
):
    shell = shutil.which("sh")
    if not shell:
        pytest.skip("POSIX shell unavailable")
    config = tmp_path / "fake.conf"
    sandbox = tmp_path / "sandbox"
    failover = tmp_path / "audit.jsonl"
    script = tmp_path / "smoketest.sh"
    src = _MAINT / "gadnet-backup-restore-smoketest.sh"
    script.write_text(
        src.read_text(encoding="utf-8")
        .replace("/etc/gadnet/system.conf", config.as_posix())
        .replace("/etc/conf.d/gadnet-backup-smoketest", config.as_posix())
        .replace(
            'SANDBOX_DIR="/run/gadnet-backup/smoketest"',
            f'SANDBOX_DIR="{sandbox.as_posix()}"',
        )
        .replace(
            'FAILOVER_PATH="/var/lib/gadnet/audit-failover.jsonl"',
            f'FAILOVER_PATH="{failover.as_posix()}"',
        ),
        encoding="utf-8",
    )
    config.touch()
    public_key = tmp_path / "public key.pem"
    if have_key:
        public_key.touch()
    manifest = tmp_path / "manifest.sh"
    manifest.write_text(
        'if [ "$1" = verify ]; then\n'
        '  case "$EXPECTED_MODE" in\n'
        '    signed) [ "$#" = 4 ] && [ "$3" = --pubkey ] && [ "$4" = "$BACKUP_SLHDSA_PUB_KEY_PATH" ] || exit 3 ;;\n'
        '    *) [ "$3" = --allow-unsigned ] || exit 3 ;;\n'
        "  esac\n"
        '  exit "$VERIFY_EXIT"\n'
        "fi\n"
        'case "$3" in snapshot_iso) echo 2025-01-08T13:14:15Z ;; *) exit 1 ;; esac\n',
        encoding="utf-8",
    )
    binaries = tmp_path / "bin"
    binaries.mkdir()
    stubs = {
        "rclone": 'case "$3" in lsd) echo 20250108 ;; copy) touch "$5/MANIFEST.json" ;; esac',
        "openssl": 'if [ "$1" = rand ]; then echo test-token; else while [ "$1" != -out ]; do shift; done; : > "$2"; fi',
        "redis-server": "exit 0",
        "redis-cli": 'if [ "$3" = PING ]; then echo PONG; else echo audit:example; exit "$SCAN_EXIT"; fi',
        "logger": "exit 0",
    }
    for command, body in stubs.items():
        stub = binaries / command
        stub.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        stub.chmod(0o700)

    status = tmp_path / "status"
    env = {
        "PATH": f"{binaries}{os.pathsep}{os.environ['PATH']}",
        "AUDIT_FAILOVER_LIB": str(Path("scripts/lib/audit-failover.sh").resolve()),
        "AUDIT_BACKUP_S3_REMOTE": "unused:bucket",
        "AUDIT_BACKUP_S3_RCLONE_CONFIG": str(config),
        "AUDIT_BACKUP_S3_RCLONE_KEY": str(config),
        "BACKUP_MANIFEST_TOOL": str(manifest),
        "BACKUP_PYTHON": shell,
        "BACKUP_SLHDSA_PUB_KEY_PATH": str(public_key),
        "BACKUP_STATUS_LIB": str(_ROOT / "scripts" / "lib" / "backup-status.sh"),
        "BACKUP_STATUS_DIR": str(status),
        "EXPECTED_MODE": "signed" if have_key else "unsigned",
        "VERIFY_EXIT": str(verify_exit),
        "SCAN_EXIT": str(scan_exit),
    }
    lock = sandbox.with_suffix(".lock")
    lock.mkdir()
    subprocess.run(
        [shell, str(script)], env=env, check=True, timeout=5, capture_output=True
    )
    assert lock.is_dir() and not status.exists()
    lock.rmdir()
    subprocess.run(
        [shell, str(script)], env=env, check=True, timeout=5, capture_output=True
    )

    record = json.loads((status / "restore-test.json").read_text(encoding="utf-8"))
    assert record["ok"] is passed
    assert (
        record["manifest_verification"] == verification
        and record["sandbox_redis"] == load
    )
    assert record["snapshot_iso"] == ("" if verify_exit else "2025-01-08T13:14:15Z")
    assert not lock.exists()
    checkpoint = status / "restore-test-verified.json"
    if passed and have_key:
        retained = checkpoint.read_bytes()
        assert json.loads(retained) == record
        subprocess.run(
            [shell, str(script)],
            env={**env, "SCAN_EXIT": "1"},
            check=True,
            timeout=5,
            capture_output=True,
        )
        assert json.loads((status / "restore-test.json").read_bytes())["ok"] is False
        assert checkpoint.read_bytes() == retained
        public_key.unlink()
        subprocess.run(
            [shell, str(script)],
            env={**env, "EXPECTED_MODE": "unsigned"},
            check=True,
            timeout=5,
            capture_output=True,
        )
        assert checkpoint.read_bytes() == retained
    else:
        assert not checkpoint.exists()


def _code(path: Path) -> str:
    return "\n".join(
        line
        for line in path.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    )


def test_tiers_never_look_for_dump_rdb() -> None:
    for name in ("gadnet-redis-backup-remote.sh", "gadnet-redis-backup-s3.sh"):
        assert not re.search(r"dump\.rdb(?!\.sha256)", _code(_MAINT / name)), name
    assert "REDIS_DBFILENAME" in _code(_SNAPSHOT_LIB)


def test_snapshot_uses_the_user_that_may_bgsave() -> None:
    code = _code(_SNAPSHOT_LIB)
    assert '--user "$REDIS_BACKUP_USER"' in code
    assert "LASTSAVE" not in code
    assert "requirepass" not in code
    conf = _SYSTEM_CONF.read_text(encoding="utf-8")
    assert 'export REDIS_BACKUP_USER="gadnet-app"' in conf
    redis_sh = (_ROOT / "router/system/first-boot/lib/apps/redis.sh").read_text(
        encoding="utf-8"
    )
    assert re.search(r"^user gadnet-app on .*\+info \+bgsave$", redis_sh, re.MULTILINE)


def test_tiers_sign_the_staged_copy_not_the_live_dir() -> None:
    for name, tier in (
        ("gadnet-redis-backup-remote.sh", "ssh"),
        ("gadnet-redis-backup-s3.sh", "s3"),
    ):
        code = _code(_MAINT / name)
        assert 'redis_snapshot_stage "$STAGE"' in code, name
        assert f'redis_snapshot_seal "$STAGE" "{tier}"' in code, name
        assert '"${STAGE}/"' in code, name
        assert "> dump.rdb.sha256" not in code and "MANIFEST.sha256.tmp" not in code


def test_smoketest_no_longer_needs_jq() -> None:
    code = _code(_MAINT / "gadnet-backup-restore-smoketest.sh")
    assert "jq" not in code.split()
    assert "jq " not in code
    assert '"$BACKUP_MANIFEST_TOOL" verify' in code


def test_local_snapshot_is_sealed_after_every_mode() -> None:
    code = _code(_MAINT / "gadnet-backup.sh")
    for kind in ("LOGS", "CONFIG", "KEYS", "DATABASE", "DIAGNOSTICS", "FULL"):
        assert f'seal_backup_root "{kind}"' in code, kind
    assert "$REDIS_SOURCE/gadnet.rdb" not in code


def test_restore_tool_verifies_before_it_stops_anything() -> None:
    code = _code(_MAINT / "gadnet-backup-restore.sh")
    first_verify = code.index("verify_snapshot\nrc=$?")
    assert first_verify < code.index("svc stop redis")
    assert first_verify < code.index('mv "${REDIS_DATA_DIR}/${REDIS_DBFILENAME}"')
    assert "--allow-unsigned" in code


def test_restore_tool_is_installed_and_refreshed() -> None:
    fin = (_ROOT / "router/system/first-boot/lib/lbu/finalization.sh").read_text(
        encoding="utf-8"
    )
    assert '"gadnet-backup-restore.sh:' in fin
    ust = (_ROOT / "scripts/lib/update-state.sh").read_text(encoding="utf-8")
    assert " gadnet-backup-restore.sh " in ust


def test_overlay_check_reads_enforce_mode_from_system_conf() -> None:
    code = _code(_OVERLAY_CHECK)
    assert "_oc_load_sig_conf()" in code
    start = code.index("start() {")
    assert "_oc_load_sig_conf" in code[start : start + 400]
    assert ". /etc/gadnet/system.conf" not in code


def test_boot_loop_rollback_does_not_promote_a_copy_of_the_live_overlay() -> None:
    code = _code(_OVERLAY_CHECK)
    picker = code[code.index("_oc_pick_rollback_source() {") :]
    picker = picker[: picker.index("\n}\n")]
    assert picker.index("backup.apkovl.tar.gz.1") < picker.index(
        '"$dir/backup.apkovl.tar.gz"'
    )
    assert "cmp -s" in picker
    assert '_fb_backup="$(_oc_pick_rollback_source "$_fb_live")"' in code


def test_both_commit_paths_keep_a_previous_generation() -> None:
    priv = _code(_PRIV)
    assert 'mv -f -- "$_gp_b" "$_gp_b.1"' in priv
    assert priv.index('mv -f -- "$_gp_b" "$_gp_b.1"') < priv.index(
        'fat_atomic_install "$TARGET" "$_gp_backup_dir/backup.apkovl.tar.gz"'
    )
    wrapper = _code(_WRAPPER)
    assert 'fat_atomic_install "$BACKUP_FILE" "$BACKUP_FILE.1"' in wrapper


def test_wrapper_signs_prev_so_heal_keeps_the_signature() -> None:
    wrapper = _code(_WRAPPER)
    assert (
        '_prev_sig="${OVERLAY_FILE}${LBU_APKOVL_PREV_SUFFIX}${LBU_APKOVL_SIG_SUFFIX}"'
        in wrapper
    )
    assert 'fat_atomic_install "$OVERLAY_SIG_FILE" "$_prev_sig"' in wrapper


def test_escrow_bundle_carries_what_the_dr_procedure_needs() -> None:
    code = _code(_MAINT / "gadnet-key-escrow.sh")
    for item in (
        "/etc/gadnet/ca/.keypass",
        "/etc/gadnet/config.env",
        "/etc/gadnet/ca/pq",
        "/etc/gadnet-fedkey",
        "/etc/machine-id",
        "$BACKUP_SLHDSA_PUB",
        "$BACKUP_SLHDSA_PRIV",
    ):
        assert item in code, item


def test_wrapper_rotation_drops_a_stale_generation_sidecar() -> None:
    wrapper = _code(_WRAPPER)
    assert 'rm -f "$BACKUP_FILE.1${LBU_APKOVL_SIG_SUFFIX}"' in wrapper
    assert 'rm -f "$BACKUP_FILE.2${LBU_APKOVL_SIG_SUFFIX}"' in wrapper


def test_restore_stops_redis_before_rolling_back() -> None:
    code = _code(_MAINT / "gadnet-backup-restore.sh")
    body = code[code.index("restore_failed() {") :]
    body = body[: body.index("\n}\n")]
    assert body.index("svc stop redis") < body.index('rm -rf "${REDIS_DATA_DIR:?}')
    assert code.index('mkdir "$ASIDE"') < code.index("svc stop gadnet-worker")
