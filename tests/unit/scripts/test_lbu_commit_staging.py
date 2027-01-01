import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

WRAPPER = Path(__file__).resolve().parents[3] / "scripts/security/gadnet-priv.sh"


def wrapper_source():
    return (
        WRAPPER.read_text()
        .replace(
            '. "$(CDPATH= cd -- "$(dirname -- "$0")/../lib" && pwd)/lbu-package-workspace.sh"',
            f'. "{Path(__file__).resolve().parents[3] / "scripts/lib/lbu-package-workspace.sh"}"',
        )
        .replace(
            'lc_size_helper="$(dirname "$0")/../lib/lbu-size.sh"',
            f'lc_size_helper="{Path(__file__).resolve().parents[3] / "scripts/lib/lbu-size.sh"}"',
        )
    )


pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not hasattr(os, "geteuid") or os.geteuid() != 0,
    reason="needs an isolated root POSIX test host",
)


@pytest.fixture
def rig(tmp_path):
    binary = tmp_path / "bin"
    binary.mkdir()
    payload = tmp_path / "payload"
    payload.mkdir()
    (payload / "marker").write_text("valid")
    target = tmp_path / "host.apkovl.tar.gz"
    with tarfile.open(target, "w:gz") as tar:
        tar.add(payload / "marker", arcname="marker")
    log = tmp_path / "calls"
    stubs = {
        "lbu": f'#!/bin/sh\n[ "${{GADNET_LBU_STAGED_PACKAGE:-0}}" = 1 ] || exit 98\necho "$2" >> "{log}"\n[ "${{FAIL_PACKAGE:-0}}" = 0 ] || exit 1\ncase "$2" in /run/gadnet-priv/lbu-stage/*) [ "${{FAIL_RAM:-0}}" = 0 ] || {{ echo partial > "$2.new"; exit 1; }};; esac\ntar -czf "$2" -C "{payload}" .\n',
        "find": f'#!/bin/sh\necho "{target}"\n',
        "mount": '#!/bin/sh\n[ "$1" = -t ] || exit 1\nprintf "%s\\n" "$*" >> "$MOUNT_LOG"\n[ "${RAM_MOUNT:-0}" = 1 ]\n',
        "umount": '#!/bin/sh\necho "$*" >> "$UMOUNT_LOG"\n[ "${FAIL_UMOUNT:-0}" = 0 ]\n',
        "awk": '#!/bin/sh\ncase "$2" in /proc/meminfo) echo "${MEM_AVAILABLE:-0}";; /proc/self/mountinfo) echo "${EXISTING_MOUNT:-0}";; *) exec /usr/bin/awk "$@";; esac\n',
        "logger": '#!/bin/sh\nprintf "%s\\n" "$*" >> "$AUDIT_LOG"\n',
        "sync": "#!/bin/sh\nexit 0\n",
        "df": '#!/bin/sh\necho "Filesystem 1K-blocks Used Available Use% Mounted"\ncase "$1:$2" in -Pk:*) n=${FREE_BOOT:-1000000};; *:/tmp) n=${FREE_TMP:-1000000};; *) n=${FREE_DISK:-1000000};; esac\necho "test 2000000 0 $n 0% /"\n',
    }
    stubs["stat"] = (
        '#!/bin/sh\nif [ "${SINGLE_COPY_SUPPORTED:-0}" = 1 ] && [ "$1" = -f ]; then '
        'case "$4" in /run/gadnet-priv/lbu-stage) echo tmpfs;; *) echo ext2/ext3;; esac; '
        'else exec /usr/bin/stat "$@"; fi\n'
    )
    stubs["sha256sum"] = (
        '#!/bin/sh\nif [ "${SINGLE_COPY_SUPPORTED:-0}" = 1 ] && [ "$1" = "$(command -v lbu)" ]; then '
        'echo "ff439a358de43be229ee6773d1ee3fcab916cf17247b4cc066d48df9482ec84e  $1"; '
        'else exec /usr/bin/sha256sum "$@"; fi\n'
    )
    for name, body in stubs.items():
        path = binary / name
        path.write_text(body)
        path.chmod(0o755)
    env = dict(
        os.environ,
        PATH=f"{binary}:{os.environ['PATH']}",
        FAT_BOOT_MOUNT=str(tmp_path),
        MOUNT_LOG=str(tmp_path / "mounts"),
        UMOUNT_LOG=str(tmp_path / "unmounts"),
        AUDIT_LOG=str(tmp_path / "audit"),
    )
    return env, log, target


def run(rig, *, wrapper=None, **extra):
    env, _, _ = rig
    return subprocess.run(
        ["sh", str(wrapper or WRAPPER), "lbu_commit"],
        env={**env, **extra},
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_output_is_private_disk_staging_and_is_removed_after_success(rig):
    result = run(rig)
    assert result.returncode == 0, result.stderr
    _, log, target = rig
    staged = Path(log.read_text().strip())
    assert staged.parent == Path("/var/lib/gadnet-lbu-staging")
    assert staged.parent.stat().st_mode & 0o777 == 0o700
    assert not staged.exists() and not Path(str(staged) + ".new").exists()
    with tarfile.open(target) as tar:
        assert "./marker" in tar.getnames()


@pytest.mark.parametrize(
    "extra,error",
    [
        ({"FREE_DISK": "0"}, "insufficient staging space on disk"),
    ],
)
def test_space_preflight_refuses_without_starting_compression(rig, extra, error):
    result = run(rig, **extra)
    assert result.returncode != 0 and error in result.stderr
    assert not rig[1].exists()


def install_single_copy_vendor(rig):
    env, log, target = rig
    system_library = target.parent / "libalpine.sh"
    system_library.write_text('die() { echo "$*" >&2; exit 1; }\n')
    original_helper = WRAPPER.parents[1] / "lib/lbu-package-workspace.sh"
    helper = target.parent / "workspace.sh"
    helper.write_text(
        original_helper.read_text().replace(
            ". /usr/lib/libalpine.sh", f'. "{system_library}"'
        )
    )
    wrapper = target.parent / "wrapper.sh"
    wrapper.write_text(wrapper_source().replace(str(original_helper), str(helper)))
    vendor = Path(env["PATH"].split(os.pathsep)[0]) / "lbu"
    vendor.write_text(
        '#!/bin/sh\nset -e\n. "$LIBDIR/libalpine.sh"\ninit_tmpdir work\n'
        f'echo "$2" >> "{log}"\n'
        f'tar -czf "$work/${{2##*/}}" -C "{target.parent / "payload"}" .\n'
        'cp "$work/${2##*/}" "$2.new"\nmv "$2.new" "$2"\n'
    )
    return wrapper


def test_known_vendor_uses_one_archive_on_the_disk_fallback(rig):
    _, log, target = rig
    wrapper = install_single_copy_vendor(rig)
    with target.open("r+b") as previous:
        previous.truncate(1024 * 1024)
    result = run(rig, wrapper=wrapper, FREE_DISK="66560")
    assert (
        result.returncode != 0 and "insufficient staging space on disk" in result.stderr
    )
    result = run(rig, wrapper=wrapper, FREE_DISK="66560", SINGLE_COPY_SUPPORTED="1")
    assert result.returncode == 0, result.stderr
    with tarfile.open(target) as tar:
        assert "./marker" in tar.getnames()
    assert len(log.read_text().splitlines()) == 1


def test_failed_package_cleans_staging_without_replacing_media(rig):
    before = rig[2].read_bytes()
    result = run(rig, FAIL_PACKAGE="1")
    assert result.returncode != 0
    assert rig[2].read_bytes() == before
    for name in rig[1].read_text().splitlines():
        assert not Path(name).exists() and not Path(name + ".new").exists()


def test_boot_media_reserve_failure_keeps_existing_overlay_and_recovery_copies(rig):
    before = rig[2].read_bytes()
    backup = rig[2].parent / ".lbu-backup/backup.apkovl.tar.gz"
    backup.parent.mkdir()
    backup.write_bytes(before)
    result = run(rig, FREE_BOOT="524288")
    assert result.returncode != 0
    assert "insufficient boot media space" in result.stderr
    assert rig[2].read_bytes() == before
    assert backup.read_bytes() == before
    assert not Path(str(rig[2]) + ".new").exists()
    for name in rig[1].read_text().splitlines():
        assert not Path(name).exists()


def test_ram_success_is_bounded_private_separate_from_tmp_and_unmounted(rig):
    stub = Path(rig[0]["PATH"].split(":")[0]) / "lbu"
    stub.write_text(
        stub.read_text().replace(
            "#!/bin/sh\n",
            '#!/bin/sh\necho "$GADNET_LBU_WORK_ROOT" >> "$WORKSPACE_LOG"\n',
            1,
        )
    )
    rig[0]["WORKSPACE_LOG"] = str(rig[2].parent / "workspaces")
    result = run(rig, MEM_AVAILABLE="3145728", RAM_MOUNT="1")
    assert result.returncode == 0, result.stderr
    env, log, target = rig
    staged = Path(log.read_text().strip())
    assert staged.parent == Path("/run/gadnet-priv/lbu-stage")
    assert staged.parent.stat().st_mode & 0o777 == 0o700
    assert not staged.exists() and not Path(str(staged) + ".new").exists()
    assert Path(env["UMOUNT_LOG"]).read_text().splitlines() == [str(staged.parent)]
    mount = Path(env["MOUNT_LOG"]).read_text()
    assert "size=512m,nr_inodes=64,mode=0700,uid=0,gid=0,nosuid,nodev,noexec" in mount
    workspace = Path(Path(rig[0]["WORKSPACE_LOG"]).read_text().strip())
    assert workspace.is_relative_to(staged.parent)
    assert not workspace.exists()
    with tarfile.open(target) as tar:
        assert "./marker" in tar.getnames()


@pytest.mark.parametrize("memory", ["0", "3145727", "", "invalid"])
def test_low_or_unknown_real_memory_uses_disk_without_mount(rig, memory):
    result = run(rig, MEM_AVAILABLE=memory, RAM_MOUNT="1")
    assert result.returncode == 0, result.stderr
    assert Path(rig[1].read_text().strip()).parent == Path(
        "/var/lib/gadnet-lbu-staging"
    )
    assert not Path(rig[0]["MOUNT_LOG"]).exists()


def test_mount_failure_falls_back_to_disk(rig):
    result = run(rig, MEM_AVAILABLE="3145728")
    assert result.returncode == 0, result.stderr
    assert Path(rig[1].read_text().strip()).parent == Path(
        "/var/lib/gadnet-lbu-staging"
    )
    assert not Path(rig[0]["UMOUNT_LOG"]).exists()


def test_large_known_vendor_package_can_use_bounded_ram_with_the_disk_reserve(rig):
    with rig[2].open("r+b") as previous:
        previous.truncate(345 * 1024**2)
    args = {"MEM_AVAILABLE": "5200000", "RAM_MOUNT": "1", "FREE_DISK": "65536"}
    denied = run(rig, **args)
    assert denied.returncode != 0 and not rig[1].exists()

    wrapper = install_single_copy_vendor(rig)
    result = run(rig, wrapper=wrapper, SINGLE_COPY_SUPPORTED="1", **args)
    assert result.returncode == 0, result.stderr
    names = rig[1].read_text().splitlines()
    assert len(names) == 1
    assert Path(names[0]).parent == Path("/run/gadnet-priv/lbu-stage")
    assert "size=512m,nr_inodes=64" in Path(rig[0]["MOUNT_LOG"]).read_text()


def test_failed_ram_package_does_not_retry_on_a_disk_below_its_threshold(rig):
    before = rig[2].read_bytes()
    result = run(
        rig, MEM_AVAILABLE="3145728", RAM_MOUNT="1", FAIL_RAM="1", FREE_DISK="65536"
    )
    assert result.returncode != 0 and "disk fallback lacks space" in result.stderr
    assert rig[2].read_bytes() == before
    names = rig[1].read_text().splitlines()
    assert len(names) == 1
    assert not Path(names[0]).exists() and not Path(names[0] + ".new").exists()


def test_preexisting_mount_is_not_stacked_or_unmounted(rig):
    result = run(rig, MEM_AVAILABLE="3145728", RAM_MOUNT="1", EXISTING_MOUNT="1")
    assert result.returncode == 0, result.stderr
    assert not Path(rig[0]["MOUNT_LOG"]).exists()
    assert not Path(rig[0]["UMOUNT_LOG"]).exists()


def test_failed_ram_package_retries_disk_and_cleans_partial_output(rig):
    stub = Path(rig[0]["PATH"].split(":")[0]) / "lbu"
    stub.write_text(
        stub.read_text().replace(
            "#!/bin/sh\n",
            '#!/bin/sh\necho "$GADNET_LBU_WORK_ROOT" >> "$WORKSPACE_LOG"\n',
            1,
        )
    )
    rig[0]["WORKSPACE_LOG"] = str(rig[2].parent / "workspaces")
    result = run(rig, MEM_AVAILABLE="3145728", RAM_MOUNT="1", FAIL_RAM="1")
    assert result.returncode == 0, result.stderr
    names = rig[1].read_text().splitlines()
    assert len(names) == 2
    assert Path(names[0]).parent == Path("/run/gadnet-priv/lbu-stage")
    assert Path(names[1]).parent == Path("/var/lib/gadnet-lbu-staging")
    assert Path(rig[0]["UMOUNT_LOG"]).read_text().splitlines() == [
        str(Path(names[0]).parent)
    ]
    assert all(not Path(n).exists() and not Path(n + ".new").exists() for n in names)
    audit = Path(rig[0]["AUDIT_LOG"]).read_text()
    assert "package_attempt=1 staging=ram rc=1" in audit
    assert "package_attempt=2 staging=disk rc=0" in audit
    workspaces = Path(rig[0]["WORKSPACE_LOG"]).read_text().splitlines()
    assert len(workspaces) == 2
    for name, workspace in zip(names, workspaces):
        assert Path(workspace).is_relative_to(Path(name).parent)
        assert not Path(workspace).exists()


@pytest.mark.parametrize(
    "message,flag",
    [
        ("tar: var/lib/redis/SECRET: file changed as we read it", "source_redis=1"),
        ("tar: var/lib/gadnet/SECRET: file changed as we read it", "source_store=1"),
        ("tar: etc/SECRET: file changed as we read it", "source_config=1"),
        ("tar: var/log/SECRET: file changed as we read it", "source_logs=1"),
        ("cp: SECRET: No space left on device", "space=1"),
        ("tar: SECRET: Cannot stat: No such file or directory", "missing=1"),
        ("tar: SECRET: Permission denied", "permission=1"),
        ("tar: SECRET: Input/output error", "io=1"),
    ],
)
def test_package_diagnostic_classifies_without_logging_paths(rig, message, flag):
    stub = Path(rig[0]["PATH"].split(":")[0]) / "lbu"
    stub.write_text(
        stub.read_text().replace(
            "#!/bin/sh\n", '#!/bin/sh\nprintf "%s\\n" "$TEST_MESSAGE" >&2\n', 1
        )
    )
    result = run(rig, TEST_MESSAGE=message)
    assert result.returncode == 0, result.stderr
    assert message in result.stderr
    audit = Path(rig[0]["AUDIT_LOG"]).read_text()
    assert flag in audit and "SECRET" not in audit
    assert "diagnostic_ok=1" in audit
    assert not list(Path("/run/gadnet-priv").glob("lbu-diag.*"))


def test_diagnostic_prefix_is_bounded_and_excess_is_drained(rig):
    stub = Path(rig[0]["PATH"].split(":")[0]) / "lbu"
    stub.write_text(
        stub.read_text().replace(
            "#!/bin/sh\n",
            "#!/bin/sh\nhead -c 1048576 /dev/zero >&2\nprintf 'SECRET: No space left on device' >&2\n",
            1,
        )
    )
    result = run(rig)
    assert result.returncode == 0, result.stderr[-100:]
    assert len(result.stderr) >= 1048576
    audit = Path(rig[0]["AUDIT_LOG"]).read_text()
    assert "prefix_bytes=65536" in audit and "space=0" in audit
    assert "SECRET" not in audit
    assert not list(Path("/run/gadnet-priv").glob("lbu-diag.*"))


def test_diagnostics_preserve_nonstandard_failure_status_and_keep_old_media(rig):
    before = rig[2].read_bytes()
    stub = Path(rig[0]["PATH"].split(":")[0]) / "lbu"
    stub.write_text(stub.read_text().replace("exit 1", "exit 2"))
    result = run(rig, FAIL_PACKAGE="1")
    assert result.returncode != 0
    audit = Path(rig[0]["AUDIT_LOG"]).read_text()
    assert "package_attempt=1 staging=disk rc=2" in audit
    assert "package_attempt=2 staging=disk rc=2" in audit
    assert rig[2].read_bytes() == before
    assert not list(Path("/run/gadnet-priv").glob("lbu-diag.*"))


def test_failed_ram_unmount_does_not_promote_or_retry_package(rig):
    before = rig[2].read_bytes()
    result = run(
        rig, MEM_AVAILABLE="3145728", RAM_MOUNT="1", FAIL_RAM="1", FAIL_UMOUNT="1"
    )
    assert result.returncode != 0 and "cannot release RAM staging" in result.stderr
    assert len(rig[1].read_text().splitlines()) == 1
    assert rig[2].read_bytes() == before


def test_ram_does_not_bypass_disk_fallback_preflight(rig):
    result = run(rig, MEM_AVAILABLE="3145728", RAM_MOUNT="1", FREE_DISK="0")
    assert (
        result.returncode != 0 and "insufficient staging space on disk" in result.stderr
    )
    assert not rig[1].exists() and not Path(rig[0]["MOUNT_LOG"]).exists()


def test_large_previous_archive_uses_disk(rig):
    with rig[2].open("r+b") as target:
        target.truncate(393217 * 1024)
    result = run(rig, MEM_AVAILABLE="3145728", RAM_MOUNT="1")
    assert result.returncode == 0, result.stderr
    assert not Path(rig[0]["MOUNT_LOG"]).exists()
    assert Path(rig[1].read_text().strip()).parent == Path(
        "/var/lib/gadnet-lbu-staging"
    )


@pytest.mark.parametrize("unsafe", ["nonempty", "symlink", "owner"])
def test_unsafe_ram_directory_falls_back_without_touching_contents(
    rig, tmp_path, unsafe
):
    stage = Path("/run/gadnet-priv/lbu-stage")
    stage.mkdir(exist_ok=True, mode=0o700)
    assert not list(stage.iterdir())
    protected = tmp_path / "protected-dir"
    protected.mkdir()
    if unsafe == "symlink":
        stage.rmdir()
        stage.symlink_to(protected, target_is_directory=True)
    elif unsafe == "owner":
        os.chown(stage, 65534, 65534)
    else:
        (stage / "keep").write_text("keep")
    try:
        result = run(rig, MEM_AVAILABLE="3145728", RAM_MOUNT="1")
        assert result.returncode == 0, result.stderr
        assert not Path(rig[0]["MOUNT_LOG"]).exists()
        if unsafe == "nonempty":
            assert (stage / "keep").read_text() == "keep"
        assert not list(protected.iterdir())
    finally:
        if stage.is_symlink():
            stage.unlink()
        else:
            os.chown(stage, 0, 0)
            (stage / "keep").unlink(missing_ok=True)


@pytest.mark.parametrize("symlink", [False, True])
def test_only_regular_root_owned_legacy_output_is_removed(rig, tmp_path, symlink):
    legacy = Path("/tmp") / (os.uname().nodename + ".apkovl.tar.gz")
    assert not legacy.exists()
    protected = tmp_path / "protected"
    protected.write_bytes(b"keep")
    if symlink:
        legacy.symlink_to(protected)
    else:
        shutil.copyfile(protected, legacy)
    try:
        result = run(rig)
        assert result.returncode == 0, result.stderr
        assert legacy.is_symlink() if symlink else not legacy.exists()
        assert protected.read_bytes() == b"keep"
    finally:
        legacy.unlink(missing_ok=True)


@pytest.mark.parametrize(
    "message",
    [
        "tar: private: Permission denied",
        "tar: private: Input/output error",
        "tar: private: No space left on device",
        "tar: private: file changed as we read it",
        "package hook refused without a classified cause",
    ],
)
def test_failed_package_cannot_be_promoted_by_permissive_rebuild(
    rig, tmp_path, monkeypatch, message
):
    includes = tmp_path / "includes"
    includes.write_text("+" + str(tmp_path / "payload") + "\n")
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    wrapper = tmp_path / "wrapper.sh"
    wrapper.write_text(
        wrapper_source()
        .replace("/etc/apk/protected_paths.d/lbu.list", str(includes))
        .replace("/etc/lbu/pre-package.d/*", str(hooks / "*"))
    )
    monkeypatch.setattr(sys.modules[__name__], "WRAPPER", wrapper)
    stub = Path(rig[0]["PATH"].split(":")[0]) / "lbu"
    stub.write_text('#!/bin/sh\nprintf "%s\\n" "$TEST_MESSAGE" >&2\nexit 2\n')
    before = rig[2].read_bytes()
    result = run(rig, TEST_MESSAGE=message)
    assert result.returncode != 0, "Unsafe package failure was promoted by fallback"
    assert "rebuild_eligible=0" in Path(rig[0]["AUDIT_LOG"]).read_text()
    assert rig[2].read_bytes() == before


@pytest.fixture
def rebuild_rig(rig, tmp_path, monkeypatch):
    includes = tmp_path / "includes"
    payload = tmp_path / "payload"
    (payload / "excluded-secret").write_text("must not leave this directory")
    includes.write_text(f"+{payload}\n-{payload}/excluded-secret\n")
    hooks = tmp_path / "hooks"
    hooks.mkdir()
    wrapper = tmp_path / "strict-wrapper.sh"
    wrapper.write_text(
        wrapper_source()
        .replace(
            "lc_size_helper=/opt/gadnet/scripts/lib/lbu-size.sh",
            f'lc_size_helper="{WRAPPER.parent.parent / "lib/lbu-size.sh"}"',
        )
        .replace("/etc/apk/protected_paths.d/lbu.list", str(includes))
        .replace("/etc/lbu/pre-package.d/*", str(hooks / "*"))
    )
    monkeypatch.setattr(sys.modules[__name__], "WRAPPER", wrapper)
    binary = Path(rig[0]["PATH"].split(":")[0])
    (binary / "lbu").write_text(
        '#!/bin/sh\nprintf "tar: vanished: Cannot stat: No such file or directory\\n" >&2\n'
        '[ "${TRUNCATED:-0}" = 0 ] || head -c 70000 /dev/zero >&2\nexit 2\n'
    )
    return rig, hooks, binary


def test_missing_path_rebuild_rescans_strictly_and_keeps_exclusions(rebuild_rig):
    rig, _, _ = rebuild_rig
    result = run(rig)
    assert result.returncode == 0, result.stderr
    assert "rebuild_eligible=1" in Path(rig[0]["AUDIT_LOG"]).read_text()
    with tarfile.open(rig[2]) as archive:
        names = archive.getnames()
        assert any(name.endswith("/marker") for name in names)
        assert not any(name.endswith("/excluded-secret") for name in names)


@pytest.mark.parametrize("failure", ["hook", "new_tar_error", "truncated"])
def test_missing_path_does_not_bypass_hooks_new_errors_or_truncation(
    rebuild_rig, failure
):
    rig, hooks, binary = rebuild_rig
    if failure == "hook":
        hook = hooks / "gate"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
    if failure == "new_tar_error":
        (binary / "tar").write_text(
            '#!/bin/sh\necho "tar: new failure: Permission denied" >&2\nexit 2\n'
        )
        (binary / "tar").chmod(0o755)
    before = rig[2].read_bytes()
    result = run(rig, TRUNCATED="1" if failure == "truncated" else "0")
    assert result.returncode != 0
    assert rig[2].read_bytes() == before


def test_internal_workspace_does_not_depend_on_shared_tmp_space(rig):
    result = run(rig, FREE_TMP="0")
    assert result.returncode == 0, result.stderr
    assert not list(Path("/var/lib/gadnet-lbu-staging").glob("work.*"))


@pytest.mark.parametrize("previous_kb", [131073, 185000, 196608])
def test_previous_archive_within_shared_ram_budget_uses_ram(rig, previous_kb):
    with rig[2].open("r+b") as target:
        target.truncate(previous_kb * 1024)
    result = run(rig, MEM_AVAILABLE="3145728", RAM_MOUNT="1")
    assert result.returncode == 0, result.stderr
    assert Path(rig[1].read_text().strip()).parent == Path("/run/gadnet-priv/lbu-stage")


def test_previous_archive_above_shared_ram_budget_avoids_ram_retry(rig):
    with rig[2].open("r+b") as target:
        target.truncate(196609 * 1024)
    result = run(rig, MEM_AVAILABLE="3145728", RAM_MOUNT="1")
    assert result.returncode == 0, result.stderr
    assert not Path(rig[0]["MOUNT_LOG"]).exists()


@pytest.mark.parametrize("shared_library", [False, True])
@pytest.mark.parametrize("failed_barrier", [1, 2])
def test_media_flush_failure_never_reports_commit_success(
    rig, tmp_path, monkeypatch, shared_library, failed_barrier
):
    if shared_library:
        script = tmp_path / "wrapper"
        library = WRAPPER.parents[1] / "lib/fat-atomic.sh"
        script.write_text(
            wrapper_source().replace(
                "/opt/gadnet/scripts/lib/fat-atomic.sh", str(library)
            )
        )
        monkeypatch.setattr(sys.modules[__name__], "WRAPPER", script)
    binary = Path(rig[0]["PATH"].split(":")[0])
    count = tmp_path / "flush-count"
    (binary / "sync").write_text(
        '#!/bin/sh\nif [ "${1:-}" = --help ]; then echo --file-system; exit 0; fi\n'
        'n=0\n[ ! -f "$FLUSH_COUNT" ] || n=$(cat "$FLUSH_COUNT")\n'
        'n=$((n+1))\necho "$n" > "$FLUSH_COUNT"\n[ "$n" -ne "$FAILED_BARRIER" ]\n'
    )
    before = rig[2].read_bytes()
    result = run(rig, FLUSH_COUNT=str(count), FAILED_BARRIER=str(failed_barrier))
    assert result.returncode != 0
    assert (
        "cannot flush staged apkovl"
        if failed_barrier == 1
        else "cannot flush installed apkovl"
    ) in result.stderr
    assert not Path(str(rig[2]) + ".new").exists()
    if failed_barrier == 1:
        assert rig[2].read_bytes() == before
    else:
        with tarfile.open(rig[2]) as archive:
            assert "./marker" in archive.getnames()
    for name in rig[1].read_text().splitlines():
        assert not Path(name).exists()


def test_live_archive_barriers_flush_only_its_filesystem(rig, tmp_path, monkeypatch):
    script = tmp_path / "wrapper"
    library = WRAPPER.parents[1] / "lib/fat-atomic.sh"
    script.write_text(
        wrapper_source().replace("/opt/gadnet/scripts/lib/fat-atomic.sh", str(library))
    )
    monkeypatch.setattr(sys.modules[__name__], "WRAPPER", script)
    binary = Path(rig[0]["PATH"].split(":")[0])
    calls = tmp_path / "sync-calls"
    (binary / "sync").write_text(
        '#!/bin/sh\nif [ "${1:-}" = --help ]; then echo --file-system; exit 0; fi\n'
        'printf "%s\\n" "$*" >> "$SYNC_CALLS"\n'
    )
    result = run(rig, SYNC_CALLS=str(calls))
    assert result.returncode == 0, result.stderr
    assert calls.read_text().splitlines()[:2] == [
        f"-f -- {rig[2]}.new",
        f"-f -- {rig[2]}",
    ]
