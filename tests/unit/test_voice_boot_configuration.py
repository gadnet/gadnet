import gzip
import io
import os
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from api.admin.voice import backup_destination_status, continuity_status
from api.admin.voice.assistant_session import direct_request
from api.admin.voice.help_catalog import READ_EXAMPLES
from api.admin.voice.status_reads import read_status
from api.infrastructure.system import privileged

OPERATION = "get_configuration_persistence"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("age", "payload", "older"),
    [
        (70, "manual unset set unconfirmed skipped", False),
        (28 * 3600, "scheduled unknown unknown confirmed failed", True),
        (-5, "scheduled set unset confirmed none", None),
        (None, "", None),
    ],
)
async def test_daily_backup_warning_is_a_distinct_read(
    tmp_path, monkeypatch, age, payload, older
):
    status = tmp_path / "status"
    monkeypatch.setattr(backup_destination_status, "_WARNING_PATH", status)
    if age is not None:
        if payload.startswith("manual "):
            status = status.with_name("manual-status")
        elif age > 0:
            status.with_name("manual-status").write_text(
                f"1 {int(time.time()) - 1} manual set set confirmed skipped\n",
                encoding="ascii",
            )
        status.write_text(f"1 {int(time.time()) - age} {payload}\n", encoding="ascii")
    operation = "get_backup_warning_status"
    for language, transfer, prompt in zip(
        ("pl", "en"),
        ("Czy ostatnia kopia zapasowa się udała?", "Did the last backup succeed?"),
        READ_EXAMPLES[operation],
        strict=True,
    ):
        conversation = uuid4()
        backup = direct_request(transfer, "test-admin", conversation)
        assert backup and backup.operation == "get_backup_status"
        warning = direct_request(prompt, "test-admin", conversation)
        assert warning and warning.operation == operation
        result = await read_status(warning.operation, language)
        assert result.success is (older is not None)
        if older is not None:
            origin, ssh, s3, escrow, audit = payload.split()
            states = {"set": True, "unset": False, "unknown": None}
            assert result.details["origin"] == origin
            assert result.details["ssh_configured"] is states[ssh]
            assert result.details["s3_configured"] is states[s3]
            assert result.details["escrow_confirmed"] is (escrow == "confirmed")
            assert result.details["audit"] == audit
            assert result.details["older_than_expected"] is older


MEMBER = "etc/gadnet/system.conf"
CURRENT = b"example-setting=internal-value\n"
ROOT = Path(__file__).resolve().parents[2]
WRAPPER = ROOT / "scripts/security/gadnet-priv.sh"
DRIFT_SCRIPT = ROOT / "router/scripts/maintenance/gadnet-lbu-drift-check.sh"


def _reader_functions():
    wrapper = WRAPPER.read_text(encoding="utf-8")
    command = wrapper.split("    verify_boot_config)\n", 1)[1]
    return command.split("<<'PY'\n", 1)[1].split("\nsignal.alarm(", 1)[0]


@pytest.mark.parametrize(
    ("members", "damaged", "expected"),
    [
        ([(f"./{MEMBER}", CURRENT)], False, "match"),
        ([("etc/other.conf", b"x" * 2048), (MEMBER, CURRENT)], False, "match"),
        ([(MEMBER, b"other")], False, "different"),
        ([("etc/other.conf", CURRENT)], False, "missing"),
        ([(MEMBER, CURRENT), (f"./{MEMBER}", CURRENT)], False, "unavailable"),
        ([(MEMBER, None)], False, "unavailable"),
        ([(MEMBER, CURRENT)], True, "unavailable"),
    ],
)
@pytest.mark.skipif(sys.platform != "linux", reason="Alpine privileged reader")
def test_root_reader_reports_only_status(tmp_path, members, damaged, expected):
    reader = _reader_functions()
    reader += (
        "\nimport sys\n"
        "try:\n"
        "    print(compare_configuration(Path(sys.argv[1]), Path(sys.argv[2])))\n"
        "except (OSError, EOFError, tarfile.TarError, ValueError, zlib.error):\n"
        "    print('unavailable')\n"
    )
    current = tmp_path / "system.conf"
    archive_path = tmp_path / "router.apkovl.tar.gz"
    current.write_bytes(CURRENT)
    with tarfile.open(archive_path, "w:gz") as archive:
        for name, contents in members:
            member = tarfile.TarInfo(name)
            if contents is None:
                member.type = tarfile.SYMTYPE
                member.linkname = "/etc/shadow"
                archive.addfile(member)
            else:
                member.size = len(contents)
                archive.addfile(member, io.BytesIO(contents))
    if damaged:
        compressed = archive_path.read_bytes()
        assert gzip.decompress(compressed)
        archive_path.write_bytes(compressed[:-5])
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-", str(current), str(archive_path)],
        input=reader,
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    assert result.stdout == expected + "\n"
    assert result.stderr == ""


@pytest.mark.skipif(sys.platform != "linux", reason="Alpine privileged reader")
def test_root_reader_only_stats_a_regular_archive(tmp_path):
    archive_path = tmp_path / "router.apkovl.tar.gz"
    archive_path.write_bytes(b"not a gzip archive")
    symlink = tmp_path / "symlink.apkovl.tar.gz"
    symlink.symlink_to(archive_path)
    reader = _reader_functions() + (
        "\nfor path in sys.argv[1:]:\n"
        "    try:\n"
        "        print(archive_mtime(Path(path)))\n"
        "    except (OSError, ValueError):\n"
        "        print('unavailable')\n"
    )
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-",
            str(archive_path),
            str(symlink),
            str(tmp_path),
        ],
        input=reader,
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    assert result.stdout.splitlines() == [
        f"mtime={archive_path.stat().st_mtime_ns // 10**9}",
        "unavailable",
        "unavailable",
    ]


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        (b"mtime=1700000000\n", 1700000000),
        (b"unavailable\n", None),
        (b"mtime=-1", None),
    ],
)
@pytest.mark.asyncio
async def test_wrapper_archive_mtime_protocol(monkeypatch, output, expected):
    runner = AsyncMock(return_value=output)
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: False)
    monkeypatch.setattr(privileged, "_run_async", runner)

    assert await privileged.priv_boot_archive_mtime_async() == expected
    runner.assert_awaited_once_with("verify_boot_config", ["--mtime"], None, 1.0)


@pytest.mark.skipif(sys.platform != "linux", reason="Alpine privileged reader")
@pytest.mark.parametrize("copies", [1, 2])
def test_staging_space_reads_metadata_without_opening_the_archive(tmp_path, copies):
    archive = tmp_path / "router.apkovl.tar.gz"
    archive.write_bytes(b"not a gzip archive")
    symlink = tmp_path / "redirect.apkovl.tar.gz"
    symlink.symlink_to(archive)
    reader = _reader_functions() + (
        "\nfor path in sys.argv[1:4]:\n"
        "    try:\n"
        "        print(staging_space(Path(path), Path(sys.argv[3]), int(sys.argv[4])))\n"
        "    except (OSError, ValueError):\n"
        "        print('unavailable')\n"
    )
    completed = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            "-",
            str(archive),
            str(symlink),
            str(tmp_path),
            str(copies),
        ],
        input=reader,
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    first, second, third = completed.stdout.splitlines()
    size, available, required = first.split()
    assert size == f"archive_bytes={archive.stat().st_size}"
    assert int(available.removeprefix("free_kib=")) > 0
    assert required == f"required_kib={65536 + copies}"
    assert (second, third, completed.stderr) == ("unavailable", "unavailable", "")


@pytest.mark.skipif(sys.platform != "linux", reason="Alpine privileged reader")
@pytest.mark.parametrize(
    ("memory", "ready", "expected_required"),
    [(3145728, True, 65536), (3145727, True, 410752), (5203092, False, 410752)],
)
def test_staging_metadata_requires_disk_capacity_without_a_ram_route(
    tmp_path, memory, ready, expected_required
):
    archive = tmp_path / "router.apkovl.tar.gz"
    with archive.open("wb") as stream:
        stream.truncate(353501058)
    reader = _reader_functions() + f"""
real_read_text = Path.read_text
def read_text(path, *args, **kwargs):
    if path == Path("/proc/meminfo"):
        return "MemAvailable: {memory} kB\\n"
    return real_read_text(path, *args, **kwargs)
Path.read_text = read_text
print(staging_space(Path(sys.argv[1]), Path(sys.argv[2]), 1,
                    (393216, 3145728), ram_ready={ready}, detail=False))
"""
    report = subprocess.check_output(
        [sys.executable, "-I", "-S", "-", str(archive), str(tmp_path)],
        input=reader,
        text=True,
        timeout=3,
    )
    fields = dict(part.split("=") for part in report.split())
    assert int(fields["required_kib"]) == expected_required


@pytest.mark.skipif(sys.platform != "linux", reason="Alpine privileged reader")
def test_staging_space_uses_nonblocking_shared_lock(tmp_path):
    import fcntl

    archive = tmp_path / "router.apkovl.tar.gz"
    archive.write_bytes(b"not a gzip archive")
    lock = tmp_path / "lbu-commit.lock"
    reader = _reader_functions() + (
        "\nprint(staging_space_when_idle(Path(sys.argv[1]), Path(sys.argv[2]), 1, Path(sys.argv[3])))\n"
    )

    def read():
        return subprocess.check_output(
            [sys.executable, "-I", "-S", "-", str(archive), str(tmp_path), str(lock)],
            input=reader,
            text=True,
            timeout=3,
        ).strip()

    with lock.open("w") as active_save:
        fcntl.flock(active_save, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert read() == "busy"
    assert read().endswith("required_kib=65537")
    assert lock.read_bytes() == b""


@pytest.mark.skipif(sys.platform != "linux", reason="Alpine privileged reader")
def test_staging_detail_reports_boot_filesystem_separately_and_honors_lock(tmp_path):
    import fcntl

    boot = tmp_path / "boot"
    boot.mkdir()
    staging = tmp_path / "staging"
    staging.mkdir()
    archive = boot / "router.apkovl.tar.gz"
    archive.write_bytes(b"test")
    lock = tmp_path / "lbu-commit.lock"
    reader = _reader_functions() + (
        "\noriginal = os.statvfs\n"
        "def simulated(path):\n"
        "    if path == Path(sys.argv[1]).parent:\n"
        "        return type('Vfs', (), {'f_bavail': 200, 'f_frsize': 4096})()\n"
        "    return original(path)\n"
        "os.statvfs = simulated\n"
        "print(staging_space_when_idle(Path(sys.argv[1]), Path(sys.argv[2]), 1,"
        " Path(sys.argv[3]), (196608, 3145728)))\n"
    )

    def read():
        return subprocess.check_output(
            [sys.executable, "-I", "-S", "-", str(archive), str(staging), str(lock)],
            input=reader,
            text=True,
            timeout=3,
        ).strip()

    with lock.open("w") as active_save:
        fcntl.flock(active_save, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert read() == "busy"
    values = dict(part.split("=") for part in read().split())
    assert values["boot_free_kib"] == "800"
    assert values["required_kib"] == "65537"
    assert values["ram_max_archive_kib"] == "196608"
    assert values["ram_min_available_kib"] == "3145728"
    assert int(values["mem_available_kib"]) > 0


@pytest.mark.parametrize(
    ("archive_bytes", "available_ram", "over_size", "below_ram"),
    [
        (201326592, 3145728, False, False),
        (201326593, 4000000, True, False),
        (200000000, 3145727, False, True),
    ],
)
async def test_boot_archive_explanation_uses_reported_thresholds(
    archive_bytes, available_ram, over_size, below_ram, monkeypatch
):
    output = (
        f"archive_bytes={archive_bytes} free_kib=355288 required_kib=410752 "
        f"boot_free_kib=2116900 mem_available_kib={available_ram} "
        "ram_max_archive_kib=196608 ram_min_available_kib=3145728"
    ).encode()
    runner = AsyncMock(return_value=output)
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: False)
    monkeypatch.setattr(privileged, "_run_async", runner)

    answer = await read_status("get_boot_archive_staging", "pl")
    assert answer.success
    assert answer.details["shortfall_kib"] == 55464
    assert answer.details["boot_free_kib"] == 2116900
    assert answer.details["archive_over_ram_limit"] is over_size
    assert answer.details["ram_below_staging_minimum"] is below_ram
    assert ("przekracza limit" in answer.message) is over_size
    assert "Brakuje 54.2 MiB." in answer.speech_text
    assert "Dostępny RAM" not in answer.speech_text
    assert len(answer.speech_text) < 280
    runner.assert_awaited_once_with("verify_boot_config", ["--space-detail"], None, 1.0)


async def test_boot_archive_explanation_distinguishes_the_ram_route(monkeypatch):
    output = (
        b"archive_bytes=353501184 free_kib=291128 required_kib=65536 "
        b"boot_free_kib=2110140 mem_available_kib=5203092 "
        b"ram_max_archive_kib=393216 ram_min_available_kib=3145728 ram_staging_route=1"
    )
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: False)
    monkeypatch.setattr(privileged, "_run_async", AsyncMock(return_value=output))

    for language, phrase in (
        ("en", "eligible for RAM staging"),
        ("pl", "kwalifikuje się do pakowania w RAM"),
    ):
        answer = await read_status("get_boot_archive_staging", language)
        assert answer.details["staging_check_passed"]
        assert answer.details["ram_staging_route"]
        assert phrase in answer.message


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        (b"archive_bytes=1025 free_kib=65540\n", (65540, 65540, 0, True)),
        (b"archive_bytes=1025 free_kib=65539\n", (65539, 65540, 1, False)),
        (b"archive_bytes=1025 free_kib=0\n", (0, 65540, 65540, False)),
        (
            b"archive_bytes=1025 free_kib=65540 required_kib=65700\n",
            (65540, 65700, 160, False),
        ),
        (b"archive_bytes=0 free_kib=1\n", None),
        (b"busy\n", "busy"),
        (b"unavailable\n", None),
        (b"unexpected output", None),
    ],
)
async def test_boot_archive_staging_has_a_distinct_read(output, expected, monkeypatch):
    runner = AsyncMock(return_value=output)
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: False)
    monkeypatch.setattr(privileged, "_run_async", runner)
    operation = "get_boot_archive_staging"
    for language, prompt in zip(("pl", "en"), READ_EXAMPLES[operation], strict=True):
        command = direct_request(prompt, "test-admin", uuid4())
        assert command and command.operation == operation
        result = await read_status(operation, language)
        assert result.success is (expected is not None)
        if expected == "busy":
            assert result.details == {"staging_busy": True}
            assert "MiB" not in result.message
        elif expected is not None:
            free, required, shortfall, passes = expected
            assert result.details == {
                "archive_bytes": 1025,
                "staging_free_kib": free,
                "minimum_staging_kib": required,
                "shortfall_kib": shortfall,
                "staging_check_passed": passes,
            }
            assert "RAM" in result.message
        else:
            assert result.details == {} and "unexpected" not in result.message
    if expected == "busy":
        runner.assert_awaited_with("verify_boot_config", ["--space-detail"], None, 1.0)
        assert runner.await_count == 2
    else:
        runner.assert_awaited_with("verify_boot_config", ["--space"], None, 1.0)


@pytest.mark.parametrize(
    "prompt",
    [
        "Czemu brakuje miejsca na zapis konfiguracji mimo wolnego RAM-u?",
        "Czy RAM wystarczy do zapisu archiwum rozruchowego?",
        "Why isn't there enough space to save the boot archive despite free RAM?",
        "Is free RAM enough to save my settings?",
        "Dlaczego router nie pakuje archiwum w RAM?",
        "Why can't the router stage the boot archive in RAM?",
    ],
)
def test_staging_space_questions_distinguish_ram_and_disk(prompt):
    command = direct_request(prompt, "test-admin", uuid4())
    assert command is not None and command.operation == "get_boot_archive_staging"


@pytest.mark.parametrize(
    "prompt",
    ["Czy konfiguracja jest zapisana?", "Are my settings saved?"],
)
def test_short_questions_request_the_comparison(prompt):
    command = direct_request(prompt, "test-admin", uuid4())
    assert command is not None and command.operation == OPERATION


@pytest.mark.parametrize(
    ("output", "state", "success"),
    [
        (b"match\n", "match", True),
        (b"different\n", "different", True),
        (b"missing\n", "missing", True),
        (b"busy\n", "busy", False),
        (b"unexpected-content", "unavailable", False),
    ],
)
@pytest.mark.asyncio
async def test_boot_configuration_read_dispatch(monkeypatch, output, state, success):
    runner = AsyncMock(return_value=output)
    monkeypatch.setattr(privileged, "_is_dev_host", lambda: False)
    monkeypatch.setattr(privileged, "_run_async", runner)

    messages = set()
    for language, prompt in zip(("pl", "en"), READ_EXAMPLES[OPERATION], strict=True):
        command = direct_request(prompt, "test-admin", uuid4())
        assert command is not None and command.operation == OPERATION
        result = await read_status(command.operation, language)
        assert result.success is success
        assert result.details == {"state": state}
        assert "unexpected-content" not in result.message
        messages.add(result.message)
    assert len(messages) == 2
    assert runner.await_count == 2
    runner.assert_awaited_with("verify_boot_config", [], None, 38.0)


@pytest.mark.parametrize(
    ("archive", "failed_command", "outcome", "count"),
    [
        (
            "etc/example.conf\n./etc/with space\n/var/lib/state\netc/tree\n",
            "",
            "completed",
            1,
        ),
        ("", "", "completed", 4),
        ("", "lbu", "unavailable", 0),
        ("", "find", "unavailable", 0),
    ],
)
@pytest.mark.skipif(sys.platform != "linux", reason="Alpine maintenance script")
def test_drift_scan_uses_the_archive_file_list(
    tmp_path, archive, failed_command, outcome, count
):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    commands = {
        "find": 'printf "%s\\n" /etc/example.conf "/etc/with space" /var/lib/state /etc/tree/nested',
        "lbu": '[ "$1" = list ] || exit 2\nprintf "%s" "$FIXTURE_ARCHIVE"',
        "logger": "exit 0",
    }
    for name, body in commands.items():
        stub = bin_dir / name
        stub.write_text(
            "#!/bin/sh\n" + ("exit 1" if name == failed_command else body) + "\n",
            encoding="utf-8",
        )
        stub.chmod(0o755)
    manifest = tmp_path / "lbu.list"
    manifest.touch()
    summary = tmp_path / "result"
    result = subprocess.run(
        ["sh", str(DRIFT_SCRIPT), "--refresh-status"],
        env={
            **os.environ,
            "PATH": os.pathsep.join((str(bin_dir), os.environ["PATH"])),
            "LBU_DRIFT_LIST": str(manifest),
            "LBU_DRIFT_STATUS_DIR": str(summary),
            "TMPDIR": str(tmp_path),
            "FIXTURE_ARCHIVE": archive,
        },
        capture_output=True,
        timeout=5,
    )
    assert result.returncode == int(bool(failed_command)), result.stderr
    version, timestamp, origin, observed, files = (
        (summary / "status").read_text(encoding="ascii").split()
    )
    assert (version, origin, observed, int(files)) == ("1", "manual", outcome, count)
    assert int(timestamp) <= time.time()
    assert (summary / "status").stat().st_mode & 0o777 == 0o644


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("age", "origin", "outcome", "expected"),
    [
        (
            11,
            "manual",
            "completed",
            {"candidate_count": 0, "older_than_expected": False},
        ),
        (
            9 * 86400,
            "scheduled",
            "completed",
            {"candidate_count": 3, "older_than_expected": True},
        ),
        (1, "scheduled", "unavailable", {"older_than_expected": False}),
        (-20, "manual", "completed", None),
        (None, "manual", "completed", None),
    ],
)
async def test_last_drift_check_after_wan_question(
    tmp_path, monkeypatch, age, origin, outcome, expected
):
    status_path = tmp_path / "status"
    monkeypatch.setattr(continuity_status, "_LBU_DRIFT_STATUS_PATH", status_path)
    if age is not None:
        count = expected.get("candidate_count", 0) if expected is not None else 0
        status_path.write_text(
            f"1 {int(time.time()) - age} {origin} {outcome} {count}\n",
            encoding="ascii",
        )
    operation = "get_lbu_drift_status"
    for language, own_ip, wan, drift in zip(
        ("pl", "en"),
        ("Jaki mam adres IP?", "What is my IP address?"),
        ("Jaki jest adres WAN?", "What is the WAN IP?"),
        READ_EXAMPLES[operation],
        strict=True,
    ):
        conversation = uuid4()
        own = direct_request(own_ip, "test-admin", conversation)
        assert own is not None and own.operation != "get_wan_address"
        request = direct_request(wan, "test-admin", conversation)
        assert request is not None and request.operation == "get_wan_address"
        request = direct_request(drift, "test-admin", conversation)
        assert request is not None and request.operation == operation
        result = await read_status(request.operation, language)
        assert result.success is (expected is not None and outcome == "completed")
        if expected is None:
            assert result.details == {}
        else:
            assert result.details["origin"] == origin
            assert result.details["outcome"] == outcome
            assert result.details.get("candidate_count") == expected.get(
                "candidate_count"
            )
            assert (
                result.details["older_than_expected"] is expected["older_than_expected"]
            )
