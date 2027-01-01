import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
LOADER = REPO_ROOT / "scripts" / "lib" / "load-system-conf.sh"

SH = shutil.which("sh")

pytestmark = pytest.mark.skipif(SH is None, reason="POSIX sh not available")

SAMPLE_CONF = (
    'export SIMPLE="value1"\n'
    "NOEXPORT=bare\n"
    "export SINGLE='sq value'\n"
    'export COMMENTED="a b" # trailing comment\n'
    "export NOSPACE=v#comment-no-space\n"
    'export HASH_INSIDE="a#b"\n'
    '   export INDENTED="x"   \n'
    'export SPACED = "spaced"\n'
    'export EMPTY=""\n'
    'export DOLLAR="$HOME"\n'
    "lowercase_key=nope\n"
    "no equals sign here\n"
    "# full comment line\n"
    "\n"
    'export LAST="end"\n'
)


def run_loader(conf_text: str, argv0: str = "test-harness.sh") -> tuple[str, str, int]:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        conf = Path(td) / "system.conf"
        conf.write_bytes(conf_text.encode())

        script = (
            f". '{LOADER.as_posix()}'\n"
            f"load_system_conf_file '{conf.as_posix()}'\n"
            "rc=$?\n"
            "for v in SIMPLE NOEXPORT SINGLE COMMENTED NOSPACE HASH_INSIDE "
            "INDENTED SPACED EMPTY DOLLAR LAST CRLF LOWERCASE_KEY; do\n"
            '    eval "val=\\${$v-__UNSET__}"\n'
            '    printf "%s=%s\\n" "$v" "$val"\n'
            "done\n"
            "exit $rc\n"
        )
        proc = subprocess.run(
            [SH, "-c", script, argv0],
            capture_output=True,
            text=True,
            timeout=60,
        )
        return proc.stdout, proc.stderr, proc.returncode


def parse_dump(stdout: str) -> dict[str, str]:
    out = {}
    for line in stdout.splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            out[k] = v
    return out


class TestParserParity:
    def setup_method(self):
        stdout, self.stderr, self.rc = run_loader(SAMPLE_CONF)
        self.vars = parse_dump(stdout)

    def test_loader_exits_zero(self):
        assert self.rc == 0, self.stderr

    def test_export_double_quotes(self):
        assert self.vars["SIMPLE"] == "value1"

    def test_bare_assignment_without_export(self):
        assert self.vars["NOEXPORT"] == "bare"

    def test_single_quotes(self):
        assert self.vars["SINGLE"] == "sq value"

    def test_inline_comment_stripped(self):
        assert self.vars["COMMENTED"] == "a b"

    def test_comment_without_leading_space_stripped(self):
        assert self.vars["NOSPACE"] == "v"

    def test_hash_inside_quotes_preserved(self):
        assert self.vars["HASH_INSIDE"] == "a#b"

    def test_leading_trailing_whitespace_trimmed(self):
        assert self.vars["INDENTED"] == "x"

    def test_whitespace_around_equals(self):
        assert self.vars["SPACED"] == "spaced"

    def test_empty_quoted_value(self):
        assert self.vars["EMPTY"] == ""

    def test_dollar_not_expanded(self):
        assert self.vars["DOLLAR"] == "$HOME"

    def test_last_line_parsed(self):
        assert self.vars["LAST"] == "end"

    def test_lowercase_key_rejected_with_warning(self):
        assert self.vars["LOWERCASE_KEY"] == "__UNSET__"
        assert "Invalid variable name" in self.stderr

    def test_no_equals_line_warns_but_continues(self):
        assert "no '=' found" in self.stderr


def test_crlf_line_endings_stripped():
    stdout, _, rc = run_loader('export CRLF="win value"\r\nexport LAST="end"\r\n')
    vars_ = parse_dump(stdout)
    assert rc == 0
    assert vars_["CRLF"] == "win value"
    assert vars_["LAST"] == "end"


def test_missing_file_returns_nonzero():
    script = (
        f". '{LOADER.as_posix()}'\n" "load_system_conf_file /nonexistent/system.conf\n"
    )
    proc = subprocess.run(
        [SH, "-c", script], capture_output=True, text=True, timeout=60
    )
    assert proc.returncode == 1


def test_gendepends_caller_skips_load_entirely():
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        conf = Path(td) / "system.conf"
        conf.write_bytes(b'export GENDEP_PROBE="loaded"\n')
        script = (
            f". '{LOADER.as_posix()}'\n"
            f"SYSTEM_CONF_SEARCH_PATHS='{conf.as_posix()}'\n"
            "load_system_conf strict\n"
            "rc=$?\n"
            'printf "rc=%s probe=%s from=%s\\n" '
            '"$rc" "${GENDEP_PROBE-__UNSET__}" "${SYSTEM_CONF_LOADED_FROM:-none}"\n'
        )
        proc = subprocess.run(
            [SH, "-c", script, "gendepends.sh"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert "rc=0 probe=__UNSET__ from=none" in proc.stdout, proc.stdout


def test_non_gendepends_caller_still_loads():
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        conf = Path(td) / "system.conf"
        conf.write_bytes(b'export GENDEP_PROBE="loaded"\n')
        script = (
            f". '{LOADER.as_posix()}'\n"
            f"SYSTEM_CONF_SEARCH_PATHS='{conf.as_posix()}'\n"
            "load_system_conf strict\n"
            'printf "probe=%s\\n" "${GENDEP_PROBE-__UNSET__}"\n'
        )
        proc = subprocess.run(
            [SH, "-c", script, "iptables-base"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert "probe=loaded" in proc.stdout, proc.stdout + proc.stderr


def _load_with_boot_log(conf_bytes: bytes, trace: str | None) -> tuple[str, str]:
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        conf = Path(td) / "system.conf"
        conf.write_bytes(conf_bytes)
        log = Path(td) / "logs" / "boot-sequence.log"
        env_lines = f"GADNET_CONF_LOAD_LOG='{log.as_posix()}'\n"
        if trace is not None:
            env_lines += f"GADNET_CONF_LOAD_TRACE='{trace}'\n"
        script = (
            env_lines
            + f". '{LOADER.as_posix()}'\n"
            + f"load_system_conf_file '{conf.as_posix()}'\n"
        )
        proc = subprocess.run(
            [SH, "-c", script, "cron-job.sh"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        text = log.read_text(encoding="utf-8") if log.exists() else ""
        return text, proc.stderr


def test_clean_load_writes_nothing_to_the_boot_log():
    text, stderr = _load_with_boot_log(b'export A="1"\n', trace=None)
    assert text == ""
    assert "Loading configuration" not in stderr


def test_load_with_warnings_is_recorded_with_its_caller():
    text, _ = _load_with_boot_log(b'export A="1"\nlowercase=x\n', trace=None)
    lines = text.splitlines()
    assert len(lines) == 1
    assert "WARNING: Loaded" in lines[0] and "caller: cron-job.sh" in lines[0]


def test_trace_restores_the_per_load_lines():
    text, _ = _load_with_boot_log(b'export A="1"\n', trace="1")
    assert "Loading system.conf from:" in text
    assert "Called by: cron-job.sh" in text
    assert "SUCCESS: Loaded configuration" in text


@pytest.mark.parametrize("ending", ["\n", "\r\n"])
@pytest.mark.parametrize("terminated", [True, False])
def test_warning_numbers_survive_filtered_comments_and_final_line(ending, terminated):
    lines = [
        "# leading comment",
        "",
        "lowercase=bad",
        "# gap",
        "BAD-NAME=x",
        "missing equals",
        'export LAST="end"',
    ]
    text = ending.join(lines) + (ending if terminated else "")
    stdout, stderr, rc = run_loader(text)
    assert rc == 0
    assert parse_dump(stdout)["LAST"] == "end"
    assert "Line 3: Invalid variable name: lowercase" in stderr
    assert "Line 5: Invalid variable name: BAD-NAME" in stderr
    assert "Line 6: Skipping invalid line (no '=' found)" in stderr


def test_reserved_shell_names_still_rejected_after_comment_filter():
    names = [
        "PATH",
        "IFS",
        "ENV",
        "BASH_ENV",
        "LD_PRELOAD",
        "PYTHONPATH",
        "HOME",
        "TMPDIR",
    ]
    text = (
        "# header\n\n"
        + "\n".join(f"{name}=forbidden" for name in names)
        + '\nexport LAST="end"'
    )
    stdout, stderr, rc = run_loader(text)
    assert rc == 0
    assert parse_dump(stdout)["LAST"] == "end"
    for number, name in enumerate(names, 3):
        assert f"Line {number}: Refused reserved variable name: {name}" in stderr


def test_command_substitution_is_refused_in_a_final_unterminated_value(tmp_path):
    marker = tmp_path / "must-not-exist"
    text = f'# header\nexport DOLLAR="$(touch {marker.as_posix()})"'
    stdout, stderr, rc = run_loader(text)
    assert rc == 0
    assert parse_dump(stdout)["DOLLAR"] == "__UNSET__"
    assert "shell syntax" in stderr
    assert not marker.exists()
