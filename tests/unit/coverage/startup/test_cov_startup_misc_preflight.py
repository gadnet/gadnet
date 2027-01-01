from api.startup.preflight_report import preflight_failure_lines


def test_failed_checks_block_is_extracted_and_ansi_stripped():
    stdout = "\n".join(
        ["header", "\x1b[32mok\x1b[0m", "Failed checks:", "\x1b[31m- redis\x1b[0m  "]
        + [f"line{i}" for i in range(30)]
    )
    lines = preflight_failure_lines(stdout, None)
    assert lines[0] == "Failed checks:"
    assert lines[1] == "- redis"
    assert len(lines) == 21


def test_tail_of_stdout_when_no_marker_and_stderr_appended():
    stdout = "\n".join(f"o{i}" for i in range(25))
    stderr = "Traceback (most recent call last):\n\n  boom\nValueError: x\n"
    lines = preflight_failure_lines(stdout, stderr)
    assert lines[:2] == ["o5", "o6"]
    assert lines[20] == "stderr:"
    assert lines[21:] == [
        "Traceback (most recent call last):",
        "  boom",
        "ValueError: x",
    ]


def test_nothing_in_nothing_out():
    assert preflight_failure_lines(None, None) == []
    assert preflight_failure_lines("", "   \n") == []
