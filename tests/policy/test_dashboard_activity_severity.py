import ast
from pathlib import Path


def group_rows(rows):
    source = Path(__file__).resolve().parents[2] / "router/api/admin/pwa.py"
    function = next(
        n
        for n in ast.parse(source.read_text(encoding="utf-8")).body
        if isinstance(n, ast.FunctionDef) and n.name == "_group_activity_rows"
    )
    namespace = {}
    exec(  # noqa: S102
        compile(ast.Module(body=[function], type_ignores=[]), str(source), "exec"),
        namespace,
    )
    return namespace[function.name](rows, 12)


def test_critical_row_is_not_hidden_in_a_newer_low_severity_group():
    result = group_rows(
        [
            {
                "event_id": "new",
                "event_type": "same_event",
                "username": "u",
                "severity": "low",
            },
            {
                "event_id": "critical",
                "event_type": "same_event",
                "username": "u",
                "severity": "critical",
            },
            {
                "event_id": "older",
                "event_type": "same_event",
                "username": "u",
                "severity": "low",
            },
        ]
    )
    assert [row["severity"] for row in result] == ["low", "critical", "low"]
    assert [row["count"] for row in result] == [1, 1, 1]


def test_same_severity_still_groups_case_insensitively():
    result = group_rows(
        [
            {
                "event_id": "a",
                "event_type": "login",
                "username": "u",
                "severity": "HIGH",
            },
            {
                "event_id": "b",
                "event_type": "login",
                "username": "u",
                "severity": " high ",
            },
        ]
    )
    assert len(result) == 1
    assert result[0]["count"] == 2
    assert result[0]["event_id"] == "a"


def test_missing_severity_stays_separate_from_explicit_info():
    result = group_rows(
        [
            {"event_type": "login", "username": "u", "severity": None},
            {"event_type": "login", "username": "u", "severity": "info"},
        ]
    )
    assert len(result) == 2
