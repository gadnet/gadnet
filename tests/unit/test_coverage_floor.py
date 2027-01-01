from __future__ import annotations

import json
from pathlib import Path

from scripts import coverage_floor


def _write_report(tmp_path: Path, files: dict[str, tuple[int, int]]) -> Path:
    report = {
        "files": {
            name: {"summary": {"covered_lines": cov, "num_statements": total}}
            for name, (cov, total) in files.items()
        }
    }
    path = tmp_path / "coverage.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return path


def test_top_level_package_pass_and_min_statements(tmp_path: Path, capsys) -> None:
    report_path = _write_report(
        tmp_path,
        {
            "router/api/core/config.py": (80, 100),
            "router/api/cache/tiny.py": (1, 10),
        },
    )
    assert coverage_floor.main([str(report_path), "--floor", "78"]) == 0
    out = capsys.readouterr().out
    assert "api/admin/voice" in out


def test_top_level_package_fail(tmp_path: Path, capsys) -> None:
    report_path = _write_report(
        tmp_path,
        {"router\\api\\auth\\service.py": (60, 100)},
    )
    assert coverage_floor.main([str(report_path), "--floor", "78"]) == 1
    out = capsys.readouterr().out
    assert "api/auth: 60.0% of 100 statements" in out


def test_subpackage_fails_even_when_parent_passes(tmp_path: Path, capsys) -> None:
    report_path = _write_report(
        tmp_path,
        {
            "router/api/admin/routes/main.py": (99, 100),
            "router/api/admin/voice/intent.py": (65, 100),
        },
    )
    assert coverage_floor.main([str(report_path), "--floor", "78"]) == 1
    out = capsys.readouterr().out
    assert "[subpackage] api/admin/voice: 65.0% of 100 statements" in out
    assert "api/admin:" not in out


def test_subpackage_floor_override_and_no_subpackages(tmp_path: Path) -> None:
    report_path = _write_report(
        tmp_path,
        {
            "router/api/admin/routes/main.py": (99, 100),
            "router/api/admin/voice/intent.py": (65, 100),
        },
    )
    assert (
        coverage_floor.main(
            [str(report_path), "--floor", "78", "--subpackage-floor", "60"]
        )
        == 0
    )
    assert (
        coverage_floor.main([str(report_path), "--floor", "78", "--no-subpackages"])
        == 0
    )


def test_custom_subpackage_and_path_normalization(tmp_path: Path) -> None:
    report_path = _write_report(
        tmp_path,
        {
            "router\\api\\network\\dns_filter\\rules.py": (40, 100),
            "router/api/network/dns_filter.py": (20, 100),
            "api/network/other.py": (100, 100),
        },
    )
    data = json.loads(report_path.read_text(encoding="utf-8"))
    totals = coverage_floor.subpackage_coverage(data, ["router/api/network/dns_filter"])
    assert totals == {"api/network/dns_filter": (60, 200)}
    assert (
        coverage_floor.main(
            [
                str(report_path),
                "--floor",
                "50",
                "--subpackage",
                "api/network/dns_filter",
            ]
        )
        == 1
    )
