from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import get_args

import pytest

from api.wp_agent import ingest, owasp
from api.wp_agent.models import OwaspFinding, OwaspId, OwaspResponse, WebActivity

HARNESS = Path(__file__).resolve().parents[2] / "js" / "wp_agent_owasp_harness.cjs"


def _finding(code: str, state: str = "fail", **extra) -> OwaspFinding:
    kind = extra.pop("kind", "check")
    return OwaspFinding(code=code, kind=kind, state=state, severity="high", **extra)


def _render(findings: dict[str, list[OwaspFinding]], **extra) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    report = OwaspResponse(
        agent_id="a",
        categories=[
            owasp._judge(c, findings.get(c) or [_finding("official_files", "pass")])
            for c in get_args(OwaspId)
        ],
        **extra,
    )
    result = subprocess.run(
        [node, str(HARNESS)],
        input=report.model_dump_json().encode(),
        capture_output=True,
        check=True,
        timeout=30,
    )
    out = json.loads(result.stdout.decode("utf-8"))
    return out | {c["id"]: c for c in out["categories"]}


def test_every_code_of_the_router_has_words() -> None:
    codes = {
        *owasp.SETTINGS,
        *(f"sensor_{name}" for name in owasp._ALL_SENSORS),
        "wordpress_version",
        "php_version",
        "php_fixes",
        "known_vulnerabilities",
        "software_not_checked",
        "official_files",
        "approved_baseline",
        "agent_reports",
    }
    alerts = [_finding(c, kind="alert") for c in ingest._WEB_SUMMARIES]
    got = _render({"A02": [_finding(c) for c in codes], "A07": alerts})
    assert set(got["codes"]) == codes
    for reason in got["A02"]["failed"] + got["A07"]["failed"]:
        assert " " in reason["text"], f"a bare code is shown: {reason}"
        assert "{" not in reason["text"]


def test_unchecked_is_told_apart_from_good() -> None:
    got = _render(
        {
            "A04": [_finding("site_https", "unknown")],
            "A05": [
                _finding("sensor_processes", "pass"),
                _finding("sensor_web_log", "unknown"),
            ],
        }
    )
    labels = {c["id"]: c["label"] for c in got["categories"]}
    assert labels["A03"] == "Met"
    assert labels["A04"] == "Not checked"
    assert labels["A05"] == "Checked in part"
    assert labels["A06"] == "Needs a person"
    assert [u["text"] for u in got["A05"]["unknown"]] == [
        "Access log of the web server"
    ]
    assert [w["text"] for w in got["A05"]["watched"]] == [
        "Programs started by the site"
    ]
    assert got["A05"]["passed"] == []
    assert got["A05"]["unknown"][0]["advice"].startswith("The agent does not read")
    assert got["A04"]["unknown"][0]["advice"] == "Needs agent 0.6.0 or newer."
    assert got["A05"]["line"] == "Checks done: 1 of 2, no problems."
    assert got["A04"]["line"] == "Checks done: 0 of 1."
    assert "not a penetration test" in got["limits"]
    assert "not read" in got["attempts"]


def test_the_top_counts_points_and_says_what_to_do_first() -> None:
    top = _render(
        {
            "A02": [_finding("file_editor"), _finding("exposed_files")],
            "A04": [_finding("site_https", "unknown")],
        }
    )
    assert top["summary"]["counts"] == {"bad": 1, "unknown": 2, "good": 7}
    assert top["summary"]["state"] == "bad"
    assert top["summary"]["headline"] == "Points to fix: 1."
    assert "0.4.0" in top["summary"]["action"]
    assert top["A02"]["line"].endswith("And 1 more.")

    fresh = _render({}, posture_at="2026-12-28T20:00:00+00:00")["summary"]
    assert fresh["action"] == ""
    assert fresh["state"] == "unknown"


def test_details_name_files_versions_and_sites() -> None:
    got = _render(
        {
            "A02": [
                _finding("exposed_files", detail=".env, a.sql and 3 more", site_id="x"),
                _finding(
                    "world_writable", detail="12 in total, first: up", site_id="y"
                ),
            ],
            "A03": [_finding("wordpress_version", detail="6.4.1 -> 7.2")],
        },
        attempts=WebActivity(requests=90, counts={"sql_injection": 4, "new_kind": 1}),
    )
    first, second = got["A02"]["failed"]
    assert first["detail"] == ".env, a.sql, +3"
    assert first["text"].endswith("(x)")
    assert second["detail"] == "12, first: up"
    assert got["A03"]["failed"][0]["detail"] == "installed 6.4.1, current 7.2"
    assert "database commands: 4" in got["attempts"]


def test_a_missing_result_says_why() -> None:
    why = "wp-config.php computes the value or loads it from another file"
    got = _render(
        {
            "A02": [_finding("file_editor", "unknown", detail=why)],
            "A03": [_finding("php_version", "unknown")],
        },
        posture_at="2026-12-28T20:00:00+00:00",
    )
    assert got["A02"]["unknown"][0]["advice"] == why
    assert "wp-probe" in got["A03"]["unknown"][0]["advice"]


def test_the_panel_knows_every_reason_of_the_agent() -> None:
    root = Path(__file__).resolve().parents[3]
    if not (root / "services").is_dir():
        pytest.skip("needs services/, absent from the published tree")
    panel = (
        (root / "router/api/static/js/plugins.js").read_text("utf-8")
        + "\n"
        + (root / "router/api/static/js/wp-agent-report.js").read_text("utf-8")
    )
    agent = root / "services/wp-agent/internal"
    for file, reason in {
        "posture/posture.go": "wp-config.php computes the value or loads it from another file",
        "posture/posture.go#2": "the site has a local address",
        "posture/posture.go#3": "the database is not checked",
        "procwatch/probe.go": "the process probe does not report",
    }.items():
        source = (agent / file.split("#")[0]).read_text("utf-8")
        assert reason in source
        assert f"'{reason}'" in panel
