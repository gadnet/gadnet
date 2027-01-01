from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

HARNESS = Path(__file__).resolve().parents[2] / "js" / "wp_agent_report_harness.cjs"


@pytest.fixture(scope="module")
def reports() -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    result = subprocess.run(
        [node, str(HARNESS)], capture_output=True, check=True, timeout=30
    )
    return json.loads(result.stdout.decode("utf-8"))


@pytest.mark.parametrize(
    ("case", "item", "status"),
    [
        ("offline", "connection", "problem"),
        ("offline", "files", "attention"),
        ("blind", "files", "problem"),
        ("log_off", "web_log", "info"),
        ("site_ok", "site", "ok"),
        ("site_http", "site", "info"),
        ("site_local", "site", "info"),
        ("site_down", "site", "problem"),
        ("site_off", "site", "info"),
        ("web_attack", "web_log", "problem"),
        ("blind", "processes", "attention"),
        ("blind", "database", "attention"),
        ("pending", "baseline", "attention"),
        ("pending", "core", "attention"),
        ("pending_and_tampered", "core", "problem"),
        ("tampered", "core", "problem"),
        ("alerts", "files", "problem"),
        ("alerts", "database", "attention"),
        ("alerts", "delivery", "attention"),
        ("alerts", "processes", "ok"),
        ("unchecked_plugins", "core", "attention"),
        ("vuln", "vulnerabilities", "problem"),
        ("vuln_low", "vulnerabilities", "attention"),
        ("vuln_unsure", "vulnerabilities", "attention"),
        ("vuln_all_unknown", "vulnerabilities", "attention"),
        ("vuln_paid", "vulnerabilities", "ok"),
        ("vuln_new_state", "vulnerabilities", "attention"),
        ("vuln_down", "vulnerabilities", "attention"),
        ("vuln_waits_again", "vulnerabilities", "problem"),
        ("vuln_off", "vulnerabilities", "info"),
        ("vuln_old_agent", "vulnerabilities", "attention"),
        ("vuln_unread", "vulnerabilities", "attention"),
        ("first_baseline", "baseline", "attention"),
        ("cert_expired", "certificate", "problem"),
        ("cert_soon", "certificate", "attention"),
    ],
)
def test_trouble_is_shown(reports: dict, case: str, item: str, status: str) -> None:
    assert reports[case][item]["status"] == status


def test_healthy_host_is_ok_and_limits_stay_visible(reports: dict) -> None:
    states = {name: item["status"] for name, item in reports["healthy"].items()}
    for name in ("site", "tunnel", "content", "blocking"):
        assert states.pop(name) == "info"
    assert set(states.values()) == {"ok"}


def test_what_the_vulnerability_check_does_not_know_is_named(reports: dict) -> None:
    comment = reports["vuln_unsure"]["vulnerabilities"]["comment"]
    for name in ("unclear 1.0", "not_listed 1.0", "pending 1.0", "not_checkable 1.0"):
        assert name in comment
    assert "gone 1.0" in comment and "Left out: 7" in comment
    assert "not_listed 1.0" in reports["vuln_paid"]["vulnerabilities"]["comment"]
    assert "Last answer" in reports["vuln_down"]["vulnerabilities"]["comment"]
    assert reports["vuln"]["vulnerabilities"]["listed"] == 1
    assert "first baseline" in reports["first_baseline"]["baseline"]["comment"]


def test_unknown_sensor_detail_is_not_hidden(reports: dict) -> None:
    assert "something new" in reports["blind"]["processes"]["comment"]


def test_unchecked_plugins_are_named_with_the_time_of_the_check(reports: dict) -> None:
    comment = reports["unchecked_plugins"]["core"]["comment"]
    assert "paid-forms" in comment and "1 of 7" in comment
    assert "Checked:" in comment
    assert "Checked:" not in reports["healthy"]["core"]["comment"]


def test_other_protection_is_named_and_never_guessed(reports: dict) -> None:
    def comment(case: str) -> str:
        return reports[case]["blocking"]["comment"]

    assert "Installed protection: Wordfence." in comment("protected")
    assert "Installed protection: Solid Security Pro." in comment("protected_pro")
    assert "Checked:" in reports["site_ok"]["site"]["comment"]
    assert "HTTP" in reports["site_http"]["site"]["comment"]
    assert "local" in reports["site_local"]["site"]["comment"]
    assert "No known protection plugin" in comment("healthy")
    for case in ("vuln_off", "vuln_old_agent", "vuln_unread"):
        assert "protection" not in comment(case)
