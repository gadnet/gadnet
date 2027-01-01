from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from api.wp_agent import ingest
from api.wp_agent.vulnerabilities import ALERT_REASON

ROOT = Path(__file__).resolve().parents[3]
HARNESS = ROOT / "tests" / "js" / "wp_agent_alerts_harness.cjs"
AGENT_SOURCES = ROOT / "services" / "wp-agent" / "internal"


def _group(alerts: list[dict]) -> list[dict]:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    result = subprocess.run(
        [node, str(HARNESS)],
        input=json.dumps(alerts).encode(),
        capture_output=True,
        check=True,
        timeout=30,
    )
    return json.loads(result.stdout.decode("utf-8"))


def _alert(category: str, code: str, **extra) -> dict:
    field = "anomaly_type" if category in ("db", "proc") else "reason"
    return {
        "event_id": "x",
        "category": category,
        "severity": "high",
        "summary": f"raw {code}",
        "observed_at": "2026-12-27T20:00:00Z",
        field: code,
        **extra,
    }


def test_the_same_event_repeated_168_times_is_one_entry() -> None:
    repeated = [
        _alert(
            "release",
            "baseline_hash_changed",
            severity="critical",
            diff_summary="pinned=8c7234ca14ae133b got=6cab342b89909304",
            observed_at=f"2026-12-{1 + n // 24:02d}T{n % 24:02d}:11:33Z",
        )
        for n in range(168)
    ]
    newest = _alert(
        "release",
        "baseline_hash_changed",
        severity="medium",
        diff_summary="pinned=8 got=c baseline_recreated prev=0 changed=0 unverified=0",
        observed_at="2026-12-27T20:51:21Z",
    )
    groups = _group([*repeated, newest])
    assert len(groups) == 1
    assert groups[0]["alerts"] == 169
    assert groups[0]["severity"] == "critical"
    assert groups[0]["first"] == "2026-12-01T00:11:33Z"
    assert groups[0]["last"] == "2026-12-27T20:51:21Z"
    assert "No file differs" not in groups[0]["what"]
    assert "No file differs" in _group([newest])[0]["what"]
    changed = {**newest, "diff_summary": "baseline_recreated changed=3 unverified=1"}
    assert "Changed files: 3" in _group([newest, changed])[0]["what"]
    assert "pinned" not in groups[0]["title"] + groups[0]["what"]


def test_a_failed_verification_names_the_files() -> None:
    [group] = _group(
        [
            _alert(
                "release",
                "default:extra_untracked:readme2.txt",
                diff_summary="extra_untracked=1, modified=1; "
                "extra_untracked:readme2.txt, modified:index.php",
            )
        ]
    )
    assert group["subjects"] == ["readme2.txt", "index.php"]


def test_different_sites_and_causes_stay_apart_worst_first() -> None:
    groups = _group(
        [
            _alert("fim", "file_modified", severity="medium", path="a.php"),
            _alert("fim", "file_modified", severity="medium", path="b.php"),
            _alert("fim", "file_modified", severity="medium", site_id="other"),
            _alert("db", "new_admin_user", severity="critical", user_login="eve"),
            _alert("health", "never_seen_before", severity="low"),
            _alert("health", "constructor", severity="low"),
        ]
    )
    assert [g["code"] for g in groups][0] == "new_admin_user"
    assert groups[0]["subjects"] == ["eve"]
    assert len(groups) == 5
    assert {"raw never_seen_before", "raw constructor"} <= {g["title"] for g in groups}


def _sent_codes() -> list[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    patterns = {
        "fim": r"(?:Reason:\s*\"|reason = \"|NewAlert\([^\n]*?\"(?=[a-z]+_))([a-z_0-9]+)\"",
        "updates": r"Notice\{[^\n]*, \"([a-z_0-9]+)\"",
        "dbwatch": r"Type:\s*\"([a-z_0-9]+)\"",
        "procwatch": r"Type:\s*\"([a-z_0-9]+)\"",
    }
    category = {"fim": "fim", "updates": "fim", "dbwatch": "db", "procwatch": "proc"}
    for package, pattern in patterns.items():
        for source in (AGENT_SOURCES / package).glob("*.go"):
            if not source.name.endswith("_test.go"):
                text = source.read_text(encoding="utf-8")
                found |= {(category[package], c) for c in re.findall(pattern, text)}
    weblog = (AGENT_SOURCES / "weblog/weblog.go").read_text(encoding="utf-8")
    kinds = weblog.split("var Types")[0]
    found |= {("web", c) for c in re.findall(r"\n\t[A-Z]\w+\s+= \"([a-z_]+)\"", kinds)}
    return sorted(found)


@pytest.mark.skipif(
    not AGENT_SOURCES.is_dir(), reason="needs services/, absent from the published tree"
)
def test_every_alert_the_agent_sends_has_its_text() -> None:
    codes = _sent_codes()
    assert len(codes) > 25
    sent = {code for _, code in codes}
    assert {"suspicious_code_in_baseline", "plugin_removed"} <= sent
    assert set(ingest._WEB_SUMMARIES) == {c for kind, c in codes if kind == "web"}
    assert {"official_update", "official_new_plugin"} <= sent
    codes.append(("vuln", ALERT_REASON))
    groups = _group([_alert(category, code) for category, code in codes])
    assert [g["title"] for g in groups if g["title"].startswith("raw ")] == []


def test_a_same_size_change_is_named_as_a_change() -> None:
    alert = _alert(
        "fim", "sensitive_file_modified", diff_summary="size +0B; lines +0", path="a"
    )
    assert "the content is different" in _group([alert])[0]["what"]
    alert["diff_summary"] = "size +10B; lines +0"
    assert "the content is different" not in _group([alert])[0]["what"]


@pytest.mark.parametrize(
    ("summary", "expected"),
    [
        ("size +0B; lines +0", ["The size is the same", "existing lines"]),
        ("size +120B; lines +3", ["Bytes added: 120", "more lines than before: 3"]),
        ("size -7B; lines -1", ["Bytes removed: 7", "fewer lines than before: 1"]),
        ("new file 42B", ["The file is new. Size in bytes: 42"]),
        ("mode 0644->0777 uid www-data->www-data", ["Permissions: 0644 → 0777."]),
        (
            "size +1B; new_sinks=[system]; new_sources=[$_GET]; new_hosts=[a.test]",
            ["Bytes added: 1", "programs: system", "sends: $_GET", "code: a.test"],
        ),
        ("behaviors: rce_tainted_os_exec", ["behaviors: rce_tainted_os_exec"]),
    ],
)
def test_a_file_change_is_told_in_sentences(summary: str, expected: list[str]) -> None:
    alert = _alert("fim", "sensitive_file_modified", diff_summary=summary, path="a")
    facts = _group([alert])[0]["facts"]
    assert len(facts) == len(expected)
    for fact, part in zip(facts, expected, strict=True):
        assert part in fact


def test_the_summary_of_another_alert_is_left_alone() -> None:
    alert = _alert("vuln", ALERT_REASON, diff_summary="update to 2; 1 known: CVE-1")
    assert _group([alert])[0]["facts"] == ["update to 2; 1 known: CVE-1"]
