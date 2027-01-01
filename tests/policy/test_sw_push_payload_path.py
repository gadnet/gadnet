from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_SW = _ROOT / "router/api" / "static" / "sw.js"
_HARNESS = Path(__file__).resolve().parent / "sw_push_harness.js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute the service worker"
)


def _run(case: str) -> dict:
    if not _SW.exists():
        pytest.skip("api/static/sw.js missing")
    result = subprocess.run(
        ["node", str(_HARNESS), str(_SW), case],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, f"harness failed: {result.stderr[:500]}"
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    assert "loadError" not in payload, f"sw.js failed to load: {payload['loadError']}"
    assert "error" not in payload, payload.get("error")
    return payload


def test_valid_push_is_displayed() -> None:
    out = _run("valid")
    assert len(out["showNotification"]) == 1
    shown = out["showNotification"][0]
    assert shown["title"] == "GADNET test notification"
    assert shown["options"]["body"].startswith("If you can read this")


def test_event_has_no_request_or_headers() -> None:
    out = _run("valid")
    assert out["eventHadRequest"] is False
    assert out["eventHadHeaders"] is False
    assert len(out["showNotification"]) == 1


def test_delivery_receipt_is_posted_after_display() -> None:
    out = _run("valid")
    posts = [f for f in out["fetch"] if f["url"] == "/api/v1/push/receipt"]
    assert len(posts) == 1
    body = json.loads(posts[0]["body"])
    assert body["receipt_id"] == "rcpt-abc"
    assert body["outcome"] == "displayed"


def test_push_without_payload_shows_nothing() -> None:
    out = _run("no-data")
    assert out["showNotification"] == []


def test_unparseable_payload_shows_a_fixed_fallback_not_its_content() -> None:
    out = _run("not-json")
    assert len(out["showNotification"]) == 1, "userVisibleOnly was left unsatisfied"

    shown = out["showNotification"][0]
    rendered = json.dumps(shown)
    assert "this is not json" not in rendered, "payload content must never render"
    assert "GADNET" in shown["title"]
    assert "could not be displayed" in shown["options"]["body"]


def test_non_whitelisted_fields_are_stripped() -> None:
    out = _run("hostile-fields")
    assert len(out["showNotification"]) == 1
    options = out["showNotification"][0]["options"]
    assert "onclick" not in options
    assert "renotify" not in options
    assert "receipt_id" not in options
    assert options["body"] == "ok"


def test_source_carries_no_header_lookup() -> None:
    source = _SW.read_text(encoding="utf-8")
    handler = source.split("addEventListener('push'", 1)[-1]
    assert "event.request" not in handler
    assert "event.headers" not in handler
