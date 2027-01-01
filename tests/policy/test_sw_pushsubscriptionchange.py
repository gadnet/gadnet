from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[2]
_SW = _REPO / "router/api" / "static" / "sw.js"
_HARNESS = Path(__file__).with_name("sw_push_harness.js")

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node is required to execute sw.js"
)


def _run(case: str) -> dict:
    proc = subprocess.run(
        [shutil.which("node") or "node", str(_HARNESS), str(_SW), case],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"harness failed: {proc.stderr}"
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert "error" not in out, out
    assert "loadError" not in out, out
    return out


def test_a_rotation_rebinds_the_subscription_server_side() -> None:
    out = _run("rekey-with-new")

    posts = [c for c in out["fetch"] if c["url"] == "/api/v1/push/rekey"]
    assert len(posts) == 1, "the rotation was not reported to the server"

    body = json.loads(posts[0]["body"])
    assert body["old_endpoint"].endswith("token=OLD")
    assert body["endpoint"].endswith("token=NEW")
    assert body["keys"]["p256dh"] and body["keys"]["auth"]

    assert body["old_auth"], "nothing authenticates the rebinding"
    assert (
        body["old_auth"] != body["keys"]["auth"]
    ), "the old subscription's secret must be sent, not the new one's"
    assert "+" not in body["old_auth"] and "/" not in body["old_auth"]


def test_the_handler_resubscribes_when_the_ua_supplies_no_replacement() -> None:
    out = _run("rekey-resubscribe")

    assert len(out["subscribed"]) == 1, "the handler did not resubscribe"
    options = out["subscribed"][0]
    assert options["userVisibleOnly"] is True
    assert options["applicationServerKey"] == "APP-SERVER-KEY", (
        "resubscribing under a different application server key would produce a "
        "subscription the server cannot push to"
    )

    posts = [c for c in out["fetch"] if c["url"] == "/api/v1/push/rekey"]
    assert len(posts) == 1


def test_without_the_old_subscription_nothing_is_rebound() -> None:
    out = _run("rekey-no-old")
    assert out["fetch"] == []
    assert out["subscribed"] == []
    assert out["errors"] == []


def test_the_rekey_post_carries_no_credentials_header_expectations() -> None:
    out = _run("rekey-with-new")
    posts = [c for c in out["fetch"] if c["url"] == "/api/v1/push/rekey"]
    body = json.loads(posts[0]["body"])
    assert set(body) == {"old_endpoint", "old_auth", "endpoint", "keys"}
