from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]
_HARNESS = _ROOT / "tests" / "js" / "i18n_bootstrap_harness.js"

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None, reason="node required to execute i18n.js"
)


@pytest.fixture(scope="module")
def cases() -> dict:
    if not _HARNESS.exists():
        pytest.skip("harness missing")
    result = subprocess.run(
        ["node", str(_HARNESS), str(_ROOT)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        encoding="utf-8",
    )
    assert result.returncode == 0, f"harness failed: {result.stderr[:500]}"
    payload = json.loads(result.stdout.strip().splitlines()[-1])
    assert "loadError" not in payload, payload.get("loadError")
    for name, case in payload["cases"].items():
        assert "error" not in case, f"{name}: {case['error']}"
    return payload["cases"]


def test_polish_document_fetches_the_catalogue_and_translates(cases: dict) -> None:
    c = cases["polish_document_fetches_the_catalogue_and_translates"]
    assert c["readyIsPromise"] is True
    assert c["fetched"] == ["/static/data/i18n/pl/messages.json"]
    assert c["locale"] == "pl"
    assert c["before"] == "Everything looks fine right now."
    assert c["after"] == "Wszystko wygląda dobrze."
    assert c["verdict"] == "Wszystko w porządku"


def test_reorder_announcement_no_longer_reads_a_raw_key(cases: dict) -> None:
    moved = cases["polish_document_fetches_the_catalogue_and_translates"]["moved"]
    assert "bento.reorder.moved" not in moved
    assert "Stan routera" in moved and "2" in moved and "11" in moved


def test_english_document_fetches_nothing(cases: dict) -> None:
    c = cases["english_document_does_not_fetch"]
    assert c["fetched"] == []
    assert c["locale"] == "en"
    assert c["text"] == "Everything looks fine right now."


def test_failed_fetch_degrades_to_english_not_raw_keys(cases: dict) -> None:
    c = cases["failed_fetch_keeps_english_defaults_not_raw_keys"]
    assert c["fetched"], "the load must at least be attempted"
    assert c["text"] == "Everything looks fine right now."


def test_disabled_storage_does_not_block_the_catalogue(cases: dict) -> None:
    c = cases["broken_local_storage_still_loads_the_catalogue"]
    assert c["text"] == "Wszystko wygląda dobrze."


def test_page_bootstrap_waits_for_the_catalogue_once(cases: dict) -> None:
    c = cases["page_bootstrap_waits_for_the_catalogue"]
    assert c["calledBeforeRelease"] == 0
    assert c["calledBeforeReleaseAfterTick"] == 0
    assert c["calledAfterRelease"] == 1
    assert c["firstText"] == "Wszystko wygląda dobrze."
    assert c["calledAfterRevisit"] == 2


def test_page_bootstrap_cap_never_strands_a_page(cases: dict) -> None:
    c = cases["page_bootstrap_cap_releases_a_stuck_catalogue"]
    assert c["ran"] is True
    assert 1400 <= c["waitedMs"] <= 1900, c


def test_leaving_before_the_catalogue_cancels_the_pending_bootstrap(
    cases: dict,
) -> None:
    assert cases["leave_before_release_cancels_the_pending_bootstrap"]["calls"] == 0
