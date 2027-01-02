from __future__ import annotations

import json
import shutil
import subprocess
import time
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from api.network.switch.drivers.tplink_easy_smart import TPLinkEasySmartDriver

ROOT = Path(__file__).resolve().parents[2]
VM_BROWSER = ROOT / "router/api/static/js/vm-browser.js"
SECRET = "/etc/gadnet/private-detail"


def _driver() -> TPLinkEasySmartDriver:
    driver = TPLinkEasySmartDriver.__new__(TPLinkEasySmartDriver)
    driver._bitmap_vlan = False
    driver._ports = 0
    return driver


def test_unterminated_vlan_array_is_parsed_in_linear_time():
    page = "vlanData=[" + "[] " * 5000 + "x"
    started = time.perf_counter()
    assert _driver()._parse_vlan_config(page) == []
    assert time.perf_counter() - started < 2


@pytest.mark.parametrize("separator", [",", " , ", "\n", ",\n  "])
def test_vlan_array_keeps_every_row(separator):
    rows = separator.join(['[1, "Default", 2, 2]', '[10, "Trusted", 2, 1]'])
    vlans = _driver()._parse_vlan_config(f"vlanData = [ {rows} ];")
    assert [vlan.vlan_id for vlan in vlans] == [1, 10]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_vm_browser_frames_only_http_urls():
    urls = [
        "javascript://x/%0aalert(1)",
        "JavaScript://x/%0aalert(1)",
        "data://text/html,x",
        "file:///etc/passwd",
        "http://[",
        "example.com/a",
        "http://example.com/",
    ]
    script = """
const vm = require('vm'), fs = require('fs');
const w = {};
const el = (tag) => ({ tag, setAttribute() {}, addEventListener() {}, appendChild() {} });
const made = [];
const document = { createElement: (tag) => { const e = el(tag); made.push(e); return e; } };
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'),
    { window: w, URL, console, document, setTimeout: () => 0, clearTimeout() {} });
console.log(JSON.stringify(JSON.parse(process.argv[2]).map((url) => {
    made.length = 0;
    const page = Object.create(w.VMBrowser.prototype);
    page.leftPanel = el('div');
    let blocked = false;
    page._renderBlockedPage = () => { blocked = true; };
    page._renderIframe(url);
    const frame = made.find((e) => e.tag === 'iframe');
    return blocked && !frame ? null : frame.src;
})));
"""
    result = subprocess.run(
        ["node", "-e", script, str(VM_BROWSER), json.dumps(urls)],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    assert json.loads(result.stdout) == [
        None,
        None,
        None,
        None,
        None,
        "https://example.com/a",
        "http://example.com/",
    ]


@pytest.mark.asyncio
async def test_pin_status_hides_the_exception():
    from api.network.captive_portal import http_app

    class Broken:
        @property
        def ap_info(self):
            raise RuntimeError(SECRET)

    with patch("api.network.wireless.setup_ap.setup_ap_manager", Broken()):
        body = await http_app.get_pin_status()
    assert body["active"] is False
    assert SECRET not in json.dumps(body)


@pytest.mark.asyncio
async def test_refresh_refusal_hides_the_exception():
    from api.auth import endpoints

    sec = MagicMock(record_failed_attempt=AsyncMock(), log_security_event=AsyncMock())
    monitor = MagicMock(record_failed_refresh=AsyncMock())
    request = MagicMock(headers={"user-agent": "test"})
    with (
        patch.object(endpoints, "security_manager", sec),
        patch("api.auth.tokens.token_monitor", monitor),
    ):
        response = await endpoints._handle_refresh_error(
            RuntimeError(SECRET), request, "192.0.2.10", None
        )
    assert response.status_code == 401
    assert SECRET.encode() not in response.body
    assert SECRET in monitor.record_failed_refresh.await_args.args


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("route", "method"),
    [
        ("trigger_database_sync", "perform_full_sync"),
        ("database_integrity_check", "data_integrity_check"),
    ],
)
async def test_backup_errors_hide_the_exception(route, method):
    from api.core import database
    from api.infrastructure.backup import backup

    db = MagicMock(**{method: AsyncMock(side_effect=RuntimeError(SECRET))})
    kwargs = {"current_user": MagicMock(username="admin")}
    if method == "perform_full_sync":
        kwargs["direction"] = backup.DatabaseSyncDirection.FILE_TO_REDIS
    with (
        patch.object(database, "db", db),
        patch.object(database, "is_db_initialized", return_value=True),
    ):
        body = await getattr(backup, route)(**kwargs)
    assert body["status"] == "error"
    assert SECRET not in json.dumps(body)
