from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

JS = Path("router/api/static/js")
TEMPLATES = Path("router/api/templates")


def _read(rel: Path) -> str:
    if not rel.exists():
        pytest.skip(f"{rel} missing")
    return rel.read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def bootstrap_src() -> str:
    return _read(JS / "core" / "page-bootstrap.js")


def test_active_set_before_bootstrap(bootstrap_src: str) -> None:
    idx_active = bootstrap_src.find("active = true")
    idx_call = bootstrap_src.find("bootstrap(ctx)")
    assert idx_active != -1, "active=true assignment missing"
    assert idx_call != -1, "bootstrap(ctx) call missing"
    assert idx_active < idx_call, "active must be set BEFORE bootstrap() is called"


def test_ctx_exposes_disposable_api(bootstrap_src: str) -> None:
    for member in (
        "setInterval:",
        "setTimeout:",
        "addEventListener:",
        "trackEventSource:",
        "trackDisposable:",
        "onCleanup:",
        "signal:",
    ):
        assert member in bootstrap_src, f"ctx.{member} missing"


def test_leave_disposes_ctx(bootstrap_src: str) -> None:
    assert "_dispose" in bootstrap_src, "ctx._dispose missing"
    assert "typeof teardown === 'function'" in bootstrap_src


def test_reentrancy_guard(bootstrap_src: str) -> None:
    start = bootstrap_src[bootstrap_src.find("function start()") :]
    start = start[: start.find("function leave()")]
    assert "_dispose()" in start, "start() must dispose the prior ctx on re-entry"


def test_dashboard_teardown_stops_module_autorefresh() -> None:
    src = _read(JS / "admin-dashboard-init.js")
    assert "_stopDashboardModuleAutoRefresh" in src
    assert "dashboardModule" in src and "stopAutoRefresh" in src
    assert src.count("_stopDashboardModuleAutoRefresh()") >= 1


def test_dashboard_visibility_refire_gated_on_timer() -> None:
    src = _read(JS / "admin-dashboard.js")
    handler = src[src.find("_installVisibilityHandler") :]
    handler = handler[: handler.find("_createStatRow")]
    assert (
        "this.autoRefreshTimer" in handler
    ), "visibility re-fire must gate on autoRefreshTimer"


def test_dashboard_teardown_detaches_gadnetadmin_visibility_handler() -> None:
    init_src = _read(JS / "admin-dashboard-init.js")
    assert (
        init_src.count("window.GadnetAdmin.stopAutoRefresh()") >= 2
    ), "both _dashboardCleanup variants must call GadnetAdmin.stopAutoRefresh()"
    admin_src = _read(JS / "admin.js")
    stop = admin_src[admin_src.find("stopAutoRefresh()") :]
    stop = stop[: stop.find("showStatus(")]
    assert (
        "removeEventListener('visibilitychange'" in stop
    ), "GadnetAdmin.stopAutoRefresh must detach the visibilitychange handler"


def test_dashboard_bootstrap_is_ctx_aware() -> None:
    src = _read(JS / "admin-dashboard-init.js")
    assert "registerPageBootstrap('dashboard', async function (ctx)" in src
    assert "window.__dashboardPageSignal" in src
    assert (
        "signal: window.__dashboardPageSignal" in src
    ), "prefetch must carry the signal"


def test_dashboard_fetches_carry_abort_signal() -> None:
    src = _read(JS / "admin-dashboard.js")
    assert "function _pageSignal()" in src
    for call in (
        "apiCall('/dashboard/aggregated', {",
        "apiCall('/dashboard', {",
        "apiCall('/session-policies/stats', {",
        "apiCall('/devices/admin-device-info', {",
        "apiCall(path, { signal: _pageSignal() })",
    ):
        assert call in src, f"missing signal-threaded call: {call}"
    assert src.count("signal: _pageSignal()") >= 6, "zone-popup fetch + apiCalls"
    assert "name === 'AbortError'" in src, "abort guards missing in admin-dashboard.js"
    wifi_src = _read(JS / "admin-wifi.js")
    assert "apiCall('/wifi/status', { signal })" in wifi_src
    assert "name === 'AbortError'" in wifi_src, "abort guards missing in admin-wifi.js"


def test_users_visibility_gated_on_page_active() -> None:
    src = _read(JS / "users.js")
    assert "pageActive" in src
    assert (
        "if (!pageActive) return;" in src
    ), "visibility handler must bail when page inactive"
    assert "pageActive = true" in src, "init must mark the page active"
    assert "pageActive = false" in src, "spaTeardown must mark the page inactive"


def test_device_js_dead_autorefresh_removed() -> None:
    src = _read(JS / "device.js")
    assert (
        "startAutoRefresh" not in src
    ), "dead GadnetDevice.startAutoRefresh must be removed"


def test_setup_restart_poll_pauses_when_hidden() -> None:
    src = _read(TEMPLATES / "service_restarting.html")
    assert "function scheduleNext()" in src
    assert "document.hidden" in src
    assert src.count("setTimeout(checkHealth, checkInterval)") == 1


def test_api_client_rethrows_abort_before_wrapping() -> None:
    src = _read(JS / "core" / "api-client.js")
    catch_block = src[src.find("await transport.apiCall(path, fetchOptions)") :]
    idx_abort = catch_block.find("'AbortError'")
    idx_parse = catch_block.find("_parseError(err)")
    assert idx_abort != -1, "AbortError rethrow missing in APIClient.request"
    assert idx_parse != -1, "_parseError call missing in APIClient.request"
    assert idx_abort < idx_parse, "AbortError must be rethrown before APIError wrapping"


def test_no_local_escapehtml_reimplementations() -> None:
    for rel in (
        "smart-home.js",
        "traffic-destinations.js",
        "push-protection.js",
        "tls-fingerprint.js",
        "dns-protocol.js",
    ):
        src = _read(JS / rel)
        assert (
            "HTMLSecurity.escapeHtml(" in src
        ), f"{rel}: must delegate to HTMLSecurity"
        assert (
            "div.textContent" not in src
        ), f"{rel}: textContent escape trick must not return (quote-blind)"


def test_no_bespoke_csrf_writes_in_migrated_pages() -> None:
    for rel in (
        "admin-geoblock.js",
        "admin-p2p-block.js",
        "admin-sni-mode.js",
        "anomaly-page.js",
    ):
        src = _read(JS / rel)
        assert "X-CSRF-Token" not in src, f"{rel}: bespoke CSRF write path returned"
        assert "APIClient" in src, f"{rel}: APIClient transport missing"
        assert "name === 'AbortError'" in src, f"{rel}: abort guards missing"
        assert "pageSignal" in src, f"{rel}: page signal threading missing"


def test_dns_filter_registers_spa_teardown() -> None:
    src = _read(JS / "dns-filter.js")
    assert (
        "registerPageBootstrap('dns-filter', _bootstrapDnsFilter, _teardownDnsFilter)"
        in src
    ), "dns-filter must pass a teardown that calls destroy()"
    assert "window.dnsFilterManager.destroy()" in src


def test_active_sessions_teardown_removes_document_listeners() -> None:
    src = _read(JS / "active-sessions.js")
    teardown = src[src.find("function spaTeardown()") :]
    teardown = teardown[: teardown.find("registerPageBootstrap")]
    for handler in ("documentClickHandler", "documentKeydownHandler"):
        assert (
            "document.removeEventListener" in teardown and handler in teardown
        ), f"spaTeardown must remove {handler}"


def test_devices_delegation_rebinds_per_visit() -> None:
    src = _read(JS / "devices.js")
    teardown = src[src.find("function spaTeardown()") :]
    teardown = teardown[: teardown.find("registerPageBootstrap")]
    assert "eventDelegationSetup = false" in teardown
    assert "docEscapeHandler" in teardown and "docOutsideClickHandler" in teardown


def test_table_utils_scroll_listener_fast_bails() -> None:
    src = _read(JS / "admin-table-utils.js")
    assert "closeTableDropdownsIfAnyOpen" in src
    assert ".dropdown-menu:not(.hidden)" in src


@pytest.fixture(scope="module")
def router_src() -> str:
    return _read(JS / "admin-router.js")


def test_router_serves_stale_shell_in_short_circuit(router_src: str) -> None:
    assert "function readRouteHtmlStale(" in router_src, "readRouteHtmlStale missing"
    assert (
        "routeHtmlStaleTtlSec" in router_src
    ), "stale read must use the operator-tunable ceiling"
    short = router_src[router_src.find("Shell-cache short-circuit") :]
    short = short[: short.find("var payloadPromise;")]
    assert (
        "readRouteHtmlStale(url)" in short
    ), "short-circuit must read stale-tolerant, not TTL-gated"
    assert "if (!readRouteHtml(url))" in short, "revalidate must gate on TTL freshness"


def test_router_warm_loop_not_sticky(router_src: str) -> None:
    assert (
        "routeHtmlWarmed" not in router_src
        or router_src.count("routeHtmlWarmed") == 1
    ), "sticky routeHtmlWarmed flag must be gone"
    warm = router_src[router_src.find("function warmSidebarRoutes(") :]
    warm = warm[: warm.find("function scheduleIdleWarm(")]
    assert (
        "if (isHubPath(anchor.href) || readRouteHtmlStale(anchor.href)) { continue; }"
        in warm
    ), "warm loop must skip only routes that already have a (stale-ok) shell"


def test_router_cold_path_paints_placeholder(router_src: str) -> None:
    assert "function renderNavPlaceholder(" in router_src
    idx_placeholder = router_src.find("renderNavPlaceholder();")
    idx_livefetch = router_src.find("payloadPromise = liveFetch();")
    assert idx_placeholder != -1, "renderNavPlaceholder not called on the cold path"
    assert idx_livefetch != -1
    assert (
        idx_placeholder < idx_livefetch
    ), "placeholder must paint before the awaited liveFetch"
    apply_start = router_src.find("function applyResponseDocument(")
    apply_fn = router_src[apply_start:]
    next_fn = apply_fn.find("\n    function ", 1)
    apply_fn = apply_fn[:next_fn] if next_fn != -1 else apply_fn
    assert (
        "removeAttribute('aria-busy')" in apply_fn
    ), "applyResponseDocument must clear the placeholder busy state on swap"


def test_dashboard_paints_from_cache_before_auth() -> None:
    src = _read(JS / "admin-dashboard-init.js")
    idx_paint = src.find("GadnetAdmin.paintCachedDashboard()")
    idx_auth = src.find("await GadnetAuth.init()")
    assert idx_paint != -1, "paintCachedDashboard() call missing"
    assert idx_auth != -1
    assert idx_paint < idx_auth, "paint must run BEFORE the auth await"


def test_dashboard_early_paint_does_not_flip_admin_alias() -> None:
    src = _read(JS / "admin.js")
    paint = src[src.find("static paintCachedDashboard()") :]
    paint = paint[: paint.find("async initialize()")]
    assert "GadnetAdmin._pending" in paint, "early paint must use the _pending slot"
    assert (
        "window.GadnetAdmin" not in paint
    ), "early paint must NOT flip window.GadnetAdmin (aliasing hazard)"
    init = src[src.find("static init()") :]
    init = init[: init.find("static paintCachedDashboard()")]
    assert "GadnetAdmin._pending || new GadnetAdmin()" in init
    assert "GadnetAdmin._pending = null" in init


def test_dashboard_paint_extracted_and_floor_preserved() -> None:
    src = _read(JS / "admin-dashboard.js")
    assert "paintFromCache()" in src, "paintFromCache method missing"
    assert (
        "const coldEntry = !this._realLoadStarted;" in src
    ), "coldEntry must key on _realLoadStarted, not dashboardData"


def _run_node_harness(rel: str) -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node not available")
    harness = Path(rel)
    if not harness.exists():
        pytest.skip("harness missing")
    result = subprocess.run(
        [node, str(harness)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, f"{rel} failed:\n{result.stdout}\n{result.stderr}"
    assert "0 failed" in result.stdout


def test_page_bootstrap_behaviour_via_node() -> None:
    _run_node_harness("tests/js/page_bootstrap_harness.js")


def test_router_shell_cache_behaviour_via_node() -> None:
    _run_node_harness("tests/js/admin_router_shell_cache_harness.js")


def test_page_freshness_reset_behaviour_via_node() -> None:
    _run_node_harness("tests/js/page_freshness_reset_harness.js")


def test_auth_indeterminate_starts_reconnect_recovery() -> None:
    src = _read(JS / "auth.js")
    branch = src[src.find("if (result === 'indeterminate')") :]
    branch = branch[: branch.find("result === false")]
    assert (
        "this.startReconnectRecovery(" in branch
    ), "indeterminate-exhausted must start reconnect recovery"


def test_shared_auth_reconnect_recovery_defined() -> None:
    src = _read(JS / "shared-auth.js")
    for member in (
        "startReconnectRecovery(",
        "_showReconnectingOverlay(",
        "_hideReconnectingOverlay(",
        "static _reconnecting",
    ):
        assert member in src, f"shared-auth.js missing {member}"
    recovery = src[src.find("startReconnectRecovery(reason") :]
    recovery = recovery[: recovery.find("    _showReconnectingOverlay() {")]
    assert "_redirectToLoginOnce(reason)" in recovery, "recovery must redirect on 401"
    assert "window.location.reload()" in recovery, "recovery must reload on recovery"


def test_dashboard_banner_suppressed_while_reconnecting() -> None:
    src = _read(JS / "admin-dashboard-init.js")
    assert "SharedAuthService._reconnecting" in src
    assert "if (!reconnecting" in src, "banner must be gated on !reconnecting"


def test_reconnect_recovery_behaviour_via_node() -> None:
    _run_node_harness("tests/js/reconnect_recovery_harness.js")
