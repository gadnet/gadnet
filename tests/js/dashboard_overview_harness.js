'use strict';

const fs = require('fs');
const path = require('path');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');
const emit = (payload) => {
    console.log(JSON.stringify(payload));
    process.exit(0);
};

const elements = new Map();

function fakeElement(id) {
    const attrs = new Map();
    const classes = new Set();
    const el = {
        id,
        textContent: '',
        innerHTML: '',
        className: '',
        href: '',
        hidden: false,
        open: false,
        onclick: null,
        style: {},
        children: [],
        parentNode: { replaceChild: (fresh, old) => { elements.set(old.id, fresh); } },
        cloneNode: () => {
            const fresh = fakeElement(id);
            classes.forEach((c) => fresh.classList.add(c));
            return fresh;
        },
        focus: () => { document.activeElement = el; },
        ownerDocument: null,
        classList: {
            add: (c) => classes.add(c),
            remove: (c) => classes.delete(c),
            contains: (c) => classes.has(c),
            toggle: (c, force) => {
                const on = force === undefined ? !classes.has(c) : !!force;
                if (on) classes.add(c); else classes.delete(c);
                return on;
            },
        },
        setAttribute: (k, v) => { attrs.set(k, String(v)); },
        getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
        removeAttribute: (k) => { attrs.delete(k); },
        hasAttribute: (k) => attrs.has(k),
        appendChild: (child) => { el.children.push(child); return child; },
        replaceChildren: (...nodes) => {
            el.children = nodes.map((n) => (typeof n === 'string' ? { textContent: n } : n));
            el.textContent = el.children.map((n) => n.textContent || '').join('');
        },
        append: (...nodes) => {
            nodes.forEach((n) => el.children.push(typeof n === 'string' ? { textContent: n } : n));
            el.textContent = el.children.map((n) => n.textContent || '').join('');
        },
        listeners: {},
        addEventListener: (type, fn) => { (el.listeners[type] = el.listeners[type] || []).push(fn); },
        click: () => { (el.listeners.click || []).forEach((fn) => fn({ target: el })); },
        removeEventListener: () => {},
        scrollIntoView: () => {},
        querySelector: () => null,
        querySelectorAll: () => [],
        _classes: classes,
    };
    return el;
}

function resetDom() {
    elements.clear();
    document.activeElement = null;
}

globalThis.window = globalThis;
globalThis.document = {
    addEventListener() {},
    getElementById(id) {
        if (!elements.has(id)) elements.set(id, fakeElement(id));
        return elements.get(id);
    },
    querySelector(selector) {
        return selector === '[data-card-id="next-action"]' ? elements.get('next-action-card') || null : null;
    },
    querySelectorAll() { return []; },
    createElement(tag) { return fakeElement(tag); },
    createTextNode(text) { return { textContent: text }; },
    createDocumentFragment() { return fakeElement('#fragment'); },
    readyState: 'loading',
};
globalThis.fetch = async () => ({ ok: false, status: 503, json: async () => ({}) });
globalThis.GadnetLogger = { log() {}, debug() {}, warn() {}, error() {} };
globalThis.DebugLogger = globalThis.GadnetLogger;
globalThis.Toast = { info() {}, error() {}, success() {}, warning() {} };
globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };

function loadEnglishDefaults() {
    const src = fs.readFileSync(path.resolve(root, 'router/api/static/js/i18n.js'), 'utf8');
    const out = {};
    const re = /'((?:[a-zA-Z0-9_]+\.)+[a-zA-Z0-9_]+)':\s*'((?:[^'\\]|\\.)*)'/g;
    let m;
    while ((m = re.exec(src)) !== null) {
        if (!(m[1] in out)) out[m[1]] = m[2].replace(/\\'/g, "'");
    }
    return out;
}

function loadPolish() {
    return JSON.parse(fs.readFileSync(
        path.resolve(root, 'router/api/static/data/i18n/pl/messages.json'), 'utf8'));
}

let catalogue = {};
function installTranslator(table) {
    catalogue = table;
    globalThis.t = (key, fallbackOrParams, maybeParams) => {
        let params = maybeParams;
        let fallback = null;
        if (typeof fallbackOrParams === 'string') fallback = fallbackOrParams;
        else if (fallbackOrParams && typeof fallbackOrParams === 'object') params = fallbackOrParams;
        let text = Object.prototype.hasOwnProperty.call(catalogue, key)
            ? catalogue[key]
            : (fallback !== null ? fallback : key);
        if (params) {
            Object.keys(params).forEach((name) => {
                text = text.split('{' + name + '}').join(String(params[name]));
            });
        }
        return text;
    };
}

try {
    require(path.resolve(root, 'router/api/static/js/security-utils.js'));
    require(path.resolve(root, 'router/api/static/js/dashboard-snapshot.js'));
    require(path.resolve(root, 'router/api/static/js/admin-dashboard.js'));
} catch (err) {
    emit({ loadError: String((err && err.stack) || err) });
}

const AdminDashboard = globalThis.AdminDashboard;
if (typeof AdminDashboard !== 'function') {
    emit({ loadError: 'AdminDashboard was not exported' });
}
for (const name of ['renderVerdict', 'renderOverviewSummary', '_composeOverviewPills']) {
    if (typeof AdminDashboard.prototype[name] !== 'function') {
        emit({ loadError: 'AdminDashboard.prototype.' + name + ' missing' });
    }
}

const healthy = (n) => ({ status: 'healthy', name: n });

function basePayload() {
    return {
        device_stats: {
            total_devices: 9,
            online_devices: 7,
            devices_by_zone: { trusted: 5, isolation: 2, guest: 2 },
            devices_by_connection_type: { wifi: 6, ethernet: 3 },
        },
        health_checks: {
            overall_status: 'healthy',
            checks: {
                firewall: healthy('firewall'),
                bridges: healthy('bridges'),
                redis: healthy('redis'),
                security_monitor: healthy('security_monitor'),
                wifi: healthy('wifi'),
                unbound: healthy('unbound'),
                dnsmasq: healthy('dnsmasq'),
            },
        },
        blocked_today: 3,
        internet_connectivity: { status: 'online', dns_ok: true, https_ok: true, unavailable: false },
        security_summary: { unavailable: false },
        attention: { items: [], sources: { updates: 'ok', dns_filter: 'ok', service_guard: 'ok' } },
        dns_summary: { qps: 1.2, blocked_24h: 340, allowed_24h: 5000 },
        system_info: {
            cpu: { usage_percent: 12 },
            memory: { usage_percent: 41 },
            disk: { usage_percent: 33 },
            cpu_temperature: { celsius: 48.2 },
        },
        crypto_summary: { cert_expiry_soon: [] },
        admin_device: { pending_count: 0 },
    };
}

function render(payload) {
    resetDom();
    const dash = Object.create(AdminDashboard.prototype);
    dash.admin = { dashboardData: payload };
    dash._noteStartup(payload);
    clearTimeout(dash._startupTimer);
    dash.renderVerdict();
    dash.renderOverviewSummary();
    const card = document.getElementById('overview');
    const cta = document.getElementById('verdict-cta');
    return {
        state: card.getAttribute('data-verdict-state'),
        headline: document.getElementById('verdict-headline').textContent,
        detail: document.getElementById('verdict-detail').textContent,
        pills: document.getElementById('overview-summary').children
            .map((c) => ({ text: c.textContent, tone: c.getAttribute('data-tone') })),
        summary: document.getElementById('overview-summary').textContent,
        ctaHidden: cta.classList.contains('hidden'),
        warmupNote: (() => {
            const box = document.getElementById('verdict-warmup');
            return box ? box.textContent : null;
        })(),
        ctaLabel: cta.textContent,
        internetChip: document.getElementById('verdict-chip-internet').textContent,
        blockedChip: document.getElementById('verdict-chip-blocked').textContent,
        secondary: document.getElementById('verdict-secondary').children
            .map((c) => c.textContent).join(' | '),
        connPills: document.getElementById('verdict-chip-devices-conn').children
            .map((c) => ({ kind: c.className, text: c.textContent })),
        leaksKey: /\b(?:overview|attention|verdict|nextAction)\.[a-zA-Z0-9_.]+/.test(
            document.getElementById('overview-summary').textContent
            + ' ' + document.getElementById('verdict-headline').textContent
            + ' ' + document.getElementById('verdict-detail').textContent
            + ' ' + document.getElementById('overview-summary').children
                .map((c) => c.textContent).join(' ')),
    };
}

const cases = {};
const run = (name, fn) => {
    try {
        cases[name] = fn();
    } catch (err) {
        cases[name] = { error: String((err && err.stack) || err) };
    }
};

const EN = loadEnglishDefaults();
const PL = loadPolish();

installTranslator(EN);

run('en_safe', () => render(basePayload()));

run('en_degraded_one_failing_check', () => {
    const p = basePayload();
    p.health_checks.checks.unbound = { status: 'unhealthy', reason: 'unbound_not_running' };
    return render(p);
});

run('en_many_blocks_still_safe', () => {
    const p = basePayload();
    p.blocked_today = 400;
    p.dns_summary.blocked_24h = 9000;
    return render(p);
});

const attention = (...items) => ({ items, sources: {} });
const item = (id, severity, params, href) => ({ id, severity, params: params || {}, href: href || '/admin/x' });

run('en_dns_failopen', () => {
    const p = basePayload();
    p.attention = attention(item('dns_failopen', 'critical', {}, '/admin/dns-filter'));
    return render(p);
});

run('en_update_failed_and_reboot', () => {
    const p = basePayload();
    p.attention = attention(
        item('reboot_pending', 'warning', { at: null }),
        item('update_failed', 'critical', { version: '0.1.38', rolled_back: true }),
        item('backup_stale', 'warning', { days: 3 }),
    );
    return render(p);
});

run('en_guardian_request', () => {
    const p = basePayload();
    p.attention = attention(item('guardian_requests', 'warning',
        { count: 1, username: 'ola', target: 'roblox.com' }, '/admin/users#guardian'));
    return render(p);
});

run('en_update_available_info_only', () => {
    const p = basePayload();
    p.attention = attention(item('update_available', 'info', { version: '0.1.38' }));
    return render(p);
});

run('en_wan_offline', () => {
    const p = basePayload();
    p.network_status = { router_status: 'offline' };
    p.internet_connectivity = { status: 'offline', dns_ok: false, https_ok: false, unavailable: false };
    return render(p);
});

run('en_probe_unavailable', () => {
    const p = basePayload();
    p.internet_connectivity = { status: 'unknown', unavailable: true };
    return render(p);
});
run('en_stale_probe', () => {
    const p = basePayload();
    p.internet_connectivity._stale = true;
    return render(p);
});
run('en_missing_required_check', () => {
    const p = basePayload();
    delete p.health_checks.checks.firewall;
    return render(p);
});
run('en_stale_health_checks', () => {
    const p = basePayload();
    p.health_checks._stale = true;
    return render(p);
});
run('en_monitor_fault_before_certificate', () => {
    const p = basePayload();
    p.health_checks.checks.security_monitor = {status:'warning',reason:'security_monitor_stale'};
    p.crypto_summary.cert_expiry_soon = [{name:'client-cert-012',days:7}];
    return render(p);
});
run('en_snoozed_monitoring_fault', () => {
    const p = basePayload();
    p.internet_connectivity.unavailable = true;
    const oldGet = localStorage.getItem;
    localStorage.getItem = (key) => key === 'gadnet:attention:snooze:monitoring_unverified'
        ? JSON.stringify({sig:'monitoring_unverified|{}',until:Date.now()+86400000}) : null;
    try { return render(p); } finally { localStorage.getItem = oldGet; }
});
run('en_dns_degraded', () => {
    const p = basePayload();
    p.internet_connectivity = { status: 'degraded', dns_ok: false, https_ok: true };
    return render(p);
});
run('en_missing_block_counts', () => {
    const p = basePayload();
    p.blocked_today = null;
    p.dns_summary = { unavailable: true };
    return render(p);
});
run('en_mandatory_disabled', () => {
    const p = basePayload();
    p.health_checks.checks.security_monitor = { status: 'disabled' };
    return render(p);
});
run('en_optional_wifi_absent', () => {
    const p = basePayload();
    p.health_checks.checks.wifi = { status: 'not_available' };
    return render(p);
});

run('en_safe_all_sources_answered', () => {
    const p = basePayload();
    p.attention = { items: [], sources: { dns_filter: 'ok', backups: 'ok', updates: 'ok' } };
    return render(p);
});

run('en_source_error', () => {
    const p = basePayload();
    p.attention = { items: [], sources: { backups: 'error', updates: 'ok', hardware: 'absent' } };
    return render(p);
});

run('en_pending_devices', () => {
    const p = basePayload();
    p.admin_device.pending_count = 2;
    return render(p);
});

run('en_nothing_blocked_no_isolation', () => {
    const p = basePayload();
    p.blocked_today = 0;
    p.dns_summary.blocked_24h = 0;
    p.device_stats.devices_by_zone = { trusted: 9 };
    return render(p);
});

run('en_hardware_busy_and_cert', () => {
    const p = basePayload();
    p.system_info.cpu.usage_percent = 95;
    p.system_info.cpu_temperature.celsius = 70;
    p.crypto_summary.cert_expiry_soon = [{ name: 'admin.gadnet', days: 12 }];
    return render(p);
});

run('en_no_data', () => render({}));

run('en_admin_phone_on_wifi', () => {
    const p = basePayload();
    p.device_stats.total_devices = 1;
    p.device_stats.online_devices = 1;
    p.device_stats.devices_by_zone = { admin: 1 };
    p.device_stats.devices_by_connection_type = { wifi: 1 };
    return render(p);
});

run('en_legacy_certificate_label', () => {
    const p = basePayload();
    p.device_stats.total_devices = 1;
    p.device_stats.online_devices = 1;
    p.device_stats.devices_by_zone = { admin: 1 };
    p.device_stats.devices_by_connection_type = { certificate: 1 };
    return render(p);
});

run('legend_dialog_flow', () => {
    resetDom();
    const dash = Object.create(AdminDashboard.prototype);
    const trigger = document.getElementById('overview-legend-open');
    const dialog = document.getElementById('overview-legend-dialog');
    const target = document.getElementById('zones-title');
    const log = [];
    dialog.showModal = () => { dialog.open = true; log.push('showModal'); };
    dialog.close = () => {
        dialog.open = false;
        log.push('close');
        (dialog.listeners.close || []).forEach((fn) => fn());
    };
    target.scrollIntoView = () => log.push('scroll:zones-title');
    target.focus = () => log.push('focus:zones-title');
    dash._bindOverviewLegend();
    dash._bindOverviewLegend();
    (trigger.listeners.click || []).forEach((fn) => fn({}));
    const link = {
        getAttribute: (k) => (k === 'href' ? '#zones-title' : null),
        closest: (sel) => (sel.startsWith('a.overview-legend-name') ? link : null),
    };
    let prevented = false;
    (dialog.listeners.click || []).forEach((fn) => fn({
        target: link,
        preventDefault: () => { prevented = true; },
    }));
    return {
        log,
        prevented,
        triggerListeners: (trigger.listeners.click || []).length,
        openAfter: dialog.open,
    };
});

run('en_safe_only_blocked_changed', () => {
    const p = basePayload();
    p.blocked_today = 0;
    return render(p);
});

run('template_placeholder', () => {
    const src = fs.readFileSync(path.resolve(root, 'router/api/templates/admin_dashboard.html'), 'utf8');
    const m = src.match(/<div id="overview-summary"[^>]*>\{\{ _\('([^']+)'\) \}\}<\/div>/);
    return { placeholder: m ? m[1] : null };
});

run('en_catalogue_has_every_overview_key', () => {
    const src = fs.readFileSync(path.resolve(root, 'router/api/static/js/admin-dashboard.js'), 'utf8');
    const used = new Set();
    const re = /'((?:overview|attention|verdict|nextAction)\.[a-zA-Z0-9_.]+)'/g;
    let m;
    while ((m = re.exec(src)) !== null) if (!m[1].endsWith('.')) used.add(m[1]);
    const missingEn = [...used].filter((k) => !(k in EN));
    const missingPl = [...used].filter((k) => !(k in PL));
    return { used: [...used].sort(), missingEn, missingPl };
});

run('every_attention_id_has_a_title', () => {
    const src = fs.readFileSync(path.resolve(root, 'router/api/static/js/admin-dashboard.js'), 'utf8');
    const m = src.match(/const ATTENTION_ORDER = \[([\s\S]*?)\];/);
    const ids = [...m[1].matchAll(/'([a-z_]+)'/g)].map((x) => x[1]);
    return {
        ids,
        missingEn: ids.filter((i) => !(('attention.title.' + i) in EN)),
        missingPl: ids.filter((i) => !(('attention.title.' + i) in PL)),
    };
});

const startup = (remaining) => ({ startup: { remaining_seconds: remaining, grace_seconds: 180, uptime_seconds: 180 - remaining } });
const coldBoot = () => {
    const p = basePayload();
    p.internet_connectivity = { status: 'unknown', unavailable: true };
    p.health_checks = {};
    p._meta = startup(150);
    return p;
};

run('en_warmup_cold_boot', () => render(coldBoot()));

run('en_warmup_offline_probe', () => {
    const p = basePayload();
    p.internet_connectivity = { status: 'offline', dns_ok: false, https_ok: false, unavailable: false };
    p.health_checks.checks.security_monitor = { status: 'degraded', reason: 'monitor_not_running' };
    p._meta = startup(120);
    return render(p);
});

run('en_warmup_settled_early', () => {
    const p = basePayload();
    p._meta = startup(150);
    return render(p);
});

run('en_warmup_over_still_offline', () => {
    const p = basePayload();
    p.network_status = { router_status: 'offline' };
    p.internet_connectivity = { status: 'offline', dns_ok: false, https_ok: false, unavailable: false };
    p._meta = startup(0);
    return render(p);
});

run('en_warmup_server_event_wins', () => {
    const p = coldBoot();
    p.attention = attention(item('update_failed', 'critical', { version: '0.1.40', rolled_back: true }));
    return render(p);
});

run('en_stale_degraded_probe', () => {
    const p = basePayload();
    p.internet_connectivity = { status: 'degraded', dns_ok: true, https_ok: false, _stale: true };
    return render(p);
});
run('en_stale_offline_probe', () => {
    const p = basePayload();
    p.internet_connectivity = { status: 'offline', dns_ok: false, https_ok: false, _stale: true };
    return render(p);
});

installTranslator(PL);

run('pl_safe', () => render(basePayload()));

run('pl_legacy_certificate_label', () => {
    const p = basePayload();
    p.device_stats.devices_by_connection_type = { wifi: 2, certificate: 1 };
    return render(p);
});

run('pl_dns_failopen', () => {
    const p = basePayload();
    p.attention = attention(item('dns_failopen', 'critical', {}, '/admin/dns-filter'));
    return render(p);
});

run('pl_degraded_one_failing_check', () => {
    const p = basePayload();
    p.health_checks.checks.unbound = { status: 'unhealthy', reason: 'unbound_not_running' };
    return render(p);
});

run('pl_warmup_cold_boot', () => render(coldBoot()));

function exerciseTaskPager(table) {
    installTranslator(table);
    resetDom();
    document.getElementById('next-action-card');
    const dash = Object.create(AdminDashboard.prototype);
    dash.admin = { dashboardData: basePayload() };
    let opened = null;
    let postponed = null;
    let tasks = ['guardian_requests', 'packages_failed', 'backup_stale', 'reboot_pending', 'update_available', 'ports_waiting']
        .map((id) => ({ ...item(id, 'warning'), onClick: () => { opened = id; }, onDismiss: () => {
            postponed = id;
            tasks = tasks.filter((task) => task.id !== id);
        } }));
    dash._collectAttention = () => tasks;
    const position = () => document.getElementById('next-action-position').textContent;
    dash.renderNextAction();
    const first = { position: position(), previousDisabled: document.getElementById('next-action-prev').disabled };
    document.getElementById('next-action-next').click();
    document.getElementById('btn-next-action-primary').click();
    dash.renderNextAction();
    const afterRefresh = dash._nextActionSelectedId;
    document.getElementById('btn-next-action-secondary').click();
    const afterPostpone = dash._nextActionSelectedId;
    const body = document.getElementById('next-action-body');
    body.listeners.keydown[0]({ key: 'ArrowRight', preventDefault() {} });
    const afterKeyboard = dash._nextActionSelectedId;
    body.listeners.touchstart[0]({ touches: [{ clientX: 200, clientY: 100 }] });
    body.listeners.touchend[0]({ changedTouches: [{ clientX: 120, clientY: 102 }] });
    const afterSwipe = dash._nextActionSelectedId;
    body.listeners.touchstart[0]({ touches: [{ clientX: 200, clientY: 100 }] });
    body.listeners.touchend[0]({ changedTouches: [{ clientX: 120, clientY: 250 }] });
    const afterVerticalSwipe = dash._nextActionSelectedId;
    document.getElementById('next-action-next').focus();
    document.getElementById('next-action-next').click();
    const last = { position: position(), nextDisabled: document.getElementById('next-action-next').disabled };
    const lastFocus = document.activeElement.id;
    tasks.unshift(item('dns_failopen', 'critical'));
    dash.renderNextAction();
    const critical = { selected: dash._nextActionSelectedId, laterHidden: document.getElementById('btn-next-action-secondary').classList.contains('hidden') };
    tasks = [tasks[0]];
    dash.renderNextAction();
    const singleHidden = document.getElementById('next-action-pager').classList.contains('hidden');
    tasks = [];
    dash.renderNextAction();
    return { first, opened, afterRefresh, postponed, afterPostpone, afterKeyboard, afterSwipe, afterVerticalSwipe, last, lastFocus, critical, singleHidden,
        emptyHidden: document.getElementById('next-action-pager').classList.contains('hidden'),
        listeners: body.listeners.keydown.length };
}
run('next_action_paging_en', () => exerciseTaskPager(EN));
run('next_action_paging_pl', () => exerciseTaskPager(PL));

run('en_partial_refresh_keeps_last_readings', () => {
    installTranslator(EN);
    const assert = require('node:assert/strict');
    const snapshot = new globalThis.GadnetDashboardSnapshot(), now = Date.now();
    const cachedDashboard = Object.create(AdminDashboard.prototype);
    const cached = cachedDashboard._rememberDashboard(basePayload(), 240);
    assert.ok(cached._data_freshness.dns_summary.last_success_at <= now - 239000, 'a cached cold paint keeps the age from browser storage');
    const initial = basePayload();
    initial.security_summary = { metrics_available: true, anomaly_available: true, anomaly_active: 0, failed_auth_24h: 0 };
    snapshot.accept(initial, now);
    const delayed = snapshot.accept({ ...initial, dns_summary: { unavailable: true }, security_summary: { unavailable: true }, health_checks: {}, internet_connectivity: { status: 'unknown', unavailable: true } }, now + 1000);
    const result = render(delayed);
    assert.equal(result.state, 'refreshing');
    assert.ok(result.detail.includes('last readings'));
    assert.equal(delayed.dns_summary.blocked_24h, 340);
    const dashboard = Object.create(AdminDashboard.prototype);
    dashboard.admin = { dashboardData: delayed };
    assert.ok(!dashboard._collectAttention(delayed).some(item => item.id === 'monitoring_unverified'), 'a short refresh gap is not an action requiring maintenance');
    const longDelayed = snapshot.accept({ ...initial, dns_summary: { unavailable: true }, security_summary: { unavailable: true }, health_checks: {}, internet_connectivity: { status: 'unknown', unavailable: true } }, now + 3600000);
    const longResult = render(longDelayed);
    assert.equal(longResult.state, 'refreshing', 'long gap on session re-entry stays in refreshing, never flips to attention yellow');
    assert.ok(!dashboard._collectAttention(longDelayed).some(item => item.id === 'monitoring_unverified'), 'long refresh gap is still not an action requiring maintenance');
    const failed = basePayload();
    failed.security_summary = initial.security_summary;
    failed.health_checks.checks.firewall = { status: 'unhealthy', message: 'Firewall rules failed' };
    const confirmed = render(snapshot.accept(failed, now + 2000));
    assert.equal(confirmed.state, 'action', 'a confirmed failure immediately replaces the previous good state');
    return { state: result.state, detail: result.detail, retainedBlocked: delayed.dns_summary.blocked_24h, confirmedFailure: confirmed.state };
});

emit({ cases });
