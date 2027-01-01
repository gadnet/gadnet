'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const source = fs.readFileSync(
    path.resolve(__dirname, '..', '..', 'router/api/static/js/plugins.js'), 'utf8');
const window = { registerPageBootstrap() {} };
vm.runInNewContext(fs.readFileSync(
    path.resolve(__dirname, '..', '..', 'router/api/static/js/wp-agent-alerts.js'), 'utf8'), { window });
vm.runInNewContext(fs.readFileSync(
    path.resolve(__dirname, '..', '..', 'router/api/static/js/wp-agent-report.js'), 'utf8'), { window, document: { documentElement: { lang: 'en' } }, Date });
vm.runInNewContext(source, { window, document: { documentElement: { lang: 'en' } }, Date });

const NOW = Date.parse('2026-12-27T21:00:00Z');
const HASH = 'a'.repeat(64);
const healthy = {
    agent_id: 'agent-0001', status: 'online', connected: true, wp_version: '7.2',
    release_ok: true, latest_baseline_hash: HASH, pinned_baseline_hash: HASH,
    last_seen_at: '2026-12-27T20:59:00Z', cert_not_after: '2027-01-20T00:00:00Z',
    tunnel_enabled: true,
    sensors: ['files', 'live_files', 'database', 'processes', 'web_log'].map((name) => ({ name, state: 'ok' })),
};
const NAMES = ['connection', 'site', 'core', 'vulnerabilities', 'baseline', 'files', 'live', 'database', 'processes', 'web_log',
    'delivery', 'certificate', 'tunnel', 'content', 'blocking'];
const entry = (state, extra) => ({ kind: 'plugin', slug: state, version: '1.0', state, ...extra });
const software = (items, extra) => ({
    enabled: true, inventory_at: '2026-12-27T20:00:00Z', checked_at: '2026-12-27T20:00:00Z',
    database_error: '', omitted: 0, items, ...extra });
const FINE = software([entry('clean')]);
const run = (change, alerts, plugins = FINE) => {
    const items = window.GadnetWpAgentReport.build({ ...healthy, ...change }, alerts || [], NOW, plugins);
    if (items.length !== NAMES.length) throw new Error('unexpected number of items');
    return Object.fromEntries(items.map((item, i) => [NAMES[i], {
        status: item.status, comment: item.comment, listed: (item.software || []).length, alerts: (item.alerts || []).length }]));
};
const alert = (category, severity, extra) => ({
    category, severity, summary: 'x', observed_at: '2026-12-27T20:00:00Z', acknowledged: false, ...extra });

console.log(JSON.stringify({
    healthy: run({}),
    offline: run({ connected: false, status: 'offline' }),
    log_off: run({ sensors: healthy.sensors.filter((s) => s.name !== 'web_log') }),
    web_attack: run({}, [alert('web', 'critical', { anomaly_type: 'uploaded_php_ran' })]),
    blind: run({ sensors: [
        { name: 'files', state: 'error', detail: 'no baseline to compare with; run baseline init' },
        { name: 'processes', state: 'limited', detail: 'something new' }] }),
    pending: run({ release_ok: false, pinned_baseline_hash: 'b'.repeat(64), release_diff_count: 1 },
        [alert('release', 'medium', { reason: 'baseline_hash_changed' })]),
    pending_and_tampered: run({ release_ok: false, pinned_baseline_hash: 'b'.repeat(64) },
        [alert('release', 'critical', { reason: 'wp_core_checksums_mismatch' })]),
    tampered: run({ release_ok: false, release_diff_count: 2 }),
    alerts: run({}, [alert('fim', 'critical'), alert('db', 'medium'), alert('health', 'high'),
        alert('proc', 'critical', { acknowledged: true })]),
    unchecked_plugins: run({ release_checked_at: '2026-12-27T20:30:00Z', sensors: [
        ...healthy.sensors, { name: 'plugin_checksums', state: 'limited',
            detail: '1 of 7 plugins have no WordPress.org checksums, only the baseline: paid-forms' }] }),
    vuln: run({}, [], software([entry('vulnerable', { severity: 'high' }), entry('clean')])),
    vuln_low: run({}, [], software([entry('vulnerable', { severity: 'low' })])),
    vuln_unsure: run({}, [], software([entry('clean'), entry('unclear'), entry('not_listed'), entry('pending'),
        entry('not_checkable'), entry('clean', { slug: 'gone', closed: true })], { omitted: 7 })),
    vuln_all_unknown: run({}, [], software([entry('not_listed')])),
    vuln_paid: run({}, [], software([entry('clean'), entry('not_listed')])),
    vuln_new_state: run({}, [], software([entry('clean'), entry('something_new')])),
    vuln_down: run({}, [], software([entry('clean')], { database_error: 'timeout' })),
    vuln_waits_again: run({}, [alert('vuln', 'high')], software([entry('pending')])),
    vuln_off: run({}, [], software([], { enabled: false })),
    vuln_old_agent: run({}, [], software([], { inventory_at: null })),
    vuln_unread: run({}, [], null),
    protected: run({}, [], software([entry('clean', { slug: 'wordfence' }), entry('clean', { slug: 'constructor' })])),
    protected_pro: run({}, [], software([entry('clean', { slug: 'ithemes-security-pro' })])),
    site_ok: run({ site_check_state: 'ok', site_checked_at: '2026-12-27T20:55:00Z' }),
    site_http: run({ site_check_state: 'http_only', site_checked_at: '2026-12-27T20:55:00Z' }),
    site_local: run({ site_check_state: 'local', site_checked_at: '2026-12-27T20:55:00Z' }),
    site_down: run({}, [alert('site', 'high', { reason: 'site_down' })]),
    site_off: run({ settings: { site_check_enabled: false } }),
    first_baseline: run({ pinned_baseline_hash: null }),
    cert_expired: run({ cert_not_after: '2026-12-01T00:00:00Z' }),
    cert_soon: run({ cert_not_after: '2026-12-30T00:00:00Z' }),
}));
