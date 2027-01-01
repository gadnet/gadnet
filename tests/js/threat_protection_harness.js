'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const root = process.argv[2] || path.resolve(__dirname, '../..');
const elements = new Map();
function element() {
    const classes = new Set();
    return {
        textContent: '', children: [], attrs: {},
        classList: {
            add: (c) => classes.add(c), remove: (c) => classes.delete(c),
            toggle(c, on) { if (on) classes.add(c); else classes.delete(c); },
            contains: (c) => classes.has(c),
        },
        setAttribute(k, v) { this.attrs[k] = v; },
        appendChild(c) { this.children.push(c); },
    };
}
function el(id) {
    if (!elements.has(id)) elements.set(id, element());
    return elements.get(id);
}
global.window = global;
global.document = {
    getElementById: el, querySelector: () => el('card'),
    createElement: element, createDocumentFragment: element, addEventListener() {},
};
require(path.join(root, 'router/api/static/js/admin-dashboard.js'));
const dashboard = Object.create(global.AdminDashboard.prototype);
const drawn = {};
global.Sparkline = { render(canvas, points) { drawn[canvas.id] = points; } };
for (const id of ['sec-spark', 'sec-auth-spark']) el(id).id = id;
const points = [{ t: 1, v: 0 }, { t: 2, v: 0 }];
const healthy = {
    threat_level: 'normal', blocked_24h: 0, failed_auth_24h: 0,
    anomaly_active: 0, anomaly_severity: {},
    metrics_available: true, anomaly_available: true, ml_model_trained: true,
};
dashboard.admin = { dashboardData: { security_summary: healthy } };
dashboard.renderSecuritySummary();
assert.equal(el('sec-blocked').textContent, '0');
assert.equal(el('sec-failed').textContent, '0');
assert.equal(el('sec-active-total').textContent, 'Open alerts: 0');
assert.equal(el('card').attrs['data-status'], 'ok');
dashboard._drawTrendSparklines({ threats_blocked: points, failed_auth: points });
assert.equal(el('sec-auth-history-empty').classList.contains('hidden'), true);

dashboard.admin.dashboardData.security_summary = {
    ...healthy, threat_level: 'critical', metrics_available: false,
    blocked_24h: null, failed_auth_24h: null, anomaly_active: 344,
    anomaly_severity: { critical: 6, high: 2, medium: 336 },
    ml_drift_detected: true,
};
dashboard.renderSecuritySummary();
assert.equal(el('sec-blocked').textContent, 'No data');
assert.equal(el('sec-failed').textContent, 'No data');
assert.equal(el('sec-active-total').textContent, 'Open alerts: 344');
assert.equal(el('sec-threat-level').textContent, 'Critical');
assert.equal(el('card').attrs['data-status'], 'error');
assert.equal(el('sec-data-warning').classList.contains('hidden'), false);
assert.equal(el('sec-drift').textContent, 'Traffic pattern changed');
dashboard._drawTrendSparklines({ threats_blocked: points, failed_auth: points });
assert.deepEqual(drawn['sec-auth-spark'], []);
assert.equal(el('sec-auth-history-empty').classList.contains('hidden'), false);
assert.equal(el('sec-alert-history-empty').classList.contains('hidden'), true);

dashboard.admin.dashboardData.security_summary = { unavailable: true, threat_level: 'unknown' };
dashboard.renderSecuritySummary();
dashboard._drawTrendSparklines({ threats_blocked: points, failed_auth: points });
assert.equal(el('sec-threat-level').textContent, 'No data');
assert.equal(el('sec-active-total').textContent, 'Open alerts: no data');
assert.equal(el('card').attrs['data-status'], 'pending');
assert.equal(el('sec-drift').classList.contains('hidden'), true);
assert.equal(el('sec-ml-badge').textContent, 'ML: —');
assert.deepEqual(drawn['sec-spark'], []);

dashboard.admin.dashboardData.security_summary = healthy;
dashboard._drawTrendSparklines({ failed_auth: [points[0]] });
assert.equal(el('sec-auth-history-empty').classList.contains('hidden'), false);

const pl = require(path.join(root, 'router/api/static/data/i18n/pl/messages.json'));
global.t = (key) => pl[key] || key;
dashboard.admin.dashboardData.security_summary = { unavailable: true };
dashboard.renderSecuritySummary();
assert.equal(el('sec-blocked').textContent, 'Brak danych');
assert.equal(el('sec-active-total').textContent, 'Otwarte alerty: brak danych');
console.log('Threat protection rendering: all cases passed');
