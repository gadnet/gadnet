'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');
const root = path.resolve(__dirname, '../..');
const read = p => fs.readFileSync(path.join(root, p), 'utf8');
const template = read('router/api/templates/admin_dashboard.html')
    .replace('{% include "partials/dashboard_home.html" %}', read('router/api/templates/partials/dashboard_home.html'))
    .replace(/\{#[\s\S]*?#\}/g, '')
    .replace(/\{%[\s\S]*?%\}/g, '').replace(/\{\{[\s\S]*?\}\}/g, '');
const dom = new JSDOM('<!doctype html><html lang="pl"><body>' + template + '</body></html>', { url: 'https://admin.gadnet.lan:8443/admin', runScripts: 'outside-only' });
const w = dom.window, d = w.document;
w.HTMLDialogElement.prototype.showModal = function () { this.open = true; };
w.HTMLDialogElement.prototype.close = function () { this.open = false; this.dispatchEvent(new w.Event('close')); };
w.HTMLElement.prototype.scrollIntoView = function () {};
w.setInterval = () => { throw new Error('The home view must not add another poller'); };
const malicious = '<img src=x onerror=alert(1)>';
const devices = [
    { device_uuid: 'uuid-a', mac_address: '02:00:00:00:00:01', ip_address: '192.0.2.1', name: malicious, owner: 'A', zone: 'trusted', connection_type: 'wifi', is_online: true, status: 'connected' },
    { mac_address: '02:00:00:00:00:02', ip_address: null, hostname: 'Cable device', owner: 'B', zone: 'iot', connection_type: 'ethernet', is_online: false, status: 'authorized' },
    { mac_address: '02:00:00:00:00:03', owner: null, zone: 'isolation', connection_type: 'unknown', status: 'discovered' }
];
let fail = false, calls = [], signals = [];
w.APIClient = { get: async (url, opts) => {
    calls.push(url); signals.push(opts.signal);
    if (fail) throw new Error('Source down');
    if (url.startsWith('/dns-filter/policies?')) return { policies: [{ policy_id: 'policy-a', name: 'Saved child policy', enabled: true, category_rules: [{ category: 'phishing', action: 'block' }] }] };
    if (url.startsWith('/dns-filter/policy-assignments?')) return { assignments: [{ assignment_id: 'assignment-a', policy_id: 'policy-a', scope: 'user', username: 'A' }] };
    if (url.startsWith('/users?')) return { users: [{ username: 'A', display_name: 'Owner A' }] };
    if (url.startsWith('/dns-filter/effective-policy?')) return { effective_policy: { policies_applied: ['policy-a'], policy_names: { 'policy-a': 'Real policy' }, category_rules: { phishing: { action: 'block', source_policy_id: 'policy-a', source_scope: 'user' } } } };
    if (url === '/zones') return { zones: [
        { zone_id: 'trusted', zone_name: 'Dom', internet_effective: { state: 'on' } },
        { zone_id: 'iot', zone_name: 'IoT', internet_effective: { state: 'allowlist' } },
        { zone_id: 'isolation', zone_name: 'Izolacja', internet_effective: { state: 'blocked' } }
    ] };
    return url.includes('offset=0') ? { devices: devices.slice(0, 2), has_more: true } : { devices: devices.slice(2), has_more: false };
} };
w.eval(read('router/api/static/js/dashboard-snapshot.js'));
w.eval(read('router/api/static/js/core/policy-summary.js'));
w.eval(read('router/api/static/js/dashboard-home.js'));
const home = w.GadnetHomeDashboard;
const payload = {
    admin_device: { pending_devices: [{ device_uuid: 'admin-request' }] }, blocked_today: 7,
    dns_summary: { blocked_24h: 12, queries_24h: 100 },
    security_summary: { metrics_available: true, failed_auth_24h: 2, anomaly_available: true, anomaly_active: 3, ml_model_trained: true, ml_model_stale: false },
    ai_summary: { enabled: true, queries_today: 50, blocked_today: 4, top_services: [{ name: malicious, queries: 50 }] }
    ,system_info: { cpu: { usage_percent: 12.5 }, memory: { usage_percent: null }, disk: { usage_percent: 22 } },
    environment: { model: 'Test router', app_version: '0.1.61', cpu_temp_c: 44, uptime_formatted: '1 day' },
    health_checks: { checks: { firewall: { status: 'healthy' }, redis: { status: 'warning', message: malicious } } },
    recent_activity: [{ event_type: 'device_added', username: malicious, timestamp: '2026-11-01T08:00:00Z', count: 2 }]
};
const flush = () => new Promise(resolve => setImmediate(resolve));
function change(id, value) { const e = d.getElementById('gn-' + id); e.value = value; e.dispatchEvent(new w.Event(id === 'search' ? 'input' : 'change')); }
function rows() { return [...d.querySelectorAll('#gn-device-list details')]; }

(async () => {
    home.update(payload); await flush();
    assert.deepEqual([...d.querySelectorAll('#gn-zone-rules .gn-rule>img')].map(i => new URL(i.src).pathname.split('/').pop()), ['gadnet-home-protection.svg', 'gadnet-cpu.svg', 'gadnet-lock.svg'], 'zone icons distinguish trusted devices, IoT and isolation');
    assert.ok(d.querySelector('.gn-topbar').compareDocumentPosition(d.getElementById('overview')) & w.Node.DOCUMENT_POSITION_FOLLOWING, 'telemetry and system controls precede status and news in document order');
    assert.ok(d.querySelector('#gn-system-title img'), 'localization keeps the system icon');
    const telemetry = () => d.getElementById('gn-telemetry-bar');
    assert.ok(telemetry().textContent.includes('CPU12.5%'), 'telemetry reads the API system_info panel');
    assert.ok(!telemetry().textContent.includes('RAM'), 'missing RAM must not be presented as zero');
    assert.ok(telemetry().textContent.includes('SoC44.0 C'));
    assert.ok(telemetry().textContent.includes('1 day'));
    home.update({ ...payload, system_info: { cpu: { usage_percent: 0 }, memory: { usage_percent: 42.1 } } });
    assert.ok(telemetry().textContent.includes('CPU0.0%'), 'a real zero is a valid measurement');
    assert.ok(telemetry().textContent.includes('RAM42.1%'), 'subsequent readings update the visible bar');
    assert.equal(telemetry().children.length, 4);
    home.update({ ...payload, system_info: { unavailable: true, cpu: { usage_percent: 99 }, memory: { usage_percent: 99 } } });
    assert.ok(telemetry().textContent.includes('CPU0.0%') && telemetry().textContent.includes('RAM42.1%'), 'a failed refresh preserves previous readings');
    assert.equal(d.getElementById('gn-data-state').hidden, false, 'previous readings are explicitly labelled');
    home.update(payload);

    const zoneLink = d.querySelector('#gn-zone-rules .gn-rule');
    assert.equal(zoneLink.getAttribute('href'), '/admin/zones?edit=trusted');
    assert.ok(zoneLink.textContent.includes('Urządzenia: 1'));
    assert.ok(zoneLink.textContent.includes('Przypisani właściciele: 1'));
    home.update({ ...payload, recent_activity: [{ event_type: 'ip_spoof', severity: 'high', timestamp: '2026-11-13T20:00:00Z' }] });
    assert.ok(d.querySelector('.gn-log-entry').textContent.includes('Zablokowano niedozwolony adres'));
    assert.ok(d.querySelector('.gn-log-description').textContent.includes('Zapora'));
    assert.ok(d.querySelector('.gn-log-entry a[href="/admin/audit-logs"]'));
    home.update({ ...payload, recent_activity: [
        { event_type: 'tls_handshake', severity: 'low', count: 4, timestamp: '2026-11-13T20:00:00Z', first_timestamp: '2026-11-13T19:59:00Z' },
        { event_type: 'dns_ech_observed', severity: 'info' }
    ] });
    const logSummary = d.querySelector('#gn-logs-content .gn-log-summary');
    assert.equal(logSummary.children.length, 2, 'low and info retain separate labels');
    assert.ok(logSummary.textContent.includes('Niska1') && logSummary.textContent.includes('Informacja1'), 'summary counts groups, not repetitions');
    assert.ok(d.querySelector('.gn-log-entry time').textContent.includes(' – '), 'grouped events show their time range');
    assert.ok(d.querySelector('.gn-log-entry').textContent.includes('Liczba zdarzeń: 4'));
    assert.ok(d.querySelectorAll('.gn-log-description')[1].textContent.includes('połączeniu TLS'));
    zoneLink.focus();
    await home.refresh();
    assert.equal(d.activeElement.getAttribute('href'), '/admin/zones?edit=trusted', 'zone refresh preserves keyboard focus');
    home.update(payload);
    assert.equal(rows().length, 3, 'pagination must not drop the final device');
    assert.ok(calls.includes('/devices?limit=1000&offset=2'));
    assert.equal(d.querySelectorAll('#gn-attention-slot [data-card-id="next-action"]').length, 1);
    assert.equal(d.querySelector('#dashboard-cards [data-card-id="next-action"]'), null);
    assert.equal(d.querySelectorAll('#gn-device-list img[onerror]').length, 0, 'device names are text');
    assert.ok(d.getElementById('gn-device-list').textContent.includes(malicious));
    assert.ok(d.getElementById('gn-protection').textContent.includes(malicious));
    assert.equal(d.querySelectorAll('img[src$="gadnet-shield.svg"]').length, 0);
    assert.ok(d.getElementById('gn-zone-rules').textContent.includes('tylko wybrane cele'));
    const stats = [...d.querySelectorAll('#gn-summary strong')].map(e => e.textContent);
    assert.deepEqual(stats, ['2', '—', '1', '1'], 'unknown online state and the two request queues must stay distinct');
    assert.equal(rows()[0].querySelector('a').getAttribute('href'), '/admin/devices?mac=02%3A00%3A00%3A00%3A00%3A01');
    assert.equal(rows()[1].querySelector('a').getAttribute('href'), '/admin/devices?mac=02%3A00%3A00%3A00%3A00%3A02');
    assert.ok(rows()[0].querySelector('a').hasAttribute('data-router-skip'));
    assert.equal(home.helpers.deviceHref({ device_uuid: 'no-mac' }), null);
    assert.equal(d.querySelector('#gn-system-drawer .bento-grid'), null, 'drawer is independent of the legacy masonry');
    assert.ok(d.getElementById('gn-legacy-workspace').hidden);
    assert.ok(d.getElementById('gn-system-content').textContent.includes('12.5%'));
    assert.ok(d.getElementById('gn-system-content').textContent.includes('Oczekiwanie na odczyt'));
    assert.ok(d.getElementById('gn-system-content').textContent.includes('Test router'));
    assert.ok(d.getElementById('gn-logs-content').textContent.includes(malicious));
    assert.equal(d.querySelector('#gn-system-content img[onerror]'), null);
    d.getElementById('gn-system-open').click(); assert.ok(d.getElementById('gn-system-drawer').open);
    d.getElementById('gn-tab-system').dispatchEvent(new w.KeyboardEvent('keydown', { key: 'ArrowRight' }));
    assert.equal(d.getElementById('gn-tab-logs').getAttribute('aria-selected'), 'true');
    assert.ok(d.getElementById('gn-panel-system').hidden); assert.ok(!d.getElementById('gn-panel-logs').hidden);
    assert.equal(d.activeElement.id, 'gn-tab-logs');
    d.getElementById('gn-system-close').click(); assert.ok(!d.getElementById('gn-system-drawer').open);
    assert.equal(d.activeElement.id, 'gn-system-open');
    change('zone', 'iot'); assert.equal(rows().length, 1); assert.ok(rows()[0].textContent.includes('Cable device'));
    assert.equal(d.querySelectorAll('#gn-members button').length, 3, 'zone filtering must not replace the owner overview');
    change('connection', 'wifi'); assert.equal(rows().length, 0);
    change('connection', 'all'); change('zone', 'all'); change('owner', 'unassigned'); assert.equal(rows().length, 1);
    change('owner', 'A');
    assert.ok(d.getElementById('gn-person-layout').classList.contains('has-person'));
    assert.equal(d.getElementById('gn-person-info').hidden, false);
    await flush();
    assert.ok(d.getElementById('gn-person-info').textContent.includes('Real policy'), 'selected owner resolves actual effective policy');
    assert.ok(calls.some(url => url.includes('device_uuid=uuid-a') && url.includes('username=A')), 'effective policy includes actual device and owner context');
    d.querySelector('.gn-person-policy-edit').click();
    assert.ok(d.getElementById('gn-policy-editor').open);
    await flush();
    assert.ok(d.getElementById('gn-policy-editor').textContent.includes('Saved child policy'), 'popup loads saved policies from the router API');
    assert.ok(d.querySelector('.gn-defined-policy button').textContent.includes('Usuń'), 'directly assigned policy offers removal');
    assert.ok(d.getElementById('gn-policy-editor').textContent.includes('phishing'));
    assert.equal(d.querySelectorAll('#gn-policy-editor iframe').length, 0, 'policy view respects frame-ancestors none');
    const mutations = [];
    w.confirm = () => true;
    w.APIClient.delete = async url => { mutations.push(url); };
    d.querySelector('.gn-defined-policy button').click();
    await flush();
    assert.deepEqual(mutations, ['/dns-filter/policy-assignments/assignment-a']);
    assert.equal(d.getElementById('gn-policy-editor').open, false, 'successful changes close the editor while owner policies refresh');
    d.querySelector('.gn-person-policy-edit').click();
    await flush();
    assert.ok(d.querySelector('.gn-defined-policy button'), 'reopening after a mutation loads working policy actions');
    d.getElementById('gn-policy-editor').close();
    change('owner', 'all');
    assert.equal(d.getElementById('gn-person-info').hidden, true);
    assert.ok(d.getElementById('gn-home-activity'), 'real audit activity appears below protection');
    change('owner', 'all'); change('search', '192.0.2.1'); assert.equal(rows().length, 1);
    change('search', '');
    rows()[0].open = true; rows()[0].querySelector('summary').focus();
    devices[0].ip_address = '192.0.2.9';
    await home.refresh();
    assert.equal(rows()[0].open, true, 'inventory refresh preserves expansion');
    assert.equal(d.activeElement, rows()[0].querySelector('summary'), 'inventory refresh preserves focus');
    assert.ok(rows()[0].textContent.includes('192.0.2.9'));
    d.querySelector('#gn-protection a').focus();
    const focusedHref = d.activeElement.getAttribute('href');
    home.update({ ...payload, dns_summary: { unavailable: true, blocked_24h: 999 }, ai_summary: { enabled: false, queries_today: 999 } });
    assert.equal(d.activeElement.getAttribute('href'), focusedHref, 'security counter updates preserve keyboard focus');
    const ruleLink = d.querySelector('#gn-rule-links a'); ruleLink.focus();
    home.update(payload); assert.equal(d.activeElement, ruleLink, 'unchanged navigation is not rebuilt');
    d.querySelector('#gn-members button').focus();
    const focusedOwner = d.activeElement.dataset.owner;
    await home.refresh();
    assert.equal(d.activeElement.dataset.owner, focusedOwner, 'owner count refresh preserves keyboard focus');
    home.update({ ...payload, dns_summary: { blocked_24h: 422, queries_24h: 1000 }, security_summary: { ...payload.security_summary, threat_level: 'critical', anomaly_active: 1, anomaly_severity: { critical: 1 } }, recent_activity: [
        { event_type: 'routine', severity: 'low' }, { event_type: 'review', severity: 'medium' },
        { event_type: 'important', severity: 'HIGH' }, { event_type: 'urgent', severity: 'CRITICAL' },
        { event_type: 'critical_error_with_no_metadata', severity: null }
    ] });
    assert.deepEqual([...d.querySelectorAll('.gn-log-entry')].map(row => row.dataset.tone), ['info', 'warning', 'high', 'critical', 'unknown']);
    assert.ok(d.querySelector('.gn-log-entry[data-tone="critical"] .gn-status-badge').textContent.includes('Krytyczna'));
    assert.equal(d.querySelector('[data-metric="dnsBlocked"]').dataset.tone, 'blocked', '422 stopped lookups are a completed block, not a critical incident');
    assert.equal(d.querySelector('[data-metric="dnsBlocked"] dd').textContent, '422');
    assert.ok([...d.querySelector('[data-metric="dnsBlocked"]').children].every(n => ['DT', 'DD'].includes(n.tagName)), 'metric status keeps valid definition-list semantics');
    assert.equal(d.querySelector('[data-metric="anomaly"]').dataset.tone, 'critical');
    assert.equal(d.querySelectorAll('#gn-events-severity [data-tone="critical"]').length, 1, 'important audit entries are visible outside the drawer');
    assert.equal(home.helpers.auditSeverity('warning').tone, 'warning');
    assert.equal(home.helpers.auditSeverity('__proto__').tone, 'unknown');
    assert.equal(home.helpers.metricTone('failedAuth', '5', {}), 'unknown');
    assert.equal(home.helpers.alertTone({ anomaly_available: true, anomaly_active: 0, anomaly_severity: { critical: 99 } }), 'ok');
    home.update({ ...payload, dns_summary: { blocked_24h: 0, queries_24h: 100 }, security_summary: { metrics_available: true, failed_auth_24h: 0, anomaly_available: true, anomaly_active: 0, threat_level: 'normal', ml_model_trained: true } });
    assert.equal(d.querySelector('[data-metric="dnsBlocked"]').dataset.tone, 'neutral');
    assert.equal(d.querySelector('[data-metric="anomaly"]').dataset.tone, 'ok');
    assert.equal(d.querySelectorAll('#gn-protection [data-tone="critical"]').length, 0, 'zero and normal states do not retain a previous alarm colour');
    home.update({ ...payload, dns_summary: { blocked_24h: 0, queries_24h: 100 }, security_summary: { metrics_available: true, failed_auth_24h: 99, anomaly_available: true, anomaly_active: 0, anomaly_severity: {}, threat_level: 'critical', ml_model_trained: true, ml_model_stale: true } });
    const detection = d.querySelector('[data-source="detectionTitle"]');
    assert.equal(detection.dataset.tone, 'ok', 'authentication risk and stale ML model do not become a network alert');
    assert.equal(detection.querySelector('[data-metric="failedAuth"]'), null);
    assert.equal(detection.querySelector('[data-metric="tlsBlocked"]'), null);
    assert.equal(d.querySelector('#gn-signin-content [data-metric="failedAuth"] dd').textContent, '99');
    assert.ok(d.querySelector('[data-source="dnsTitle"] [data-metric="tlsBlocked"]'));
    assert.equal(d.querySelector('[data-source="dnsTitle"]').dataset.tone, 'blocked', 'TLS blocks remain visible when DNS blocks are zero');
    assert.ok(d.querySelector('[data-source="dnsTitle"] a[href="/admin/dns-filter?tab=tls-fp"]'));
    assert.ok(detection.querySelector('a[href="/admin/anomaly#anomaly-alerts-label"]'));
    assert.ok(detection.querySelector('a[href="/admin/anomaly#anomaly-ips-blocked-label"]'));
    assert.ok(d.querySelector('#gn-detection-model [data-tone="warning"]'), 'model health is in the technical drawer');
    assert.ok(d.querySelector('#gn-detection-model a[href="/admin/anomaly#anomaly-model-health"]'));
    assert.ok(!d.getElementById('gn-protection').textContent.includes('Model ML wymaga odświeżenia'));
    assert.ok(!d.getElementById('gn-protection').textContent.includes('Próby dostępu i wykrywanie AI'));
    const signins = d.getElementById('gn-signin-content'), signinsParent = signins.parentElement;
    signins.remove(); home.update(payload);
    assert.ok(d.getElementById('gn-device-list').children.length, 'an older cached shell does not break device rendering');
    signinsParent.appendChild(signins); home.update(payload);
    home.update({ ...payload, dns_summary: { unavailable: true, blocked_24h: 999 }, ai_summary: { enabled: false, queries_today: 999 } });
    assert.ok(!d.getElementById('gn-protection').textContent.includes('999'), 'disabled/unavailable counters must not claim measurements');
    assert.equal(home.helpers.count(null), '—'); assert.equal(home.helpers.count(false), '—'); assert.equal(home.helpers.count(0), '0');
    assert.equal(home.helpers.count('12'), '—'); assert.equal(home.helpers.count(NaN), '—');
    fail = true; await home.refresh();
    assert.equal(rows().length, 3, 'a failed read preserves last known device rows');
    assert.ok(d.getElementById('gn-inventory-state').textContent.includes('odświeżenie nie powiodło się'));
    assert.ok(d.getElementById('gn-zone-rules').textContent.includes('niedostępna'), 'old policy must not be presented as current');
    home.destroy(); assert.ok(signals.filter(Boolean).every(s => s.aborted), 'navigation aborts all inventory reads');

    const classic = new JSDOM('<!doctype html><html lang="pl"><body>' + template + '</body></html>', { url: 'https://admin.gadnet.lan:8443/admin?view=classic', runScripts: 'outside-only' });
    classic.window.eval(read('router/api/static/js/dashboard-home.js'));
    const cd = classic.window.document;
    assert.equal(cd.getElementById('gadnet-home'), null);
    assert.equal(cd.getElementById('gn-system-drawer'), null);
    assert.ok(cd.querySelector('#dashboard-cards [data-card-id="next-action"] .bento-resize-btn'), 'original card controls remain available');
    assert.equal(cd.getElementById('dashboard-cards').parentElement.id, 'dashboard');
    assert.ok(!cd.getElementById('dashboard').classList.contains('gn-dashboard'));
    classic.window.close();
    const anomalyTemplate = read('router/api/templates/anomaly.html')
        .replace(/\{%\s*include\s+['"]([^'"]+)['"]\s*%\}/g, (_, partial) => read('router/api/templates/' + partial))
        .replace(/\{%[\s\S]*?%\}/g, '').replace(/\{\{[\s\S]*?\}\}/g, '');
    const anomalyDom = new JSDOM('<!doctype html><body>' + anomalyTemplate + '</body>', { url: 'https://admin.gadnet.lan:8443/admin/anomaly#anomaly-model-health', runScripts: 'outside-only' });
    const aw = anomalyDom.window, ad = aw.document, navigation = new aw.AbortController();
    aw.HTMLElement.prototype.scrollIntoView = function () {};
    let anomalyInit, reads = [];
    aw.registerPageBootstrap = (name, init) => { if (name === 'anomaly') anomalyInit = init; };
    aw.APIClient = { get: async url => { reads.push(url); throw new Error('Controlled offline read'); } };
    aw.eval(read('router/api/static/js/anomaly-workspace.js'));
    aw.eval(read('router/api/static/js/anomaly-page.js'));
    anomalyInit({ signal: navigation.signal, addEventListener: (target, type, handler) => target.addEventListener(type, handler, { signal: navigation.signal }) });
    await flush();
    assert.ok(!ad.getElementById('anomaly-model-health').hidden, 'model deep link reveals its panel');
    assert.equal(ad.querySelector('[data-anomaly-tab="training"]').getAttribute('aria-pressed'), 'true');
    assert.deepEqual(reads, ['/admin/api/anomaly/stats'], 'model link only requests model statistics');
    aw.history.replaceState(null, '', '#anomaly-settings-form'); aw.dispatchEvent(new aw.HashChangeEvent('hashchange'));
    assert.equal(ad.querySelector('[data-anomaly-tab="settings"]').getAttribute('aria-pressed'), 'true');
    assert.equal(ad.activeElement.id, 'anomaly-settings-form');
    aw.history.replaceState(null, '', '#anomaly-ips-settings'); aw.dispatchEvent(new aw.HashChangeEvent('hashchange'));
    assert.ok(!ad.getElementById('anomaly-ips-settings').closest('[data-anomaly-panel]').hidden, 'settings deep link reveals its panel');
    assert.equal(ad.activeElement.id, 'anomaly-ips-settings');
    assert.deepEqual(reads.slice(1).sort(), ['/admin/api/anomaly/ips/config', '/admin/api/anomaly/settings'],
        'settings load their configuration without requesting alerts or blocked devices');
    navigation.abort(); ad.getElementById('anomaly-model-health').hidden = true;
    aw.history.replaceState(null, '', '#anomaly-model-health'); aw.dispatchEvent(new aw.HashChangeEvent('hashchange'));
    assert.ok(ad.getElementById('anomaly-model-health').hidden, 'navigation listeners are cleaned up');
    assert.ok(reads.length > 0, 'only the existing page read loaders run');
    anomalyDom.window.close();
    const usersTemplate = read('router/api/templates/users.html')
        .replace(/\{%\s*include\s+['"]([^'"]+)['"]\s*%\}/g, (_, partial) => read('router/api/templates/' + partial))
        .replace(/\{%[\s\S]*?%\}/g, '').replace(/\{\{[\s\S]*?\}\}/g, '');
    const usersDom = new JSDOM('<!doctype html><body>' + usersTemplate + '</body>', { url: 'https://admin.gadnet.lan:8443/admin/users', runScripts: 'outside-only' });
    const uw = usersDom.window;
    uw.APIClient = { get: async () => ({}) };
    uw.eval(read('router/api/static/js/users-access.js'));
    for (const [fragment, tab, control] of [
        ['users-content', 'accounts', 'users-content'],
        ['users-access-panel', 'access', 'users-access-devtools'],
        ['guardian', 'messages', 'guardian-requests'],
        ['users-messages-panel', 'messages', 'users-active-grants'],
    ]) {
        uw.history.replaceState(null, '', '#' + fragment);
        uw.UsersAccess.init();
        const doc = uw.document;
        assert.equal(doc.getElementById('users-tab-' + tab).getAttribute('aria-selected'), 'true', fragment);
        assert.equal(doc.getElementById(control).closest('[role="tabpanel"]').hidden, false, control);
    }
    uw.UsersAccess.destroy();
    usersDom.window.close();
    const devicesTemplate = read('router/api/templates/devices.html')
        .replace(/\{%[\s\S]*?%\}/g, '').replace(/\{\{[\s\S]*?\}\}/g, '');
    const devicesDom = new JSDOM('<!doctype html><body>' + devicesTemplate + '</body>', { url: 'https://admin.gadnet.lan:8443/admin/devices#network', runScripts: 'outside-only' });
    const dw = devicesDom.window;
    dw.eval(read('router/api/static/js/devices-merge-proposals.js'));
    const proposalCard = dw.document.getElementById('devices-merge-proposals');
    const requests = [];
    const loadProposals = proposals => dw.DeviceMergeProposals.load(async (path, options) => {
        requests.push({ path, method: options?.method ?? 'GET' });
        return {ok: true, json: async () => ({proposals})};
    });
    await loadProposals([]);
    assert.ok(proposalCard.classList.contains('hidden'), 'no pending device proposals');
    await loadProposals([{mac: '02:00:00:00:00:05', old_mac: '02:00:00:00:00:06', old_name: 'Test device'}]);
    assert.ok(!proposalCard.classList.contains('hidden'), 'pending device proposals appear in the network tab');
    assert.equal(proposalCard.closest('[role="tabpanel"]').id, 'devices-panel-network');
    assert.equal(proposalCard.querySelectorAll('button').length, 2);
    assert.deepEqual(requests, Array(2).fill({path: '/admin/api/devices/merge-proposals', method: 'GET'}));
    devicesDom.window.close();
    console.log(JSON.stringify({ status: 'passed', checks: ['pagination', 'owners and filters', 'native device navigation', 'XSS text sinks', 'separate metrics', 'missing-data states', 'expansion and focus', 'effective zone rules', 'SPA abort', 'independent drawer', 'drawer keyboard navigation'] }));
    const classicDom = new JSDOM('<!doctype html><html lang="pl"><body>' + template + '</body></html>', { url: 'https://admin.gadnet.lan:8443/admin?view=classic', runScripts: 'outside-only' });
    classicDom.window.eval(read('router/api/static/js/dashboard-home.js'));
    assert.equal(classicDom.window.document.querySelector('.gn-topbar'), null, 'classic view removes the home-only toolbar');
    assert.ok(classicDom.window.document.querySelector('#overview a[href="/admin"]'), 'classic view keeps its return link');
    classicDom.window.close();
    dom.window.close();
})().catch(e => { console.error(e); dom.window.close(); process.exitCode = 1; });
