const assert = require('node:assert/strict');
const fs = require('node:fs');
const { test } = require('node:test');
const path = require('node:path');
let JSDOM;
try { ({ JSDOM } = require('jsdom')); }
catch {
    try { ({ JSDOM } = require(path.resolve(__dirname, '../../../gadnet-browser/node_modules/jsdom'))); }
    catch { process.exit(77); }
}

const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root, 'router/api/static/js/dashboard-aura-live.js'), 'utf8');
const deviceLabels = fs.readFileSync(path.join(root, 'router/api/static/js/shared/device-label.js'), 'utf8');
const html = fs.readFileSync(process.argv[2], 'utf8');

async function settle() {
    await new Promise(resolve => setImmediate(resolve));
}

test('AURA separates internet and filtering, and keeps failed readings distinct from zero', async () => {
    const dom = new JSDOM(html, {url: 'https://admin.gadnet.lan/admin', runScripts: 'outside-only', pretendToBeVisual: true});
    try {
        const {window} = dom;
        const now = Date.now();
        const testTime = now / 1000;
        window.Date.now = () => now;
        window.scrollTo = () => {};
        window.GadnetFormat = {number: String, dateTime: () => '14:32'};
        const callbacks = [];
        window.requestAnimationFrame = fn => { callbacks.push(fn); return callbacks.length; };
        let tick;
        window.setInterval = fn => { tick = fn; };
        const value = id => window.document.getElementById(id).textContent.trim();
        const failures = new Set();
        let checkedAt = testTime;
        let ai = {enabled: false, queries_today: 0};
        let pausedFiltering = true;
        const devices = [];
        let dashboardReads = 0;
        window.APIClient = {get: async endpoint => {
            if (endpoint.startsWith('/guardian/requests')) {
                if (failures.has('guardian')) throw new Error('Guardian backend unavailable');
                return {requests: []};
            }
            if (endpoint === '/dashboard/aggregated') {
                dashboardReads++;
                if (failures.has('dashboard')) throw {status: 401};
                return {
                    _meta: {generated_at: new Date(now).toISOString()},
                    internet_connectivity: {status: 'online', checked_at: checkedAt},
                    attention: {checked_at: testTime, sources: {dns_filter: 'ok', backups: 'ok'},
                        items: pausedFiltering ? [{id: 'dns_failopen', severity: 'critical', href: '/admin/dns-filter'}] : []},
                    ai_summary: ai
                };
            }
            if (endpoint.startsWith('/devices?')) return {devices: devices.slice()};
            if (endpoint.startsWith('/users?')) return {users: []};
            if (endpoint === '/zones') return {zones: []};
            if (endpoint.startsWith('/audit/')) {
                if (failures.has('audit')) throw new Error('Audit unavailable');
                return {logs: []};
            }
            return {};
        }};
        const flush = async () => {
            await settle();
            for (const fn of callbacks.splice(0)) fn();
        };

        window.eval(source);
        await flush();
        assert.match(value('aura-overall-pill-text'), /Router is connected to the internet.*14:32/);
        assert.equal(window.document.getElementById('aura-overall-pill').dataset.state, 'on');
        assert.equal(value('aura-protection-state'), 'Website filtering temporarily suspended');
        assert.equal(value('aura-todo-count'), '1');
        assert.equal(window.document.querySelector('#aura-system-attention a').pathname, '/admin/dns-filter');
        assert.equal(value('aura-bar-ai-val'), '—');
        assert.match(value('aura-ai-overview-note'), /monitoring is off/);

        pausedFiltering = false;
        failures.add('guardian');
        failures.add('audit');
        ai = {enabled: false, unavailable: true};
        tick();
        await flush();
        assert.equal(dashboardReads, 2);
        assert.equal(value('aura-todo-count'), '—');
        assert.equal(value('aura-guardian-count'), '—');
        assert.match(value('aura-activity-reading'), /Last successful reading/);
        assert.match(value('aura-ai-overview-note'), /data is unavailable/);

        failures.clear();
        ai = {enabled: true, queries_today: 0, blocked_today: 0};
        checkedAt = testTime - 300;
        tick();
        await flush();
        assert.equal(value('aura-todo-count'), '0');
        assert.equal(value('aura-bar-ai-val'), '0');
        assert.match(value('aura-overall-pill-text'), /^Last result: Router is connected to the internet/);
        assert.equal(window.document.getElementById('aura-overall-pill').dataset.state, 'attention');

        failures.add('dashboard');
        devices.push(
            {name: 'Isolated tablet', zone: 'isolation', mac_address: 'aa:bb:cc:dd:ee:01'},
            {name: 'Trusted laptop', zone: 'trusted', mac_address: 'aa:bb:cc:dd:ee:02'}
        );
        tick();
        await flush();
        assert.equal(value('aura-todo-count'), '—');
        assert.match(value('aura-protection-state'), /status unconfirmed/);

        for (const [attribute, grid] of [['data-pulse-dev-zone', 'aura-pulse-devices-grid'],
            ['data-filter-zone', 'aura-devices-grid']]) {
            window.document.querySelector(`[${attribute}="isolation"]`).click();
            assert.match(value(grid), /Isolated tablet/);
            assert.doesNotMatch(value(grid), /Trusted laptop/);
        }
        Object.defineProperty(window.document, 'hidden', {value: true});
        tick();
        await flush();
        assert.equal(dashboardReads, 4);
    } finally { dom.window.close(); }
});

test('AURA connection rules replace MACs with names, hostnames and IPs when inventory arrives', async () => {
    const dom = new JSDOM(html, {url: 'https://admin.gadnet.lan/admin?tab=protection', runScripts: 'outside-only', pretendToBeVisual: true});
    try {
        const {window} = dom;
        window.scrollTo = () => {};
        window.GadnetFormat = {number: String, dateTime: () => '14:32'};
        const frames = [];
        window.requestAnimationFrame = fn => { frames.push(fn); return frames.length; };
        const rule = {
            from_device: '00:e0:4c:00:53:5d',
            from_device_uuid: 'ee2b36dd-3ec3-43be-8ae6-2a6800e43d8e',
            to_device: '38:fc:98:00:53:1a',
            to_aliases: ['22-22-22-22-22-22'],
            effective_action: 'allow'
        };
        let populateInventory;
        const inventory = new Promise(resolve => { populateInventory = resolve; });
        window.APIClient = {get: async endpoint => {
            if (endpoint.startsWith('/devices?')) return inventory;
            if (endpoint === '/network-map/connections') {
                return [rule, {...rule, to_device: '00:01:02:03:04:05', to_aliases: []}];
            }
            if (endpoint === '/network-map/devices') {
                return [{mac_address: '22:22:22:22:22:22', hostname: 'laser', ip_address: '192.168.1.40'}];
            }
            if (endpoint.startsWith('/users?')) return {users: []};
            if (endpoint === '/zones') return {zones: []};
            if (endpoint.startsWith('/timeline/')) return {entries: []};
            if (endpoint.includes('session-policies')) return {policies: [], active_sessions: []};
            return {};
        }};

        window.eval(deviceLabels);
        window.eval(source);
        await settle();
        const rules = window.document.getElementById('aura-conn-rules-list');
        assert.match(rules.textContent, /00:e0:4c:00:53:5d → laser \(192\.168\.1\.40\)/);
        populateInventory({devices: [{
            mac_address: '00:e0:4c:00:53:99',
            device_uuid: rule.from_device_uuid,
            name: 'Work computer',
            hostname: 'workstation',
            ip_address: '192.168.1.15'
        }]});
        await settle();
        for (const fn of frames.splice(0)) fn();
        assert.match(rules.textContent, /Work computer \(workstation · 192\.168\.1\.15\) → laser \(192\.168\.1\.40\)/);
        assert.match(rules.textContent, / → 00:01:02:03:04:05/);
        assert.doesNotMatch(rules.textContent, /00:e0:4c:00:53:5d|38:fc:98:00:53:1a/);

        window.document.querySelector('#aura-devices-grid .aura-device-title').click();
        await settle();
        assert.match(window.document.getElementById('aura-profile-content').textContent, /laser \(192\.168\.1\.40\)/);
    } finally { dom.window.close(); }
});
