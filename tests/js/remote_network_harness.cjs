'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
let JSDOM;
try { ({ JSDOM } = require('jsdom')); }
catch { ({ JSDOM } = require(path.resolve(__dirname, '../../../gadnet-browser/node_modules/jsdom'))); }
const root = path.resolve(__dirname, '../..');
const html = fs.readFileSync(path.join(root, 'router/api/templates/remote_network.html'), 'utf8')
    .replace("{% include 'partials/device_lan_sharing.html' %}", fs.readFileSync(path.join(root, 'router/api/templates/partials/device_lan_sharing.html'), 'utf8'))
    .replace(/\{%[\s\S]*?%\}/g, '').replace(/\{\{[\s\S]*?\}\}/g, 'Text');
const script = fs.readFileSync(path.join(root, 'router/api/static/js/remote-network.js'), 'utf8');
const sharingScript = fs.readFileSync(path.join(root, 'router/api/static/js/browser-remote.js'), 'utf8');
const tick = async () => { for (let i = 0; i < 5; i++) await new Promise(resolve => setImmediate(resolve)); };

async function setup({
    pending = false, devicesAvailable = true, grantState = 'suspended', peerName = 'Phone',
    prepareState = () => {}, getError = false, firstStatus,
} = {}) {
    const dom = new JSDOM(html, { url: 'https://admin.gadnet/admin/remote-network', runScripts: 'outside-only' });
    const { window } = dom;
    window.HTMLDialogElement.prototype.showModal = function () { this.open = true; };
    window.HTMLDialogElement.prototype.close = function () { this.open = false; this.dispatchEvent(new window.Event('close')); };
    const el = name => window.document.getElementById('rn-' + name);
    window.document.getElementById('remote-network-page').dataset.labels = JSON.stringify({
        saved: 'Settings saved', failed: 'Failed', provider_error: 'Provider update failed',
        public_ip_required: 'Public WAN required', wan_error: 'WAN unavailable', disabled: 'Disabled',
        updated: 'DNS updated', ddns_saved_failed: 'Settings saved, but DNS was not updated.',
        suspended: 'Suspended', unverified: 'Not verified', devices_error: 'Device status unavailable',
        no_devices: 'Approve a device', apply: 'Apply and test', disable: 'Disable immediately',
        choose: 'Choose a device', seconds: 'Seconds', remove: 'Revoke', empty: 'No clients',
        connected: 'Connected', relay_inactive: 'Relay inactive', relay_retrying: 'Retrying relay connection',
        interface_active: 'Interface active', interface_down: 'Interface inactive',
        not_configured: 'Not configured', status_unavailable: 'Status unavailable',
        awaiting_confirmation: 'Awaiting confirmation', never: 'No handshake yet', last_handshake: 'Last handshake',
        pending: 'Waiting for an update', ddns_ipv4_required: 'Public IPv4 required',
        configured_clients: 'Configured VPN clients · {count}',
        peer_server_off: 'WireGuard server disabled',
        peer_enable_server: 'Enable and confirm the WireGuard server before adding VPN clients.',
        peer_confirm_change: 'Confirm or undo the pending WireGuard change before adding a client.',
    });
    const state = {
        ddns: { config: { enabled: true, provider: 'duckdns', hostname: 'office.duckdns.org', zone_id: '', record_id: '' }, status: { state: 'disabled' } },
        server_available: true, devices_available: devicesAvailable,
        devices: devicesAvailable ? [{ device_mac: '02:11:22:33:44:55', label: 'NAS', current_ip: '192.168.1.42' }] : [],
        grant_status: devicesAvailable ? { peer: [{ state: grantState, address: '192.168.1.42' }] } : {},
        server: { plan: { settings: { enabled: true, address: '10.77.0.1/24', listen_port: 51821, mtu: 1380, endpoint: 'office.example.com' },
            peers: [{ id: 'peer', name: peerName, public_key: 'public', address: '10.77.0.2', grants: [{ device_mac: '02:11:22:33:44:55', protocol: 'tcp', port: 443 }] }] },
            pending: pending ? { nonce: 'abc', deadline: Math.floor(Date.now()/1000) + 90 } : null,
            public_key: '', operational: true, handshakes: {}, history: [] }, relay: { connected: true },
    };
    prepareState(state);
    if (firstStatus) {
        window.eval(fs.readFileSync(path.join(root, 'router/api/static/js/core/instant-cache.js'), 'utf8'));
        const cached = structuredClone(state);
        cached.ddns.config.hostname = 'cached.example';
        window.InstantCache.store('remote-network:state', cached, { storage: 'session' });
    }
    let nextResult = { success: true, status: { state: 'provider_error' } };
    const calls = [];
    const sharingCalls = [];
    window.APIClient = { async request(method, endpoint, options) {
        sharingCalls.push({ method, endpoint, options });
        if (method === 'GET' && endpoint === '/browser/remote') return {
            settings: { requested_enabled: true, unlock_minutes: 30, sensitive_unlock_minutes: 5 },
            operational: true, devices: state.devices, resources: [],
        };
        if (method === 'GET' && endpoint === '/users') return { users: [{ username: 'anna' }] };
        return { success: true };
    } };
    window.fetch = async (url, options) => {
        calls.push({ url, options });
        if (firstStatus && calls.length === 1) await firstStatus;
        if (getError && options.method === 'GET') return { ok: false, json: async () => ({ detail: 'Status request failed' }) };
        return { ok: true, json: async () => options.method === 'GET' ? structuredClone(state) : structuredClone(nextResult) };
    };
    let init, cleanup;
    window.registerPageBootstrap = (_name, start, stop) => { init = start; cleanup = stop; };
    window.eval(fs.readFileSync(path.join(root, 'router/api/static/js/admin-table-utils.js'), 'utf8') + '\nwindow.closeAllTableDropdowns = closeAllTableDropdowns; window.positionTableDropdown = positionTableDropdown;');
    window.eval(sharingScript);
    window.eval(script); init(); await tick();
    return {
        dom, window, state, calls, sharingCalls, el, result: value => { nextResult = value; },
        dispose: cleanup, close: () => { cleanup(); dom.window.close(); },
    };
}

test('cached status paints immediately and configuration waits for the current snapshot', async (t) => {
    let completed;
    const firstStatus = new Promise(resolve => { completed = resolve; });
    const ctx = await setup({ firstStatus });
    t.after(ctx.close);
    assert.equal(ctx.el('hostname').value, 'cached.example');
    assert.equal(ctx.el('ddns-fields').disabled, true);
    completed();
    await tick();
    assert.equal(ctx.el('hostname').value, 'office.duckdns.org');
    assert.equal(ctx.el('ddns-fields').disabled, false);
});

test('Browser resources are editable from the remote network page using the shared editor', async (t) => {
    const ctx = await setup();
    t.after(ctx.close);
    const doc = ctx.window.document;
    const el = key => doc.getElementById('remote-lan-' + key);
    const summaryLink = ctx.el('overview-relay-title').closest('article').querySelector('a[href="#remote-lan-overview"]');
    assert.ok(summaryLink?.hasAttribute('data-router-skip'));
    assert.equal(el('overview').tabIndex, -1);
    assert.equal(ctx.sharingCalls.filter(call => call.endpoint === '/browser/remote').length, 1);

    el('add').click();
    assert.equal(el('resource-modal').open, true);
    el('label').value = 'NAS';
    el('device').value = ctx.state.devices[0].device_mac;
    el('users').options[0].selected = true;
    el('resource').dispatchEvent(new ctx.window.Event('submit', { cancelable: true }));
    await tick();
    const saved = ctx.sharingCalls.find(call => call.method === 'POST');
    assert.equal(saved.endpoint, '/browser/remote/resources');
    assert.deepEqual(JSON.parse(saved.options.body).users, ['anna']);
    const count = ctx.sharingCalls.length;
    ctx.dispose();
    el('refresh').click();
    await tick();
    assert.equal(ctx.sharingCalls.length, count);
    assert.equal(ctx.sharingCalls[0].options.signal.aborted, true);
});

test('overview describes live states and links to each settings section', async (t) => {
    const ctx = await setup({ prepareState: state => { state.ddns.status.state = 'updated'; } });
    t.after(ctx.close);
    assert.equal(ctx.el('overview-relay-status').textContent, 'Connected');
    assert.equal(ctx.el('overview-server-status').textContent, 'Interface active');
    assert.equal(ctx.el('overview-server-detail').textContent, 'No handshake yet');
    assert.equal(ctx.el('overview-ddns-status').textContent, 'DNS updated');
    assert.equal(ctx.el('overview-ddns-detail').textContent, 'office.duckdns.org');
    assert.equal(ctx.el('overview-peers-status').textContent, 'Configured VPN clients · 1');
    for (const service of ['relay', 'server', 'peers', 'ddns']) {
        const anchor = ctx.el('overview-' + service + '-title').closest('article').querySelector('a');
        assert.equal(anchor.hash, '#rn-' + service + '-section');
        assert.ok(anchor.hasAttribute('data-router-skip'));
        assert.equal(ctx.el(service + '-section').tabIndex, -1);
    }
});

test('inactive and unconfigured services do not appear ready', async (t) => {
    const ctx = await setup({ prepareState: state => {
        state.relay = { stage: 'disabled', connected: false, url: 'wss://relay.example.test' };
        state.server.plan.settings = { ...state.server.plan.settings, enabled: false, endpoint: '' };
        state.server.operational = false;
        state.server.plan.peers = [];
        state.ddns.config = { ...state.ddns.config, enabled: false, hostname: '' };
    } });
    t.after(ctx.close);
    assert.equal(ctx.el('overview-relay-status').textContent, 'Relay inactive');
    assert.equal(ctx.el('overview-server-status').textContent, 'Not configured');
    assert.equal(ctx.el('overview-ddns-status').textContent, 'Not configured');
    assert.equal(ctx.el('overview-peers-status').textContent, 'WireGuard server disabled');
    assert.equal(ctx.el('peer-fields').disabled, true);
    assert.equal(ctx.el('peer-notice').hidden, false);
    assert.match(ctx.el('peer-reason').textContent, /Enable and confirm the WireGuard server/);
    assert.equal(ctx.el('peer-setup').hidden, false);
    assert.equal(ctx.el('peer-setup').hash, '#rn-server-section');
    assert.equal(ctx.el('peer-view-switch').hidden, true);
    assert.equal(ctx.el('overview-server-detail').hidden, true);
});

test('status failures replace loading states on all overview cards', async (t) => {
    const ctx = await setup({ getError: true });
    t.after(ctx.close);
    for (const service of ['relay', 'server', 'peers', 'ddns']) {
        assert.equal(ctx.el('overview-' + service + '-status').textContent, 'Status unavailable');
    }
    assert.match(ctx.el('message').textContent, /Status request failed/);
    assert.equal(ctx.el('peer-fields').disabled, true);
    assert.equal(ctx.el('peer-reason').textContent, 'Status unavailable');
});

test('disabling the server blocks new clients and leaves key revocation available', async (t) => {
    const ctx = await setup({ prepareState: state => {
        state.server.plan.settings.enabled = false;
        state.server.operational = false;
    } });
    t.after(ctx.close);
    assert.equal(ctx.el('peer-fields').disabled, true);
    assert.equal(ctx.el('peer-view-switch').hidden, false);
    assert.equal(ctx.el('peer-list').querySelector('[data-peer-id]').disabled, false);
});

test('failed DDNS update is an error and never generic saved success', async () => {
    const ctx = await setup(); ctx.el('ddns-check').click(); await tick();
    assert.equal(ctx.el('message').textContent, 'Provider update failed');
    assert.match(ctx.el('message').className, /danger/);
    ctx.result({ status: { state: 'updated' } }); ctx.el('ddns-check').click(); await tick();
    assert.equal(ctx.el('message').textContent, 'DNS updated');
    assert.doesNotMatch(ctx.el('message').className, /danger/);
    ctx.close();
});

test('saving a DDNS token clears the secret and distinguishes publication failure', async () => {
    const ctx = await setup(); ctx.el('token').value = 'secret-not-retained';
    ctx.el('ddns-form').dispatchEvent(new ctx.window.Event('submit', { cancelable: true })); await tick();
    assert.equal(ctx.el('token').value, '');
    assert.match(ctx.el('message').textContent, /DNS was not updated/);
    assert.match(ctx.el('message').className, /danger/);
    ctx.close();
});

test('pending change permits emergency key revocation and shows suspended services', async () => {
    const ctx = await setup({ pending: true });
    assert.equal(ctx.el('overview-server-status').textContent, 'Awaiting confirmation');
    assert.equal(ctx.el('overview-peers-status').textContent, 'Awaiting confirmation');
    assert.match(ctx.el('peer-reason').textContent, /Confirm or undo/);
    assert.equal(ctx.el('peer-list').querySelector('button').disabled, false);
    assert.match(ctx.el('peer-list').textContent, /Suspended/);
    assert.equal(ctx.el('server-fields').disabled, true);
    ctx.close();
});

test('failed admission read is not described as an empty unapproved LAN', async () => {
    const ctx = await setup({ devicesAvailable: false });
    assert.equal(ctx.el('peer-notice').hidden, false);
    assert.equal(ctx.el('peer-reason').textContent, 'Device status unavailable');
    assert.match(ctx.el('peer-list').textContent, /Not verified/);
    ctx.close();
});

test('disabling a running server names its immediate effect', async () => {
    const ctx = await setup(); ctx.el('server-enabled').checked = false;
    ctx.el('server-enabled').dispatchEvent(new ctx.window.Event('change'));
    assert.equal(ctx.el('server-submit').textContent, 'Disable immediately');
    ctx.close();
});

test('client view switches between real table and cards without losing the edit form', async () => {
    const ctx = await setup(); ctx.el('peer-name').value = 'Unsaved phone';
    ctx.el('view-table').click();
    assert.equal(ctx.el('peer-list').querySelectorAll('table tbody tr').length, 1);
    assert.equal(ctx.el('peer-list').querySelectorAll('table thead th').length, 6);
    assert.equal(ctx.el('view-table').getAttribute('aria-pressed'), 'true');
    assert.equal(ctx.el('peer-name').value, 'Unsaved phone');
    assert.equal(ctx.window.localStorage.getItem('gadnet-remote-network-view'), 'table');
    ctx.el('view-cards').click();
    assert.equal(ctx.el('peer-list').querySelectorAll('article').length, 1);
    assert.equal(ctx.el('peer-list').classList.contains('session-cards'), true);
    const card = ctx.el('peer-list').querySelector('.session-card[role="listitem"]');
    assert.ok(card.querySelector('.session-card-header'));
    assert.ok(card.querySelector('.session-card-body .session-card-user strong'));
    assert.ok(card.querySelector('.session-card-details .font-mono'));
    assert.ok(card.querySelector('.session-card-meta'));
    assert.ok(card.querySelector('.session-card-actions [data-peer-id]'));
    assert.equal(ctx.el('peer-list').querySelector('table'), null);
    ctx.close();
});

test('table uses Devices action menu and supports Escape and outside click', async () => {
    const ctx = await setup(); ctx.el('view-table').click();
    const trigger = ctx.el('peer-list').querySelector('.actions-cell .kebab-menu');
    const menu = trigger.nextElementSibling;
    assert.equal(ctx.el('peer-list').classList.contains('table-responsive'), true);
    trigger.click(); await tick();
    assert.equal(menu.classList.contains('hidden'), false);
    assert.equal(trigger.getAttribute('aria-expanded'), 'true');
    assert.equal(ctx.window.document.activeElement, menu.querySelector('[role="menuitem"]'));
    ctx.window.document.dispatchEvent(new ctx.window.KeyboardEvent('keydown', { key: 'Escape' }));
    assert.equal(menu.classList.contains('hidden'), true);
    assert.equal(ctx.window.document.activeElement, trigger);
    trigger.click(); await tick(); ctx.window.document.body.click();
    assert.equal(menu.classList.contains('hidden'), true);
    ctx.close();
});

test('automatic layout follows Devices breakpoint until an explicit view is chosen', async () => {
    const ctx = await setup();
    assert.ok(ctx.el('peer-list').querySelector('table'));
    ctx.window.innerWidth = 375; ctx.window.dispatchEvent(new ctx.window.Event('resize'));
    assert.ok(ctx.el('peer-list').querySelector('.session-card'));
    ctx.window.innerWidth = 1200; ctx.window.dispatchEvent(new ctx.window.Event('resize'));
    assert.ok(ctx.el('peer-list').querySelector('table'));
    ctx.el('view-cards').click();
    ctx.window.innerWidth = 1400; ctx.window.dispatchEvent(new ctx.window.Event('resize'));
    assert.ok(ctx.el('peer-list').querySelector('.session-card'));
    ctx.close();
});

test('client names stay plain text in the shared card and table layouts', async () => {
    const name = '<img src=x onerror=alert(1)>';
    const ctx = await setup({ peerName: name });
    assert.equal(ctx.el('peer-list').querySelector('.device-name-cell strong').textContent, name);
    assert.equal(ctx.el('peer-list').querySelector('img[onerror]'), null);
    ctx.el('view-cards').click();
    assert.equal(ctx.el('peer-list').querySelector('.session-card-user strong').textContent, name);
    assert.equal(ctx.el('peer-list').querySelector('img[onerror]'), null);
    ctx.close();
});

test('provider-specific credentials are required only for the selected provider', async () => {
    const ctx = await setup();
    const providers = [...ctx.el('provider').options].map(o => o.value);
    assert.deepEqual(providers, ['duckdns', 'cloudflare', 'dynu', 'desec', 'noip']);
    assert.equal(ctx.el('username').required, false);
    ctx.el('provider').value = 'noip'; ctx.el('provider').dispatchEvent(new ctx.window.Event('change'));
    assert.equal(ctx.el('username').required, true);
    assert.equal(ctx.el('user-agent').required, true);
    assert.equal(ctx.el('zone-id').disabled, true);
    ctx.el('provider').value = 'desec'; ctx.el('provider').dispatchEvent(new ctx.window.Event('change'));
    assert.equal(ctx.el('username').required, false);
    assert.equal(ctx.el('user-agent').disabled, true);
    ctx.close();
});
