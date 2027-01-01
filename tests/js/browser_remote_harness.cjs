const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
let JSDOM;
try { ({ JSDOM } = require('jsdom')); }
catch { ({ JSDOM } = require(path.resolve(__dirname, '../../../gadnet-browser/node_modules/jsdom'))); }
const root = path.resolve(__dirname, '../..');
const html = fs.readFileSync(path.join(root, 'router/api/templates/devices.html'), 'utf8')
    .replace("{% include 'partials/device_lan_sharing.html' %}", fs.readFileSync(path.join(root, 'router/api/templates/partials/device_lan_sharing.html'), 'utf8'))
    .replace(/\{%[\s\S]*?%\}/g, '').replace(/\{\{[\s\S]*?\}\}/g, 'Text');
const script = fs.readFileSync(path.join(root, 'router/api/static/js/browser-remote.js'), 'utf8');
const mergeScript = fs.readFileSync(path.join(root, 'router/api/static/js/devices-merge-proposals.js'), 'utf8');
const tick = () => new Promise(resolve => setImmediate(resolve));
function setup(hash = '') {
    const dom = new JSDOM(html, { url: 'https://admin.gadnet/admin/devices' + hash, runScripts: 'outside-only', pretendToBeVisual: true });
    const { window } = dom;
    window.HTMLDialogElement.prototype.showModal = function () { this.open = true; };
    window.HTMLDialogElement.prototype.close = function () { this.open = false; };
    window.DOMBuilder = { confirm: async () => true };
    const records = [];
    const partners = {};
    const calls = [];
    let deviceOnline = true;
    const handlers = new Map();
    window.adminEventBus = { on: (name, fn) => handlers.set(name, fn), off: (name, fn) => { if (handlers.get(name) === fn) handlers.delete(name); } };
    window.APIClient = { async request(method, endpoint, options) {
        calls.push({ method, endpoint, options });
        if (endpoint === '/browser/remote/partners') return { ...partners };
        if (endpoint.startsWith('/browser/remote/partners/')) {
            const id = endpoint.split('/').at(-1);
            if (method === 'PUT') return partners[id] = JSON.parse(options.body);
            if (method === 'DELETE') delete partners[id];
            return;
        }
        if (endpoint === '/users') return { users: [{ username: 'anna', is_active: true }, { username: 'disabled', is_active: false }] };
        if (endpoint === '/browser/remote') return {
            settings: { requested_enabled: false, unlock_minutes: 30, sensitive_unlock_minutes: 5 },
            resources: records, devices: [{ device_mac: 'aa:bb:cc:dd:ee:ff', label: '<img src=x onerror=evil()>', zone_id: 'trusted', current_ip: '192.168.20.10', is_online: deviceOnline }]
        };
        if (endpoint === '/browser/remote/identity') return JSON.parse(options.body).service === 'https'
            ? { success: false, error: 'device_unreachable' }
            : { success: true, identity: { kind: 'ssh', sha256: 'SHA256:' + 'A'.repeat(43), algorithm: 'ssh-ed25519', subject: null, not_after: null } };
        if (method === 'DELETE') {
            const index = records.findIndex(r => endpoint.endsWith(`/${r.id}`));
            if (index !== -1) records.splice(index, 1);
        }
        return { success: true };
    } };
    window.eval(script); window.GadnetRemote.init();
    return { dom, window, records, calls, handlers, setOnline: value => { deviceOnline = value; }, el: name => window.document.getElementById(`remote-lan-${name}`) };
}

test('creates, edits and deletes a partner profile without enabling remote access', async () => {
    const ctx = setup();
    ctx.window.confirm = () => true;
    ctx.el('partners').open = true;
    ctx.el('partners').dispatchEvent(new ctx.window.Event('toggle'));
    await tick();
    const submit = () => ctx.el('partner-form').dispatchEvent(new ctx.window.Event('submit', { cancelable: true }));
    ctx.el('partner-name').value = '<img src=x onerror=evil()>';
    ctx.el('partner-relay').value = 'wss://relay.example.test/remote/v1';
    submit();
    await tick();
    const id = ctx.el('partner-id').value;
    assert.match(id, /^[a-f0-9-]{36}$/);
    assert.equal(ctx.el('partner-id').options[1].textContent, '<img src=x onerror=evil()>');
    assert.equal(ctx.el('partner-policy').querySelector('[value="certificate_fido2"]').disabled, true);
    ctx.el('partner-name').value = 'Updated partner';
    submit();
    await tick();
    assert.equal(ctx.el('partner-id').value, id);
    assert.equal(ctx.el('partner-id').options[1].textContent, 'Updated partner');
    ctx.el('partner-delete').click();
    await tick();
    assert.equal(ctx.el('partner-id').options.length, 1);
    assert.equal(ctx.calls.some(call => call.endpoint.endsWith('/settings')), false);
    ctx.window.GadnetRemote.teardown();
    ctx.dom.window.close();
});

test('shared-service deep link selects the tab and tab clicks update the URL', async () => {
    const ctx = setup('#shared');
    assert.equal(ctx.window.document.getElementById('devices-panel-shared').hidden, false);
    ctx.window.document.getElementById('devices-tab-network').click();
    assert.equal(ctx.window.location.hash, '');
    ctx.window.document.getElementById('devices-tab-shared').click();
    assert.equal(ctx.window.location.hash, '#shared');
    ctx.window.GadnetRemote.teardown(); ctx.dom.window.close();
});

test('device control links switch to Network Devices without opening a form', t => {
    const ctx = setup('#shared');
    t.after(() => { ctx.window.GadnetRemote.teardown(); ctx.dom.window.close(); });
    const { document } = ctx.window;
    const callsBeforeNavigation = ctx.calls.length;
    const panel = document.getElementById('devices-panel-network');
    const scrolled = [];
    panel.scrollIntoView = () => scrolled.push(panel.id);
    for (const id of ['devices-add-device', 'devices-block-device', 'devices-merge-proposals']) {
        const target = document.getElementById(id);
        target.getClientRects = () => id === 'devices-merge-proposals' ? [] : [{}];
        target.scrollIntoView = () => scrolled.push(id);
        target.addEventListener('click', () => assert.fail('Navigation clicked a control'));
        ctx.window.location.hash = '#' + id;
        ctx.window.dispatchEvent(new ctx.window.HashChangeEvent('hashchange'));
        assert.equal(panel.hidden, false);
        assert.equal(scrolled.at(-1), id === 'devices-merge-proposals' ? panel.id : id);
        if (target.tagName === 'BUTTON') assert.equal(document.activeElement, target);
    }
    assert.equal(ctx.calls.length, callsBeforeNavigation);
});

test('merge deep link reveals loaded suggestions without replacing existing focus', async t => {
    const ctx = setup();
    t.after(() => { ctx.window.GadnetRemote.teardown(); ctx.dom.window.close(); });
    const { document } = ctx.window;
    const box = document.getElementById('devices-merge-proposals');
    const list = document.getElementById('devices-merge-list');
    const search = document.getElementById('filter-search');
    document.getElementById('devices-panel-network').scrollIntoView = () => {};
    ctx.window.location.hash = '#devices-merge-proposals';
    ctx.window.eval(mergeScript);
    let scrolls = 0;
    box.scrollIntoView = () => { scrolls++; };
    const statuses = [[], [{mac: '02:00:00:00:00:01', old_name: 'Laptop'}]];
    const load = proposals => ctx.window.DeviceMergeProposals.load(async (endpoint, options) => {
        assert.equal(endpoint, '/admin/api/devices/merge-proposals');
        assert.equal(options, undefined);
        return {ok: true, json: async () => ({proposals})};
    });
    await load(statuses[0]);
    assert.equal(box.classList.contains('hidden'), true);
    await load(statuses[1]);
    assert.equal(box.classList.contains('hidden'), false);
    assert.equal(list.querySelectorAll('button').length, 2);
    assert.equal(scrolls, 1);
    await load(statuses[0]);
    search.focus();
    await load(statuses[1]);
    assert.equal(scrolls, 1);
    assert.equal(document.activeElement, search);
});

test('loads device choices without HTML injection and excludes disabled people', async () => {
    const ctx = setup(); ctx.window.document.getElementById('btn-remote-lan').click(); await tick();
    assert.equal(ctx.el('modal').open, true);
    assert.equal(ctx.el('resource-modal').open, false);
    assert.equal(ctx.el('modal').contains(ctx.el('settings')), true);
    assert.equal(ctx.el('modal').contains(ctx.el('resource')), false);
    assert.equal(ctx.el('resources'), null);
    assert.equal(ctx.el('device').options[1].textContent.includes('<img'), true);
    assert.equal(ctx.el('device').querySelector('img'), null);
    assert.deepEqual([...ctx.el('users').options].map(o => o.value), ['anna']);
    ctx.window.GadnetRemote.teardown(); ctx.dom.window.close();
});

test('saves an exact service, device and named users with secure defaults', async () => {
    const ctx = setup(); ctx.window.document.getElementById('btn-remote-lan').click(); await tick();
    ctx.el('label').value = 'NAS'; ctx.el('device').value = 'aa:bb:cc:dd:ee:ff';
    ctx.el('users').options[0].selected = true;
    ctx.el('service').value = 'smb'; ctx.el('service').dispatchEvent(new ctx.window.Event('change'));
    ctx.el('resource').dispatchEvent(new ctx.window.Event('submit', { cancelable: true })); await tick();
    const saved = ctx.calls.find(c => c.method === 'POST'); const body = JSON.parse(saved.options.body);
    assert.equal(body.port, 445); assert.equal(body.sensitive, true); assert.equal(body.enabled, false);
    assert.equal(body.device_mac, 'aa:bb:cc:dd:ee:ff'); assert.deepEqual(body.users, ['anna']);
    assert.equal(Object.hasOwn(body, 'host'), false);
    ctx.window.GadnetRemote.teardown(); ctx.dom.window.close();
});

test('editing and removing a resource uses its identity without granting a subnet', async () => {
    const ctx = setup('#shared'); ctx.records.push({ id: '12345678-1234-1234-1234-123456789012', label: 'NAS', device_mac: 'aa:bb:cc:dd:ee:ff', service: 'https', port: 5001, users: ['anna'], enabled: true, sensitive: true });
    await tick();
    ctx.el('overview-resources').querySelector('button').click();
    assert.equal(ctx.el('port').value, '5001');
    ctx.el('resource').dispatchEvent(new ctx.window.Event('submit', { cancelable: true })); await tick();
    assert.equal(ctx.calls.some(c => c.method === 'PUT' && c.endpoint.endsWith('/12345678-1234-1234-1234-123456789012')), true);
    ctx.el('overview-resources').querySelectorAll('button')[1].click(); await tick();
    assert.equal(ctx.calls.some(c => c.method === 'DELETE'), true);
    ctx.window.GadnetRemote.teardown(); ctx.dom.window.close();
});

test('reinitialization and teardown do not duplicate requests', async () => {
    const ctx = setup(); ctx.window.GadnetRemote.init();
    ctx.window.document.getElementById('btn-remote-lan').click(); await tick();
    assert.equal(ctx.calls.filter(c => c.endpoint === '/browser/remote').length, 1);
    ctx.window.GadnetRemote.teardown(); ctx.window.document.getElementById('btn-remote-lan').click(); await tick();
    assert.equal(ctx.calls.filter(c => c.endpoint === '/browser/remote').length, 1);
    ctx.dom.window.close();
});

test('a replaced page cannot unlock a request still running on the new page', async t => {
    const ctx = setup();
    t.after(() => { ctx.window.GadnetRemote.teardown(); ctx.dom.window.close(); });
    const request = ctx.window.APIClient.request;
    const pending = [];
    ctx.window.APIClient.request = (...args) => {
        if (args[1] !== '/browser/remote') return request(...args);
        return new Promise(resolve => {
            pending.push(() => resolve(request(...args)));
        });
    };

    const open = () => ctx.window.document.getElementById('btn-remote-lan').click();
    open();
    ctx.window.GadnetRemote.init();
    open();
    assert.equal(pending.length, 2);

    pending[0]();
    await tick();
    open();
    assert.equal(pending.length, 2);
    pending[1]();
    await tick();
});

test('a pinned identity is read at the device, shown, saved and forgotten when the target changes', async () => {
    const ctx = setup(); ctx.window.document.getElementById('btn-remote-lan').click(); await tick();
    const visible = (service) => [...ctx.window.document.querySelectorAll('.remote-lan-service-hint')]
        .filter(h => !h.classList.contains('hidden')).map(h => h.dataset.service);
    ctx.el('label').value = 'Pi'; ctx.el('device').value = 'aa:bb:cc:dd:ee:ff'; ctx.el('users').options[0].selected = true;
    ctx.el('service').value = 'ssh'; ctx.el('service').dispatchEvent(new ctx.window.Event('change'));
    assert.equal(ctx.el('port').value, '22');
    assert.deepEqual(visible(), ['ssh sftp']);
    assert.equal(ctx.el('identity-group').classList.contains('hidden'), false);
    ctx.el('identity-read').click(); await tick(); await tick();
    const probe = ctx.calls.find(c => c.endpoint === '/browser/remote/identity');
    assert.deepEqual(JSON.parse(probe.options.body), { device_mac: 'aa:bb:cc:dd:ee:ff', service: 'ssh', port: 22 });
    assert.match(ctx.el('identity').textContent, /ssh-ed25519 SHA256:A{43}/);
    ctx.el('resource').dispatchEvent(new ctx.window.Event('submit', { cancelable: true })); await tick();
    const saved = JSON.parse(ctx.calls.find(c => c.method === 'POST' && c.endpoint === '/browser/remote/resources').options.body);
    assert.equal(saved.identity.sha256, 'SHA256:' + 'A'.repeat(43));
    ctx.el('service').value = 'ssh'; ctx.el('service').dispatchEvent(new ctx.window.Event('change'));
    ctx.el('identity-read').click(); await tick(); await tick();
    ctx.el('port').value = '2222'; ctx.el('port').dispatchEvent(new ctx.window.Event('change'));
    assert.equal(ctx.el('identity').textContent, 'Not read');
    ctx.el('service').value = 'vnc'; ctx.el('service').dispatchEvent(new ctx.window.Event('change'));
    ctx.el('label').value = 'Pi'; ctx.el('device').value = 'aa:bb:cc:dd:ee:ff'; ctx.el('users').options[0].selected = true;
    assert.equal(ctx.el('identity-group').classList.contains('hidden'), true);
    assert.deepEqual(visible(), ['vnc']);
    ctx.el('resource').dispatchEvent(new ctx.window.Event('submit', { cancelable: true })); await tick();
    const vnc = JSON.parse(ctx.calls.filter(c => c.method === 'POST' && c.endpoint === '/browser/remote/resources').at(-1).options.body);
    assert.equal(vnc.identity, null);
    ctx.window.GadnetRemote.teardown(); ctx.dom.window.close();
});

test('overview loads without opening the modal and explains disabled resources', async () => {
    const ctx = setup('#shared');
    ctx.records.push({ id: '12345678-1234-1234-1234-123456789012', label: '<script>bad()</script>', device_mac: 'aa:bb:cc:dd:ee:ff', service: 'https', port: 5001, users: ['anna'], enabled: false });
    await tick();
    const row = ctx.el('overview-resources').querySelector('tr');
    assert.equal(ctx.el('modal').open, false);
    assert.match(row.textContent, /192\.168\.20\.10/);
    assert.match(row.textContent, /5001/);
    assert.match(row.textContent, /Disabled/);
    assert.equal(row.querySelector('script'), null);
    row.querySelector('button').click();
    assert.equal(ctx.el('resource-modal').open, true);
    assert.equal(ctx.el('port').value, '5001');
    ctx.window.GadnetRemote.teardown(); ctx.dom.window.close();
});

test('overview exposes edit and confirmed removal on the labelled mobile card', async () => {
    const ctx = setup('#shared');
    ctx.records.push({ id: 'resource-1', label: 'Long NAS resource name', device_mac: 'aa:bb:cc:dd:ee:ff', service: 'https', port: 5001, users: ['anna'], enabled: true, sensitive: true });
    await tick();
    const row = ctx.el('overview-resources').querySelector('tr');
    assert.equal(row.closest('table').classList.contains('admin-table'), true);
    assert.equal(row.closest('table').hasAttribute('data-stacked'), true);
    assert.equal(row.cells[0].dataset.label, '');
    assert.equal(row.cells[1].dataset.label, 'Device');
    assert.equal(row.querySelector('.remote-lan-device-address').textContent, '192.168.20.10');
    assert.equal(row.querySelector('img'), null);
    const [edit, remove] = row.querySelectorAll('button');
    edit.click();
    assert.equal(ctx.el('resource-modal').open, true);
    assert.equal(ctx.el('id').value, 'resource-1');
    ctx.el('resource-modal').close();
    ctx.window.DOMBuilder.confirm = async () => false;
    remove.click(); await tick();
    assert.equal(ctx.calls.some(c => c.method === 'DELETE'), false);
    assert.equal(ctx.records.length, 1);
    ctx.window.DOMBuilder.confirm = async () => true;
    remove.click(); await tick();
    assert.equal(ctx.calls.filter(c => c.method === 'DELETE').length, 1);
    assert.equal(ctx.records.length, 0);
    assert.equal(ctx.el('overview-resources').querySelectorAll('button').length, 0);
    ctx.window.GadnetRemote.teardown(); ctx.dom.window.close();
});

test('presence updates the LAN card without erasing an open resource editor', async (testContext) => {
    const ctx = setup('#shared');
    testContext.after(() => { ctx.window.GadnetRemote.teardown(); ctx.dom.window.close(); });
    ctx.records.push({ id: 'resource-1', label: 'NAS', device_mac: 'aa:bb:cc:dd:ee:ff', service: 'https', port: 443, users: ['anna'], enabled: true });
    await tick();
    assert.equal(ctx.el('overview-resources').querySelector('.badge').textContent, 'Online');
    ctx.setOnline(false);
    ctx.handlers.get('device_updated')(); await tick();
    assert.equal(ctx.el('overview-resources').querySelector('.badge').textContent, 'Offline');
    assert.equal(ctx.el('overview-resources').querySelector('tr').cells[5].textContent, 'Offline');
    ctx.el('overview-resources').querySelector('button').click();
    ctx.el('label').value = 'Unsaved name';
    const count = ctx.calls.length;
    ctx.handlers.get('device_updated')(); await tick();
    assert.equal(ctx.calls.length, count);
    assert.equal(ctx.el('label').value, 'Unsaved name');
    ctx.window.GadnetRemote.teardown();
    assert.equal(ctx.handlers.size, 0);
    ctx.dom.window.close();
});

test('cancelled removal from the modal restores the editor and its unsaved values', async (testContext) => {
    const ctx = setup('#shared');
    testContext.after(() => { ctx.window.GadnetRemote.teardown(); ctx.dom.window.close(); });
    ctx.records.push({ id: 'resource-1', label: 'NAS', device_mac: 'aa:bb:cc:dd:ee:ff', service: 'https', port: 443, users: ['anna'], enabled: true });
    await tick();
    ctx.el('overview-resources').querySelector('button').click();
    ctx.el('label').value = 'Unsaved name';
    ctx.window.DOMBuilder.confirm = async () => {
        assert.equal(ctx.el('resource-modal').open, false);
        return false;
    };
    ctx.el('overview-resources').querySelectorAll('button')[1].click(); await tick();
    assert.equal(ctx.el('resource-modal').open, true);
    assert.equal(ctx.el('label').value, 'Unsaved name');
    assert.equal(ctx.calls.some(c => c.method === 'DELETE'), false);
});

test('failed removal keeps the resource and shows the error', async () => {
    const ctx = setup('#shared');
    ctx.records.push({ id: 'resource-1', label: 'NAS', device_mac: 'aa:bb:cc:dd:ee:ff', service: 'https', port: 443, users: ['anna'], enabled: true });
    await tick();
    const request = ctx.window.APIClient.request;
    ctx.window.APIClient.request = async (...args) => {
        if (args[0] === 'DELETE') throw { body: { detail: 'Deletion failed' } };
        return request(...args);
    };
    ctx.el('overview-resources').querySelectorAll('button')[1].click(); await tick();
    assert.equal(ctx.records.length, 1);
    assert.match(ctx.el('overview-status').textContent, /Deletion failed/);
    ctx.window.GadnetRemote.teardown(); ctx.dom.window.close();
});

test('invalid resource stays in the form and never sends a save request', async () => {
    const ctx = setup(); await tick();
    ctx.el('resource').dispatchEvent(new ctx.window.Event('submit', { cancelable: true })); await tick();
    assert.equal(ctx.calls.some(c => c.method === 'POST'), false);
    assert.match(ctx.el('resource-status').textContent, /Complete the device/);
    ctx.window.GadnetRemote.teardown(); ctx.dom.window.close();
});

test('sharing belongs to Devices and tab navigation supports keyboard and teardown', async () => {
    const ctx = setup(); await tick();
    const network = ctx.window.document.getElementById('devices-tab-network');
    const shared = ctx.window.document.getElementById('devices-tab-shared');
    const panel = ctx.window.document.getElementById('devices-panel-shared');
    assert.equal(panel.hidden, true);
    shared.click();
    assert.equal(panel.hidden, false);
    assert.equal(shared.getAttribute('aria-selected'), 'true');
    const guide = panel.querySelector('#remote-lan-modal a[download]');
    assert.equal(guide?.getAttribute('href'), '/admin/api/browser/remote/guide');
    shared.dispatchEvent(new ctx.window.KeyboardEvent('keydown', { key: 'ArrowLeft', cancelable: true }));
    assert.equal(panel.hidden, true);
    assert.equal(ctx.window.document.activeElement, network);
    ctx.window.GadnetRemote.teardown(); shared.click();
    assert.equal(panel.hidden, true);
    const users = fs.readFileSync(path.join(root, 'router/api/templates/users.html'), 'utf8');
    assert.equal(users.includes('remote-lan-modal'), false);
    assert.equal(users.includes('browser-remote.js'), false);
    ctx.dom.window.close();
});

test('save explains when a resource is still disabled', async () => {
    const ctx = setup('#shared'); await tick();
    ctx.el('label').value = 'NAS'; ctx.el('device').value = 'aa:bb:cc:dd:ee:ff'; ctx.el('users').options[0].selected = true;
    ctx.el('resource').dispatchEvent(new ctx.window.Event('submit', { cancelable: true })); await tick();
    assert.match(ctx.el('resource-status').textContent, /saved as disabled/);
    ctx.window.GadnetRemote.teardown(); ctx.dom.window.close();
});

test('server refusal preserves the selected resource and explains the reason', async () => {
    const ctx = setup('#shared'); await tick();
    const original = ctx.window.APIClient.request;
    ctx.window.APIClient.request = async (method, endpoint, options) => {
        if (method === 'POST' && endpoint.endsWith('/resources')) {
            const error = new ctx.window.Error('refused'); error.body = { detail: 'Choose existing active users.' }; throw error;
        }
        return original(method, endpoint, options);
    };
    ctx.el('label').value = 'NAS'; ctx.el('device').value = 'aa:bb:cc:dd:ee:ff'; ctx.el('users').options[0].selected = true;
    ctx.el('resource').dispatchEvent(new ctx.window.Event('submit', { cancelable: true })); await tick();
    assert.equal(ctx.el('label').value, 'NAS');
    assert.equal(ctx.el('resource-status').textContent, 'Choose existing active users.');
    ctx.window.GadnetRemote.teardown(); ctx.dom.window.close();
});

test('a failed identity read names the reason and pins nothing', async () => {
    const ctx = setup(); ctx.window.document.getElementById('btn-remote-lan').click(); await tick();
    ctx.el('device').value = 'aa:bb:cc:dd:ee:ff';
    ctx.el('service').value = 'https'; ctx.el('service').dispatchEvent(new ctx.window.Event('change'));
    ctx.el('identity-read').click(); await tick(); await tick();
    assert.equal(ctx.el('identity').textContent, 'Not read');
    assert.equal(ctx.el('status').textContent, 'The device did not answer on this port.');
    ctx.window.GadnetRemote.teardown(); ctx.dom.window.close();
});
