'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '../..');
let source = fs.readFileSync(path.join(root, 'router/api/static/js/admin-certificates/domains.js'), 'utf8');
const imports = /^import\s*\{[\s\S]*?\}\s*from\s*'\.\/shared\.js';/m;
assert.match(source, imports);
source = source.replace(imports, '').replace('export default {', 'const domainsTab = {');
const elements = new Map();
const hint = { after(element) { elements.set(element.id, element); } };
const dialog = {
    dataset: {}, querySelectorAll() { return []; }, setAttribute() {},
    querySelector() { return hint; },
    prepend(element) { elements.set(element.id, element); },
    showModal() { this.open = true; },
    close() { this.open = false; },
};
elements.set('local-actions-dialog', dialog);
elements.set('local-key-title', { focus() {} });
for (const id of ['local-key-revoked', 'local-key-cert', 'local-key-private', 'local-key-pq-private', 'local-key-pq-cert', 'local-key-pq-block', 'local-key-saved-ack', 'local-key-close']) {
    elements.set(id, {});
}
const notifications = [];
let response;
const context = vm.createContext({
    window: {},
    document: {
        getElementById(id) { return elements.get(id) || null; },
        createElement() { return { setAttribute(name, value) { this[name] = value; } }; },
    },
    setupDialogA11y() {},
    t(key, fallback) { return fallback; },
    toast: {
        success(text) { notifications.push(['success', text]); },
        warning(text) { notifications.push(['warning', text]); },
        error(text) { notifications.push(['error', text]); },
    },
    apiFetch: async () => response,
});
vm.runInContext(source, context, { filename: 'domains.js' });
vm.runInContext('loadLocalList = async () => {};', context);

(async () => {
    response = { previous_serial_revocation: 'pending', cert_pem: 'new cert', key_pem: 'new private key', pq_key_pem: 'pq key', pq_cert_pem: 'pq cert' };
    await context.handleLocalRenew('11');
    assert.equal(notifications[0][0], 'warning');
    const warning = elements.get('local-key-revocation-warning');
    const english = JSON.parse(fs.readFileSync(path.join(root, 'router/api/static/data/i18n/en/messages.json'), 'utf8'));
    assert.equal(warning.textContent, english['admin.certs.domains.previousRevocationPending']);
    assert.equal(warning.hidden, false);
    assert.equal(warning.role, 'alert');
    assert.equal(elements.get('local-key-private').value, 'new private key');
    assert.equal(elements.get('local-key-pq-private').value, 'pq key');
    assert.equal(elements.get('local-key-close').disabled, true);
    elements.get('local-key-saved-ack').checked = true;
    elements.get('local-key-saved-ack').onchange();
    assert.equal(elements.get('local-key-close').disabled, false);
    elements.get('local-key-close').onclick();
    assert.equal(elements.get('local-key-private').value, '');
    assert.equal(elements.get('local-key-pq-private').value, '');

    notifications.length = 0;
    response = { previous_serial_revocation: 'confirmed', cert_pem: 'second cert', key_pem: 'second key' };
    await context.handleLocalRenew('22');
    assert.equal(notifications[0][0], 'success');
    assert.equal(warning.hidden, true);
    assert.equal(warning.textContent, '');
    assert.equal(elements.get('local-key-private').value, 'second key');
    const calls = [];
    context.window = {};
    context.window.location = { origin: 'https://admin.gadnet.lan:8443', host: 'admin.gadnet.lan:8443' };
    const generated = (os, service, algorithm = 'classical') =>
        context.botCommand('nas.lan', algorithm, os, service);
    assert.match(generated('linux', 'nginx'), /--reload systemctl reload nginx$/);
    assert.match(generated('alpine', 'nginx'), /--reload rc-service nginx reload$/);
    assert.match(generated('mac', 'nginx'), /--reload nginx -s reload$/);
    assert.match(generated('bsd', 'apache24'), /--reload service apache24 reload$/);
    assert.match(generated('windows', 'iis'), /Invoke-WebRequest[\s\S]*py -3[\s\S]*--iis$/);
    assert.match(generated('windows', 'files', 'pq'), /--issuer-ca 'nas\.lan-admin\.gadnet\.lan_8443-issuer-pq\.pem'/);
    assert.equal(context.botCommand("bad';host", 'pq', 'linux', 'nginx'), '');
    context.IPV4_RE = /^192\.168\.1\.\d+$/;
    context.apiFetch = async (path, options) => {
        calls.push([path, options.method, JSON.parse(options.body)]);
        return response;
    };
    const input = { removeAttribute() {}, setAttribute() {}, focus() {} };
    const save = {}, status = {};
    const form = { elements: { address: input }, querySelector: key => key === 'button' ? save : status };
    const row = { dataset: { recordId: 'test-record', ip: '' } };
    context.bindAddressForm(form, row);
    async function submit(value) {
        input.value = value;
        input.oninput();
        await form.onsubmit({ preventDefault() {} });
    }
    await submit('invalid');
    assert.equal(status.textContent, 'Invalid IPv4 address');
    assert.equal(calls.length, 0);
    await submit('192.168.1.52');
    assert.deepEqual(calls.pop(), ['/records/test-record/address', 'PATCH', { previous_ip: null, ip: '192.168.1.52' }]);
    assert.equal(status.textContent, 'DNS address saved.');
    await submit('192.168.1.51');
    assert.deepEqual(calls.pop(), ['/records/test-record/address', 'PATCH', { previous_ip: '192.168.1.52', ip: '192.168.1.51' }]);
    await submit('192.168.1.51');
    assert.equal(calls.length, 0);
    const fetch = context.apiFetch;
    context.apiFetch = async () => { throw Error('DNS save failed'); };
    await submit('192.168.1.53');
    assert.equal(status.textContent, 'DNS save failed');
    assert.equal(save.disabled, false);
    assert.equal(row.dataset.ip, '192.168.1.51');
    context.apiFetch = fetch;
    await submit('192.168.1.53');
    assert.deepEqual(calls.pop(), ['/records/test-record/address', 'PATCH', { previous_ip: '192.168.1.51', ip: '192.168.1.53' }]);
    const actions = new Map();
    function control(selector) {
        if (!actions.has(selector)) actions.set(selector, { focus() {} });
        return actions.get(selector);
    }
    const parts = ['menu', 'confirm', 'key'].map(certStep => ({ dataset: { certStep } }));
    dialog.querySelectorAll = () => parts;
    dialog.querySelector = control;
    control('[data-bot-record]').querySelector = control;
    control('.local-cert-downloads').querySelector = control;
    control('.local-cert-downloads').querySelectorAll = () => [];
    control('.local-cert-address').querySelector = selector => selector === 'form' ? form : control(selector);
    context.openLocalActions({ dataset: { serial: '27', domain: 'nas.lan', recordId: 'nas' } });
    const renew = control('.js-renew');
    const confirm = control('.js-renew-confirm');
    renew.onclick();
    assert.equal(parts[1].hidden, false);
    control('.js-renew-cancel').onclick();
    assert.equal(parts[0].hidden, false);
    assert.equal(calls.length, 0);
    renew.onclick();
    let finish;
    context.apiFetch = (path, options) => {
        calls.push([path, options.method, JSON.parse(options.body)]);
        return new Promise(resolve => { finish = resolve; });
    };
    const pending = confirm.onclick();
    await confirm.onclick();
    assert.equal(confirm.disabled, true);
    assert.equal(dialog.open, true);
    assert.deepEqual(calls, [['/renew/27', 'POST', { revoke_old: true }]]);
    finish(response);
    await pending;
    assert.equal(dialog.open, true);
    assert.equal(parts[2].hidden, false);
    console.log('PASS: pending withdrawal warns, preserves the key gate and clears on confirmed renewal');
})().catch(error => { console.error(error); process.exitCode = 1; });
