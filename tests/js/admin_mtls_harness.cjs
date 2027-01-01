'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const file = path.resolve(__dirname, '../../router/api/static/js/admin-certificates/mtls.js');
const source = fs.readFileSync(file, 'utf8')
    .replace(/^import .*;\n/gm, '')
    .replace('export default {', 'globalThis.tab = {');

function element() {
    const listeners = {};
    return {
        dataset: {},
        addEventListener(name, callback) { listeners[name] = callback; },
        trigger(name) { return listeners[name]?.(); },
        close() { this.trigger('close'); },
        showModal() {},
        focus() {},
    };
}

const nodes = Object.fromEntries([
    'tab-mtls', 'mtls-status-badge', 'mtls-toggle', 'mtls-mode-label', 'mtls-dialog',
    'mtls-dialog-title', 'mtls-dialog-message', 'mtls-cancel', 'mtls-confirm',
].map(id => [id, element()]));
nodes['mtls-status-badge'].dataset.statusUnavailable = 'Status unavailable';
let status = { configured_mtls_enabled: true, live_mode: 'CERT_NONE' };
const posts = [];
const context = vm.createContext({
    document: { getElementById: id => nodes[id] },
    window: {},
    deviceCerts: { activate() {}, refresh() {} },
    t: (_key, fallback) => fallback,
    setupDialogA11y() {},
    toast: { success() {}, error: assert.fail },
    apiFetch: async (route, options) => {
        if (route === '/mtls/status') return status;
        assert.equal(route, '/mtls/toggle');
        posts.push(JSON.parse(options.body));
        return { data: { restart_scheduled: false } };
    },
});
vm.runInContext(source, context);

async function main() {
    await context.tab.activate();
    const toggle = nodes['mtls-toggle'];
    const badge = nodes['mtls-status-badge'];
    assert.equal(badge.textContent, 'DISABLED');
    assert.equal(toggle.checked, true);
    toggle.checked = false;
    toggle.trigger('change');
    assert.equal(nodes['mtls-dialog-title'].textContent, 'Disable mTLS');
    await nodes['mtls-cancel'].trigger('click');
    await nodes['mtls-confirm'].trigger('click');
    assert.equal(posts.length, 0);

    toggle.checked = false;
    toggle.trigger('change');
    status = { configured_mtls_enabled: false, live_mode: null };
    await context.tab.refresh();
    await nodes['mtls-confirm'].trigger('click');
    assert.deepEqual(posts, [{ enabled: false }]);
    assert.equal(badge.textContent, 'Status unavailable');
    assert.equal(toggle.checked, false);
    assert.equal(toggle.disabled, false);
    status = { mtls_enabled: false, mode: 'CERT_NONE' };
    await context.tab.refresh();
    assert.equal(toggle.disabled, true);
    assert.equal(badge.textContent, 'Status unavailable');
}

main().catch(error => {
    process.exitCode = 1;
    console.error(error);
});
