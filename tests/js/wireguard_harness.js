'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const source = fs.readFileSync(path.resolve(__dirname, '../../router/api/static/js/wireguard.js'), 'utf8');
const response = { config: { enabled: false, scope: 'selected', users: ['alice'], devices: ['02:11:22:33:44:55'], endpoint_ip: '1.2.3.4', endpoint_port: 51820, address: '10.64.0.2/32', peer_public_key: 'public-key', mtu: 1380, keepalive: 25 }, status: { state: 'disabled' } };

function fixture({ failRead = false, failWrite = false, state = 'disabled' } = {}) {
    const nodes = new Map();
    const node = (id) => {
        if (!nodes.has(id)) nodes.set(id, { value: '', checked: false, disabled: id === '#wireguard-fields', textContent: '', events: {}, addEventListener(name, handler) { this.events[name] = handler; } });
        return nodes.get(id);
    };
    const panel = { dataset: { disabled: 'disabled', connected: 'connected', waiting: 'waiting', saved: 'saved', error: 'error', unavailable: 'unavailable' }, querySelector: node };
    const calls = [];
    const window = { APIClient: { async request(method, url, options) {
        calls.push({ method, url, options: structuredClone({ ...options, signal: undefined }) });
        if ((method === 'GET' && failRead) || (method === 'PUT' && failWrite)) throw new Error('unavailable');
        const result = structuredClone(response);
        result.status.state = state;
        return result;
    } } };
    vm.runInNewContext(source, { window, document: { getElementById: () => panel } });
    return { window, panel, calls, node };
}

async function main() {
    const tick = () => new Promise(setImmediate);
    for (const failWrite of [false, true]) {
        const f = fixture({ failWrite });
        f.window.GadnetWireguard.mount();
        await tick();
        assert.equal(f.node('#wireguard-fields').disabled, false);
        assert.equal(f.node('#wg-private').value, '');
        assert.equal(f.node('#wg-selected').hidden, false);
        f.node('#wg-scope').value = 'all';
        f.node('#wg-scope').events.change();
        assert.equal(f.node('#wg-selected').hidden, true);
        f.node('#wg-scope').value = 'selected';
        f.node('#wg-scope').events.change();
        assert.equal(f.node('#wg-users').value, 'alice');
        assert.equal(f.node('#wg-selected').hidden, false);
        f.node('#wg-private').value = '  private-test-key  ';
        f.node('#wg-psk').value = '  preshared-test-key  ';
        f.node('#wg-users').value = 'alice\nbob';
        f.node('#wg-enabled').checked = true;
        await f.node('#wireguard-form').events.submit({ preventDefault() {} });
        const sent = f.calls.find((c) => c.method === 'PUT');
        assert.equal(sent.url, '/wireguard');
        assert.equal(sent.options.body.private_key, 'private-test-key');
        assert.equal(sent.options.body.preshared_key, 'preshared-test-key');
        assert.deepEqual(Array.from(sent.options.body.users), ['alice', 'bob']);
        assert.equal(f.node('#wg-private').value, '');
        assert.equal(f.node('#wg-psk').value, '');
        assert.equal(f.node('#wireguard-fields').disabled, false);
        await f.node('#wireguard-form').events.submit({ preventDefault() {} });
        const second = f.calls.filter((c) => c.method === 'PUT')[1];
        assert.equal('private_key' in second.options.body, false);
        assert.equal('preshared_key' in second.options.body, false);
    }
    const unavailable = fixture({ failRead: true });
    unavailable.window.GadnetWireguard.mount();
    await tick();
    assert.equal(unavailable.node('#wireguard-fields').disabled, true);
    await unavailable.node('#wireguard-form').events.submit({ preventDefault() {} });
    assert.equal(unavailable.calls.length, 1);
    assert.equal(unavailable.node('#wg-status').textContent, 'unavailable');
    for (const state of ['degraded', 'unknown', 'connected', 'waiting_for_handshake']) {
        const f = fixture({ state });
        f.window.GadnetWireguard.mount();
        await tick();
        assert.equal(f.node('#wg-status').textContent, state === 'connected' ? 'connected' : state === 'waiting_for_handshake' ? 'waiting' : 'unavailable');
    }
    console.log('PASS: WireGuard form loading, payloads, errors and secret clearing');
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
