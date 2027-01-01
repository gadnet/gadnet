'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const scripts = path.resolve(__dirname, '../../router/api/static/js');
const stepUpSource = fs.readFileSync(path.join(scripts, 'core/step-up.js'), 'utf8');
const managerSource = fs.readFileSync(path.join(scripts, 'zone-manager.js'), 'utf8');

function element(tag) {
    const listeners = new Map();
    return {
        tag,
        children: [],
        addEventListener: (event, callback) => listeners.set(event, callback),
        setAttribute() {},
        appendChild(child) { this.children.push(child); },
        append(...children) { this.children.push(...children); },
        focus() {},
        close() { listeners.get('close')?.(); },
        remove() {},
        showModal() {},
        click() { listeners.get('click')?.(); },
    };
}

function harness({ finalStatus = 201 } = {}) {
    const post = '/admin/api/network/topology/apply';
    const requests = [];
    const messages = [];
    const button = { disabled: false };
    const body = element('body');
    let attempts = 0;
    let closed = false;
    let loaded = 0;
    let invalidated = false;
    const document = {
        cookie: '__Host-csrf_token=example',
        body,
        createElement: element,
        querySelector: () => ({ value: 'vlan' }),
        getElementById: (id) => id === 'btn-topology-apply' ? button : null,
    };
    const window = {
        registerPageBootstrap() {},
        WebAuthnUtils: {
            isSupported: () => true,
            prepareAuthenticationOptions() {},
            processAuthenticationResponse: () => ({ id: 'credential' }),
        },
        Toast: {
            success: (msg) => messages.push(['success', msg]),
            error: (msg) => messages.push(['error', msg]),
        },
        extractError: (err) => ({ message: err.message }),
    };
    function response(status, data) {
        return { status, ok: status >= 200 && status < 300, json: async () => data };
    }
    const context = vm.createContext({
        window,
        document,
        navigator: { credentials: { get: async () => ({ id: 'credential' }) } },
        GadnetLogger: { error() {} },
        fetch: async (url, options) => {
            requests.push({ url, body: options.body, csrf: options.headers['X-CSRF-Token'] });
            if (url === post) {
                if (attempts++ === 0) {
                    return response(401, {
                        detail: {
                            message: 'Fresh verification required',
                            username: 'alice',
                            step_up_required: true,
                        },
                    });
                }
                if (finalStatus === 409) return response(409, { detail: 'Mode changed' });
                return response(201, { data: { new_mode: 'vlan', zones_adapted: 3 } });
            }
            if (url.includes('/authenticate/begin?')) return response(200, { options: {} });
            return response(200, { success: true });
        },
    });
    vm.runInContext(stepUpSource, context);
    vm.runInContext(managerSource + '\nglobalThis.TestZoneManager = ZoneManager;', context);
    const manager = Object.assign(Object.create(context.TestZoneManager.prototype), {
        _topology: { mode: 'flat' },
        elements: { topologyModal: {} },
        _t: (_key, text, values = {}) => Object.entries(values).reduce(
            (message, [key, value]) => message.replace('{' + key + '}', value), text,
        ),
        _closeModal: () => { closed = true; },
        _invalidateZonesCache: () => { invalidated = true; },
        loadZones: async () => { loaded += 1; },
        _loadTopology: async () => { loaded += 1; },
    });
    const start = async () => {
        const pending = manager._applyTopologyMode();
        await new Promise(setImmediate);
        assert.equal(button.disabled, true);
        const footer = body.children[0].children[0].children[2];
        return { pending, cancel: footer.children[0], confirm: footer.children[1] };
    };
    return {
        requests, messages, manager, button, start,
        state: () => ({ attempts, closed, loaded, invalidated }),
    };
}

test('topology prompts for the authenticated passkey and resends the same confirmed change', async () => {
    const fixture = harness();
    const { pending, confirm } = await fixture.start();
    assert.equal(confirm.textContent, 'Confirm with passkey');
    fixture.manager._topology.mode = 'vlan';
    confirm.click();
    await pending;
    assert.equal(fixture.requests[1].url, '/auth/webauthn/authenticate/begin?username=alice');
    assert.equal(fixture.requests[2].url, '/auth/webauthn/authenticate/complete');
    const mutations = fixture.requests.filter(({ url }) => url.endsWith('topology/apply'));
    assert.equal(mutations.length, 2);
    assert.deepEqual(JSON.parse(mutations[0].body), {
        mode: 'vlan', confirm: true, expected_current_mode: 'flat',
    });
    assert.equal(mutations[1].body, mutations[0].body);
    assert.equal(mutations[1].csrf, 'example');
    assert.deepEqual(fixture.state(), {
        attempts: 2, closed: true, loaded: 1, invalidated: true,
    });
    assert.equal(fixture.button.disabled, false);
});

test('cancelling passkey verification sends no topology retry', async () => {
    const fixture = harness();
    const { pending, cancel } = await fixture.start();
    cancel.click();
    await pending;
    assert.equal(fixture.requests.length, 1);
    assert.equal(fixture.state().closed, false);
    assert.equal(fixture.button.disabled, false);
});

test('a conflict after successful passkey verification refreshes topology', async () => {
    const fixture = harness({ finalStatus: 409 });
    const { pending, confirm } = await fixture.start();
    confirm.click();
    await pending;
    assert.equal(fixture.state().loaded, 1);
    assert.equal(fixture.state().closed, false);
    assert.match(fixture.messages[0][1], /Network mode changed in the meantime/);
});
