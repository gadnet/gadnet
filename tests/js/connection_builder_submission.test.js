'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

test('Network Map opens New rule on first click and after returning to the page', async () => {
    function element() {
        return {
            children: [],
            appendChild(child) { this.children.push(child); },
            addEventListener(name, handler) { this[name] = handler; },
        };
    }
    const instances = [];
    let finishInit;
    class Builder {
        constructor() {
            instances.push(this);
            this.ready = new Promise(resolve => {
                finishInit = () => { this.initialized = true; resolve(); };
            });
        }
        init() { return this.ready; }
        on(name, handler) {
            assert.equal(name, 'ruleCreated');
            assert.equal(this.saved, undefined);
            this.saved = handler;
        }
        open(device) {
            assert.equal(this.initialized, true);
            assert.equal(menu.popup, null);
            this.device = device;
        }
        destroy() { this.destroyed = true; }
    }
    const window = { ConnectionBuilder: Builder, registerPageBootstrap() {} };
    const context = vm.createContext({
        window, document: { createElement: element, body: { classList: { remove() {} } } },
        t: key => key,
    });
    for (const script of ['core/lazy-loader.js', 'network-map-app.js', 'device-context-menu.js']) {
        vm.runInContext(fs.readFileSync(path.join(__dirname, '../../router/api/static/js', script), 'utf8'), context);
    }
    const app = window.NetworkMapApp;
    const menu = Object.create(window.DeviceContextMenu.prototype);
    const device = { mac_address: '02:00:00:00:00:01' };
    menu.app = app;
    menu.close = () => { menu.popup = null; menu.currentDevice = null; };
    for (let visit = 1; visit <= 2; visit += 1) {
        let refreshed = 0;
        app.networkMap = { refreshData() { refreshed += 1; } };
        app.announceStatus = () => {};
        menu.popup = {};
        menu.currentDevice = device;
        const button = menu._createConnectionsContent().children[1];
        const opening = button.click();
        assert.equal(button.disabled, true);
        assert.equal(instances.length, visit);
        const builder = instances.at(-1);
        assert.equal(builder.device, undefined);
        await button.click();
        finishInit();
        await opening;
        assert.equal(builder.device, device);
        builder.saved();
        assert.equal(refreshed, 1);
        app.cleanup();
        assert.equal(builder.destroyed, true);
    }
});

function fixture(mode = 'one-to-many') {
    const calls = [], notices = [], events = [];
    const context = vm.createContext({
        window: {}, HTMLSecurity: {}, GadnetAuth: {},
        GadnetLogger: { error() {} }, DebugLogger: { warn() {} },
        FormData: class {
            get(key) { return ({ traffic_scope: 'custom', ports: '443,8080-8081', temporary: 'on', duration_hours: '2' })[key] || null; }
            getAll() { return ['tcp', 'udp']; }
        },
        t: key => key, setTimeout() {},
    });
    context.window.GadnetAuth = { apiCall: async (url, opts) => {
        calls.push({ url, body: JSON.parse(opts.body) });
        return { rule_id: `r${calls.length}`, enforced: true };
    } };
    context.window.extractError = error => error;
    vm.runInContext(fs.readFileSync(path.join(__dirname, '../../router/api/static/js/connection-builder.js'), 'utf8'), context);
    const builder = Object.create(context.window.ConnectionBuilder.prototype);
    const device = n => ({ mac_address: `AA:00:00:00:00:0${n}`, device_uuid: `uuid-${n}` });
    Object.assign(builder, {
        connectionMode: mode, fromDevice: device(1), toDevice: device(2),
        sourceDevices: [device(1), device(3)], targetDevices: [device(2), device(4)],
        modal: { querySelector: selector => selector === '.rule-configuration-form' ? {} :
            { dataset: selector.startsWith('.connection-type') ? { type: 'block_communication' } : { direction: 'to_from' } } },
        setLoading() {}, showNotification: (...args) => notices.push(args),
        emit: (name, response) => events.push(response.rule_id), _notifyRuleCreated() {},
    });
    return { builder, calls, notices, events, context, device };
}

for (const mode of ['one-to-one', 'one-to-many', 'many-to-one']) {
    test(`${mode}: submit each selected pair with the configured firewall settings`, async () => {
        const { builder, calls, events } = fixture(mode);
        await builder.createRule();
        assert.equal(calls.length, mode === 'one-to-one' ? 1 : 2);
        assert.equal(events.length, calls.length);
        for (const { body } of calls) {
            assert.deepEqual(body.ports, [443, 8080, 8081]);
            assert.deepEqual(body.protocols, ['tcp', 'udp']);
            assert.equal(body.direction, 'to_from');
            assert.equal(body.rule_type, 'block_communication');
            assert.equal(body.temporary, true);
            assert.equal(body.duration_hours, 2);
            assert.ok(body.from_device_uuid && body.to_device_uuid);
            assert.equal('traffic_scope' in body, false);
        }
        if (mode === 'one-to-many') assert.equal(calls[1].body.to_device_uuid, 'uuid-4');
        if (mode === 'many-to-one') assert.equal(calls[1].body.from_device_uuid, 'uuid-3');
    });
}

test('reject an overlapping selection before installing any rule', async () => {
    const { builder, calls, notices } = fixture();
    builder.targetDevices.push({ ...builder.fromDevice, mac_address: builder.fromDevice.mac_address.toLowerCase() });
    await builder.createRule();
    assert.equal(calls.length, 0);
    assert.equal(notices.at(-1)[1], 'error');
});

test('retry a partial save without recreating completed rules', async () => {
    const { builder, context, calls, notices, events } = fixture();
    const api = context.window.GadnetAuth.apiCall;
    let fail = true;
    context.window.GadnetAuth.apiCall = async (...args) => {
        if (calls.length === 1 && fail) { fail = false; throw new Error('Rate limit'); }
        return api(...args);
    };
    await builder.createRule();
    assert.equal(calls.length, 1);
    assert.match(notices.at(-1)[0], /1 rules saved/);
    await builder.createRule();
    assert.equal(calls.length, 2);
    assert.equal(events.length, 2);
});

test('report an unenforced member of a multi-device request', async () => {
    const { builder, context, notices } = fixture();
    let n = 0;
    context.window.GadnetAuth.apiCall = async () => ({ rule_id: `r${++n}`, enforced: n !== 1 });
    await builder.createRule();
    assert.deepEqual(notices.at(-1), ['networkMap.builder.ruleNotEnforced', 'warning']);
});

test('all traffic sends every supported protocol without port restrictions', () => {
    const { builder, context } = fixture('one-to-one');
    context.FormData = class { get(key) { return key === 'traffic_scope' ? 'all' : null; } };
    const body = JSON.parse(JSON.stringify(builder.collectRuleData()));
    assert.deepEqual(body.ports, []);
    assert.equal(body.all_traffic, true);
    assert.deepEqual(body.protocols, ['tcp', 'udp', 'icmp']);
    assert.equal(body.temporary, false);
    assert.equal(body.duration_hours, null);
});

test('allow rules make All Traffic available as an explicit choice', () => {
    const { builder } = fixture('one-to-one');
    const label = { style: { display: 'none' } };
    const all = { checked: true, closest: () => label };
    const services = { checked: false };
    builder.modal.querySelector = selector => selector.includes('[value="all"]') ? all
        : selector.includes('[value="services"]') ? services : null;
    builder.modal.querySelectorAll = () => [];
    builder.toggleTrafficScope = value => assert.equal(value, 'services');
    builder.restrictTrafficScopeOptions('allow_communication', true);
    assert.equal(label.style.display, '');
    assert.equal(services.checked, true);
    services.checked = false;
    builder.toggleTrafficScope = () => assert.fail('an explicit All Traffic selection was reset');
    builder.restrictTrafficScopeOptions('allow_communication');
    assert.equal(all.checked, true);
    assert.equal(services.checked, false);
});

test('selected services supply their ports and protocols to the request', () => {
    const { builder, context } = fixture('one-to-one');
    context.FormData = class { get(key) { return key === 'traffic_scope' ? 'services' : null; } };
    builder.servicePresets = { dns: { ports: [53], protocols: ['tcp', 'udp'] } };
    builder.modal.querySelectorAll = () => [{ value: 'dns' }];
    const body = JSON.parse(JSON.stringify(builder.collectRuleData()));
    assert.deepEqual(body.ports, [53]);
    assert.equal(body.all_traffic, false);
    assert.deepEqual(body.protocols, ['tcp', 'udp']);
});
