'use strict';

const path = require('path');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');
const emit = (payload) => {
    console.log(JSON.stringify(payload));
    process.exit(0);
};

globalThis.window = globalThis;
globalThis.document = { addEventListener() {}, readyState: 'complete' };
globalThis.fetch = async () => ({ ok: false, status: 503, json: async () => ({}) });
globalThis.HTMLSecurity = { escapeHtml: (s) => String(s) };
globalThis.GadnetAuth = function GadnetAuth() {};
globalThis.CanvasRenderingContext2D = function CanvasRenderingContext2D() {};
globalThis.CanvasRenderingContext2D.prototype = {};

try {
    require(path.resolve(root, 'router/api/static/js/config-options.js'));
} catch (err) {
    emit({ loadError: `config-options.js: ${(err && err.message) || err}` });
}
if (typeof globalThis.ConfigOptions?.isIsolationZone !== 'function') {
    emit({ loadError: 'ConfigOptions.isIsolationZone missing after load' });
}

try {
    require(path.resolve(root, 'router/api/static/js/network-map.js'));
} catch (err) {
    emit({ loadError: `network-map.js: ${(err && err.message) || err}` });
}
const NetworkMap = globalThis.NetworkMap;
if (typeof NetworkMap !== 'function') {
    emit({ loadError: 'NetworkMap was not exported' });
}

const ROUTER = 'aa:bb:cc:00:00:01';
const dev = (mac, zone, over) => Object.assign({
    mac_address: mac,
    zone,
    online: true,
    device_type: 'generic',
    position: { x: 10, y: 10 },
    connected_to: ROUTER,
}, over || {});

const router = dev(ROUTER, 'admin', { connected_to: null, device_type: 'router' });

function runCase({ devices, connections = [], topology = null }) {
    const inst = Object.create(NetworkMap.prototype);
    inst.devices = devices;
    inst.filteredDevices = devices;
    inst.connections = connections;
    inst.topology = topology;
    inst.selectedDevice = null;
    inst._initialLoadDone = true;
    let handed = null;
    inst.renderer = {
        updateDevices() {},
        updateConnections(list) { handed = list; },
    };

    try {
        NetworkMap.prototype.updateRenderer.call(inst);
    } catch (err) {
        return { threw: String((err && err.message) || err) };
    }
    return {
        threw: null,
        ruleIds: handed.map((c) => c.rule_id),
        connections: handed.map((c) => ({
            rule_id: c.rule_id,
            from: c.from_device,
            to: c.to_device,
            type: c.rule_type,
            auto: Boolean(c._auto_generated),
        })),
    };
}

const cases = {};
const run = (name, fn) => {
    try {
        cases[name] = fn();
    } catch (err) {
        cases[name] = { harnessError: String((err && err.message) || err) };
    }
};

run('does_not_throw', () => runCase({
    devices: [router, dev('aa:bb:cc:00:00:02', 'trusted'), dev('aa:bb:cc:00:00:03', 'isolation')],
    connections: [],
}));

run('isolation_spelling', () => runCase({
    devices: [router, dev('aa:bb:cc:00:00:11', 'isolation')],
}));

run('isolated_spelling', () => runCase({
    devices: [router, dev('aa:bb:cc:00:00:12', 'isolated')],
}));

run('trusted_gets_auto_link', () => runCase({
    devices: [router, dev('aa:bb:cc:00:00:13', 'trusted')],
}));

run('auto_rule_touching_isolation_dropped', () => runCase({
    devices: [router, dev('aa:bb:cc:00:00:14', 'isolation')],
    connections: [{
        rule_id: 'explicit-auto',
        from_device: 'aa:bb:cc:00:00:14',
        to_device: ROUTER,
        rule_type: 'allow_communication',
        _auto_generated: true,
    }],
}));

run('explicit_block_survives', () => runCase({
    devices: [dev('aa:bb:cc:00:00:15', 'isolation'), dev('aa:bb:cc:00:00:16', 'isolation')],
    connections: [{
        rule_id: 'admin-block',
        from_device: 'aa:bb:cc:00:00:15',
        to_device: 'aa:bb:cc:00:00:16',
        rule_type: 'block_communication',
        _auto_generated: true,
    }],
}));

run('no_internet_zone_gets_no_auto_link', () => runCase({
    devices: [router, dev('aa:bb:cc:00:00:17', 'quarantined')],
    topology: { zones: { quarantined: { internet_access: false } } },
}));

console.log(JSON.stringify({ cases }));
