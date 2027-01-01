'use strict';

const fs = require('fs');
const path = require('path');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');
const emit = (payload) => {
    console.log(JSON.stringify(payload));
    process.exit(0);
};

globalThis.window = globalThis;
globalThis.localStorage = {
    _d: new Map(),
    getItem(k) { return this._d.has(k) ? this._d.get(k) : null; },
    setItem(k, v) { this._d.set(k, String(v)); },
    removeItem(k) { this._d.delete(k); }
};
globalThis.document = { addEventListener() {}, readyState: 'complete' };
globalThis.addEventListener = () => {};
globalThis.location = { hostname: 'router.lan', href: 'https://router.lan/admin' };
globalThis.sessionStorage = {
    _d: new Map(),
    getItem(k) { return this._d.has(k) ? this._d.get(k) : null; },
    setItem(k, v) { this._d.set(k, String(v)); },
    removeItem(k) { this._d.delete(k); }
};
console.warn = () => {};

let DataSyncManager;
try {
    const src = fs.readFileSync(
        path.resolve(root, 'router/api/static/js/core/data-sync-manager.js'), 'utf8'
    );
    // eslint-disable-next-line no-new-func
    new Function(src)();
    DataSyncManager = globalThis.DataSyncManager;
} catch (err) {
    emit({ loadError: `data-sync-manager.js: ${(err && err.message) || err}` });
}
if (!DataSyncManager || typeof DataSyncManager.getInstance !== 'function') {
    emit({ loadError: 'DataSyncManager did not load' });
}

const manager = DataSyncManager.getInstance();

const PAGE_SOURCES = [
    'router/api/static/js/network-map.js',
    'router/api/static/js/devices.js',
    'router/api/static/js/connection-rules-manager.js',
    'router/api/static/js/active-sessions.js',
    'router/api/static/js/zone-manager.js',
    'router/api/static/js/device-editor.js',
    'router/api/static/js/config-options.js'
];
const SUBSCRIBE_RE = /(?:_?syncManager)\.on\(\s*'([^']+)'/g;
const subscriptions = {};
PAGE_SOURCES.forEach((rel) => {
    let src;
    try {
        src = fs.readFileSync(path.resolve(root, rel), 'utf8');
    } catch (_err) {
        return;
    }
    let m;
    while ((m = SUBSCRIBE_RE.exec(src)) !== null) {
        (subscriptions[m[1]] = subscriptions[m[1]] || []).push(path.basename(rel));
    }
});

const delivered = {};
Object.keys(subscriptions).forEach((event) => {
    delivered[event] = 0;
    manager.on(event, () => { delivered[event] += 1; });
});

const notifyErrors = {};
const notifiers = Object.getOwnPropertyNames(Object.getPrototypeOf(manager))
    .filter((name) => name.startsWith('notify'));
const SAMPLE = {
    zone: { zone_id: 'guest', zone_name: 'Guest' },
    device: { mac_address: 'aa:bb:cc:dd:ee:ff', zone: 'guest' },
    rule: { rule_id: 'r-1', id: 'r-1' },
    tag: { value: 'iot', label: 'IoT' },
    user: { username: 'admin' }
};
const argsFor = (name) => {
    if (name.includes('Zone') && !name.includes('Device')) return ['guest', SAMPLE.zone, {}];
    if (name === 'notifyDeviceZoneChanged') return ['aa:bb:cc:dd:ee:ff', 'trusted', 'guest'];
    if (name === 'notifyDeviceTagsChanged') return ['aa:bb:cc:dd:ee:ff', [], ['iot']];
    if (name.includes('Device')) return ['aa:bb:cc:dd:ee:ff', SAMPLE.device];
    if (name.includes('Rule')) return ['r-1', SAMPLE.rule];
    if (name.includes('Tag')) return [SAMPLE.tag];
    if (name.includes('User')) return ['admin', SAMPLE.user];
    if (name.includes('Session')) return ['s-1', 'admin'];
    return [SAMPLE.device];
};
notifiers.forEach((name) => {
    try {
        manager[name](...argsFor(name));
    } catch (err) {
        notifyErrors[name] = (err && err.message) || String(err);
    }
});

const EMITTER_SOURCES = fs
    .readdirSync(path.resolve(root, 'router/api/static/js'))
    .filter((f) => f.endsWith('.js'))
    .concat(['core/data-sync-manager.js']);
const emitters = {};
EMITTER_SOURCES.forEach((rel) => {
    const abs = path.resolve(root, 'router/api/static/js', rel);
    let src;
    try {
        if (!fs.statSync(abs).isFile()) return;
        src = fs.readFileSync(abs, 'utf8');
    } catch (_err) {
        return;
    }
    if (rel.endsWith('data-sync-manager.js')) return;
    const calls = src.match(/\.notify[A-Za-z]+\(/g) || [];
    calls.forEach((c) => {
        const name = c.slice(1, -1);
        (emitters[name] = emitters[name] || []).push(path.basename(rel));
    });
});

emit({
    events: DataSyncManager.EVENTS,
    subscriptions,
    delivered,
    notifiers,
    notifyErrors,
    emitters
});
