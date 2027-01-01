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
globalThis.DebugLogger = { log() {}, warn() {}, error() {} };
globalThis.Toast = { info() {}, error() {}, success() {}, warning() {} };
globalThis.GadnetAuth = function GadnetAuth() {};
globalThis.CanvasRenderingContext2D = function CanvasRenderingContext2D() {};
globalThis.CanvasRenderingContext2D.prototype = {};
const _store = new Map();
globalThis.localStorage = {
    getItem: (k) => (_store.has(k) ? _store.get(k) : null),
    setItem: (k, v) => _store.set(k, String(v)),
    removeItem: (k) => _store.delete(k),
};

try {
    require(path.resolve(root, 'router/api/static/js/config-options.js'));
    require(path.resolve(root, 'router/api/static/js/network-map.js'));
} catch (err) {
    emit({ loadError: String((err && err.message) || err) });
}
const { NetworkMap, NetworkMapRenderer } = globalThis;
if (typeof NetworkMap !== 'function' || typeof NetworkMapRenderer !== 'function') {
    emit({ loadError: 'NetworkMap / NetworkMapRenderer were not exported' });
}

const cases = {};
const run = (name, fn) => {
    try {
        cases[name] = fn();
    } catch (err) {
        cases[name] = { harnessError: String((err && err.message) || err) };
    }
};

function rendererAt(zoom, devices) {
    const r = Object.create(NetworkMapRenderer.prototype);
    r.viewport = { x: 0, y: 0, zoom };
    r.devices = devices;
    r.displayOptions = {
        showConnections: true,
        showLabels: true,
        showIps: true,
        showZones: true,
        iconScale: 1,
        lineThickness: 2,
    };
    return r;
}

const at = (mac, x, y) => ({ mac_address: mac, position: { x, y }, zone: 'trusted' });

function probeCardEdges(zoom) {
    const dev = at('aa:bb:cc:00:00:01', 0, 0);
    const r = rendererAt(zoom, [dev]);
    const hit = (wx, wy) => Boolean(r.getDeviceAtPoint(wx * zoom, wy * zoom));
    return {
        centre: hit(0, 0),
        insideRight: hit(38, 0),
        insideBottom: hit(0, 28),
        insideCorner: hit(38, 28),
        outsideRight: hit(60, 0),
        outsideBelow: hit(0, 50),
    };
}

run('card_edges_at_zoom_1', () => probeCardEdges(1));
run('card_edges_at_zoom_3', () => probeCardEdges(3));
run('card_edges_at_zoom_0_8', () => probeCardEdges(0.8));

run('far_lod_keeps_a_usable_target', () => {
    const dev = at('aa:bb:cc:00:00:02', 0, 0);
    const zoom = 0.15;
    const r = rendererAt(zoom, [dev]);
    return {
        centre: Boolean(r.getDeviceAtPoint(0, 0)),
        tenScreenPxAway: Boolean(r.getDeviceAtPoint(10, 0)),
        farAway: Boolean(r.getDeviceAtPoint(400, 0)),
    };
});

run('topmost_device_wins', () => {
    const bottom = at('aa:bb:cc:00:00:03', 0, 0);
    const top = at('aa:bb:cc:00:00:04', 5, 5);
    const r = rendererAt(1, [bottom, top]);
    const picked = r.getDeviceAtPoint(5, 5);
    return { mac: picked ? picked.mac_address : null };
});

run('empty_canvas_returns_null', () => {
    const r = rendererAt(1, []);
    return { picked: r.getDeviceAtPoint(10, 10) };
});

function applyRefreshWhileDragging({ viaRenderer }) {
    const map = Object.create(NetworkMap.prototype);
    const mac = 'aa:bb:cc:00:00:09';
    map.devices = [{ ...at(mac, 500, 500) }];
    map.filteredDevices = map.devices;
    map.connections = [];
    map.topology = {};
    map.filters = { zone: null, deviceType: null, search: '', includeOffline: true };
    map.selectedDevice = null;
    map._initialLoadDone = true;
    map.renderer = {
        draggedDeviceMac: viaRenderer ? mac : null,
        updateDevices() {},
        updateConnections() {},
    };
    map.dragState = { draggedDevice: null };

    map._applyNetworkData({
        devices: [{ ...at(mac, 100, 100) }],
        connections: [],
        topology: {},
    });
    const device = map.devices.find((d) => d.mac_address === mac);
    return { x: device.position.x, y: device.position.y };
}

run('drag_pin_holds_live_position', () => applyRefreshWhileDragging({ viaRenderer: true }));
run('idle_device_takes_server_position', () => applyRefreshWhileDragging({ viaRenderer: false }));

function applyRefreshAfterMouseUp({ pinned }) {
    const map = Object.create(NetworkMap.prototype);
    const mac = 'aa:bb:cc:00:00:0a';
    map.devices = [{ ...at(mac, 500, 500) }];
    map.filteredDevices = map.devices;
    map.connections = [];
    map.topology = {};
    map.filters = { zone: null, deviceType: null, search: '', includeOffline: true };
    map.selectedDevice = null;
    map._initialLoadDone = true;
    map._recentlyMoved = new Map();
    map.renderer = {
        draggedDeviceMac: null,
        updateDevices() {},
        updateConnections() {},
    };
    map.dragState = { draggedDevice: null };

    if (pinned) {
        map._pinPosition(mac, { x: 500, y: 500 });
    }

    map._applyNetworkData({
        devices: [{ ...at(mac, 100, 100) }],
        connections: [],
        topology: {},
    });
    const device = map.devices.find((d) => d.mac_address === mac);
    return { x: device.position.x, y: device.position.y };
}

run('pin_survives_the_debounce_window', () => applyRefreshAfterMouseUp({ pinned: true }));
run('unpinned_device_follows_the_server', () => applyRefreshAfterMouseUp({ pinned: false }));

run('released_pin_stops_overriding', () => {
    const map = Object.create(NetworkMap.prototype);
    const mac = 'aa:bb:cc:00:00:0b';
    map._recentlyMoved = new Map();
    map._pinPosition(mac, { x: 500, y: 500 });
    const held = map._recentlyMoved.has(mac);
    map._unpinPosition(mac);
    return { held, afterRelease: map._recentlyMoved.has(mac) };
});

run('fallback_slot_is_stable_per_mac', () => {
    const a = NetworkMapRenderer._fallbackSlot('aa:bb:cc:00:00:0c');
    const b = NetworkMapRenderer._fallbackSlot('aa:bb:cc:00:00:0c');
    const other = NetworkMapRenderer._fallbackSlot('aa:bb:cc:00:00:0d');
    return { stable: a === b, inRange: a >= 0 && a < 32, differsForOtherMac: a !== other };
});

run('fallback_position_ignores_canvas_size_and_order', () => {
    const mac = 'aa:bb:cc:00:00:0e';
    const filler = 'aa:bb:cc:00:00:0f';

    const small = Object.create(NetworkMapRenderer.prototype);
    small.canvas = { width: 400, height: 300 };
    small.pixelRatio = 1;
    small._deviceMap = new Map();
    small.requestRender = () => {};
    const smallDevices = [{ ...at(mac, 0, 0) }, { ...at(filler, 0, 0) }];
    small.updateDevices(smallDevices);

    const large = Object.create(NetworkMapRenderer.prototype);
    large.canvas = { width: 2560, height: 1440 };
    large.pixelRatio = 2;
    large._deviceMap = new Map();
    large.requestRender = () => {};
    const largeDevices = [{ ...at(filler, 0, 0) }, { ...at(mac, 0, 0) }];
    large.updateDevices(largeDevices);

    const fromSmall = smallDevices.find((d) => d.mac_address === mac).position;
    const fromLarge = largeDevices.find((d) => d.mac_address === mac).position;
    return {
        sameX: fromSmall.x === fromLarge.x,
        sameY: fromSmall.y === fromLarge.y,
    };
});

function mapWithRenderer() {
    const map = Object.create(NetworkMap.prototype);
    const renderer = Object.create(NetworkMapRenderer.prototype);
    renderer.displayOptions = {
        showConnections: true,
        showLabels: true,
        showIps: true,
        showZones: true,
        iconScale: 1,
        lineThickness: 2,
    };
    renderer.viewport = { x: 0, y: 0, zoom: 1 };
    renderer.devices = [];
    renderer.requestRender = () => { renderer._renders = (renderer._renders || 0) + 1; };
    map.renderer = renderer;
    map.devices = [];
    map.filteredDevices = [];
    map.connections = [];
    map.filters = { zone: null, deviceType: null, search: '', includeOffline: true };
    map.autoRefreshIntervalId = null;
    map._isMockMode = () => false;
    map.applyFilters = () => { map._filtered = true; };
    map.updateRenderer = () => {};
    map.emit = () => {};
    return map;
}

run('display_options_reach_the_renderer', () => {
    const map = mapWithRenderer();
    map.setDisplayOptions({
        showConnections: false,
        showLabels: false,
        showIps: false,
        showZones: false,
        lineThickness: 5,
    });
    const o = map.renderer.displayOptions;
    return {
        showConnections: o.showConnections,
        showLabels: o.showLabels,
        showIps: o.showIps,
        showZones: o.showZones,
        lineThickness: o.lineThickness,
        rendered: map.renderer._renders || 0,
    };
});

run('partial_update_keeps_the_other_layers', () => {
    const map = mapWithRenderer();
    map.setDisplayOptions({ showLabels: false });
    const o = map.renderer.displayOptions;
    return { showLabels: o.showLabels, showIps: o.showIps, showConnections: o.showConnections };
});

run('show_offline_drives_the_device_filter', () => {
    const map = mapWithRenderer();
    map.setDisplayOptions({ showOffline: false });
    return { includeOffline: map.filters.includeOffline, reFiltered: Boolean(map._filtered) };
});

run('line_thickness_is_clamped', () => {
    const map = mapWithRenderer();
    map.setDisplayOptions({ lineThickness: 99 });
    const high = map.renderer.displayOptions.lineThickness;
    map.setDisplayOptions({ lineThickness: -4 });
    return { high, low: map.renderer.displayOptions.lineThickness };
});

run('icon_size_moves_card_and_hit_area_together', () => {
    const map = mapWithRenderer();
    map.renderer.devices = [at('aa:bb:cc:00:00:20', 0, 0)];
    const before = map.renderer._deviceCardSize();
    map.setDisplayOptions({ iconSize: 'large' });
    const after = map.renderer._deviceCardSize();
    return {
        widthBefore: before.width,
        widthAfter: after.width,
        hitAt50: Boolean(map.renderer.getDeviceAtPoint(50, 0)),
    };
});

run('auto_refresh_can_be_retimed_and_stopped', () => {
    const map = mapWithRenderer();
    const started = [];
    const cleared = [];
    const realSet = globalThis.setInterval;
    const realClear = globalThis.clearInterval;
    globalThis.setInterval = (fn, ms) => { started.push(ms); return { id: started.length }; };
    globalThis.clearInterval = (id) => { cleared.push(id); };
    try {
        map.setAutoRefresh(300000);
        const afterSet = map.autoRefreshIntervalId !== null;
        map.setAutoRefresh(0);
        const afterOff = map.autoRefreshIntervalId === null;
        map.setAutoRefresh(60000);
        map.stopAutoRefresh();
        return {
            periods: started,
            afterSet,
            afterOff,
            stopped: map.autoRefreshIntervalId === null,
            clears: cleared.length,
        };
    } finally {
        globalThis.setInterval = realSet;
        globalThis.clearInterval = realClear;
    }
});

console.log(JSON.stringify({ cases }));
