'use strict';

const path = require('path');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');
const emit = (payload) => {
    console.log(JSON.stringify(payload));
    process.exit(0);
};

const registry = new Map();

class FakeElement {
    constructor(tag) {
        this.tagName = String(tag).toUpperCase();
        this.children = [];
        this.parentNode = null;
        this.attributes = new Map();
        this.listeners = new Map();
        this.dataset = {};
        this.hidden = false;
        this._text = '';
        this._classes = new Set();
        this.classList = {
            add: (...c) => c.forEach(x => this._classes.add(x)),
            remove: (...c) => c.forEach(x => this._classes.delete(x)),
            contains: (c) => this._classes.has(c),
            toggle: (c, on) => {
                const want = on === undefined ? !this._classes.has(c) : !!on;
                if (want) this._classes.add(c); else this._classes.delete(c);
                return want;
            }
        };
    }
    set className(v) { this._classes = new Set(String(v).split(/\s+/).filter(Boolean)); }
    get className() { return [...this._classes].join(' '); }
    set id(v) { this.attributes.set('id', v); registry.set(v, this); }
    get id() { return this.attributes.get('id'); }
    set textContent(v) { this.children = []; this._text = String(v); }
    get textContent() {
        return this._text + this.children.map(c => c.textContent).join('');
    }
    setAttribute(k, v) { if (k === 'id') this.id = v; else this.attributes.set(k, String(v)); }
    getAttribute(k) { return this.attributes.has(k) ? this.attributes.get(k) : null; }
    removeAttribute(k) { this.attributes.delete(k); }
    appendChild(child) {
        if (child.isFragment) { child.children.forEach(c => this.appendChild(c)); child.children = []; return child; }
        child.parentNode = this; this.children.push(child); return child;
    }
    append(...nodes) { nodes.forEach(n => this.appendChild(n)); }
    replaceChildren(...nodes) { this.children = []; this._text = ''; this.append(...nodes); }
    addEventListener(type, fn) {
        if (!this.listeners.has(type)) this.listeners.set(type, []);
        this.listeners.get(type).push(fn);
    }
    dispatch(type, event = {}) {
        for (const fn of this.listeners.get(type) || []) fn({ preventDefault() {}, ...event });
    }
    contains(node) {
        for (let n = node; n; n = n.parentNode) if (n === this) return true;
        return false;
    }
    querySelectorAll(selector) {
        const cls = selector.replace(/^\./, '');
        const out = [];
        const walk = (n) => n.children.forEach(c => { if (c._classes.has(cls)) out.push(c); walk(c); });
        walk(this);
        return out;
    }
    focus() { globalThis.document.activeElement = this; }
}

globalThis.window = globalThis;
globalThis.document = {
    activeElement: null,
    createElement: (tag) => new FakeElement(tag),
    createDocumentFragment: () => Object.assign(new FakeElement('#fragment'), { isFragment: true }),
    getElementById: (id) => registry.get(id) || null,
    addEventListener() {}
};

const calls = [];
globalThis.t = (key, params) => (params ? `${key}|${JSON.stringify(params)}` : key);
globalThis.ConfigOptions = { zoneLabelSync: (z) => `Zone:${z}` };

const REPORT = {
    mac_address: 'AA:00:00:00:00:01',
    name: 'Laptop',
    ip_address: '10.0.0.20',
    recorded_zone: 'trusted',
    enforced_zone: 'trusted',
    stage: 'enforced',
    internet: { allowed: true, reasons: [] },
    outbound: [
        { mac_address: 'AA:00:00:00:00:03', name: 'Bulb', zone: 'iot', access: 'full',
          allowed_ports: [], blocked_ports: [],
          reasons: [{ code: 'zone_matrix_allows', from_zone: 'trusted', to_zone: 'iot', ports: [] }] },
        { mac_address: 'AA:00:00:00:00:09', name: 'Printer', zone: 'iot', access: 'limited',
          allowed_ports: ['tcp/631'], blocked_ports: [],
          reasons: [{ code: 'printer_pinhole', ports: ['tcp/631'] }] }
    ],
    inbound: [
        { mac_address: 'AA:00:00:00:00:02', name: 'Phone', zone: 'trusted', access: 'full',
          allowed_ports: [], blocked_ports: [],
          reasons: [{ code: 'same_zone', from_zone: 'trusted', to_zone: 'trusted', ports: [] }] }
    ],
    peers_considered: 5,
    notes: ['derived_from_policy_model', 'unscoped_rules_present']
};

globalThis.GadnetAuth = function GadnetAuth() {};
globalThis.GadnetAuth.apiCall = async (endpoint) => {
    calls.push(endpoint);
    return JSON.parse(JSON.stringify(REPORT));
};
globalThis.HTMLSecurity = { escapeHtml: (s) => String(s) };
globalThis.DebugLogger = { log() {}, warn() {}, error() {} };
globalThis.CanvasRenderingContext2D = function CanvasRenderingContext2D() {};
globalThis.CanvasRenderingContext2D.prototype = { roundRect() {} };

try {
    require(path.resolve(root, 'router/api/static/js/network-map.js'));
    require(path.resolve(root, 'router/api/static/js/network-map-reachability.js'));
} catch (err) {
    emit({ loadError: String((err && err.message) || err) });
}
if (typeof globalThis.NetworkMapReachability !== 'function') {
    emit({ loadError: 'NetworkMapReachability was not exported' });
}

function fakeMap() {
    const overlays = [];
    return {
        overlays,
        cleared: 0,
        devices: ['aa:00:00:00:00:01', 'aa:00:00:00:00:02', 'aa:00:00:00:00:03',
                  'aa:00:00:00:00:09'].map((mac, i) => ({ mac_address: mac, name: `D${i}` })),
        renderer: {
            reach: null,
            setReachability(o) { this.reach = o; overlays.push(o); },
            clearReachability() { this.reach = null; },
            requestRender() {}
        },
        clearSelection() { this.cleared += 1; }
    };
}

(async () => {
    const cases = {};
    const map = fakeMap();
    const panel = new FakeElement('aside');
    panel.id = 'reach-panel';
    panel.classList.add('hidden');
    const announced = [];
    const reach = new globalThis.NetworkMapReachability({
        networkMap: map, panel, announce: (m) => announced.push(m)
    });

    await reach.show({ mac_address: 'aa:00:00:00:00:01', name: 'Laptop' });
    const overlay = map.renderer.reach;
    const items = panel.querySelectorAll('.reach-item-button');
    cases.show = {
        endpoint: calls[0],
        hidden: panel.classList.contains('hidden'),
        subject: overlay && overlay.subject,
        peers: overlay ? [...overlay.peers.keys()] : [],
        peerAccess: overlay ? [...overlay.peers.values()].map(v => v.access) : [],
        firstLine: overlay ? [...overlay.peers.values()][1].lines[0] : null,
        items: items.map(b => b.textContent),
        notes: panel.querySelectorAll('.reach-panel-notes')[0].children.length,
        announced: announced.length
    };

    items[1].dispatch('click');
    const region = globalThis.document.getElementById(items[1].getAttribute('aria-controls'));
    cases.expand = {
        focus: map.renderer.reach.focus,
        expanded: items[1].getAttribute('aria-expanded'),
        reasonsHidden: region ? region.hidden : null,
        reasonText: region ? region.textContent : null
    };

    const tabs = panel.querySelectorAll('.reach-panel-tabs')[0];
    tabs.dispatch('keydown', { key: 'ArrowRight' });
    cases.inbound = {
        direction: map.renderer.reach.direction,
        peers: [...map.renderer.reach.peers.keys()],
        focusReset: map.renderer.reach.focus,
        selectedTab: panel.querySelectorAll('.reach-panel-tab')
            .map(tb => tb.getAttribute('aria-selected'))
    };

    await reach.refresh();
    cases.refresh = { calls: calls.length, announced: announced.length };

    panel.querySelectorAll('.reach-panel-close')[0].dispatch('click');
    cases.close = {
        hidden: panel.classList.contains('hidden'),
        overlay: map.renderer.reach,
        selectionCleared: map.cleared
    };

    const { NetworkMapRenderer } = globalThis;
    const r = Object.create(NetworkMapRenderer.prototype);
    const alphaByDevice = [];
    const lines = [];
    let alpha = 1;
    const stack = [];
    r.ctx = new Proxy({}, {
        get: (_t, prop) => {
            if (prop === 'save') return () => stack.push(alpha);
            if (prop === 'restore') return () => { alpha = stack.pop() ?? 1; };
            if (prop === 'moveTo') return (x, y) => lines.push({ from: [x, y] });
            if (prop === 'lineTo') return (x, y) => { lines[lines.length - 1].to = [x, y]; };
            if (prop === 'globalAlpha') return alpha;
            return () => {};
        },
        set: (_t, prop, value) => { if (prop === 'globalAlpha') alpha = value; return true; }
    });
    const devs = [
        { mac_address: 's', position: { x: 0, y: 0 } },
        { mac_address: 'p', position: { x: 100, y: 0 } },
        { mac_address: 'x', position: { x: 0, y: 100 } }
    ];
    r.devices = devs;
    r._deviceMap = new Map(devs.map(d => [d.mac_address, d]));
    r.visibleDevices = new Set(['s', 'p', 'x']);
    r.viewport = { x: 0, y: 0, zoom: 1 };
    r.displayOptions = { lineThickness: 2 };
    r.renderDevice = (d) => alphaByDevice.push([d.mac_address, alpha]);
    r.renderDirectionArrow = () => {};
    r.requestRender = () => {};
    r.setReachability({
        subject: 's', direction: 'inbound',
        peers: new Map([['p', { access: 'full', lines: ['x'] }]]),
        focus: null, listHover: null
    });
    r.renderDevices();
    r.renderReachPaths();
    cases.renderer = { alphaByDevice, lines };

    const assert = require('assert/strict');
    const blocked = reach._renderItem({
        mac_address: 'AA:00:00:00:00:09', name: '<script>printer</script>',
        zone: 'iot', access: 'none', reasons: [
            { code: 'zone_matrix_denies' }, { code: 'connection_rule_blocks' }
        ]
    });
    assert.equal(blocked.querySelectorAll('.reach-item-reasons')[0].children.length, 3);
    assert.ok(blocked.textContent.includes('networkMap.reach.action.rule'));
    assert.ok(blocked.textContent.includes('<script>printer</script>'));
    const allowed = reach._renderItem({
        mac_address: 'AA:00:00:00:00:09', name: 'Printer', zone: 'iot',
        access: 'full', reasons: [{ code: 'same_zone' }]
    });
    assert.ok(!allowed.textContent.includes('networkMap.reach.action.'));
    reach.report = {
        stage: 'enforced', notes: ['zone_pending', 'zones_unavailable'],
        internet: { allowed: false, reasons: [{ code: 'internet_policy_blocked' }] },
        outbound: [], inbound: []
    };
    reach._render();
    for (const action of ['renew', 'incomplete', 'internet']) {
        assert.ok(reach._notes.textContent.includes(`networkMap.reach.action.${action}`));
    }
    for (const [status, suffix] of [
        ['matches', 'Matches'], ['mismatch', 'Mismatch'],
        ['unknown', 'Unknown'], ['unsupported', 'Unsupported']
    ]) {
        reach.report.notes = [`firewall_structure_${status}`];
        reach._render();
        assert.ok(reach._notes.textContent.includes(`networkMap.reach.note.firewallStructure${suffix}`));
    }
    for (const [status, suffix] of [['present', 'Present'], ['mismatch', 'Mismatch'], ['unknown', 'Unknown']]) {
        reach.report.notes = [`firewall_records_${status}`];
        reach._render();
        assert.ok(reach._notes.textContent.includes(`networkMap.reach.note.firewallRecords${suffix}`));
    }
    for (const [status, suffix] of [['matches', 'Matches'], ['mismatch', 'Mismatch'], ['unknown', 'Unknown']]) {
        reach.report.notes = [`firewall_conditions_${status}`];
        reach._render();
        assert.ok(reach._notes.textContent.includes(`networkMap.reach.note.firewallConditions${suffix}`));
    }
    for (const [status, suffix] of [['matches', 'Matches'], ['mismatch', 'Mismatch'], ['unknown', 'Unknown']]) {
        reach.report.notes = [`firewall_owner_order_${status}`];
        reach._render();
        assert.ok(reach._notes.textContent.includes(`networkMap.reach.note.firewallOwnerOrder${suffix}`));
    }
    for (const [code, label] of [
        ['dhcp_host_entry_present', 'dhcpHostEntryPresent'], ['dhcp_host_entry_missing', 'dhcpHostEntryMissing'],
        ['dhcp_host_entry_unknown', 'dhcpHostEntryUnknown'], ['dhcp_lease_matches_zone', 'dhcpLeaseMatchesZone'],
        ['dhcp_lease_outside_zone', 'dhcpLeaseOutsideZone'], ['dhcp_lease_absent', 'dhcpLeaseAbsent'],
        ['dhcp_lease_unknown', 'dhcpLeaseUnknown'], ['dhcp_lease_after_configuration', 'dhcpLeaseAfterConfiguration'],
        ['dhcp_lease_before_configuration', 'dhcpLeaseBeforeConfiguration'], ['local_dns_responds', 'localDnsResponds'],
        ['local_dns_unavailable', 'localDnsUnavailable'], ['local_dns_unknown', 'localDnsUnknown']
    ]) {
        reach.report.notes = [code];
        reach._render();
        assert.ok(reach._notes.textContent.includes(`networkMap.reach.note.${label}`));
    }
    cases.diagnosticActions = { passed: true };
    emit({ cases });
})().catch((err) => emit({ loadError: String((err && err.stack) || err) }));
