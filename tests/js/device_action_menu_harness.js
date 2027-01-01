'use strict';

const path = require('path');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');
const emit = (payload) => {
    console.log(JSON.stringify(payload));
    process.exit(0);
};

globalThis.window = globalThis;
globalThis.document = {
    addEventListener() {},
    getElementById() { return null; },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    readyState: 'loading',
};
globalThis.fetch = async () => ({ ok: false, status: 503, json: async () => ({}) });
globalThis.HTMLSecurity = {
    escapeHtml: (s) => String(s === null || s === undefined ? '' : s)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;'),
};
globalThis.DebugLogger = { log() {}, debug() {}, warn() {}, error() {} };
globalThis.Toast = { info() {}, error() {}, success() {}, warning() {} };
globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };
globalThis.IntersectionObserver = function () {
    return { observe() {}, unobserve() {}, disconnect() {} };
};

try {
    require(path.resolve(root, 'router/api/static/js/devices.js'));
} catch (err) {
    emit({ loadError: String((err && err.stack) || err) });
}

const api = globalThis.GadnetDevices;
if (!api || typeof api._deviceActionMenuHTML !== 'function') {
    emit({ loadError: 'GadnetDevices._deviceActionMenuHTML was not exported' });
}

const ALL_ACTIONS = [
    'details', 'manage-tags', 'change-zone', 'assign-admin',
    'isolate', 'block', 'revoke', 'scan-device',
];

const actionsIn = (html) => {
    const found = [];
    const re = /data-action="([^"]+)"/g;
    let m;
    while ((m = re.exec(html)) !== null) {
        if (!found.includes(m[1])) found.push(m[1]);
    }
    return found.sort();
};

const registered = {
    mac_address: 'AA:BB:CC:DD:EE:FF',
    name: 'Pixel 7',
    ip_address: '192.168.1.42',
    status: 'registered',
    zone: 'trusted',
    tags: ['phone'],
};
const unregistered = {
    mac_address: '11:22:33:44:55:66',
    name: 'Unknown-1122',
    ip_address: '192.168.1.99',
    status: 'discovered',
    zone: 'isolation',
    tags: [],
};

const cases = {};
const run = (name, fn) => {
    try {
        cases[name] = fn();
    } catch (err) {
        cases[name] = { error: String((err && err.message) || err) };
    }
};

run('card_offers_every_row_action', () => {
    const card = api._deviceCardHTML(registered);
    const row = api.renderDeviceRows([registered]);
    const cardActions = actionsIn(card);
    const rowActions = actionsIn(row);
    return {
        cardActions,
        rowActions,
        missingFromCard: rowActions.filter((a) => !cardActions.includes(a)),
        parity: JSON.stringify(cardActions) === JSON.stringify(rowActions),
    };
});

run('registered_card_has_all_actions', () => {
    const found = actionsIn(api._deviceCardHTML(registered));
    return {
        found,
        missing: ALL_ACTIONS.filter((a) => !found.includes(a)),
    };
});

run('block_and_isolate_are_one_tap_on_card', () => {
    const card = api._deviceCardHTML(registered);
    const idx = card.indexOf('session-card-actions');
    const actionsRow = idx === -1 ? '' : card.slice(idx);
    return {
        hasActionsRow: idx !== -1,
        blockButton: /class="btn btn-sm btn-danger"[^>]*data-action="block"/.test(actionsRow),
        isolateButton: /class="btn btn-sm btn-warning"[^>]*data-action="isolate"/.test(actionsRow),
    };
});

run('unregistered_card_gates_correctly', () => {
    const found = actionsIn(api._deviceCardHTML(unregistered));
    return {
        found,
        hasRegister: found.includes('register'),
        hasRevoke: found.includes('revoke'),
        hasIsolate: found.includes('isolate'),
        hasBlock: found.includes('block'),
    };
});

run('isolated_device_hides_isolate', () => {
    const isolated = Object.assign({}, registered, { zone: 'isolation' });
    const found = actionsIn(api._deviceCardHTML(isolated));
    return { found, hasIsolate: found.includes('isolate') };
});

run('admin_zone_hides_assign_admin', () => {
    const admin = Object.assign({}, registered, { zone: 'admin' });
    const found = actionsIn(api._deviceCardHTML(admin));
    return { found, hasAssignAdmin: found.includes('assign-admin') };
});

run('menu_is_the_kebab_next_sibling', () => {
    const menu = api._deviceActionMenuHTML({
        displayName: 'Pixel 7',
        escapedMac: 'AA%3ABB',
        escapedHostname: 'Pixel 7',
        escapedTagsJson: '[]',
        isRegistered: true,
        isIsolated: false,
        isAdminZone: false,
    });
    const collapsed = menu.replace(/\s+/g, ' ');
    return {
        adjacent: /<\/button> <div class="dropdown-menu hidden" role="menu">/.test(collapsed),
    };
});

run('aria_label_interpolates_without_i18n', () => {
    const menu = api._deviceActionMenuHTML({
        displayName: 'Pixel 7',
        escapedMac: 'AA%3ABB',
        escapedHostname: 'Pixel 7',
        escapedTagsJson: '[]',
        isRegistered: true,
        isIsolated: false,
        isAdminZone: false,
    });
    const label = /aria-label="([^"]*)"/.exec(menu);
    return {
        label: label && label[1],
        namesTheDevice: !!label && label[1].includes('Pixel 7'),
        noRawPlaceholder: !!label && !label[1].includes('{name}'),
    };
});

run('device_name_is_escaped_on_the_card_path', () => {
    const nasty = Object.assign({}, registered, { name: '"><img src=x onerror=1>' });
    const card = api._deviceCardHTML(nasty);
    return {
        noRawQuoteBreakout: !card.includes('"><img'),
        carriesEscaped: card.includes('&quot;&gt;&lt;img'),
    };
});

run('fallback_zone_uses_shared_trusted_palette', () => {
    const row = api.renderDeviceRows([registered]);
    const card = api._deviceCardHTML(registered);
    return {
        rowUsesTrustedToken: row.includes('--color-zone-trusted'),
        cardUsesTrustedToken: card.includes('--color-zone-trusted'),
        carriesZoneId: row.includes('data-zone="trusted"'),
    };
});

emit({ cases });
