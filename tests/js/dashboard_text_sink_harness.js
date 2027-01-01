'use strict';

const path = require('path');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');
const emit = (payload) => {
    console.log(JSON.stringify(payload));
    process.exit(0);
};

const elements = new Map();
const fakeElement = () => ({ textContent: '', classList: { add() {}, remove() {} } });

globalThis.window = globalThis;
globalThis.document = {
    addEventListener() {},
    getElementById(id) {
        if (!elements.has(id)) elements.set(id, fakeElement());
        return elements.get(id);
    },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    createElement() { return fakeElement(); },
    readyState: 'loading',
};
globalThis.fetch = async () => ({ ok: false, status: 503, json: async () => ({}) });
globalThis.GadnetLogger = { log() {}, debug() {}, warn() {}, error() {} };
globalThis.DebugLogger = globalThis.GadnetLogger;
globalThis.Toast = { info() {}, error() {}, success() {}, warning() {} };
globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };

try {
    require(path.resolve(root, 'router/api/static/js/security-utils.js'));
    require(path.resolve(root, 'router/api/static/js/admin-dashboard.js'));
} catch (err) {
    emit({ loadError: String((err && err.stack) || err) });
}

const AdminDashboard = globalThis.AdminDashboard;
if (typeof AdminDashboard !== 'function') {
    emit({ loadError: 'AdminDashboard was not exported' });
}
const updateElement = AdminDashboard.prototype.updateElement;
if (typeof updateElement !== 'function') {
    emit({ loadError: 'AdminDashboard.prototype.updateElement missing' });
}

const write = (value) => {
    const id = 'probe-' + Math.random().toString(36).slice(2);
    updateElement.call({}, id, value);
    return document.getElementById(id).textContent;
};

const cases = {};
const run = (name, fn) => {
    try {
        cases[name] = fn();
    } catch (err) {
        cases[name] = { error: String((err && err.message) || err) };
    }
};

run('polish_temp_fallback_is_not_entity_encoded', () => {
    const out = write('b/d');
    return { out, ok: out === 'b/d', hasEntity: out.includes('&#') };
});

run('english_temp_fallback_is_not_entity_encoded', () => {
    const out = write('n/a');
    return { out, ok: out === 'n/a' };
});

run('real_temperature_survives', () => {
    const out = write('48.2°C');
    return { out, ok: out === '48.2°C' };
});

run('cidr_is_not_entity_encoded', () => {
    const out = write('192.168.1.0/24');
    return { out, ok: out === '192.168.1.0/24' };
});

run('ampersand_is_not_double_written', () => {
    const out = write('Guests & IoT');
    return { out, ok: out === 'Guests & IoT' };
});

run('zero_is_rendered_not_blanked', () => {
    const out = write(0);
    return { out, ok: out === '0' };
});

run('nullish_still_renders_empty', () => {
    return {
        nullOut: write(null),
        undefinedOut: write(undefined),
        ok: write(null) === '' && write(undefined) === '',
    };
});

run('markup_is_inert_in_a_text_node', () => {
    const payload = '<img src=x onerror=alert(1)>';
    const out = write(payload);
    return { out, verbatim: out === payload };
});

emit({ cases });
