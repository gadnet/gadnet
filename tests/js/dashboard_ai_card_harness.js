'use strict';

const fs = require('fs');
const path = require('path');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');
const emit = (payload) => {
    console.log(JSON.stringify(payload));
    process.exit(0);
};

const elements = new Map();

function fakeElement(id) {
    const attrs = new Map();
    const classes = new Set();
    const el = {
        id,
        textContent: '',
        className: '',
        children: [],
        style: {},
        classList: {
            add: (c) => classes.add(c),
            remove: (c) => classes.delete(c),
            contains: (c) => classes.has(c),
            toggle: (c, force) => {
                const on = force === undefined ? !classes.has(c) : !!force;
                if (on) classes.add(c); else classes.delete(c);
                return on;
            },
        },
        setAttribute: (k, v) => { attrs.set(k, String(v)); },
        getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
        removeAttribute: (k) => { attrs.delete(k); },
        appendChild: (child) => {
            if (child && child.id === '#fragment') el.children.push(...child.children);
            else el.children.push(child);
            return child;
        },
        addEventListener() {},
        querySelector: () => null,
        querySelectorAll: () => [],
    };
    let text = '';
    Object.defineProperty(el, 'textContent', {
        get: () => text,
        set: (v) => { text = String(v); el.children = []; },
    });
    return el;
}

const card = fakeElement('ai-card');
globalThis.window = globalThis;
globalThis.document = {
    addEventListener() {},
    getElementById(id) {
        if (!elements.has(id)) elements.set(id, fakeElement(id));
        return elements.get(id);
    },
    querySelector(sel) { return sel === '[data-card-id="ai-access"]' ? card : null; },
    querySelectorAll() { return []; },
    createElement(tag) { return fakeElement(tag); },
    createTextNode(t) { return { textContent: t }; },
    createDocumentFragment() { return fakeElement('#fragment'); },
    readyState: 'loading',
};
globalThis.fetch = async () => ({ ok: false, status: 503, json: async () => ({}) });
globalThis.GadnetLogger = { log() {}, debug() {}, warn() {}, error() {} };
globalThis.DebugLogger = globalThis.GadnetLogger;
globalThis.Toast = { info() {}, error() {}, success() {}, warning() {} };
globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };

function loadEnglishDefaults() {
    const src = fs.readFileSync(path.resolve(root, 'router/api/static/js/i18n.js'), 'utf8');
    const out = {};
    const re = /'((?:[a-zA-Z0-9_]+\.)+[a-zA-Z0-9_]+)':\s*'((?:[^'\\]|\\.)*)'/g;
    let m;
    while ((m = re.exec(src)) !== null) {
        if (!(m[1] in out)) out[m[1]] = m[2].replace(/\\'/g, "'");
    }
    return out;
}

function loadPolish() {
    return JSON.parse(fs.readFileSync(
        path.resolve(root, 'router/api/static/data/i18n/pl/messages.json'), 'utf8'));
}

function installTranslator(table) {
    globalThis.t = (key, fallbackOrParams, maybeParams) => {
        let params = maybeParams;
        let fallback = null;
        if (typeof fallbackOrParams === 'string') fallback = fallbackOrParams;
        else if (fallbackOrParams && typeof fallbackOrParams === 'object') params = fallbackOrParams;
        let text = Object.prototype.hasOwnProperty.call(table, key)
            ? table[key]
            : (fallback !== null ? fallback : key);
        if (params) {
            Object.keys(params).forEach((name) => {
                text = String(text).split('{' + name + '}').join(String(params[name]));
            });
        }
        return text;
    };
}

try {
    require(path.resolve(root, 'router/api/static/js/security-utils.js'));
    require(path.resolve(root, 'router/api/static/js/admin-dashboard.js'));
} catch (err) {
    emit({ loadError: String((err && err.stack) || err) });
}
const AdminDashboard = globalThis.AdminDashboard;
if (typeof AdminDashboard !== 'function'
    || typeof AdminDashboard.prototype.renderAiSummary !== 'function') {
    emit({ loadError: 'AdminDashboard.prototype.renderAiSummary missing' });
}

function render(summary) {
    elements.clear();
    card.removeAttribute('data-status');
    const dash = Object.create(AdminDashboard.prototype);
    dash.admin = { dashboardData: { ai_summary: summary } };
    dash.renderAiSummary();
    const get = (id) => document.getElementById(id);
    const shown = [get('ai-default-mode'), get('ai-rule-count'), get('ai-queries'),
        get('ai-blocked')].map((e) => e.textContent);
    const top = get('ai-top-services').children.map((li) => (
        li.children.length ? li.children.map((c) => c.textContent) : [li.textContent]));
    return {
        mode: get('ai-default-mode').textContent,
        rules: get('ai-rule-count').textContent,
        queries: get('ai-queries').textContent,
        blocked: get('ai-blocked').textContent,
        top,
        bodyHidden: get('ai-body').classList.contains('hidden'),
        disabledHidden: get('ai-disabled').classList.contains('hidden'),
        status: card.getAttribute('data-status'),
        leaksKey: shown.concat(top.flat()).some((s) => /\bdashboard\.ai\./.test(s)),
    };
}

const active = () => ({
    enabled: true,
    queries_today: 1234,
    blocked_today: 56,
    services_used: 4,
    devices: 3,
    top_services: [
        { id: 'chatgpt', name: 'ChatGPT', queries: 900, blocked: 0 },
        { id: 'gemini', name: 'Gemini', queries: 300, blocked: 50 },
        { id: 'claude', name: 'Claude', queries: 34, blocked: 6 },
    ],
    active_rules: 2,
    default_mode: 'allow_selected',
});

const cases = {};
const run = (name, fn) => {
    try { cases[name] = fn(); } catch (err) { cases[name] = { error: String((err && err.stack) || err) }; }
};

installTranslator(loadEnglishDefaults());
run('en_active', () => render(active()));
run('en_one_rule_unrestricted', () => render(Object.assign(active(), { active_rules: 1, default_mode: null })));
run('en_no_use', () => render(Object.assign(active(), { queries_today: 0, blocked_today: 0, top_services: [] })));
run('en_counting_off', () => render({ enabled: false, top_services: [], active_rules: 0, default_mode: 'block_all' }));
run('en_unavailable', () => render({ enabled: false, unavailable: true }));

installTranslator(loadPolish());
run('pl_active', () => render(active()));
run('pl_no_use', () => render(Object.assign(active(), { top_services: [] })));

emit({ cases });
