'use strict';
const fs = require('fs');
const path = require('path');

const SRC_PATH = process.argv[2]
    || path.resolve(__dirname, '..', '..', 'router/api', 'static', 'js', 'traffic-destinations.js');
const SRC = fs.readFileSync(SRC_PATH, 'utf8');

const STALE_TOKEN = 'STALE-token-frozen-at-page-render-000000';
const COOKIE_TOKEN = 'LIVE-cookie-token-after-rotation-111111';
const FRESH_TOKEN = 'FRESH-token-from-forced-refresh-222222';

let pass = 0;
let fail = 0;
function ok(cond, msg) {
    if (cond) { pass++; } else { fail++; console.error('FAIL:', msg); }
}
const flush = () => new Promise((r) => setImmediate(r));

function FakeEl(id) {
    const attrs = {};
    const listeners = {};
    const el = {
        id: id,
        value: '',
        textContent: '',
        firstElementChild: null,
        classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
        setAttribute(name, v) { attrs[name] = v; },
        getAttribute(name) { return name in attrs ? attrs[name] : null; },
        removeAttribute(name) { delete attrs[name]; },
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        removeEventListener() {},
        appendChild() {},
        closest() { return null; },
        getContext() { return null; },
        _fire(type) { (listeners[type] || []).slice().forEach((fn) => fn({ type })); },
        _hasListener(type) { return (listeners[type] || []).length > 0; },
    };
    return new Proxy(el, {
        get(target, prop) {
            if (prop in target) { return target[prop]; }
            return function () { return undefined; };
        },
    });
}

let els;
let fetchCalls;
let responses;
let refreshCalls;
let toasts;
let win;

function setup(opts) {
    const options = opts || {};
    els = {};
    fetchCalls = [];
    refreshCalls = 0;
    toasts = [];
    responses = options.responses.slice();

    function getEl(id) {
        if (id === 'td-forensic-section') { return null; }
        if (!els[id]) { els[id] = FakeEl(id); }
        return els[id];
    }

    const doc = {
        cookie: options.cookie || '',
        activeElement: null,
        getElementById: getEl,
        querySelectorAll() { return []; },
        querySelector() { return null; },
        addEventListener() {},
        createElement(tag) { return FakeEl(tag); },
        createTextNode() { return {}; },
    };

    getEl('csrf-token').value = options.hidden === undefined ? STALE_TOKEN : options.hidden;
    getEl('td-chart');
    getEl('td-mode').setAttribute('data-current', 'per-device');

    win = {
        document: doc,
        Toast: {
            success(m) { toasts.push(['success', m]); },
            error(m) { toasts.push(['error', m]); },
        },
        SharedAuthService: {
            getInstance() {
                return {
                    getCSRFToken(force) {
                        refreshCalls += 1;
                        ok(force === true, 'the token refresh is forced, not cache-served');
                        return Promise.resolve(FRESH_TOKEN);
                    },
                };
            },
        },
        APIClient: { get() { return Promise.resolve(null); } },
        InstantCache: { hydrate() {}, store() {} },
        DOMBuilder: { createElement() { return FakeEl('td'); }, replaceContent() {} },
        HTMLSecurity: { escapeHtml(s) { return s; } },
        addEventListener() {},
        removeEventListener() {},
        setTimeout,
        clearTimeout,
        fetch(url, init) {
            fetchCalls.push({ url: url, headers: (init && init.headers) || {}, init: init });
            const next = responses.shift();
            return Promise.resolve(next);
        },
    };

    let bootstrap = null;
    const registerPageBootstrap = (key, fn) => { bootstrap = fn; };

    new Function(
        'window', 'document', 'console', 'fetch', 'registerPageBootstrap',
        'APIClient', 'InstantCache', 'DOMBuilder', 'HTMLSecurity', 'setTimeout',
        'clearTimeout',
        SRC
    )(
        win, doc, console, win.fetch, registerPageBootstrap,
        win.APIClient, win.InstantCache, win.DOMBuilder, win.HTMLSecurity,
        setTimeout, clearTimeout
    );

    ok(typeof bootstrap === 'function', 'page registers an SPA bootstrap');
    bootstrap();
    return getEl;
}

async function main() {
    const getEl = setup({ responses: [] });
    await flush();
    ok(getEl('td-mode').textContent === 'per-device', 'effective mode is displayed');
    ok(!getEl('td-mode')._hasListener('change'), 'collection status has no change handler');
    getEl('td-mode').value = 'off';
    getEl('td-mode')._fire('change');
    await flush();
    ok(fetchCalls.length === 0, 'traffic report never writes collection configuration');
    ok(refreshCalls === 0, 'read-only status needs no credential refresh');
    const template = fs.readFileSync(path.resolve(__dirname, '../../router/api/templates/traffic_destinations.html'), 'utf8');
    ok(template.includes('<output id="td-mode"'), 'mode is semantic read-only output');
    ok(template.includes('/admin/settings#settings-section-privacy'), 'editor link opens the canonical privacy section');
    ok(!template.includes('<select id="td-mode"'), 'no duplicate collection editor');
    console.log(`${pass} passed, ${fail} failed`);
    process.exitCode = fail ? 1 : 0;
}
main().catch((e) => { console.error(e); process.exitCode = 1; });
