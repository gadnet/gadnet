'use strict';

const fs = require('fs');
const vm = require('vm');
const { webcrypto } = require('crypto');

const scriptPath = process.argv[2];
const testCase = process.argv[3] || 'outage-6s';

const OUTAGE_MS = {
    'outage-6s': 6000,
    'outage-30s': 30000,
    'outage-forever': Infinity,
    'forge-before-generate': 0,
    'forge-unreachable': 0
}[testCase];

const PIN = '735910';
const FIELD_VALUES = {
    'api-base-path': '/registration/certificate',
    'setup-id-field': 'Ramcu_j18E300IN0XEhKjw',
    'session-token-field': 'ExampleToken_0123456789_0123456789_01234567',
    'admin-username-field': 'admin',
    'cert-pin': PIN,
    'cert-pin-confirm': PIN
};

const calls = { order: [], generateAttempts: 0, attemptClock: [], errors: [], buttonTexts: [], statusTexts: [], threw: null };

let now = 0;
const timers = [];
let timerSeq = 0;
function virtualSetTimeout(fn, ms) {
    const id = ++timerSeq;
    timers.push({ id, at: now + (ms || 0), fn });
    return id;
}
function virtualClearTimeout(id) {
    const i = timers.findIndex((t) => t.id === id);
    if (i !== -1) timers.splice(i, 1);
}
let pumping = true;
async function pump() {
    while (pumping) {
        await new Promise((r) => setImmediate(r));
        if (!timers.length) continue;
        timers.sort((a, b) => a.at - b.at);
        const next = timers.shift();
        now = Math.max(now, next.at);
        next.fn();
    }
}

function makeElement(id) {
    const classes = new Set(String(id).startsWith('step-') ? ['setup-step', 'hidden'] : []);
    const el = {
        id,
        value: FIELD_VALUES[id] || '',
        dataset: {},
        style: {},
        disabled: false,
        checked: false,
        classList: {
            add(...n) { n.forEach((x) => classes.add(x)); },
            remove(...n) { n.forEach((x) => classes.delete(x)); },
            contains(n) { return classes.has(n); },
            toggle(n, force) {
                const on = force === undefined ? !classes.has(n) : !!force;
                if (on) classes.add(n); else classes.delete(n);
            }
        },
        addEventListener() {}, removeEventListener() {},
        querySelector() { return null; }, querySelectorAll() { return []; },
        setAttribute() {}, getAttribute() { return null; }, removeAttribute() {},
        focus() {}, blur() {}, scrollIntoView() {},
        appendChild() {}, insertBefore() {}, removeChild() {}, remove() {}, click() {},
        closest() { return null; },
        children: []
    };
    let text = '';
    Object.defineProperty(el, 'textContent', {
        configurable: true,
        get() { return text; },
        set(v) {
            text = String(v);
            if (id === 'cert-status-text' && text) calls.statusTexts.push(text);
        }
    });
    let html = '';
    Object.defineProperty(el, 'innerHTML', {
        get() { return html; },
        set(v) {
            html = String(v);
            if (id === 'pin-submit-btn') calls.buttonTexts.push(html.replace(/<[^>]+>/g, '').trim());
        }
    });
    Object.defineProperty(el, 'classes', { get() { return [...classes]; } });
    return el;
}
const elements = new Map();
function getElementById(id) {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
}

function fetchStub(url, options) {
    if (String(url).endsWith('/generate')) {
        calls.generateAttempts += 1;
        calls.order.push('generate');
        calls.attemptClock.push(now);
        if (now < OUTAGE_MS) {
            return Promise.reject(new TypeError('Failed to fetch'));
        }
        return Promise.resolve({
            ok: true,
            status: 200,
            json: () => Promise.resolve({
                success: true,
                certificate_pem: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----',
                ca_chain_pem: '',
                device_uuid: 'device-uuid',
                verification_token: 'verify-token',
                expires_at: '2027-01-01'
            })
        });
    }
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve({}) });
}

const sandbox = {
    console: { log() {}, warn() {}, error() {}, debug() {} },
    setTimeout: virtualSetTimeout,
    clearTimeout: virtualClearTimeout,
    setInterval: () => 0,
    clearInterval() {},
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    TextEncoder, TextDecoder, AbortController, Uint8Array, ArrayBuffer, Promise,
    fetch: fetchStub,
    URL, URLSearchParams,
    crypto: webcrypto
};
sandbox.document = {
    readyState: 'loading',
    getElementById,
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: (tag) => makeElement(`created:${tag}`),
    addEventListener() {}, removeEventListener() {},
    body: makeElement('body'), head: makeElement('head'), documentElement: makeElement('html'),
    cookie: ''
};
sandbox.navigator = { userAgent: 'node-harness' };
sandbox.extractError = (e) => ({ message: (e && e.message) || String(e) });
sandbox.location = {
    hostname: 'setup.gadnet', host: 'setup.gadnet:8443', origin: 'https://setup.gadnet:8443',
    href: 'https://setup.gadnet:8443/registration/certificate/setup', protocol: 'https:'
};
sandbox.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };
sandbox.addEventListener = function () {};
sandbox.removeEventListener = function () {};
sandbox.dispatchEvent = function () {};
sandbox.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
sandbox.GadnetP12Export = {
    ensureForge() {
        calls.order.push('ensureForge');
        return Promise.resolve(testCase !== 'forge-unreachable');
    },
    generatePassphrase: () => 'aaaa-bbbb-cccc-dddd-eeee-ffff'
};
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
sandbox.self = sandbox;

async function main() {
    const context = vm.createContext(sandbox);
    try {
        vm.runInContext(fs.readFileSync(scriptPath, 'utf8'), context, { filename: 'setup-certificate.js' });
    } catch (e) {
        process.stdout.write(JSON.stringify({ loadError: String(e && e.stack) }) + '\n');
        return;
    }
    const api = sandbox.window.GadnetCertificateSetup;
    if (!api || typeof api.cacheDomElements !== 'function' || typeof api.generateKeyPair !== 'function' ||
        typeof api.handlePinSubmit !== 'function') {
        process.stdout.write(JSON.stringify({ error: 'GadnetCertificateSetup seam missing' }) + '\n');
        return;
    }

    const errorEl = getElementById('error-message');
    const errorText = makeElement('error-message-text');
    Object.defineProperty(errorText, 'textContent', {
        get() { return this._t || ''; },
        set(v) { this._t = v; if (v) calls.errors.push(String(v)); }
    });
    errorEl.querySelector = (selector) => (selector === '.portal-message-text' ? errorText : null);

    const pumpDone = pump();
    try {
        api.cacheDomElements();
        await api.generateKeyPair();
        await api.handlePinSubmit({ preventDefault() {} });
    } catch (e) {
        calls.threw = String(e && e.stack);
    }
    pumping = false;
    await pumpDone;

    process.stdout.write(JSON.stringify({
        case: testCase,
        generateAttempts: calls.generateAttempts,
        order: calls.order,
        firstAttemptAt: calls.attemptClock[0],
        lastAttemptAt: calls.attemptClock[calls.attemptClock.length - 1],
        elapsedMs: now,
        errors: calls.errors,
        buttonTexts: calls.buttonTexts,
        statusTexts: calls.statusTexts,
        progressShown: !getElementById('cert-progress').classList.contains('hidden'),
        pinFormShown: !getElementById('cert-pin-form').classList.contains('hidden'),
        downloadStepShown: !getElementById('step-download').classList.contains('hidden'),
        threw: calls.threw
    }) + '\n');
}

main();
