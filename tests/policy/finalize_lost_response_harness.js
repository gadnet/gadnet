'use strict';

const fs = require('fs');
const vm = require('vm');
const { webcrypto } = require('crypto');

const scriptPath = process.argv[2];
const testCase = process.argv[3] || 'response-lost-restart-happens';

const OLD_PID = 19701;
const NEW_PID = 19710;

const calls = { statusTexts: [], restartStatusPolls: 0, finalizePosts: 0, threw: null, consoleErrors: [] };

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
function after(ms, fn) {
    return new Promise((resolve, reject) => {
        virtualSetTimeout(() => {
            try { resolve(fn()); } catch (e) { reject(e); }
        }, ms);
    });
}
class VirtualDate extends Date {
    static now() { return now; }
}

function makeElement(id) {
    const classes = new Set(id === 'finalize-manual-info' ? ['portal-info-box', 'hidden'] : []);
    const el = {
        id,
        value: '',
        dataset: {},
        style: {},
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
        appendChild() {}, remove() {}, closest() { return null; },
        children: []
    };
    let text = '';
    Object.defineProperty(el, 'textContent', {
        get() { return text; },
        set(v) {
            text = String(v);
            if (id === 'finalize-status-text' && text) calls.statusTexts.push(text);
        }
    });
    Object.defineProperty(el, 'innerHTML', { get() { return ''; }, set() {} });
    Object.defineProperty(el, 'classes', { get() { return [...classes]; } });
    return el;
}
const elements = new Map();
function getElementById(id) {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
}

function routerState() {
    switch (testCase) {
        case 'response-lost-restart-happens':
            if (now >= 8000 && now < 68000) return { down: true };
            return { pid: now >= 68000 ? NEW_PID : OLD_PID, restarting: false };
        case 'post-never-sent':
        case 'slow-ok':
        case 'duplicate-reports-restarting':
        default:
            return { pid: OLD_PID, restarting: false };
    }
}

function okJson(body) {
    return { ok: true, status: 200, json: () => Promise.resolve(body) };
}

function fetchStub(url) {
    const path = String(url);
    if (path.endsWith('/api/restart-status')) {
        calls.restartStatusPolls += 1;
        const state = routerState();
        if (state.down) return Promise.reject(new TypeError('Failed to fetch'));
        return Promise.resolve(okJson({
            startup_pid: state.pid,
            restart_in_progress: state.restarting,
            redirect_ready: true,
            handover_ready: !state.restarting
        }));
    }
    if (path.endsWith('/finalize-setup')) {
        calls.finalizePosts += 1;
        switch (testCase) {
            case 'response-lost-restart-happens':
                return after(8000, () => { throw new TypeError('Failed to fetch'); });
            case 'post-never-sent':
                return Promise.reject(new TypeError('Failed to fetch'));
            case 'slow-ok':
                return after(20000, () => okJson({ success: true, restart_initiated: true, current_pid: OLD_PID }));
            case 'duplicate-reports-restarting':
                return Promise.resolve(okJson({ success: true, restart_initiated: true, restart_process_pid: null }));
            default:
                return Promise.reject(new Error('unknown case'));
        }
    }
    return Promise.resolve(okJson({}));
}

const sandbox = {
    console: {
        log() {}, warn() {}, debug() {},
        error(...args) { calls.consoleErrors.push(args.map(String).join(' ')); }
    },
    setTimeout: virtualSetTimeout,
    clearTimeout: virtualClearTimeout,
    setInterval: () => 0,
    clearInterval() {},
    Date: VirtualDate,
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
    hostname: 'setup.gadnet.lan', host: 'setup.gadnet.lan:8443', origin: 'https://setup.gadnet.lan:8443',
    href: 'https://setup.gadnet.lan:8443/registration/certificate/setup', protocol: 'https:'
};
sandbox.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };
sandbox.addEventListener = function () {};
sandbox.removeEventListener = function () {};
sandbox.dispatchEvent = function () {};
sandbox.matchMedia = () => ({ matches: false, addEventListener() {}, removeEventListener() {} });
sandbox.APIClient = {
    get: async () => ({ ready: true }),
    post: async () => ({})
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
    if (!api || typeof api.startFinalizingSetup !== 'function') {
        process.stdout.write(JSON.stringify({ error: 'GadnetCertificateSetup.startFinalizingSetup seam missing' }) + '\n');
        return;
    }

    const pumpDone = pump();
    try {
        await api.startFinalizingSetup();
    } catch (e) {
        calls.threw = String(e && e.stack);
    }
    pumping = false;
    await pumpDone;

    process.stdout.write(JSON.stringify({
        case: testCase,
        elapsedMs: now,
        finalizePosts: calls.finalizePosts,
        restartStatusPolls: calls.restartStatusPolls,
        statusTexts: calls.statusTexts,
        manualBoxShown: !getElementById('finalize-manual-info').classList.contains('hidden'),
        redirectedTo: sandbox.location.href,
        consoleErrors: calls.consoleErrors,
        threw: calls.threw
    }) + '\n');
}

main();
