'use strict';
const fs = require('fs');
const path = require('path');

const SRC = fs.readFileSync(
    path.resolve(__dirname, '..', '..', 'router/api', 'static', 'js', 'admin-router.js'),
    'utf8'
);
const ORIGIN = 'http://admin.gadnet';
const LIVE_NONCE = 'LiveNonce_123';
const RESP_NONCE = 'RespNonce_456';

let pass = 0;
let fail = 0;
function ok(cond, msg) {
    if (cond) { pass++; } else { fail++; console.error('FAIL:', msg); }
}
const flush = () => new Promise((r) => setImmediate(r));

function FakeEl(tag) {
    const attrs = {};
    return {
        tagName: (tag || 'div').toUpperCase(),
        nodeType: 1,
        innerHTML: '',
        textContent: '',
        nonce: '',
        src: '',
        type: '',
        async: false,
        defer: false,
        parentNode: null,
        offsetWidth: 0,
        style: {},
        childNodes: [],
        classList: { add() {}, remove() {}, contains() { return false; } },
        setAttribute(k, v) { attrs[k] = String(v); },
        getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
        removeAttribute(k) { delete attrs[k]; },
        hasAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k); },
        appendChild(c) { this.childNodes.push(c); if (c) { c.parentNode = this; } return c; },
        removeChild(c) { this.childNodes = this.childNodes.filter((n) => n !== c); return c; },
        replaceChild(n, o) {
            this.childNodes = this.childNodes.map((c) => (c === o ? n : c));
            n.parentNode = this;
            return o;
        },
        insertBefore(c) { this.childNodes.push(c); return c; },
        querySelector() { return null; },
        querySelectorAll() { return []; },
        closest() { return null; },
        addEventListener() {},
        removeEventListener() {},
    };
}

function makeHub(extra) {
    const listeners = {};
    return Object.assign({
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        removeEventListener() {},
        dispatchEvent(ev) { (listeners[ev.type] || []).slice().forEach((fn) => fn(ev)); return true; },
        _dispatch(type, ev) { (listeners[type] || []).slice().forEach((fn) => fn(ev)); },
    }, extra || {});
}

const mainContent = FakeEl('main');
let mainScripts = [];
function script(opts) {
    const el = FakeEl('script');
    if (opts.src) { el.src = ORIGIN + opts.src; el.setAttribute('src', opts.src); }
    if (opts.nonce) { el.nonce = opts.nonce; el.setAttribute('nonce', opts.nonce); }
    el.textContent = opts.text || '';
    el.label = opts.label;
    mainContent.appendChild(el);
    return el;
}
mainContent.querySelectorAll = function (sel) { return sel === 'script' ? mainScripts : []; };

const liveNonceScript = FakeEl('script');
liveNonceScript.nonce = LIVE_NONCE;

const doc = makeHub({
    readyState: 'complete',
    cookie: '',
    title: '',
    getElementById(id) { return id === 'main-content' ? mainContent : FakeEl('div'); },
    querySelector(sel) { return sel === 'script[nonce]' ? liveNonceScript : null; },
    querySelectorAll() { return []; },
    createElement(tag) { return FakeEl(tag); },
    body: FakeEl('body'),
    head: FakeEl('head'),
});
const win = makeHub({
    location: { origin: ORIGIN, href: ORIGIN + '/admin/', pathname: '/admin/' },
    history: { pushState() {}, replaceState() {} },
    requestIdleCallback() { return 0; },
    requestAnimationFrame() { return 0; },
    scrollTo() {},
    __disposeActivePages() {},
    DEBUG_MODE: false,
});
global.window = win;
global.document = doc;
global.history = win.history;
global.URL = URL;

let cspHeader = null;
global.fetch = function (url) {
    return Promise.resolve({
        ok: true,
        status: 200,
        url: url,
        headers: {
            get(h) {
                const k = h.toLowerCase();
                if (k === 'content-type') { return 'text/html'; }
                if (k === 'content-security-policy') { return cspHeader; }
                return null;
            },
        },
        text() { return Promise.resolve('<html></html>'); },
    });
};
global.DOMParser = function () {};
global.DOMParser.prototype.parseFromString = function () {
    return {
        getElementById() { return FakeEl('div'); },
        querySelector() { return null; },
        querySelectorAll() { return []; },
    };
};

new Function(SRC)();

function clickAnchor(pathname) {
    const anchor = {
        href: ORIGIN + pathname,
        origin: ORIGIN,
        target: '',
        tagName: 'A',
        getAttribute() { return null; },
        hasAttribute() { return false; },
        closest(sel) { return sel === 'a' ? this : null; },
    };
    doc._dispatch('click', {
        type: 'click', target: anchor, button: 0, defaultPrevented: false, preventDefault() {},
    });
}

function executed(el) {
    return mainContent.childNodes.indexOf(el) === -1;
}
function freshFor(label) {
    return mainContent.childNodes.find((c) => c.label === undefined && c.textContent === label);
}

(async function run() {
    cspHeader = "default-src 'self'; script-src 'self' 'nonce-" + RESP_NONCE + "'";
    mainContent.childNodes = [];
    const good = script({ nonce: RESP_NONCE, text: 'good', label: 'good' });
    const bare = script({ text: 'bare', label: 'bare' });
    const foreign = script({ nonce: 'Attacker_999', text: 'foreign', label: 'foreign' });
    const staticJs = script({ src: '/static/js/devices.js?v=1', label: 'static' });
    const otherJs = script({ src: '/admin/api/x.js', label: 'other' });
    mainScripts = [good, bare, foreign, staticJs, otherJs];
    clickAnchor('/admin/devices');
    await flush(); await flush(); await flush();

    ok(executed(good), 'inline script with the response nonce is re-executed');
    const goodFresh = freshFor('good');
    ok(goodFresh && goodFresh.getAttribute('nonce') === LIVE_NONCE,
        're-executed inline script carries the LIVE nonce');
    ok(!executed(bare), 'inline script without a nonce stays inert');
    ok(!executed(foreign), 'inline script with a foreign nonce stays inert');
    ok(executed(staticJs), 'same-origin /static/ script is executed');
    ok(!executed(otherJs), 'non-/static/ external script without a nonce is not executed');

    cspHeader = null;
    mainContent.childNodes = [];
    const noHeader = script({ nonce: RESP_NONCE, text: 'nohdr', label: 'nohdr' });
    mainScripts = [noHeader];
    clickAnchor('/admin/zones');
    await flush(); await flush(); await flush();
    ok(!executed(noHeader), 'without a CSP header no inline script is re-executed');

    console.log(`${pass} passed, ${fail} failed`);
    process.exit(fail === 0 ? 0 : 1);
})();
