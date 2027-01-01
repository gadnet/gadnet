'use strict';
const fs = require('fs');
const path = require('path');

const SRC_PATH = process.argv[2]
    || path.resolve(__dirname, '..', '..', 'router/api', 'static', 'js', 'admin-router.js');
const SRC = fs.readFileSync(SRC_PATH, 'utf8');

const ORIGIN = 'http://admin.gadnet';

let pass = 0;
let fail = 0;
function ok(cond, msg) {
    if (cond) { pass++; } else { fail++; console.error('FAIL:', msg); }
}
const flush = () => new Promise((r) => setImmediate(r));

function FakeEl(tag) {
    const attrs = {};
    const el = {
        tagName: (tag || 'div').toUpperCase(),
        nodeType: 1,
        innerHTML: '',
        textContent: '',
        className: '',
        value: '',
        content: '',
        nonce: '',
        get href() { return attrs.href || ''; },
        set href(value) { attrs.href = value; },
        get nextElementSibling() {
            return this.parentNode?.childNodes[this.parentNode.childNodes.indexOf(this) + 1] || null;
        },
        parentNode: null,
        offsetWidth: 0,
        style: {},
        dataset: {},
        childNodes: [],
        children: [],
        classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
        setAttribute(k, v) { attrs[k] = String(v); },
        getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
        removeAttribute(k) { delete attrs[k]; },
        hasAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k); },
        appendChild(c) { this.childNodes.push(c); if (c) { c.parentNode = this; } return c; },
        removeChild(c) { this.childNodes = this.childNodes.filter((n) => n !== c); return c; },
        insertBefore(c, anchor) {
            c.remove();
            this.childNodes.splice(anchor ? this.childNodes.indexOf(anchor) : this.childNodes.length, 0, c);
            c.parentNode = this;
            return c;
        },
        append() {},
        remove() { this.parentNode?.removeChild(this); this.parentNode = null; },
        cloneNode() { return FakeEl(this.tagName); },
        querySelector() { return null; },
        querySelectorAll() { return []; },
        closest() { return null; },
        matches(selector) {
            return selector === 'link[rel="stylesheet"][href]' &&
                this.tagName === 'LINK' && this.rel === 'stylesheet' && !!this.href;
        },
        addEventListener() {},
        removeEventListener() {},
        dispatchEvent() { return true; },
        focus() {},
        contains() { return false; },
    };
    return el;
}

function makeHub(extra) {
    const listeners = {};
    return Object.assign({
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        removeEventListener(type, fn) {
            if (listeners[type]) { listeners[type] = listeners[type].filter((f) => f !== fn); }
        },
        dispatchEvent(ev) { (listeners[ev.type] || []).slice().forEach((fn) => fn(ev)); return true; },
        _dispatch(type, ev) { (listeners[type] || []).slice().forEach((fn) => fn(ev)); },
    }, extra || {});
}

const store = new Map();
const InstantCache = {
    read(key, opts) {
        const e = store.get(key);
        if (!e) { return null; }
        const age = (Date.now() - e.ts) / 1000;
        if (opts && typeof opts.maxAgeSeconds === 'number' && age > opts.maxAgeSeconds) {
            return null;
        }
        return e.value;
    },
    store(key, value) { store.set(key, { value: value, ts: Date.now() }); },
    hydrate() { return false; },
    invalidate(key) { store.delete(key); },
};

let fetchCalls = 0;
const pending = [];
function fakeResponse(urlPath) {
    return {
        ok: true,
        status: 200,
        url: ORIGIN + urlPath,
        headers: { get(h) { return h.toLowerCase() === 'content-type' ? 'text/html' : null; } },
        text() { return Promise.resolve('<html><head><title>X</title></head><body><div id="main-content">__FRESH__</div></body></html>'); },
    };
}
global.fetch = function (url, init) {
    fetchCalls += 1;
    let resolve;
    let reject;
    const p = new Promise((res, rej) => { resolve = res; reject = rej; });
    pending.push({ url, init, resolve, reject });
    return p;
};

let incomingStyleRange;
let currentStyleRange;
function styleRange(head, paths) {
    const start = head.appendChild(FakeEl('meta'));
    for (const path of paths) {
        const link = head.appendChild(FakeEl('link'));
        link.rel = 'stylesheet';
        link.href = path;
    }
    const end = head.appendChild(FakeEl('meta'));
    return { 'admin-page-styles-start': start, 'admin-page-styles-end': end };
}
global.DOMParser = function () {};
global.DOMParser.prototype.parseFromString = function () {
    return {
        getElementById(id) { return id === 'main-content' ? FakeEl('div') : incomingStyleRange?.[id] || null; },
        querySelector() { return null; },
        querySelectorAll() { return []; },
    };
};

const mainContent = FakeEl('main');
mainContent.innerHTML = '__INITIAL__';
let pageReadyCount = 0;
const fragments = new Map();
let topScrolls = 0;
mainContent.contains = (target) => [...fragments.values()].includes(target);

const doc = makeHub({
    readyState: 'complete',
    cookie: '',
    title: '',
    getElementById(id) { return id === 'main-content' ? mainContent : fragments.get(id) || currentStyleRange?.[id] || FakeEl('div'); },
    querySelector() { return null; },
    querySelectorAll() { return []; },
    createElement(tag) { return FakeEl(tag); },
    body: FakeEl('body'),
    head: FakeEl('head'),
});

let idleWork;
const win = makeHub({
    location: { origin: ORIGIN, href: ORIGIN + '/admin/', pathname: '/admin/' },
    history: { pushState() {}, replaceState() {} },
    InstantCache: InstantCache,
    requestIdleCallback(callback) { idleWork = callback; return 1; },
    cancelIdleCallback() { idleWork = null; },
    requestAnimationFrame() { return 0; },
    scrollTo() { topScrolls += 1; },
    __disposeActivePages() {},
    DEBUG_MODE: false,
});
const readyUrls = [];
win.history.pushState = function (_state, _title, url) {
    const parsed = new URL(url);
    Object.assign(win.location, { href: parsed.href, pathname: parsed.pathname, hash: parsed.hash });
};
win.addEventListener('admin:page-ready', () => { pageReadyCount += 1; readyUrls.push(win.location.href); });

global.window = win;
global.document = doc;
global.history = win.history;

new Function(SRC)();
ok(win._dispatch !== undefined, 'router booted against fake DOM');
ok(fetchCalls === 0 && typeof idleWork === 'function', 'bulk shell warm is deferred until idle');

function routeAnchor(pathname) {
    return {
        href: ORIGIN + pathname,
        origin: ORIGIN,
        target: '',
        nodeType: 1,
        tagName: 'A',
        getAttribute() { return null; },
        hasAttribute() { return false; },
        closest(sel) { return sel === 'a' ? this : null; },
    };
}

function clickAnchor(pathname) {
    let prevented = false;
    const ev = {
        type: 'click',
        target: routeAnchor(pathname),
        button: 0,
        defaultPrevented: false,
        preventDefault() { prevented = true; },
    };
    doc._dispatch('click', ev);
    return prevented;
}

store.set('route-html:0:/admin/devices', {
    value: { text: '__CACHED_SHELL__', finalUrl: ORIGIN + '/admin/devices' },
    ts: Date.now() - 600 * 1000,
});
const fetchBefore = fetchCalls;
const prevented1 = clickAnchor('/admin/devices');

ok(prevented1 === true, 'stale: router handled the click (preventDefault)');
ok(mainContent.innerHTML !== '__INITIAL__',
    'stale: #main-content swapped SYNCHRONOUSLY on click (no wait for fetch)');
ok(fetchCalls === fetchBefore + 1,
    'stale: exactly one background revalidation fetch issued');
ok(pending.length >= 1 && pending[pending.length - 1].resolve,
    'stale: the revalidation fetch is still pending (swap did not await it)');

mainContent.innerHTML = '__INITIAL__';
const readyBefore = pageReadyCount;
const fetchBefore2 = fetchCalls;
const prevented2 = clickAnchor('/admin/anomaly');

ok(prevented2 === true, 'cold: router handled the click');
ok(mainContent.getAttribute('aria-busy') === 'true',
    'cold: #main-content marked aria-busy before the fetch');
ok(mainContent.innerHTML !== '__INITIAL__',
    'cold: outgoing page replaced by placeholder (not left frozen)');
ok(fetchCalls === fetchBefore2 + 1, 'cold: one live fetch issued');
ok(pageReadyCount === readyBefore,
    'cold: admin:page-ready NOT dispatched before the fetch resolves');

const coldPending = pending[pending.length - 1];
coldPending.resolve(fakeResponse('/admin/anomaly'));

(async function finish() {
    await flush();
    await flush();
    ok(pageReadyCount === readyBefore + 1,
        'cold: admin:page-ready fired exactly once after the real swap');
    ok(mainContent.getAttribute('aria-busy') === null,
        'cold: aria-busy cleared by the real swap');

    clickAnchor('/admin/settings#settings-section-remote_access');
    pending[pending.length - 1].resolve(fakeResponse('/admin/settings'));
    await flush(); await flush();
    ok(win.location.href.endsWith('/admin/settings#settings-section-remote_access'),
        'cold: response without hash preserves the requested section');
    ok(readyUrls[readyUrls.length - 1] === win.location.href,
        'cold: page bootstrap sees the destination URL including hash');

    store.set('route-html:0:/admin/devices', {
        value: { text: '__CACHED__', finalUrl: ORIGIN + '/admin/devices' }, ts: Date.now(),
    });
    clickAnchor('/admin/devices#shared');
    ok(win.location.href.endsWith('/admin/devices#shared'), 'cached: requested tab survives a cached fragmentless URL');
    ok(readyUrls[readyUrls.length - 1] === win.location.href, 'cached: bootstrap sees the requested tab');

    const section = FakeEl('section');
    let sectionScrolls = 0;
    let sectionFocused = false;
    section.getClientRects = () => [{}];
    section.scrollIntoView = ({ block }) => { if (block === 'start') sectionScrolls += 1; };
    section.focus = ({ preventScroll }) => { sectionFocused = preventScroll; };
    fragments.set('rn-peers-section', section);
    const beforeSection = topScrolls;
    clickAnchor('/admin/remote-network#rn-peers-section');
    pending[pending.length - 1].resolve(fakeResponse('/admin/remote-network'));
    await flush(); await flush();
    ok(sectionScrolls === 1 && sectionFocused && section.getAttribute('tabindex') === '-1',
        'visible fragment scrolls to and focuses the requested admin section');
    ok(topScrolls === beforeSection, 'anchor navigation does not jump back to the top');

    section.getClientRects = () => [];
    clickAnchor('/admin/remote-network#rn-peers-section');
    ok(sectionScrolls === 1 && topScrolls === beforeSection + 1,
        'cached page leaves a hidden fragment to its page bootstrap');

    currentStyleRange = styleRange(doc.head, ['/old.css', '/common-page.css?v=1']);
    const shared = doc.head.appendChild(FakeEl('link'));
    shared.href = '/admin-interactions.css';
    const reusable = currentStyleRange['admin-page-styles-start'].nextElementSibling.nextElementSibling;
    incomingStyleRange = styleRange(FakeEl('head'), ['/common-page.css?v=1', '/new.css']);
    clickAnchor('/admin/certificates');
    pending[pending.length - 1].resolve(fakeResponse('/admin/certificates'));
    await flush(); await flush();
    const headHrefs = () => doc.head.childNodes.filter(node => node.href).map(node => node.href).join(',');
    ok(headHrefs() === '/common-page.css?v=1,/new.css,/admin-interactions.css',
        'SPA replaces departing styles and keeps destination styles before shared overrides');
    ok(doc.head.childNodes.includes(reusable), 'SPA reuses the matching page stylesheet node');
    incomingStyleRange = styleRange(FakeEl('head'), []);
    clickAnchor('/admin/privacy');
    pending[pending.length - 1].resolve(fakeResponse('/admin/privacy'));
    await flush(); await flush();
    ok(headHrefs() === '/admin-interactions.css', 'SPA removes page styles when the destination has none');

    const beforeHover = fetchCalls;
    doc._dispatch('mouseover', { target: routeAnchor('/admin/devices') });
    ok(fetchCalls === beforeHover, 'hover skips fetching a shell already in cache');

    doc._dispatch('mouseover', { target: routeAnchor('/admin/wifi') });
    const wifiPrefetch = pending.at(-1);
    ok(wifiPrefetch.init.cache === 'no-store', 'shell fetch uses only the explicit SPA cache');
    store.set('route-html:0:/admin/wifi', {
        value: { text: '__WARMED__', finalUrl: ORIGIN + '/admin/wifi' }, ts: Date.now(),
    });
    const beforeCachedClick = fetchCalls;
    clickAnchor('/admin/wifi');
    ok(win.location.pathname === '/admin/wifi' && fetchCalls === beforeCachedClick,
        'cached shell paints immediately even when a hover prefetch is still pending');
    wifiPrefetch.resolve(fakeResponse('/admin/wifi'));
    await flush();

    clickAnchor('/admin/devices?zone=guest');
    const queryFetch = pending.at(-1);
    ok(queryFetch.url === ORIGIN + '/admin/devices?zone=guest',
        'query navigation bypasses the cached shell for the bare path');
    queryFetch.resolve(fakeResponse('/admin/devices?zone=guest'));
    await flush(); await flush();
    ok(win.location.href === queryFetch.url, 'SPA preserves the selected query parameters');

    doc._dispatch('mouseover', { target: routeAnchor('/admin/zones') });
    const zonesPrefetch = pending.at(-1);
    clickAnchor('/admin/zones');
    clickAnchor('/admin/devices');
    const beforeLateFailure = fetchCalls;
    zonesPrefetch.reject(new Error('late prefetch failure'));
    await flush(); await flush();
    ok(fetchCalls === beforeLateFailure && win.location.pathname === '/admin/devices'
        && !mainContent.hasAttribute('aria-busy'),
        'superseded prefetch failure does not restart navigation or replace current content');

    idleWork();
    ok(pending.at(-1).url === '/admin/api/shells', 'idle callback starts the bulk shell fetch');

    console.log(`${pass} passed, ${fail} failed`);
    process.exit(fail === 0 ? 0 : 1);
})();
