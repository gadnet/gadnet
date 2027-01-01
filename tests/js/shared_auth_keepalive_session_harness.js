'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const source = fs.readFileSync(path.resolve(__dirname, '../../router/api/static/js/shared-auth.js'), 'utf8');
const values = new Map();
const storage = {
    getItem: k => values.get(k) ?? null,
    setItem: (k, v) => values.set(k, String(v)),
    removeItem: k => values.delete(k)
};
let status = 200, malformed = false, offline = false, tick, requests = [];
let adminSidebar = false;
function eventTarget() {
    const listeners = new Map();
    return {
        listeners,
        addEventListener(name, fn) { listeners.set(name, fn); },
        removeEventListener(name) { listeners.delete(name); }
    };
}
const win = { ...eventTarget(), DEBUG_MODE: false, location: { pathname: '/admin/sessions' } };
const doc = {
    ...eventTarget(), cookie: '', readyState: 'loading',
    getElementById(id) { return id === 'adminSidebar' && adminSidebar ? {} : null; }
};
const fetcher = async (url, options) => {
    requests.push({url, options});
    if (offline) throw Error('offline');
    return { status, ok: status === 200, json: async () => {
        if (malformed) throw Error('invalid JSON');
        if (url === '/auth/session-config') {
            return { lock_screen_timeout_minutes: 30, idle_logout_minutes: 60 };
        }
        return { user: { username: 'admin', roles: ['admin'], authenticator_kind: 'passkey' } };
    }};
};
const Service = new Function('window', 'document', 'fetch', 'localStorage', 'sessionStorage',
    'setInterval', 'clearInterval', 'BroadcastChannel', source + '; return SharedAuthService;')(
    win, doc, fetcher, storage, storage, fn => { tick = fn; return 1; }, () => {}, class { close() {} }
);

function service(certAlive = false) {
    tick = undefined;
    requests = [];
    values.clear();
    const auth = new Service();
    auth._activityMonitorInitialized = true;
    auth.lastActivity = Date.now();
    auth.expired = 0; auth.certCalls = 0; auth.rotations = 0;
    auth._tryCertSessionBootstrap = async () => { auth.certCalls++; return certAlive; };
    auth.showSessionExpiredModal = () => { auth.expired++; };
    auth.refreshToken = async () => { auth.rotations++; return 'unauthorized'; };
    auth._fetchSessionConfig = async () => {};
    return auth;
}

async function assertLockScreenRenders(kind, controlId) {
    const screenSource = fs.readFileSync(
        path.resolve(__dirname, '../../router/api/static/js/lock-screen.js'), 'utf8'
    );
    const control = { ...eventTarget(), focus() { this.focused = true; } };
    const overlay = {
        ...eventTarget(), setAttribute() {},
        showModal() { assert.equal(mounted, this); this.open = true; },
        close() { this.open = false; },
        remove() { mounted = null; },
        contains(target) { return target === control; },
        querySelector(selector) {
            return this.innerHTML.includes(`id="${controlId}"`)
                && [`#${controlId}`, 'input, button'].includes(selector) ? control : null;
        },
        querySelectorAll() { return []; }
    };
    let mounted;
    const unlockRequests = [];
    const screenWindow = {
        SharedAuthService: { getInstance: () => ({
            async getCSRFToken() { return 'csrf-token'; },
            async _fetchWithTimeout(url, options) {
                unlockRequests.push({ url, options });
                return { ok: false, status: 401, json: async () => ({ message: 'Invalid proof' }) };
            }
        }) }
    };
    const body = { appendChild(el) { mounted = el; }, style: { overflow: 'clip' } };
    vm.runInNewContext(screenSource, {
        window: screenWindow, sessionStorage: storage,
        document: {
            ...eventTarget(), readyState: 'complete',
            body,
            createElement(tag) { assert.equal(tag, 'dialog'); return overlay; },
            getElementById(id) { return mounted?.querySelector(`#${id}`) ?? null; },
            querySelector() { return null; }
        }
    });
    const screen = screenWindow.lockScreen;
    screen.show(kind);
    assert.equal(mounted, overlay);
    assert.equal(overlay.open, true);
    assert.equal(body.style.overflow, 'hidden');
    let cancelPrevented = false;
    overlay.listeners.get('cancel')({ preventDefault() { cancelPrevented = true; } });
    assert.equal(cancelPrevented, true);
    assert.equal(control.focused, true);
    assert.equal(screen.blocksInput(control), false);
    assert.equal(screen.blocksInput({}), true);
    assert.equal(control.listeners.has(kind === 'passkey' ? 'click' : 'input'), true);
    await assert.rejects(screen.apiCall('/auth/unlock', { method: 'POST' }), { status: 401 });
    assert.equal(unlockRequests.length, 1, 'an invalid proof must not be retried');
    assert.equal(unlockRequests[0].url, '/auth/unlock');
    assert.equal(unlockRequests[0].options.headers['X-CSRF-Token'], 'csrf-token');
    screen.unlock();
    assert.equal(overlay.open, false);
    assert.equal(mounted, null);
    assert.equal(body.style.overflow, 'clip');
}

function lockScreenWith(kind, replies, { probe = true, recover = true, ceremony } = {}) {
    const elements = new Map();
    const element = id => {
        if (!elements.has(id)) {
            const classes = new Set();
            elements.set(id, {
                ...eventTarget(), id, isConnected: true, textContent: '', value: '',
                focus() {}, dispatchEvent() {},
                classList: {
                    add: c => classes.add(c), remove: c => classes.delete(c),
                    toggle: (c, on) => (on ? classes.add(c) : classes.delete(c)), contains: c => classes.has(c)
                }
            });
        }
        return elements.get(id);
    };
    const action = element('action');
    action.querySelector = () => element('loading-label');
    element('webauthn-unlock-btn').parentElement = action;
    const modal = element('modal');
    modal.lastElementChild = { appendChild() {} };
    const log = { urls: [], redirects: [], logouts: 0, recoveries: 0, csrf: [] };
    const overlay = {
        ...eventTarget(), setAttribute() {}, showModal() {}, close() {}, remove() {},
        contains() { return false; }, querySelectorAll() { return []; },
        querySelector(selector) {
            if (selector === '.lock-screen-modal') return modal;
            const id = selector.slice(1);
            return selector[0] === '#' && this.innerHTML.includes(`id="${id}"`) ? element(id) : null;
        }
    };
    const auth = {
        async getCSRFToken(force) { log.csrf.push(Boolean(force)); return 'token'; },
        async _probeCurrentSession() { return probe; },
        async recoverSession() { log.recoveries++; return recover; },
        logout() { log.logouts++; },
        async _fetchWithTimeout(url) {
            log.urls.push(url);
            const reply = replies.shift();
            if (reply === 'offline') throw new TypeError('Failed to fetch');
            const [code, data] = Array.isArray(reply) ? reply : [reply, {}];
            const ok = code === 200;
            return { ok, status: code, json: async () => (ok
                ? (url.endsWith('challenge') ? { challenge: 'AAAA', rpId: 'gadnet.lan' } : { success: true }) : data) };
        }
    };
    const screenWindow = {
        location: { hostname: 'admin.gadnet.lan' },
        SharedAuthService: { getInstance: () => auth, _redirectToLoginOnce: reason => log.redirects.push(reason) }
    };
    const bytes = new Uint8Array([1]).buffer;
    vm.runInNewContext(fs.readFileSync(path.resolve(__dirname, '../../router/api/static/js/lock-screen.js'), 'utf8'), {
        window: screenWindow, sessionStorage: storage, atob, btoa, Event: class {},
        setTimeout: fn => fn(),
        navigator: { credentials: { get: ceremony ?? (async () => ({
            rawId: bytes, response: { clientDataJSON: bytes, authenticatorData: bytes, signature: bytes }
        })) } },
        document: {
            ...eventTarget(), readyState: 'complete', body: { appendChild() {}, style: {} },
            createElement: tag => (tag === 'dialog' ? overlay : element(tag))
        }
    });
    const screen = screenWindow.lockScreen;
    screen.show(kind);
    return {
        screen, log, modal,
        attempt: () => (kind === 'passkey' ? screen.verifyWebAuthn() : screen.verifyPin('123456')),
        message: () => element('attempts-remaining').textContent
    };
}

async function assertUnlockOutcomes() {
    const challenge = '/auth/unlock-challenge', unlock = '/auth/unlock';

    let run = lockScreenWith('passkey', [401, 200, 200]);
    await run.attempt();
    assert.deepEqual(run.log.urls, [challenge, challenge, unlock]);
    assert.equal(run.log.recoveries, 1);
    assert.equal(run.screen.locked, false, 'a renewed session unlocks on the same click');
    run = lockScreenWith('certificate', [401, 200], { probe: false });
    await run.attempt();
    assert.equal(run.screen.locked, false, 'the PIN is sent again once the session is back');

    for (const kind of ['passkey', 'certificate']) {
        run = lockScreenWith(kind, [401], { probe: false, recover: false });
        await run.attempt();
        assert.deepEqual(run.log.redirects, ['session_expired']);
        assert.equal(run.screen.locked, true, 'the page stays covered until login replaces it');
        assert.equal(run.screen.failedAttempts, 0);
        await run.attempt();
        assert.equal(run.log.urls.length, 1, 'nothing is sent while leaving');
    }
    run = lockScreenWith('certificate', [401], { probe: 'indeterminate' });
    await run.attempt();
    assert.equal(run.log.recoveries, 0);
    assert.match(run.message(), /not responding/);
    assert.equal(run.screen.failedAttempts, 0);

    run = lockScreenWith('passkey', [401, 401]);
    await run.attempt();
    assert.equal(run.log.urls.length, 2);
    assert.equal(run.screen.failedAttempts, 0);

    for (const [reply, text] of [['offline', /not responding/], [429, /Wait/], [500, /try again/]]) {
        run = lockScreenWith('certificate', [reply, reply, reply, reply]);
        for (let i = 0; i < 4; i++) await run.attempt();
        assert.equal(run.log.urls.length, 4, 'the operator may try again');
        assert.equal(run.log.logouts, 0);
        assert.match(run.message(), text);
    }
    const cancelled = Object.assign(new Error('x'), { name: 'NotAllowedError' });
    run = lockScreenWith('passkey', [200, 200, 200, 200], { ceremony: async () => { throw cancelled; } });
    for (let i = 0; i < 4; i++) await run.attempt();
    assert.equal(run.log.logouts, 0);
    assert.match(run.message(), /cancelled/);

    run = lockScreenWith('certificate', [401, 401, 401]);
    await run.attempt();
    assert.equal(run.message(), 'Invalid PIN\n2 attempts remaining');
    await run.attempt();
    assert.equal(run.message(), 'Invalid PIN\n1 attempt remaining');
    await run.attempt();
    assert.equal(run.log.logouts, 1);
    assert.match(run.message(), /Too many failed/);
    await run.attempt();
    assert.equal(run.log.urls.length, 3);

    const csrf = [403, { error: 'CSRF_VALIDATION_FAILED' }];
    run = lockScreenWith('certificate', [csrf, 200]);
    await run.attempt();
    assert.deepEqual(run.log.csrf, [false, true]);
    assert.equal(run.screen.locked, false);
    run = lockScreenWith('certificate', [csrf, csrf]);
    await run.attempt();
    assert.equal(run.log.urls.length, 2);
    assert.equal(run.modal.innerHTML, undefined);
    run = lockScreenWith('certificate', [[403, { detail: 'Network access denied' }]]);
    await run.attempt();
    assert.match(run.modal.innerHTML, /Blocked/);
}

(async () => {
    await assertUnlockOutcomes();
    await assertLockScreenRenders('passkey', 'webauthn-unlock-btn');
    await assertLockScreenRenders('certificate', 'pin-input');
    let auth = service();
    await auth._onKeepaliveUnauthorized();
    assert.equal(auth.expired, 0, 'valid access session must survive rejected refresh');
    assert.equal(auth.certCalls, 0, 'do not bootstrap an already valid session');
    assert.equal(auth.user.username, 'admin');
    assert.equal(requests[0].url, '/admin/api/session-user');
    assert.equal(requests[0].options.cache, 'no-store');
    assert.equal(requests[0].options.credentials, 'same-origin');
    assert.equal(typeof tick, 'function', 'keepalive must remain armed');
    await tick();
    assert.equal(auth.rotations, 0, 'probe sessions without spamming refresh 401s');
    assert.equal(requests.length, 2);

    let locks = 0, logouts = 0;
    win.lockScreen = { locked: false, show() { locks++; } };
    auth.lastActivity = Date.now() - 11 * 60000;
    await tick();
    assert.equal(locks, 1, 'idle locking still runs');
    auth._forceIdleLogout = () => { logouts++; };
    auth.lastActivity = Date.now() - 61 * 60000;
    const before = requests.length;
    await tick();
    assert.equal(logouts, 1, 'hard idle logout still runs');
    assert.equal(requests.length, before, 'idle logout precedes any probe');

    for (status of [401, 403]) {
        auth = service();
        await auth._onKeepaliveUnauthorized();
        assert.equal(auth.expired, 1, 'server rejection must still expire the session');
        assert.equal(auth.certCalls, 1);
        assert.equal(auth._activityMonitorInitialized, false);
    }
    const login = Service._redirectToLoginOnce;
    const reasons = [];
    Service._redirectToLoginOnce = reason => reasons.push(reason);
    win.lockScreen.locked = true;
    auth = service();
    await auth._onKeepaliveUnauthorized();
    assert.deepEqual(reasons, ['session_expired']);
    assert.equal(auth.expired, 0);
    win.lockScreen.locked = false;
    Service._redirectToLoginOnce = login;
    status = 401;
    auth = service(true);
    await auth._onKeepaliveUnauthorized();
    assert.equal(auth.expired, 0, 'certificate recovery remains supported');
    assert.equal(typeof tick, 'function');

    for (const failure of ['server', 'offline', 'malformed']) {
        status = failure === 'server' ? 503 : 200;
        offline = failure === 'offline'; malformed = failure === 'malformed';
        auth = service();
        await auth._onKeepaliveUnauthorized();
        assert.equal(auth.expired, 0, 'transient errors are not proof of expiration');
        assert.equal(typeof tick, 'function');
    }
    status = 200; offline = false; malformed = false;
    auth = service();
    auth._activityMonitorInitialized = false;
    await auth.startActivityBasedRefresh();
    assert.equal(auth.rotations, 1, 'initial refresh probe ran');
    assert.equal(auth.expired, 0, 'map startup does not falsely prompt for login');
    assert.equal(typeof tick, 'function');
    auth.stopActivityBasedRefresh();
    assert.equal(auth._sessionProbeOnly, false);

    values.clear();
    requests = [];
    const boot = doc.listeners.get('DOMContentLoaded');
    boot();
    assert.equal(Service.instance, undefined, 'public pages must skip the admin monitor');
    adminSidebar = true;
    boot();
    await new Promise(resolve => setImmediate(resolve));
    const monitor = Service.getInstance();
    assert.equal(typeof tick, 'function');
    assert.equal(monitor._activityLockTimeoutMinutes, 30);
    assert.equal(requests.filter(request => request.url === '/auth/refresh').length, 1);
    const originalActivity = Date.now() - 31 * 60000;
    monitor.lastActivity = originalActivity;
    await new Service().refreshToken();
    assert.equal(requests.filter(request => request.url === '/auth/refresh').length, 1, 'page instances share refresh');
    let unlockKind;
    win.lockScreen = {
        locked: false,
        show(kind) { this.locked = true; unlockKind = kind; },
        blocksInput(target) { return this.locked && target !== 'overlay'; }
    };
    let blocked = false;
    doc.listeners.get('mousedown')({
        isTrusted: true, target: 'page',
        preventDefault() { blocked = true; }, stopImmediatePropagation() {}
    });
    assert.equal(blocked, true, 'first activity after idle cannot reach the underlying page');
    assert.equal(monitor.lastActivity, originalActivity);
    assert.equal(unlockKind, 'passkey');
    win.lockScreen.locked = false;
    monitor.lastActivity = Date.now();
    monitor.lastRefreshTime = Date.now() - 20 * 60000;
    values.clear();
    doc.listeners.get('visibilitychange')();
    await new Promise(resolve => setImmediate(resolve));
    const refreshes = requests.filter(request => request.url === '/auth/refresh');
    assert.equal(refreshes.length, 2);
    assert.equal(refreshes[1].options.keepalive, true, 'leaving the page keeps the rotated cookies');
    doc.listeners.get('visibilitychange')();
    assert.equal(requests.filter(request => request.url === '/auth/refresh').length, 2, 'a fresh token is left alone');
    monitor.lastActivity = originalActivity;
    win.listeners.get('pageshow')();
    assert.equal(win.lockScreen.locked, true, 'restoring the page checks the idle clock immediately');
    monitor.lastActivity = Date.now() - 61 * 60000;
    Service._redirectToLoginOnce = reason => { assert.equal(reason, 'session_timeout'); logouts++; };
    doc.listeners.get('visibilitychange')();
    assert.equal(logouts, 2);
    assert.equal(win.listeners.has('pageshow'), false);
    assert.equal(doc.listeners.has('mousedown'), false);

    const handlers = {};
    vm.runInNewContext(
        fs.readFileSync(path.resolve(__dirname, '../../router/api/static/sw.js'), 'utf8'),
        { self: { location: {hostname: 'admin.gadnet'}, addEventListener: (name, fn) => { handlers[name] = fn; } }, URL, console }
    );
    let intercepted = false;
    handlers.fetch({
        request: { method: 'GET', url: 'https://admin.gadnet/admin/api/session-user' },
        respondWith() { intercepted = true; }
    });
    assert.equal(intercepted, false, 'service worker must never answer auth probes from cache');
    console.log('Keepalive: access session, expiry, certificate, transient errors, startup and idle checks passed.');
})().catch(error => { console.error(error); process.exitCode = 1; });
