'use strict';
const fs = require('fs');
const path = require('path');
const { webcrypto } = require('node:crypto');

const SRC_PATH = process.argv[2]
    || path.resolve(__dirname, '..', '..', 'router/api', 'static', 'js', 'shared-auth.js');
const SRC = fs.readFileSync(SRC_PATH, 'utf8');

let pass = 0;
let fail = 0;
function ok(cond, msg) {
    if (cond) { pass++; } else { fail++; console.error('FAIL:', msg); }
}

const postCalls = new Map();
const requestHeaders = new Map();
let csrfFetches = 0;
function fakeFetch(url, options = {}) {
    if (url === '/auth/csrf-token') {
        csrfFetches++;
        return Promise.resolve({
            ok: true, status: 200,
            json: async () => ({ csrf_token: 'x'.repeat(24) }),
        });
    }
    const n = (postCalls.get(url) || 0) + 1;
    postCalls.set(url, n);
    requestHeaders.set(url, options.headers);
    if (n === 1) {
        return Promise.resolve({
            ok: false, status: 403,
            json: async () => ({ detail: 'stale csrf' }),
            text: async () => 'stale csrf',
        });
    }
    return Promise.resolve({
        ok: true, status: 200,
        json: async () => ({ ok: true, url }),
    });
}

const win = {
    location: { pathname: '/admin/', search: '', href: '' },
    GADNET_UI_PERF: undefined,
    DEBUG_MODE: false,
};
const doc = {
    body: null,
    getElementById() { return null; },
    createElement() { return { style: {}, setAttribute() {}, appendChild() {}, append() {}, addEventListener() {}, querySelector() { return null; } }; },
};

new Function('window', 'document', 'console', 'setTimeout', 'clearTimeout', 'fetch', 'globalThis', SRC)(
    win, doc, console, setTimeout, clearTimeout, fakeFetch, { crypto: webcrypto },
);

const SharedAuthService = win.SharedAuthService;
ok(typeof SharedAuthService === 'function', 'SharedAuthService defined');

async function run() {
    const auth = SharedAuthService.getInstance();

    const BURST = 14;
    const calls = [];
    for (let i = 0; i < BURST; i++) {
        calls.push(auth.apiCall(`/retry-test-${i}`, {
            method: 'POST',
            body: JSON.stringify({ i }),
        }));
    }

    let timedOut = false;
    const watchdog = new Promise((resolve) => {
        setTimeout(() => { timedOut = true; resolve('TIMEOUT'); }, 3000);
    });

    const settled = Promise.allSettled(calls).then(() => 'DONE');
    const outcome = await Promise.race([settled, watchdog]);

    ok(outcome === 'DONE' && !timedOut,
        'burst of CSRF-retrying POSTs resolves without deadlock');

    if (outcome === 'DONE') {
        const results = await Promise.allSettled(calls);
        const fulfilled = results.filter(r => r.status === 'fulfilled').length;
        ok(fulfilled === BURST, `all ${BURST} requests fulfilled (got ${fulfilled})`);
        let twice = 0;
        postCalls.forEach((n) => { if (n === 2) twice++; });
        ok(twice === BURST, `each endpoint retried exactly once (${twice}/${BURST})`);
        ok(csrfFetches >= 1, 'CSRF token was refreshed at least once');
    }

    const seed = '/admin/generate-recovery-seed';
    const fullPath = '/admin/api' + seed;
    const [refusal] = await Promise.allSettled([auth.apiCallWithRetry(seed, {
        method: 'POST',
        body: JSON.stringify({ username: 'admin' }),
    })]);
    ok(refusal.status === 'rejected' && postCalls.get(fullPath) === 1,
        'recovery seed generation surfaces refusal without repeating the POST');
    const first = requestHeaders.get(fullPath);
    ok(/^[0-9a-f]{32}$/.test(first?.['X-Request-Nonce']), 'seed request carries a random hex nonce');
    ok(Number.isFinite(Date.parse(first?.['X-Request-Timestamp'])), 'seed request carries a timestamp');
    await auth.apiCall(seed, { method: 'POST', body: JSON.stringify({ username: 'admin' }) });
    ok(first['X-Request-Nonce'] !== requestHeaders.get(fullPath)?.['X-Request-Nonce'],
        'a new user action gets a new nonce');
}

run().then(() => {
    console.log(`\nshared_auth_retry_queue_harness: ${pass} passed, ${fail} failed`);
    process.exit(fail === 0 ? 0 : 1);
}).catch((err) => {
    console.error('harness crashed:', err);
    process.exit(1);
});
