'use strict';
const fs = require('fs');
const path = require('path');

const SRC_PATH = process.argv[2]
    || path.resolve(__dirname, '..', '..', 'router/api', 'static', 'js', 'shared-auth.js');
const SRC = fs.readFileSync(SRC_PATH, 'utf8');

let pass = 0;
let fail = 0;
function ok(cond, msg) {
    if (cond) { pass++; } else { fail++; console.error('FAIL:', msg); }
}

const fastSetTimeout = (fn) => setImmediate(fn);

const win = {
    location: { pathname: '/admin/', search: '', href: '', reload() { win.location._reloaded = true; } },
    GADNET_UI_PERF: undefined,
    DEBUG_MODE: false,
    t: undefined,
};
const doc = {
    body: null,
    getElementById() { return null; },
    createElement() { return { style: {}, setAttribute() {}, appendChild() {}, append() {}, addEventListener() {}, querySelector() { return null; } }; },
};

new Function('window', 'document', 'console', 'setTimeout', 'clearTimeout', SRC)(
    win, doc, console, fastSetTimeout, clearTimeout,
);

const SharedAuthService = win.SharedAuthService;
ok(typeof SharedAuthService === 'function', 'SharedAuthService defined');
ok(typeof SharedAuthService.prototype.startReconnectRecovery === 'function',
    'startReconnectRecovery defined');

function runScenario(results) {
    return new Promise((resolve) => {
        SharedAuthService._reconnecting = false;
        win.location.href = '';
        win.location._reloaded = false;

        let redirected = null;
        const origRedirect = SharedAuthService._redirectToLoginOnce;
        SharedAuthService._redirectToLoginOnce = (reason) => { redirected = reason; };

        const queue = results.slice();
        const origCheck = SharedAuthService.prototype.checkAuth;
        SharedAuthService.prototype.checkAuth = async function () {
            return queue.length ? queue.shift() : 'indeterminate';
        };

        const fakeThis = {
            _showReconnectingOverlay() { this._shown = true; },
            _hideReconnectingOverlay() { this._hidden = true; },
        };

        SharedAuthService.prototype.startReconnectRecovery.call(fakeThis, 'session_expired');

        const started = Date.now();
        const settle = () => {
            const done = redirected !== null || win.location._reloaded;
            if (done || Date.now() - started > 3000) {
                SharedAuthService.prototype.checkAuth = origCheck;
                SharedAuthService._redirectToLoginOnce = origRedirect;
                resolve({ redirected, reloaded: win.location._reloaded, shown: fakeThis._shown });
            } else {
                setImmediate(settle);
            }
        };
        setImmediate(settle);
    });
}

(async () => {
    const a = await runScenario(['indeterminate', 'indeterminate', false]);
    ok(a.shown === true, 'A: reconnecting overlay was shown');
    ok(a.redirected === 'session_expired', 'A: expired session redirects to login');
    ok(a.reloaded === false, 'A: no reload on definitive logout');

    const b = await runScenario(['indeterminate', true]);
    ok(b.reloaded === true, 'B: recovered session reloads the page');
    ok(b.redirected === null, 'B: no login redirect when the session recovers');

    console.log(`\nreconnect_recovery_harness: ${pass} passed, ${fail} failed`);
    process.exit(fail === 0 ? 0 : 1);
})();
