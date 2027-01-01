'use strict';
const fs = require('fs');
const path = require('path');

const SRC_PATH =
    process.argv[2] ||
    path.resolve(__dirname, '..', '..', 'router/api', 'static', 'js', 'shared-auth.js');
const SRC = fs.readFileSync(SRC_PATH, 'utf8');

const fetched = [];
function fakeFetch(url) {
    fetched.push(String(url));
    if (String(url).includes('/auth/refresh')) {
        return Promise.resolve({
            ok: false,
            status: 401,
            json: async () => ({ detail: 'refresh refused' }),
            text: async () => 'refresh refused',
        });
    }
    return Promise.resolve({
        ok: true,
        status: 200,
        json: async () => ({ csrf_token: 'x'.repeat(24) }),
        text: async () => 'ok',
    });
}

const win = {
    location: { pathname: '/admin/zones', search: '', href: '' },
    DEBUG_MODE: false,
};
const doc = {
    body: null,
    getElementById() {
        return null;
    },
    createElement() {
        return {
            style: {},
            setAttribute() {},
            appendChild() {},
            append() {},
            addEventListener() {},
            querySelector() {
                return null;
            },
        };
    },
};

new Function(
    'window',
    'document',
    'console',
    'setTimeout',
    'clearTimeout',
    'fetch',
    SRC
)(win, doc, console, setTimeout, clearTimeout, fakeFetch);

function jsonResponse(status, body) {
    const make = () => ({
        ok: status >= 200 && status < 300,
        status,
        json: async () => JSON.parse(JSON.stringify(body)),
        text: async () => JSON.stringify(body),
        clone: () => make(),
    });
    return make();
}

async function capture(fn) {
    try {
        const value = await fn();
        return { threw: false, value };
    } catch (error) {
        return {
            threw: true,
            code: error && error.code,
            status: error && error.status,
            message: error && error.message,
            returnTo: error && error.returnTo,
        };
    }
}

async function run() {
    const cases = {};
    const SharedAuthService = win.SharedAuthService;
    if (typeof SharedAuthService !== 'function') {
        console.log(JSON.stringify({ loadError: 'SharedAuthService not defined' }));
        return;
    }
    const auth = SharedAuthService.getInstance();

    let expiredCalls = 0;
    auth._triggerSessionExpired = () => {
        expiredCalls += 1;
    };

    fetched.length = 0;
    expiredCalls = 0;
    const stepUpBody = {
        detail: {
            message:
                'Fresh WebAuthn verification (within 5 minutes) is required to change the network topology mode.',
            step_up_required: true,
            return_to: '/admin/network',
        },
    };
    const a = await capture(() => auth.handleResponse(jsonResponse(401, stepUpBody)));
    cases.stepUp = {
        threw: a.threw,
        code: a.code,
        status: a.status,
        message: a.message,
        returnTo: a.returnTo,
        sessionExpiredCalls: expiredCalls,
        refreshAttempted: fetched.some((u) => u.includes('/auth/refresh')),
    };

    fetched.length = 0;
    expiredCalls = 0;
    const b = await capture(() =>
        auth.handleResponse(jsonResponse(401, { detail: 'Not authenticated' }))
    );
    cases.plain401 = {
        threw: b.threw,
        code: b.code,
        status: b.status,
        sessionExpiredCalls: expiredCalls,
        refreshAttempted: fetched.some((u) => u.includes('/auth/refresh')),
    };

    fetched.length = 0;
    expiredCalls = 0;
    const c = await capture(() =>
        auth.handleResponse(jsonResponse(422, { detail: 'bad input' }))
    );
    cases.validationError = {
        threw: c.threw,
        status: c.status,
        sessionExpiredCalls: expiredCalls,
    };

    console.log(JSON.stringify({ cases }));
}

run().catch((err) => {
    console.log(JSON.stringify({ loadError: String((err && err.message) || err) }));
    process.exit(1);
});
