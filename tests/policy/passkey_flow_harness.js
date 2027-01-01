'use strict';

const fs = require('fs');
const vm = require('vm');

const scriptPath = process.argv[2];
const testCase = process.argv[3] || 'create-rejected';

const calls = {
    fetches: [],
    createCalls: [],
    listenerCounts: {},
    errorsShown: [],
    textWrites: {},
    threw: null
};

const FIELD_VALUES = {
    'api-base-path': '/registration/certificate',
    'setup-id-field': 'Ramcu_j18E300IN0XEhKjw',
    'session-token-field': 'ExampleToken_0123456789_0123456789_01234567',
    'admin-host': 'admin.gadnet.local:8443'
};

function makeElement(id) {
    const classes = new Set(
        String(id).startsWith('step-') ? ['setup-step', 'hidden'] : []
    );
    const el = {
        id,
        value: FIELD_VALUES[id] || '',
        dataset: {},
        style: {},
        disabled: false,
        innerHTML: '',
        classList: {
            add(...names) { names.forEach((n) => classes.add(n)); },
            remove(...names) { names.forEach((n) => classes.delete(n)); },
            contains(n) { return classes.has(n); },
            toggle(n, force) {
                const on = force === undefined ? !classes.has(n) : !!force;
                if (on) { classes.add(n); } else { classes.delete(n); }
            }
        },
        addEventListener(type) {
            const key = `${id}:${type}`;
            calls.listenerCounts[key] = (calls.listenerCounts[key] || 0) + 1;
        },
        removeEventListener() {},
        querySelector() {
            return null;
        },
        querySelectorAll() {
            return [];
        },
        setAttribute() {},
        getAttribute(name) {
            return String(name).startsWith('data-msg-') ? `tpl:${name}` : null;
        },
        removeAttribute() {},
        focus() {},
        scrollIntoView() {},
        appendChild() {},
        insertBefore() {},
        remove() {},
        closest() {
            return null;
        },
        children: []
    };
    let text = '';
    Object.defineProperty(el, 'textContent', {
        get() { return text; },
        set(v) {
            text = String(v);
            (calls.textWrites[id] = calls.textWrites[id] || []).push(text);
        }
    });
    Object.defineProperty(el, 'classes', { get() { return [...classes]; } });
    return el;
}

const elements = new Map();
function getElementById(id) {
    if (!elements.has(id)) {
        elements.set(id, makeElement(id));
    }
    return elements.get(id);
}

const SERVER_OPTIONS = {
    challenge: 'Y2hhbGxlbmdlLWJ5dGVz',
    rp: { id: 'gadnet.local', name: 'gadnet.local Zero Trust' },
    user: { id: 'dXNlci1oYW5kbGU', name: 'admin', displayName: 'Administrator' },
    pubKeyCredParams: [{ alg: -7, type: 'public-key' }],
    authenticatorSelection: {
        userVerification: 'required',
        residentKey: 'required',
        requireResidentKey: true
    },
    hints: ['client-device'],
    excludeCredentials: [
        {
            id: 'ZXhpc3RpbmctY3JlZGVudGlhbA',
            type: 'public-key',
            transports: ['internal', 'hybrid']
        }
    ],
    attestation: 'direct',
    timeout: 300000
};

function domException(name, message) {
    const err = new Error(message);
    err.name = name;
    return err;
}

function jsonResponse(body, ok = true) {
    return Promise.resolve({
        ok,
        status: ok ? 200 : 400,
        json: () => Promise.resolve(body)
    });
}

const SINGLE_LABEL_OPTIONS = Object.assign({}, SERVER_OPTIONS, {
    rp: { id: 'gadnet', name: 'gadnet Zero Trust' }
});

const isRorCase = testCase.startsWith('ror-');

function makeFetch() {
    return function fetchStub(url, options) {
        const parsed = options && options.body ? JSON.parse(options.body) : null;
        calls.fetches.push({ url: String(url), body: parsed });

        if (String(url).endsWith('/direct-passkey/register-options')) {
            return jsonResponse(isRorCase ? SINGLE_LABEL_OPTIONS : SERVER_OPTIONS);
        }
        if (String(url).endsWith('/direct-passkey/client-error')) {
            if (testCase === 'report-endpoint-down') {
                return Promise.reject(new Error('network down'));
            }
            return Promise.resolve({ ok: true, status: 204, json: () => Promise.resolve({}) });
        }
        if (String(url).endsWith('/direct-passkey/verify')) {
            if (testCase.startsWith('success')) {
                return jsonResponse({
                    success: true,
                    session_ready: true,
                    verification_token: 'verify-token',
                    device_uuid: 'device-uuid'
                });
            }
            return jsonResponse({ success: true });
        }
        if (String(url).endsWith('/api/me')) {
            return jsonResponse({ username: 'admin' });
        }
        if (String(url).endsWith('/verify-installation')) {
            if (testCase === 'success-verify-failed') {
                return jsonResponse({ success: false, message: '' }, false);
            }
            return jsonResponse({ success: true });
        }
        return jsonResponse({});
    };
}

function makeCredentials() {
    return {
        create(args) {
            calls.createCalls.push(args);
            if (testCase === 'options-passthrough') {
                return Promise.reject(domException('AbortError', 'stopped by harness'));
            }
            if (testCase.startsWith('success')) {
                const buf = new ArrayBuffer(4);
                return Promise.resolve({
                    id: 'cred-id',
                    rawId: buf,
                    type: 'public-key',
                    response: {
                        clientDataJSON: buf,
                        attestationObject: buf,
                        getTransports: () => ['internal']
                    }
                });
            }
            return Promise.reject(
                domException('NotAllowedError', 'The operation either timed out or was not allowed.')
            );
        }
    };
}

const sandbox = {
    console: {
        log() {},
        warn() {},
        error() {},
        debug() {}
    },
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    TextEncoder,
    TextDecoder,
    AbortController,
    fetch: makeFetch(),
    URL,
    URLSearchParams
};

sandbox.document = {
    readyState: 'loading',
    getElementById,
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: (tag) => makeElement(`created:${tag}`),
    addEventListener() {},
    removeEventListener() {},
    body: makeElement('body'),
    documentElement: makeElement('html'),
    cookie: ''
};

sandbox.navigator = {
    credentials: makeCredentials(),
    userAgent: 'node-harness',
    userAgentData: {
        platform: 'Android',
        getHighEntropyValues: () => Promise.resolve({ platformVersion: '12.0.0' })
    }
};

if (testCase !== 'no-capabilities-api') {
    sandbox.PublicKeyCredential = {
        getClientCapabilities: () =>
            Promise.resolve({
                relatedOrigins: testCase !== 'ror-unsupported',
                userVerifyingPlatformAuthenticator: true,
                hybridTransport: true,
                extensionPrf: true
            })
    };
}

sandbox.location = isRorCase
    ? {
          hostname: 'setup.gadnet',
          host: 'setup.gadnet:8443',
          origin: 'https://setup.gadnet:8443',
          href: 'https://setup.gadnet:8443/registration/certificate/setup',
          protocol: 'https:'
      }
    : {
          hostname: 'setup.gadnet.local',
          host: 'setup.gadnet.local:8443',
          origin: 'https://setup.gadnet.local:8443',
          href: 'https://setup.gadnet.local:8443/registration/certificate/setup',
          protocol: 'https:'
      };

sandbox.localStorage = {
    getItem: () => null,
    setItem() {},
    removeItem() {}
};

sandbox.addEventListener = function () {};
sandbox.removeEventListener = function () {};
sandbox.dispatchEvent = function () {};
sandbox.matchMedia = function () {
    return { matches: false, addEventListener() {}, removeEventListener() {} };
};

sandbox.extractError = error => ({ message: error?.message || String(error) });
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
sandbox.self = sandbox;

function describeBuffer(v) {
    const brand = Object.prototype.toString.call(v);
    if (brand === '[object ArrayBuffer]') {
        return { kind: 'ArrayBuffer', byteLength: v.byteLength };
    }
    if (v && typeof v.byteLength === 'number' && typeof v.buffer === 'object') {
        return { kind: 'ArrayBufferView', byteLength: v.byteLength };
    }
    return { kind: typeof v, value: v === undefined ? null : String(v) };
}

function describeOptions(publicKey) {
    if (!publicKey) return null;
    return {
        keys: Object.keys(publicKey),
        challenge: describeBuffer(publicKey.challenge),
        userId: describeBuffer(publicKey.user && publicKey.user.id),
        rp: publicKey.rp,
        timeout: publicKey.timeout,
        attestation: publicKey.attestation,
        hints: publicKey.hints === undefined ? null : publicKey.hints,
        excludeCredentials: Array.isArray(publicKey.excludeCredentials)
            ? publicKey.excludeCredentials.map((c) => ({
                  id: describeBuffer(c.id),
                  type: c.type,
                  transports: c.transports === undefined ? null : c.transports
              }))
            : null
    };
}

function finish(extra) {
    const out = {
        fetches: calls.fetches,
        createCalls: calls.createCalls.map((c) => describeOptions(c && c.publicKey)),
        listenerCounts: calls.listenerCounts,
        textWrites: calls.textWrites,
        visibleSteps: [...elements.entries()]
            .filter(([id, el]) => id.startsWith('step-') && !el.classList.contains('hidden'))
            .map(([id]) => id),
        stepperLabel: (elements.get('setup-stepper-compact-count') || {}).textContent || '',
        threw: calls.threw
    };
    console.log(JSON.stringify(Object.assign(out, extra || {})));
}

async function main() {
    const source = fs.readFileSync(scriptPath, 'utf8');
    const context = vm.createContext(sandbox);
    try {
        vm.runInContext(source, context, { filename: 'setup-certificate.js' });
    } catch (e) {
        process.stdout.write(JSON.stringify({ loadError: String(e && e.stack) }) + '\n');
        return;
    }

    const api = sandbox.window.GadnetCertificateSetup;
    if (!api || typeof api.registerPasskeyDirect !== 'function') {
        process.stdout.write(
            JSON.stringify({ error: 'GadnetCertificateSetup passkey seam missing' }) + '\n'
        );
        return;
    }

    if (testCase === 'double-bind') {
        api.showPasskeyDirectStep();
        api.showPasskeyDirectStep();
        finish();
        return;
    }

    try {
        await api.registerPasskeyDirect();
    } catch (e) {
        calls.threw = String((e && e.name) || e);
    }

    await new Promise((resolve) => setTimeout(resolve, testCase.startsWith('success') ? 3500 : 50));

    finish();
}

main();
