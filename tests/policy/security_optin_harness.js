'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const scriptPath = process.argv[2];
const testCase = process.argv[3] || 'granted';

const calls = { fetch: [], status: [], errors: [] };

function makeClassList(initial) {
    const set = new Set(initial || []);
    return {
        add: (c) => set.add(c),
        remove: (c) => set.delete(c),
        contains: (c) => set.has(c),
        _snapshot: () => Array.from(set)
    };
}

function makeElement(id, classes) {
    return {
        id,
        value: id === 'csrf-token-field' ? 'test-csrf-token' : '',
        disabled: false,
        textContent: '',
        style: {},
        classList: makeClassList(classes),
        _listeners: {},
        firstChild: null,
        set innerHTML(html) {
            this._html = html;
            this.firstChild = { textContent: '' };
        },
        get innerHTML() {
            return this._html || '';
        },
        addEventListener(type, fn) {
            (this._listeners[type] = this._listeners[type] || []).push(fn);
        },
        removeEventListener() {},
        getAttribute(name) {
            return name === 'data-user-authenticated' ? 'true' : null;
        }
    };
}

const elements = {
    'btn-activate': makeElement('btn-activate', []),
    'status-container': makeElement('status-container', ['hidden']),
    'permission-help': makeElement('permission-help', ['hidden']),
    'csrf-token-field': makeElement('csrf-token-field', [])
};

const documentListeners = {};

const documentStub = {
    getElementById: (id) => elements[id] || null,
    querySelector: (sel) => {
        if (sel === '[data-user-authenticated]') {
            return { getAttribute: () => 'true' };
        }
        return null;
    },
    addEventListener(type, fn) {
        (documentListeners[type] = documentListeners[type] || []).push(fn);
    }
};

const CASES = {
    granted: { requested: 'granted', later: null },
    denied: { requested: 'denied', later: null },
    quiet_then_allow: { requested: 'default', later: 'granted' },
    quiet_then_block: { requested: 'default', later: 'denied' },
    quiet_no_answer: { requested: 'default', later: null },
    already_subscribed: { requested: 'granted', later: null, preexisting: true }
};

const scenario = CASES[testCase];
if (!scenario) {
    console.log(JSON.stringify({ error: 'unknown case: ' + testCase }));
    process.exit(1);
}

const NotificationStub = {
    permission: scenario.preexisting ? 'granted' : 'default',
    requestPermission: async () => {
        NotificationStub.permission = scenario.requested;
        return scenario.requested;
    }
};

const permissionStatus = {
    state: scenario.requested === 'default' ? 'prompt' : scenario.requested,
    _listeners: [],
    addEventListener(type, fn) {
        if (type === 'change') this._listeners.push(fn);
    },
    removeEventListener(type, fn) {
        this._listeners = this._listeners.filter((f) => f !== fn);
    },
    _fire(state) {
        this.state = state;
        this._listeners.slice().forEach((fn) => fn());
    }
};

function makeSubscription() {
    return {
        endpoint: 'https://wns2-par02p.notify.windows.com/w/?token=abc',
        getKey: () => new Uint8Array([1, 2, 3]).buffer,
        unsubscribe: async () => true
    };
}

let existingSubscription = scenario.preexisting ? makeSubscription() : null;

let browserSubscribeCalls = 0;

const registrationStub = {
    pushManager: {
        subscribe: async () => {
            browserSubscribeCalls += 1;
            existingSubscription = makeSubscription();
            return existingSubscription;
        },
        getSubscription: async () => existingSubscription
    }
};

const navigatorStub = {
    userAgent:
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 ' +
        '(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36 Edg/152.0.0.0',
    platform: 'Win32',
    serviceWorker: {
        register: async () => registrationStub,
        getRegistration: async () => (scenario.preexisting ? registrationStub : undefined),
        ready: Promise.resolve(registrationStub)
    },
    permissions: {
        query: async (desc) => {
            if (desc && desc.name === 'notifications') return permissionStatus;
            throw new Error('unknown descriptor');
        }
    }
};

const windowStub = {
    t: undefined,
    PushManager: function PushManager() {},
    localStorage: {
        _v: {},
        getItem(k) {
            return Object.prototype.hasOwnProperty.call(this._v, k) ? this._v[k] : null;
        },
        setItem(k, v) {
            this._v[k] = String(v);
        }
    },
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    location: { reload: () => { calls.reloaded = true; } },
    DebugLogger: { error: (...a) => calls.errors.push(a.map(String).join(' ')) }
};

const sandbox = {
    console: { log() {}, warn() {}, error() {}, debug() {} },
    document: documentStub,
    window: windowStub,
    navigator: navigatorStub,
    Notification: NotificationStub,
    AbortController: function AbortController() {
        this.signal = {};
        this.abort = () => {};
    },
    fetch: async (url, opts) => {
        calls.fetch.push({ url: String(url), body: opts && opts.body });
        if (String(url).indexOf('vapid-public-key') !== -1) {
            return { ok: true, json: async () => ({ public_key: 'BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM' }) };
        }
        return { ok: true, status: 201, json: async () => ({ success: true }) };
    },
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    Uint8Array,
    TextEncoder,
    TextDecoder,
    Promise,
    JSON,
    Date,
    Math,
    Object,
    Array,
    String,
    Number,
    Boolean,
    Error,
    Set,
    Map
};
sandbox.globalThis = sandbox;
sandbox.self = sandbox;
sandbox.PushManager = function PushManager() {};

const source = fs.readFileSync(path.resolve(scriptPath), 'utf8');

function snapshot() {
    const btn = elements['btn-activate'];
    const help = elements['permission-help'];
    const status = elements['status-container'];
    return {
        case: testCase,
        buttonText: btn.textContent,
        buttonDisabled: btn.disabled,
        helpVisible: !help.classList.contains('hidden'),
        statusVisible: !status.classList.contains('hidden'),
        statusText: status.firstChild ? status.firstChild.textContent : '',
        subscribePosts: calls.fetch
            .filter((c) => c.url.indexOf('/api/v1/push/subscribe') !== -1)
            .length,
        browserSubscribeCalls,
        diagStages: calls.fetch
            .filter((c) => c.url.indexOf('/client-error') !== -1)
            .map((c) => {
                try {
                    return JSON.parse(c.body).stage;
                } catch (_e) {
                    return '?';
                }
            }),
        reloaded: !!calls.reloaded
    };
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 0));

(async () => {
    try {
        vm.createContext(sandbox);
        vm.runInContext(source, sandbox, { filename: 'security-optin.js' });
    } catch (err) {
        console.log(JSON.stringify({ loadError: String(err && err.message) }));
        process.exit(0);
    }

    const domReady = (documentListeners.DOMContentLoaded || [])[0];
    if (!domReady) {
        console.log(JSON.stringify({ error: 'no DOMContentLoaded listener registered' }));
        process.exit(0);
    }
    await domReady();

    if (testCase === 'already_subscribed') {
        console.log(JSON.stringify(snapshot()));
        process.exit(0);
    }

    const onClick = (elements['btn-activate']._listeners.click || [])[0];
    if (!onClick) {
        console.log(JSON.stringify({ error: 'no click listener registered' }));
        process.exit(0);
    }
    await onClick();
    await tick();

    const afterClick = snapshot();

    if (scenario.later) {
        NotificationStub.permission = scenario.later;
        permissionStatus._fire(scenario.later);
        for (let i = 0; i < 5; i++) await tick();
    }

    const final = snapshot();
    final.afterClick = {
        helpVisible: afterClick.helpVisible,
        buttonDisabled: afterClick.buttonDisabled,
        statusText: afterClick.statusText,
        subscribePosts: afterClick.subscribePosts
    };
    console.log(JSON.stringify(final));
    process.exit(0);
})();
