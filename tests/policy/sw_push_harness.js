'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const swPath = process.argv[2];
const testCase = process.argv[3] || 'valid';

const calls = {
    showNotification: [],
    fetch: [],
    errors: [],
    openWindow: [],
    focused: [],
    notificationClosed: false,
    subscribed: []
};

function makeSubscription(endpoint, p256dh, auth) {
    return {
        endpoint,
        options: { userVisibleOnly: true, applicationServerKey: 'APP-SERVER-KEY' },
        getKey(name) {
            const value = name === 'auth' ? auth : p256dh;
            return new TextEncoder().encode(value).buffer;
        }
    };
}

function makeSubscriptionChangeEvent(oldSub, newSub) {
    const event = {
        oldSubscription: oldSub,
        newSubscription: newSub,
        waitUntil(p) {
            event._pending = p;
        }
    };
    return event;
}

let openClients = [];

function makePushEvent(payloadText) {
    const event = {
        waitUntil(p) {
            event._pending = p;
        }
    };
    if (payloadText !== null) {
        event.data = {
            arrayBuffer() {
                return new TextEncoder().encode(payloadText).buffer;
            }
        };
    }
    return event;
}

function makeNotificationEvent(data, action) {
    const event = {
        action: action || '',
        notification: {
            data,
            close() {
                calls.notificationClosed = true;
            }
        },
        waitUntil(p) {
            event._pending = p;
        }
    };
    return event;
}

const listeners = {};

const sandbox = {
    console: { log() {}, warn() {}, error() {}, debug() {} },
    TextDecoder,
    TextEncoder,
    Uint8Array,
    URL,
    Set,
    Map,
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
    setTimeout,
    clearTimeout,
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    crypto: { subtle: {} },
    caches: {
        open: async () => ({
            match: async () => undefined,
            put: async () => {},
            addAll: async () => {},
            keys: async () => []
        }),
        keys: async () => [],
        delete: async () => true,
        match: async () => undefined
    },
    clients: {
        openWindow: async (url) => {
            calls.openWindow.push(String(url));
        },
        matchAll: async () => openClients
    },
    fetch: async (url, opts) => {
        calls.fetch.push({ url: String(url), body: opts && opts.body });
        return { ok: true, status: 202, json: async () => ({}) };
    },
    indexedDB: undefined
};

sandbox.self = {
    __SW_VERSION: 'test',
    addEventListener(type, fn) {
        (listeners[type] = listeners[type] || []).push(fn);
    },
    skipWaiting: async () => {},
    location: { hostname: 'admin.gadnet.local', origin: 'https://admin.gadnet.local' },
    registration: {
        showNotification: async (title, options) => {
            calls.showNotification.push({ title, options });
        },
        pushManager: {
            subscribe: async (options) => {
                calls.subscribed.push(options);
                return makeSubscription(
                    'https://wns2-by3p.notify.windows.com/w/?token=NEW',
                    'new-p256dh',
                    'new-auth'
                );
            },
            getSubscription: async () => null
        },
        scope: 'https://admin.gadnet.local/'
    },
    clients: sandbox.clients,
    caches: sandbox.caches
};
sandbox.globalThis = sandbox;
sandbox.window = undefined;

const source = fs.readFileSync(path.resolve(swPath), 'utf8');

(async () => {
    try {
        vm.createContext(sandbox);
        vm.runInContext(source, sandbox, { filename: 'sw.js' });
    } catch (err) {
        console.log(JSON.stringify({ loadError: String(err && err.message) }));
        process.exit(0);
    }

    if (testCase.startsWith('click-')) {
        const clickListeners = listeners.notificationclick || [];
        if (!clickListeners.length) {
            console.log(
                JSON.stringify({ error: 'no notificationclick listener registered' })
            );
            process.exit(0);
        }

        let data = {};
        let action = '';
        switch (testCase) {
            case 'click-deeplink':
                data = { url: '/faq/fraud-alert?rule=abc' };
                break;
            case 'click-absolute-url':
                data = { url: 'https://evil.example/phish' };
                break;
            case 'click-protocol-relative-url':
                data = { url: '//evil.example/phish' };
                break;
            case 'click-backslash-url':
                data = { url: '/faq\\..\\..\\etc' };
                break;
            case 'click-no-url':
                data = {};
                break;
            case 'click-view-action-no-url':
                action = 'view';
                break;
            case 'click-dismiss':
                action = 'dismiss';
                data = { url: '/faq/fraud-alert' };
                break;
            case 'click-existing-tab':
                data = { url: '/faq/fraud-alert' };
                openClients = [
                    {
                        url: 'https://admin.gadnet.local/faq/fraud-alert',
                        focus() {
                            calls.focused.push(this.url);
                            return this;
                        }
                    }
                ];
                break;
            default:
                break;
        }

        const clickEvent = makeNotificationEvent(data, action);
        for (const fn of clickListeners) fn(clickEvent);
        if (clickEvent._pending) {
            try {
                await clickEvent._pending;
            } catch (err) {
                calls.errors.push(String(err && err.message));
            }
        }

        console.log(
            JSON.stringify({
                openWindow: calls.openWindow,
                focused: calls.focused,
                notificationClosed: calls.notificationClosed,
                errors: calls.errors
            })
        );
        process.exit(0);
    }

    if (testCase.startsWith('rekey-')) {
        const rekeyListeners = listeners.pushsubscriptionchange || [];
        if (!rekeyListeners.length) {
            console.log(
                JSON.stringify({
                    error: 'no pushsubscriptionchange listener registered'
                })
            );
            process.exit(0);
        }

        const oldSub = makeSubscription(
            'https://wns2-by3p.notify.windows.com/w/?token=OLD',
            'old-p256dh',
            'old-auth'
        );

        let event;
        switch (testCase) {
            case 'rekey-no-old':
                event = makeSubscriptionChangeEvent(null, null);
                break;
            case 'rekey-resubscribe':
                event = makeSubscriptionChangeEvent(oldSub, null);
                break;
            default:
                event = makeSubscriptionChangeEvent(
                    oldSub,
                    makeSubscription(
                        'https://wns2-by3p.notify.windows.com/w/?token=NEW',
                        'new-p256dh',
                        'new-auth'
                    )
                );
        }

        for (const fn of rekeyListeners) fn(event);
        if (event._pending) {
            try {
                await event._pending;
            } catch (err) {
                calls.errors.push(String(err && err.message));
            }
        }

        console.log(
            JSON.stringify({
                fetch: calls.fetch,
                subscribed: calls.subscribed,
                errors: calls.errors
            })
        );
        process.exit(0);
    }

    const pushListeners = listeners.push || [];
    if (!pushListeners.length) {
        console.log(JSON.stringify({ error: 'no push listener registered' }));
        process.exit(0);
    }

    let payload;
    switch (testCase) {
        case 'no-data':
            payload = null;
            break;
        case 'not-json':
            payload = 'this is not json';
            break;
        case 'hostile-fields':
            payload = JSON.stringify({
                title: 'Alert',
                body: 'ok',
                receipt_id: 'rcpt-abc',
                onclick: 'evil()',
                renotify: true
            });
            break;
        default:
            payload = JSON.stringify({
                title: 'GADNET test notification',
                body: 'If you can read this, push delivery is working.',
                receipt_id: 'rcpt-abc'
            });
    }

    const event = makePushEvent(payload);
    for (const fn of pushListeners) fn(event);
    if (event._pending) {
        try {
            await event._pending;
        } catch (err) {
            calls.errors.push(String(err && err.message));
        }
    }

    console.log(
        JSON.stringify({
            showNotification: calls.showNotification,
            fetch: calls.fetch,
            errors: calls.errors,
            eventHadRequest: Object.prototype.hasOwnProperty.call(event, 'request'),
            eventHadHeaders: Object.prototype.hasOwnProperty.call(event, 'headers')
        })
    );
})();
