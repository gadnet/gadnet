'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');
const source = fs.readFileSync(
    path.join(root, 'router/api', 'static', 'js', 'credentials-device-enrol.js'), 'utf8'
);

class Node {
    constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.children = [];
        this.attrs = {};
        this.listeners = {};
        this.style = {};
        this.textContent = '';
        this.isConnected = true;
        this.disabled = false;
    }
    setAttribute(k, v) {
        this.attrs[k] = v;
        if (k === 'disabled') this.disabled = true;
        if (k === 'value') this.value = v;
    }
    set className(v) { this.attrs.class = v; }
    get className() { return this.attrs.class || ''; }
    appendChild(c) { this.children.push(c); return c; }
    replaceChildren(...cs) { this.children = cs; }
    addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); }
    async click() { for (const fn of this.listeners.click || []) await fn({}); }
    text() { return [this.textContent, ...this.children.map((c) => c.text())].join(' ').trim(); }
    find(pred) {
        if (pred(this)) return [this];
        return this.children.flatMap((c) => c.find(pred));
    }
}

const calls = [];
let stepUpDone = false;
let polls = 0;
const devices = [
    { mac: 'aa:bb:cc:dd:ee:01', name: 'Admin phone', zone: 'admin', zone_name: 'Admin', eligible: true },
    { mac: 'aa:bb:cc:dd:ee:02', name: 'Laptop', zone: 'trusted', zone_name: 'Trusted', eligible: false, reason: 'not_admin_zone' },
];

function respond(status, body) {
    return { ok: status < 400, status, json: async () => body };
}

async function fetchStub(url, options) {
    const method = (options && options.method) || 'GET';
    calls.push(method + ' ' + url);
    if (url === '/admin/api/webauthn/enrol-devices') return respond(200, { devices, ttl_seconds: 600 });
    if (url === '/admin/api/webauthn/device-enrol-link') {
        if (!stepUpDone) {
            return respond(401, { detail: { message: 'confirm', step_up_required: true, username: 'root' } });
        }
        return respond(201, {
            enrol_url: 'https://gadnet.lan:8445/auth/enrol/T',
            enrol_guided_url: 'http://onboarding.gadnet.lan/#enrol=T',
            expires_at: new Date(Date.now() + 600000).toISOString(),
            device_name: 'Admin phone',
        });
    }
    if (url.startsWith('/auth/webauthn/authenticate/begin')) return respond(200, { options: {} });
    if (url === '/auth/webauthn/authenticate/complete') {
        stepUpDone = true;
        return respond(200, { success: true });
    }
    if (url === '/admin/api/credentials') {
        polls += 1;
        const creds = [{ credential_id: 'old' }];
        if (polls > 2) creds.push({ credential_id: 'new', device_mac: 'aa:bb:cc:dd:ee:01', device_name: 'Admin phone' });
        return respond(200, { credentials: creds });
    }
    return respond(404, {});
}

const intervals = [];
const qrTexts = [];
const sandbox = {
    window: {},
    document: { cookie: 'csrf_token=abc', createElement: (t) => new Node(t), getElementById: () => null },
    fetch: fetchStub,
    navigator: { credentials: { get: async () => ({}) } },
    setInterval: (fn) => { intervals.push(fn); return intervals.length; },
    clearInterval: (id) => { intervals[id - 1] = null; },
    QRCode: Object.assign(function QRCode(_el, opts) { qrTexts.push(opts.text); }, { CorrectLevel: { M: 0 } }),
    Date,
    Math,
    String,
    Set,
    Object,
};
sandbox.window.WebAuthnUtils = {
    isSupported: () => true,
    prepareAuthenticationOptions: () => {},
    processAuthenticationResponse: () => ({}),
};
vm.runInNewContext(source, sandbox);

const flush = () => new Promise((r) => setImmediate(r));

(async () => {
    const host = new Node('div');
    const reloaded = [];
    const open = sandbox.window.GADNET.credentialsDeviceEnrol.attach(
        { loadCredentials: (force) => reloaded.push(force) }, host
    );
    open();
    for (let i = 0; i < 5; i++) await flush();
    const modal = host.children[0];
    const buttons = modal.find((n) => n.tagName === 'BUTTON' && n.attrs.class && n.attrs.class.startsWith('btn '));
    const out = {
        listText: modal.text(),
        buttons: buttons.map((b) => ({ disabled: b.disabled })),
    };
    await buttons[0].click();
    for (let i = 0; i < 5; i++) await flush();
    out.stepUpText = modal.text();
    const confirm = modal.find((n) => n.tagName === 'BUTTON' && n.attrs.class === 'btn btn-primary')[0];
    await confirm.click();
    for (let i = 0; i < 10; i++) await flush();
    out.codeText = modal.text();
    out.qr = qrTexts;
    for (let round = 0; round < 3; round++) {
        for (const fn of intervals.slice()) if (fn) await fn();
        for (let i = 0; i < 5; i++) await flush();
    }
    out.doneText = modal.text();
    out.reloaded = reloaded;
    out.liveIntervals = intervals.filter(Boolean).length;
    out.calls = calls;
    process.stdout.write(JSON.stringify(out));
})();
