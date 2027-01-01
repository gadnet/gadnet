const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
let JSDOM;
try { ({ JSDOM } = require('jsdom')); }
catch { ({ JSDOM } = require(path.resolve(__dirname, '../../../gadnet-browser/node_modules/jsdom'))); }
const root = path.resolve(__dirname, '../..');
const tick = () => new Promise(resolve => setImmediate(resolve));

function setup({ configFailure = false, passwordFailure = false, stationsFailure = false, setupAp = false, qrSuccess = false } = {}) {
    const html = fs.readFileSync(path.join(root, 'router/api/templates/wifi.html'), 'utf8')
        .replace(/\{%[\s\S]*?%\}/g, '').replace(/\{\{[\s\S]*?\}\}/g, 'Text');
    const dom = new JSDOM(html, { url: 'https://admin.gadnet.lan/', runScripts: 'outside-only' });
    const w = dom.window;
    const calls = [], errors = [];
    const current = { ssid: 'Existing network', channel: 11, security_mode: 'wpa2_wpa3', hidden: true, max_clients: 24, country_code: 'PL' };
    const defaults = { channels_2ghz: [1, 6, 11], security_modes: [{ value: 'wpa2_wpa3', label: 'WPA2/WPA3' }] };
    w.FocusTrap = class { activate() {} deactivate() {} };
    w.GadnetLogger = { error() {}, warn() {}, debug() {} };
    w.Toast = { error: message => errors.push(message), info() {} };
    w.GadnetAuth = { apiCall: async endpoint => {
        calls.push(endpoint);
        if (endpoint === '/wifi/config') {
            if (configFailure) throw new Error('offline');
            return { configured: true, config: current };
        }
        if (endpoint === '/wifi/defaults') return defaults;
        if (endpoint === '/wifi/client-link') return { via_wifi: false };
        if (endpoint === '/wifi/password') {
            if (passwordFailure) throw new Error('offline');
            return { password: 'Existing-password-123' };
        }
        throw new Error('Unexpected request: ' + endpoint);
    } };
    w.APIClient = { get: async endpoint => {
        calls.push(endpoint);
        if (endpoint === '/wifi/status') return { status: { ...current, service_active: true, config_exists: true, mode: setupAp ? 'setup_ap' : 'normal' } };
        if (endpoint === '/wifi/stations') {
            if (stationsFailure) throw new Error('offline');
            return { stations: [] };
        }
        if (endpoint === '/wifi/qr-code') {
            if (qrSuccess) return { qr_image: 'data:image/png;base64,AA==', ssid: current.ssid };
            throw new Error('No QR in this test');
        }
        if (endpoint === '/wifi/password') {
            if (passwordFailure) throw new Error('offline');
            return { password: 'Existing-password-123' };
        }
        throw new Error('Unexpected status request');
    } };
    let init;
    w.registerPageBootstrap = (_, start) => { init = start; };
    w.console.error = () => {};
    for (const file of ['admin-wifi.js', 'admin-wifi-modal-bridge.js', 'wifi-page.js']) {
        w.eval(fs.readFileSync(path.join(root, 'router/api/static/js', file), 'utf8'));
    }
    init();
    return { dom, w, calls, errors };
}

test('current-network button opens populated settings and keeps the existing password', async () => {
    const { dom, w, calls } = setup();
    try {
        await tick();
        const button = w.document.getElementById('wifi-page-edit-current');
        assert.equal(button.disabled, false);
        button.click();
        await tick();
        const form = w.document.getElementById('wifi-config-form');
        assert.ok(form);
        assert.equal(w.document.getElementById('wifi-modal-title').textContent, 'Current network settings');
        assert.equal(form.querySelector('#wifi-ssid').value, 'Existing network');
        assert.equal(form.querySelector('#wifi-password').value, 'Existing-password-123');
        assert.equal(form.querySelector('#wifi-password').type, 'password');
        assert.equal(form.querySelector('#wifi-channel').value, '11');
        assert.equal(form.querySelector('#wifi-hidden').checked, true);
        assert.ok(calls.includes('/wifi/password'));
        assert.ok(!calls.includes('/wifi/generate-credentials'));
    } finally {
        w.document.querySelector('.wifi-modal')?.remove();
        await tick();
        dom.window.close();
    }
});

for (const failure of ['configFailure', 'passwordFailure']) {
    test('failed ' + failure + ' does not open an empty creation form', async () => {
        const { dom, w, errors } = setup({ [failure]: true });
        try {
            await tick();
            w.document.getElementById('wifi-page-edit-current').click();
            await tick();
            assert.equal(w.document.querySelector('.wifi-modal'), null);
            assert.ok(errors.length);
        } finally { dom.window.close(); }
    });
}

test('setup AP does not offer editing a permanent network', async () => {
    const { dom, w, calls } = setup({ setupAp: true });
    try {
        await tick();
        assert.equal(w.document.getElementById('wifi-page-edit-current').disabled, true);
        assert.ok(!calls.includes('/wifi/password'));
    } finally {
        w.document.querySelector('.wifi-modal')?.remove();
        await tick();
        dom.window.close();
    }
});

test('Create network opens blank fields without reading the current password', async () => {
    const { dom, w, calls } = setup();
    try {
        await tick();
        w.document.getElementById('wifi-page-configure').click();
        await tick();
        assert.ok(w.document.querySelector('.wifi-modal'));
        assert.equal(w.document.getElementById('wifi-modal-title').textContent, 'Create a new network');
        assert.equal(w.document.getElementById('wifi-ssid').value, '');
        assert.equal(w.document.getElementById('wifi-password').value, '');
        assert.ok(!calls.includes('/wifi/password'));
    } finally {
        w.document.querySelector('.wifi-modal')?.remove();
        await tick();
        dom.window.close();
    }
});

test('overview keeps QR below settings and reveals the password only on request', async () => {
    const { dom, w, calls } = setup({ qrSuccess: true });
    try {
        await tick();
        assert.ok(w.document.querySelector('#wifi-page-status .wifi-settings-grid'));
        assert.equal(w.document.getElementById('wifi-sharing-card').hidden, false);
        assert.ok(w.document.querySelector('#wifi-page-sharing .wifi-sharing-qr'));
        assert.equal(calls.filter(p => p === '/wifi/password').length, 0);
        const button = w.document.getElementById('btn-reveal-wifi-password');
        const password = w.document.getElementById('wifi-password-display');
        assert.equal(password.hidden, true);
        button.click();
        await tick();
        assert.equal(password.textContent, 'Existing-password-123');
        assert.equal(password.hidden, false);
        button.click();
        assert.equal(password.hidden, true);
        assert.equal(password.textContent, '');
        assert.equal(calls.filter(p => p === '/wifi/password').length, 1);
        assert.ok(w.document.getElementById('wifi-stations'));
    } finally { dom.window.close(); }
});

test('QR failure leaves password access available', async () => {
    const { dom, w } = setup();
    try {
        await tick();
        assert.equal(w.document.getElementById('wifi-sharing-card').hidden, false);
        assert.match(w.document.getElementById('wifi-page-sharing').textContent, /QR code unavailable/);
        w.document.getElementById('btn-reveal-wifi-password').click();
        await tick();
        assert.equal(w.document.getElementById('wifi-password-display').hidden, false);
    } finally { dom.window.close(); }
});

test('refresh removes a revealed password', async () => {
    const { dom, w } = setup();
    try {
        await tick();
        w.document.getElementById('btn-reveal-wifi-password').click();
        await tick();
        w.document.getElementById('wifi-page-refresh').click();
        await tick();
        assert.equal(w.document.getElementById('wifi-password-display').hidden, true);
        assert.equal(w.document.getElementById('wifi-password-display').textContent, '');
    } finally { dom.window.close(); }
});

test('station read failure shows an error rather than claiming no devices are connected', async () => {
    const { dom, w } = setup({ stationsFailure: true });
    try {
        await tick();
        assert.equal(w.document.getElementById('wifi-stations-error').hidden, false);
        assert.equal(w.document.getElementById('wifi-stations-empty').hidden, true);
        assert.equal(w.document.querySelector('#wifi-stations .skeleton-card-content'), null);
        w.APIClient.get = async endpoint => endpoint === '/wifi/stations' ? { stations: [] } : {};
        w.document.getElementById('wifi-page-refresh').click();
        await tick();
        assert.equal(w.document.getElementById('wifi-stations-error').hidden, true);
        assert.equal(w.document.getElementById('wifi-stations-empty').hidden, false);
    } finally { dom.window.close(); }
});

test('refresh waits for both reads, bypasses the station cache and prevents duplicate clicks', async () => {
    const { dom, w } = setup();
    try {
        await tick();
        let finishStations;
        let stationReads = 0;
        w.APIClient.get = async (endpoint, options) => {
            if (endpoint === '/wifi/stations') {
                stationReads++;
                assert.equal(options.swrKey, 'wifi:stations:resp');
                assert.equal(options.swrForce, true);
                return new Promise(resolve => { finishStations = resolve; });
            }
            return {};
        };
        const button = w.document.getElementById('wifi-page-refresh');
        button.click();
        button.click();
        await tick();
        assert.equal(stationReads, 1);
        assert.equal(button.disabled, true);
        assert.equal(button.getAttribute('aria-busy'), 'true');
        finishStations({ stations: [] });
        await tick();
        assert.equal(button.disabled, false);
        assert.equal(button.hasAttribute('aria-busy'), false);
    } finally { dom.window.close(); }
});
