'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

class Node {
    constructor(tag) { this.tag = tag; this.kids = []; this.attrs = {}; this.on = {}; this.isConnected = true; this.value = ''; }
    append(...kids) { this.kids.push(...kids); }
    replaceChildren(...kids) { this.kids = kids; }
    remove() { this.isConnected = false; }
    focus() {}
    setAttribute(k, v) { this.attrs[k] = v; }
    addEventListener(k, fn) { this.on[k] = fn; }
    set textContent(v) { this.kids = [String(v)]; }
    get textContent() { return this.kids.map(k => (k instanceof Node ? k.textContent : String(k))).join(''); }
    all(test) { return this.kids.filter(k => k instanceof Node).flatMap(k => [...(test(k) ? [k] : []), ...k.all(test)]); }
}
const win = { location: { reload() {} } };
const passkey = { asked: [] };
win.WebAuthnUtils = {
    isSupported: () => true,
    prepareAuthenticationOptions: options => options,
    processAuthenticationResponse: credential => credential,
};
const nav = { credentials: { get: async () => ({ id: 'key' }) } };
const fetchStub = async url => {
    passkey.asked.push(url);
    return { ok: true, status: 200, json: async () => ({ success: true, options: {} }) };
};
const load = file => new Function('window', 'document', 'Node', 'Option', 'navigator', 'fetch',
    fs.readFileSync(path.resolve(__dirname, '../../router/api/static/js', file), 'utf8'))(
    win, { createElement: t => new Node(t), createTextNode: t => t }, Node,
    function Option(text, value) { const n = new Node('option'); n.textContent = text; n.value = value; return n; }, nav, fetchStub);
load('dashboard-hub-wizards.js');
load('dashboard-hub-settings.js');
const { SHEETS } = win.GadnetHubSettings;
const settle = () => new Promise(resolve => setTimeout(resolve, 5));

async function open(id, answers) {
    const calls = [];
    const reply = method => async (url, body) => {
        calls.push([method, url, body]);
        const answer = answers[`${method} ${url}`];
        const value = typeof answer === 'function' ? answer(body) : answer;
        if (value instanceof Error) throw value;
        return structuredClone(value) || {};
    };
    const body = new Node('body');
    const ctx = {
        body, state: {}, tr: (_pl, en) => en, toast() {}, zoneLabel: z => z, formatWhen: String, householdDevices: () => [],
        openPanelPage() {}, openSetting() {}, csrfToken: () => 't', setAssistant() {}, refreshAll: async () => {},
        updateSummary: () => ({ text: '' }), backupSummary: () => ({ text: '' }),
        api: { get: reply('GET'), put: reply('PUT'), post: reply('POST'), del: reply('DELETE') },
        switchButton(on, label, fn) { const n = new Node('switch'); n.attrs = { 'aria-label': label, on }; n.press = fn; return n; },
    };
    SHEETS[id].render(ctx);
    await settle();
    const press = async label => {
        const button = body.all(n => n.tag === 'button' && n.textContent === label).at(-1);
        assert.ok(button, `no button "${label}" in: ${body.textContent}`);
        await button.on.click();
        await settle();
    };
    return { body, press, inputs: () => body.all(n => n.tag === 'input' || n.tag === 'select'), writes: () => calls.filter(([m]) => m !== 'GET') };
}

const stepUp = () => Object.assign(new Error('Confirm it is you'), { stepUp: 'admin' });

(async () => {
    for (const [id, sheet] of Object.entries(SHEETS)) {
        assert.equal(sheet.title.length, 2, id);
        assert.equal(typeof sheet.render, 'function', id);
    }

    let sheet = await open('power', { 'GET /system/control/status': { ready_to_power_off: false } });
    await sheet.press('Restart');
    assert.deepEqual(sheet.writes(), []);
    await sheet.press('Cancel');
    assert.deepEqual(sheet.writes(), []);

    const wifi = {
        'GET /wifi/config': { configured: true, config: { ssid: 'Dom', password: '********', channel: 11, hidden: true, max_clients: 30, country_code: 'PL' } },
        'GET /wifi/password': { password: 'old-password' },
    };
    sheet = await open('wifi-settings', wifi);
    const [ssid, password] = sheet.inputs();
    password.value = 'short';
    await sheet.press('Save');
    password.value = 'old-password';
    ssid.value = 'Łódź';
    await sheet.press('Save');
    ssid.value = 'Dom';
    await sheet.press('Save');
    assert.deepEqual(sheet.writes(), [], 'bad or unchanged values are not sent');
    ssid.value = 'Nowa';
    await sheet.press('Save');
    assert.deepEqual(sheet.writes(), [], 'asks before disconnecting everyone');
    await sheet.press('Yes, change the Wi-Fi');
    assert.deepEqual(sheet.writes(), [['PUT', '/wifi/config', {
        ssid: 'Nowa', password: 'old-password', channel: 11, hidden: true, country_code: 'PL', max_clients: 30,
    }]]);
    sheet = await open('wifi-settings', { ...wifi, 'PUT /wifi/config': new TypeError('Failed to fetch') });
    sheet.inputs()[0].value = 'Nowa';
    await sheet.press('Save');
    await sheet.press('Yes, change the Wi-Fi');
    assert.match(sheet.body.textContent, /The connection dropped/);

    let proofs = 0;
    sheet = await open('recovery', {
        'GET /admin/escrow/status': { escrowed: true },
        'GET /verify-admin-access': { username: 'admin' },
        'POST /admin/generate-recovery-seed': () => (proofs++ ? { data: { seed_words: ['one', 'two'] } } : stepUp()),
    });
    await sheet.press('Create the phrase');
    assert.equal(proofs, 0);
    await sheet.press('Show the words');
    assert.doesNotMatch(sheet.body.textContent, /onetwo/);
    await sheet.press('Confirm with passkey');
    assert.deepEqual(passkey.asked, ['/auth/webauthn/authenticate/begin?username=admin', '/auth/webauthn/authenticate/complete']);
    assert.match(sheet.body.textContent, /onetwo/);
    await sheet.press('I have written them down');
    assert.doesNotMatch(sheet.body.textContent, /onetwo/, 'the words leave the page');

    const printer = { device_mac: 'aa:00:00:00:00:01', device_name: 'Printer', zone_id: 'iot', is_active: true, printer_target: false, printer_consumer: false };
    sheet = await open('printer', {
        'GET /printing/status': { mode: 'audit' },
        'GET /printing/devices?candidates=true': { devices: [printer] },
        'PUT /printing/devices/aa%3A00%3A00%3A00%3A00%3A01/capability': new Error('refused'),
    });
    const [role] = sheet.inputs();
    role.value = '10';
    await role.on.change();
    assert.deepEqual(sheet.writes()[0][2], { printer_target: true, printer_consumer: false });
    assert.equal(role.value, '00');
    assert.match(sheet.body.textContent, /refused/);

    sheet = await open('provider', { 'GET /ports': { wan: 'eth0', ports: [], wan_config: { mode: 'pppoe', pppoe_user: 'u', pppoe_password_set: true, pppoe_mtu: 1480 } } });
    await sheet.press('Save');
    assert.deepEqual(sheet.writes(), []);
    await sheet.press('Yes, change it');
    assert.equal(sheet.writes()[0][1], '/ports/wan/config');
    assert.equal(sheet.writes()[0][2].pppoe_password, '');
    assert.equal(sheet.writes()[0][2].pppoe_mtu, 1480);
    process.exit(0);
})().catch(error => { console.error(error); process.exit(1); });
