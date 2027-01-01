'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

class Node {
    constructor(tag) { this.tag = tag; this.kids = []; this.attrs = {}; this.on = {}; this.hidden = false; this.isConnected = true; this.value = ''; }
    append(...kids) { this.kids.push(...kids); }
    after(node) { this.late = node; }
    replaceChildren(...kids) { this.kids = kids; }
    setAttribute(k, v) { this.attrs[k] = v; }
    addEventListener(k, fn) { this.on[k] = fn; }
    set textContent(v) { this.kids = [String(v)]; }
    get textContent() { return this.kids.map(k => (k instanceof Node ? k.textContent : String(k))).join(''); }
    all(test) { return this.kids.filter(k => k instanceof Node).flatMap(k => [...(test(k) ? [k] : []), ...k.all(test)]); }
    querySelector(tag) { return this.all(n => n.tag === tag)[0]; }
}
const win = {};
const source = fs.readFileSync(path.resolve(__dirname, '../../router/api/static/js/dashboard-hub-wizards.js'), 'utf8');
new Function('window', 'document', 'Node', 'Option', source)(
    win, { createElement: t => new Node(t), createTextNode: t => t }, Node,
    function Option(text, value) { const n = new Node('option'); n.textContent = text; n.value = value; return n; }
);
const W = win.GadnetHubWizards;
const settle = () => new Promise(resolve => setTimeout(resolve, 5));

const LAPTOP = { mac_address: 'AA:00:00:00:00:01', device_uuid: 'uuid-laptop', name: 'Laptop', owner: 'ola', zone: 'trusted' };
const TV = { mac_address: 'AA:00:00:00:00:02', name: 'TV', owner: null, zone: 'iot' };

function open(render, answers) {
    const calls = [];
    const reply = method => async (url, body) => {
        calls.push([method, url, body]);
        const answer = answers[`${method} ${url}`];
        if (answer instanceof Error) throw answer;
        return structuredClone(typeof answer === 'function' ? answer(body) : answer) || {};
    };
    const body = new Node('body');
    const state = {
        users: [{ username: 'ola', display_name: 'Ola', policy_roles: ['child'] }],
        zones: [{ zone_id: 'trusted' }, { zone_id: 'iot' }],
    };
    render({
        body, state, tr: (_pl, en) => en, toast() {}, zoneLabel: id => id, normalizeZoneId: id => id,
        householdDevices: () => [LAPTOP, TV], openPanelPage() {},
        api: { get: reply('GET'), put: reply('PUT'), post: reply('POST'), del: reply('DELETE') },
        switchButton(on, label, fn) { const n = new Node('switch'); n.attrs = { 'aria-checked': String(on), 'aria-label': label }; n.press = fn; return n; },
    });
    const control = name => body.all(n => n.attrs['aria-label'] === name)[0];
    return {
        calls, body, control,
        save: () => body.all(n => n.tag === 'button' && n.textContent === 'Save')[0],
        writes: () => calls.filter(([m]) => m !== 'GET'),
    };
}

const safeSearch = over => ({
    'GET /dns-filter/settings': { settings: { safe_search_device_uuids: ['gone-device'], safe_search_usernames: [], safe_search_zones: [], safe_search_roles: [], ...over } },
    'GET /dns-filter/policies?include_templates=false': { policies: [] },
    'GET /dns-filter/policy-assignments': { assignments: [] },
});

(async () => {
    let sheet = open(W.renderSafeSearchSheet, safeSearch());
    await settle();
    assert.equal(sheet.save().disabled, true, 'nothing to save yet');
    await sheet.control('TV').press();
    assert.equal(sheet.control('TV').attrs['aria-checked'], 'true');
    assert.deepEqual(sheet.writes(), [], 'nothing is sent before Save');
    await sheet.save().on.click();
    assert.deepEqual(sheet.writes(), [
        ['PUT', '/dns-filter/settings', { safe_search_router_wide: false, safe_search_youtube_strict: false, safe_search_device_uuids: ['gone-device', 'aa:00:00:00:00:02'] }],
        ['POST', '/dns-filter/apply-all', undefined],
    ]);

    sheet = open(W.renderSafeSearchSheet, safeSearch({ safe_search_device_uuids: ['aa:00:00:00:00:01'] }));
    await settle();
    assert.equal(sheet.control('Laptop').attrs['aria-checked'], 'true');
    await sheet.control('Laptop').press();
    await sheet.save().on.click();
    assert.deepEqual(sheet.writes()[0][2].safe_search_device_uuids, []);

    sheet = open(W.renderSafeSearchSheet, safeSearch());
    await settle();
    await sheet.control('Ola').press();
    assert.equal(sheet.control('Laptop').disabled, true);
    assert.equal(sheet.control('Laptop').attrs['aria-checked'], 'true');
    assert.equal(sheet.control('TV').disabled, false);
    sheet = open(W.renderSafeSearchSheet, {
        ...safeSearch(),
        'GET /dns-filter/policies?include_templates=false': { policies: [{ policy_id: 'p', enabled: true, safe_search: true }] },
        'GET /dns-filter/policy-assignments': { assignments: [{ policy_id: 'p', enabled: true, role: 'child' }] },
    });
    await settle();
    assert.equal(sheet.control('Ola').disabled, true);
    assert.equal(sheet.control('Laptop').disabled, true);

    sheet = open(W.renderSafeSearchSheet, { ...safeSearch(), 'POST /dns-filter/apply-all': new Error('wait 40 seconds') });
    await settle();
    await sheet.control('Whole home').press();
    await sheet.save().on.click();
    assert.match(sheet.body.textContent, /does not apply it yet.*wait 40 seconds/);
    assert.equal(sheet.save().disabled, false);

    sheet = open(W.renderAiAccessSheet, {
        'GET /ai-access': { rules: [
            { rule_id: 'r1', scope: 'user', target: 'ola', mode: 'block_all', enabled: true },
            { rule_id: 'r2', scope: 'zone', target: 'iot', mode: 'allow_selected', enabled: true },
        ] },
    });
    await settle();
    assert.equal(sheet.control('iot').value, 'own');
    assert.match(sheet.body.textContent, /Now: blocked \(Ola\)/, 'the laptop follows its owner');
    sheet.control('TV').value = 'block_all'; sheet.control('TV').on.change();
    sheet.control('Ola').value = ''; sheet.control('Ola').on.change();
    assert.deepEqual(sheet.writes(), []);
    await sheet.save().on.click();
    assert.deepEqual(sheet.writes(), [
        ['PUT', '/ai-access/rules', { scope: 'device', target: 'aa:00:00:00:00:02', mode: 'block_all', enabled: true }],
        ['DELETE', '/ai-access/rules/r1', undefined],
    ]);
    console.log('ok');
})().catch(err => { console.error(err); process.exit(1); });
