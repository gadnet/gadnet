'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

class Node {
    constructor(tag) { this.tag = tag; this.kids = []; this.attrs = {}; this.on = {}; this.dataset = {}; this.isConnected = true; }
    append(...kids) { this.kids.push(...kids); }
    replaceChildren(...kids) { this.kids = kids.filter(k => k !== null); }
    setAttribute(k, v) { this.attrs[k] = v; }
    addEventListener(k, fn) { this.on[k] = fn; }
    get textContent() { return this.kids.map(k => (k instanceof Node ? k.textContent : String(k))).join(''); }
    all(test) { return this.kids.filter(k => k instanceof Node).flatMap(k => [...(test(k) ? [k] : []), ...k.all(test)]); }
}
const win = {};
const doc = { documentElement: { lang: 'en' }, createElement: t => new Node(t), createTextNode: t => t };
for (const name of ['anomaly-workspace.js', 'dashboard-hub-wizards.js']) {
    const source = fs.readFileSync(path.resolve(__dirname, '../../router/api/static/js', name), 'utf8');
    new Function('window', 'document', 'Node', source)(win, doc, Node);
}
const settle = () => new Promise(resolve => setTimeout(resolve, 5));
const event = (id, mac, tier1, extra = {}) => ({
    id, type: 'network_anomaly', severity: 'medium', resolved: false, detected_at: '2026-12-20T10:00:00Z',
    description: 'raw text', metadata: { tier1, subject: mac ? { kind: 'device', mac, label: mac } : { kind: 'router', label: 'router' } }, ...extra,
});
const LONG = { rule: 'new_destination_long_session', metric: 'session_minutes', observed: 95 };

async function open(alerts, failId = null, exceptions = [], review = null) {
    const body = new Node('body');
    const seen = { quiet: [], closed: [], counts: [], profiles: [], toasts: [] };
    win.GadnetHubWizards.renderNetworkEventsSheet({
        body, tr: (_pl, en) => en, toast: t => seen.toasts.push(t), formatWhen: () => 'then', openPanelPage() {},
        state: { devices: [{ mac_address: 'AA:00:00:00:00:01', name: 'Laptop' }] },
        setOpenEvents: n => seen.counts.push(n),
        openProfile: (...args) => seen.profiles.push(args),
        api: {
            get: async url => {
                if (url.endsWith('/review')) {
                    if (review) return review;
                    throw new Error('no review');
                }
                return structuredClone(url === '/anomaly/exceptions' ? { exceptions } : alerts);
            },
            del: async url => { exceptions = exceptions.filter(r => !url.endsWith(`/${r.id}`)); },
            post: async (url, body) => {
                if (url.endsWith('/exception')) {
                    seen.quiet.push([url, body]);
                    return;
                }
                const id = /^\/anomaly\/alerts\/(.+)\/resolve$/.exec(url)[1];
                if (id === failId) throw new Error('router said no');
                alerts = alerts.filter(a => a.id !== id);
                seen.closed.push(id);
            },
        },
    });
    await settle();
    const cards = () => body.all(n => n.tag === 'section');
    const press = async (node, label) => {
        const button = node.all(n => n.tag === 'button' && n.textContent === label)[0];
        await button.on.click({ currentTarget: button });
        await settle();
    };
    return { body, seen, cards, press };
}

(async () => {
    const sheet = await open([
        event('a', 'aa:00:00:00:00:01', LONG),
        event('b', 'aa:00:00:00:00:01', LONG),
        event('c', null, {}),
        event('d', 'aa:00:00:00:00:09', { rule: 'port_scan', observed: 42 }),
        event('old', null, {}, { resolved: true }),
    ]);
    assert.deepEqual(sheet.seen.counts, [4]);
    assert.equal(sheet.cards().length, 3);
    assert.match(sheet.cards()[0].textContent, /^Check first.*A device is probing the network: aa:00:00:00:00:09/);
    assert.match(sheet.cards()[1].textContent, /times: 2.*Laptop/);
    for (const card of sheet.cards()) {
        assert.match(card.textContent, /What to do: \S/);
        assert.doesNotMatch(card.textContent, /raw text/);
    }
    await sheet.press(sheet.cards()[1], 'Show the device and traffic');
    assert.deepEqual(sheet.seen.profiles, [['device', 'AA:00:00:00:00:01']]);

    await sheet.press(sheet.cards()[1], 'Checked, close');
    assert.deepEqual(sheet.seen.closed, ['a', 'b']);
    assert.equal(sheet.seen.counts.at(-1), 2);
    await sheet.press(sheet.body, 'Close all');
    assert.equal(sheet.seen.counts.at(-1), 0);
    assert.match(sheet.body.textContent, /Nothing to check/);

    const refused = await open([event('x', null, {})], 'x');
    await refused.press(refused.body, 'Checked, close');
    assert.deepEqual(refused.seen.toasts, ['router said no']);
    assert.equal(refused.cards().length, 1);

    assert.deepEqual((await open([])).seen.counts, [0]);

    const info = event('i', 'aa:00:00:00:00:01', LONG);
    info.metadata.level = 'info';
    info.metadata.level_reason = 'muted';
    const calm = await open([info]);
    assert.deepEqual(calm.seen.counts, [0]);
    assert.match(calm.body.textContent, /No event needs your attention\..*For information \(1\)/);
    assert.equal(calm.body.all(n => n.className?.includes('hub-event-who')).length, 0);
    const folded = calm.body.all(n => n.className?.includes('hub-event-info'))[0];
    folded.on.toggle();
    assert.match(folded.textContent, /Muted by you.*Laptop/);
    assert.doesNotMatch(folded.textContent, /Do not warn me about this/);

    const muting = await open([event('m', 'aa:00:00:00:00:01', LONG), event('n', 'aa:00:00:00:00:01', LONG)]);
    await muting.press(muting.body, '7 days');
    assert.deepEqual(muting.seen.quiet, [['/anomaly/alerts/m/exception', { kind: 'mute', days: 7 }]]);
    assert.deepEqual(muting.seen.closed, ['m', 'n']);
    assert.match(muting.seen.toasts[0], /for information/);

    const review = share => ({ verdict: 'check', reasons: [], facts: { destinations: { items: [{ name: 'example.org', share }] } } });
    const trusting = await open([event('t', 'aa:00:00:00:00:01', LONG)], null, [], review(0.9));
    await trusting.press(trusting.body, 'Trust example.org');
    assert.deepEqual(trusting.seen.quiet[0][1], { kind: 'trust', days: null, destination: 'example.org' });
    const spread = await open([event('t', 'aa:00:00:00:00:01', LONG)], null, [], review(0.2));
    assert.doesNotMatch(spread.body.textContent, /Trust example/);

    const attack = await open([event('p', 'aa:00:00:00:00:09', { rule: 'port_scan', observed: 42 })]);
    assert.doesNotMatch(attack.body.textContent, /Do not warn me about this/);

    assert.doesNotMatch((await open([event('u', null, {})])).body.textContent, /Do not warn me about this/);

    const listed = await open([], null, [{ id: 'e1', kind: 'mute', subject: 'aa:00:00:00:00:01', signals: ['internet_upload'], until: null }]);
    assert.match(listed.body.textContent, /Muted: large internet upload.*Laptop.*always/);
    await listed.press(listed.body, 'Warn again');
    assert.doesNotMatch(listed.body.textContent, /Muted and trusted/);
})().catch(err => { console.error(err); process.exit(1); });
