'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const scripts = path.join(__dirname, '../../router/api/static/js');
const source = fs.readFileSync(path.join(scripts, 'admin-switches.js'), 'utf8');
const routerSource = fs.readFileSync(path.join(scripts, 'admin-ports.js'), 'utf8');
const catalogue = require('../../router/api/static/data/i18n/pl/messages.json');

class Element {
    constructor(tag, attributes = {}, children = []) {
        Object.assign(this, attributes);
        this.tagName = tag.toUpperCase();
        this.children = children.filter(Boolean);
        this.classes = new Set((this.class || '').split(' ').filter(Boolean));
        this.classList = {
            add: (name) => this.classes.add(name),
            remove: (name) => this.classes.delete(name),
            contains: (name) => this.classes.has(name),
        };
        this.events = new Map();
    }

    addEventListener(event, handler) {
        this.events.set(event, handler);
    }

    async dispatch(event) {
        await this.events.get(event)?.({ currentTarget: this, preventDefault() {} });
    }

    set className(value) { this.classes = new Set(value.split(' ').filter(Boolean)); }
    getAttribute(key) { return this[key]; }
    setAttribute(key, value) { this[key] = value; }
    append(...children) { this.children.push(...children); }
    showModal() { this.open = true; }
    close() { this.open = false; return this.dispatch('close'); }
    focus(options) { this.focusOptions = options; }
    scrollIntoView(options) { this.scrollOptions = options; }
    remove() {}

    find(predicate) {
        if (predicate(this)) return this;
        for (const child of this.children) {
            const found = child.find(predicate);
            if (found) return found;
        }
        return null;
    }

    appendChild(child) {
        this.children.push(child);
    }

    replaceChildren(...children) {
        this.children = children;
    }

    allText() {
        return [this.text, this.textContent, ...this.children.map((child) => child.allText())].filter(Boolean).join(' ');
    }
}

function translate(key, fallback, params = {}) {
    return (catalogue[key] || fallback).replace(/\{(\w+)\}/g, (_, part) => String(params[part]));
}

function loadRouterKit(document) {
    document.createElement = (tag) => new Element(tag);
    const window = { t: translate, registerPageBootstrap() {} };
    vm.runInNewContext(routerSource, { window, document });
    return window.GadnetPortsKit;
}

async function renderPanel({
    vlanMode = false, linkError = null, vlanError = 'no 802.1Q VLAN table', refusal = 'uplink_unknown', save,
    observed = [], telemetry = false, snmp = false, snapshot = null, statusGate = null, reconnecting = false,
} = {}) {
    const elements = new Map([
        ['ports-topology-router', new Element('button', { 'aria-controls': 'ports-device-router' })],
        ['ports-device-router', new Element('section')],
    ]);
    const getElementById = (id) => {
        if (elements.has(id)) return elements.get(id);
        for (const root of elements.values()) {
            const found = root.find((el) => el.id === id);
            if (found) return found;
        }
        elements.set(id, new Element('div'));
        return elements.get(id);
    };
    const list = getElementById('switches-list');
    let firstCards;
    list.replaceChildren = function (...children) {
        if (!firstCards) firstCards = children;
        this.children = children;
    };
    const document = { readyState: 'complete', getElementById, body: new Element('body'), querySelector: () => null };
    const toasts = [];
    const requests = [];
    let timer;
    let reconnectTimer;
    let speed = '1G';
    let transmitted = 42;
    const cacheWrites = [];
    const window = { InstantCache: {
        hydrate(key, render, options) {
            assert.equal(key, 'ports:switches');
            assert.equal(options.storage, 'session');
            if (snapshot) render(snapshot);
        },
        store(key, payload, options) {
            assert.equal(key, 'ports:switches');
            assert.equal(options.storage, 'session');
            cacheWrites.push(payload);
        },
    }, GadnetPortsKit: {
        ...loadRouterKit(document),
        el: (tag, attributes, children) => new Element(tag, attributes, children),
        tr: translate,
        showToast: (text) => toasts.push(text),
        send: async (method, url, payload) => {
            requests.push({ method, url });
            if (method === 'POST') return save(payload);
            if (!url.endsWith('/overview') && statusGate) await statusGate;
            return { data: url.endsWith('/overview') ? {
                vlan_mode: vlanMode,
                reconnecting,
                switches: [{
                    mac: '50:C7:BF:12:34:56',
                    ip: '10.42.6.217',
                    manufacturer: snmp ? 'MikroTik' : 'TP-Link',
                    model: snmp ? 'CRS' : 'TL-SG105E',
                    ports: 5,
                    connected: true,
                    uses_password: !snmp,
                    router_port: { name: 'lan2', uplink: vlanMode ? 'trunk' : 'flat', role: 'lan' },
                    uplink: { refusal, effective: refusal ? null : 1 },
                }],
                zones: [{ vlan_id: 30, name: 'IoT' }],
                observed_switches: observed,
            } : {
                connected: !linkError,
                error: linkError,
                vlan_error: vlanError,
                vlans: vlanError ? [] : [{ vlan_id: 30, ports: [{ port: 2, tagged: false }] }],
                port_status: [{ port: 1, state: 'up', speed: '100M' }, { port: 2, state: 'up', speed, duplex: 'full', ...(telemetry ? {
                    enabled: true, autonegotiation: true, flow_control_configured: false,
                    flow_control_active: false, lag_group: 0,
                    packets: { tx_good: transmitted, tx_bad: 0, rx_good: 99, rx_bad: 3 },
                } : {}), ...(snmp ? {
                    speed_mbps: 10000, interface_name: 'ether2', enabled: true,
                    interface_counters: { rx_octets: '9007199254740993', tx_octets: null, rx_errors: 0, tx_discards: 4 },
                } : {}) }, { port: 3, state: 'down' }],
            } };
        },
    } };
    vm.runInNewContext(source, {
        window, document,
        setInterval: (callback) => { timer = callback; return 1; },
        setTimeout: (callback) => { reconnectTimer = callback; return 2; },
        clearTimeout: () => { reconnectTimer = null; },
    });
    async function poll(newSpeed, sent = transmitted) {
        speed = newSpeed;
        transmitted = sent;
        timer();
        await new Promise(setImmediate);
    }
    await new Promise(setImmediate);
    async function finishReconnect() {
        reconnecting = false;
        assert.ok(reconnectTimer);
        const callback = reconnectTimer;
        reconnectTimer = null;
        callback();
        await new Promise(setImmediate);
        assert.equal(reconnectTimer, null);
    }
    return { list, document, toasts, requests, poll, cacheWrites, firstCards, finishReconnect };
}

test('shows last switch readings during a live refresh and enables changes only after revalidation', async () => {
    const {cacheWrites} = await renderPanel({vlanMode: true, vlanError: null, refusal: null});
    let release;
    const statusGate = new Promise((resolve) => { release = resolve; });
    const panel = await renderPanel({
        vlanMode: true, vlanError: null, refusal: null, snapshot: cacheWrites.at(-1), statusGate,
    });
    assert.match(panel.list.allText(), /100 Mb\/s/);
    assert.match(panel.document.getElementById('switches-live').textContent, /Ostatni zapisany odczyt/);
    assert.equal(panel.list.find(node => node.text === 'Synchronizuj VLAN-y stref').disabled, true);
    assert.equal(panel.requests.length, 2);
    assert.equal(panel.cacheWrites.length, 0);

    release();
    await new Promise(setImmediate);
    assert.doesNotMatch(panel.document.getElementById('switches-live').textContent, /Ostatni zapisany odczyt/);
    assert.equal(panel.list.find(node => node.text === 'Synchronizuj VLAN-y stref').disabled, false);
    assert.equal(panel.cacheWrites.length, 1);
});

test('first visit paints switch chassis before waiting for the hardware status', async () => {
    let release;
    const statusGate = new Promise((resolve) => { release = resolve; });
    const {list} = await renderPanel({statusGate});
    assert.match(list.allText(), /TP-Link TL-SG105E/);
    assert.doesNotMatch(list.allText(), /100 Mb\/s/);
    release();
    await new Promise(setImmediate);
    assert.match(list.allText(), /100 Mb\/s/);
});

test('loads known switch ports while discovery runs and refreshes when it completes', async () => {
    const panel = await renderPanel({ reconnecting: true });
    assert.match(panel.list.allText(), /100 Mb\/s/);
    assert.equal(panel.requests.length, 2);
    await panel.finishReconnect();
    assert.equal(panel.requests.length, 4);
});

test('flat mode shows links without prompting for a VLAN uplink', { timeout: 1000 }, async () => {
    const text = (await renderPanel()).list.allText();
    assert.match(text, /Podłączony do portu routera lan2\./);
    assert.match(text, /100 Mb\/s/);
    assert.match(text, /1 Gb\/s/);
    assert.doesNotMatch(text, /VLAN table|Nie udało się odczytać tabeli|Switch nie odpowiedział|Router nie wie, który port/);
});

test('VLAN mode identifies an unreadable VLAN table separately from link state', { timeout: 1000 }, async () => {
    const text = (await renderPanel({ vlanMode: true })).list.allText();
    assert.match(text, /Nie udało się odczytać tabeli VLAN/);
    assert.match(text, /Router nie wie, który port/);
    assert.match(text, /1 Gb\/s/);
    assert.doesNotMatch(text, /Switch nie odpowiedział/);
});

test('a real port status error is still visible in flat mode', { timeout: 1000 }, async () => {
    const text = (await renderPanel({ linkError: 'timeout' })).list.allText();
    assert.match(text, /Switch nie odpowiedział: timeout/);
});

test('clicking a port keeps the switch and socket elements in place', async () => {
    const { list } = await renderPanel({ vlanError: null });
    const card = list.children[0];
    const port = (n) => card.find((element) => element.id === 'switch-port-50C7BF123456-' + n);
    const first = port(1);
    const second = port(2);
    await first.dispatch('click');
    await second.dispatch('click');
    assert.equal(list.children[0], card);
    assert.equal(port(1), first);
    assert.equal(port(2), second);
    assert.equal(first['aria-pressed'], 'false');
    assert.equal(second['aria-pressed'], 'true');
    const details = card.find((element) => element.id === second['aria-controls']);
    assert.match(details.allText(), /1 Gb\/s.*Pełny dupleks.*VLAN 30/);
    assert.ok(details.find((element) => element.href === '/admin/zones'));
    assert.equal(details.find((element) => element.tagName === 'SELECT'), null);
    await second.dispatch('click');
    assert.equal(details.allText(), '');
});

test('switch port offers zone assignment when the router and uplink allow it', async () => {
    const { list } = await renderPanel({ vlanMode: true, vlanError: null, refusal: null });
    const port = list.find((element) => element.id === 'switch-port-50C7BF123456-2');
    await port.dispatch('click');
    const details = list.find((element) => element.id === port['aria-controls']);
    assert.ok(details.find((element) => element.tagName === 'SELECT'));
    assert.match(details.allText(), /IoT.*VLAN 30/);
});

test('login keeps the form open on failure and confirms only a successful save', async () => {
    const attempts = [];
    const { list, document, toasts } = await renderPanel({ save: (credentials) => {
        attempts.push(credentials);
        if (attempts.length === 1) {
            throw Object.assign(new Error('unavailable'), { code: 'switch.error.credentials_storage' });
        }
    } });
    const trigger = list.find((element) => element.tagName === 'BUTTON' && element.text === catalogue['switches.password']);
    const finished = trigger.dispatch('click');
    const dialog = document.body.children[0];
    assert.doesNotMatch(dialog.children[0].class, /card-glass/);
    dialog.find((element) => element.name === 'password').value = ' exact password ';
    const form = dialog.children[0];
    await form.dispatch('submit');
    assert.equal(dialog.open, true);
    assert.equal(attempts[0].password, ' exact password ');
    assert.match(form.allText(), /router nie zapisał danych logowania/);
    assert.equal(toasts.length, 0);
    await form.dispatch('submit');
    await finished;
    assert.equal(dialog.open, false);
    assert.match(toasts[0], /Dane logowania zapisane/);
});

test('topology groups switches by router uplink and links to the corresponding device', async () => {
    const { list, document } = await renderPanel({ observed: [
        { mac: '50:C7:BF:12:34:57', name: 'Observed A', router_port: 'lan2' },
        { mac: '50:C7:BF:12:34:58', name: 'Observed B', router_port: 'lan3' },
        { mac: '50:C7:BF:12:34:59', name: 'Observed C' },
    ] });
    const [attached, unknown] = document.getElementById('ports-topology-branches').children;
    assert.equal(attached.children.length, 2);
    assert.match(attached.children[0].allText(), /lan2.*TL-SG105E.*Observed A/);
    assert.match(attached.children[1].allText(), /lan3.*Observed B/);
    assert.match(unknown.allText(), /Nieustalone połączenie.*Observed C/);
    for (const suffix of ['56', '57', '58', '59']) {
        const id = 'ports-device-switch-50c7bf1234' + suffix;
        const node = document.getElementById('ports-topology-branches').find((el) => el['aria-controls'] === id);
        assert.equal(node.tagName, 'BUTTON');
        const device = list.find((el) => el.id === id);
        assert.equal(device.tagName, 'ARTICLE');
        assert.equal(device.tabindex, '-1');
    }
});

test('topology scrolls and focuses devices without requesting or redrawing ports', async () => {
    const { list, document, requests, poll, firstCards } = await renderPanel();
    const requestCount = requests.length;
    const switchCard = list.children[0];
    const switchId = switchCard.id;
    const findChassis = (card) => card.find((el) => el.classList.contains('switch-chassis'));
    const chassis = findChassis(switchCard);
    assert.ok(findChassis(firstCards[0]).classList.contains('is-entering'));
    assert.ok(!chassis.classList.contains('is-entering'));

    const routerNode = document.getElementById('ports-topology-router');
    const routerCard = document.getElementById('ports-device-router');
    const switchNode = document.getElementById('ports-topology-branches').find((el) => el['aria-controls'] === switchId);
    await routerNode.dispatch('click');
    assert.equal(routerCard.scrollOptions.block, 'start');
    assert.ok(routerCard.classList.contains('is-topology-target'));
    await switchNode.dispatch('click');
    await switchNode.dispatch('click');
    assert.equal(switchCard.scrollOptions.block, 'start');
    assert.equal(switchCard.focusOptions.preventScroll, true);
    assert.ok(switchCard.classList.contains('is-topology-target'));
    assert.ok(!routerCard.classList.contains('is-topology-target'));
    assert.equal(requests.length, requestCount);
    assert.equal(list.children[0], switchCard);
    assert.equal(findChassis(switchCard), chassis);

    await poll('100M');
    const updated = list.children[0];
    assert.ok(updated.classList.contains('is-topology-target'));
    assert.ok(!findChassis(updated).classList.contains('is-entering'));
    assert.match(updated.allText(), /100 Mb\/s/);
    await switchNode.dispatch('click');
    assert.equal(updated.scrollOptions.block, 'start');
});

test('flat mode shows live settings and refreshes counters without redrawing sockets', async () => {
    const { list, poll } = await renderPanel({ telemetry: true });
    const card = list.children[0];
    const port = card.find((el) => el.id === 'switch-port-50C7BF123456-2');
    await port.dispatch('click');
    const detail = card.find((el) => el.id === port['aria-controls']);
    assert.match(detail.allText(), /Port włączony Wł\..*Autonegocjacja.*Wył\..*Brak grupy/);
    const rx = detail.find((el) => el.classList.contains('port-traffic-rx'));
    const tx = detail.find((el) => el.classList.contains('port-traffic-tx'));
    assert.match(rx.allText(), /Odbiór.*Poprawne pakiety 99.*błędne 3/);
    assert.match(tx.allText(), /Wysyłanie.*Poprawne pakiety 42.*błędne 0/);
    await poll('1G', 43);
    assert.equal(list.children[0], card);
    assert.equal(detail.find((el) => el.id?.endsWith('-tx_good')).textContent, '43');
});

test('the same diagram renders an SNMP switch and preserves 64-bit counters', async () => {
    const { list } = await renderPanel({ snmp: true });
    const port = list.find((el) => el.id === 'switch-port-50C7BF123456-2');
    await port.dispatch('click');
    const detail = list.find((el) => el.id === port['aria-controls']);
    assert.match(detail.allText(), /ether2.*10 Gb\/s/);
    const rx = detail.find((el) => el.classList.contains('port-traffic-rx'));
    const tx = detail.find((el) => el.classList.contains('port-traffic-tx'));
    assert.match(rx.allText().replace(/[,\u00a0\u202f]/g, ''), /Bajty 9007199254740993/);
    assert.match(rx.allText(), /Błędy pakietów 0/);
    assert.match(tx.allText(), /Odrzucone pakiety 4/);
    assert.doesNotMatch(tx.allText(), /Bajty|Poprawne pakiety/);
});

test('router and switch diagrams share a socket layout with optional traffic arrows', () => {
    const kit = loadRouterKit({});
    const diagram = kit.portDiagram({
        name: 'LAN',
        interfaceName: 'eth1',
        link: '1 Gb/s',
        duplex: 'full',
        active: true,
        start: kit.portFactGroup('Interfejs', [['MTU', 1500]], true),
        end: kit.portFactGroup('Adapter', [['Sterownik', 'r8152']], true),
    });
    assert.match(diagram.allText(), /LAN.*eth1.*1 Gb\/s.*Pełny dupleks.*Interfejs.*1500.*Adapter.*r8152/);
    assert.ok(diagram.find((el) => el.classList.contains('port-socket')));
    assert.ok(diagram.find((el) => el.classList.contains('port-diagram-side-start')));
    assert.ok(diagram.find((el) => el.classList.contains('port-diagram-side-end')));
    assert.equal(diagram.find((el) => el.classList.contains('port-diagram-arrow')), null);
});

test('VLAN sync stays visible and disabled until the table and uplink are ready', async () => {
    const syncButton = (list) => list.find((el) => el.tagName === 'BUTTON' && el.text === catalogue['switches.sync']);
    const withoutUplink = (await renderPanel({ vlanMode: true, vlanError: null })).list;
    assert.equal(syncButton(withoutUplink).disabled, true);
    const withoutTable = (await renderPanel({ vlanMode: true, refusal: null })).list;
    assert.equal(syncButton(withoutTable).disabled, true);
    for (const snmp of [false, true]) {
        const ready = (await renderPanel({ vlanMode: true, vlanError: null, refusal: null, snmp })).list;
        assert.equal(syncButton(ready).disabled, false);
    }
    assert.equal(syncButton((await renderPanel()).list), null);
});
