'use strict';
const fs = require('fs');
const path = require('path');

const SRC_PATH = process.argv[2]
    || path.resolve(__dirname, '..', '..', 'router/api', 'static', 'js', 'audit-logs.js');
const SRC = fs.readFileSync(SRC_PATH, 'utf8');

let pass = 0;
let fail = 0;
function ok(cond, msg) {
    if (cond) { pass++; } else { fail++; console.error('FAIL:', msg); }
}
function contains(haystack, needle, msg) {
    ok(String(haystack).indexOf(needle) !== -1,
        `${msg} (got: ${JSON.stringify(String(haystack).slice(0, 200))})`);
}

function makeEl(tag) {
    const el = {
        tagName: tag,
        children: [],
        _own: '',
        className: '',
        value: '',
        hidden: false,
        disabled: false,
        dataset: {},
        attrs: {},
        style: {},
        _listeners: {},
        classList: {
            _set: new Set(),
            add(n) { this._set.add(n); },
            remove(n) { this._set.delete(n); },
            contains(n) { return this._set.has(n); },
            toggle(n, force) {
                const on = force === undefined ? !this._set.has(n) : !!force;
                if (on) { this._set.add(n); } else { this._set.delete(n); }
                return on;
            },
        },
        appendChild(child) { this.children.push(child); return child; },
        replaceChildren() { this.children = []; this._own = ''; },
        setAttribute(k, v) { this.attrs[k] = v; },
        removeAttribute(k) { delete this.attrs[k]; },
        addEventListener(type, fn) {
            (this._listeners[type] = this._listeners[type] || []).push(fn);
        },
        _fire(type, ev) {
            return Promise.all(
                (this._listeners[type] || []).map((fn) => fn(ev || { type, preventDefault() {} }))
            );
        },
        querySelector() { return null; },
        querySelectorAll() { return []; },
    };
    Object.defineProperty(el, 'textContent', {
        get() { return el._own + el.children.map((c) => c.textContent).join(''); },
        set(v) { el._own = String(v); el.children = []; },
    });
    return el;
}

const IDS = [
    'audit-refresh', 'audit-limit', 'audit-prev', 'audit-next', 'audit-page-info',
    'audit-loading', 'audit-empty', 'audit-error', 'audit-error-detail',
    'audit-table', 'audit-tbody', 'audit-table-live', 'audit-events-list',
    'audit-filter-form', 'filter-clear', 'filter-status', 'filter-event',
    'filter-source', 'filter-destination', 'filter-time-start', 'filter-time-end',
    'filter-exclude-event', 'filter-exclude-status', 'audit-count',
    'audit-active-filters', 'audit-clear-inline',
];

let dom = {};
function buildDom() {
    const next = {};
    IDS.forEach((id) => { next[id] = makeEl('div'); });
    next['audit-limit'].value = '50';
    dom = next;
}

const doc = {
    getElementById(id) {
        return Object.prototype.hasOwnProperty.call(dom, id) ? dom[id] : null;
    },
    createElement(tag) { return makeEl(tag); },
    createTextNode(text) { const node = makeEl('#text'); node.textContent = text; return node; },
    createDocumentFragment() { return makeEl('#fragment'); },
    querySelectorAll() { return []; },
    addEventListener() {},
    readyState: 'complete',
};

const store = new Map();
const localStorage = {
    getItem(k) { return store.has(k) ? store.get(k) : null; },
    setItem(k, v) { store.set(k, String(v)); },
    removeItem(k) { store.delete(k); },
};

let capturedInit = null;
const requests = [];
let nextPayload = null;
let deferredReads = null;

const win = {
    localStorage,
    registerPageBootstrap(key, init) { if (key === 'audit-logs') capturedInit = init; },
    APIClient: {
        get(url) {
            requests.push(url);
            if (String(url).indexOf('event-types') !== -1) {
                return Promise.resolve({ event_types: ['api_access', 'auth_failure'] });
            }
            if (deferredReads) return new Promise((resolve) => deferredReads.push(resolve));
            return Promise.resolve(nextPayload);
        },
    },
};

new Function('window', 'document', 'console', 'localStorage', 'setTimeout',
    'clearTimeout', 'setInterval', 'clearInterval', SRC)(
    win, doc, { info() {}, warn() {}, error() {}, log() {} }, localStorage,
    (fn) => setTimeout(fn, 0), (id) => clearTimeout(id), () => 1, () => {});

ok(typeof capturedInit === 'function', 'audit page registered its bootstrap');

function drain(rounds) {
    let p = Promise.resolve();
    for (let i = 0; i < (rounds || 12); i++) {
        p = p.then(() => new Promise((r) => setTimeout(r, 0)));
    }
    return p;
}

function payload(extra) {
    return Object.assign({
        logs: [],
        total: 0,
        limit: 50,
        offset: 0,
        hidden: 0,
        excluded_events: [],
        excluded_default: [],
        truncated: false,
        scanned: 0,
    }, extra || {});
}

const AUTH_ROW = {
    attempt_id: 'a-1',
    record_kind: 'auth_attempt',
    event_type: 'auth_failure',
    severity: 'medium',
    outcome: 'failure',
    username: 'admin',
    ip_address: '192.0.2.11',
    auth_method: 'password',
    failure_reason: 'invalid_password',
    user_agent: 'curl/8.5.0',
    correlation_id: 'corr-1',
    request_id: 'req-1',
    timestamp: '2026-09-02T11:00:00+00:00',
    chained: false,
    additional_context: { attempts_in_window: 3 },
};

async function boot(data) {
    buildDom();
    store.clear();
    requests.length = 0;
    nextPayload = data;
    await capturedInit({});
    await drain();
}

(async function run() {
    await boot(payload());
    const first = requests.filter((u) => u.indexOf('event-types') === -1)[0];
    ok(first === '/admin/api/audit/logs?limit=50&offset=0',
        '1: default view URL is byte-identical (got ' + first + ')');
    ok(first.indexOf('exclude_events') === -1,
        '1: default view sends no exclude_events - the server applies its default');

    await boot(payload({ logs: [AUTH_ROW], total: 1 }));
    const body = dom['audit-tbody'];
    const dataRow = body.children[0];
    const cells = dataRow.children;
    contains(cells[2].textContent, 'Auth Failure', '2: auth row shows an event name');
    contains(cells[3].textContent, 'Medium', '2: auth row shows a readable severity badge');
    contains(cells[4].textContent, 'admin', '2: source cell shows the user');
    contains(cells[4].textContent, '192.0.2.11', '2: source cell shows the IP');
    const icon = cells[2].children[0].children.filter((c) => c.tagName === 'img')[0];
    ok(!!icon, '2: failure outcome renders an icon, not an emoji');
    ok(icon && String(icon.src).indexOf('/icons/16/x.png') !== -1,
        '2: the failure icon is the PNG asset, not a glyph');

    dataRow._fire('click');
    await drain(2);
    const detail = body.children[1].children[0].textContent;
    contains(detail, 'corr-1', '3: detail panel exposes the correlation id');
    contains(detail, 'req-1', '3: detail panel exposes the request id');
    contains(detail, 'curl/8.5.0', '3: detail panel exposes the user agent');
    contains(detail, 'invalid_password', '3: detail panel exposes the failure reason');
    contains(detail, 'Not chained', '3: says an auth row is outside the hash chain');
    contains(detail, 'attempts_in_window',
        '3: additional_context renders (auth rows have no `details`)');

    await boot(payload({
        logs: [AUTH_ROW], total: 1, hidden: 42, excluded_events: ['api_access'],
        excluded_default: ['api_access'],
    }));
    contains(dom['audit-count'].textContent, '42',
        '4: the counter states how many rows were hidden');
    contains(dom['filter-exclude-event'].value, 'api_access',
        '4: the operator default is shown in the field that controls it');
    contains(dom['audit-active-filters'].textContent, 'api_access',
        '4: a chip names the excluded event type');
    requests.length = 0;
    nextPayload = payload({ logs: [AUTH_ROW], total: 1, hidden: 42,
        excluded_events: ['api_access'], excluded_default: ['api_access'] });
    await dom['audit-refresh']._fire('click');
    await drain();
    const afterSeed = requests.filter((u) => u.indexOf('event-types') === -1).pop();
    ok(afterSeed === '/admin/api/audit/logs?limit=50&offset=0',
        '4: a seeded default does not change the request URL (got ' + afterSeed + ')');

    requests.length = 0;
    nextPayload = payload({ logs: [AUTH_ROW], total: 1 });
    const hideChip = dom['audit-active-filters'].children.find(function (c) {
        return c.dataset.filter === 'filter-exclude-event';
    });
    ok(!!hideChip, '5: the hidden-events chip carries a remove control');
    await hideChip.children[0]._fire('click');
    await drain();
    const afterShowAll = requests.filter((u) => u.indexOf('event-types') === -1).pop();
    contains(afterShowAll, 'exclude_events=',
        '5: removing the chip sends an explicit empty exclusion');
    const remembered = JSON.parse(store.get('gadnet_audit_hidden_filters') || '{}');
    ok(remembered['filter-exclude-event'] === '',
        '5: the choice to hide nothing is remembered for this browser');

    await boot(payload({
        logs: [AUTH_ROW], total: 500, truncated: true, scanned: 2000,
    }));
    contains(dom['audit-page-info'].textContent, '500+',
        '6: a capped total is rendered as N+, not as an exact figure');
    contains(dom['audit-count'].textContent, '500+',
        '6: the counter says the same, rather than presenting a floor as exact');
    ok(!!dom['audit-count'].attrs.title,
        '6: the + is explained rather than left as a bare symbol');
    ok(dom['audit-next'].disabled === false,
        '6: Next stays usable while the scan is capped');

    await boot(payload({ logs: [AUTH_ROW], total: 1 }));
    ok(dom['audit-count'].textContent.indexOf('hidden') === -1,
        '7: no hidden tally when nothing was hidden');
    ok(dom['audit-active-filters'].children.length === 0,
        '7: no filter chips when no filter is set');

    deferredReads = [];
    dom['filter-event'].value = 'old_event';
    await dom['audit-filter-form']._fire('submit');
    dom['filter-event'].value = 'new_event';
    await dom['audit-filter-form']._fire('submit');
    ok(deferredReads.length === 2, '8: two filter requests are in flight');
    deferredReads[1](payload({ logs: [Object.assign({}, AUTH_ROW, { event_type: 'new_event' })], total: 1 }));
    await drain(2);
    deferredReads[0](payload({ logs: [Object.assign({}, AUTH_ROW, { event_type: 'old_event' })], total: 1 }));
    await drain(2);
    contains(dom['audit-tbody'].textContent, 'New Event', '8: newest filter result stays visible');
    ok(!dom['audit-tbody'].textContent.includes('Old Event'), '8: previous result cannot repaint the table');

    deferredReads = null;
    const traffic = {
        event_type: 'security.traffic_destinations_viewed', severity: 'medium',
        username: 'admin', ip_address: '192.0.2.11', event_id: 'traffic-1', chained: true,
        details: { device_mac: null, direction: 'both', limit: 5, hours: 24,
            types: ['internet', 'local', 'router'], source: 'devices', count_returned: 5 }
    };
    await boot(payload({ logs: [traffic], total: 1 }));
    let trafficCell = dom['audit-tbody'].children[0].children[2];
    contains(trafficCell.textContent, 'Viewed traffic destinations', '9: monitoring read has a human title');
    contains(trafficCell.textContent, 'All devices', '9: null MAC means all devices');
    contains(trafficCell.textContent, 'Returned 5 results', '9: count is not dropped after the first five keys');
    ok(!trafficCell.textContent.includes('Internet, Local network, Router'), '9: long query stays out of the table');
    await dom['audit-tbody'].children[0]._fire('click');
    const trafficDetail = dom['audit-tbody'].children[1].textContent;
    contains(trafficDetail, 'Last 24 h', '9: query period is visible in details');
    contains(trafficDetail, 'Upload and download', '9: both directions explained in details');
    contains(trafficDetail, 'Internet, Local network, Router', '9: types are readable in details, not an ellipsis');
    contains(trafficDetail, 'does not indicate a detected threat', '9: read access is explained');
    contains(trafficDetail, 'security.traffic_destinations_viewed', '9: raw event type remains available');
    contains(trafficDetail, 'traffic-1', '9: original audit identifier remains available');
    contains(trafficDetail, 'Results returned:5', '9: detail labels explain the numbers');
    const trafficActions = dom['audit-tbody'].children[0].children[5];
    const trafficHide = trafficActions.children.find((c) => c.className === 'audit-event-hide');
    ok(dom['audit-tbody'].children[0].children.length === 6, '9: hide action is the last table column');
    ok(trafficHide.dataset.eventType === traffic.event_type, '9: hiding still uses the exact stored event type');

    await boot(payload({ logs: [Object.assign({}, traffic, {
        details: JSON.stringify({ device_mac: null, source: 'router', hours: null, count_returned: 0, limit: 5 })
    })], total: 1 }));
    trafficCell = dom['audit-tbody'].children[0].children[2];
    contains(trafficCell.textContent, 'Router traffic', '10: router-only query has the correct scope');
    await dom['audit-tbody'].children[0]._fire('click');
    contains(dom['audit-tbody'].children[1].textContent, 'Entire retained history', '10: null hours means retained history');
    contains(trafficCell.textContent, 'Returned 0 results', '10: zero results are not hidden');
    ok(!trafficCell.textContent.includes('All devices'), '10: router traffic is not described as all devices');

    await boot(payload({ logs: [Object.assign({}, traffic, { details: {} })], total: 1 }));
    ok(!dom['audit-tbody'].children[0].textContent.includes('All devices'), '11: missing scope remains unknown');
    ok(!dom['audit-tbody'].children[0].textContent.includes('Returned'), '11: missing count remains unknown');

    const ech = {
        event_type: 'dns_ech_observed', severity: 'low', username: 'system', chained: true,
        details: { source_ip: '192.168.1.9', destination_ip: '142.250.130.83', outer_sni: 'mail.google.com' },
        destination_geoip: { country_code: 'US', country_name: 'United States' }
    };
    await boot(payload({ logs: [ech], total: 1 }));
    contains(dom['audit-tbody'].children[0].textContent, 'Destination country (GeoIP):United States',
        'destination country appears in the audit row preview');
    await dom['audit-tbody'].children[0]._fire('click');
    contains(dom['audit-tbody'].children[1].textContent, 'Destination country (GeoIP):United States',
        'destination country appears separately from the original details');

    const plCatalog = JSON.parse(fs.readFileSync(path.resolve(__dirname,
        '../../router/api/static/data/i18n/pl/messages.json'), 'utf8'));
    win.t = (key) => plCatalog[key] || key;
    await boot(payload({ logs: [traffic], total: 1 }));
    contains(dom['audit-tbody'].textContent, 'Wyświetlono cele ruchu sieciowego', '12: Polish title is translated');
    contains(dom['audit-tbody'].textContent, 'Zwrócono 5 wyników', '12: Polish summary fills the count placeholder');
    await dom['audit-tbody'].children[0]._fire('click');
    contains(dom['audit-tbody'].textContent, 'Ostatnie 24 godz.', '12: Polish detail summary fills the period placeholder');
    delete win.t;

    console.log(`${pass} passed, ${fail} failed`);
    process.exit(fail === 0 ? 0 : 1);
})().catch((err) => {
    console.error('harness crashed:', err);
    process.exit(1);
});
