'use strict';
const fs = require('fs');
const path = require('path');

const SRC_PATH = process.argv[2]
    || path.resolve(__dirname, '..', '..', 'router/api', 'static', 'js', 'core', 'page-freshness.js');
const SRC = fs.readFileSync(SRC_PATH, 'utf8');

let pass = 0;
let fail = 0;
function ok(cond, msg) {
    if (cond) { pass++; } else { fail++; console.error('FAIL:', msg); }
}

const SLOT_ID = 'page-last-updated';

function makeSlot() {
    return {
        id: SLOT_ID,
        textContent: '',
        attrs: {},
        setAttribute(name, value) { this.attrs[name] = value; },
        getAttribute(name) { return name in this.attrs ? this.attrs[name] : null; },
        removeAttribute(name) { delete this.attrs[name]; },
    };
}

let slot = makeSlot();

function makeEventHub(extra) {
    const listeners = {};
    return Object.assign({
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        _dispatch(type) { (listeners[type] || []).slice().forEach((fn) => fn({ type })); },
    }, extra || {});
}

const doc = makeEventHub({
    hidden: false,
    getElementById(id) { return id === slot.id ? slot : null; },
    querySelector() { return slot; },
});

let tickFn = null;
const win = makeEventHub({
    document: doc,
    setInterval(fn) { tickFn = fn; return 1; },
    clearInterval() { tickFn = null; },
});

new Function('window', 'document', 'console', SRC)(win, doc, console);

const PF = win.PageFreshness;
ok(PF && typeof PF.reset === 'function', 'PageFreshness.reset is exported');

PF.mark();
ok(slot.textContent.length > 0, 'mark() paints the freshness line');
ok(typeof tickFn === 'function', 'mark() arms the shared tick');

const previousText = slot.textContent;
slot = makeSlot();
win._dispatch('admin:page-ready');
tickFn();
ok(slot.textContent === '', 'tick does not paint the previous stamp into the new slot');
ok(slot.getAttribute('datetime') === null, 'no datetime carried over the navigation');
ok(previousText !== '', 'sanity: the previous page had been stamped');

PF.mark();
ok(slot.textContent.length > 0, 'the destination page can stamp its own slot');

slot = makeSlot();
const payloadTs = Date.now() - 100000;
PF.markFrom({ stale: false, ageSeconds: 100, ts: payloadTs });
ok(
    slot.getAttribute('datetime') === new Date(payloadTs).toISOString(),
    'markFrom stamps the payload timestamp on the fresh branch'
);
ok(slot.getAttribute('data-stale') === null, 'the fresh branch carries no stale flag');

slot = makeSlot();
const staleTs = Date.now() - 400000;
PF.markFrom({ stale: true, ageSeconds: 400, ts: staleTs });
ok(
    slot.getAttribute('datetime') === new Date(staleTs).toISOString(),
    'markStale stamps the payload timestamp'
);
ok(slot.getAttribute('data-stale') === 'true', 'the stale branch sets data-stale');

slot = makeSlot();
const before = Date.now();
PF.markFrom(undefined);
const stamped = Date.parse(slot.getAttribute('datetime'));
ok(stamped >= before, 'markFrom() with no meta falls back to the current time');

PF.markStale(undefined, staleTs);
PF.markFailed(undefined, true);
ok(slot.getAttribute('datetime') === new Date(staleTs).toISOString(), 'a failed refresh keeps the displayed data timestamp');
ok(slot.textContent.includes('Could not update') && !slot.textContent.includes('refreshing'), 'a failed refresh clears the pending label');
tickFn();
ok(slot.textContent.includes('Could not update'), 'the failure label survives a tick');
PF.mark();
ok(slot.getAttribute('data-freshness-error') === null, 'a successful refresh clears the failure flag');
ok(!slot.textContent.includes('Could not update'), 'a successful refresh clears the failure label');

console.log(pass + ' passed, ' + fail + ' failed');
process.exit(fail === 0 ? 0 : 1);
