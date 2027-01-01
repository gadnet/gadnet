'use strict';
const fs = require('fs');
const path = require('path');

const SRC_PATH = process.argv[2]
    || path.resolve(__dirname, '..', '..', 'router/api', 'static', 'js', 'core', 'page-bootstrap.js');
const SRC = fs.readFileSync(SRC_PATH, 'utf8');

let pass = 0;
let fail = 0;
function ok(cond, msg) {
    if (cond) { pass++; } else { fail++; console.error('FAIL:', msg); }
}

const cleared = new Set();
const live = new Set();
const realSetInterval = global.setInterval;
const realClearInterval = global.clearInterval;
const spySetInterval = function () {
    const id = realSetInterval(() => {}, 1e9);
    live.add(id);
    return id;
};
const spyClearInterval = function (id) {
    cleared.add(id);
    live.delete(id);
    return realClearInterval(id);
};
global.setInterval = spySetInterval;
global.clearInterval = spyClearInterval;

function makeEventHub(extra) {
    const listeners = {};
    return Object.assign({
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        removeEventListener(type, fn) {
            if (listeners[type]) { listeners[type] = listeners[type].filter((f) => f !== fn); }
        },
        _dispatch(type, detail) {
            (listeners[type] || []).slice().forEach((fn) => fn({ type, detail }));
        },
        _count(type) {
            return (listeners[type] || []).length;
        },
    }, extra || {});
}
const win = makeEventHub();
const doc = makeEventHub({ readyState: 'complete' });

new Function('window', 'document', 'console', 'setInterval', 'clearInterval', SRC)(
    win, doc, console, spySetInterval, spyClearInterval
);
ok(typeof win.registerPageBootstrap === 'function', 'registerPageBootstrap defined');

function ready(page) { win._dispatch('admin:page-ready', { page }); }

const singleton = spySetInterval();
let aInterval = null;
const esA = { closed: false, close() { this.closed = true; } };
win.registerPageBootstrap('A', function (ctx) {
    aInterval = ctx.setInterval(() => {}, 1000);
    ctx.trackEventSource(esA);
});
ok(live.has(aInterval), 'A interval armed on register');
ready('B');
ok(cleared.has(aInterval), 'A interval cleared on nav-away');
ok(esA.closed === true, 'A EventSource closed on nav-away');
ok(!cleared.has(singleton), 'window singleton interval NOT cleared');

let cInterval = null;
win.registerPageBootstrap('C', function (ctx) {
    cInterval = ctx.setInterval(() => {}, 1000);
    throw new Error('boom after arming');
});
ok(live.has(cInterval), 'C interval armed before throw');
ready('D');
ok(cleared.has(cInterval), 'C interval cleared despite throwing init');

const armed = [];
win.registerPageBootstrap('E', function (ctx) {
    armed.push(ctx.setInterval(() => {}, 1000));
});
ready('E');
ok(armed.length === 2, 'E bootstrap re-ran on revisit');
ok(cleared.has(armed[0]), 're-entrancy: prior E interval disposed');
ok(live.has(armed[1]) && !cleared.has(armed[1]), 're-entrancy: one live E interval');

let cleanupRan = false;
win.registerPageBootstrap('F', function (ctx) {
    ctx.onCleanup(() => { cleanupRan = true; });
    ctx.addEventListener(doc, 'visibilitychange', () => {});
});
ready('G');
ok(cleanupRan === true, 'onCleanup ran on nav-away');

let legacyTornDown = false;
win.registerPageBootstrap('H', function () {}, function () { legacyTornDown = true; });
ready('I');
ok(legacyTornDown === true, 'legacy teardown 3rd arg still invoked');

let jSignal = null;
win.registerPageBootstrap('J', function (ctx) {
    jSignal = ctx.signal;
});
ok(jSignal && jSignal.aborted === false, 'ctx.signal live while page active');
ready('K');
ok(jSignal && jSignal.aborted === true, 'ctx.signal aborted on nav-away');

const clickBaseline = doc._count('click');
win.registerPageBootstrap('L', function (ctx) {
    ctx.addEventListener(doc, 'click', () => {});
    ctx.addEventListener(doc, 'click', () => {});
});
ready('L');
ok(doc._count('click') === clickBaseline + 2, 'L armed two ctx doc listeners');
ready('M-other');
ok(doc._count('click') === clickBaseline, 'ctx doc listeners removed on nav-away');

let mIntervalOne = null;
let mIntervalTwo = null;
const keydownBaseline = doc._count('keydown');
win.registerPageBootstrap('N', function (ctx) {
    mIntervalOne = ctx.setInterval(() => {}, 1000);
    ctx.addEventListener(doc, 'keydown', () => {});
});
win.registerPageBootstrap('N', function (ctx) {
    mIntervalTwo = ctx.setInterval(() => {}, 1000);
    ctx.addEventListener(doc, 'keydown', () => {});
});
ready('N');
ok(live.has(mIntervalOne) && live.has(mIntervalTwo), 'both N registrants armed');
ok(doc._count('keydown') === keydownBaseline + 2, 'both N doc listeners armed');
ready('O-other');
ok(cleared.has(mIntervalOne) && cleared.has(mIntervalTwo),
    'both N registrants disposed on nav-away');
ok(doc._count('keydown') === keydownBaseline,
    'both N doc listeners removed on nav-away');

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
