'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

const source = fs.readFileSync(
    path.join(__dirname, '../../router/api/static/js/core/restart-overlay.js'), 'utf8'
);

function fixture(fetch) {
    let now = 0;
    let reloads = 0;
    const timers = new Map();
    const element = () => ({
        isConnected: true,
        classList: new Set(['hidden']),
    });
    const overlay = element();
    const fallback = element();
    for (const el of [overlay, fallback]) el.classList.remove = el.classList.delete;
    const countdown = {};
    const nodes = {
        'restart-overlay': overlay,
        'restart-countdown': countdown,
        'restart-fallback': fallback,
    };
    const window = {};
    vm.runInNewContext(source, {
        window, URL, AbortController, fetch,
        document: { getElementById: id => nodes[id] },
        location: { href: 'https://gadnet.lan/admin/certificates', reload: () => reloads++ },
        Date: { now: () => now },
        setTimeout(callback, delay) {
            const id = Symbol();
            timers.set(id, { callback, at: now + delay });
            return id;
        },
        clearTimeout: id => timers.delete(id),
    });
    return {
        show: window.GadnetRestartOverlay.show,
        overlay,
        countdown,
        fallback,
        reloads: () => reloads,
        async advance(ms) {
            const end = now + ms;
            while (true) {
                const next = [...timers].sort((a, b) => a[1].at - b[1].at)[0];
                if (!next || next[1].at > end) break;
                const [id, { at, callback }] = next;
                now = at;
                timers.delete(id);
                callback();
                await new Promise(resolve => setImmediate(resolve));
            }
            now = end;
        },
    };
}

const ready = { ok: true, json: async () => ({ redirect_ready: true }) };

test('reload waits for an observed interruption and preserves probe parameters', async () => {
    const responses = [ready, { ok: false }, ready];
    const requests = [];
    const view = fixture(async url => {
        requests.push(new URL(url));
        return responses.shift();
    });

    view.show('/api/restart-status?source=listener');
    assert.equal(view.countdown.textContent, '5');
    await view.advance(7000);
    assert.equal(view.reloads(), 0);
    assert.equal(requests[0].searchParams.get('source'), 'listener');
    assert.equal(requests[0].searchParams.get('_'), '7000');
    await view.advance(4000);
    assert.equal(view.reloads(), 1);
    assert.equal(view.overlay.classList.has('hidden'), true);
});

test('slow probes are cancelled without overlap and the fallback becomes visible', async () => {
    let calls = 0;
    let inFlight = 0;
    let maxInFlight = 0;
    const view = fixture((_url, { signal }) => new Promise((_, reject) => {
        calls++;
        maxInFlight = Math.max(maxInFlight, ++inFlight);
        signal.addEventListener('abort', () => {
            inFlight--;
            reject(new Error('aborted'));
        }, { once: true });
    }));

    view.show();
    await view.advance(125000);
    assert(calls > 1);
    assert.equal(maxInFlight, 1);
    assert.equal(inFlight, 0);
    assert.equal(view.reloads(), 0);
    assert.equal(view.fallback.classList.has('hidden'), false);
});

test('a timed-out probe alone cannot trigger a premature reload', async () => {
    let first = true;
    const view = fixture(async (_url, { signal }) => {
        if (!first) return ready;
        first = false;
        await new Promise((_, reject) => {
            signal.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
        });
    });

    view.show();
    await view.advance(14000);
    assert.equal(view.reloads(), 0);
    assert.equal(view.overlay.classList.has('hidden'), false);
});

test('starting again cancels the previous probe and restarts the countdown', async () => {
    let firstSignal;
    let requests = 0;
    const view = fixture((_url, { signal }) => {
        if (++requests > 1) return Promise.resolve(ready);
        firstSignal = signal;
        return new Promise((_, reject) => {
            signal.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
        });
    });

    view.show();
    await view.advance(7000);
    view.show();
    assert.equal(firstSignal.aborted, true);
    assert.equal(view.countdown.textContent, '5');
    await view.advance(7000);
    assert.equal(requests, 2);
    assert.equal(view.reloads(), 0);
});
