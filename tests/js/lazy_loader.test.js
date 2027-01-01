'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const source = fs.readFileSync(
    path.join(__dirname, '../../router/api/static/js/core/lazy-loader.js'), 'utf8'
);

function setupLoader() {
    const scripts = [];
    const window = {};
    const document = {
        head: { appendChild(script) { scripts.push(script); } },
        createElement() {
            return { remove() { this.removed = true; } };
        },
        querySelector() { return { href: '/style.css?v=1.2.3' }; },
    };
    vm.runInNewContext(source, { window, document });
    return { window, scripts, loader: window.GadnetLazy };
}

test('one script is loaded while each host receives its own controller', async () => {
    const { window, scripts, loader } = setupLoader();
    const first = {};
    const second = {};

    const a = loader.loadModule('wifi', first);
    const b = loader.loadModule('wifi', second);
    assert.equal(loader.loadModule('wifi', first), a);
    assert.equal(scripts.length, 1);
    assert.equal(scripts[0].src, '/static/js/admin-wifi.js?v=1.2.3');

    window.AdminWiFi = class { constructor(host) { this.host = host; } };
    scripts[0].onload();
    assert.equal((await a).host, first);
    assert.equal((await b).host, second);
    assert.notEqual(first.wifiModule, second.wifiModule);
    assert.equal(await loader.loadModule('wifi', first), first.wifiModule);
    assert.equal(scripts.length, 1);
});

test('a failed or incomplete script leaves the module retryable', async () => {
    const { window, scripts, loader } = setupLoader();
    const first = {};
    const second = {};
    const a = loader.loadModule('wifi', first);
    const b = loader.loadModule('wifi', second);
    const checks = [a, b].map(result => assert.rejects(result, { code: 'LOAD_FAILED' }));
    scripts[0].onerror(new Error('fail'));
    await Promise.all(checks);
    assert.equal(scripts[0].removed, true);

    const missing = assert.rejects(loader.loadModule('wifi', first), { code: 'CLASS_MISSING' });
    scripts[1].onload();
    await missing;
    assert.equal(scripts[1].removed, true);

    const retry = loader.loadModule('wifi', second);
    window.AdminWiFi = class {};
    scripts[2].onload();
    assert.equal(await retry, second.wifiModule);
});

test('inherited property names are rejected without loading a script', async () => {
    const { scripts, loader } = setupLoader();
    await assert.rejects(loader.loadModule('constructor', {}), { code: 'INVALID_NAME' });
    assert.deepEqual(scripts, []);
});
