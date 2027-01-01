'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

async function checkRelease(outcome, expectedKind) {
    let init;
    let click;
    let reads = 0;
    const toasts = [];
    const refresh = { addEventListener() {} };
    const tbody = { addEventListener(name, callback) { if (name === 'click') click = callback; } };
    const document = {
        getElementById(id) {
            if (id === 'anomaly-refresh') return refresh;
            if (id === 'ips-blocked-tbody') return tbody;
            return null;
        }
    };
    const window = {
        location: { hash: '' },
        registerPageBootstrap(name, callback) { assert.equal(name, 'anomaly'); init = callback; },
        Toast: {
            success(message) { toasts.push(['success', message]); },
            error(message) { toasts.push(['error', message]); }
        },
        APIClient: {
            get() { reads += 1; return new Promise(() => {}); },
            async post(url) {
                assert.match(url, /\/ips\/blocked\/aa%3Abb%3Acc%3Add%3Aee%3Aff\/release$/);
                return outcome;
            }
        }
    };
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../../router/api/static/js/anomaly-page.js'), 'utf8'), { window, document, console });
    init({});
    const before = reads;
    const button = { disabled: false, getAttribute() { return 'aa:bb:cc:dd:ee:ff'; } };
    click({ target: { closest() { return button; } } });
    await new Promise(setImmediate);
    assert.equal(toasts.length, 1);
    assert.equal(toasts[0][0], expectedKind);
    assert.ok(reads > before, 'release attempts must refresh the visible blocked-device state');
}

(async () => {
    for (const outcome of [{ success: false }, {}, undefined]) await checkRelease(outcome, 'error');
    await checkRelease({ success: true }, 'success');
    console.log('Anomaly release: 4 runtime UI cases passed');
    const window = {};
    const document = {documentElement: {lang: 'pl'}};
    vm.runInNewContext(fs.readFileSync(path.join(__dirname, '../../router/api/static/js/anomaly-workspace.js'), 'utf8'), {window, document});
    const {formatMeasurement, destinationCountry} = window.GadnetAnomalyWorkspace;
    assert.equal(formatMeasurement('internet_upload_rate_mibps', 4), '33,55 Mb/s');
    assert.equal(formatMeasurement('bytes_per_second', 2048), '0,02 Mb/s');
    assert.match(destinationCountry({destination_country_code: 'JP', destination_country_unfamiliar: true}), /Japonia.*nowy cel/);
    assert.equal(destinationCountry({}), '');
    console.log('Anomaly evidence: Polish speed and country formatting passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
