'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const { File } = require('node:buffer');

async function main() {
    const nodes = {};
    let picked = 0, sent = 0, bootstrap, resolveUpload, rejectUpload;
    const timers = new Set();
    for (const id of ['settings-geoblock', 'geoblock-csv-file', 'geoblock-csv-upload',
        'geoblock-upload-feedback', 'geoblock-csv-status', 'geoip-license-key',
        'geoip-account-id', 'geoip-download', 'geoip-mmdb-status']) {
        nodes[id] = {
            textContent: id, value: '', files: [], disabled: false, events: {}, attrs: {},
            addEventListener(event, fn) { this.events[event] = fn; },
            click() { picked++; },
            setAttribute(k, v) { this.attrs[k] = v; },
            removeAttribute(k) { delete this.attrs[k]; },
        };
    }
    const context = {
        window: {
            registerPageBootstrap(name, fn) { bootstrap = fn; },
            APIClient: {
                get: async () => ({ data: { csv_available: false } }),
                post(url, form, opts) {
                    sent++;
                    if (url === '/admin/api/geoip/download') {
                        assert.equal(form.account_id, '12345');
                        assert.equal(form.license_key, 'test-license');
                    } else {
                        assert.equal(url, '/admin/api/geoblock/database/upload');
                        assert.equal(form.get('file').name, 'GeoLite2-Country-CSV_20261020.zip');
                    }
                    assert.equal(opts.timeout, 180000);
                    return new Promise((yes, no) => { resolveUpload = yes; rejectUpload = no; });
                },
            },
        },
        document: { getElementById: id => nodes[id] || null },
        performance: { now: () => 0 }, FormData,
        setInterval(fn) { timers.add(fn); return fn; }, clearInterval(fn) { timers.delete(fn); },
    };
    vm.runInNewContext(fs.readFileSync(path.resolve(__dirname, '../../router/api/static/js/admin-geoblock.js'), 'utf8'), context);
    bootstrap({ signal: new AbortController().signal });
    await Promise.resolve();
    const click = nodes['geoblock-csv-upload'].events.click;
    await click();
    assert.equal(picked, 1, 'click without a selection must open the file picker');
    assert.match(nodes['geoblock-upload-feedback'].textContent, /Choose a .zip/);
    nodes['geoblock-csv-file'].files = [new File(['zip'], 'GeoLite2-Country-CSV_20261020.zip')];
    const upload = click();
    assert.equal(nodes['geoblock-csv-upload'].disabled, true);
    assert.match(nodes['geoblock-upload-feedback'].textContent, /Uploading and unpacking/);
    await click();
    assert.equal(sent, 1, 'pending upload must not be sent twice');
    resolveUpload({ data: { csv_available: true } });
    await upload;
    assert.match(nodes['geoblock-upload-feedback'].textContent, /Database uploaded/);
    assert.equal(nodes['geoblock-csv-upload'].disabled, false);
    assert.equal(timers.size, 0);
    const failed = click();
    rejectUpload(new Error('import rejected'));
    await failed;
    assert.match(nodes['geoblock-upload-feedback'].textContent, /import rejected/);
    assert.equal(nodes['geoblock-csv-upload'].disabled, false);
    assert.equal(timers.size, 0);
    await nodes['geoip-download'].events.click();
    assert.match(nodes['geoip-mmdb-status'].textContent, /Account ID/);
    assert.equal(sent, 2, 'missing account ID must not send a download');
    nodes['geoip-account-id'].value = '12345';
    nodes['geoip-license-key'].value = 'test-license';
    const download = nodes['geoip-download'].events.click();
    assert.match(nodes['geoip-mmdb-status'].textContent, /Downloading/);
    resolveUpload({ data: { db_exists: true, available: true } });
    await download;
    assert.equal(nodes['geoip-license-key'].value, '');
    assert.equal(nodes['geoip-download'].disabled, false);
    console.log('GeoLite2 upload: picker, visible progress, multipart body, duplicate guard and errors pass');
}
main().catch(error => { console.error(error); process.exitCode = 1; });
