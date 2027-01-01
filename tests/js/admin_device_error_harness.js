'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '../..');
const win = { location: { pathname: '/admin/devices', search: '', href: '' }, DEBUG_MODE: false };
const doc = { body: null, getElementById: () => null };
new Function('window', 'document', 'console', 'setTimeout', 'clearTimeout', 'fetch',
    fs.readFileSync(path.join(root, 'router/api/static/js/shared-auth.js'), 'utf8'))(
    win, doc, console, setTimeout, clearTimeout, async () => { throw new Error('Unexpected network I/O'); }
);
const auth = win.SharedAuthService.getInstance();
const response = (status, detail) => ({ ok: false, status, json: async () => ({ detail }) });
async function run() {
    const detail = { message: 'Assign this device to your administrator account first.', error_reference: 'AUTHZ-001-test', details: { secret: 'must be omitted' } };
    let error;
    try { await auth.handleResponse(response(403, detail)); } catch (err) { error = err; }
    assert.equal(error.message, detail.message);
    assert.equal(error.body.detail.details, undefined);
    win.GadnetAuth = { apiCall: async () => { throw error; } };
    new Function('window', fs.readFileSync(path.join(root, 'router/api/static/js/core/api-client.js'), 'utf8'))(win);
    await assert.rejects(win.APIClient.post('/devices/authorize', {}, { silentError: true }), err => {
        assert.equal(err.status, 403);
        assert.equal(win.extractError(err).message, detail.message);
        assert.equal(win.extractError(err).errorReference, detail.error_reference);
        return true;
    });
    await assert.rejects(auth.handleResponse(response(500, { message: 'private database internals' })), err => {
        assert.equal(err.body, undefined);
        assert.equal(err.message.includes('private database'), false);
        return true;
    });
    console.log('PASS: Admin policy error survives transport; private context and server errors stay hidden.');
}
run().catch(err => { console.error(err); process.exitCode = 1; });
