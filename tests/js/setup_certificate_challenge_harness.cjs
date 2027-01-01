'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { webcrypto } = require('node:crypto');

(async () => {
    const source = fs.readFileSync(path.resolve(__dirname, '../../router/api/static/js/setup-certificate.js'), 'utf8');
    const start = source.indexOf('async function _buildVerifyRequestBody(');
    const end = source.indexOf('function _renderVerifyResult(', start);
    assert(start >= 0 && end > start);
    const keys = await webcrypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
    const events = [];
    let counter = 0;
    let fail = false;
    let signatures = 0;
    const context = vm.createContext({
        TextEncoder,
        crypto: { subtle: { sign: (...args) => { signatures++; return webcrypto.subtle.sign(...args); } } },
        keyPair: keys, isHardwareKey: false, passkeyCompleted: false,
        deviceUuid: 'device-1', verificationToken: 't'.repeat(40),
        navigator: {}, console: { log() {}, error() {} },
        document: { getElementById: () => null },
        _: (_key, fallback) => fallback, showError: () => {},
        arrayBufferToBase64: (bytes) => Buffer.from(bytes).toString('base64'),
        probeTlsCertificate: async () => { events.push('probe'); return { presented: true }; },
        fetchWithRetry: async (url, options) => {
            events.push('challenge');
            assert.equal(url, '/registration/certificate/installation-challenge');
            assert.deepEqual(JSON.parse(options.body), { device_uuid: 'device-1', verification_token: 't'.repeat(40) });
            const challenge = 'gadnet-installation-v1:server-nonce-' + (++counter);
            return { ok: !fail, json: async () => ({ challenge }) };
        }
    });
    vm.runInContext(source.slice(start, end) + '\nglobalThis.build = _buildVerifyRequestBody;', context);
    const first = await context.build('1234', null, '');
    const second = await context.build('1234', null, '');
    assert.notEqual(first.challenge, second.challenge);
    assert.deepEqual(events, ['probe', 'challenge', 'probe', 'challenge']);
    for (const body of [first, second]) {
        assert.equal(await webcrypto.subtle.verify('RSASSA-PKCS1-v1_5', keys.publicKey, Buffer.from(body.signature, 'base64'), new TextEncoder().encode(body.challenge)), true);
        assert.equal(body.tls_probe.presented, true);
    }
    fail = true;
    assert.equal(await context.build('1234', null, ''), null);
    assert.equal(signatures, 2);
    context.isHardwareKey = true;
    context.passkeyCompleted = true;
    const attempt = await context.build('', null, '');
    const retry = await context.build('', { disabled: true }, 'Retry');
    assert.equal(attempt.key_storage_method, 'tpm_webauthn');
    assert.equal(attempt.signature, undefined);
    assert.deepEqual(retry, attempt);
    assert.equal(events.length, 6);
    process.stdout.write('software challenge client: 4 scenarios passed\n');
})().catch((error) => { process.stderr.write(error.stack + '\n'); process.exitCode = 1; });
