'use strict';

const fs = require('fs');
const vm = require('vm');
const { webcrypto } = require('crypto');

const scriptPath = process.argv[2];
const forgePath = process.argv[3];
const exporterPath = process.argv[4];
const testCase = process.argv[5] || 'save';
const fixturePath = process.argv[6] || null;

const PIN = '4821';

const calls = { posts: [], fetches: [], downloads: [], errors: [], threw: null };

const FIELD_VALUES = {
    'mobile-setup-id': 'mobile-setup-harness',
    'cert-pin': PIN,
    'cert-pin-confirm': PIN
};

function makeElement(id) {
    const classes = new Set();
    const el = {
        id,
        value: FIELD_VALUES[id] || '',
        dataset: {},
        style: {},
        disabled: false,
        checked: false,
        hidden: false,
        innerHTML: '',
        textContent: '',
        classList: {
            add(...names) { names.forEach((n) => classes.add(n)); },
            remove(...names) { names.forEach((n) => classes.delete(n)); },
            contains(n) { return classes.has(n); },
            toggle(n, force) {
                const on = force === undefined ? !classes.has(n) : !!force;
                if (on) { classes.add(n); } else { classes.delete(n); }
            }
        },
        addEventListener() {},
        removeEventListener() {},
        querySelector() { return null; },
        querySelectorAll() { return []; },
        setAttribute() {},
        getAttribute() { return null; },
        removeAttribute() {},
        focus() {},
        blur() {},
        appendChild() {},
        removeChild() {},
        click() {
            if (this.download && calls.downloads.length) {
                calls.downloads[calls.downloads.length - 1].filename = this.download;
            }
        },
        children: []
    };
    Object.defineProperty(el, 'classes', { get() { return [...classes]; } });
    return el;
}

const elements = new Map();
function getElementById(id) {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
}

function makeCert(forge, subject, keys, issuer) {
    const cert = forge.pki.createCertificate();
    cert.publicKey = keys.publicKey;
    cert.serialNumber = '0' + Math.floor(Math.random() * 1e9).toString(16);
    cert.validity.notBefore = new Date();
    cert.validity.notAfter = new Date(Date.now() + 86400000);
    const attrs = [{ name: 'commonName', value: subject }];
    cert.setSubject(attrs);
    cert.setIssuer(issuer ? issuer.cert.subject.attributes : attrs);
    cert.sign(issuer ? issuer.keys.privateKey : keys.privateKey, forge.md.sha256.create());
    return { cert, keys };
}

let certificatePem = null;
let caChainPem = null;

class HarnessBlob {
    constructor(parts, opts) { this.parts = parts; this.type = (opts && opts.type) || ''; }
}
class HarnessURL extends URL {
    static createObjectURL(blob) { calls.downloads.push(blob); return 'blob:harness/' + calls.downloads.length; }
    static revokeObjectURL() {}
}

const sandbox = {
    console: { log() {}, warn() {}, error() {}, debug() {} },
    setTimeout(callback, delay, ...args) {
        const timer = setTimeout(callback, delay, ...args);
        if (delay >= 60000) timer.unref();
        return timer;
    },
    clearTimeout, setInterval, clearInterval,
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, Promise,
    URL: HarnessURL, URLSearchParams, Blob: HarnessBlob, crypto: webcrypto
};
sandbox.document = {
    readyState: 'loading',
    getElementById,
    querySelector: () => null,
    querySelectorAll: () => [],
    createElement: (tag) => makeElement(`created:${tag}`),
    addEventListener() {},
    removeEventListener() {},
    body: makeElement('body'),
    head: makeElement('head'),
    documentElement: makeElement('html')
};
sandbox.navigator = { userAgent: 'node-harness', platform: 'node' };
sandbox.location = { hostname: 'setup.gadnet', origin: 'https://setup.gadnet:8443', href: 'https://setup.gadnet:8443/registration/certificate/mobile/x', protocol: 'https:' };
sandbox.addEventListener = function () {};
sandbox.removeEventListener = function () {};
sandbox.extractError = (e) => ({ message: String((e && e.message) || e) });
sandbox.fetch = function (url, options) {
    const parsed = options && options.body ? JSON.parse(options.body) : null;
    calls.fetches.push({ url: String(url), body: parsed });
    return Promise.resolve({ ok: true, status: 204 });
};
sandbox.APIClient = {
    post(url, body) {
        calls.posts.push(String(url));
        if (String(url).endsWith('/generate-certificate')) {
            return Promise.resolve({
                success: true,
                certificate_pem: certificatePem,
                ca_chain_pem: caChainPem,
                device_uuid: 'device-uuid',
                platform: 'android'
            });
        }
        return Promise.resolve({ success: true });
    }
};
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
sandbox.self = sandbox;

const SHA1_OID_DER = Buffer.from('2b0e03021a', 'hex');
const HMAC_SHA1_OID_DER = Buffer.from('2a864886f70d0207', 'hex');

function countOccurrences(haystack, needle) {
    let count = 0;
    let idx = haystack.indexOf(needle);
    while (idx !== -1) { count += 1; idx = haystack.indexOf(needle, idx + 1); }
    return count;
}

function blobBytes(blob) {
    const part = blob.parts && blob.parts[0];
    if (!part) return Buffer.alloc(0);
    if (typeof part === 'string') return Buffer.from(part, 'utf8');
    return Buffer.from(part.buffer ? part.buffer.slice(part.byteOffset, part.byteOffset + part.byteLength) : part);
}

function describeDownload(forge, blob, passphrase) {
    const bytes = blobBytes(blob);
    const out = { type: blob.type, byteLength: bytes.length, filename: blob.filename || null };
    if (blob.type === 'application/x-pkcs12') {
        const binary = bytes.toString('binary');
        const opensWith = (pw) => {
            try {
                const p12 = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(forge.util.createBuffer(binary)), pw);
                const keys = p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag] || [];
                const certs = p12.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag] || [];
                return { ok: keys.filter((b) => b.key).length === 1, certCount: certs.length };
            } catch (e) { return { ok: false }; }
        };
        const withPassphrase = passphrase ? opensWith(passphrase) : { ok: false };
        out.opensWithPassphrase = withPassphrase.ok;
        out.certCount = withPassphrase.certCount || 0;
        out.opensWithPin = opensWith(PIN).ok;
        out.sha1OidCount = countOccurrences(bytes, SHA1_OID_DER) + countOccurrences(bytes, HMAC_SHA1_OID_DER);
        try {
            const pfx = forge.asn1.fromDer(forge.util.createBuffer(binary));
            out.macDigestOid = forge.asn1.derToOid(pfx.value[2].value[0].value[0].value[0].value);
        } catch (e) { out.macDigestOid = null; }
    } else {
        const text = bytes.toString('utf8');
        out.hasPlainPrivateKey = text.includes('-----BEGIN PRIVATE KEY-----') || text.includes('-----BEGIN RSA PRIVATE KEY-----');
        out.hasEncryptedPrivateKey = text.includes('-----BEGIN ENCRYPTED PRIVATE KEY-----');
        try { out.decryptsWithPassphrase = !!forge.pki.decryptRsaPrivateKey(text, passphrase); } catch (e) { out.decryptsWithPassphrase = false; }
    }
    return out;
}

async function main() {
    const context = vm.createContext(sandbox);
    try {
        vm.runInContext(fs.readFileSync(forgePath, 'utf8'), context, { filename: 'forge.min.js' });
        vm.runInContext(fs.readFileSync(exporterPath, 'utf8'), context, { filename: 'p12-export.js' });
        vm.runInContext(fs.readFileSync(scriptPath, 'utf8'), context, { filename: 'mobile-certificate.js' });
    } catch (e) {
        process.stdout.write(JSON.stringify({ loadError: String(e && e.stack) }) + '\n');
        return;
    }
    const forge = sandbox.forge;
    const api = sandbox.window.MobileCertificateSetup;
    if (!forge || !api || typeof api.handleCertificatePinSubmit !== 'function' || typeof api.installCertificate !== 'function') {
        process.stdout.write(JSON.stringify({ error: 'MobileCertificateSetup seam missing' }) + '\n');
        return;
    }

    if (fixturePath) {
        const fixture = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
        certificatePem = fixture.certificatePem;
        caChainPem = fixture.caChainPem;
    } else {
        const root = makeCert(forge, 'Harness Root', forge.pki.rsa.generateKeyPair(1024), null);
        const intermediate = makeCert(forge, 'Harness Intermediate', forge.pki.rsa.generateKeyPair(1024), root);
        const leaf = makeCert(forge, 'admin@harness', forge.pki.rsa.generateKeyPair(1024), intermediate);
        certificatePem = forge.pki.certificateToPem(leaf.cert);
        caChainPem = forge.pki.certificateToPem(intermediate.cert) + forge.pki.certificateToPem(root.cert);
    }

    api.showError = (msg) => { calls.errors.push(String(msg)); };
    api.hideError = () => {};
    api.mobileSetupId = 'mobile-setup-harness';
    api.adminUsername = 'admin';
    api.platform = 'android';

    let passphrase = null;
    try {
        await api.handleCertificatePinSubmit({ preventDefault() {} });
        passphrase = api._exportPassphrase;
        if (testCase === 'pkcs12-throws') {
            sandbox.GadnetP12Export.buildPkcs12 = function () { throw new Error('harness: forced PKCS#12 failure'); };
        }
        if (testCase !== 'ack-gate') {
            getElementById('passphrase-saved-ack').checked = true;
            api.updateInstallButtonGate();
        }
        await api.installCertificate();
    } catch (e) {
        calls.threw = String((e && e.stack) || e);
    }

    console.log(JSON.stringify({
        posts: calls.posts,
        fetches: calls.fetches,
        passphrase,
        downloads: calls.downloads.map((b) => describeDownload(forge, b, passphrase)),
        errors: calls.errors,
        successPassphraseShown: getElementById('success-passphrase').textContent === passphrase,
        androidGuideHidden: getElementById('android-instructions').hidden,
        iosGuideHidden: getElementById('ios-instructions').hidden,
        threw: calls.threw
    }));
}

main();
