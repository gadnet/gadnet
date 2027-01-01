'use strict';

const fs = require('fs');
const vm = require('vm');
const { webcrypto } = require('crypto');

const scriptPath = process.argv[2];
const forgePath = process.argv[3];
const exporterPath = process.argv[4];
const testCase = process.argv[5] || 'twice';
const fixturePath = process.argv[6] || null;

const PIN = '735910';

const calls = {
    fetches: [],
    downloads: [],
    errors: [],
    threw: null
};

const FIELD_VALUES = {
    'api-base-path': '/registration/certificate',
    'setup-id-field': 'Ramcu_j18E300IN0XEhKjw',
    'session-token-field': 'ExampleToken_0123456789_0123456789_01234567',
    'admin-username-field': 'admin',
    'cert-pin': PIN,
    'cert-pin-confirm': PIN
};

function makeElement(id) {
    const classes = new Set(
        String(id).startsWith('step-') ? ['setup-step', 'hidden'] : []
    );
    const el = {
        id,
        value: FIELD_VALUES[id] || '',
        dataset: {},
        style: {},
        disabled: false,
        checked: false,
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
        scrollIntoView() {},
        appendChild() {},
        insertBefore() {},
        removeChild() {},
        remove() {},
        click() {
            if (this.download && calls.downloads.length) {
                calls.downloads[calls.downloads.length - 1].filename = this.download;
            }
        },
        closest() { return null; },
        children: []
    };
    Object.defineProperty(el, 'classes', { get() { return [...classes]; } });
    return el;
}

const elements = new Map();
function getElementById(id) {
    if (!elements.has(id)) {
        elements.set(id, makeElement(id));
    }
    return elements.get(id);
}

function jsonResponse(body, ok = true) {
    return Promise.resolve({
        ok,
        status: ok ? 200 : 400,
        json: () => Promise.resolve(body)
    });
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

function makeFetch() {
    return function fetchStub(url, options) {
        const parsed = options && options.body ? JSON.parse(options.body) : null;
        calls.fetches.push({ url: String(url), body: parsed });
        if (String(url).endsWith('/generate')) {
            return jsonResponse({
                success: true,
                certificate_pem: certificatePem,
                ca_chain_pem: caChainPem,
                device_uuid: 'device-uuid',
                verification_token: 'verify-token',
                expires_at: '2027-01-01'
            });
        }
        return jsonResponse({});
    };
}

class HarnessBlob {
    constructor(parts, opts) {
        this.parts = parts;
        this.type = (opts && opts.type) || '';
    }
}
class HarnessURL extends URL {
    static createObjectURL(blob) {
        calls.downloads.push(blob);
        return 'blob:harness/' + calls.downloads.length;
    }
    static revokeObjectURL() {}
}

const sandbox = {
    console: { log() {}, warn() {}, error() {}, debug() {} },
    setTimeout(callback, delay, ...args) {
        const timer = setTimeout(callback, delay, ...args);
        if (delay >= 60000) timer.unref();
        return timer;
    },
    clearTimeout,
    setInterval,
    clearInterval,
    atob: (s) => Buffer.from(s, 'base64').toString('binary'),
    btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
    TextEncoder,
    TextDecoder,
    AbortController,
    Uint8Array,
    ArrayBuffer,
    Promise,
    fetch: makeFetch(),
    URL: HarnessURL,
    URLSearchParams,
    Blob: HarnessBlob,
    crypto: webcrypto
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
    documentElement: makeElement('html'),
    cookie: ''
};

sandbox.navigator = { userAgent: 'node-harness' };
sandbox.location = {
    hostname: 'setup.gadnet',
    host: 'setup.gadnet:8443',
    origin: 'https://setup.gadnet:8443',
    href: 'https://setup.gadnet:8443/registration/certificate/setup',
    protocol: 'https:'
};
sandbox.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };
sandbox.addEventListener = function () {};
sandbox.removeEventListener = function () {};
sandbox.dispatchEvent = function () {};
sandbox.matchMedia = function () {
    return { matches: false, addEventListener() {}, removeEventListener() {} };
};
sandbox.window = sandbox;
sandbox.globalThis = sandbox;
sandbox.self = sandbox;

const SHA1_OID_DER = Buffer.from('2b0e03021a', 'hex');
const HMAC_SHA1_OID_DER = Buffer.from('2a864886f70d0207', 'hex');
const HMAC_SHA256_OID_DER = Buffer.from('2a864886f70d0209', 'hex');
const AES256_CBC_OID_DER = Buffer.from('60864801650304012a', 'hex');
const PBES2_OID_DER = Buffer.from('2a864886f70d01050d', 'hex');
const PBE_SHA1_3DES_OID_DER = Buffer.from('2a864886f70d010c0103', 'hex');

function countOccurrences(haystack, needle) {
    let count = 0;
    let idx = haystack.indexOf(needle);
    while (idx !== -1) {
        count += 1;
        idx = haystack.indexOf(needle, idx + 1);
    }
    return count;
}

function blobBytes(blob) {
    const part = blob.parts && blob.parts[0];
    if (!part) return Buffer.alloc(0);
    if (typeof part === 'string') return Buffer.from(part, 'utf8');
    return Buffer.from(part.buffer ? part.buffer.slice(part.byteOffset, part.byteOffset + part.byteLength) : part);
}

function describeP12(forge, bytes) {
    const binary = bytes.toString('binary');
    function opensWith(password) {
        try {
            const asn1 = forge.asn1.fromDer(forge.util.createBuffer(binary));
            const p12 = forge.pkcs12.pkcs12FromAsn1(asn1, password);
            const shrouded = p12.getBags({ bagType: forge.pki.oids.pkcs8ShroudedKeyBag })[forge.pki.oids.pkcs8ShroudedKeyBag] || [];
            const plain = p12.getBags({ bagType: forge.pki.oids.keyBag })[forge.pki.oids.keyBag] || [];
            const certs = p12.getBags({ bagType: forge.pki.oids.certBag })[forge.pki.oids.certBag] || [];
            return {
                ok: [...shrouded, ...plain].filter((b) => b.key).length === 1,
                certCount: certs.length
            };
        } catch (e) {
            return { ok: false, error: String(e && e.message) };
        }
    }
    let macData = null;
    try {
        const pfx = forge.asn1.fromDer(forge.util.createBuffer(binary));
        const mac = pfx.value[2];
        macData = {
            digestOid: forge.asn1.derToOid(mac.value[0].value[0].value[0].value),
            saltLength: mac.value[1].value.length,
            iterations: parseInt(forge.util.bytesToHex(mac.value[2].value), 16)
        };
    } catch (e) {
        macData = { error: String(e && e.message) };
    }
    return {
        opensWithPassphrase: null,
        opensWithPin: opensWith(PIN).ok,
        macData,
        sha1OidCount: countOccurrences(bytes, SHA1_OID_DER) + countOccurrences(bytes, HMAC_SHA1_OID_DER),
        hmacSha256OidCount: countOccurrences(bytes, HMAC_SHA256_OID_DER),
        aes256OidCount: countOccurrences(bytes, AES256_CBC_OID_DER),
        pbes2OidCount: countOccurrences(bytes, PBES2_OID_DER),
        pbeSha1Des3OidCount: countOccurrences(bytes, PBE_SHA1_3DES_OID_DER),
        _opensWith: opensWith
    };
}

function describeDownload(forge, blob, passphrase) {
    const bytes = blobBytes(blob);
    const out = { type: blob.type, byteLength: bytes.length, filename: blob.filename || null };
    if (blob.type === 'application/x-pkcs12') {
        out.base64 = bytes.toString('base64');
        const d = describeP12(forge, bytes);
        const withPassphrase = passphrase ? d._opensWith(passphrase) : { ok: false };
        out.opensWithPassphrase = withPassphrase.ok;
        out.certCount = withPassphrase.certCount || 0;
        out.opensWithPin = d.opensWithPin;
        out.macData = d.macData;
        out.sha1OidCount = d.sha1OidCount;
        out.hmacSha256OidCount = d.hmacSha256OidCount;
        out.aes256OidCount = d.aes256OidCount;
        out.pbes2OidCount = d.pbes2OidCount;
        out.pbeSha1Des3OidCount = d.pbeSha1Des3OidCount;
    } else {
        const text = bytes.toString('utf8');
        out.hasPlainPrivateKey = text.includes('-----BEGIN PRIVATE KEY-----') || text.includes('-----BEGIN RSA PRIVATE KEY-----');
        out.hasEncryptedPrivateKey = text.includes('-----BEGIN ENCRYPTED PRIVATE KEY-----');
        out.certCount = (text.match(/-----BEGIN CERTIFICATE-----/g) || []).length;
        try {
            out.decryptsWithPassphrase = !!forge.pki.decryptRsaPrivateKey(text, passphrase);
        } catch (e) {
            out.decryptsWithPassphrase = false;
        }
        try {
            out.decryptsWithPin = !!forge.pki.decryptRsaPrivateKey(text, PIN);
        } catch (e) {
            out.decryptsWithPin = false;
        }
    }
    return out;
}

function finish(forge, passphrases) {
    const out = {
        fetches: calls.fetches.map((f) => f.url),
        downloads: calls.downloads.map((b, i) => describeDownload(forge, b, passphrases[i])),
        passphrases,
        errors: calls.errors,
        visibleSteps: [...elements.entries()]
            .filter(([id, el]) => id.startsWith('step-') && !el.classList.contains('hidden'))
            .map(([id]) => id),
        downloadButtonDisabled: getElementById('download-p12-btn').disabled,
        threw: calls.threw
    };
    console.log(JSON.stringify(out));
}

async function main() {
    const context = vm.createContext(sandbox);
    try {
        vm.runInContext(fs.readFileSync(forgePath, 'utf8'), context, { filename: 'forge.min.js' });
        vm.runInContext(fs.readFileSync(exporterPath, 'utf8'), context, { filename: 'p12-export.js' });
        vm.runInContext(fs.readFileSync(scriptPath, 'utf8'), context, { filename: 'setup-certificate.js' });
    } catch (e) {
        process.stdout.write(JSON.stringify({ loadError: String(e && e.stack) }) + '\n');
        return;
    }

    const forge = sandbox.forge;
    const api = sandbox.window.GadnetCertificateSetup;
    if (!forge || !api || typeof api.handleDownload !== 'function' ||
        typeof api.cacheDomElements !== 'function' || typeof api.handleShowVerifyStep !== 'function' ||
        typeof api.getExportPassphrase !== 'function' || typeof api.acknowledgePassphrase !== 'function') {
        process.stdout.write(JSON.stringify({ error: 'GadnetCertificateSetup download seam missing' }) + '\n');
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

    const errorEl = getElementById('error-message');
    Object.defineProperty(errorEl, 'textContent', {
        get() { return this._t || ''; },
        set(v) { this._t = v; if (v) calls.errors.push(String(v)); }
    });
    const errorText = makeElement('error-message-text');
    Object.defineProperty(errorText, 'textContent', {
        get() { return this._t || ''; },
        set(v) { this._t = v; if (v) calls.errors.push(String(v)); }
    });
    errorEl.querySelector = (selector) => (selector === '.portal-message-text' ? errorText : null);

    const passphrases = [];
    try {
        api.cacheDomElements();
        await api.generateKeyPair();
        await api.handlePinSubmit({ preventDefault() {} });

        if (testCase === 'pkcs12-throws') {
            sandbox.GadnetP12Export.buildPkcs12 = function () { throw new Error('harness: forced PKCS#12 failure'); };
        }
        if (testCase !== 'ack-gate') {
            api.acknowledgePassphrase();
        }

        passphrases.push(api.getExportPassphrase());
        await api.handleDownload();
        if (testCase === 'after-verify') {
            api.handleShowVerifyStep();
            api.acknowledgePassphrase();
        }
        passphrases.push(api.getExportPassphrase());
        await api.handleDownload();
    } catch (e) {
        calls.threw = String((e && e.stack) || e);
    }

    finish(forge, passphrases);
}

main();
