(function (global) {
    'use strict';

    const PBKDF2_ITERATIONS = 20000;
    const SALT_BYTES = 16;
    const MAC_KEY_BYTES = 32;
    const PKCS12_KDF_ID_MAC = 3;

    const PASSPHRASE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
    const PASSPHRASE_LENGTH = 24;
    const PASSPHRASE_GROUP = 4;

    const PEM_CERTIFICATE_BLOCK = /-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/g;

    function _forge() {
        const forge = global.forge;
        if (!forge || !forge.pkcs12 || !forge.pki) {
            throw new Error('forge is not loaded');
        }
        return forge;
    }

    function _randomBytes(length) {
        const out = new Uint8Array(length);
        (global.crypto || global.msCrypto).getRandomValues(out);
        return out;
    }

    function generatePassphrase() {
        const symbols = PASSPHRASE_ALPHABET.length;
        const limit = Math.floor(256 / symbols) * symbols;
        const chars = [];
        while (chars.length < PASSPHRASE_LENGTH) {
            const bytes = _randomBytes(PASSPHRASE_LENGTH);
            for (let i = 0; i < bytes.length && chars.length < PASSPHRASE_LENGTH; i++) {
                if (bytes[i] < limit) {
                    chars.push(PASSPHRASE_ALPHABET[bytes[i] % symbols]);
                }
            }
        }
        const groups = [];
        for (let i = 0; i < chars.length; i += PASSPHRASE_GROUP) {
            groups.push(chars.slice(i, i + PASSPHRASE_GROUP).join(''));
        }
        return groups.join('-');
    }

    function certificateChainDer(pemBundle) {
        const forge = _forge();
        if (!pemBundle) return [];
        const out = [];
        const re = new RegExp(PEM_CERTIFICATE_BLOCK.source, 'g');
        let match;
        while ((match = re.exec(String(pemBundle))) !== null) {
            const der = forge.util.decode64(match[1].replace(/[^A-Za-z0-9+/=]/g, ''));
            if (!der.length) {
                throw new Error('empty CERTIFICATE block in PEM bundle');
            }
            out.push(der);
        }
        return out;
    }

    function _sha256Bytes(forge, bytes) {
        const md = forge.md.sha256.create();
        md.update(bytes);
        return md.digest().getBytes();
    }

    function _oid(forge, oid) {
        const asn1 = forge.asn1;
        return asn1.create(asn1.Class.UNIVERSAL, asn1.Type.OID, false, asn1.oidToDer(oid).getBytes());
    }

    function _bagAttributes(forge, localKeyId, friendlyName) {
        const asn1 = forge.asn1;
        const U = asn1.Class.UNIVERSAL;
        const T = asn1.Type;
        const attrs = [];
        if (localKeyId) {
            attrs.push(asn1.create(U, T.SEQUENCE, true, [
                _oid(forge, forge.pki.oids.localKeyId),
                asn1.create(U, T.SET, true, [asn1.create(U, T.OCTETSTRING, false, localKeyId)])
            ]));
        }
        if (friendlyName) {
            attrs.push(asn1.create(U, T.SEQUENCE, true, [
                _oid(forge, forge.pki.oids.friendlyName),
                asn1.create(U, T.SET, true, [asn1.create(U, T.BMPSTRING, false, friendlyName)])
            ]));
        }
        return attrs.length ? asn1.create(U, T.SET, true, attrs) : undefined;
    }

    function _certBag(forge, certDer, attributes) {
        const asn1 = forge.asn1;
        const U = asn1.Class.UNIVERSAL;
        const T = asn1.Type;
        return asn1.create(U, T.SEQUENCE, true, [
            _oid(forge, forge.pki.oids.certBag),
            asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [
                asn1.create(U, T.SEQUENCE, true, [
                    _oid(forge, forge.pki.oids.x509Certificate),
                    asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [
                        asn1.create(U, T.OCTETSTRING, false, certDer)
                    ])
                ])
            ]),
            attributes
        ]);
    }

    function _dataContentInfo(forge, safeContents) {
        const asn1 = forge.asn1;
        const U = asn1.Class.UNIVERSAL;
        const T = asn1.Type;
        return asn1.create(U, T.SEQUENCE, true, [
            _oid(forge, forge.pki.oids.data),
            asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [
                asn1.create(U, T.OCTETSTRING, false, asn1.toDer(safeContents).getBytes())
            ])
        ]);
    }

    function _appendMacData(forge, pfx, passphrase, macAlgorithm) {
        const asn1 = forge.asn1;
        const contentInfo = pfx.value[1];
        const authSafeOctets = contentInfo.value[1].value[0];
        const authSafeBytes = authSafeOctets.value;

        const useSha1 = macAlgorithm === 'sha1';
        const mdFactory = useSha1 ? forge.md.sha1 : forge.md.sha256;
        const keyBytes = useSha1 ? 20 : MAC_KEY_BYTES;
        const oid = useSha1 ? forge.pki.oids.sha1 : forge.pki.oids.sha256;

        const macSalt = forge.random.getBytesSync(SALT_BYTES);
        const macKey = forge.pkcs12.generateKey(
            passphrase,
            new forge.util.ByteBuffer(macSalt),
            PKCS12_KDF_ID_MAC,
            PBKDF2_ITERATIONS,
            keyBytes,
            mdFactory.create()
        );
        const hmac = forge.hmac.create();
        hmac.start(mdFactory.create(), macKey);
        hmac.update(authSafeBytes);
        const macValue = hmac.getMac().getBytes();

        const U = asn1.Class.UNIVERSAL;
        const T = asn1.Type;
        const macData = asn1.create(U, T.SEQUENCE, true, [
            asn1.create(U, T.SEQUENCE, true, [
                asn1.create(U, T.SEQUENCE, true, [
                    asn1.create(U, T.OID, false, asn1.oidToDer(oid).getBytes()),
                    asn1.create(U, T.NULL, false, '')
                ]),
                asn1.create(U, T.OCTETSTRING, false, macValue)
            ]),
            asn1.create(U, T.OCTETSTRING, false, macSalt),
            asn1.create(U, T.INTEGER, false, asn1.integerToDer(PBKDF2_ITERATIONS).getBytes())
        ]);
        pfx.value.push(macData);
    }

    function _binaryToBytes(binary) {
        const out = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            out[i] = binary.charCodeAt(i);
        }
        return out;
    }

    function buildPkcs12(params) {
        const forge = _forge();
        const asn1 = forge.asn1;
        const U = asn1.Class.UNIVERSAL;
        const T = asn1.Type;
        if (!params || !params.passphrase) {
            throw new Error('buildPkcs12 requires a passphrase');
        }
        const leafDer = certificateChainDer(params.certificatePem);
        if (leafDer.length !== 1) {
            throw new Error('certificatePem must hold exactly one certificate');
        }
        const chainDer = certificateChainDer(params.caChainPem);
        const privateKey = forge.pki.privateKeyFromPem(params.privateKeyPem);
        const friendlyName = params.friendlyName || 'GADNET Certificate';
        const localKeyId = _sha256Bytes(forge, leafDer[0]);
        const attributes = _bagAttributes(forge, localKeyId, friendlyName);

        const certBags = leafDer.concat(chainDer).map((der, index) =>
            _certBag(forge, der, index === 0 ? attributes : undefined));
        const certSafeContents = asn1.create(U, T.SEQUENCE, true, certBags);

        const keyInfo = forge.pki.wrapRsaPrivateKey(forge.pki.privateKeyToAsn1(privateKey));
        const shrouded = forge.pki.encryptPrivateKeyInfo(keyInfo, params.passphrase, {
            algorithm: '3des',
            count: PBKDF2_ITERATIONS,
            saltSize: SALT_BYTES
        });
        const keyBag = asn1.create(U, T.SEQUENCE, true, [
            _oid(forge, forge.pki.oids.pkcs8ShroudedKeyBag),
            asn1.create(asn1.Class.CONTEXT_SPECIFIC, 0, true, [shrouded]),
            attributes
        ]);
        const keySafeContents = asn1.create(U, T.SEQUENCE, true, [keyBag]);

        const authenticatedSafe = asn1.create(U, T.SEQUENCE, true, [
            _dataContentInfo(forge, certSafeContents),
            _dataContentInfo(forge, keySafeContents)
        ]);
        const pfx = asn1.create(U, T.SEQUENCE, true, [
            asn1.create(U, T.INTEGER, false, asn1.integerToDer(3).getBytes()),
            _dataContentInfo(forge, authenticatedSafe)
        ]);
        _appendMacData(forge, pfx, params.passphrase, params.macAlgorithm || 'sha1');
        return _binaryToBytes(asn1.toDer(pfx).getBytes());
    }

    function buildEncryptedPem(params) {
        const forge = _forge();
        if (!params || !params.passphrase) {
            throw new Error('buildEncryptedPem requires a passphrase');
        }
        const privateKey = forge.pki.privateKeyFromPem(params.privateKeyPem);
        const keyInfo = forge.pki.wrapRsaPrivateKey(forge.pki.privateKeyToAsn1(privateKey));
        const encrypted = forge.pki.encryptPrivateKeyInfo(keyInfo, params.passphrase, {
            algorithm: 'aes256',
            prfAlgorithm: 'sha256',
            count: PBKDF2_ITERATIONS,
            saltSize: SALT_BYTES
        });
        const parts = [forge.pki.encryptedPrivateKeyToPem(encrypted).trim(), String(params.certificatePem).trim()];
        if (params.caChainPem) {
            parts.push(String(params.caChainPem).trim());
        }
        return parts.join('\n') + '\n';
    }

    function triggerDownload(content, filename, mimeType) {
        const blob = new Blob([content], { type: mimeType });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(function () { URL.revokeObjectURL(url); }, 60000);
    }

    let forgeLoading = null;

    function ensureForge() {
        if (typeof global.forge !== 'undefined') return Promise.resolve(true);
        if (forgeLoading) return forgeLoading;
        forgeLoading = new Promise(function (resolve) {
            const version = document.querySelector('link[rel="stylesheet"]')?.href?.match(/v=([^&]+)/)?.[1]
                || document.querySelector('meta[name="frontend-version"]')?.content
                || '2.0.0';
            const s = document.createElement('script');
            s.src = '/static/js/libs/forge.min.js?v=' + version;
            s.onload = function () { resolve(typeof global.forge !== 'undefined'); };
            s.onerror = function () {
                s.remove();
                resolve(false);
            };
            document.head.appendChild(s);
        }).then(function (ok) {
            if (!ok) forgeLoading = null;
            return ok;
        });
        return forgeLoading;
    }

    function reportExportFailure(endpoint, error, context) {
        const name = error && error.name ? String(error.name) : 'Error';
        const message = error && error.message ? String(error.message) : String(error);
        const payload = Object.assign({}, context || {}, {
            error_name: name.slice(0, 64),
            error_message: message.slice(0, 500),
            user_agent: (global.navigator && global.navigator.userAgent || '').slice(0, 300)
        });
        try {
            return global.fetch(endpoint, {
                method: 'POST',
                credentials: 'same-origin',
                keepalive: true,
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            }).then(function () { return undefined; }, function () { return undefined; });
        } catch (e) {
            return Promise.resolve();
        }
    }

    global.GadnetP12Export = {
        PBKDF2_ITERATIONS,
        SALT_BYTES,
        PASSPHRASE_LENGTH,
        generatePassphrase,
        certificateChainDer,
        buildPkcs12,
        buildEncryptedPem,
        triggerDownload,
        ensureForge,
        reportExportFailure
    };
})(typeof window !== 'undefined' ? window : globalThis);
