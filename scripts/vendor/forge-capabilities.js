/* GADNET exports encrypted PKCS#12; signature verification is not a browser API.
 * CVE-2026-85393 affects RSA PKCS#1 v1.5 verification through Forge 1.4.0.
 * Keep that capability unavailable until the upstream fix is reviewed.
 */
(function () {
    'use strict';
    const forge = typeof module === 'object' && module.exports && module.exports.pki
        ? module.exports : window.forge;
    if (!forge || !forge.pki || !forge.pki.rsa) {
        throw new Error('GADNET Forge capability restriction could not be installed');
    }
    const unsupported = function () {
        throw new Error('Forge signature verification is disabled in GADNET');
    };
    const original = forge.pki.rsa.setPublicKey;
    const restricted = function (n, e) {
        const key = original(n, e);
        Object.defineProperty(key, 'verify', { value: unsupported, writable: false, configurable: false });
        return key;
    };
    Object.defineProperty(forge.pki.rsa, 'setPublicKey', { value: restricted, writable: false, configurable: false });
    Object.defineProperty(forge.pki, 'setRsaPublicKey', { value: restricted, writable: false, configurable: false });
    Object.defineProperty(forge.pki, 'verifyCertificateChain', { value: unsupported, writable: false, configurable: false });
}());
