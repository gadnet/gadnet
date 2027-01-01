'use strict';

class RedirectValidator {
    static ALLOWED_HOSTS = [
        window.location.hostname,
        'localhost', '127.0.0.1', '192.168.100.1'
    ];

    static validateAndReturn(url, defaultUrl = `https://${window.location.hostname}:8443/admin/`) {
        if (RedirectValidator.isValid(url)) {
            return url;
        }
        return defaultUrl;
    }

    static isValid(url) {
        if (!url || typeof url !== 'string') {
            return false;
        }

        try {
            if (url.startsWith('/')) {
                if (url.startsWith('//')) {
                    console.warn('[GADNET SECURITY] Blocked protocol-relative redirect:', url);
                    return false;
                }
                return true;
            }

            const urlObj = new URL(url);

            if (!['http:', 'https:'].includes(urlObj.protocol)) {
                console.warn('[GADNET SECURITY] Blocked non-http redirect:', url);
                return false;
            }

            const isAllowed = RedirectValidator.ALLOWED_HOSTS.some(host =>
                urlObj.hostname === host || urlObj.hostname.endsWith('.' + host)
            );

            if (!isAllowed) {
                console.warn('[GADNET SECURITY] Blocked redirect to untrusted host:', urlObj.hostname);
                return false;
            }

            return true;
        } catch (e) {
            console.warn('[GADNET SECURITY] Invalid redirect URL:', url);
            return false;
        }
    }

    static getFromMeta(metaName = 'redirect-url', defaultUrl = `https://${window.location.hostname}:8443/admin/`) {
        const metaTag = document.querySelector(`meta[name="${metaName}"]`);
        const candidateUrl = metaTag ? metaTag.content : defaultUrl;
        return RedirectValidator.validateAndReturn(candidateUrl, defaultUrl);
    }

    static addTrustedHost(host) {
        if (host && !RedirectValidator.ALLOWED_HOSTS.includes(host)) {
            RedirectValidator.ALLOWED_HOSTS.push(host);
            console.log('[GADNET] Added trusted redirect host:', host);
        }
    }
}

if (typeof window !== 'undefined') {
    window.RedirectValidator = RedirectValidator;

    const setupIpEl = document.getElementById('setup-ip');
    const setupDomainEl = document.getElementById('setup-domain');
    if (setupIpEl && setupIpEl.value) {
        RedirectValidator.addTrustedHost(setupIpEl.value);
    }
    if (setupDomainEl && setupDomainEl.value) {
        RedirectValidator.addTrustedHost(setupDomainEl.value);
    }
}

if (typeof module !== 'undefined' && module.exports) {
    module.exports = { RedirectValidator };
}
