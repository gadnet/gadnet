'use strict';

class WebAuthnUtils {
    static base64urlToArrayBuffer(base64url) {
        const padding = '='.repeat((4 - (base64url.length % 4)) % 4);
        const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/') + padding;
        const binaryString = atob(base64);
        const bytes = new Uint8Array(binaryString.length);
        for (let i = 0; i < binaryString.length; i++) {
            bytes[i] = binaryString.charCodeAt(i);
        }
        return bytes.buffer;
    }

    static arrayBufferToBase64url(arrayBuffer) {
        const bytes = new Uint8Array(arrayBuffer);
        let binaryString = '';
        for (let i = 0; i < bytes.length; i++) {
            binaryString += String.fromCharCode(bytes[i]);
        }
        const base64 = btoa(binaryString);
        return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    }

    static prepareRegistrationOptions(options) {
        options.challenge = this.base64urlToArrayBuffer(options.challenge);

        options.user.id = this.base64urlToArrayBuffer(options.user.id);

        if (options.excludeCredentials) {
            options.excludeCredentials.forEach(cred => {
                cred.id = this.base64urlToArrayBuffer(cred.id);
            });
        }

        return options;
    }

    static selectAuthenticator(options, method, registration = false) {
        const hints = {external: 'security-key', platform: 'client-device', phone: 'hybrid'};
        if (!Object.hasOwn(hints, method)) return options;
        const attachment = method === 'platform' ? 'platform' : 'cross-platform';
        const selection = options.authenticatorSelection || {};
        if (registration && selection.authenticatorAttachment && selection.authenticatorAttachment !== attachment) {
            const error = new Error('Authenticator does not meet requirements');
            error.name = 'ConstraintError';
            throw error;
        }
        options.hints = [hints[method]];
        if (registration) options.authenticatorSelection = {...selection, authenticatorAttachment: attachment};
        return options;
    }

    static prepareAuthenticationOptions(options) {
        options.challenge = this.base64urlToArrayBuffer(options.challenge);

        if (options.allowCredentials) {
            options.allowCredentials.forEach(cred => {
                cred.id = this.base64urlToArrayBuffer(cred.id);
            });
        }

        return options;
    }

    static processRegistrationResponse(credential, credentialName = null) {
        const response = {
            id: credential.id,
            rawId: this.arrayBufferToBase64url(credential.rawId),
            response: {
                clientDataJSON: this.arrayBufferToBase64url(credential.response.clientDataJSON),
                attestationObject: this.arrayBufferToBase64url(credential.response.attestationObject)
            },
            type: credential.type
        };

        if (credentialName) {
            response.credential_name = credentialName;
        }

        if (credential.authenticatorAttachment) {
            response.authenticator_attachment = credential.authenticatorAttachment;
        }

        if (credential.response.getTransports) {
            response.transports = credential.response.getTransports();
        }

        return response;
    }

    static processAuthenticationResponse(credential) {
        return {
            id: credential.id,
            rawId: this.arrayBufferToBase64url(credential.rawId),
            response: {
                authenticatorData: this.arrayBufferToBase64url(credential.response.authenticatorData),
                clientDataJSON: this.arrayBufferToBase64url(credential.response.clientDataJSON),
                signature: this.arrayBufferToBase64url(credential.response.signature),
                userHandle: credential.response.userHandle ?
                    this.arrayBufferToBase64url(credential.response.userHandle) : null
            },
            type: credential.type
        };
    }

    static isSupported() {
        return window.PublicKeyCredential !== undefined;
    }

    static isSecureContext() {
        return window.isSecureContext;
    }

    static isNetworkError(error) {
        return error instanceof TypeError
            && /fetch|network|load failed/i.test(String(error.message || ''));
    }

    static getErrorMessage(error, texts = {}) {
        const tr = (key, fallback, own) => own
            || (typeof window.t === 'function' ? window.t(key, fallback) : fallback);
        if (WebAuthnUtils.isNetworkError(error)) {
            return tr('webauthn.error.network', 'No connection to the router. Check your Wi-Fi and try again.', texts.network);
        }
        switch (error && error.name) {
            case 'NotAllowedError':
                return tr('webauthn.error.cancelled', 'Authentication was cancelled or timed out', texts.cancelled);
            case 'InvalidStateError':
                return tr('webauthn.error.alreadyRegistered', 'Authenticator is already registered', texts.alreadyRegistered);
            case 'NotSupportedError':
                return tr('webauthn.error.notSupported', 'WebAuthn is not supported on this device');
            case 'SecurityError':
                return tr('webauthn.error.security', 'Security requirements not met');
            case 'AbortError':
                return tr('webauthn.error.aborted', 'Authentication was aborted', texts.cancelled);
            case 'ConstraintError':
                return tr('webauthn.error.constraint', 'Authenticator does not meet requirements');
            case 'NotReadableError':
                return tr('webauthn.error.notReadable', 'Authenticator error occurred');
            case 'UnknownError':
                return tr('webauthn.error.unknown', 'Unknown error occurred');
            default: {
                const extracted = typeof window.extractError === 'function'
                    ? window.extractError(error)
                    : null;
                return (extracted && extracted.message)
                    || tr('webauthn.error.failed', 'Authentication failed', texts.failed);
            }
        }
    }

    static async isPlatformAuthenticatorAvailable() {
        if (!this.isSupported()) return false;
        try {
            return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
        } catch {
            return false;
        }
    }

    static isCaptivePortalBrowser() {
        const ua = navigator.userAgent.toLowerCase();
        return /captivewebsheet|captiveportal|connectivity|networkcheck|ncsi/i.test(ua) ||
               (this.isSupported() === false && /safari|chrome/i.test(ua));
    }

    static async checkCertificateChain() {
        try {
            const response = await fetch('/health', {
                credentials: 'same-origin',
                cache: 'no-store'
            });
            return { trusted: response.ok, error: null };
        } catch (e) {
            return {
                trusted: false,
                error: "SSL certificate may not be trusted. Install CA certificate in system settings."
            };
        }
    }

    static async diagnoseEnvironment() {
        return {
            webauthnSupported: this.isSupported(),
            secureContext: this.isSecureContext(),
            platformAuthenticator: await this.isPlatformAuthenticatorAvailable(),
            isCaptivePortal: this.isCaptivePortalBrowser(),
            protocol: window.location.protocol,
            hostname: window.location.hostname,
            port: window.location.port || (window.location.protocol === 'https:' ? '443' : '80'),
            userAgent: navigator.userAgent.substring(0, 150)
        };
    }

    static async getDetailedErrorMessage() {
        const diag = await this.diagnoseEnvironment();

        if (!diag.webauthnSupported) {
            return {
                error: "Browser does not support WebAuthn",
                details: "Your browser does not support the WebAuthn protocol (passkeys).",
                fix: "Use Chrome 67+, Firefox 60+, Safari 13+, or Edge 79+"
            };
        }

        if (!diag.secureContext) {
            return {
                error: "HTTPS connection required",
                details: `Current connection: ${diag.protocol}`,
                fix: `Open the page via HTTPS: https://${diag.hostname}${diag.port !== '443' ? ':' + diag.port : ''}`
            };
        }

        if (diag.isCaptivePortal) {
            return {
                error: "Mini-browser does not support biometrics",
                details: "Captive portal mini-browser has limited functionality and does not support WebAuthn.",
                fix: `Open Safari/Chrome manually and enter: https://${diag.hostname}${diag.port !== '443' ? ':' + diag.port : ''}`
            };
        }

        if (!diag.platformAuthenticator) {
            return {
                error: "No biometric authenticator available",
                details: "Device does not have biometrics or TPM configured.",
                fix: "Configure Windows Hello / Touch ID / fingerprint in device settings, or use a hardware security key"
            };
        }

        const certCheck = await this.checkCertificateChain();
        if (!certCheck.trusted) {
            return {
                error: "SSL certificate not trusted",
                details: certCheck.error,
                fix: "Install the CA certificate in your device's trusted certificates store"
            };
        }

        return { error: null, details: null, fix: null };
    }

    static formatDetailedError(errorInfo) {
        if (!errorInfo || !errorInfo.error) {
            return null;
        }
        let message = errorInfo.error;
        if (errorInfo.details) {
            message += `\n\n${errorInfo.details}`;
        }
        if (errorInfo.fix) {
            message += `\n\nFix: ${errorInfo.fix}`;
        }
        return message;
    }

    static async clientCapabilities() {
        try {
            if (typeof PublicKeyCredential === 'undefined'
                || typeof PublicKeyCredential.getClientCapabilities !== 'function') {
                return null;
            }
            const caps = await PublicKeyCredential.getClientCapabilities();
            const out = {};
            for (const key of ['relatedOrigins', 'userVerifyingPlatformAuthenticator',
                'passkeyPlatformAuthenticator', 'hybridTransport']) {
                if (caps && typeof caps[key] === 'boolean') out[key] = caps[key];
            }
            return Object.keys(out).length > 0 ? out : null;
        } catch (_) {
            return null;
        }
    }

    static async relatedOriginsPreflight(options) {
        const rpId = String(options?.rp?.id || '');
        const host = String(window.location?.hostname || '');
        if (!rpId || rpId === host || rpId.includes('.')) return null;
        const caps = await this.clientCapabilities();
        if (!caps || caps.relatedOrigins !== false) return null;
        const err = new Error(
            `RP ID "${rpId}" is not a registrable suffix of "${host}" and this browser reports relatedOrigins=false`
        );
        err.name = 'RelatedOriginsUnsupported';
        return err;
    }

    static reportCeremonyFailure(url, error, { rpId = '', startedAt = null, phase = 'create' } = {}) {
        try {
            const match = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)
                || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
            const headers = { 'Content-Type': 'application/json' };
            if (match) headers['X-CSRF-Token'] = decodeURIComponent(match[1]);
            this.clientCapabilities().then((capabilities) => {
                const report = {
                    phase: String(phase).slice(0, 32),
                    error_name: String(error?.name || 'UnknownError').replace(/[^A-Za-z0-9_.-]/g, '').slice(0, 64) || 'UnknownError',
                    error_message: String(error?.message || '').slice(0, 256),
                    page_host: String(window.location?.host || '').slice(0, 128),
                    rp_id: String(rpId || '').replace(/[^A-Za-z0-9.-]/g, '').slice(0, 128)
                };
                if (startedAt !== null) {
                    report.elapsed_ms = Math.min(600000, Math.max(0, Math.round(performance.now() - startedAt)));
                }
                if (capabilities) report.client_capabilities = capabilities;
                return fetch(url, {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers,
                    body: JSON.stringify(report)
                });
            }).catch(() => {});
        } catch (_) {
        }
    }
}

window.WebAuthnUtils = WebAuthnUtils;