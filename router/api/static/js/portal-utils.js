(function() {
    'use strict';

    function getCsrfToken() {
        const csrfField = document.getElementById('csrf-token-field');
        if (csrfField && csrfField.value) {
            return csrfField.value;
        }

        const cookies = document.cookie.split('; ');
        let csrfCookie = cookies.find(function(row) {
            return row.startsWith('__Host-csrf_token=');
        });
        if (!csrfCookie) {
            csrfCookie = cookies.find(function(row) {
                return row.startsWith('csrf_token=');
            });
        }
        return csrfCookie ? csrfCookie.split('=')[1] : null;
    }

    const MessageManager = {
        show: function(elementId, text, type, duration) {
            const messageEl = document.getElementById(elementId);
            if (!messageEl) return;

            messageEl.textContent = text;

            const validTypes = ['success', 'error', 'info', 'warning'];
            const safeType = validTypes.includes(type) ? type : 'info';

            messageEl.className = 'portal-message portal-message--' + safeType + ' show';

            if (duration > 0) {
                setTimeout(function() {
                    messageEl.classList.remove('show');
                }, duration);
            }
        },

        showError: function(text, duration) {
            this.show('error-message', text, 'error', duration || 5000);
            this.hide('success-message');
        },

        showSuccess: function(text, duration) {
            this.show('success-message', text, 'success', duration || 0);
            this.hide('error-message');
        },

        showStatus: function(text, type) {
            this.show('statusMessage', text, type, 0);
        },

        hide: function(elementId) {
            const messageEl = document.getElementById(elementId);
            if (messageEl) {
                messageEl.classList.remove('show');
            }
        }
    };

    async function fetchWithTimeout(url, options, timeout) {
        options = options || {};
        timeout = timeout || 10000;

        const controller = new AbortController();
        const timeoutId = setTimeout(function() {
            controller.abort();
        }, timeout);

        try {
            const response = await fetch(url, Object.assign({}, options, {
                signal: controller.signal
            }));
            clearTimeout(timeoutId);
            return response;
        } catch (error) {
            clearTimeout(timeoutId);
            if (error.name === 'AbortError') {
                throw new Error('Request timeout');
            }
            throw error;
        }
    }

    async function fetchWithCsrf(url, options, timeout) {
        options = options || {};
        timeout = timeout || 10000;

        const csrfToken = getCsrfToken();
        options.headers = options.headers || {};
        options.headers['X-CSRF-Token'] = csrfToken || '';

        return fetchWithTimeout(url, options, timeout);
    }

    const ConfigManager = {
        fields: {
            setupId: { id: 'setup-id-field', default: '' },
            setupIp: { id: 'setup-ip-field', default: 'setup.gadnet.lan' },
            httpsPort: { id: 'https-port-field', default: '8443' },
            setupDomain: { id: 'setup-domain-field', default: 'setup.gadnet.lan' },
            csrfToken: { id: 'csrf-token-field', default: '' }
        },

        get: function(key) {
            const field = this.fields[key];
            if (!field) {
                console.warn('[PortalUtils] Unknown config key:', key);
                return '';
            }
            const element = document.getElementById(field.id);
            return element ? element.value : field.default;
        },

        getAll: function() {
            const config = {};
            for (const key in this.fields) {
                if (this.fields.hasOwnProperty(key)) {
                    config[key] = this.get(key);
                }
            }
            return config;
        }
    };

    const ElementCache = {
        cache: {},

        get: function(id) {
            if (!this.cache[id]) {
                this.cache[id] = document.getElementById(id);
            }
            return this.cache[id];
        },

        clear: function() {
            this.cache = {};
        }
    };

    function base64ToBytes(base64url) {
        const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
        const padding = '='.repeat((4 - base64.length % 4) % 4);
        const binary = atob(base64 + padding);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        return bytes.buffer;
    }

    function bytesToBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        for (let i = 0; i < bytes.byteLength; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    }

    function credentialToJSON(credential) {
        if (!credential) return null;

        const result = {
            id: credential.id,
            rawId: bytesToBase64(credential.rawId),
            type: credential.type,
            response: {}
        };

        if (credential.response.authenticatorData) {
            result.response.authenticatorData = bytesToBase64(credential.response.authenticatorData);
        }
        if (credential.response.clientDataJSON) {
            result.response.clientDataJSON = bytesToBase64(credential.response.clientDataJSON);
        }
        if (credential.response.signature) {
            result.response.signature = bytesToBase64(credential.response.signature);
        }
        if (credential.response.userHandle) {
            result.response.userHandle = bytesToBase64(credential.response.userHandle);
        }
        if (credential.response.attestationObject) {
            result.response.attestationObject = bytesToBase64(credential.response.attestationObject);
        }

        return result;
    }

    window.PortalUtils = {
        getCsrfToken: getCsrfToken,
        MessageManager: MessageManager,
        fetchWithTimeout: fetchWithTimeout,
        fetchWithCsrf: fetchWithCsrf,
        ConfigManager: ConfigManager,
        ElementCache: ElementCache,
        base64ToBytes: base64ToBytes,
        bytesToBase64: bytesToBase64,
        credentialToJSON: credentialToJSON
    };

})();
