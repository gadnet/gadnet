(function (global) {
    'use strict';

    const NETWORK_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

    const HTTP_PREFIX_RE = /^HTTP\s+\d{3}:\s*/;
    const HTTP_STATUS_RE = /^HTTP\s+(\d{3}):\s*(.*)$/;

    class APIError extends Error {
        constructor(message, status, body) {
            super(message);
            this.name = 'APIError';
            this.status = status;
            this.body = body;
        }
    }

    function _t(key, fallback) {
        if (global && typeof global.t === 'function') {
            const translated = global.t(key);
            if (translated && translated !== key) {
                return translated;
            }
        }
        return fallback;
    }

    function extractError(input) {
        const fallback = _t('toast.unknownError', 'Unknown error');
        let message = null;
        let errorReference = null;

        if (input instanceof Error) {
            const body = input.body;
            if (body && typeof body === 'object') {
                const fromBody = extractError(body);
                if (fromBody.message && fromBody.message !== fallback) {
                    return fromBody;
                }
            }
            const raw = (input.message || '').replace(HTTP_PREFIX_RE, '').trim();
            return { message: raw || fallback, errorReference: null };
        }

        if (input && typeof input === 'object') {
            const detail = input.detail !== undefined ? input.detail : null;
            if (detail && typeof detail === 'object' && !Array.isArray(detail)) {
                if (typeof detail.message === 'string' && detail.message.length > 0) {
                    message = detail.message;
                }
                if (typeof detail.error_reference === 'string') {
                    errorReference = detail.error_reference;
                }
            } else if (Array.isArray(detail) && detail.length > 0) {
                const first = detail[0];
                if (first && typeof first.msg === 'string') {
                    message = first.msg;
                }
            } else if (typeof detail === 'string' && detail.length > 0) {
                message = detail;
            }

            if (!message && typeof input.message === 'string' && input.message.length > 0) {
                message = input.message.replace(HTTP_PREFIX_RE, '').trim();
            }
        } else if (typeof input === 'string' && input.length > 0) {
            message = input;
        }

        return { message: message || fallback, errorReference };
    }

    class APIClient {
        constructor() {
            this._toastUnavailableLogged = false;
        }

        _transport() {
            const auth = global.GadnetAuth;
            if (auth && typeof auth.apiCall === 'function') {
                return auth;
            }
            const SAS = global.SharedAuthService;
            if (SAS && typeof SAS.getInstance === 'function') {
                const instance = SAS.getInstance();
                if (instance && typeof instance.apiCall === 'function') {
                    return instance;
                }
            }
            throw new Error(
                'APIClient: no transport available. shared-auth.js must ' +
                'load before api-client.js (window.SharedAuthService and ' +
                'window.GadnetAuth are both unusable).'
            );
        }

        _showError(detail, status) {
            const toast = global.Toast;
            if (toast && typeof toast.error === 'function') {
                toast.error(detail || `Request failed (${status || 'network'})`);
            } else if (!this._toastUnavailableLogged) {
                console.error(
                    `[APIClient] Toast unavailable; error not surfaced to UI: ${detail}`
                );
                this._toastUnavailableLogged = true;
            }
        }

        _showRateLimitNotice() {
            const now = Date.now();
            if (this._lastRateLimitNotice && (now - this._lastRateLimitNotice) < 4000) {
                return;
            }
            this._lastRateLimitNotice = now;
            const toast = global.Toast;
            const fallback = 'Too many requests right now - please wait a moment.';
            const message = (global.t && global.t(fallback)) || fallback;
            if (toast && typeof toast.warning === 'function') {
                toast.warning(message);
            } else if (toast && typeof toast.info === 'function') {
                toast.info(message);
            } else if (toast && typeof toast.error === 'function') {
                toast.error(message);
            }
        }

        async request(method, path, opts) {
            const options = opts || {};
            const upper = String(method || 'GET').toUpperCase();
            if (NETWORK_METHODS.indexOf(upper) === -1) {
                throw new Error(`APIClient.request: unsupported method '${method}'`);
            }

            const transport = this._transport();

            let body;
            const rawBody = options.body;
            if (rawBody !== undefined && rawBody !== null) {
                const isBinary =
                    (typeof FormData !== 'undefined' && rawBody instanceof FormData) ||
                    (typeof Blob !== 'undefined' && rawBody instanceof Blob) ||
                    (typeof ArrayBuffer !== 'undefined' && rawBody instanceof ArrayBuffer) ||
                    (typeof URLSearchParams !== 'undefined' && rawBody instanceof URLSearchParams);
                if (isBinary || typeof rawBody === 'string') {
                    body = rawBody;
                } else {
                    body = JSON.stringify(rawBody);
                }
            }

            const fetchOptions = {
                method: upper,
            };
            if (body !== undefined) {
                fetchOptions.body = body;
            }
            if (options.signal !== undefined) {
                fetchOptions.signal = options.signal;
            }
            if (options.timeout !== undefined) {
                fetchOptions.timeout = options.timeout;
            }
            if (options.allowDuplicate === true) {
                fetchOptions.allowDuplicate = true;
            }
            if (options.headers && typeof options.headers === 'object') {
                fetchOptions.headers = options.headers;
            }
            if (options.cache !== undefined) {
                fetchOptions.cache = options.cache;
            }
            if (options.absolute === true) {
                fetchOptions.absolute = true;
            }

            try {
                return await transport.apiCall(path, fetchOptions);
            } catch (err) {
                if (err && err.name === 'AbortError') {
                    throw err;
                }
                const parsed = APIClient._parseError(err);
                const isSessionExpired =
                    err && (err.code === 'SESSION_EXPIRED' || err.message === 'SESSION_EXPIRED');
                const isRateLimited =
                    err && (err.code === 'RATE_LIMITED'
                        || parsed.status === 429
                        || (err && err.status === 429));
                if (isRateLimited) {
                    if (!options.silentError) {
                        this._showRateLimitNotice();
                    }
                } else if (!options.silentError && !isSessionExpired) {
                    this._showError(parsed.detail, parsed.status);
                }
                throw new APIError(
                    parsed.detail || err.message,
                    parsed.status || (err && err.status),
                    parsed.body
                );
            }
        }

        get(path, opts) {
            const options = opts || {};
            const swrKey = options.swrKey;
            if (!swrKey || !global.InstantCache) {
                return this.request('GET', path, options);
            }
            const cacheOpts = {
                maxAgeSeconds: typeof options.swrMaxAgeSeconds === 'number'
                    ? options.swrMaxAgeSeconds
                    : global.InstantCache.swrFloorSeconds(swrKey),
                storage: options.swrStorage,
            };
            if (!options.swrForce) {
                const cached = global.InstantCache.read(swrKey, cacheOpts);
                if (cached !== null && cached !== undefined) {
                    return Promise.resolve(cached);
                }
            }
            return this.request('GET', path, options).then((result) => {
                try {
                    global.InstantCache.store(swrKey, result, { storage: options.swrStorage });
                } catch (_e) {
                }
                return result;
            });
        }

        post(path, body, opts) {
            return this.request('POST', path, Object.assign({}, opts, { body }));
        }

        put(path, body, opts) {
            return this.request('PUT', path, Object.assign({}, opts, { body }));
        }

        patch(path, body, opts) {
            return this.request('PATCH', path, Object.assign({}, opts, { body }));
        }

        delete(path, opts) {
            return this.request('DELETE', path, opts);
        }

        static _parseError(err) {
            if (err && err.body && typeof err.body === 'object') {
                return { status: err.status, detail: extractError(err.body).message, body: err.body };
            }
            const message = (err && err.message) || '';
            const match = message.match(HTTP_STATUS_RE);
            if (match) {
                let body;
                try {
                    body = JSON.parse(match[2]);
                } catch (_jsonErr) {
                    body = match[2];
                }
                const detail =
                    body && typeof body === 'object' && body.detail
                        ? body.detail
                        : match[2];
                return { status: parseInt(match[1], 10), detail, body };
            }
            return { status: undefined, detail: message, body: undefined };
        }
    }

    global.APIClient = new APIClient();
    global.APIError = APIError;
    global.extractError = extractError;
})(window);
