'use strict';

const GadnetLogger = {
    isDevelopment: () => window.DEBUG_MODE === true,

    log: (message, data = null) => {
        if (GadnetLogger.isDevelopment()) {
            console.log(`[GADNET] ${message}`, data || '');
        }
    },

    error: (message, error = null) => {
        if (GadnetLogger.isDevelopment()) {
            console.error(`[GADNET ERROR] ${message}`, error || '');
        } else {
            const context = typeof message === 'string' ? message.split(':')[0].trim() : 'Unknown';
            console.error(`[GADNET] Error: ${context}. Enable DEBUG_MODE for details.`);
        }
    },

    warn: (message, data = null) => {
        if (GadnetLogger.isDevelopment()) {
            console.warn(`[GADNET WARN] ${message}`, data || '');
        }
    },

    info: (message, data = null) => {
        if (GadnetLogger.isDevelopment()) {
            console.info(`[GADNET INFO] ${message}`, data || '');
        }
    }
};

const CSRF_TOKEN_TTL_MS = 50 * 60 * 1000;
const REFRESH_RECENCY_MS = 5000;
const REFRESH_CROSS_TAB_MS = 30000;
const KEEPALIVE_INTERVAL_MS = 60 * 1000;
const ACTIVE_THRESHOLD_MS = 5 * 60 * 1000;
const REFRESH_MARGIN_MS = 120 * 1000;
const FALLBACK_ACCESS_TOKEN_TTL_MS = 15 * 60 * 1000;
const REFRESH_TIMEOUT_MS = 15000;
const LAST_REFRESH_PERSIST_KEY = 'gadnet-last-refresh';

const CERT_BEGIN_MARKER_RE = /-----BEGIN CERTIFICATE-----/g;
const CERT_END_MARKER_RE = /-----END CERTIFICATE-----/g;
const CERT_BASE64_RE = /^[A-Za-z0-9+/]+=*$/;
const CERT_CONTROL_CHARS_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F]/;

class SecureTokenStorage {

    static removeToken() {
        try {
            sessionStorage.removeItem('gadnet_token');
            localStorage.removeItem('gadnet_token');

            document.cookie = 'gadnet_token=; expires=Thu, 01 Jan 1970 00:00:00 UTC; path=/; Secure; SameSite=Strict';

            GadnetLogger.log('Token removed from all storage locations');
        } catch (error) {
            GadnetLogger.error('Failed to remove token completely:', error);
        }
    }
}

class SharedAuthService {
    static _esc(value) {
        return String(value)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    static _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    static redirectToLogin(reason = null) {
        const url = new URL('/auth/login', window.location.origin);
        if (reason) url.searchParams.set('reason', reason);
        window.location.href = url.toString();
    }

    static _lastAuthProbeOk = null;

    static _reconnecting = false;

    #pendingRequests = new Map();
    #pinAttempts = {
        count: 0,
        lockoutUntil: 0,
        MAX_ATTEMPTS: 3,
        LOCKOUT_DURATIONS: [30000, 60000, 300000]
    };
    #pending2FA = null;
    
    #activeRequests = 0;
    #MAX_CONCURRENT = (typeof window !== 'undefined'
        && window.GADNET_UI_PERF
        && typeof window.GADNET_UI_PERF.maxConcurrent === 'number'
        && window.GADNET_UI_PERF.maxConcurrent > 0)
        ? window.GADNET_UI_PERF.maxConcurrent
        : 10;
    #requestQueue = [];

    async #enqueueRequest(taskFn) {
        if (this.#activeRequests >= this.#MAX_CONCURRENT) {
            await new Promise(resolve => this.#requestQueue.push(resolve));
        }
        this.#activeRequests++;
        try {
            return await taskFn();
        } finally {
            this.#activeRequests--;
            if (this.#requestQueue.length > 0) {
                const next = this.#requestQueue.shift();
                next();
            }
        }
    }

    constructor() {
        this.apiBase = '/admin/api';
        this.token = null;
        this.user = null;
        this.csrfToken = null;
        this.csrfTokenExpiry = 0;

        SecureTokenStorage.removeToken();
    }

    #checkPinLockout() {
        const now = Date.now();
        if (this.#pinAttempts.lockoutUntil > now) {
            const remaining = Math.ceil((this.#pinAttempts.lockoutUntil - now) / 1000);
            return { locked: true, remaining };
        }
        return { locked: false };
    }

    #handlePinFailure() {
        this.#pinAttempts.count++;
        if (this.#pinAttempts.count >= this.#pinAttempts.MAX_ATTEMPTS) {
            const lockoutIndex = Math.min(
                Math.floor(this.#pinAttempts.count / this.#pinAttempts.MAX_ATTEMPTS) - 1,
                this.#pinAttempts.LOCKOUT_DURATIONS.length - 1
            );
            this.#pinAttempts.lockoutUntil = Date.now() +
                this.#pinAttempts.LOCKOUT_DURATIONS[Math.max(0, lockoutIndex)];
            GadnetLogger.warn(`PIN lockout activated: ${this.#pinAttempts.LOCKOUT_DURATIONS[lockoutIndex] / 1000}s`);
        }
    }

    #resetPinAttempts() {
        this.#pinAttempts.count = 0;
        this.#pinAttempts.lockoutUntil = 0;
    }

    static getInstance() {
        if (!SharedAuthService.instance) {
            SharedAuthService.instance = new SharedAuthService();
        }
        return SharedAuthService.instance;
    }

    async getCSRFToken(forceRefresh = false) {
        if (window.MockDataService && window.MockDataService.useMockData) {
            return 'mock-csrf-token';
        }

        if (!forceRefresh) {
            const liveCookie = this._readCsrfCookie();
            if (liveCookie) {
                this.csrfToken = liveCookie;
                return liveCookie;
            }
        }

        const now = Date.now();
        if (!forceRefresh && this.csrfToken && now < this.csrfTokenExpiry) {
            return this.csrfToken;
        }

        if (this._csrfInFlight) {
            return this._csrfInFlight;
        }
        this._csrfInFlight = this._fetchCSRFTokenWithRetry().finally(() => {
            this._csrfInFlight = null;
        });
        return this._csrfInFlight;
    }

    _readCsrfCookie() {
        try {
            if (typeof document === 'undefined' || !document.cookie) {
                return null;
            }
            const match = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)
                || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
            if (!match || !match[1]) {
                return null;
            }
            return decodeURIComponent(match[1]);
        } catch (_e) {
            return null;
        }
    }

    async _fetchCSRFTokenWithRetry() {
        const maxRetries = 3;
        const csrfTimeout = typeof GADNET_CONFIG !== 'undefined'
            ? GADNET_CONFIG.TIMEOUTS.CSRF_FETCH
            : 10000;

        for (let attempt = 0; attempt < maxRetries; attempt++) {
            try {
                const controller = new AbortController();
                const timeoutId = setTimeout(() => controller.abort(), csrfTimeout);

                const response = await fetch('/auth/csrf-token', {
                    method: 'GET',
                    signal: controller.signal
                });
                clearTimeout(timeoutId);

                if (response.ok) {
                    const data = await response.json();

                    if (!data.csrf_token || typeof data.csrf_token !== 'string' || data.csrf_token.length < 16) {
                        throw new Error('Invalid CSRF token received from server');
                    }

                    this.csrfToken = data.csrf_token;
                    this.csrfTokenExpiry = Date.now() + CSRF_TOKEN_TTL_MS;
                    GadnetLogger.log('CSRF token refreshed and validated');
                    return this.csrfToken;
                } else if (response.status === 403) {
                    const isLastAttempt = attempt === maxRetries - 1;
                    if (!isLastAttempt) {
                        const backoffMs = Math.min(1000 * Math.pow(2, attempt), 5000);
                        GadnetLogger.warn(`CSRF 403 error, retrying in ${backoffMs}ms (attempt ${attempt + 1}/${maxRetries})`);
                        await this.#sleep(backoffMs);
                        continue;
                    }
                    const errorText = await response.text().catch(() => 'Unknown error');
                    throw new Error(`Failed to get CSRF token: ${response.status} ${errorText}`);
                } else {
                    const errorText = await response.text().catch(() => 'Unknown error');
                    throw new Error(`Failed to get CSRF token: ${response.status} ${errorText}`);
                }
            } catch (error) {
                const isLastAttempt = attempt === maxRetries - 1;

                if (error.name === 'AbortError') {
                    if (!isLastAttempt) {
                        const backoffMs = Math.min(1000 * Math.pow(2, attempt), 5000);
                        GadnetLogger.warn(`CSRF timeout, retrying in ${backoffMs}ms (attempt ${attempt + 1}/${maxRetries})`);
                        await this.#sleep(backoffMs);
                        continue;
                    }
                    GadnetLogger.error('CSRF token request timeout after all retries');
                    throw new Error('CSRF token request timeout');
                }

                if (!isLastAttempt && this.#isRetryableCSRFError(error)) {
                    const backoffMs = Math.min(1000 * Math.pow(2, attempt), 5000);
                    GadnetLogger.warn(`CSRF error, retrying in ${backoffMs}ms: ${error.message}`);
                    await this.#sleep(backoffMs);
                    continue;
                }

                GadnetLogger.error('Error getting CSRF token:', error);
                throw error;
            }
        }

        throw new Error('Failed to get CSRF token after all retries');
    }

    #isRetryableCSRFError(error) {
        const message = error.message || '';
        return message.includes('403') ||
               message.includes('NetworkError') ||
               message.includes('Failed to fetch');
    }

    _deviceHintHeaders(url) {
        if (typeof url !== 'string' || !url.startsWith('/admin/api')) {
            return {};
        }
        if (this._deviceHints !== undefined) {
            return this._deviceHints;
        }

        const hints = {};
        try {
            const width = (typeof screen !== 'undefined') ? screen.width : null;
            if (Number.isFinite(width) && width > 0) {
                if (width < 768) hints['X-GADNET-Display'] = 'small';
                else if (width <= 1024) hints['X-GADNET-Display'] = 'medium';
                else if (width <= 1440) hints['X-GADNET-Display'] = 'large';
                else hints['X-GADNET-Display'] = 'xlarge';
            }

            const offset = -new Date().getTimezoneOffset();
            if (Number.isFinite(offset) && offset >= -720 && offset <= 840) {
                hints['X-GADNET-TZ'] = String(offset);
            }
        } catch (_) {
        }

        this._deviceHints = hints;
        return hints;
    }

    _requiresReplayHeaders(url, method) {
        return method === 'POST' && /^\/admin\/api\/admin\/(?:generate-recovery-seed|escrow\/generate)\/?(?:\?.*)?$/.test(url);
    }

    async apiCall(endpoint, options = {}) {
        const url = options.absolute === true ? endpoint : `${this.apiBase}${endpoint}`;

        const method = (options.method || 'GET').toUpperCase();
        const needsCSRF = ['POST', 'PUT', 'DELETE', 'PATCH'].includes(method);
        const replayProtected = this._requiresReplayHeaders(url, method);

        const requestKey = `${method}:${endpoint}`;
        if (!options.allowDuplicate) {
            if (this.#pendingRequests.has(requestKey)) {
                GadnetLogger.warn(`Duplicate request merged/blocked: ${requestKey}`);
                return this.#pendingRequests.get(requestKey);
            }
        }

        const body = options.body;
        const isBinaryBody =
            (typeof FormData !== 'undefined' && body instanceof FormData) ||
            (typeof Blob !== 'undefined' && body instanceof Blob) ||
            (typeof ArrayBuffer !== 'undefined' && body instanceof ArrayBuffer) ||
            (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams);

        let headers = isBinaryBody ? {} : {
            'Content-Type': 'application/json'
        };

        Object.assign(headers, this._deviceHintHeaders(url));

        if (needsCSRF) {
            try {
                const csrfToken = await this.getCSRFToken(replayProtected);
                if (!csrfToken) {
                    throw new Error('CSRF token is empty or invalid');
                }
                headers['X-CSRF-Token'] = csrfToken;
            } catch (error) {
                GadnetLogger.error('SECURITY ERROR: Failed to get CSRF token for request:', error);

                throw new Error(`CSRF protection failed: ${error.message}. Request blocked for security.`);
            }
        }

        const {
            headers: callerHeaders,
            absolute: _absolute,
            isFormData: _isFormData,
            allowDuplicate: _allowDuplicate,
            suppressSessionModal: _suppressSessionModal,
            signal: callerSignal,
            _retry,
            _csrfRetry,
            ...restOptions
        } = options;
        const config = {
            headers: { ...headers, ...(callerHeaders || {}) },
            ...restOptions
        };
        if (replayProtected) {
            const nonce = globalThis.crypto.getRandomValues(new Uint8Array(16));
            config.headers['X-Request-Nonce'] = Array.from(nonce, (byte) =>
                byte.toString(16).padStart(2, '0')).join('');
            config.headers['X-Request-Timestamp'] = new Date().toISOString();
        }

        const defaultTimeout = typeof GADNET_CONFIG !== 'undefined'
            ? GADNET_CONFIG.TIMEOUTS.API_CALL
            : 30000;
        const timeoutMs = options.timeout || defaultTimeout;
        const _perfStart = (typeof performance !== 'undefined'
            && typeof performance.now === 'function')
            ? performance.now()
            : null;
        const _perfTrackable = _perfStart !== null
            && typeof window !== 'undefined'
            && window.perfTracer
            && typeof window.perfTracer.recordDuration === 'function'
            && typeof this.apiBase === 'string'
            && this.apiBase.startsWith('/admin/api');

        const requestPromise = (async () => {
            const runTask = async () => {
                const controller = new AbortController();
                let timedOut = false;
                const timeoutId = setTimeout(() => { timedOut = true; controller.abort(); }, timeoutMs);
                if (callerSignal) {
                    if (callerSignal.aborted) {
                        controller.abort();
                    } else {
                        callerSignal.addEventListener('abort', () => controller.abort(), { once: true });
                    }
                }
                let willRetry = false;

                try {
                    const response = await fetch(url, {
                        ...config,
                        credentials: 'same-origin',
                        signal: controller.signal
                    });
                    clearTimeout(timeoutId);

                    if (response.status === 403 && needsCSRF && !options._csrfRetry && !replayProtected) {
                        GadnetLogger.warn('403 on state-changing request - refreshing CSRF token and retrying once');
                        try {
                            await this.getCSRFToken(true);
                        } catch (csrfError) {
                            GadnetLogger.error('CSRF refresh after 403 failed:', csrfError);
                            return await this.handleResponse(response, { suppressSessionModal: options.suppressSessionModal });
                        }
                        throw new Error('CSRF_REFRESHED_RETRY');
                    }

                    return await this.handleResponse(response, {
                        suppressSessionModal: options.suppressSessionModal,
                        isRetry: options._retry === true,
                    });
                } catch (error) {
                    clearTimeout(timeoutId);

                    if (error.message === 'TOKEN_REFRESHED_RETRY' && !options._retry && !replayProtected) {
                        GadnetLogger.log('Retrying request after token refresh...');
                        willRetry = true;
                        return this.apiCall(endpoint, { ...options, _retry: true });
                    }

                    if (error.message === 'TOKEN_REFRESHED_RETRY' && options._retry) {
                        GadnetLogger.warn('Token refresh looped after retry - treating session as expired');
                        this._triggerSessionExpired(options.suppressSessionModal);
                        const expired = new Error('SESSION_EXPIRED');
                        expired.code = 'SESSION_EXPIRED';
                        expired.status = 401;
                        throw expired;
                    }

                    if (error.message === 'CSRF_REFRESHED_RETRY' && !options._csrfRetry) {
                        GadnetLogger.log('Retrying request with refreshed CSRF token...');
                        willRetry = true;
                        const retryPromise = this.apiCall(endpoint, { ...options, _csrfRetry: true, allowDuplicate: true });
                        if (!options.allowDuplicate) {
                            this.#pendingRequests.set(requestKey, retryPromise);
                            retryPromise.finally(() => {
                                if (this.#pendingRequests.get(requestKey) === retryPromise) {
                                    this.#pendingRequests.delete(requestKey);
                                }
                            });
                        }
                        return retryPromise;
                    }

                    if (error.name === 'AbortError') {
                        if (timedOut) {
                            throw new Error('Request timeout');
                        }
                        const abortError = new Error('Request aborted');
                        abortError.name = 'AbortError';
                        throw abortError;
                    }
                    throw error;
                } finally {
                    if (!options.allowDuplicate && !willRetry) {
                        this.#pendingRequests.delete(requestKey);
                    }
                    if (_perfTrackable) {
                        try {
                            const _dur = performance.now() - _perfStart;
                            window.perfTracer.recordDuration(
                                'time_to_tab_load',
                                _dur,
                                endpoint
                            );
                        } catch (_perfErr) {
                        }
                    }
                }
            };
            return (options._retry || options._csrfRetry)
                ? await runTask()
                : await this.#enqueueRequest(runTask);
        })();

        if (!options.allowDuplicate) {
            this.#pendingRequests.set(requestKey, requestPromise);
        }

        return requestPromise;
    }

    async apiCallWithRetry(endpoint, options = {}, maxRetries = 3) {
        const url = options.absolute === true ? endpoint : `${this.apiBase}${endpoint}`;
        if (this._requiresReplayHeaders(url, (options.method || 'GET').toUpperCase())) {
            return this.apiCall(endpoint, options);
        }
        for (let attempt = 0; attempt <= maxRetries; attempt++) {
            try {
                return await this.apiCall(endpoint, { ...options, allowDuplicate: true });
            } catch (error) {
                const isLastAttempt = attempt === maxRetries;
                const isRetryable = this.#isRetryableError(error);

                if (isLastAttempt || !isRetryable) {
                    throw error;
                }

                const delay = Math.min(1000 * Math.pow(2, attempt), 10000);
                GadnetLogger.warn(`Request failed (attempt ${attempt + 1}/${maxRetries + 1}), retrying in ${delay}ms...`);

                await this.#sleep(delay);
            }
        }

        throw new Error('apiCallWithRetry exhausted retries');
    }

    #isRetryableError(error) {
        const message = error.message || '';

        if (message === 'Request timeout' ||
            message.includes('NetworkError') ||
            message.includes('Failed to fetch')) {
            return true;
        }

        if (message.includes('500') ||
            message.includes('502') ||
            message.includes('503') ||
            message.includes('504')) {
            return true;
        }

        return false;
    }

    #sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    async _fetchSessionConfig() {
        try {
            if (sessionStorage.getItem('gadnet-lock-timeout') !== null) {
                return;
            }
        } catch (_) {
        }
        try {
            const resp = await this._fetchWithTimeout('/auth/session-config', { credentials: 'same-origin' });
            if (resp.ok) {
                const cfg = await resp.json();
                if (cfg.lock_screen_timeout_minutes) {
                    sessionStorage.setItem('gadnet-lock-timeout', String(cfg.lock_screen_timeout_minutes));
                }
                if (cfg.lock_screen_max_attempts) {
                    sessionStorage.setItem('gadnet-lock-max-attempts', String(cfg.lock_screen_max_attempts));
                }
                if (cfg.idle_logout_minutes) {
                    sessionStorage.setItem('gadnet-idle-logout', String(cfg.idle_logout_minutes));
                }
            }
        } catch (e) {
        }
    }

    _persistRefreshStamp(ts) {
        try {
            localStorage.setItem(LAST_REFRESH_PERSIST_KEY, String(ts));
        } catch (_) {
        }
    }

    _readPersistedRefreshStamp() {
        try {
            const v = parseInt(localStorage.getItem(LAST_REFRESH_PERSIST_KEY), 10);
            return Number.isFinite(v) ? v : 0;
        } catch (_) {
            return 0;
        }
    }

    _clearPersistedRefreshStamp() {
        this.lastRefreshTime = 0;
        try {
            localStorage.removeItem(LAST_REFRESH_PERSIST_KEY);
        } catch (_) {
        }
    }

    async refreshToken(force = false) {
        const monitor = SharedAuthService.instance;
        if (monitor && monitor !== this && monitor._activityMonitorInitialized) {
            return monitor.refreshToken(force);
        }
        if (this._refreshInFlight) {
            GadnetLogger.log('Token refresh already in progress, reusing existing request');
            return this._refreshInFlight;
        }
        if (force) {
            this._refreshInFlight = this._doRefreshToken().finally(() => {
                this._refreshInFlight = null;
            });
            return this._refreshInFlight;
        }
        const lastRefresh = this.lastRefreshTime || this._readPersistedRefreshStamp();
        if (lastRefresh && (Date.now() - lastRefresh) < REFRESH_RECENCY_MS) {
            this.lastRefreshTime = lastRefresh;
            GadnetLogger.log('Token refreshed recently, reusing fresh cookie');
            return true;
        }
        this._refreshInFlight = this._doRefreshToken().finally(() => {
            this._refreshInFlight = null;
        });
        return this._refreshInFlight;
    }

    async _doRefreshToken() {
        if ((window.MockDataService && window.MockDataService.useMockData)
            || window.GADNET_DEV_MOCK_ENABLED === true) {
            return true;
        }

        const maxRetries = 3;
        const refreshTimeout = typeof GADNET_CONFIG !== 'undefined'
            ? GADNET_CONFIG.TIMEOUTS.TOKEN_REFRESH
            : REFRESH_TIMEOUT_MS;

        for (let attempt = 0; attempt < maxRetries; attempt++) {
            try {
                GadnetLogger.log('Attempting token refresh...');

                const controller = new AbortController();
                const timeoutId = setTimeout(() => controller.abort(), refreshTimeout);

                const idleSeconds = Number.isFinite(this.lastActivity)
                    ? Math.max(0, Math.floor((Date.now() - this.lastActivity) / 1000))
                    : 0;

                const response = await fetch('/auth/refresh', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-Idle-Seconds': String(idleSeconds),
                    },
                    body: JSON.stringify({}),
                    keepalive: true,
                    signal: controller.signal
                });

                clearTimeout(timeoutId);

                if (response.ok) {
                    const data = await response.json();
                    GadnetLogger.log('Token refreshed successfully');
                    if (data && Number.isFinite(data.expires_in)) {
                        this._accessTokenExpiresAt = Date.now() + data.expires_in * 1000;
                    }
                    this.csrfToken = null;
                    this.csrfTokenExpiry = 0;
                    this.lastRefreshTime = Date.now();
                    this._persistRefreshStamp(this.lastRefreshTime);
                    if (this.refreshChannel) {
                        try {
                            this.refreshChannel.postMessage({ type: 'refresh_success', timestamp: this.lastRefreshTime });
                        } catch (e) {
                        }
                    }
                    return true;
                }

                if (response.status === 429) {
                    GadnetLogger.warn('Token refresh rate limited (429) - will retry next interval');
                    return 'rate_limited';
                }

                if (response.status === 401) {
                    GadnetLogger.warn('Token refresh unauthorized (401) - session unrecoverable');
                    return 'unauthorized';
                }

                GadnetLogger.warn('Token refresh failed:', response.status);
                return false;
            } catch (error) {
                const isLastAttempt = attempt === maxRetries - 1;

                if (error.name === 'AbortError') {
                    if (!isLastAttempt) {
                        const backoffMs = Math.min(1000 * Math.pow(2, attempt), 5000);
                        GadnetLogger.warn(`Token refresh timeout, retrying in ${backoffMs}ms (attempt ${attempt + 1}/${maxRetries})`);
                        await this.#sleep(backoffMs);
                        continue;
                    }
                    GadnetLogger.error('Token refresh timeout after all retries');
                    return false;
                }

                if (!isLastAttempt) {
                    const backoffMs = Math.min(1000 * Math.pow(2, attempt), 5000);
                    GadnetLogger.warn(`Token refresh error, retrying in ${backoffMs}ms: ${error.message}`);
                    await this.#sleep(backoffMs);
                    continue;
                }
                GadnetLogger.error('Token refresh error:', error);
                return false;
            }
        }

        return false;
    }

    _triggerSessionExpired(suppressSessionModal = false) {
        SecureTokenStorage.removeToken();
        this.token = null;
        this._clearPersistedRefreshStamp();
        if (!suppressSessionModal) {
            GadnetLogger.warn('Session expired, showing session expired modal');
            this.showSessionExpiredModal();
        } else {
            GadnetLogger.log('Session expired on auth probe - modal suppressed');
        }
    }

    async handleResponse(response, { suppressSessionModal = false, isRetry = false } = {}) {
        if (response.status === 401) {
            const stepUp = await response
                .clone()
                .json()
                .catch(() => null);
            const stepUpDetail = stepUp && (stepUp.detail || stepUp);
            if (stepUpDetail && stepUpDetail.step_up_required === true) {
                GadnetLogger.log('401 step_up_required - session kept, asking for re-verification');
                const needsStepUp = new Error(
                    stepUpDetail.message || SharedAuthService._('auth.shared.stepUpRequired', 'Re-verify with your passkey, then retry.')
                );
                needsStepUp.code = 'STEP_UP_REQUIRED';
                needsStepUp.status = 401;
                needsStepUp.body = stepUp;
                needsStepUp.returnTo = stepUpDetail.return_to || null;
                throw needsStepUp;
            }

            GadnetLogger.log('Received 401, attempting automatic token refresh...');

            const refreshed = await this.refreshToken(isRetry);

            if (refreshed === true) {
                GadnetLogger.log('Token refreshed, request will be retried');
                throw new Error('TOKEN_REFRESHED_RETRY');
            }

            if (refreshed === 'rate_limited') {
                GadnetLogger.warn('Token refresh rate limited (429) - not retrying request');
                const rl = new Error('RATE_LIMITED');
                rl.code = 'RATE_LIMITED';
                rl.status = 429;
                throw rl;
            }

            this._triggerSessionExpired(suppressSessionModal);
            const expired = new Error('SESSION_EXPIRED');
            expired.code = 'SESSION_EXPIRED';
            expired.status = 401;
            throw expired;
        }

        if (!response.ok) {
            const error = await response.json().catch(() => ({ detail: 'Request failed' }));

            const publicDetail = response.status < 500 && error.detail
                && typeof error.detail.message === 'string'
                ? {
                    message: error.detail.message,
                    error_reference: error.detail.error_reference,
                    error_code: error.detail.error_code
                } : null;
            const fallback = SharedAuthService._('auth.shared.requestFailed', 'Request failed. Please try again.');
            const detailMessage = publicDetail?.message
                || (GadnetLogger.isDevelopment()
                    ? (typeof error.detail === 'string' ? error.detail : error.detail?.message)
                    : null);
            const thrown = new Error(detailMessage || fallback);
            if (publicDetail) thrown.body = { detail: publicDetail };
            thrown.status = response.status;
            if (typeof error.error === 'string') thrown.errorCode = error.error;
            if (!GadnetLogger.isDevelopment()) {
                GadnetLogger.error('API Error:', error.detail);
            }
            throw thrown;
        }

        if (response.status === 204) return null;
        if (response.headers?.get('Content-Type')?.split(';', 1)[0] === 'application/pgp-encrypted') {
            return response.blob();
        }
        return response.json();
    }

    async webauthnLogin() {
        const dedupKey = 'POST:webauthn-login';
        if (this.#pendingRequests.has(dedupKey)) {
            GadnetLogger.warn('Duplicate webauthnLogin blocked');
            return this.#pendingRequests.get(dedupKey);
        }
        const inflight = this.#runWebauthnLogin();
        this.#pendingRequests.set(dedupKey, inflight);
        try {
            return await inflight;
        } finally {
            this.#pendingRequests.delete(dedupKey);
        }
    }

    async #runWebauthnLogin() {
        if (WebAuthnUtils.getDetailedErrorMessage) {
            const checkResult = await WebAuthnUtils.getDetailedErrorMessage();
            if (checkResult.error) {
                const formattedError = WebAuthnUtils.formatDetailedError(checkResult);
                this.showAuthStatus(formattedError, 'error');
                return false;
            }
        } else {
            if (!WebAuthnUtils.isSupported()) {
                this.showAuthStatus(SharedAuthService._('auth.shared.webauthnUnsupported', 'WebAuthn not supported in this browser. Use Chrome 67+, Firefox 60+, Safari 13+, or Edge 79+'), 'error');
                return false;
            }

            if (!WebAuthnUtils.isSecureContext()) {
                this.showAuthStatus(SharedAuthService._('auth.shared.secureContextRequired', 'WebAuthn requires a secure context (HTTPS).\n\nFix: Open {url}', { url: `https://${window.location.hostname}${window.location.port ? ':' + window.location.port : ''}` }), 'error');
                return false;
            }
        }

        try {
            this.showAuthStatus(SharedAuthService._('auth.shared.startingBiometricAuth', 'Starting biometric authentication...'), 'info');

            const optionsResponse = await fetch('/auth/webauthn/authenticate/begin', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' }
            });

            if (!optionsResponse.ok) {
                throw new Error('Failed to get authentication options');
            }

            const optionsData = await optionsResponse.json();
            const publicKeyOptions = optionsData.options || optionsData;

            WebAuthnUtils.prepareAuthenticationOptions(publicKeyOptions);

            this.showAuthStatus(SharedAuthService._('auth.shared.useBiometricDevice', 'Please authenticate with your biometric device...'), 'info');

            const credentialPromise = navigator.credentials.get({
                publicKey: publicKeyOptions
            });

            const timeoutPromise = new Promise((_, reject) =>
                setTimeout(() => reject(new Error('WebAuthn timeout')), 60000)
            );

            const credential = await Promise.race([credentialPromise, timeoutPromise]);

            const assertionResponse = WebAuthnUtils.processAuthenticationResponse(credential);

            const verifyResponse = await fetch('/auth/webauthn/authenticate/complete', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(assertionResponse)
            });

            if (!verifyResponse.ok) {
                const errorData = await verifyResponse.json().catch(() => ({}));
                throw new Error(errorData.message || errorData.detail || 'Authentication verification failed');
            }

            const result = await verifyResponse.json();

            if (result.success) {
                this.showAuthStatus(SharedAuthService._('auth.shared.authSuccess', 'Authentication successful!'), 'success');
                return true;
            } else {
                this.showAuthStatus(SharedAuthService._('auth.shared.authFailedDetail', 'Authentication failed: {error}', { error: result.message }), 'error');
                return false;
            }

        } catch (error) {
            GadnetLogger.error('WebAuthn login error:', error);

            let errorMessage = SharedAuthService._('auth.shared.biometricAuthFailed', 'Biometric authentication failed');
            if (error.name === 'NotAllowedError') {
                errorMessage = SharedAuthService._('auth.shared.authCancelled', 'Authentication was cancelled or timed out. Please try again.');
            } else if (error.name === 'SecurityError') {
                errorMessage = SharedAuthService._('auth.shared.httpsRequired', 'Security requirements not met. HTTPS is required.\n\nFix: Open {url}', { url: `https://${window.location.hostname}${window.location.port ? ':' + window.location.port : ''}` });
            } else if (error.message === 'WebAuthn timeout') {
                errorMessage = SharedAuthService._('auth.shared.authTimedOut', 'Authentication timed out. Please try again.');
            } else if (error.message) {
                errorMessage = SharedAuthService._('auth.shared.authFailedDetail', 'Authentication failed: {error}', { error: error.message });
            }

            this.showAuthStatus(errorMessage, 'error');
            return false;
        }
    }

    async setupWebAuthnCredential(credentialName = `${window.location.hostname || 'gadnet'} Authenticator`) {
        if (WebAuthnUtils.getDetailedErrorMessage) {
            const checkResult = await WebAuthnUtils.getDetailedErrorMessage();
            if (checkResult.error) {
                const formattedError = WebAuthnUtils.formatDetailedError(checkResult);
                this.showStatus(formattedError, 'error');
                return false;
            }
        } else {
            if (!WebAuthnUtils.isSupported()) {
                this.showStatus(SharedAuthService._('auth.shared.webauthnUnsupported', 'WebAuthn not supported in this browser. Use Chrome 67+, Firefox 60+, Safari 13+, or Edge 79+'), 'error');
                return false;
            }

            if (!WebAuthnUtils.isSecureContext()) {
                this.showStatus(SharedAuthService._('auth.shared.secureContextRequired', 'WebAuthn requires a secure context (HTTPS).\n\nFix: Open {url}', { url: `https://${window.location.hostname}${window.location.port ? ':' + window.location.port : ''}` }), 'error');
                return false;
            }
        }

        try {
            this.showStatus(SharedAuthService._('auth.shared.startingBiometricSetup', 'Starting biometric setup...'), 'info');

            const beginResponse = await this.apiCall('/webauthn/register/begin', {
                method: 'POST',
                body: JSON.stringify({
                    credential_name: credentialName
                })
            });

            if (!beginResponse.success) {
                throw new Error('Failed to begin registration');
            }

            const options = beginResponse.options;

            WebAuthnUtils.prepareRegistrationOptions(options);

            this.showStatus(SharedAuthService._('auth.shared.interactBiometricDevice', 'Please interact with your biometric device...'), 'info');

            const credentialPromise = navigator.credentials.create({
                publicKey: options
            });

            const timeoutPromise = new Promise((_, reject) =>
                setTimeout(() => reject(new Error('WebAuthn timeout')), 60000)
            );

            const credential = await Promise.race([credentialPromise, timeoutPromise]);

            const registrationResponse = WebAuthnUtils.processRegistrationResponse(
                credential,
                credentialName
            );

            const completeResponse = await this.apiCall('/webauthn/register/complete', {
                method: 'POST',
                body: JSON.stringify(registrationResponse)
            });

            if (completeResponse.success) {
                this.showStatus(SharedAuthService._('auth.shared.biometricSetupSuccess', 'Biometric authentication setup successful!'), 'success');
                return true;
            } else {
                this.showStatus(SharedAuthService._('auth.shared.setupFailedDetail', 'Setup failed: {error}', { error: completeResponse.message }), 'error');
                return false;
            }

        } catch (error) {
            GadnetLogger.error('WebAuthn setup error:', error);

            let errorMessage = SharedAuthService._('auth.shared.biometricSetupFailed', 'Biometric setup failed');
            if (error.name === 'NotAllowedError') {
                errorMessage = SharedAuthService._('auth.shared.setupCancelled', 'Biometric setup was cancelled or timed out. Please try again.');
            } else if (error.name === 'InvalidStateError') {
                errorMessage = SharedAuthService._('auth.shared.alreadyRegistered', 'This device is already registered with a credential.');
            } else if (error.name === 'SecurityError') {
                errorMessage = SharedAuthService._('auth.shared.httpsRequired', 'Security requirements not met. HTTPS is required.\n\nFix: Open {url}', { url: `https://${window.location.hostname}${window.location.port ? ':' + window.location.port : ''}` });
            } else if (error.name === 'NotSupportedError') {
                errorMessage = SharedAuthService._('auth.shared.webauthnUnsupportedDevice', 'WebAuthn is not supported on this device. Use Chrome 67+, Firefox 60+, Safari 13+, or Edge 79+');
            } else if (error.message === 'WebAuthn timeout') {
                errorMessage = SharedAuthService._('auth.shared.setupTimedOut', 'Setup timed out. Please try again.');
            } else if (error.message) {
                errorMessage = SharedAuthService._('auth.shared.setupFailedDetail', 'Setup failed: {error}', { error: error.message });
            }

            this.showStatus(errorMessage, 'error');
            return false;
        }
    }

    async certificateLogin(username, certificate) {
        if (!username || !certificate) {
            this.showAuthStatus(SharedAuthService._('auth.shared.usernameAndCertRequired', 'Please enter username and certificate'), 'error');
            return false;
        }

        const certValidation = this.#validateCertificateFormat(certificate);
        if (!certValidation.valid) {
            this.showAuthStatus(certValidation.error, 'error');
            GadnetLogger.warn('Invalid certificate format attempted:', certValidation.reason);
            return false;
        }

        try {
            this.showAuthStatus(SharedAuthService._('auth.shared.verifyingCert', 'Verifying certificate...'), 'info');

            const response = await fetch('/auth/certificate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    username: username,
                    certificate: btoa(certificate)
                })
            });

            const result = await response.json();

            if (response.ok) {
                if (result.requires_2fa) {
                    this.#pending2FA = {
                        device_uuid: result.device_uuid,
                        partial_token: result.partial_token,
                        two_fa_method: result.two_fa_method,
                        verify_url: result.verify_url,
                        username: username
                    };

                    if (result.two_fa_method === 'passkey') {
                        this.showAuthStatus(SharedAuthService._('auth.shared.certVerifiedPasskey', 'Certificate verified. Starting passkey authentication...'), 'info');
                        return await this.#complete2FAWithPasskey();
                    } else {
                        this.showAuthStatus(SharedAuthService._('auth.shared.certVerifiedPin', 'Certificate verified. Please enter your PIN.'), 'info');
                        return await this.#show2FAPinDialog();
                    }
                }

                this.showAuthStatus(SharedAuthService._('auth.shared.certAuthSuccess', 'Certificate authentication successful!'), 'success');
                return true;
            } else {
                this.showAuthStatus(result.detail || SharedAuthService._('auth.shared.certAuthFailed', 'Certificate authentication failed'), 'error');
                return false;
            }

        } catch (error) {
            GadnetLogger.error('Certificate login error:', error);
            this.showAuthStatus(SharedAuthService._('auth.shared.certAuthFailed', 'Certificate authentication failed'), 'error');
            return false;
        }
    }

    #validateCertificateFormat(certificate) {
        const trimmed = certificate.trim();

        const beginMarker = '-----BEGIN CERTIFICATE-----';
        const endMarker = '-----END CERTIFICATE-----';

        if (!trimmed.includes(beginMarker) || !trimmed.includes(endMarker)) {
            return {
                valid: false,
                error: SharedAuthService._('auth.shared.certFormatPem', 'Invalid certificate format. Must be PEM format.'),
                reason: 'Missing PEM markers'
            };
        }

        const beginCount = (trimmed.match(CERT_BEGIN_MARKER_RE) || []).length;
        const endCount = (trimmed.match(CERT_END_MARKER_RE) || []).length;

        if (beginCount !== 1 || endCount !== 1) {
            return {
                valid: false,
                error: SharedAuthService._('auth.shared.certFormatInvalid', 'Invalid certificate format.'),
                reason: `Multiple or missing PEM markers (BEGIN: ${beginCount}, END: ${endCount})`
            };
        }

        const beginIndex = trimmed.indexOf(beginMarker);
        const endIndex = trimmed.indexOf(endMarker);

        if (beginIndex >= endIndex) {
            return {
                valid: false,
                error: SharedAuthService._('auth.shared.certFormatInvalid', 'Invalid certificate format.'),
                reason: 'PEM markers in wrong order'
            };
        }

        const certContent = trimmed.substring(
            beginIndex + beginMarker.length,
            endIndex
        ).replace(/\s/g, '');

        if (certContent.length < 100) {
            return {
                valid: false,
                error: SharedAuthService._('auth.shared.certFormatInvalid', 'Invalid certificate format.'),
                reason: 'Certificate content too short'
            };
        }

        if (!CERT_BASE64_RE.test(certContent)) {
            return {
                valid: false,
                error: SharedAuthService._('auth.shared.certFormatInvalid', 'Invalid certificate format.'),
                reason: 'Invalid base64 content'
            };
        }

        if (CERT_CONTROL_CHARS_RE.test(trimmed)) {
            return {
                valid: false,
                error: SharedAuthService._('auth.shared.certFormatInvalid', 'Invalid certificate format.'),
                reason: 'Contains invalid control characters'
            };
        }

        return { valid: true };
    }

    async #show2FAPinDialog() {
        return new Promise((resolve) => {
            const overlay = document.createElement('div');
            overlay.id = 'pin-2fa-overlay';
            overlay.style.cssText = `
                position: fixed; top: 0; left: 0; right: 0; bottom: 0;
                background: rgba(0, 0, 0, 0.8); z-index: 10000;
                display: flex; align-items: center; justify-content: center;
            `;

            const dialog = document.createElement('div');
            dialog.style.cssText = `
                background: var(--surface); padding: 30px; border-radius: 12px;
                border: 1px solid var(--border-primary); max-width: 400px;
                color: var(--text-primary); text-align: center;
            `;

            const attemptsUsed = this.#pinAttempts.count % this.#pinAttempts.MAX_ATTEMPTS;
            const attemptsRemaining = this.#pinAttempts.MAX_ATTEMPTS - attemptsUsed;

            dialog.innerHTML = `
                <h3 style="margin: 0 0 20px; font-size: 1.2rem;">${SharedAuthService._esc(SharedAuthService._('auth.shared.pinDialog.title', 'Certificate PIN Verification'))}</h3>
                <p style="color: var(--text-secondary); margin-bottom: 20px;">
                    ${SharedAuthService._esc(SharedAuthService._('auth.shared.pinDialog.body', 'Enter your certificate PIN to complete login.'))}
                </p>
                <input type="password" id="cert-pin-input" placeholder="${SharedAuthService._esc(SharedAuthService._('auth.shared.pinDialog.placeholder', 'Enter PIN'))}"
                    maxlength="8" pattern="[0-9]*" inputmode="numeric"
                    style="width: 100%; padding: 12px; border-radius: 8px;
                           border: 1px solid var(--border-secondary);
                           background: var(--bg-tertiary); color: var(--text-primary);
                           font-size: 1.5rem; text-align: center; letter-spacing: 8px;
                           margin-bottom: 12px;"
                    autocomplete="off">
                <div id="pin-attempts-info" style="color: var(--text-secondary); font-size: 0.85rem; margin-bottom: 8px;">
                    ${SharedAuthService._esc(SharedAuthService._('auth.shared.pinDialog.attemptsRemaining', 'Attempts remaining: {count}', { count: attemptsRemaining }))}
                </div>
                <div id="pin-lockout-info" style="color: var(--warn); margin-bottom: 12px; display: none;"></div>
                <div id="pin-error" style="color: var(--danger); margin-bottom: 16px; display: none;"></div>
                <div style="display: flex; gap: 12px;">
                    <button id="pin-cancel-btn" style="flex: 1; padding: 12px; border-radius: 8px;
                        background: var(--bg-tertiary); border: none; color: var(--text-primary); cursor: pointer;">
                        ${SharedAuthService._esc(SharedAuthService._('common.cancel', 'Cancel'))}
                    </button>
                    <button id="pin-submit-btn" style="flex: 1; padding: 12px; border-radius: 8px;
                        background: var(--color-action); border: none; color: white; cursor: pointer;">
                        ${SharedAuthService._esc(SharedAuthService._('auth.shared.pinDialog.verify', 'Verify PIN'))}
                    </button>
                </div>
            `;

            overlay.appendChild(dialog);
            document.body.appendChild(overlay);

            const pinInput = document.getElementById('cert-pin-input');
            const pinError = document.getElementById('pin-error');
            const pinAttemptsInfo = document.getElementById('pin-attempts-info');
            const pinLockoutInfo = document.getElementById('pin-lockout-info');
            const submitBtn = document.getElementById('pin-submit-btn');
            const cancelBtn = document.getElementById('pin-cancel-btn');

            let lockoutInterval = null;

            const updateLockoutDisplay = () => {
                const lockoutStatus = this.#checkPinLockout();
                if (lockoutStatus.locked) {
                    pinInput.disabled = true;
                    submitBtn.disabled = true;
                    pinLockoutInfo.textContent = SharedAuthService._('auth.shared.pinDialog.lockout', 'Too many failed attempts. Try again in {seconds}s', { seconds: lockoutStatus.remaining });
                    pinLockoutInfo.style.display = 'block';
                    pinAttemptsInfo.style.display = 'none';
                    return true;
                } else {
                    pinInput.disabled = false;
                    submitBtn.disabled = false;
                    pinLockoutInfo.style.display = 'none';
                    pinAttemptsInfo.style.display = 'block';
                    if (lockoutInterval) {
                        clearInterval(lockoutInterval);
                        lockoutInterval = null;
                    }
                    return false;
                }
            };

            if (updateLockoutDisplay()) {
                lockoutInterval = setInterval(() => {
                    if (!updateLockoutDisplay()) {
                        pinInput.focus();
                    }
                }, 1000);
            } else {
                pinInput.focus();
            }

            const cleanup = () => {
                if (lockoutInterval) {
                    clearInterval(lockoutInterval);
                }
                overlay.remove();
                this.#pending2FA = null;
            };

            cancelBtn.addEventListener('click', () => {
                cleanup();
                this.showAuthStatus(SharedAuthService._('auth.shared.authCancelledShort', 'Authentication cancelled'), 'error');
                resolve(false);
            });

            const submitPin = async () => {
                if (this.#checkPinLockout().locked) {
                    return;
                }

                const pin = pinInput.value.trim();
                if (pin.length < 4 || pin.length > 8 || !/^\d+$/.test(pin)) {
                    pinError.textContent = SharedAuthService._('auth.shared.pinDialog.length', 'PIN must be 4-8 digits');
                    pinError.style.display = 'block';
                    return;
                }

                if (window.GadnetUI && window.GadnetUI.setBusy) {
                    window.GadnetUI.setBusy(submitBtn, true, SharedAuthService._('auth.shared.verifying', 'Verifying...'));
                } else {
                    submitBtn.disabled = true;
                    submitBtn.textContent = SharedAuthService._('auth.shared.verifying', 'Verifying...');
                }
                pinError.style.display = 'none';

                try {
                    const response = await fetch(this.#pending2FA.verify_url, {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            device_uuid: this.#pending2FA.device_uuid,
                            cert_pin: pin,
                            partial_token: this.#pending2FA.partial_token
                        })
                    });

                    const result = await response.json();

                    if (response.ok && result.success) {
                        this.#resetPinAttempts();
                        cleanup();
                        this.showAuthStatus(SharedAuthService._('auth.shared.authSuccess', 'Authentication successful!'), 'success');
                        resolve(true);
                    } else {
                        this.#handlePinFailure();

                        const newAttemptsUsed = this.#pinAttempts.count % this.#pinAttempts.MAX_ATTEMPTS;
                        const newAttemptsRemaining = newAttemptsUsed === 0 ? 0 : this.#pinAttempts.MAX_ATTEMPTS - newAttemptsUsed;

                        if (updateLockoutDisplay()) {
                            lockoutInterval = setInterval(() => {
                                if (!updateLockoutDisplay()) {
                                    pinInput.focus();
                                    pinAttemptsInfo.textContent = SharedAuthService._('auth.shared.pinDialog.attemptsRemaining', 'Attempts remaining: {count}', { count: this.#pinAttempts.MAX_ATTEMPTS });
                                }
                            }, 1000);
                        } else {
                            pinAttemptsInfo.textContent = SharedAuthService._('auth.shared.pinDialog.attemptsRemaining', 'Attempts remaining: {count}', { count: newAttemptsRemaining });
                        }

                        pinError.textContent = result.message || SharedAuthService._('auth.shared.pinDialog.failed', 'PIN verification failed');
                        pinError.style.display = 'block';
                        submitBtn.disabled = false;
                        submitBtn.textContent = SharedAuthService._('auth.shared.pinDialog.verify', 'Verify PIN');
                        pinInput.value = '';
                        pinInput.focus();
                    }
                } catch (error) {
                    GadnetLogger.error('PIN verification error:', error);
                    this.#handlePinFailure();
                    updateLockoutDisplay();

                    pinError.textContent = SharedAuthService._('auth.shared.pinDialog.error', 'Verification failed. Please try again.');
                    pinError.style.display = 'block';
                    submitBtn.disabled = false;
                    submitBtn.textContent = SharedAuthService._('auth.shared.pinDialog.verify', 'Verify PIN');
                }
            };

            submitBtn.addEventListener('click', submitPin);
            pinInput.addEventListener('keypress', (e) => {
                if (e.key === 'Enter') submitPin();
            });
        });
    }

    async #complete2FAWithPasskey() {
        if (!this.#pending2FA) {
            this.showAuthStatus(SharedAuthService._('auth.shared.no2faSession', 'No pending 2FA session'), 'error');
            return false;
        }

        try {
            const challengeResponse = await fetch('/auth/webauthn/authenticate/begin', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username: this.#pending2FA.username })
            });

            if (!challengeResponse.ok) {
                throw new Error('Failed to get WebAuthn challenge');
            }

            const challengeData = await challengeResponse.json();

            const publicKeyOptions = challengeData.options || challengeData;
            WebAuthnUtils.prepareAuthenticationOptions(publicKeyOptions);

            this.showAuthStatus(SharedAuthService._('auth.shared.usePasskey', 'Please use your passkey to authenticate...'), 'info');

            const credential = await navigator.credentials.get({
                publicKey: publicKeyOptions
            });

            const credentialResponse = WebAuthnUtils.processAuthenticationResponse(credential);

            const verifyResponse = await fetch(this.#pending2FA.verify_url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    device_uuid: this.#pending2FA.device_uuid,
                    partial_token: this.#pending2FA.partial_token,
                    credential: credentialResponse
                })
            });

            const result = await verifyResponse.json();

            this.#pending2FA = null;

            if (verifyResponse.ok && result.success) {
                this.showAuthStatus(SharedAuthService._('auth.shared.authSuccess', 'Authentication successful!'), 'success');
                return true;
            } else {
                this.showAuthStatus(result.message || SharedAuthService._('auth.shared.passkeyVerifyFailed', 'Passkey verification failed'), 'error');
                return false;
            }

        } catch (error) {
            GadnetLogger.error('Passkey 2FA error:', error);
            this.#pending2FA = null;

            if (error.name === 'NotAllowedError') {
                this.showAuthStatus(SharedAuthService._('auth.shared.passkeyCancelled', 'Passkey authentication was cancelled'), 'error');
            } else {
                this.showAuthStatus(SharedAuthService._('auth.shared.passkeyFailed', 'Passkey authentication failed'), 'error');
            }
            return false;
        }
    }

    async checkAuth() {
        const floorSec = window.InstantCache?.swrFloorSeconds?.() ?? 10;
        const lastOk = SharedAuthService._lastAuthProbeOk;
        if (lastOk && (Date.now() - lastOk.ts) < floorSec * 1000) {
            this.user = this.user || lastOk.user;
            return true;
        }
        try {
            const response = await this.apiCall('/session-user', { suppressSessionModal: true });
            if (response && response.user) {
                this.user = response.user;
                SharedAuthService._lastAuthProbeOk = { ts: Date.now(), user: response.user };
                SharedAuthService.renderCertificateBanner(response.certificate_presented);
                return true;
            }
            SharedAuthService._lastAuthProbeOk = null;
            return false;
        } catch (error) {
            const code = error && error.code;
            const status = error && error.status;

            if (code === 'SESSION_EXPIRED' || status === 401 || status === 403) {
                GadnetLogger.log('Auth check: not authenticated', code || status);
                SharedAuthService._lastAuthProbeOk = null;
                return false;
            }

            if (code === 'RATE_LIMITED' || this.#isTransientAuthError(error)) {
                GadnetLogger.warn('Auth check inconclusive (transient) - keeping view', code || (error && error.message));
                return 'indeterminate';
            }

            GadnetLogger.error('Auth check failed:', error);
            return 'indeterminate';
        }
    }

    static renderCertificateBanner(presented) {
        const id = 'cert-not-presented-banner';
        const existing = document.getElementById(id);
        if (presented !== false) {
            if (existing) existing.remove();
            return;
        }
        if (existing || !document.body) return;
        const t = (key, fallback) => {
            if (typeof window.t === 'function') {
                const translated = window.t(key);
                if (translated && translated !== key) return translated;
            }
            return fallback;
        };
        const banner = document.createElement('div');
        banner.id = id;
        banner.className = 'cert-not-presented-banner';
        banner.setAttribute('role', 'alert');
        const title = document.createElement('strong');
        title.textContent = t('admin.cert.notPresentedTitle',
            'Your browser is not presenting the device certificate.');
        const body = document.createElement('p');
        body.textContent = t('admin.cert.notPresentedBody',
            'This session runs on the address binding alone. Changing Wi-Fi or this device\'s address will lock you out until the browser presents the certificate: import the .p12 from setup on this device (Android: Settings > Encryption & credentials > Install a certificate > VPN & app user certificate), reload, and choose the certificate when asked.');
        banner.appendChild(title);
        banner.appendChild(body);
        document.body.insertBefore(banner, document.body.firstChild);
    }

    #isTransientAuthError(error) {
        const msg = (error && error.message) || '';
        const status = error && error.status;
        if (typeof status === 'number' && status >= 500 && status <= 599) {
            return true;
        }
        return msg === 'Request timeout'
            || msg.includes('NetworkError')
            || msg.includes('Failed to fetch');
    }

    async startActivityBasedRefresh() {
        if (window.MockDataService && window.MockDataService.useMockData) {
            GadnetLogger.log('Mock mode active - skipping token refresh (not needed)');
            return;
        }

        if (this._activityMonitorInitialized) {
            GadnetLogger.warn('Activity monitor already initialized, skipping');
            return;
        }
        this._activityMonitorInitialized = true;

        this.lastActivity = Date.now();
        this.activityEvents = ['mousedown', 'keydown', 'touchstart', 'click'];
        const activityHandler = (event) => {
            const now = Date.now();
            if (this._checkIdleDeadline(now) || window.lockScreen?.blocksInput?.(event.target)) {
                event.preventDefault();
                event.stopImmediatePropagation();
                return;
            }
            if (event.isTrusted) this.lastActivity = now;
        };
        this.activityHandler = activityHandler;
        this.activityEvents.forEach(event => {
            document.addEventListener(event, activityHandler, { capture: true, passive: false });
        });
        this._checkIdleOnResume = () => {
            if (document.hidden || this._checkIdleDeadline(Date.now()) === 'logout') return;
            if (!this._sessionProbeOnly && this._shouldRefreshNow(Date.now())) void this.refreshToken();
        };
        document.addEventListener('visibilitychange', this._checkIdleOnResume);
        window.addEventListener('pageshow', this._checkIdleOnResume);

        GadnetLogger.log('Activity-based token refresh monitor started');

        this.lastRefreshTime = this._readPersistedRefreshStamp();
        if (this.refreshChannel) {
            try { this.refreshChannel.close(); } catch (_) { }
            this.refreshChannel = null;
        }
        try {
            this.refreshChannel = new BroadcastChannel('gadnet-token-refresh');
            this.refreshChannel.onmessage = (event) => {
                const data = event && event.data;
                if (!data || data.type !== 'refresh_success') {
                    return;
                }
                const now = Date.now();
                const ts = data.timestamp;
                if (typeof ts !== 'number' || !Number.isFinite(ts)
                    || ts > now + 5000
                    || ts < now - REFRESH_CROSS_TAB_MS) {
                    GadnetLogger.warn('Ignoring cross-tab refresh with implausible timestamp');
                    return;
                }
                this.refreshFailCount = 0;
                this.lastRefreshTime = ts;
                GadnetLogger.log('Token refresh reported by another tab - skipping next refresh');
            };
        } catch (e) {
            GadnetLogger.warn('BroadcastChannel not supported, falling back to localStorage');
            this.refreshChannel = null;
        }

        await this._fetchSessionConfig();
        if (this.activityHandler !== activityHandler) return;
        const rawLockTimeout = parseInt(sessionStorage.getItem('gadnet-lock-timeout'), 10);
        const LOCK_SCREEN_TIMEOUT_MINUTES = Number.isFinite(rawLockTimeout)
            ? Math.min(Math.max(rawLockTimeout, 1), 1440)
            : 10;
        this._activityLockTimeoutMinutes = LOCK_SCREEN_TIMEOUT_MINUTES;
        const rawIdleLogout = parseInt(sessionStorage.getItem('gadnet-idle-logout'), 10);
        this._idleLogoutMinutes = Math.max(
            LOCK_SCREEN_TIMEOUT_MINUTES,
            Number.isFinite(rawIdleLogout) ? Math.min(Math.max(rawIdleLogout, 1), 1440) : 60
        );

        const sinceRefresh = this.lastRefreshTime ? (Date.now() - this.lastRefreshTime) : Infinity;
        if (sinceRefresh < REFRESH_CROSS_TAB_MS) {
            GadnetLogger.log('Recent refresh detected - arming keepalive without re-probing');
            this._armActivityInterval(LOCK_SCREEN_TIMEOUT_MINUTES);
            this._loadLockAuthenticator();
            return;
        }
        const probe = await this.refreshToken();
        if (this.activityHandler !== activityHandler) return;
        if (probe === 'unauthorized') {
            await this._onKeepaliveUnauthorized();
            return;
        }
        if (probe === true) {
            this.lastRefreshTime = Date.now();
        }
        this._armActivityInterval(LOCK_SCREEN_TIMEOUT_MINUTES);
        this._loadLockAuthenticator();
    }

    _loadLockAuthenticator() {
        if (!sessionStorage.getItem('gadnet-auth-method')) {
            void this._probeCurrentSession();
        }
    }

    async _onKeepaliveUnauthorized() {
        this.refreshFailCount = 0;
        const session = await this._probeCurrentSession();
        if (session !== false) {
            this._useSessionProbeKeepalive();
            return;
        }

        const certAlive = await this._tryCertSessionBootstrap();

        if (certAlive) {
            GadnetLogger.log('Keepalive 401 - cert session re-established, admin still authenticated (no modal)');
            this._useSessionProbeKeepalive();
            return;
        }

        this.stopActivityBasedRefresh();
        this.user = null;
        SharedAuthService._lastAuthProbeOk = null;
        GadnetLogger.warn('Keepalive 401 with no cert session - session expired, prompting login immediately');
        try {
            SecureTokenStorage.removeToken();
        } catch (e) {
        }
        this.token = null;
        this._promptSessionExpired();
    }

    _promptSessionExpired() {
        if (window.lockScreen?.locked) {
            SharedAuthService._redirectToLoginOnce('session_expired');
        } else {
            this.showSessionExpiredModal();
        }
    }

    recoverSession() {
        this._recoverInFlight ??= (async () => {
            const refreshed = await this.refreshToken();
            if (refreshed === true) return true;
            if (refreshed !== 'unauthorized') return 'indeterminate';
            const session = await this._probeCurrentSession();
            return session === false ? this._tryCertSessionBootstrap() : session;
        })().finally(() => { this._recoverInFlight = null; });
        return this._recoverInFlight;
    }

    async _fetchWithTimeout(url, options = {}, timeoutMs = 10000) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        try {
            return await fetch(url, { ...options, signal: controller.signal });
        } finally {
            clearTimeout(timer);
        }
    }

    async _tryCertSessionBootstrap() {
        try {
            const response = await this._fetchWithTimeout('/auth/cert-session', {
                method: 'POST',
                credentials: 'same-origin',
                headers: { 'Accept': 'application/json' }
            });
            if (!response.ok) return false;
            const data = await response.json();
            return Boolean(data && data.success);
        } catch (err) {
            GadnetLogger.warn('cert-session bootstrap failed:', err);
            return false;
        }
    }

    async _probeCurrentSession() {
        try {
            const response = await this._fetchWithTimeout(this.apiBase + '/session-user', {
                credentials: 'same-origin', cache: 'no-store',
                headers: { 'Accept': 'application/json' }
            }, REFRESH_TIMEOUT_MS);
            if (response.status === 401 || response.status === 403) return false;
            if (!response.ok) return 'indeterminate';
            const data = await response.json();
            if (!data || !data.user || !data.user.username) return 'indeterminate';
            this.user = data.user;
            return true;
        } catch (_error) {
            return 'indeterminate';
        }
    }

    _useSessionProbeKeepalive() {
        this._sessionProbeOnly = true;
        if (this._activityMonitorInitialized) {
            this._armActivityInterval(this._activityLockTimeoutMinutes || 10);
        }
    }

    _forceIdleLogout() {
        this.stopActivityBasedRefresh();
        try {
            SecureTokenStorage.removeToken();
        } catch (_) {
        }
        this.token = null;
        SharedAuthService._redirectToLoginOnce('session_timeout');
    }

    _shouldRefreshNow(now) {
        if (Number.isFinite(this._accessTokenExpiresAt)) {
            return now >= this._accessTokenExpiresAt - REFRESH_MARGIN_MS;
        }
        const last = this.lastRefreshTime || this._readPersistedRefreshStamp();
        if (!last) {
            return true;
        }
        return now - last >= FALLBACK_ACCESS_TOKEN_TTL_MS - REFRESH_MARGIN_MS;
    }

    _armActivityInterval(LOCK_SCREEN_TIMEOUT_MINUTES) {
        if (this.activityCheckInterval) {
            return;
        }
        this._activityLockTimeoutMinutes = LOCK_SCREEN_TIMEOUT_MINUTES;
        this._idleLogoutMinutes ??= Math.max(LOCK_SCREEN_TIMEOUT_MINUTES, 60);
        this.activityCheckInterval = setInterval(async () => {
            const now = Date.now();
            const inactiveDuration = now - this.lastActivity;
            const inactiveMinutes = Math.floor(inactiveDuration / 60000);

            if (this._checkIdleDeadline(now) === 'logout') return;

            const isActive = inactiveDuration < ACTIVE_THRESHOLD_MS;

            if (this._sessionProbeOnly) {
                await this._onKeepaliveUnauthorized();
                return;
            }

            const lastRefresh = this.lastRefreshTime || 0;
            if (now - lastRefresh < REFRESH_CROSS_TAB_MS) {
                GadnetLogger.log('Another tab refreshed recently, skipping refresh');
                return;
            }

            if (!this._shouldRefreshNow(now)) {
                return;
            }
            if (this._refreshBackoffUntil && now < this._refreshBackoffUntil) {
                GadnetLogger.log('Refresh backing off after recent 429 - skipping this tick');
                return;
            }

            const result = await this.refreshToken();
            const success = result === true;
            const rateLimited = result === 'rate_limited';
            const unauthorized = result === 'unauthorized';

            if (success) {
                this.lastRefreshTime = now;
                this._persistRefreshStamp(now);
                try {
                    if (this.refreshChannel) {
                        this.refreshChannel.postMessage({ type: 'refresh_success', timestamp: now });
                    }
                } catch (e) {
                }
            }

            if (unauthorized) {
                await this._onKeepaliveUnauthorized();
                return;
            }

            if (isActive) {
                if (success) {
                    GadnetLogger.log(`User active (${inactiveMinutes}m ago), token refreshed`);
                    this.refreshFailCount = 0;
                    this.rateLimitedCount = 0;
                    this._refreshBackoffUntil = 0;
                } else if (rateLimited) {
                    this.rateLimitedCount = (this.rateLimitedCount || 0) + 1;
                    const backoffTicks = Math.min(this.rateLimitedCount, 5);
                    this._refreshBackoffUntil = now + backoffTicks * KEEPALIVE_INTERVAL_MS;
                    GadnetLogger.warn(`/auth/refresh rate limited (x${this.rateLimitedCount}) - backing off ${backoffTicks} tick(s)`);
                } else {
                    GadnetLogger.warn('Token refresh failed - session may expire');
                }
            } else {
                if (success) {
                    GadnetLogger.log('Background token refresh successful (session preserved while locked)');
                    this.refreshFailCount = 0;
                    this._refreshBackoffUntil = 0;
                } else if (rateLimited) {
                    this.rateLimitedCount = (this.rateLimitedCount || 0) + 1;
                    const backoffTicks = Math.min(this.rateLimitedCount, 5);
                    this._refreshBackoffUntil = now + backoffTicks * KEEPALIVE_INTERVAL_MS;
                    GadnetLogger.log(`Rate limited during background refresh - backing off ${backoffTicks} tick(s), not a failure`);
                } else {
                    this.refreshFailCount = (this.refreshFailCount || 0) + 1;

                    if (this.refreshFailCount === 1 && window.Toast) {
                        window.Toast.warning(SharedAuthService._('auth.shared.refreshIssue', 'Session refresh issue. Retrying...'), {
                            duration: 4000,
                            title: SharedAuthService._('auth.shared.connectionIssue', 'Connection Issue')
                        });
                    } else if (this.refreshFailCount === 2 && window.Toast) {
                        window.Toast.warning(SharedAuthService._('auth.shared.refreshFailedOnce', 'Session refresh failed. One more retry...'), {
                            duration: 5000,
                            title: SharedAuthService._('auth.shared.sessionWarning', 'Session Warning')
                        });
                    }

                    if (this.refreshFailCount >= 3) {
                        GadnetLogger.warn('Token refresh failed 3 times - session expired');
                        this.refreshFailCount = 0;

                        this.stopActivityBasedRefresh();
                        this._promptSessionExpired();
                    } else {
                        GadnetLogger.log(`Token refresh failed (attempt ${this.refreshFailCount}/3), will retry`);
                    }
                }
            }
        }, KEEPALIVE_INTERVAL_MS);

        GadnetLogger.log('Activity monitor checking every 60 seconds');
    }

    _checkIdleDeadline(now) {
        const idleMinutes = (now - this.lastActivity) / 60000;
        const screen = window.lockScreen;
        if (idleMinutes >= this._idleLogoutMinutes) {
            screen?.show(this.user?.authenticator_kind);
            this._forceIdleLogout();
            return 'logout';
        }
        if (idleMinutes >= this._activityLockTimeoutMinutes && screen && !screen.locked) {
            screen.show(this.user?.authenticator_kind);
            return 'lock';
        }
        return null;
    }

    stopActivityBasedRefresh() {
        if (this.activityCheckInterval) {
            clearInterval(this.activityCheckInterval);
            this.activityCheckInterval = null;
            GadnetLogger.log('Activity check interval cleared');
        }

        if (this.activityEvents && this.activityHandler) {
            this.activityEvents.forEach(event => {
                document.removeEventListener(event, this.activityHandler, true);
            });
            GadnetLogger.log('Activity event listeners removed');
        }
        if (this._checkIdleOnResume) {
            document.removeEventListener('visibilitychange', this._checkIdleOnResume);
            window.removeEventListener('pageshow', this._checkIdleOnResume);
            this._checkIdleOnResume = null;
        }

        if (this.refreshChannel) {
            try {
                this.refreshChannel.close();
            } catch (e) {
            }
            this.refreshChannel = null;
        }
        this._clearPersistedRefreshStamp();

        this.lastActivity = null;
        this.activityEvents = null;
        this.activityHandler = null;
        this._activityLockTimeoutMinutes = undefined;
        this._idleLogoutMinutes = undefined;
        this._activityMonitorInitialized = false;
        this._sessionProbeOnly = false;

        GadnetLogger.log('Activity-based token refresh monitor stopped');
    }

    async logout() {
        this.stopActivityBasedRefresh();
        const monitor = SharedAuthService.instance;
        if (monitor && monitor !== this && monitor._activityMonitorInitialized) {
            monitor.stopActivityBasedRefresh();
        }

        SharedAuthService._lastAuthProbeOk = null;

        try {
            const headers = { 'Content-Type': 'application/json' };
            try {
                const csrfToken = await this.getCSRFToken();
                if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
            } catch (_) {
            }

            await fetch('/auth/logout', {
                method: 'POST',
                headers: headers,
                credentials: 'same-origin'
            });
        } catch (error) {
            GadnetLogger.warn('Server logout call failed:', error);
        }

        SecureTokenStorage.removeToken();
        this.token = null;
        this.user = null;

        await this.clearClientStorageOnLogout();

        if (this.showLoginForm) {
            this.showLoginForm();
        }
    }

    async clearClientStorageOnLogout() {
        try {
            sessionStorage.clear();
        } catch (_) {
        }
        try {
            localStorage.clear();
        } catch (_) {
        }

        try {
            if (window.indexedDB && typeof indexedDB.databases === 'function') {
                const dbs = await indexedDB.databases();
                await Promise.all(
                    (dbs || [])
                        .filter((entry) => entry && entry.name)
                        .map(
                            (entry) =>
                                new Promise((resolve) => {
                                    const request = indexedDB.deleteDatabase(entry.name);
                                    request.onsuccess = resolve;
                                    request.onerror = resolve;
                                    request.onblocked = resolve;
                                })
                        )
                );
            }
        } catch (_) {
        }
    }

    showStatus(message, type) {
        GadnetLogger.log(`${type.toUpperCase()}: ${message}`);
    }

    showAuthStatus(message, type) {
        this.showStatus(message, type);
    }

    showLoginForm() {
        SharedAuthService._redirectToLoginOnce('login_required');
    }

    showSessionExpiredModal() {
        SharedAuthService._redirectToLoginOnce('session_expired');
    }

    startReconnectRecovery(reason = 'session_expired') {
        if (SharedAuthService._reconnecting) return;
        SharedAuthService._reconnecting = true;
        this._showReconnectingOverlay();

        const maxDelay = 15000;
        const probe = () => SharedAuthService.prototype.checkAuth.call(this);

        const loop = async (delay) => {
            await new Promise((r) => setTimeout(r, delay));
            let result;
            try {
                result = await probe();
            } catch (_e) {
                result = 'indeterminate';
            }
            if (result === true) {
                SharedAuthService._reconnecting = false;
                this._hideReconnectingOverlay();
                try { window.location.reload(); } catch (_e) { }
                return;
            }
            if (result === false) {
                SharedAuthService._reconnecting = false;
                this._hideReconnectingOverlay();
                SharedAuthService._redirectToLoginOnce(reason);
                return;
            }
            loop(Math.min(maxDelay, Math.round(delay * 1.5)));
        };

        loop(5000);
    }

    _showReconnectingOverlay() {
        if (typeof document === 'undefined' || !document.body) return;
        if (document.getElementById('gadnet-reconnect-overlay')) return;
        const T = (key, fallback) => {
            if (typeof window.t === 'function') {
                const v = window.t(key);
                if (v && v !== key) return v;
            }
            return fallback;
        };

        const overlay = document.createElement('div');
        overlay.id = 'gadnet-reconnect-overlay';
        overlay.setAttribute('role', 'status');
        overlay.setAttribute('aria-live', 'polite');
        Object.assign(overlay.style, {
            position: 'fixed', inset: '0', zIndex: '2147483000',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            background: 'rgba(0, 0, 0, 0.55)', backdropFilter: 'blur(3px)',
        });

        const card = document.createElement('div');
        Object.assign(card.style, {
            display: 'flex', flexDirection: 'column', alignItems: 'center',
            gap: '14px', padding: '28px 32px', maxWidth: '360px',
            textAlign: 'center', borderRadius: '14px',
            background: 'var(--surface, #2b2b2b)',
            border: '1px solid var(--border-primary, #3f3f3f)',
            color: 'var(--text-primary, #ededed)', font: '15px/1.5 system-ui, sans-serif',
            boxShadow: '0 12px 40px rgba(0,0,0,0.45)',
        });

        const spinner = document.createElement('div');
        Object.assign(spinner.style, {
            width: '34px', height: '34px', borderRadius: '50%',
            border: '3px solid var(--track, #5a5a5a)',
            borderTopColor: 'var(--accent, #9db8dc)',
        });
        if (typeof spinner.animate === 'function') {
            spinner.animate(
                [{ transform: 'rotate(0deg)' }, { transform: 'rotate(360deg)' }],
                { duration: 900, iterations: Infinity },
            );
        }

        const title = document.createElement('div');
        title.textContent = T('auth.reconnecting.title', 'Reconnecting…');
        Object.assign(title.style, { fontWeight: '600', fontSize: '17px' });

        const body = document.createElement('div');
        body.textContent = T(
            'auth.reconnecting.body',
            'The router is busy restoring your session. This page will refresh '
            + 'automatically, or send you to the login screen if your session '
            + 'has ended.',
        );
        Object.assign(body.style, { opacity: '0.85', fontSize: '14px' });

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = T('auth.reconnecting.login', 'Go to login');
        Object.assign(btn.style, {
            marginTop: '4px', padding: '9px 18px', cursor: 'pointer',
            borderRadius: '9px', border: '1px solid var(--accent-border, #4a6285)',
            background: 'transparent', color: 'var(--accent, #9db8dc)', font: 'inherit',
        });
        btn.addEventListener('click', () => {
            SharedAuthService._reconnecting = false;
            this._hideReconnectingOverlay();
            SharedAuthService._redirectToLoginOnce('login_required');
        });

        card.append(spinner, title, body, btn);
        overlay.appendChild(card);
        document.body.appendChild(overlay);
    }

    _hideReconnectingOverlay() {
        if (typeof document === 'undefined') return;
        const overlay = document.getElementById('gadnet-reconnect-overlay');
        if (overlay && overlay.parentNode) {
            overlay.parentNode.removeChild(overlay);
        }
    }

    static _redirectToLoginOnce(reason) {
        try {
            if (window.location.pathname.startsWith('/auth/login')) {
                return;
            }
        } catch (_e) { }
        if (SharedAuthService._redirectingToLogin) {
            return;
        }
        SharedAuthService._redirectingToLogin = true;
        try {
            const url = new URL('/auth/login', window.location.origin);
            if (reason) url.searchParams.set('reason', reason);
            url.searchParams.set('redirect', window.location.pathname + window.location.search);
            window.location.href = url.toString();
        } catch (_e) {
            SharedAuthService.redirectToLogin(reason);
        }
    }
}

window.SharedAuthService = SharedAuthService;

function startAdminSessionMonitor() {
    if (document.getElementById('adminSidebar') || document.getElementById('hub-main')?.dataset.adminSession) {
        SharedAuthService.getInstance().startActivityBasedRefresh().catch(error => {
            GadnetLogger.error('Failed to start the admin session monitor:', error);
        });
    }
}

if (document.readyState === 'loading' || document.readyState === 'interactive') {
    document.addEventListener('DOMContentLoaded', startAdminSessionMonitor, { once: true });
} else {
    startAdminSessionMonitor();
}

if (typeof navigator !== 'undefined' && 'serviceWorker' in navigator) {
    navigator.serviceWorker.addEventListener('message', (event) => {
        if (!event.data || event.data.type !== 'AUTH_EXPIRED') {
            return;
        }
        const monitor = SharedAuthService.instance;
        const svc = monitor && monitor._activityMonitorInitialized ? monitor : (window.GadnetAuth
            && typeof window.GadnetAuth._onKeepaliveUnauthorized === 'function')
            ? window.GadnetAuth
            : SharedAuthService.getInstance();
        if (svc && typeof svc._onKeepaliveUnauthorized === 'function') {
            svc._onKeepaliveUnauthorized();
        }
    });
}
