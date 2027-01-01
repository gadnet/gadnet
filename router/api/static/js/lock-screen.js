'use strict';

function lockScreenT(key, fallback, params) {
    if (typeof window.t === 'function') return window.t(key, fallback, params);
    return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
}

function lockScreenHtml(key, fallback, params) {
    return lockScreenT(key, fallback, params).replace(/[&<>"']/g, (c) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
}

function lockScreenHeading() {
    return `
        <header class="lock-screen-header">
            <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/>
                <path d="M7 11V7a5 5 0 0 1 10 0v4"/>
            </svg>
            <h2 id="lock-screen-title" class="lock-screen-title">${lockScreenHtml('lockScreen.title', 'Session Locked')}</h2>
        </header>
    `;
}

class LockScreenManager {
    constructor() {
        this.isLocked = false;
        this.failedAttempts = 0;
        this.maxAttempts = 3;
        this.timeoutMinutes = 10;
        this.overlay = null;
        this.authMethod = null;
        this.pinInput = null;
        this.verifying = false;
        this.leaving = false;

        this.handleKeydown = this.handleKeydown.bind(this);
        this.handleOverlayClick = this.handleOverlayClick.bind(this);
        this.preventCancel = event => event.preventDefault();
    }

    init() {
        this.authMethod = sessionStorage.getItem('gadnet-auth-method') || 'certificate';

        const configTimeout = parseInt(sessionStorage.getItem('gadnet-lock-timeout'), 10);
        const configMaxAttempts = parseInt(sessionStorage.getItem('gadnet-lock-max-attempts'), 10);

        if (!isNaN(configTimeout) && configTimeout > 0) {
            this.timeoutMinutes = configTimeout;
        }
        if (!isNaN(configMaxAttempts) && configMaxAttempts > 0) {
            this.maxAttempts = configMaxAttempts;
        }

        if (typeof GadnetLogger !== 'undefined') {
            GadnetLogger.log(`[LockScreen] Initialized - auth: ${this.authMethod}, timeout: ${this.timeoutMinutes}min, maxAttempts: ${this.maxAttempts}`);
        }
    }

    show(authenticatorKind) {
        if (this.isLocked) return;

        this.init();
        if (authenticatorKind === 'passkey') this.authMethod = 'webauthn';
        if (authenticatorKind === 'certificate') this.authMethod = 'certificate';
        this.isLocked = true;
        this.failedAttempts = 0;
        this.verifying = false;
        this.leaving = false;

        this.overlay = document.createElement('dialog');
        this.overlay.className = 'lock-screen-overlay';
        this.overlay.setAttribute('aria-modal', 'true');
        this.overlay.setAttribute('aria-labelledby', 'lock-screen-title');

        if (this.authMethod === 'webauthn') {
            this.renderWebAuthnPrompt();
        } else {
            this.renderPinPrompt();
        }

        document.body.appendChild(this.overlay);
        this.previousOverflow = document.body.style.overflow;
        document.body.style.overflow = 'hidden';
        document.addEventListener('keydown', this.handleKeydown);
        this.overlay.addEventListener('click', this.handleOverlayClick);
        this.overlay.addEventListener('cancel', this.preventCancel);
        this.overlay.showModal();
        this.overlay.querySelector('input, button')?.focus();

        if (typeof GadnetLogger !== 'undefined') {
            GadnetLogger.log('[LockScreen] Screen locked due to inactivity');
        }
    }

    renderWebAuthnPrompt() {
        this.overlay.innerHTML = `
            <div class="lock-screen-modal">
                ${lockScreenHeading()}
                <div class="lock-screen-content">
                    <div class="lock-screen-action">
                        <button type="button" class="btn btn-primary btn-lg lock-screen-btn" id="webauthn-unlock-btn">
                            ${lockScreenHtml('lockScreen.signIn', 'Sign in')}
                        </button>
                        <div class="lock-screen-loading" role="status">
                            <span class="sr-only"></span>
                        </div>
                    </div>
                    <p class="lock-screen-attempts" id="attempts-remaining" aria-live="polite"></p>
                </div>
            </div>
        `;

        const btn = this.overlay.querySelector('#webauthn-unlock-btn');
        btn.addEventListener('click', () => this.verifyWebAuthn());
    }

    renderPinPrompt() {
        this.overlay.innerHTML = `
            <div class="lock-screen-modal">
                ${lockScreenHeading()}
                <div class="lock-screen-content">
                    <p class="lock-screen-message">${lockScreenHtml('lockScreen.pinPrompt', 'Enter your PIN to continue')}</p>
                    <div class="pin-boxes" id="pin-boxes" aria-hidden="true">
                        <div class="pin-box active" data-index="0"></div>
                        <div class="pin-box" data-index="1"></div>
                        <div class="pin-box" data-index="2"></div>
                        <div class="pin-box" data-index="3"></div>
                        <div class="pin-box" data-index="4"></div>
                        <div class="pin-box" data-index="5"></div>
                    </div>
                    <input type="password"
                           id="pin-input"
                           class="pin-hidden-input"
                           maxlength="6"
                           inputmode="numeric"
                           pattern="[0-9]*"
                           autocomplete="one-time-code"
                           aria-label="${lockScreenHtml('lockScreen.pinAria', 'Enter 6-digit PIN')}">
                    <p class="lock-screen-attempts" id="attempts-remaining" aria-live="polite"></p>
                </div>
            </div>
        `;

        this.pinInput = this.overlay.querySelector('#pin-input');
        const pinBoxes = this.overlay.querySelectorAll('.pin-box');

        this.pinInput.addEventListener('input', (e) => {
            const value = e.target.value.replace(/\D/g, '');
            e.target.value = value;

            pinBoxes.forEach((box, i) => {
                box.textContent = value[i] ? '\u2022' : '';
                box.classList.toggle('filled', !!value[i]);
                box.classList.toggle('active', i === value.length && value.length < 6);
            });

            if (value.length === 6) {
                this.verifyPin(value);
            }
        });

        this.pinInput.addEventListener('paste', (e) => {
            e.preventDefault();
            const pastedText = (e.clipboardData || window.clipboardData).getData('text');
            const digits = pastedText.replace(/\D/g, '').slice(0, 6);
            this.pinInput.value = digits;
            this.pinInput.dispatchEvent(new Event('input'));
        });
    }

    handleKeydown(e) {
        if (e.key === 'Escape') {
            e.preventDefault();
            return;
        }
        if (e.key === 'Tab') {
            e.preventDefault();
            this.overlay.querySelector('input, button')?.focus();
            return;
        }

        if (this.authMethod !== 'webauthn' && this.pinInput) {
            if (!document.activeElement || document.activeElement !== this.pinInput) {
                this.pinInput.focus();
            }
        }
    }

    handleOverlayClick(e) {
        if (this.pinInput && e.target.closest('.lock-screen-modal')) {
            this.pinInput.focus();
        }
    }

    async verifyWebAuthn() {
        const btn = this.overlay?.querySelector('#webauthn-unlock-btn');
        if (!btn || btn.disabled || this.verifying || this.leaving) return;

        const action = btn.parentElement;
        const loadingLabel = action.querySelector('.lock-screen-loading span');
        btn.disabled = true;
        action.classList.add('is-busy');
        loadingLabel.textContent = lockScreenT('action.loading', 'Loading...');

        await this.verify(() => this.sendAssertion());

        if (btn.isConnected && !this.leaving) {
            action.classList.remove('is-busy');
            loadingLabel.textContent = '';
            btn.disabled = false;
            btn.focus();
        }
    }

    async sendAssertion() {
        const challengeRes = await this.unlockCall('/auth/unlock-challenge', { method: 'GET' });
        if (!challengeRes?.challenge) {
            throw new Error('Unlock challenge missing');
        }

        const publicKeyOptions = {
            challenge: this.base64ToArrayBuffer(challengeRes.challenge),
            timeout: 60000,
            userVerification: 'required',
            rpId: challengeRes.rpId || window.location.hostname.replace(/^(admin|setup)\./, '')
        };
        if (challengeRes.allowCredentials && challengeRes.allowCredentials.length > 0) {
            publicKeyOptions.allowCredentials = challengeRes.allowCredentials.map(cred => ({
                id: this.base64ToArrayBuffer(cred.id),
                type: 'public-key',
                transports: cred.transports || ['internal', 'hybrid']
            }));
        }

        const credential = await navigator.credentials.get({ publicKey: publicKeyOptions });
        return this.unlockCall('/auth/unlock', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                credential_id: this.arrayBufferToBase64(credential.rawId),
                client_data_json: this.arrayBufferToBase64(credential.response.clientDataJSON),
                authenticator_data: this.arrayBufferToBase64(credential.response.authenticatorData),
                signature: this.arrayBufferToBase64(credential.response.signature)
            })
        });
    }

    async verifyPin(pin) {
        if (this.verifying || this.leaving) return;
        if (this.pinInput) this.pinInput.disabled = true;

        await this.verify(() => this.unlockCall('/auth/unlock', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ pin })
        }));

        if (this.pinInput && !this.leaving) {
            this.pinInput.value = '';
            this.pinInput.dispatchEvent(new Event('input'));
            this.pinInput.disabled = false;
            this.pinInput.focus();
        }
    }

    async verify(sendProof) {
        this.verifying = true;
        this.showMessage('');
        try {
            let result;
            try {
                result = await sendProof();
            } catch (error) {
                if (!error.sessionRecovered) throw error;
                result = await sendProof();
            }
            if (!result?.success) throw new Error('Unlock not confirmed');
            this.unlock();
        } catch (error) {
            if (typeof GadnetLogger !== 'undefined') {
                GadnetLogger.error('[LockScreen] Unlock error:', error);
            }
            this.handleError(error);
        } finally {
            this.verifying = false;
        }
    }

    handleError(error) {
        if (error.sessionEnded) {
            this.leaving = true;
            window.SharedAuthService._redirectToLoginOnce('session_expired');
        } else if (error.proofRejected) {
            this.handleFailure(this.authMethod === 'webauthn'
                ? lockScreenT('lockScreen.error.biometricFailed', 'Biometric verification failed')
                : lockScreenT('lockScreen.error.invalidPin', 'Invalid PIN'));
        } else if (error.status === 403 && !String(error.code).startsWith('CSRF_')) {
            this.showBlockedMessage();
        } else if (error.status === 429) {
            this.showMessage(lockScreenT('lockScreen.error.wait', 'Too many attempts. Wait a few minutes and try again.'));
        } else if (error.offline) {
            this.showMessage(lockScreenT('lockScreen.error.offline', 'The router is not responding. Check your connection and try again.'));
        } else if (error.name === 'NotAllowedError') {
            this.showMessage(lockScreenT('lockScreen.error.biometricCancelled', 'Biometric verification cancelled'));
        } else {
            this.showMessage(lockScreenT('lockScreen.error.verificationRetry', 'Verification failed. Please try again.'));
        }
    }

    showMessage(message) {
        const messageEl = this.overlay?.querySelector('#attempts-remaining');
        if (!messageEl) return;
        messageEl.textContent = message;
        messageEl.classList.toggle('visible', Boolean(message));
    }

    handleFailure(message) {
        this.failedAttempts++;
        const remaining = this.maxAttempts - this.failedAttempts;

        const pinBoxes = this.overlay?.querySelector('#pin-boxes');
        if (pinBoxes) {
            pinBoxes.classList.add('shake');
            setTimeout(() => pinBoxes.classList.remove('shake'), 300);
        }

        if (remaining > 0) {
            const attempts = remaining === 1
                ? lockScreenT('lockScreen.attemptRemainingOne', '1 attempt remaining')
                : lockScreenT('lockScreen.attemptsRemaining', '{n} attempts remaining', { n: remaining });
            this.showMessage(`${message}\n${attempts}`);
            return;
        }

        this.leaving = true;
        this.showMessage(lockScreenT('lockScreen.tooManyAttempts', 'Too many failed attempts. Logging out...'));
        setTimeout(() => window.SharedAuthService.getInstance().logout(), 1500);
    }

    showBlockedMessage() {
        if (typeof GadnetLogger !== 'undefined') {
            GadnetLogger.warn('[LockScreen] IP blocked - showing blocked message');
        }

        const modal = this.overlay?.querySelector('.lock-screen-modal');
        if (modal) {
            modal.innerHTML = `
                <header class="lock-screen-header">
                    <h2 id="lock-screen-title" class="lock-screen-title">${lockScreenHtml('lockScreen.blocked.title', 'Access Temporarily Blocked')}</h2>
                </header>
                <div class="lock-screen-content">
                    <p class="lock-screen-message">${lockScreenHtml('lockScreen.blocked.reason', 'Your IP has been blocked due to unusual activity.')}</p>
                    <p class="lock-screen-message">${lockScreenHtml('lockScreen.blocked.hint', 'Please wait a few minutes and try again, or contact administrator.')}</p>
                </div>
            `;
            const retryBtn = document.createElement('button');
            retryBtn.type = 'button';
            retryBtn.className = 'btn btn-secondary btn-lg lock-screen-btn';
            retryBtn.textContent = lockScreenT('common.retry', 'Retry');
            retryBtn.addEventListener('click', () => window.location.reload());
            modal.lastElementChild.appendChild(retryBtn);
            this.pinInput = null;
            retryBtn.focus();
        }
    }

    unlock() {
        this.isLocked = false;
        this.failedAttempts = 0;

        document.removeEventListener('keydown', this.handleKeydown);
        if (this.overlay) {
            this.overlay.close();
            this.overlay.remove();
            this.overlay = null;
            this.pinInput = null;
            document.body.style.overflow = this.previousOverflow;
        }

        if (typeof Toast !== 'undefined') {
            Toast.success(lockScreenT('lockScreen.unlocked', 'Session unlocked'));
        }

        if (typeof GadnetLogger !== 'undefined') {
            GadnetLogger.log('[LockScreen] Screen unlocked successfully');
        }
    }

    async unlockCall(endpoint, options) {
        try {
            return await this.apiCall(endpoint, options);
        } catch (error) {
            if (!error.status) error.offline = true;
            if (error.status !== 401) throw error;
            const auth = window.SharedAuthService.getInstance();
            let session = endpoint === '/auth/unlock' ? await auth._probeCurrentSession() : false;
            if (session === true) {
                error.proofRejected = true;
                throw error;
            }
            if (session === false) {
                session = await auth.recoverSession();
                error.sessionRecovered = session === true;
                error.sessionEnded = session === false;
            }
            error.offline = session === 'indeterminate';
            throw error;
        }
    }

    async apiCall(endpoint, options = {}, csrfRetry = false) {
        const auth = window.SharedAuthService.getInstance();
        const headers = { ...options.headers };
        if (options.method === 'POST') {
            headers['X-CSRF-Token'] = await auth.getCSRFToken(csrfRetry);
        }
        const response = await auth._fetchWithTimeout(endpoint, {
            ...options,
            headers,
            credentials: 'same-origin',
            cache: 'no-store'
        });

        if (!response.ok) {
            const errorData = await response.json().catch(() => ({}));
            if (response.status === 403 && errorData.error === 'CSRF_VALIDATION_FAILED' && !csrfRetry) {
                return this.apiCall(endpoint, options, true);
            }
            const error = new Error(errorData.message || errorData.detail || 'Request failed');
            error.status = response.status;
            error.code = errorData.error;
            throw error;
        }

        return response.json();
    }

    base64ToArrayBuffer(base64) {
        const base64Standard = base64.replace(/-/g, '+').replace(/_/g, '/');
        const binaryString = atob(base64Standard);
        const bytes = new Uint8Array(binaryString.length);
        for (let i = 0; i < binaryString.length; i++) {
            bytes[i] = binaryString.charCodeAt(i);
        }
        return bytes.buffer;
    }

    arrayBufferToBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        for (let i = 0; i < bytes.byteLength; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    }

    get locked() {
        return this.isLocked;
    }

    blocksInput(target) {
        return this.isLocked && !this.overlay?.contains(target);
    }

    get timeout() {
        return this.timeoutMinutes;
    }
}

window.lockScreen = new LockScreenManager();

if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => {
        window.lockScreen.init();
    });
} else {
    window.lockScreen.init();
}
