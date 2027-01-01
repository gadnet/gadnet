'use strict';

const SESSION_EXPIRED_REDIRECT_MS = 5000;

function gadnetAuthT(key, fallback, params) {
    if (typeof window.t === 'function') return window.t(key, fallback, params);
    return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
}

function gadnetAuthHtml(key, fallback, params) {
    return gadnetAuthT(key, fallback, params).replace(/[&<>"']/g, (c) => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
}

class GadnetAuth extends SharedAuthService {
    constructor() {
        super();
        this._inertTarget = null;
    }

    static init() {
        const auth = new GadnetAuth();
        window.GadnetAuth = auth;
        return auth.checkAuth();
    }

    async checkAuth(_attempt = 0) {
        const result = await super.checkAuth();
        if (result === true) {
            if (this._isRecoveringFromExpiration) {
                window.location.reload();
                return true;
            }
            this.hideLoginForm();
            return true;
        }

        if (result === 'indeterminate') {
            if (_attempt < 2) {
                await new Promise((r) => setTimeout(r, 400 * (_attempt + 1)));
                return this.checkAuth(_attempt + 1);
            }
            GadnetLogger.warn('Auth check inconclusive after retries - starting reconnect recovery');
            this.startReconnectRecovery('session_expired');
            return false;
        }

        {
            const status = await this.getAdminStatus();
            if (!status.admin_configured) {
                this.showSetupRequired();
                return false;
            }
            if (!status.has_credentials && !status.dev_mock_enabled) {
                this.showCredentialSetupRequired();
                return false;
            }

            const certSessionEstablished = await this._tryCertSessionBootstrap();
            if (certSessionEstablished) {
                const recheck = await super.checkAuth();
                if (recheck) {
                    if (this._isRecoveringFromExpiration) {
                        window.location.reload();
                        return true;
                    }
                    this.hideLoginForm();
                    return true;
                }
            }

            this.showLoginForm();
            return false;
        }
    }

    _showAuthModal(htmlTemplate, bindCallback, modifier) {
        const existingModal = document.querySelector('.gadnet-auth-modal');
        if (existingModal) existingModal.remove();

        const dashboard = document.getElementById('dashboard');

        const authSection = document.getElementById('auth-section');
        if (authSection) authSection.classList.add('hidden');

        const modal = document.createElement('div');
        modal.className = 'gadnet-auth-modal' + (modifier ? ' ' + modifier : '');
        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');

        const backdrop = document.createElement('div');
        backdrop.className = 'gadnet-auth-backdrop';

        const parser = new DOMParser();
        const doc = parser.parseFromString(htmlTemplate, 'text/html');
        const content = doc.body.firstChild;
        backdrop.appendChild(content);
        modal.appendChild(backdrop);
        document.body.appendChild(modal);

        const mainContent = document.querySelector('.main-content')
            || document.getElementById('contentWrapper')
            || document.querySelector('main');
        if (mainContent && 'inert' in HTMLElement.prototype) {
            mainContent.inert = true;
            this._inertTarget = mainContent;
        }

        if (bindCallback) bindCallback();
    }

    _dismissAuthModal() {
        const modal = document.querySelector('.gadnet-auth-modal');
        if (modal) modal.remove();

        if (this._inertTarget) {
            this._inertTarget.inert = false;
            this._inertTarget = null;
        }
    }

    showLoginForm() {
        GadnetAuth.redirectToLogin();
    }

    hideLoginForm() {
        if (this._isRecoveringFromExpiration) {
            window.location.reload();
            return;
        }

        this._dismissAuthModal();

        const authSection = document.getElementById('auth-section');
        if (authSection) authSection.classList.add('hidden');

        const dashboard = document.getElementById('dashboard');
        if (dashboard) dashboard.classList.remove('hidden');

        document.dispatchEvent(new CustomEvent('gadnet:authenticated'));
    }

    async getAdminStatus() {
        try {
            const response = await this._fetchWithTimeout('/auth/admin-status');
            if (!response.ok) {
                return {
                    admin_configured: true,
                    has_credentials: true,
                    dev_mock_enabled: false,
                };
            }
            const data = await response.json();
            return {
                admin_configured: data.admin_configured !== false,
                has_credentials: data.has_credentials !== false,
                dev_mock_enabled: data.dev_mock_enabled === true,
            };
        } catch {
            return {
                admin_configured: true,
                has_credentials: true,
                dev_mock_enabled: false,
            };
        }
    }

    showSetupRequired() {
        this._showAuthModal(this.getSetupRequiredHTML(), () => {
            const beginBtn = document.getElementById('begin-setup-btn');
            if (beginBtn) {
                beginBtn.addEventListener('click', () => {
                    window.location.href = '/registration/certificate/setup';
                });
            }
        });
    }

    showCredentialSetupRequired() {
        this._showAuthModal(this.getCredentialSetupRequiredHTML(), () => {
            const registerBtn = document.getElementById('register-credential-btn');
            if (registerBtn) {
                registerBtn.addEventListener('click', () => {
                    window.location.href = '/admin/credentials';
                });
            }

            const certBtn = document.getElementById('credential-setup-cert-btn');
            if (certBtn) {
                certBtn.addEventListener('click', () => {
                    this.showLoginForm();
                });
            }
        });
    }

    showSessionExpiredModal() {
        if (document.querySelector('.gadnet-auth-modal--expired')) {
            return;
        }

        if (document.querySelector('.gadnet-auth-modal')) {
            try { this._dismissAuthModal(); } catch (_e) { }
        }

        this._isRecoveringFromExpiration = true;

        const dashboard = document.getElementById('dashboard');
        if (dashboard) {
            const walker = document.createTreeWalker(dashboard, NodeFilter.SHOW_TEXT, null, false);
            let node;
            while ((node = walker.nextNode())) {
                if (node.nodeValue.trim() !== '') {
                    node.nodeValue = node.nodeValue.replace(/[a-zA-Z0-9]/g, '*');
                }
            }
        }

        const html = `
            <div class="auth-card">
                <div class="auth-icon--emoji">\u23F1</div>
                <h3>${gadnetAuthHtml('auth.sessionExpired', 'Session Expired')}</h3>
                <p>${gadnetAuthHtml('auth.sessionEndedMessage', 'Your session has ended. Please sign in again to continue.')}</p>
                <button id="session-expired-signin" class="btn">${gadnetAuthHtml('auth.signInAgain', 'Sign In Again')}</button>
            </div>
        `;

        let redirectTimer = null;
        const goToLogin = () => {
            if (redirectTimer) {
                clearTimeout(redirectTimer);
                redirectTimer = null;
            }
            GadnetAuth.redirectToLogin('session_expired');
        };

        try {
            this._showAuthModal(html, () => {
                const btn = document.getElementById('session-expired-signin');
                if (btn) {
                    btn.addEventListener('click', goToLogin);
                }
            }, 'gadnet-auth-modal--expired');
        } catch (e) {
            GadnetLogger.error('Session-expired modal render failed, redirecting:', e);
            goToLogin();
            return;
        }

        redirectTimer = setTimeout(goToLogin, SESSION_EXPIRED_REDIRECT_MS);

        GadnetLogger.log('Session expired modal displayed');
    }

    showMissingCredentialsModal() {
        const html = `
            <div class="auth-card">
                <div class="auth-icon--emoji">\uD83D\uDD11</div>
                <h3>${gadnetAuthHtml('auth.missingPasskey.title', 'No Passkey Registered')}</h3>
                <p>${gadnetAuthHtml('auth.missingPasskey.body', 'No passkey is registered for your admin account. Without a passkey, you will not be able to sign in when your current session expires. Please register a passkey now.')}</p>
                <button id="missing-cred-register" class="btn" style="margin-bottom: 12px;">${gadnetAuthHtml('auth.registerPasskey', 'Register Passkey')}</button>
                <button id="missing-cred-dismiss" class="btn btn--secondary">${gadnetAuthHtml('auth.remindLater', 'Remind Me Later')}</button>
            </div>
        `;

        this._showAuthModal(html, () => {
            const primaryBtn = document.getElementById('missing-cred-register');
            const secondaryBtn = document.getElementById('missing-cred-dismiss');

            if (primaryBtn) {
                primaryBtn.addEventListener('click', () => {
                    this._dismissAuthModal();
                    window.location.href = '/admin/credentials';
                });
            }

            if (secondaryBtn) {
                secondaryBtn.addEventListener('click', () => {
                    this.snoozePasskeyReminder();
                    this._dismissAuthModal();
                    const dashboard = document.getElementById('dashboard');
                    if (dashboard) dashboard.classList.remove('hidden');
                });
            }
        }, 'gadnet-auth-modal--warning');

        GadnetLogger.log('Missing credentials modal displayed');
    }

    static PASSKEY_REMINDER_SNOOZE_KEY = 'gadnet:passkeyReminder:snoozedUntil';
    static PASSKEY_REMINDER_SNOOZE_MS = 7 * 24 * 60 * 60 * 1000;

    snoozePasskeyReminder() {
        try {
            localStorage.setItem(
                GadnetAuth.PASSKEY_REMINDER_SNOOZE_KEY,
                String(Date.now() + GadnetAuth.PASSKEY_REMINDER_SNOOZE_MS)
            );
        } catch (_) { }
    }

    isPasskeyReminderSnoozed() {
        try {
            const until = Number(
                localStorage.getItem(GadnetAuth.PASSKEY_REMINDER_SNOOZE_KEY) || 0
            );
            return Date.now() < until;
        } catch (_) {
            return false;
        }
    }

    getCredentialSetupRequiredHTML() {
        return `
            <div class="auth-card">
                <div class="auth-icon">
                    <svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="#3b82f6" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"/><path d="m21 2-9.6 9.6"/><circle cx="7.5" cy="15.5" r="5.5"/></svg>
                </div>
                <h2>${gadnetAuthHtml('auth.passkeyRequired.title', 'Passkey Registration Required')}</h2>
                <p>
                    ${gadnetAuthHtml('auth.passkeyRequired.body', 'Admin account exists but no passkey is registered. Register a passkey to enable sign-in.')}
                </p>
                <button id="register-credential-btn" class="btn" style="margin-bottom: 12px;">
                    <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"/><path d="m21 2-9.6 9.6"/><circle cx="7.5" cy="15.5" r="5.5"/></svg>
                    ${gadnetAuthHtml('auth.registerPasskey', 'Register Passkey')}
                </button>
                <button id="credential-setup-cert-btn" class="btn btn--secondary">
                    <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>
                    ${gadnetAuthHtml('auth.signInWithCertificate', 'Sign in with Certificate')}
                </button>
            </div>
        `;
    }

    getSetupRequiredHTML() {
        return `
            <div class="auth-card">
                <div class="auth-icon">
                    <svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="#f59e0b" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>
                </div>
                <h2>${gadnetAuthHtml('auth.setupRequired.title', 'Setup Required')}</h2>
                <p>
                    ${gadnetAuthHtml('auth.setupRequired.body', 'No administrator account has been configured yet. Create your admin credentials to get started.')}
                </p>
                <button id="begin-setup-btn" class="btn">
                    <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>
                    ${gadnetAuthHtml('auth.beginSetup', 'Begin Setup')}
                </button>
            </div>
        `;
    }

    async webauthnLogin() {
        if (window.perfTracer && typeof window.perfTracer.mark === 'function') {
            try { window.perfTracer.mark('login_start'); } catch (_) { }
        }
        const success = await super.webauthnLogin();
        if (success) {
            if (window.perfTracer && typeof window.perfTracer.mark === 'function') {
                try {
                    window.perfTracer.mark('login_data_ready');
                    window.perfTracer.measure('login_time_to_data_ready', 'login_start', 'login_data_ready');
                } catch (_) { }
            }
            sessionStorage.setItem('gadnet-auth-method', 'webauthn');
            SharedAuthService.getInstance().startActivityBasedRefresh();
            setTimeout(() => this.checkAuth(), 1000);
        }
    }

    async certificateLogin() {
        if (window.perfTracer && typeof window.perfTracer.mark === 'function') {
            try { window.perfTracer.mark('login_start'); } catch (_) { }
        }
        const username = document.getElementById('cert-username').value;
        const certificate = document.getElementById('certificate').value;

        const success = await super.certificateLogin(username, certificate);
        if (success) {
            if (window.perfTracer && typeof window.perfTracer.mark === 'function') {
                try {
                    window.perfTracer.mark('login_data_ready');
                    window.perfTracer.measure('login_time_to_data_ready', 'login_start', 'login_data_ready');
                } catch (_) { }
            }
            sessionStorage.setItem('gadnet-auth-method', 'certificate');
            SharedAuthService.getInstance().startActivityBasedRefresh();
            setTimeout(() => this.checkAuth(), 1000);
        }
    }

    showAuthStatus(message, type) {
        const statusDiv = document.getElementById('auth-status');
        if (statusDiv) {
            while (statusDiv.firstChild) statusDiv.removeChild(statusDiv.firstChild);

            const iconNames = {
                success: 'checkCircle',
                error: 'xCircle',
                info: 'info'
            };

            const icon = document.createElement('span');
            if (typeof LucideIcons !== 'undefined') {
                icon.appendChild(LucideIcons.createSafe(iconNames[type] || iconNames.info, { size: 16 }));
            } else {
                icon.textContent = type === 'success' ? '\u2713' : type === 'error' ? '\u2717' : '\u2139';
            }
            icon.style.marginRight = '8px';
            icon.style.display = 'inline-flex';
            icon.style.verticalAlign = 'middle';

            const text = document.createElement('span');
            text.textContent = message;

            statusDiv.appendChild(icon);
            statusDiv.appendChild(text);

            statusDiv.className = 'auth-status auth-status--' + type;
        }
    }

    clearRecoveryForm() {
        const usernameInput = document.getElementById('recovery-username');
        if (usernameInput) {
            usernameInput.value = '';
        }

        for (let i = 1; i <= 12; i++) {
            const input = document.getElementById(`seed-word-${i}`);
            if (input) {
                input.value = '';
            }
        }

        const textarea = document.getElementById('seed-words-textarea');
        if (textarea) {
            textarea.value = '';
        }

        const seedGrid = document.getElementById('seed-words-grid');
        const seedTextarea = document.getElementById('seed-words-textarea');
        const toggleBtn = document.getElementById('toggle-textarea');

        if (seedGrid && seedTextarea && toggleBtn) {
            seedGrid.style.display = 'grid';
            seedTextarea.style.display = 'none';
            toggleBtn.textContent = gadnetAuthT('auth.pasteAllWords', 'or paste all words at once');
        }
    }

    async adminRecovery() {
        try {
            const username = document.getElementById('recovery-username').value.trim();
            if (!username) {
                throw new Error(gadnetAuthT('auth.error.usernameRequired', 'Administrator name is required'));
            }

            const seedWords = [];
            for (let i = 1; i <= 12; i++) {
                const input = document.getElementById(`seed-word-${i}`);
                if (!input || !input.value.trim()) {
                    throw new Error(gadnetAuthT('auth.error.wordRequired', 'Word {n} is required', { n: i }));
                }
                const word = input.value.trim().toLowerCase();
                seedWords.push(word);

                input.value = '';
            }

            if (seedWords.length !== 12) {
                throw new Error(gadnetAuthT('auth.error.allWordsRequired', 'All 12 words are required'));
            }

            this.showAuthStatus(gadnetAuthT('auth.processing', 'Processing account recovery...'), 'info');

            const seedPhrase = seedWords.join(' ');
            sessionStorage.setItem('recovery_username', username);
            const seedHash = await this.hashSeedPhrase(seedPhrase);
            sessionStorage.removeItem('recovery_username');

            seedWords.fill('');
            seedWords.length = 0;

            // Call emergency recovery API. The route is mounted at the app
            const response = await this.apiCall('/admin/emergency-recovery', {
                absolute: true,
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({
                    username: username,
                    seed_hash: seedHash
                })
            });

            if (response.success) {
                this.showAuthStatus(
                    gadnetAuthT('auth.accountRecoveredSuccess', 'Account recovered successfully! Configure a new device for sign-in.'),
                    'success'
                );

                this.clearRecoveryForm();

                setTimeout(() => {
                    window.location.reload();
                }, 3000);
            } else {
                throw new Error(response.message || gadnetAuthT('auth.error.recoveryUnknown', 'Unknown error during recovery'));
            }

        } catch (error) {
            DebugLogger.error('Admin recovery error:', error);
            this.showAuthStatus(window.extractError(error).message, 'error');
        }
    }

    async hashSeedPhrase(seedPhrase) {
        try {
            const username = sessionStorage.getItem('recovery_username') || 'admin';
            const { hashSeedPhrase } = await import('/static/js/recovery-hash.js');
            return await hashSeedPhrase(seedPhrase, username);
        } catch (error) {
            DebugLogger.error('Seed phrase hashing error:', error);
            throw new Error(gadnetAuthT('auth.error.seedHash', 'Failed to secure seed phrase'));
        }
    }

    async logout() {
        await super.logout();
        this.showLoginForm();
    }

}

window.GadnetAuth = GadnetAuth;
