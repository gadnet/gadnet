'use strict';

const AdminI18n = Object.freeze({
    t(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    },
});

class GadnetAdmin extends SharedAuthService {
    constructor() {
        super();
        this.dashboardData = null;
        this.refreshInterval = null;
        this.isInitialized = false;
        this.activeFocusTraps = new Map();
        this.escapeKeyHandlers = new Map();
        this.eventListeners = [];
        this.timeouts = new Set();
        this.boundMethods = new Map();

        this.dashboardModule = null;
        this.wifiModule = null;
        this.networkModule = null;
        this.recoveryModule = null;
    }

    cleanup() {
        if (this.refreshInterval) {
            clearInterval(this.refreshInterval);
            this.refreshInterval = null;
        }

        for (const timeout of this.timeouts) {
            clearTimeout(timeout);
        }
        this.timeouts.clear();

        for (const { element, event, handler } of this.eventListeners) {
            element.removeEventListener(event, handler);
        }
        this.eventListeners = [];

        for (const [modal, focusTrap] of this.activeFocusTraps) {
            focusTrap.deactivate();
        }
        this.activeFocusTraps.clear();

        for (const handler of this.escapeKeyHandlers.values()) {
            document.removeEventListener('keydown', handler);
        }
        this.escapeKeyHandlers.clear();

        this.boundMethods.clear();
    }

    addTrackedEventListener(element, event, handler) {
        element.addEventListener(event, handler);
        this.eventListeners.push({ element, event, handler });
    }

    closeModalWithFocusTrap(modal, focusTrap = null) {
        if (focusTrap) {
            focusTrap.deactivate();
        } else {
            const storedTrap = this.activeFocusTraps.get(modal);
            if (storedTrap) {
                storedTrap.deactivate();
                this.activeFocusTraps.delete(modal);
            }
        }

        const storedEscape = this.escapeKeyHandlers.get(modal);
        if (storedEscape) {
            document.removeEventListener('keydown', storedEscape);
            this.escapeKeyHandlers.delete(modal);
        }

        if (modal.parentNode) {
            document.body.removeChild(modal);
        }
    }

    addEscapeKeyHandler(modal, focusTrap) {
        const handleEscape = (event) => {
            if (event.key === 'Escape') {
                event.preventDefault();
                event.stopPropagation();
                this.closeModalWithFocusTrap(modal, focusTrap);
            }
        };

        document.addEventListener('keydown', handleEscape);
        this.escapeKeyHandlers.set(modal, handleEscape);
        return handleEscape;
    }

    static init() {
        const admin = GadnetAdmin._pending || new GadnetAdmin();
        GadnetAdmin._pending = null;
        window.GadnetAdmin = admin;
        return admin.initialize();
    }

    static paintCachedDashboard() {
        try {
            if (typeof AdminDashboard === 'undefined') { return; }
            const admin = GadnetAdmin._pending || new GadnetAdmin();
            GadnetAdmin._pending = admin;
            if (!admin.dashboardModule) {
                admin.dashboardModule = new AdminDashboard(admin);
            }
            admin.dashboardModule.paintFromCache();
        } catch (_) { }
    }

    async initialize() {
        if (this.isInitialized) return;

        try {
            if (typeof AdminDashboard !== 'undefined' && !this.dashboardModule) {
                this.dashboardModule = new AdminDashboard(this);
            }
            if (this.dashboardModule) {
                this.dashboardModule.paintFromCache();
            }

            await this.waitForAuth();

            if (this.dashboardModule) {
                await this.dashboardModule.loadDashboard();
            } else {
                await this.loadDashboard();
            }

            this.setupEventListeners();
            this.startAutoRefresh();
            this.setupWebAuthn();

            const urlParams = new URLSearchParams(window.location.search);
            if (urlParams.get('setup_complete') === '1') {
                if (navigator.serviceWorker && navigator.serviceWorker.controller) {
                    navigator.serviceWorker.controller.postMessage({ type: 'CLEAR_CACHE' });
                }
                urlParams.delete('setup_complete');
            }

            this.checkAndPromptWiFiSetup();

            const currentParams = new URLSearchParams(window.location.search);
            if (currentParams.has('setup_complete')) {
                const cleanUrl = urlParams.toString()
                    ? `${window.location.pathname}?${urlParams.toString()}`
                    : window.location.pathname;
                window.history.replaceState({}, '', cleanUrl);
            }

            this.addTrackedEventListener(window, 'beforeunload', () => this.cleanup());

            this.isInitialized = true;

            GadnetLogger.log('GADNET Admin dashboard initialized');

        } catch (error) {
            GadnetLogger.error('Admin initialization error:', error);
        }
    }

    async waitForAuth(maxAttempts = 10) {
        for (let i = 0; i < maxAttempts; i++) {
            if (typeof SharedAuthService !== 'undefined') {
                return;
            }
            await new Promise(resolve => setTimeout(resolve, 500));
        }
        throw new Error('Authentication service not ready after maximum attempts');
    }

    async loadDashboard() {
        if (this.dashboardModule) {
            return this.dashboardModule.loadDashboard();
        }
        this.showLoadingState('dashboard', AdminI18n.t('admin.main.loadingDashboard', 'Loading dashboard...'));
        try {
            this.dashboardData = await this.apiCall('/dashboard', {
                signal: window.__dashboardPageSignal,
            });
            this.hideLoadingState('dashboard');
        } catch (error) {
            this.hideLoadingState('dashboard');
            if (error && error.name === 'AbortError') return;
            GadnetLogger.error('Error loading dashboard:', error);
            this.showStatus(AdminI18n.t('admin.main.dashboardLoadFailed', 'Failed to load dashboard data'), 'error');
        }
    }

    async checkAndPromptWiFiSetup() {
        const trace = (msg, ...rest) => {
            if (typeof GadnetLogger !== 'undefined') {
                GadnetLogger.warn(`[wifi-popup] ${msg}`, ...rest);
            }
        };
        try {
            trace('probe start - calling /wifi/config');
            const wifiConfig = await this.apiCall('/wifi/config');
            trace('probe result:', wifiConfig);
            if (!wifiConfig) {
                trace('skip - payload falsy (null/undefined). Possible auth/CSRF/network error swallowed by apiCall.');
                return;
            }
            if (wifiConfig.configured !== false) {
                trace(`skip - wifiConfig.configured=${wifiConfig.configured} (strict !== false). Backend treats WiFi as configured.`);
                return;
            }
            trace('proceeding - unconfigured branch entered');

            const openWiFiModal = async () => {
                trace('openWiFiModal invoked');
                try {
                    if (!window.GadnetLazy) {
                        trace('ABORT - window.GadnetLazy is undefined; lazy loader not initialized');
                        return;
                    }
                    trace('lazy-loading wifi module via GadnetLazy.loadAdminModule("wifi")');
                    const wifi = await window.GadnetLazy.loadAdminModule('wifi');
                    trace('wifi module load result:', wifi ? Object.keys(wifi) : wifi);
                    if (wifi && typeof wifi.showWiFiSettingsModal === 'function') {
                        trace('calling showWiFiSettingsModal()');
                        wifi.showWiFiSettingsModal();
                        trace('showWiFiSettingsModal returned - modal should now be visible');
                    } else {
                        trace('ABORT - wifi module loaded but showWiFiSettingsModal is not a function');
                    }
                } catch (err) {
                    if (typeof GadnetLogger !== 'undefined') {
                        GadnetLogger.warn('[wifi-popup] Failed to lazy-load wifi module:', err, err && err.stack);
                    }
                }
            };

            const authModalPresent = !!document.querySelector('.gadnet-auth-modal');
            trace(`auth-modal mounted: ${authModalPresent}`);
            if (!authModalPresent) {
                trace('no auth modal present - scheduling openWiFiModal in 100ms');
                setTimeout(openWiFiModal, 100);
            } else {
                trace('auth modal present - deferred to gadnet:authenticated event');
                document.addEventListener('gadnet:authenticated', () => {
                    trace('gadnet:authenticated event received - opening modal');
                    openWiFiModal();
                }, { once: true });
            }
        } catch (err) {
            if (typeof GadnetLogger !== 'undefined') {
                GadnetLogger.warn('[wifi-popup] WiFi config probe failed:', err, err && err.stack);
            }
        }
    }

    setupEventListeners() {
        const deviceDiscoveryBtn = document.getElementById('device-discovery');
        if (deviceDiscoveryBtn) {
            deviceDiscoveryBtn.addEventListener('click', async () => {
                if (window.GadnetDevice) {
                    await window.GadnetDevice.discoverDevices();
                    await this.loadDashboard();
                }
            });
        }

        const generateQRBtn = document.getElementById('generate-qr');
        if (generateQRBtn) {
            generateQRBtn.addEventListener('click', () => this.generateSetupQR());
        }

        const webauthnSetupBtn = document.getElementById('webauthn-setup');
        if (webauthnSetupBtn) {
            webauthnSetupBtn.addEventListener('click', () => this.setupWebAuthnCredential());
        }

        document.querySelectorAll('[data-href]').forEach(btn => {
            btn.addEventListener('click', () => {
                window.location.href = btn.dataset.href;
            });
        });

        const discoverDevicesBtn = document.getElementById('btn-discover-devices');
        if (discoverDevicesBtn) {
            discoverDevicesBtn.addEventListener('click', async () => {
                if (window.GadnetDevice) {
                    await window.GadnetDevice.discoverDevices();
                    await this.loadDashboard();
                }
            });
        }

        const refreshDashboardBtn = document.getElementById('btn-refresh-dashboard');
        if (refreshDashboardBtn) {
            refreshDashboardBtn.addEventListener('click', () => {
                if (typeof refreshDashboard === 'function') {
                    refreshDashboard();
                } else {
                    this.loadDashboard();
                }
            });
        }
    }

    async generateSetupQR() {
        this.showLoadingState('qr-generation', AdminI18n.t('admin.main.qrGenerating', 'Generating setup QR code...'));

        try {
            const response = await this.apiCall('/generate-setup-qr', {
                method: 'POST'
            });

            this.hideLoadingState('qr-generation');

            if (response.success) {
                this.showQRCodeModal(response);
                this.showStatus(AdminI18n.t('admin.main.qrGenerated', 'QR code generated successfully'), 'success');
            } else {
                this.showStatus(AdminI18n.t('admin.main.qrFailed', 'Failed to generate QR code'), 'error');
            }

        } catch (error) {
            GadnetLogger.error('QR generation error:', error);
            this.hideLoadingState('qr-generation');
            this.showStatus(AdminI18n.t('admin.main.qrGenerationFailed', 'QR generation failed: {error}', { error: window.extractError(error).message }), 'error');
        }
    }

    showQRCodeModal(qrData) {
        const modal = document.createElement('div');
        modal.style.cssText = `
            position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(0, 0, 0, 0.8); z-index: 1000;
            display: flex; align-items: center; justify-content: center;
        `;

        const expiresAt = new Date(qrData.expires_at);
        const timeLeft = Math.ceil((expiresAt - new Date()) / 1000 / 60);

        const modalContent = document.createElement('div');
        modalContent.style.cssText = `
            background: var(--surface); border-radius: 16px; padding: 32px;
            max-width: 500px; width: 90%; text-align: center;
            border: 1px solid var(--border-primary);
        `;

        const title = document.createElement('h3');
        title.id = 'qr-modal-title';
        title.style.cssText = 'margin: 0 0 24px 0; color: var(--text-primary);';
        title.textContent = AdminI18n.t('admin.main.qrTitle', 'Device Setup QR Code');

        const imageContainer = document.createElement('div');
        imageContainer.style.cssText = 'margin-bottom: 24px;';

        const qrImage = document.createElement('img');
        qrImage.style.cssText = 'max-width: 100%; border-radius: 8px;';
        if (qrData.qr_code && /^[A-Za-z0-9+/=]+$/.test(qrData.qr_code)) {
            qrImage.src = `data:image/png;base64,${qrData.qr_code}`;
        } else {
            GadnetLogger.warn('[Admin] Invalid QR code data received');
            qrImage.src = '';
        }
        qrImage.alt = AdminI18n.t('admin.main.qrAlt', 'QR Code for device setup');

        const description = document.createElement('p');
        description.style.cssText = 'color: var(--text-secondary); margin-bottom: 16px;';
        description.textContent = AdminI18n.t('admin.main.qrDescription', 'Scan this QR code with your device to register it for network access.');

        const expiryInfo = document.createElement('p');
        expiryInfo.style.cssText = 'color: var(--danger); margin-bottom: 24px; font-weight: 500;';
        expiryInfo.textContent = AdminI18n.t('admin.main.qrExpiresIn', 'Expires in {minutes} minutes', { minutes: timeLeft });

        const urlContainer = document.createElement('div');
        urlContainer.style.cssText = 'margin-bottom: 24px; padding: 16px; background: var(--bg-tertiary); border-radius: 8px;';

        const urlLabel = document.createElement('p');
        urlLabel.style.cssText = 'color: var(--text-secondary); margin-bottom: 8px; font-size: 0.9rem;';
        urlLabel.textContent = AdminI18n.t('admin.main.qrManualUrl', 'Manual setup URL:');

        const urlInput = document.createElement('input');
        urlInput.type = 'text';
        urlInput.value = qrData.setup_url;
        urlInput.readOnly = true;
        urlInput.style.cssText = `
            width: 100%; padding: 8px; border-radius: 4px;
            border: 1px solid var(--border-secondary);
            background: var(--bg-tertiary); color: var(--text-primary);
            font-size: 0.9rem;
        `;

        const closeButton = document.createElement('button');
        closeButton.id = 'qr-close';
        closeButton.className = 'btn';
        closeButton.style.cssText = 'background: var(--ghost-bg); color: var(--text-primary); border: 1px solid var(--ghost-border);';
        closeButton.textContent = AdminI18n.t('action.close', 'Close');

        imageContainer.appendChild(qrImage);
        urlContainer.appendChild(urlLabel);
        urlContainer.appendChild(urlInput);

        modalContent.appendChild(title);
        modalContent.appendChild(imageContainer);
        modalContent.appendChild(description);
        modalContent.appendChild(expiryInfo);
        modalContent.appendChild(urlContainer);
        modalContent.appendChild(closeButton);

        modal.appendChild(modalContent);

        document.body.appendChild(modal);

        const focusTrap = new FocusTrap(modalContent);
        focusTrap.activate();
        this.activeFocusTraps.set(modal, focusTrap);

        modal.setAttribute('role', 'dialog');
        modal.setAttribute('aria-modal', 'true');
        modal.setAttribute('aria-labelledby', 'qr-modal-title');

        const autoCloseTimer = setTimeout(() => {
            if (modal.parentNode) {
                this.closeModalWithFocusTrap(modal, focusTrap);
            }
        }, timeLeft * 60 * 1000);

        const closeAndCleanup = () => {
            clearTimeout(autoCloseTimer);
            this.closeModalWithFocusTrap(modal, focusTrap);
        };

        modal.querySelector('#qr-close').addEventListener('click', closeAndCleanup);

        modal.addEventListener('click', (e) => {
            if (e.target === modal) {
                closeAndCleanup();
            }
        });

        this.addEscapeKeyHandler(modal, focusTrap);

        urlInput.addEventListener('click', () => {
            urlInput.select();
            document.execCommand('copy');
            this.showStatus(AdminI18n.t('admin.main.urlCopied', 'URL copied to clipboard'), 'success');
        });
    }

    async setupWebAuthnCredential() {
        const success = await super.setupWebAuthnCredential('GADNET Admin Authenticator');
        if (success) {
            this.updateAuthStatus();
        }
    }

    async updateAuthStatus() {
        try {
            const credentials = await this.apiCall('/webauthn/credentials');
            const authStatus = document.getElementById('auth-status');

            if (authStatus) {
                if (credentials.count > 0) {
                    DOMBuilder.replaceContent(authStatus, []);

                    const statusDiv = document.createElement('div');
                    statusDiv.style.cssText = 'color: var(--ok); margin-bottom: 12px;';
                    statusDiv.textContent = AdminI18n.t('admin.main.biometricEnabled', 'Biometric authentication enabled');

                    const manageButton = document.createElement('button');
                    manageButton.id = 'manage-credentials';
                    manageButton.className = 'btn';
                    manageButton.style.cssText = 'background: var(--ghost-bg); color: var(--text-primary); border: 1px solid var(--ghost-border); font-size: 0.9rem; padding: 8px 16px;';
                    manageButton.textContent = AdminI18n.t('admin.main.manageCredentials', 'Manage Credentials');

                    authStatus.appendChild(statusDiv);
                    authStatus.appendChild(manageButton);

                    manageButton.addEventListener('click', () => {
                        if (Array.isArray(credentials.credentials)) {
                            this.showCredentialsManager(credentials.credentials);
                        } else {
                            GadnetLogger.warn('[Admin] Invalid credentials data received');
                            if (window.Toast) {
                                window.Toast.error(AdminI18n.t('admin.main.credentialsDataFailed', 'Failed to load credentials data'));
                            }
                        }
                    });
                } else {
                    const setupButton = document.createElement('button');
                    setupButton.id = 'webauthn-setup';
                    setupButton.className = 'btn';
                    setupButton.textContent = AdminI18n.t('admin.main.setupBiometric', 'Setup Biometric Auth');

                    authStatus.appendChild(setupButton);

                    setupButton.addEventListener('click', () => {
                        this.setupWebAuthnCredential();
                    });
                }
            }

        } catch (error) {
            GadnetLogger.error('Error updating auth status:', error);
        }
    }

    showCredentialsManager(credentials) {
        const modal = document.createElement('div');
        modal.style.cssText = `
            position: fixed; top: 0; left: 0; width: 100%; height: 100%;
            background: rgba(0, 0, 0, 0.8); z-index: 1000;
            display: flex; align-items: center; justify-content: center;
        `;

        const credentialsContainer = document.createElement('div');
        credentialsContainer.style.marginBottom = '24px';

        credentials.forEach(cred => {
            const credentialDiv = document.createElement('div');
            credentialDiv.style.cssText = `
                background: var(--bg-tertiary);
                padding: 16px; border-radius: 8px; margin-bottom: 12px;
                display: flex; justify-content: space-between; align-items: center;
            `;

            const infoDiv = document.createElement('div');

            const nameDiv = document.createElement('div');
            nameDiv.style.cssText = 'font-weight: 500; margin-bottom: 4px;';
            nameDiv.textContent = cred.name || '';
            infoDiv.appendChild(nameDiv);

            const createdDiv = document.createElement('div');
            createdDiv.style.cssText = 'color: var(--text-secondary); font-size: 0.9rem;';
            createdDiv.textContent = AdminI18n.t('admin.main.credentialCreated', 'Created: {date}', { date: new Date(cred.created_at).toLocaleDateString() });
            infoDiv.appendChild(createdDiv);

            if (cred.last_used) {
                const lastUsedDiv = document.createElement('div');
                lastUsedDiv.style.cssText = 'color: var(--text-secondary); font-size: 0.9rem;';
                lastUsedDiv.textContent = AdminI18n.t('admin.main.credentialLastUsed', 'Last used: {date}', { date: new Date(cred.last_used).toLocaleDateString() });
                infoDiv.appendChild(lastUsedDiv);
            }

            const revokeButton = document.createElement('button');
            revokeButton.className = 'revoke-credential-btn btn';
            revokeButton.dataset.id = cred.id || '';
            revokeButton.style.cssText = `
                background: rgba(239, 68, 68, 0.8);
                font-size: 0.8rem; padding: 6px 12px;
            `;
            revokeButton.textContent = AdminI18n.t('admin.main.revoke', 'Revoke');

            credentialDiv.appendChild(infoDiv);
            credentialDiv.appendChild(revokeButton);
            credentialsContainer.appendChild(credentialDiv);
        });

        const modalContent = document.createElement('div');
        modalContent.style.cssText = `
            background: var(--surface); border-radius: 16px; padding: 32px;
            max-width: 500px; width: 90%; border: 1px solid var(--border-primary);
        `;

        const title = document.createElement('h3');
        title.style.cssText = 'margin: 0 0 24px 0; color: var(--text-primary);';
        title.textContent = AdminI18n.t('admin.main.biometricCredentials', 'Biometric Credentials');
        modalContent.appendChild(title);

        modalContent.appendChild(credentialsContainer);

        const buttonContainer = document.createElement('div');
        buttonContainer.style.cssText = 'display: flex; gap: 12px;';

        const addButton = document.createElement('button');
        addButton.id = 'add-credential';
        addButton.className = 'btn';
        addButton.style.flex = '1';
        addButton.textContent = AdminI18n.t('admin.main.addCredential', 'Add New Credential');
        buttonContainer.appendChild(addButton);

        const closeButton = document.createElement('button');
        closeButton.id = 'credentials-close';
        closeButton.className = 'btn';
        closeButton.style.cssText = 'flex: 1; background: var(--ghost-bg); color: var(--text-primary); border: 1px solid var(--ghost-border);';
        closeButton.textContent = AdminI18n.t('action.close', 'Close');
        buttonContainer.appendChild(closeButton);

        modalContent.appendChild(buttonContainer);
        modal.appendChild(modalContent);

        document.body.appendChild(modal);

        modal.querySelectorAll('.revoke-credential-btn').forEach(btn => {
            btn.addEventListener('click', async (e) => {
                const credentialId = e.target.dataset.id;
                const confirmed = await DOMBuilder.confirm(
                    AdminI18n.t('admin.main.revokeCredentialTitle', 'Revoke Credential'),
                    AdminI18n.t('admin.main.revokeCredentialConfirm', 'Are you sure you want to revoke this credential?'),
                    {
                        confirmText: AdminI18n.t('admin.main.revoke', 'Revoke'),
                        cancelText: AdminI18n.t('action.cancel', 'Cancel'),
                        type: 'danger',
                        dangerous: true,
                    }
                );
                if (confirmed) {
                    try {
                        await this.apiCall(`/webauthn/credentials/${credentialId}`, {
                            method: 'DELETE'
                        });
                        document.body.removeChild(modal);
                        this.updateAuthStatus();
                        this.showStatus(AdminI18n.t('admin.main.credentialRevoked', 'Credential revoked successfully'), 'success');
                    } catch (error) {
                        this.showStatus(AdminI18n.t('admin.main.credentialRevokeFailed', 'Failed to revoke credential'), 'error');
                    }
                }
            });
        });

        modal.querySelector('#add-credential').addEventListener('click', () => {
            document.body.removeChild(modal);
            this.setupWebAuthnCredential();
        });

        modal.querySelector('#credentials-close').addEventListener('click', () => {
            document.body.removeChild(modal);
        });

        modal.addEventListener('click', (e) => {
            if (e.target === modal) {
                document.body.removeChild(modal);
            }
        });
    }

    startAutoRefresh(intervalSeconds = 30) {
        if (this.refreshInterval) {
            clearInterval(this.refreshInterval);
            this.refreshInterval = null;
        }

        this._refreshIntervalSeconds = intervalSeconds;

        if (!this._visibilityHandler) {
            this._visibilityHandler = () => {
                if (document.hidden) {
                    this._pauseAutoRefresh();
                } else {
                    this._resumeAutoRefresh();
                }
            };
            document.addEventListener('visibilitychange', this._visibilityHandler);
        }

        if (window.adminEventBus
            && typeof window.adminEventBus.isConnected === 'function'
            && window.adminEventBus.isConnected()) {
            return;
        }

        if (!document.hidden) {
            this.refreshInterval = setInterval(() => {
                this.loadDashboard();
            }, intervalSeconds * 1000);
        }
    }

    _pauseAutoRefresh() {
        if (this.refreshInterval) {
            GadnetLogger.log('Tab hidden - pausing auto-refresh');
            clearInterval(this.refreshInterval);
            this.refreshInterval = null;
        }
    }

    _resumeAutoRefresh() {
        if (!this.refreshInterval && this._refreshIntervalSeconds) {
            const sseLive = window.adminEventBus
                && typeof window.adminEventBus.isConnected === 'function'
                && window.adminEventBus.isConnected();
            GadnetLogger.log(
                sseLive
                    ? 'Tab visible - one-shot refresh (SSE live, no interval)'
                    : 'Tab visible - resuming auto-refresh'
            );
            this.loadDashboard();
            if (!sseLive) {
                this.refreshInterval = setInterval(() => {
                    this.loadDashboard();
                }, this._refreshIntervalSeconds * 1000);
            }
        }
    }

    stopAutoRefresh() {
        if (this.refreshInterval) {
            clearInterval(this.refreshInterval);
            this.refreshInterval = null;
        }

        if (this._visibilityHandler) {
            document.removeEventListener('visibilitychange', this._visibilityHandler);
            this._visibilityHandler = null;
        }
    }

    showStatus(message, type) {
        const existingStatus = document.getElementById('admin-status');
        if (existingStatus) {
            existingStatus.remove();
        }

        const status = document.createElement('div');
        status.id = 'admin-status';
        status.textContent = message;

        status.setAttribute('role', type === 'error' ? 'alert' : 'status');
        status.setAttribute('aria-live', type === 'error' ? 'assertive' : 'polite');
        status.setAttribute('aria-atomic', 'true');

        status.style.cssText = `
            position: fixed; bottom: 20px; right: 20px; z-index: 1001;
            padding: 12px 16px; border-radius: 8px; color: white;
            font-weight: 500; max-width: 300px;
            animation: slideInUp 0.3s ease;
        `;

        if (type === 'success') {
            status.style.background = 'rgba(34, 197, 94, 0.9)';
        } else if (type === 'error') {
            status.style.background = 'rgba(239, 68, 68, 0.9)';
        } else {
            status.style.background = 'rgba(59, 130, 246, 0.9)';
        }

        document.body.appendChild(status);

        setTimeout(() => {
            if (status.parentNode) {
                status.parentNode.removeChild(status);
            }
        }, 5000);
    }

    showErrorMessage(message) {
        this.showStatus(message, 'error');
    }

    showLoadingState(id, message = AdminI18n.t('action.loading', 'Loading...')) {
        if (window.LoadingManager) {
            window.LoadingManager.show(id, message);
        }
    }

    hideLoadingState(id) {
        if (window.LoadingManager) {
            window.LoadingManager.hide(id);
        }
    }

    setupWebAuthn() {
        if (window.GadnetDevice) {
            window.GadnetDevice.init();
        }
    }

    async loadCredentialStats() {
        try {
            const response = await this.apiCall('/credentials/stats');
            const stats = response.stats;

            const safeStats = {
                total_credentials: parseInt(stats.total_credentials || 0),
                active_credentials: parseInt(stats.active_credentials || 0),
                recently_used: parseInt(stats.recently_used || 0),
                max_allowed: parseInt(stats.max_allowed || 10),
                can_add_more: Boolean(stats.can_add_more)
            };

            const statsContainer = document.getElementById('credential-stats');
            DOMBuilder.replaceContent(statsContainer, []);

            const statsGrid = document.createElement('div');
            statsGrid.className = 'stats-grid';

            const totalCard = document.createElement('div');
            totalCard.className = 'stat-card card-glass';
            const totalNumber = document.createElement('div');
            totalNumber.className = 'stat-value';
            totalNumber.textContent = safeStats.total_credentials;
            const totalLabel = document.createElement('div');
            totalLabel.className = 'stat-label';
            totalLabel.textContent = AdminI18n.t('admin.main.statTotal', 'Total Passkeys');
            totalCard.appendChild(totalNumber);
            totalCard.appendChild(totalLabel);

            const activeCard = document.createElement('div');
            activeCard.className = 'stat-card card-glass';
            const activeNumber = document.createElement('div');
            activeNumber.className = 'stat-value';
            activeNumber.textContent = safeStats.active_credentials;
            const activeLabel = document.createElement('div');
            activeLabel.className = 'stat-label';
            activeLabel.textContent = AdminI18n.t('status.active', 'Active');
            activeCard.appendChild(activeNumber);
            activeCard.appendChild(activeLabel);

            const usedCard = document.createElement('div');
            usedCard.className = 'stat-card card-glass';
            const usedNumber = document.createElement('div');
            usedNumber.className = 'stat-value';
            usedNumber.textContent = safeStats.recently_used;
            const usedLabel = document.createElement('div');
            usedLabel.className = 'stat-label';
            usedLabel.textContent = AdminI18n.t('admin.main.statUsedThisMonth', 'Used This Month');
            usedCard.appendChild(usedNumber);
            usedCard.appendChild(usedLabel);

            const slotsCard = document.createElement('div');
            slotsCard.className = 'stat-card card-glass';
            const slotsNumber = document.createElement('div');
            slotsNumber.className = 'stat-value';
            slotsNumber.textContent = safeStats.max_allowed - safeStats.total_credentials;
            const slotsLabel = document.createElement('div');
            slotsLabel.className = 'stat-label';
            slotsLabel.textContent = AdminI18n.t('admin.main.statAvailableSlots', 'Available Slots');
            slotsCard.appendChild(slotsNumber);
            slotsCard.appendChild(slotsLabel);

            statsGrid.appendChild(totalCard);
            statsGrid.appendChild(activeCard);
            statsGrid.appendChild(usedCard);
            statsGrid.appendChild(slotsCard);
            statsContainer.appendChild(statsGrid);

            const addBtnEl = document.getElementById('add-passkey-btn');
            if (addBtnEl) {
                if (!safeStats.can_add_more) {
                    addBtnEl.disabled = true;
                    addBtnEl.textContent = AdminI18n.t('admin.main.maxPasskeysReached', 'Maximum Passkeys Reached');
                    addBtnEl.title = AdminI18n.t('admin.main.maxPasskeysAllowed', 'Maximum of {max} passkeys allowed', { max: safeStats.max_allowed });
                }
            }

        } catch (error) {
            GadnetLogger.error('Error loading credential stats:', error);
        }
    }

    async loadCredentialList() {
        try {
            const response = await this.apiCall('/credentials');
            const credentials = response.credentials;

            if (!credentials || credentials.length === 0) {
                const credentialList = document.getElementById('credential-list');
                DOMBuilder.replaceContent(credentialList, []);

                const emptyState = document.createElement('div');
                emptyState.className = 'empty-state';

                const message1 = document.createElement('p');
                message1.textContent = AdminI18n.t('admin.main.noPasskeys', 'No passkeys registered yet.');

                const message2 = document.createElement('p');
                message2.textContent = AdminI18n.t('admin.main.noPasskeysHint', 'Add your first passkey to enable biometric authentication.');

                emptyState.appendChild(message1);
                emptyState.appendChild(message2);
                credentialList.appendChild(emptyState);
                return;
            }

            const credentialContainer = document.getElementById('credential-list');
            DOMBuilder.replaceContent(credentialContainer, []);

            credentials.forEach(cred => {
                const safeCred = {
                    id: cred.id || '',
                    name: cred.name || '',
                    created_at: cred.created_at,
                    last_used: cred.last_used,
                    is_active: cred.is_active
                };

                const credCard = document.createElement('div');
                credCard.className = 'credential-card';
                credCard.dataset.id = safeCred.id;

                const credInfo = document.createElement('div');
                credInfo.className = 'credential-info';

                const credName = document.createElement('div');
                credName.className = 'credential-name';
                credName.textContent = safeCred.name;

                const credDetails = document.createElement('div');
                credDetails.className = 'credential-details';

                const credDate = document.createElement('span');
                credDate.className = 'credential-date';
                credDate.textContent = AdminI18n.t('admin.main.credentialAdded', 'Added: {date}', { date: new Date(safeCred.created_at).toLocaleDateString() });

                const lastUsedSpan = document.createElement('span');
                if (safeCred.last_used) {
                    lastUsedSpan.className = 'credential-last-used';
                    lastUsedSpan.textContent = AdminI18n.t('admin.main.credentialLastUsed', 'Last used: {date}', { date: new Date(safeCred.last_used).toLocaleDateString() });
                } else {
                    lastUsedSpan.className = 'credential-unused';
                    lastUsedSpan.textContent = AdminI18n.t('admin.main.neverUsed', 'Never used');
                }

                credDetails.appendChild(credDate);
                credDetails.appendChild(lastUsedSpan);

                const credStatus = document.createElement('div');
                credStatus.className = `credential-status ${safeCred.is_active ? 'active' : 'inactive'}`;
                credStatus.textContent = safeCred.is_active ? AdminI18n.t('status.active', 'Active') : AdminI18n.t('status.inactive', 'Inactive');

                credInfo.appendChild(credName);
                credInfo.appendChild(credDetails);
                credInfo.appendChild(credStatus);

                const credActions = document.createElement('div');
                credActions.className = 'credential-actions';

                const revokeBtn = document.createElement('button');
                revokeBtn.className = 'btn btn-danger btn-sm revoke-credential-btn';
                revokeBtn.dataset.credentialId = safeCred.id;
                revokeBtn.dataset.credentialName = safeCred.name;
                revokeBtn.textContent = AdminI18n.t('action.remove', 'Remove');

                credActions.appendChild(revokeBtn);

                credCard.appendChild(credInfo);
                credCard.appendChild(credActions);
                credentialContainer.appendChild(credCard);
            });

            credentialContainer.addEventListener('click', this.handleCredentialAction.bind(this));

        } catch (error) {
            GadnetLogger.error('Error loading credentials:', error);
            const credentialList = document.getElementById('credential-list');
            DOMBuilder.replaceContent(credentialList, []);

            const errorDiv = document.createElement('div');
            errorDiv.className = 'error-message';
            errorDiv.textContent = AdminI18n.t('admin.main.passkeysLoadFailed', 'Failed to load passkeys');
            credentialList.appendChild(errorDiv);
        }
    }

    handleCredentialAction(event) {
        if (event.target.classList.contains('revoke-credential-btn')) {
            event.preventDefault();
            const credentialId = event.target.dataset.credentialId;
            const credentialName = event.target.dataset.credentialName;

            if (credentialId && credentialName) {
                this.revokeCredential(credentialId, credentialName);
            } else {
                GadnetLogger.error('Invalid credential data for revocation');
            }
        }
    }

    async revokeCredential(credentialId, credentialName) {
        if (!credentialId || !credentialName || typeof credentialId !== 'string' || typeof credentialName !== 'string') {
            GadnetLogger.error('Invalid credential parameters for revocation');
            return;
        }

        const confirmed = await DOMBuilder.confirm(
            AdminI18n.t('admin.main.removePasskeyTitle', 'Remove Passkey'),
            AdminI18n.t('admin.main.removePasskeyConfirm', 'Remove passkey "{name}"? This action cannot be undone.', { name: credentialName }),
            {
                confirmText: AdminI18n.t('action.remove', 'Remove'),
                cancelText: AdminI18n.t('action.cancel', 'Cancel'),
                type: 'danger',
                dangerous: true,
            }
        );
        if (!confirmed) {
            return;
        }

        try {
            const response = await this.apiCall(`/credentials/${encodeURIComponent(credentialId)}`, {
                method: 'DELETE'
            });

            if (response.success) {
                await Promise.all([this.loadCredentialStats(), this.loadCredentialList()]);

                this.showStatus(AdminI18n.t('admin.main.passkeyRemoved', 'Passkey "{name}" removed successfully', { name: credentialName }), 'success');
            } else {
                throw new Error(response.message || AdminI18n.t('admin.main.credentialRemoveFailed', 'Failed to remove credential'));
            }

        } catch (error) {
            GadnetLogger.error('Error revoking credential:', error);
            this.showStatus(AdminI18n.t('admin.main.passkeyRemoveFailed', 'Failed to remove passkey: {error}', { error: window.extractError(error).message }), 'error');
        }
    }

}

if (!document.getElementById('admin-animations')) {
    const style = document.createElement('style');
    style.id = 'admin-animations';
    style.textContent = `
        @keyframes slideInUp {
            from { transform: translateY(100%); opacity: 0; }
            to { transform: translateY(0); opacity: 1; }
        }

        .btn:active {
            transform: scale(0.98);
        }
    `;
    document.head.appendChild(style);
}

window.GadnetAdmin = GadnetAdmin;
