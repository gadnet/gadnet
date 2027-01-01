'use strict';

function _credT(key, fallback, params) {
    if (typeof window.t === 'function') return window.t(key, fallback, params);
    return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
}

class CredentialsManager {

    static CACHE_KEY = 'credentials:list';
    static SWR_KEY = 'credentials:list:resp';
    static CACHE_OPTS = { storage: 'session' };

    static DEVICE_ICON_MAP = {
        'phone': 'smartphone',
        'yubikey': 'key',
        'security_key': 'shield',
        'tablet': 'tablet',
        'desktop': 'monitor'
    };

    #refreshPromise = null;

    constructor() {
        this.credentials = [];
        this.otherAccounts = [];
        this.container = null;
        this.refreshInterval = null;
        this._visibilityHandler = null;
        this._isRegistering = false;
        this._loading = false;
        this._abortController = null;
        this._consecutiveErrors = 0;

        this._refreshIntervalMs = typeof GADNET_CONFIG !== 'undefined'
            ? GADNET_CONFIG.TIMEOUTS.AUTO_REFRESH
            : 30000;
    }

    _parseErrorDetail(errorData, fallback = _credT('common.unknownError', 'Unknown error')) {
        const detail = errorData?.detail;
        if (!detail) return fallback;
        if (typeof detail === 'string') return detail;
        if (Array.isArray(detail)) {
            return detail.map(e => e.msg || e.message || JSON.stringify(e)).join('; ');
        }
        return fallback;
    }

    _getHeaders(includeContentType = true) {
        const match = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)
            || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
        let csrfToken = match ? decodeURIComponent(match[1]) : '';
        if (!csrfToken) {
            const csrfEl = document.getElementById('csrf-token');
            if (csrfEl && csrfEl.value && csrfEl.value !== 'CSRF_MISSING') {
                csrfToken = csrfEl.value;
            }
        }

        const headers = {};
        if (includeContentType) {
            headers['Content-Type'] = 'application/json';
        }
        if (csrfToken) {
            headers['X-CSRF-Token'] = csrfToken;
        }
        return headers;
    }

    async _attemptTokenRefresh() {
        const shared = window.GadnetAuth
            || (window.SharedAuthService
                && typeof window.SharedAuthService.getInstance === 'function'
                && window.SharedAuthService.getInstance());
        if (shared && typeof shared.refreshToken === 'function') {
            return shared.refreshToken();
        }

        if (this.#refreshPromise) {
            return this.#refreshPromise;
        }
        this.#refreshPromise = (async () => {
            try {
                const response = await fetch('/auth/refresh', {
                    method: 'POST',
                    credentials: 'include',
                    headers: this._getHeaders()
                });
                if (response.status === 429) return 'rate_limited';
                return response.ok;
            } catch {
                return false;
            } finally {
                this.#refreshPromise = null;
            }
        })();
        return this.#refreshPromise;
    }

    async _handle401(retryAction = '') {
        const result = await this._attemptTokenRefresh();
        if (result === true) return true;
        if (result === 'rate_limited') return 'rate_limited';

        SharedAuthService.redirectToLogin('session_expired');
        return false;
    }

    async _authenticatedFetch(url, options = {}, actionName = '') {
        const mergedOptions = {
            credentials: 'include',
            headers: this._getHeaders(options.body !== undefined),
            ...options,
        };

        const response = await fetch(url, mergedOptions);

        if (response.status === 429) {
            throw new Error(_credT('admin.credentials.error.tooManyRequests', 'Too many requests. Please wait and try again.'));
        }

        if (response.status === 401 && !options._retry) {
            const refreshed = await this._handle401(actionName);
            if (refreshed === true) {
                return fetch(url, { ...mergedOptions, _retry: true });
            }
            if (refreshed === 'rate_limited') {
                throw new Error(_credT('admin.credentials.error.refreshRateLimited', 'Rate limited during token refresh. Please wait.'));
            }
            throw new Error(_credT('admin.credentials.error.sessionExpired', 'Session expired'));
        }

        return response;
    }

    _isMockMode() {
        if (!(window.MockDataService && window.MockDataService.useMockData)) {
            return false;
        }
        if (window.location.hostname !== 'localhost'
            && window.location.hostname !== '127.0.0.1'
            && !window.location.hostname.endsWith('.local')) {
            console.warn('[CredentialsManager] Mock mode blocked in production environment');
            return false;
        }
        return true;
    }

    _getMockSessionCredentials() {
        try {
            const stored = sessionStorage.getItem('gadnet-mock-credentials');
            return stored ? JSON.parse(stored) : [];
        } catch {
            return [];
        }
    }

    _saveMockSessionCredential(credential) {
        try {
            const existing = this._getMockSessionCredentials();
            existing.push(credential);
            sessionStorage.setItem('gadnet-mock-credentials', JSON.stringify(existing));
        } catch (error) {
            console.warn('Failed to save mock credential to session:', error);
        }
    }

    _removeMockSessionCredential(credentialId) {
        try {
            const existing = this._getMockSessionCredentials();
            const filtered = existing.filter(c => c.credential_id !== credentialId);
            sessionStorage.setItem('gadnet-mock-credentials', JSON.stringify(filtered));
        } catch (error) {
            console.warn('Failed to remove mock credential from session:', error);
        }
    }

    _getAllMockCredentials() {
        const key = 'gadnet-mock-all-credentials';
        try {
            const stored = sessionStorage.getItem(key);
            return stored ? JSON.parse(stored) : null;
        } catch {
            return null;
        }
    }

    _saveAllMockCredentials(credentials) {
        sessionStorage.setItem('gadnet-mock-all-credentials', JSON.stringify(credentials));
    }

    _createPngIcon(iconName, size = 24) {
        const img = document.createElement('img');
        img.src = `/static/images/icons/${size}/${iconName}.png`;
        img.alt = '';
        img.className = 'icon-png';
        img.width = size;
        img.height = size;
        return img;
    }

    async initialize(containerId = 'credentials-manager-container') {
        this.container = document.getElementById(containerId);
        if (!this.container) {
            DebugLogger.error(`Container ${containerId} not found`);
            return;
        }

        this.renderUI();

        await this.loadCredentials();

        this._visibilityHandler = () => {
            if (document.hidden) {
                this._pauseAutoRefresh();
            } else {
                this._resumeAutoRefresh();
            }
        };
        document.addEventListener('visibilitychange', this._visibilityHandler);

        if (!document.hidden) {
            this.refreshInterval = setInterval(() => this.loadCredentials(), this._refreshIntervalMs);
        }
    }

    _pauseAutoRefresh() {
        if (this.refreshInterval) {
            clearInterval(this.refreshInterval);
            this.refreshInterval = null;
        }
        if (this._abortController) {
            this._abortController.abort();
            this._abortController = null;
        }
    }

    _resumeAutoRefresh() {
        if (!this.refreshInterval) {
            this.loadCredentials();
            const interval = this._getBackoffInterval();
            this.refreshInterval = setInterval(() => this.loadCredentials(), interval);
        }
    }

    _getBackoffInterval() {
        if (this._consecutiveErrors === 0) return this._refreshIntervalMs;
        const backoff = Math.min(
            this._refreshIntervalMs * Math.pow(2, this._consecutiveErrors),
            300000
        );
        return backoff;
    }

    _resetAutoRefreshInterval() {
        if (this.refreshInterval) {
            clearInterval(this.refreshInterval);
            const interval = this._getBackoffInterval();
            this.refreshInterval = setInterval(() => this.loadCredentials(), interval);
        }
    }

    destroy() {
        if (this.refreshInterval) {
            clearInterval(this.refreshInterval);
            this.refreshInterval = null;
        }

        if (this._abortController) {
            this._abortController.abort();
            this._abortController = null;
        }

        if (this._visibilityHandler) {
            document.removeEventListener('visibilitychange', this._visibilityHandler);
            this._visibilityHandler = null;
        }
    }

    renderUI() {
        const manager = DOMBuilder.createDiv({ className: 'credentials-manager' });

        if (!document.querySelector('.credentials-page h1')) {
            manager.appendChild(this.buildHeaderSection());
        }
        manager.appendChild(this.buildActionsBar());
        manager.appendChild(this.buildCredentialsListContainer());
        manager.appendChild(this.buildAddCredentialModal());
        manager.appendChild(this.buildEditCredentialModal());

        DOMBuilder.replaceContent(this.container, [manager]);

        this.attachEventListeners();
    }

    buildHeaderSection() {
        const header = DOMBuilder.createDiv({ className: 'page-header' });

        const h2 = document.createElement('h2');
        h2.textContent = _credT('admin.credentials.title', 'Device Management');

        const description = document.createElement('p');
        description.className = 'description';
        description.textContent = _credT('admin.credentials.description', 'Manage your WebAuthn devices for secure authentication.');

        header.appendChild(h2);
        header.appendChild(description);

        return header;
    }

    buildActionsBar() {
        const actions = DOMBuilder.createDiv({ className: 'credentials-actions' });

        const addBtn = DOMBuilder.createButton('', {
            id: 'add-credential-btn',
            className: 'btn btn-primary'
        });
        const addIcon = this._createPngIcon('plus', 18);
        addIcon.classList.add('icon');
        addBtn.appendChild(addIcon);
        addBtn.appendChild(document.createTextNode(' ' + _credT('admin.credentials.addDevice', 'Add New Device')));

        actions.appendChild(addBtn);

        if (window.GADNET && window.GADNET.credentialsDeviceEnrol) {
            const otherBtn = DOMBuilder.createButton('', {
                id: 'add-credential-other-device-btn',
                className: 'btn btn-secondary'
            });
            const otherIcon = this._createPngIcon('plus', 18);
            otherIcon.classList.add('icon');
            otherBtn.appendChild(otherIcon);
            otherBtn.appendChild(document.createTextNode(' ' + _credT('admin.credentials.addOtherDevice', 'Add on another of my devices')));
            actions.appendChild(otherBtn);
        }

        return actions;
    }

    buildCredentialsListContainer() {
        const listContainer = DOMBuilder.createDiv({
            id: 'credentials-list',
            className: 'credentials-list'
        });

        const loadingState = DOMBuilder.createDiv({ className: 'loading-state' });
        const spinner = DOMBuilder.createDiv({ className: 'spinner' });
        const loadingText = document.createElement('p');
        loadingText.textContent = _credT('admin.credentials.loading', 'Loading devices...');

        loadingState.appendChild(spinner);
        loadingState.appendChild(loadingText);
        listContainer.appendChild(loadingState);

        return listContainer;
    }

    buildAddCredentialModal() {
        const modal = DOMBuilder.createDiv({
            id: 'add-credential-modal',
            className: 'modal',
            style: { display: 'none' }
        });

        const modalContent = DOMBuilder.createDiv({ className: 'modal-content' });

        const modalHeader = DOMBuilder.createDiv({ className: 'modal-header' });
        const title = document.createElement('h3');
        title.textContent = _credT('admin.credentials.addTitle', 'Add New WebAuthn Device');
        const closeBtn = DOMBuilder.createButton('×', {
            className: 'modal-close',
            dataset: { modal: 'add-credential-modal' }
        });
        modalHeader.appendChild(title);
        modalHeader.appendChild(closeBtn);

        const modalBody = DOMBuilder.createDiv({ className: 'modal-body' });
        const form = document.createElement('form');
        form.id = 'add-credential-form';

        const nameGroup = this._buildAddCredentialNameGroup();

        const typeGroup = this._buildAddCredentialTypeGroup();

        const infoBox = this._buildAddCredentialInfoBox();

        const formActions = this._buildAddCredentialFormActions();

        form.appendChild(nameGroup);
        form.appendChild(typeGroup);
        form.appendChild(infoBox);
        form.appendChild(formActions);
        modalBody.appendChild(form);

        modalContent.appendChild(modalHeader);
        modalContent.appendChild(modalBody);
        modal.appendChild(modalContent);

        return modal;
    }

    _buildAddCredentialNameGroup() {
        const nameGroup = DOMBuilder.createDiv({ className: 'form-group' });
        const nameLabel = DOMBuilder.createLabel(_credT('admin.credentials.deviceName', 'Device Name'), 'device-name');
        const nameInput = DOMBuilder.createInput({
            id: 'device-name',
            name: 'device-name',
            type: 'text',
            placeholder: _credT('admin.credentials.namePlaceholder', 'e.g. YubiKey 5C NFC, iPhone 15 Pro'),
            required: true,
            maxLength: 64
        });
        const nameHelp = document.createElement('small');
        nameHelp.textContent = _credT('admin.credentials.nameHelpAdd', 'Provide a descriptive name for this device');
        nameGroup.appendChild(nameLabel);
        nameGroup.appendChild(nameInput);
        nameGroup.appendChild(nameHelp);

        return nameGroup;
    }

    _buildAddCredentialTypeGroup() {
        const typeGroup = DOMBuilder.createDiv({ className: 'form-group' });
        const typeLabel = DOMBuilder.createLabel(_credT('admin.credentials.deviceType', 'Device Type'), 'device-type');
        const typeSelect = DOMBuilder.createSelect([
            { value: '', label: _credT('admin.credentials.selectType', '-- Select type --') },
            { value: 'phone', label: _credT('admin.credentials.typeOption.phone', 'Phone (TouchID/FaceID/Android)') },
            { value: 'yubikey', label: 'YubiKey' },
            { value: 'security_key', label: _credT('admin.credentials.typeOption.securityKey', 'Security Key (FIDO2)') },
            { value: 'tablet', label: _credT('admin.credentials.type.tablet', 'Tablet') },
            { value: 'desktop', label: _credT('admin.credentials.typeOption.desktop', 'Desktop (Windows Hello/TouchID)') }
        ], { id: 'device-type', name: 'device-type', required: true });
        typeGroup.appendChild(typeLabel);
        typeGroup.appendChild(typeSelect);

        return typeGroup;
    }

    _buildAddCredentialInfoBox() {
        const infoBox = DOMBuilder.createDiv({ className: 'info-box info-box-info' });
        const infoTitle = document.createElement('strong');
        const infoIcon = this._createPngIcon('info', 16);
        infoIcon.style.display = 'inline';
        infoIcon.style.verticalAlign = 'middle';
        infoIcon.style.marginRight = '4px';
        infoTitle.appendChild(infoIcon);
        infoTitle.appendChild(document.createTextNode(' ' + _credT('admin.credentials.important', 'Important:')));
        const infoList = DOMBuilder.createList([
            _credT('admin.credentials.info.uniqueKey', 'Each device gets a unique key (no key cloning)'),
            _credT('admin.credentials.info.hardwareBound', 'Keys are hardware-bound (secure in device)'),
            _credT('admin.credentials.info.maxDevices', 'You can have max 10 devices simultaneously')
        ]);
        infoBox.appendChild(infoTitle);
        infoBox.appendChild(infoList);

        return infoBox;
    }

    _buildAddCredentialFormActions() {
        const formActions = DOMBuilder.createDiv({ className: 'form-actions' });
        const submitBtn = DOMBuilder.createButton('', {
            type: 'submit',
            className: 'btn btn-primary'
        });
        const submitIcon = this._createPngIcon('check', 18);
        submitIcon.classList.add('icon');
        submitBtn.appendChild(submitIcon);
        submitBtn.appendChild(document.createTextNode(' ' + _credT('admin.credentials.registerDevice', 'Register Device')));

        const cancelBtn = DOMBuilder.createButton(_credT('common.cancel', 'Cancel'), {
            type: 'button',
            className: 'btn btn-secondary',
            dataset: { modal: 'add-credential-modal' }
        });
        formActions.appendChild(submitBtn);
        formActions.appendChild(cancelBtn);

        return formActions;
    }

    buildEditCredentialModal() {
        const modal = DOMBuilder.createDiv({
            id: 'edit-credential-modal',
            className: 'modal',
            style: { display: 'none' }
        });

        const modalContent = DOMBuilder.createDiv({ className: 'modal-content' });

        const modalHeader = DOMBuilder.createDiv({ className: 'modal-header' });
        const title = document.createElement('h3');
        title.textContent = _credT('admin.credentials.editTitle', 'Edit Device');
        const closeBtn = DOMBuilder.createButton('×', {
            className: 'modal-close',
            dataset: { modal: 'edit-credential-modal' }
        });
        modalHeader.appendChild(title);
        modalHeader.appendChild(closeBtn);

        const modalBody = DOMBuilder.createDiv({ className: 'modal-body' });
        const form = document.createElement('form');
        form.id = 'edit-credential-form';

        const hiddenId = DOMBuilder.createInput({
            id: 'edit-credential-id',
            type: 'hidden',
            name: 'credential-id'
        });

        const nameGroup = DOMBuilder.createDiv({ className: 'form-group' });
        const nameLabel = DOMBuilder.createLabel(_credT('admin.credentials.deviceName', 'Device Name'), 'edit-device-name');
        const nameInput = DOMBuilder.createInput({
            id: 'edit-device-name',
            name: 'device-name',
            type: 'text',
            placeholder: _credT('admin.credentials.namePlaceholder', 'e.g. YubiKey 5C NFC, iPhone 15 Pro'),
            required: true,
            maxLength: 64
        });
        const nameHelp = document.createElement('small');
        nameHelp.textContent = _credT('admin.credentials.nameHelpEdit', 'Give your device a descriptive name to identify it easily');
        nameGroup.appendChild(nameLabel);
        nameGroup.appendChild(nameInput);
        nameGroup.appendChild(nameHelp);

        const formActions = DOMBuilder.createDiv({ className: 'form-actions' });
        const submitBtn = DOMBuilder.createButton('', {
            type: 'submit',
            className: 'btn btn-primary'
        });
        const submitIcon = this._createPngIcon('check', 18);
        submitIcon.classList.add('icon');
        submitBtn.appendChild(submitIcon);
        submitBtn.appendChild(document.createTextNode(' ' + _credT('common.save', 'Save')));

        const cancelBtn = DOMBuilder.createButton(_credT('common.cancel', 'Cancel'), {
            type: 'button',
            className: 'btn btn-secondary',
            dataset: { modal: 'edit-credential-modal' }
        });
        formActions.appendChild(submitBtn);
        formActions.appendChild(cancelBtn);

        form.appendChild(hiddenId);
        form.appendChild(nameGroup);
        form.appendChild(formActions);
        modalBody.appendChild(form);

        modalContent.appendChild(modalHeader);
        modalContent.appendChild(modalBody);
        modal.appendChild(modalContent);

        return modal;
    }

    attachEventListeners() {
        const addBtn = document.getElementById('add-credential-btn');
        if (addBtn) {
            addBtn.addEventListener('click', () => this.showAddCredentialModal());
        }

        const otherBtn = document.getElementById('add-credential-other-device-btn');
        if (otherBtn && window.GADNET && window.GADNET.credentialsDeviceEnrol) {
            const host = this.container.querySelector('.credentials-manager') || this.container;
            const open = window.GADNET.credentialsDeviceEnrol.attach(this, host);
            otherBtn.addEventListener('click', open);
        }

        const refreshBtn = document.getElementById('refresh-credentials-btn');
        if (refreshBtn) {
            refreshBtn.addEventListener('click', () => this.loadCredentials(true));
        }

        const addForm = document.getElementById('add-credential-form');
        if (addForm) {
            addForm.addEventListener('submit', (e) => this.handleAddCredential(e));
        }

        const editForm = document.getElementById('edit-credential-form');
        if (editForm) {
            editForm.addEventListener('submit', (e) => this.handleEditCredential(e));
        }

        document.querySelectorAll('[data-modal]').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const modalId = e.target.dataset.modal;
                if (modalId) {
                    this.hideModal(modalId);
                }
            });
        });
    }

    _applyCredentials(data, meta) {
        this.credentials = (data && data.credentials) || [];
        this.otherAccounts = (data && data.other_accounts) || [];
        this.renderCredentialsList();
        if (window.PageFreshness) window.PageFreshness.markFrom(meta);
    }

    async _buildMockCredentialsData() {
        let data;
        const cachedCreds = this._getAllMockCredentials();
        if (cachedCreds) {
            const sessionCredentials = this._getMockSessionCredentials();
            const cachedIds = new Set(cachedCreds.map(c => c.credential_id));

            const newSessionCreds = sessionCredentials.filter(c => !cachedIds.has(c.credential_id));
            const allCreds = [...cachedCreds, ...newSessionCreds];

            data = { success: true, credentials: allCreds, total_count: allCreds.length };
        } else {
            data = await window.MockDataService.fetch('credentials', '/admin/api/credentials');

            const sessionCredentials = this._getMockSessionCredentials();
            if (sessionCredentials.length > 0) {
                data.credentials = [...(data.credentials || []), ...sessionCredentials];
                data.total_count = data.credentials.length;
            }

            this._saveAllMockCredentials(data.credentials || []);
        }
        return data;
    }

    _invalidateCredentialsCache() {
        if (!window.InstantCache || !window.InstantCache.invalidate) return;
        window.InstantCache.invalidate(CredentialsManager.CACHE_KEY, CredentialsManager.CACHE_OPTS);
        window.InstantCache.invalidate(CredentialsManager.SWR_KEY, CredentialsManager.CACHE_OPTS);
    }

    async loadCredentials(force = false) {
        if (this._loading) return;
        this._loading = true;
        const refreshButton = document.getElementById('refresh-credentials-btn');
        if (refreshButton) {
            refreshButton.disabled = true;
            refreshButton.setAttribute('aria-busy', 'true');
        }

        if (!this._isMockMode() && window.InstantCache) {
            window.InstantCache.hydrate(
                CredentialsManager.CACHE_KEY,
                (cached, meta) => this._applyCredentials(cached, meta),
                CredentialsManager.CACHE_OPTS
            );
        }

        try {
            let data;

            if (this._isMockMode()) {
                data = await this._buildMockCredentialsData();
            } else {
                if (this._abortController) {
                    this._abortController.abort();
                }
                this._abortController = new AbortController();

                try {
                    data = await window.APIClient.get('/credentials', {
                        signal: this._abortController.signal,
                        headers: { 'Cache-Control': 'no-cache' },
                        silentError: true,
                        swrKey: CredentialsManager.SWR_KEY,
                        swrStorage: 'session',
                        swrForce: force
                    });
                } catch (error) {
                    if (error && error.status === 401) {
                        const retried = await this._handle401('loadCredentials');
                        if (retried) {
                            this._loading = false;
                            return this.loadCredentials(force);
                        }
                        return;
                    }
                    throw error;
                }
            }

            this._applyCredentials(data);

            if (!this._isMockMode() && window.InstantCache) {
                window.InstantCache.store(
                    CredentialsManager.CACHE_KEY,
                    { credentials: this.credentials, other_accounts: this.otherAccounts },
                    CredentialsManager.CACHE_OPTS
                );
            }

            if (this._consecutiveErrors > 0) {
                this._consecutiveErrors = 0;
                this._resetAutoRefreshInterval();
            }

        } catch (error) {
            if (error.name === 'AbortError') {
                return;
            }
            DebugLogger.error('Error loading credentials:', error);
            if (window.PageFreshness) window.PageFreshness.markFailed();
            this._consecutiveErrors++;
            if (this._consecutiveErrors > 1) {
                this._resetAutoRefreshInterval();
            }
            this.renderError(_credT('admin.credentials.error.loadList', 'Failed to load device list'));
        } finally {
            this._loading = false;
            if (refreshButton?.isConnected) {
                refreshButton.disabled = false;
                refreshButton.removeAttribute('aria-busy');
            }
        }
    }

    renderCredentialsList() {
        const listContainer = document.getElementById('credentials-list');
        if (!listContainer) return;

        if (this.credentials.length === 0) {
            const emptyState = DOMBuilder.createDiv({ className: 'empty-state' });
            const title = document.createElement('h3');
            title.textContent = _credT('admin.credentials.empty', 'No registered devices');
            const description = document.createElement('p');
            description.textContent = _credT('admin.credentials.emptyHint', 'Add your first WebAuthn device by clicking the button above.');

            emptyState.appendChild(title);
            emptyState.appendChild(description);

            DOMBuilder.replaceContent(listContainer, [emptyState, ...this._buildOtherAccountsSections()]);
            this._announceToScreenReader(_credT('admin.credentials.emptyAnnounce', 'No registered devices.'));
            return;
        }

        const credentialsGrid = DOMBuilder.createDiv({ className: 'credentials-grid' });

        this.credentials.forEach(cred => {
            const card = this.buildCredentialCard(cred);
            credentialsGrid.appendChild(card);
        });

        DOMBuilder.replaceContent(listContainer, [credentialsGrid, ...this._buildOtherAccountsSections()]);
        const count = this.credentials.length;
        this._announceToScreenReader(count === 1
            ? _credT('admin.credentials.listedOne', '1 credential listed.')
            : _credT('admin.credentials.listedMany', '{n} credentials listed.', { n: count }));
    }

    _buildOtherAccountsSections() {
        if (!this.otherAccounts.length) return [];

        const section = document.createElement('section');
        section.className = 'other-accounts';

        const heading = document.createElement('h3');
        heading.textContent = _credT('admin.credentials.otherAccounts.title', 'Passkeys of other accounts');
        const hint = document.createElement('p');
        hint.className = 'description';
        hint.appendChild(document.createTextNode(
            _credT('admin.credentials.otherAccounts.hint', 'Shown for reference. To reset a passkey or issue a new setup link, open') + ' '
        ));
        const usersLink = document.createElement('a');
        usersLink.href = '/admin/users';
        usersLink.textContent = _credT('admin.credentials.otherAccounts.usersLink', 'Users');
        hint.appendChild(usersLink);
        hint.appendChild(document.createTextNode('.'));
        section.appendChild(heading);
        section.appendChild(hint);

        this.otherAccounts.forEach(account => {
            const owner = document.createElement('h4');
            owner.className = 'other-account-owner';
            owner.textContent = account.display_name
                ? `${account.display_name} (${account.username})`
                : account.username;
            if (account.is_admin) {
                const badge = document.createElement('span');
                badge.className = 'device-type-badge';
                badge.textContent = _credT('admin.credentials.otherAccounts.admin', 'Administrator');
                owner.appendChild(document.createTextNode(' '));
                owner.appendChild(badge);
            }
            section.appendChild(owner);

            const grid = DOMBuilder.createDiv({ className: 'credentials-grid' });
            (account.credentials || []).forEach(cred => {
                const card = DOMBuilder.createDiv({ className: 'credential-card' });
                card.appendChild(this._buildCredentialCardHeader({ ...cred, is_primary: false }));
                card.appendChild(this._buildCredentialCardDetails(
                    cred, this.formatDate(cred.last_used), this.formatDate(cred.created_at)
                ));
                grid.appendChild(card);
            });
            section.appendChild(grid);
        });

        return [section];
    }

    _announceToScreenReader(message) {
        const liveRegion = document.getElementById('credentials-live-region');
        if (liveRegion) {
            liveRegion.textContent = message;
        }
    }

    buildCredentialCard(cred) {
        const lastUsed = this.formatDate(cred.last_used);
        const createdAt = this.formatDate(cred.created_at);

        const card = DOMBuilder.createDiv({
            className: `credential-card ${cred.is_primary ? 'primary' : ''}`
        });

        card.appendChild(this._buildCredentialCardHeader(cred));
        card.appendChild(this._buildCredentialCardDetails(cred, lastUsed, createdAt));
        card.appendChild(this._buildCredentialCardActions(cred));

        return card;
    }

    _buildCredentialCardHeader(cred) {
        const header = DOMBuilder.createDiv({ className: 'credential-header' });
        const iconDiv = DOMBuilder.createDiv({ className: 'credential-icon' });
        iconDiv.appendChild(this.getDeviceIconElement(cred.device_type));
        const titleDiv = DOMBuilder.createDiv({ className: 'credential-title' });
        const title = document.createElement('h4');
        title.textContent = cred.device_name || cred.name || _credT('admin.credentials.unknownDeviceName', 'Unknown Device');

        if (cred.device_name === 'Biometric Authenticator') {
            const editHint = document.createElement('small');
            editHint.className = 'edit-hint';
            editHint.textContent = _credT('admin.credentials.renameHint', '(click Edit to rename)');
            title.appendChild(document.createTextNode(' '));
            title.appendChild(editHint);
        }

        titleDiv.appendChild(title);
        const formattedType = this.formatDeviceType(cred.device_type);
        if (cred.device_type && formattedType) {
            const badge = document.createElement('span');
            badge.className = 'device-type-badge';
            badge.textContent = formattedType;
            titleDiv.appendChild(badge);
        }
        header.appendChild(iconDiv);
        header.appendChild(titleDiv);

        if (cred.is_primary) {
            const primaryBadge = document.createElement('span');
            primaryBadge.className = 'primary-badge';
            primaryBadge.textContent = _credT('admin.credentials.primaryBadge', 'PRIMARY');
            header.appendChild(primaryBadge);
        }

        return header;
    }

    _buildCredentialCardDetails(cred, lastUsed, createdAt) {
        const details = DOMBuilder.createDiv({ className: 'credential-details' });

        const lastUsedRow = this.createDetailRow(_credT('admin.credentials.lastUsed', 'Last used:'), lastUsed);
        details.appendChild(lastUsedRow);

        const createdRow = this.createDetailRow(_credT('admin.credentials.created', 'Created:'), createdAt);
        details.appendChild(createdRow);

        if (cred.network_device) {
            details.appendChild(this.createDetailRow(_credT('admin.credentials.networkDevice', 'Device:'), cred.network_device));
        }

        if (cred.transports) {
            const transportsRow = this.createDetailRow(_credT('admin.credentials.transports', 'Transports:'), this.formatTransports(cred.transports));
            details.appendChild(transportsRow);
        }

        const backupRow = this.createDetailRow(_credT('admin.credentials.backup', 'Backup:'), cred.backup_eligible ? _credT('common.yes', 'Yes') : _credT('common.no', 'No'));
        details.appendChild(backupRow);

        return details;
    }

    _buildCredentialCardActions(cred) {
        const actions = DOMBuilder.createDiv({ className: 'credential-actions' });

        const editBtn = DOMBuilder.createButton('', {
            className: 'btn btn-secondary btn-sm',
            onClick: () => this.showEditCredentialModal(cred)
        });
        const editIcon = this._createPngIcon('edit', 16);
        editIcon.classList.add('icon');
        editBtn.appendChild(editIcon);
        editBtn.appendChild(document.createTextNode(' ' + _credT('common.edit', 'Edit')));
        actions.appendChild(editBtn);

        if (!cred.is_primary) {
            const setPrimaryBtn = DOMBuilder.createButton('', {
                className: 'btn btn-secondary btn-sm',
                onClick: () => this.setPrimaryCredential(cred.credential_id)
            });
            const shieldIcon = this._createPngIcon('shield', 16);
            shieldIcon.classList.add('icon');
            setPrimaryBtn.appendChild(shieldIcon);
            setPrimaryBtn.appendChild(document.createTextNode(' ' + _credT('admin.credentials.setPrimary', 'Set Primary')));
            actions.appendChild(setPrimaryBtn);

            const removeBtn = DOMBuilder.createButton('', {
                className: 'btn btn-danger btn-sm',
                onClick: () => this.removeCredential(cred.credential_id)
            });
            const trashIcon = this._createPngIcon('trash', 16);
            trashIcon.classList.add('icon');
            removeBtn.appendChild(trashIcon);
            removeBtn.appendChild(document.createTextNode(' ' + _credT('action.remove', 'Remove')));
            actions.appendChild(removeBtn);
        } else {
            const mutedText = document.createElement('span');
            mutedText.className = 'text-muted';
            mutedText.textContent = _credT('admin.credentials.cannotDeletePrimary', 'Cannot delete primary device');
            actions.appendChild(mutedText);
        }

        return actions;
    }

    createDetailRow(label, value, extraClass = '') {
        const row = DOMBuilder.createDiv({ className: `detail-row ${extraClass}` });
        const labelSpan = document.createElement('span');
        labelSpan.className = 'label';
        labelSpan.textContent = label;
        const valueSpan = document.createElement('span');
        valueSpan.className = 'value';
        valueSpan.textContent = value;

        row.appendChild(labelSpan);
        row.appendChild(valueSpan);

        return row;
    }

    showAddCredentialModal() {
        const modal = document.getElementById('add-credential-modal');
        if (modal) {
            modal.style.display = 'flex';

            const form = document.getElementById('add-credential-form');
            if (form) form.reset();
        }
    }

    showEditCredentialModal(cred) {
        const modal = document.getElementById('edit-credential-modal');
        if (!modal) return;

        const idInput = document.getElementById('edit-credential-id');
        const nameInput = document.getElementById('edit-device-name');

        if (idInput) idInput.value = cred.credential_id;
        if (nameInput) nameInput.value = cred.device_name || cred.name || '';

        modal.style.display = 'flex';
        if (nameInput) nameInput.focus();
    }

    async handleEditCredential(event) {
        event.preventDefault();

        const credentialId = document.getElementById('edit-credential-id')?.value;
        const deviceName = document.getElementById('edit-device-name')?.value?.trim();

        if (!credentialId || !deviceName) {
            if (window.Toast) window.Toast.warning(_credT('admin.credentials.error.nameRequired', 'Please provide a device name'));
            return;
        }

        if (this._isMockMode()) {
            const allCreds = [...this.credentials];
            const target = allCreds.find(c => c.credential_id === credentialId);
            if (target) {
                target.device_name = deviceName;
                target.name = deviceName;
                this._saveAllMockCredentials(allCreds);
            }
            this.hideModal('edit-credential-modal');
            if (window.Toast) window.Toast.success('Device renamed (Mock Mode)');
            await this.loadCredentials();
            return;
        }

        try {
            await window.APIClient.post(
                '/credentials/update',
                {
                    credential_id: credentialId,
                    device_name: deviceName
                },
                { silentError: true }
            );

            this.hideModal('edit-credential-modal');
            if (window.Toast) window.Toast.success(_credT('admin.credentials.renamed', 'Device renamed successfully'));
            this._invalidateCredentialsCache();
            await this.loadCredentials(true);

        } catch (error) {
            if (error && error.status === 401) {
                if (await this._handle401('handleEditCredential')) {
                    return this.handleEditCredential(event);
                }
                return;
            }
            console.error('Error updating credential:', error);
            const detail =
                (error && error.body && this._parseErrorDetail(error.body, _credT('admin.credentials.error.update', 'Failed to update credential'))) ||
                (error && error.message) ||
                _credT('admin.credentials.error.update', 'Failed to update credential');
            if (window.Toast) window.Toast.error(_credT('common.errorPrefix', 'Error: {message}', { message: detail }));
        }
    }

    hideModal(modalId) {
        const modal = document.getElementById(modalId);
        if (modal) {
            modal.style.display = 'none';
        }
    }

    async _beginRegistration(deviceName) {
        const begin = () => window.GadnetStepUp.send(
            'POST',
            '/admin/api/webauthn/register/begin',
            { credential_name: deviceName },
            {
                prompt: _credT('admin.credentials.stepUpPrompt',
                    'A new passkey is a new way into your account. Confirm with a passkey you already have to continue.')
            }
        );
        try {
            return await begin();
        } catch (error) {
            if (error.status !== 401 || error.stepUp) throw error;
            const refreshed = await this._handle401('handleAddCredential:begin');
            if (refreshed === true) return begin();
            throw new Error(refreshed === 'rate_limited'
                ? _credT('admin.credentials.error.refreshRateLimited', 'Rate limited during token refresh. Please wait.')
                : _credT('admin.credentials.error.sessionExpired', 'Session expired'));
        }
    }

    async _ensureUserGesture(deviceName) {
        if (!navigator.userActivation || navigator.userActivation.isActive) return true;
        return window.GadnetStepUp.confirmDialog(
            _credT('admin.credentials.createPrompt', 'Confirmed. Now create the passkey for "{name}".', { name: deviceName }),
            _credT('admin.credentials.createButton', 'Create passkey'),
            _credT('admin.credentials.addDevice', 'Add New Device')
        );
    }

    async handleAddCredential(event) {
        event.preventDefault();

        if (this._isRegistering) {
            if (window.Toast) {
                window.Toast.warning(_credT('admin.credentials.registrationInProgress', 'Registration already in progress...'));
            }
            return;
        }

        const deviceName = document.getElementById('device-name').value.trim();
        const deviceType = document.getElementById('device-type').value;

        if (!deviceName || !deviceType) {
            if (window.Toast) {
                window.Toast.warning(_credT('admin.credentials.error.fillAll', 'Please fill in all fields'));
            }
            return;
        }

        this._isRegistering = true;

        try {
            if (this._isMockMode()) {
                this.hideModal('add-credential-modal');

                const completed = await this._showWebAuthnSimulation(deviceType);
                if (!completed) {
                    return;
                }

                const mockCredential = {
                    credential_id: `mock-${Date.now()}-${Math.random().toString(36).slice(2, 11)}`,
                    device_name: deviceName,
                    device_type: deviceType,
                    created_at: new Date().toISOString(),
                    last_used: new Date().toISOString(),
                    is_primary: false,
                    is_active: true,
                    transports: ['internal'],
                    backup_eligible: true,
                    backup_state: false
                };
                this._saveMockSessionCredential(mockCredential);

                if (window.Toast) {
                    window.Toast.success(`Device "${deviceName}" has been added successfully!`);
                }
                await this.loadCredentials();
                return;
            }

            const data = await this._beginRegistration(deviceName);

            const rpId = data.options?.rp?.id || '';
            const preflightError = await WebAuthnUtils.relatedOriginsPreflight(data.options);
            if (preflightError) {
                WebAuthnUtils.reportCeremonyFailure('/admin/api/webauthn/client-error', preflightError, { rpId, phase: 'preflight' });
                throw preflightError;
            }
            const publicKeyCredentialCreationOptions = WebAuthnUtils.prepareRegistrationOptions(data.options);

            if (!(await this._ensureUserGesture(deviceName))) return;

            const startedAt = performance.now();
            let credential;
            try {
                credential = await navigator.credentials.create({
                    publicKey: publicKeyCredentialCreationOptions
                });
            } catch (ceremonyError) {
                WebAuthnUtils.reportCeremonyFailure('/admin/api/webauthn/client-error', ceremonyError, { rpId, startedAt });
                throw ceremonyError;
            }

            if (!credential) {
                throw new Error(_credT('admin.credentials.error.creationFailed', 'Credential creation failed'));
            }

            const credentialResponse = WebAuthnUtils.processRegistrationResponse(credential, deviceName);

            const completeResponse = await this._authenticatedFetch(
                '/admin/api/webauthn/register/complete',
                {
                    method: 'POST',
                    body: JSON.stringify({
                        id: credentialResponse.id,
                        rawId: credentialResponse.rawId,
                        response: credentialResponse.response,
                        type: credentialResponse.type || 'public-key',
                        credential_name: deviceName,
                        device_name: deviceName,
                        device_type: deviceType,
                    })
                },
                'handleAddCredential:complete'
            );

            if (!completeResponse.ok) {
                const errorData = await completeResponse.json();
                throw new Error(this._parseErrorDetail(errorData, _credT('admin.credentials.error.register', 'Failed to register credential')));
            }

            if (window.Toast) {
                window.Toast.success(`Device "${deviceName}" has been added successfully!`);
            }
            this.hideModal('add-credential-modal');
            this._invalidateCredentialsCache();
            await this.loadCredentials(true);

            this._showReauthenticatePrompt();

        } catch (error) {
            console.error('Error adding credential:', error);
            if (window.Toast) {
                window.Toast.error(_credT('common.errorPrefix', 'Error: {message}', { message: window.extractError(error).message }));
            }
        } finally {
            this._isRegistering = false;
        }
    }

    async _showReauthenticatePrompt() {
        const confirmed = await DOMBuilder.confirm(
            _credT('admin.credentials.reauth.title', 'Re-authenticate?'),
            _credT('admin.credentials.reauth.body', 'New device registered. Would you like to log in again using your new key? Your current session will be refreshed.'),
            { confirmText: _credT('admin.credentials.reauth.confirm', 'Re-authenticate'), type: 'primary' }
        );
        if (confirmed) {
            window.location.href = '/auth/login?reauthenticate=1';
        }
    }

    async _showWebAuthnSimulation(deviceType) {
        return new Promise((resolve) => {
            const modal = this._buildWebAuthnSimulationModal(deviceType);
            document.body.appendChild(modal);

            modal.offsetHeight;
            modal.style.display = 'flex';

            const cancelBtn = modal.querySelector('#cancel-webauthn-simulation');
            let cancelled = false;

            cancelBtn.addEventListener('click', () => {
                cancelled = true;
                modal.remove();
                resolve(false);
            });

            this._runSimulationSequence(modal, deviceType, () => cancelled).then((completed) => {
                if (!cancelled) {
                    modal.remove();
                    resolve(completed);
                }
            });
        });
    }

    _buildWebAuthnSimulationModal(deviceType) {
        const modal = DOMBuilder.createDiv({
            id: 'webauthn-simulation-modal',
            className: 'modal credentials-dialog webauthn-simulation-modal',
            style: { display: 'none' }
        });

        const modalContent = DOMBuilder.createDiv({ className: 'modal-content webauthn-simulation' });

        const header = DOMBuilder.createDiv({ className: 'simulation-header' });
        const title = document.createElement('h3');
        const lockIcon = this._createPngIcon('shield', 24);
        lockIcon.style.marginRight = '8px';
        lockIcon.style.verticalAlign = 'middle';
        title.appendChild(lockIcon);
        title.appendChild(document.createTextNode('WebAuthn Verification'));
        header.appendChild(title);

        const body = DOMBuilder.createDiv({ className: 'simulation-body' });

        const deviceAnim = DOMBuilder.createDiv({
            className: 'device-animation',
            dataset: { deviceType: deviceType }
        });

        const deviceIcon = this._getSimulationIcon(deviceType);
        deviceAnim.appendChild(deviceIcon);

        const pulseRing = DOMBuilder.createDiv({ className: 'pulse-ring' });
        deviceAnim.appendChild(pulseRing);

        const statusSection = DOMBuilder.createDiv({ className: 'simulation-status' });
        const statusText = document.createElement('span');
        statusText.className = 'status-text';
        statusText.textContent = _credT('credentials.register.initializing', 'Initializing...');

        const progressContainer = DOMBuilder.createDiv({ className: 'progress-container' });
        const progressBar = DOMBuilder.createDiv({ className: 'progress-bar' });
        progressBar.style.width = '0%';
        progressContainer.appendChild(progressBar);

        statusSection.appendChild(statusText);
        statusSection.appendChild(progressContainer);

        body.appendChild(deviceAnim);
        body.appendChild(statusSection);

        const footer = DOMBuilder.createDiv({ className: 'simulation-footer' });
        const cancelBtn = DOMBuilder.createButton(_credT('common.cancel', 'Cancel'), {
            id: 'cancel-webauthn-simulation',
            className: 'btn btn-secondary'
        });
        footer.appendChild(cancelBtn);

        modalContent.appendChild(header);
        modalContent.appendChild(body);
        modalContent.appendChild(footer);
        modal.appendChild(modalContent);

        return modal;
    }

    _getSimulationIcon(deviceType) {
        const iconName = CredentialsManager.DEVICE_ICON_MAP[deviceType] || 'key';
        const icon = this._createPngIcon(iconName, 32);
        icon.className = 'simulation-device-icon';
        return icon;
    }

    async _runSimulationSequence(modal, deviceType, isCancelled) {
        const statusText = modal.querySelector('.status-text');
        const progressBar = modal.querySelector('.progress-bar');
        const deviceAnim = modal.querySelector('.device-animation');

        const delay = async (ms) => {
            await new Promise(resolve => setTimeout(resolve, ms));
            return !isCancelled();
        };

        statusText.textContent = _credT('credentials.register.connecting', 'Connecting to authenticator...');
        progressBar.style.width = '15%';
        if (!await delay(1000)) return false;

        statusText.textContent = this._getVerificationMessage(deviceType);
        deviceAnim.classList.add('active');
        progressBar.style.width = '35%';
        if (!await delay(800)) return false;

        progressBar.style.width = '55%';
        if (!await delay(1200)) return false;

        statusText.textContent = _credT('credentials.register.verifying', 'Verifying attestation...');
        deviceAnim.classList.remove('active');
        deviceAnim.classList.add('processing');
        progressBar.style.width = '75%';
        if (!await delay(1000)) return false;

        deviceAnim.classList.remove('processing');
        deviceAnim.classList.add('success');
        statusText.textContent = _credT('credentials.register.done', 'Credential registered!');
        progressBar.style.width = '100%';

        const checkmark = DOMBuilder.createDiv({ className: 'success-checkmark' });
        checkmark.appendChild(this._createPngIcon('check', 32));
        deviceAnim.appendChild(checkmark);

        if (!await delay(600)) return false;

        return true;
    }

    _getVerificationMessage(deviceType) {
        const messages = {
            'phone': 'Touch sensor or look at camera...',
            'yubikey': 'Touch your YubiKey...',
            'security_key': 'Activate your security key...',
            'tablet': 'Touch sensor or look at camera...',
            'desktop': 'Complete Windows Hello verification...'
        };
        return messages[deviceType] || 'Verify your identity...';
    }

    async removeCredential(credentialId) {
        const cred = (this.credentials || []).find(
            (c) => c.credential_id === credentialId
        );
        const credName =
            (cred && (cred.device_name || cred.name || cred.device_type || cred.mac))
            || credentialId
            || _credT('admin.credentials.unknownDevice', 'this device');
        const bodyTemplate = _credT(
            'admin.credentials.removeConfirmBody',
            'Are you sure you want to remove "{name}"? This action cannot be undone.'
        );
        const confirmed = await DOMBuilder.confirm(
            _credT('admin.credentials.removeConfirmTitle', 'Remove Device'),
            bodyTemplate.replace('{name}', credName),
            { confirmText: _credT('action.remove', 'Remove'), type: 'danger', dangerous: true }
        );
        if (!confirmed) {
            return;
        }

        if (this._isMockMode()) {
            const allCreds = this.credentials.filter(c => c.credential_id !== credentialId);
            this._saveAllMockCredentials(allCreds);

            if (credentialId.startsWith('mock-')) {
                this._removeMockSessionCredential(credentialId);
            }

            if (window.Toast) {
                window.Toast.success('Device removed (Mock Mode)');
            }
            this._announceToScreenReader(_credT('admin.credentials.removedAnnounce', 'Credential removed.'));
            await this.loadCredentials();
            return;
        }

        try {
            const response = await this._authenticatedFetch(
                '/admin/api/credentials/remove',
                {
                    method: 'POST',
                    body: JSON.stringify({ credential_id: credentialId })
                },
                'removeCredential'
            );

            if (!response.ok) {
                const errorData = await response.json();
                throw new Error(this._parseErrorDetail(errorData, _credT('admin.credentials.error.remove', 'Failed to remove credential')));
            }

            if (window.Toast) {
                window.Toast.success(_credT('admin.credentials.removed', 'Device has been removed successfully'));
            }
            this._announceToScreenReader(_credT('admin.credentials.removedAnnounce', 'Credential removed.'));
            this._invalidateCredentialsCache();
            await this.loadCredentials(true);

        } catch (error) {
            console.error('Error removing credential:', error);
            if (window.Toast) {
                window.Toast.error(_credT('common.errorPrefix', 'Error: {message}', { message: window.extractError(error).message }));
            }
        }
    }

    async setPrimaryCredential(credentialId) {
        if (!credentialId) {
            if (window.Toast) window.Toast.error(_credT('admin.credentials.error.invalidId', 'Invalid credential ID'));
            return;
        }

        const confirmed = await DOMBuilder.confirm(
            _credT('admin.credentials.confirmPrimary.title', 'Set as Primary'),
            _credT('admin.credentials.confirmPrimary.body', 'Set this device as your primary authentication device?'),
            { confirmText: _credT('admin.credentials.setPrimary', 'Set Primary'), type: 'primary' }
        );
        if (!confirmed) {
            return;
        }

        if (this._isMockMode()) {
            try {
                const allCreds = [...this.credentials];
                allCreds.forEach(c => c.is_primary = (c.credential_id === credentialId));
                this._saveAllMockCredentials(allCreds);
                if (window.Toast) {
                    window.Toast.success('Primary device updated (Mock Mode)');
                }
                await this.loadCredentials();
            } catch (error) {
                console.warn('Failed to update mock primary credential:', error);
                if (window.Toast) {
                    window.Toast.error(_credT('admin.credentials.error.primary', 'Failed to update primary device'));
                }
            }
            return;
        }

        try {
            const response = await this._authenticatedFetch(
                '/admin/api/credentials/set-primary',
                {
                    method: 'POST',
                    body: JSON.stringify({ credential_id: credentialId })
                },
                'setPrimaryCredential'
            );

            if (!response.ok) {
                const errorData = await response.json();
                throw new Error(this._parseErrorDetail(errorData, _credT('admin.credentials.error.setPrimary', 'Failed to set primary credential')));
            }

            const data = await response.json();

            if (data.success) {
                if (window.Toast) {
                    window.Toast.success(_credT('admin.credentials.primaryUpdated', 'Primary device updated'));
                }
                this._announceToScreenReader(_credT('admin.credentials.primaryAnnounce', 'Primary credential updated.'));
                this._invalidateCredentialsCache();
                await this.loadCredentials(true);
            } else {
                if (window.Toast) {
                    window.Toast.error(data.detail || _credT('admin.credentials.error.primary', 'Failed to update primary device'));
                }
            }

        } catch (error) {
            console.error('Set primary error:', error);
            if (window.Toast) {
                window.Toast.error(window.extractError(error).message || _credT('admin.credentials.error.primary', 'Failed to update primary device'));
            }
        }
    }

    renderError(message) {
        const listContainer = document.getElementById('credentials-list');
        if (!listContainer) return;

        const errorState = DOMBuilder.createDiv({ className: 'error-state' });
        const icon = DOMBuilder.createDiv({ className: 'error-icon' });
        icon.appendChild(this._createPngIcon('alert-circle', 24));
        const title = document.createElement('h3');
        title.textContent = _credT('admin.credentials.errorTitle', 'Error');
        const description = document.createElement('p');
        description.textContent = message;
        const retryBtn = DOMBuilder.createButton(_credT('admin.credentials.tryAgain', 'Try again'), {
            className: 'btn btn-primary',
            onClick: () => this.loadCredentials(true)
        });

        errorState.appendChild(icon);
        errorState.appendChild(title);
        errorState.appendChild(description);
        errorState.appendChild(retryBtn);

        DOMBuilder.replaceContent(listContainer, [errorState]);
    }

    getDeviceIconElement(deviceType) {
        const iconName = CredentialsManager.DEVICE_ICON_MAP[deviceType] || 'key';
        return this._createPngIcon(iconName, 24);
    }

    formatDeviceType(deviceType) {
        const types = {
            'phone': _credT('admin.credentials.type.phone', 'Phone'),
            'yubikey': 'YubiKey',
            'security_key': _credT('admin.credentials.type.securityKey', 'Security Key'),
            'tablet': _credT('admin.credentials.type.tablet', 'Tablet'),
            'desktop': _credT('admin.credentials.type.desktop', 'Desktop')
        };
        return types[deviceType] || deviceType;
    }

    formatTransports(transports) {
        if (!transports || transports.length === 0) return _credT('common.notAvailable', 'N/A');

        const labels = {
            'usb': 'USB',
            'nfc': 'NFC',
            'ble': 'BLE',
            'internal': _credT('admin.credentials.transport.internal', 'Internal')
        };

        return transports.map(t => labels[t] || t).join(', ');
    }

    formatDate(isoDate) {
        if (!isoDate) return _credT('common.notAvailable', 'N/A');

        const date = new Date(isoDate);
        const now = new Date();
        const diff = now - date;

        if (diff < 60000) {
            return _credT('common.time.justNowCap', 'Just now');
        }

        if (diff < 3600000) {
            const minutes = Math.floor(diff / 60000);
            return _credT('admin.credentials.time.minutesAgo', '{n} min ago', { n: minutes });
        }

        if (diff < 86400000) {
            const hours = Math.floor(diff / 3600000);
            return _credT('common.time.hoursAgo', '{n}h ago', { n: hours });
        }

        if (diff < 604800000) {
            const days = Math.floor(diff / 86400000);
            return _credT('admin.credentials.time.daysAgo', '{n} days ago', { n: days });
        }

        return date.toLocaleDateString(document.documentElement.lang || navigator.language, {
            year: 'numeric',
            month: 'short',
            day: 'numeric'
        });
    }

}

(function() {
    function _destroyExisting() {
        const prior = window.GADNET && window.GADNET.credentialsManager;
        if (prior && typeof prior.destroy === 'function') {
            prior.destroy();
        }
        if (window.GADNET) {
            window.GADNET.credentialsManager = null;
        }
    }

    function _init() {
        if (typeof DOMBuilder === 'undefined' || typeof DebugLogger === 'undefined') {
            console.error('[CredentialsManager] Required dependencies not loaded (DOMBuilder, DebugLogger)');
            return;
        }
        if (document.getElementById('credentials-manager-container')) {
            _destroyExisting();
            const manager = new CredentialsManager();
            manager.initialize();
            window.GADNET = window.GADNET || {};
            window.GADNET.credentialsManager = manager;
        }
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('credentials', _init, _destroyExisting);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', _init);
    } else {
        _init();
    }
})();
