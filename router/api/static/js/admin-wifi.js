'use strict';

(function(global) {

    const WIFI_CACHE_KEY = 'wifi:config';
    const WIFI_SWR_KEY = 'wifi:status:resp';

    function _mockOn() {
        return !!(global.MockDataService && global.MockDataService.useMockData);
    }

    function _(key, fallback, params) {
        if (typeof global.t === 'function') {
            const translated = global.t(key, fallback, params);
            if (translated && translated !== key) return translated;
        }
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    function _deviceCount(count) {
        return count === 1
            ? _('admin.wifi.deviceCountOne', '{count} device', { count })
            : _('admin.wifi.deviceCountMany', '{count} devices', { count });
    }

    const MODAL_OPENING_FLAG = '__gadnetWiFiModalOpening';

    function _modalOpenInProgress() {
        return !!global[MODAL_OPENING_FLAG] || !!document.querySelector('.wifi-modal');
    }

    const WIFI_STATUS_RETRY_DELAYS = [800, 1500, 3000, 6000, 10000];

    function _isTransientWifiError(error) {
        const msg = (error && error.message) || '';
        const lower = msg.toLowerCase();
        if (/timeout|networkerror|failed to fetch/.test(lower)) return true;
        const match = msg.match(/^HTTP\s+(\d{3}):/);
        if (match) {
            return parseInt(match[1], 10) === 503;
        }
        return false;
    }

    function _sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    async function _fetchWifiStatusWithRetry(adminInstance, signal) {
        let lastError;
        for (let attempt = 0; attempt <= WIFI_STATUS_RETRY_DELAYS.length; attempt++) {
            try {
                if (global.MockDataService && global.MockDataService.useMockData) {
                    const mockResp = await global.MockDataService.fetch('wifi-config', '/wifi/status');
                    return (mockResp && mockResp.status && typeof mockResp.status === 'object') ? mockResp.status : mockResp;
                }
                const resp = await adminInstance.apiCall('/wifi/status', { signal });
                return (resp && resp.status && typeof resp.status === 'object') ? resp.status : resp;
            } catch (error) {
                lastError = error;
                if (error && error.name === 'AbortError') throw error;
                if (!_isTransientWifiError(error)) throw error;
                if (attempt === WIFI_STATUS_RETRY_DELAYS.length) throw error;
                await _sleep(WIFI_STATUS_RETRY_DELAYS[attempt]);
            }
        }
        throw lastError;
    }

    class AdminWiFi {
        constructor(adminInstance) {
            this.admin = adminInstance;
            this.wifiConfig = null;

            this._ssidPattern = /^[\x20-\x7E]{1,32}$/;
            this._passwordMinLength = 8;
            this._passwordMaxLength = 63;
        }

        _calculatePasswordStrength(password) {
            let score = 0;

            if (password.length >= 8) score++;
            if (password.length >= 12) score++;
            if (password.length >= 16) score++;
            if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score++;
            if (/[0-9]/.test(password)) score++;
            if (/[^A-Za-z0-9]/.test(password)) score++;

            score = Math.min(score, 5);

            const labels = [
                _('admin.wifi.strength.veryWeak', 'Very Weak'),
                _('admin.wifi.strength.weak', 'Weak'),
                _('admin.wifi.strength.fair', 'Fair'),
                _('admin.wifi.strength.good', 'Good'),
                _('admin.wifi.strength.strong', 'Strong'),
                _('admin.wifi.strength.excellent', 'Excellent'),
            ];
            return { score, label: labels[score] };
        }

        _showFieldError(input, message) {
            this._clearFieldError(input);

            input.classList.add('wifi-input--error');

            const errorDiv = document.createElement('div');
            errorDiv.className = 'field-error wifi-field-error';
            errorDiv.textContent = message;
            errorDiv.dataset.fieldError = input.id;

            input.parentNode.appendChild(errorDiv);
        }

        _clearFieldError(input) {
            input.style.borderColor = 'rgba(255, 255, 255, 0.2)';

            const existingError = input.parentNode.querySelector(`[data-field-error="${input.id}"]`);
            if (existingError) {
                existingError.remove();
            }
        }

        _updatePasswordStrength(passwordInput, strengthIndicator) {
            const password = passwordInput.value;

            if (password.length === 0) {
                strengthIndicator.style.display = 'none';
                return;
            }

            const strength = this._calculatePasswordStrength(password);
            strengthIndicator.style.display = 'flex';

            const bars = strengthIndicator.querySelectorAll('.wifi-strength-bar');
            bars.forEach((bar, index) => {
                bar.classList.remove(
                    'wifi-strength-bar--active',
                    'wifi-strength-bar--level-0',
                    'wifi-strength-bar--level-1',
                    'wifi-strength-bar--level-2',
                    'wifi-strength-bar--level-3',
                    'wifi-strength-bar--level-4',
                    'wifi-strength-bar--level-5',
                );
                if (index < strength.score) {
                    bar.classList.add('wifi-strength-bar--active', `wifi-strength-bar--level-${strength.score}`);
                }
            });

            const label = strengthIndicator.querySelector('.wifi-strength-label');
            if (label) {
                label.textContent = strength.label;
                label.classList.remove(
                    'wifi-strength-label--level-0',
                    'wifi-strength-label--level-1',
                    'wifi-strength-label--level-2',
                    'wifi-strength-label--level-3',
                    'wifi-strength-label--level-4',
                    'wifi-strength-label--level-5',
                );
                label.classList.add(`wifi-strength-label--level-${strength.score}`);
            }
        }

        async loadWiFiConfig(context = 'dashboard', force = false, signal = undefined) {
            try {
                const pendingUpdate = localStorage.getItem('gadnet_wifi_config_updated');
                if (pendingUpdate) {
                    const updateInfo = JSON.parse(pendingUpdate);
                    const fiveMinutes = 5 * 60 * 1000;
                    if (Date.now() - updateInfo.timestamp < fiveMinutes) {
                        if (window.AdminUI && typeof window.AdminUI.showToast === 'function') {
                            window.AdminUI.showToast(
                                _('admin.wifi.appliedToast', 'WiFi configuration for "{ssid}" was applied successfully.', { ssid: updateInfo.ssid }),
                                'success'
                            );
                        }
                    }
                    localStorage.removeItem('gadnet_wifi_config_updated');
                }
            } catch (e) {
                localStorage.removeItem('gadnet_wifi_config_updated');
            }

            if (!_mockOn() && global.InstantCache) {
                const painted = global.InstantCache.hydrate(WIFI_CACHE_KEY, (cached) => {
                    this.wifiConfig = cached;
                    this._renderWiFi(cached, context);
                });
                if (painted && !force) {
                    const fresh = global.InstantCache.read(
                        WIFI_SWR_KEY, { maxAgeSeconds: window.InstantCache.swrFloorSeconds() }
                    );
                    if (fresh) return;
                }
            }

            try {
                const response = await _fetchWifiStatusWithRetry(this.admin, signal);

                const status = (response && response.status && typeof response.status === 'object')
                    ? response.status
                    : response;

                if (status && !status.error) {
                    this.wifiConfig = status;

                    this._renderWiFi(status, context);

                    if (!_mockOn() && global.InstantCache) {
                        global.InstantCache.store(WIFI_CACHE_KEY, status);
                        global.InstantCache.store(WIFI_SWR_KEY, status);
                    }
                } else if (status && status.error) {
                    GadnetLogger.error('Failed to load WiFi config:', status.error);
                    const errorStatus = {
                        service_active: false,
                        error: status.error
                    };
                    this._renderWiFi(errorStatus, context);
                }
            } catch (error) {
                if (error && error.name === 'AbortError') return;
                GadnetLogger.error('Error loading WiFi configuration:', error);
                const errorStatus = {
                    service_active: false,
                    error: _('admin.wifi.loadFailed', 'Could not load WiFi settings from the router. Check the connection and retry.')
                };
                this._renderWiFi(errorStatus, context);
            }
        }

        _renderWiFi(status, context) {
            if (context === 'settings') {
                this.updateWiFiSettingsDisplay(status);
            } else {
                this.updateWiFiStatusDisplay(status);
            }
        }

        async loadWiFiStatus(signal) {
            return this.loadWiFiConfig('dashboard', false, signal);
        }

        updateWiFiStatusDisplay(status) {
            const wifiCard = document.getElementById('wifi-status-card');
            if (!wifiCard) return;

            DOMBuilder.replaceContent(wifiCard, []);

            if (status.error) {
                const errorDiv = document.createElement('div');
                errorDiv.className = 'wifi-banner wifi-banner--error';
                errorDiv.textContent = status.error;
                wifiCard.appendChild(errorDiv);
                return;
            }

            if (status.mode === 'setup_ap') {
                const notice = document.createElement('div');
                notice.className = 'wifi-banner wifi-banner--warning';
                notice.textContent = _('admin.wifi.setupApActive', 'Setup AP active. Configure your main WiFi network.');
                const btn = document.createElement('button');
                btn.className = 'btn btn-primary btn-sm wifi-banner__btn';
                btn.textContent = _('admin.wifi.configureBtn', 'Configure WiFi');
                btn.addEventListener('click', () => this.showWiFiSettingsModal());
                wifiCard.appendChild(notice);
                wifiCard.appendChild(btn);
                return;
            }

            if (!status.service_active && !status.config_exists) {
                const notice = document.createElement('div');
                notice.className = 'wifi-banner wifi-banner--info';
                notice.textContent = _('admin.wifi.notConfiguredYet', 'WiFi has not been configured yet.');
                const btn = document.createElement('button');
                btn.className = 'btn btn-primary btn-sm wifi-banner__btn';
                btn.textContent = _('admin.wifi.configureBtn', 'Configure WiFi');
                btn.addEventListener('click', () => this.showWiFiSettingsModal());
                wifiCard.appendChild(notice);
                wifiCard.appendChild(btn);
                return;
            }

            const statusContainer = document.createElement('div');

            const serviceStatus = document.createElement('div');
            serviceStatus.className = 'wifi-row';

            const serviceLabel = document.createElement('span');
            serviceLabel.className = 'wifi-row__label';
            serviceLabel.textContent = _('admin.wifi.serviceLabel', 'Service:');

            const serviceValue = document.createElement('span');
            serviceValue.className = `wifi-status-pill ${status.service_active ? 'wifi-status-pill--connected' : 'wifi-status-pill--failed'}`;
            serviceValue.textContent = status.service_active ? _('status.active', 'Active') : _('status.inactive', 'Inactive');

            serviceStatus.appendChild(serviceLabel);
            serviceStatus.appendChild(serviceValue);
            statusContainer.appendChild(serviceStatus);

            if (status.ssid) {
                const ssidDiv = document.createElement('div');
                ssidDiv.className = 'wifi-row';

                const ssidLabel = document.createElement('span');
                ssidLabel.className = 'wifi-row__label';
                ssidLabel.textContent = 'SSID:';

                const ssidValue = document.createElement('span');
                ssidValue.className = 'wifi-row__value';
                ssidValue.textContent = status.ssid;

                ssidDiv.appendChild(ssidLabel);
                ssidDiv.appendChild(ssidValue);
                statusContainer.appendChild(ssidDiv);
            }

            const clientsDiv = document.createElement('div');
            clientsDiv.className = 'wifi-row wifi-row--no-mb';

            const clientsLabel = document.createElement('span');
            clientsLabel.className = 'wifi-row__label';
            clientsLabel.textContent = _('admin.wifi.connectedLabel', 'Connected:');

            const clientsValue = document.createElement('span');
            if (status.connected_clients_error || status.connected_clients === null || status.connected_clients === undefined) {
                clientsValue.className = 'wifi-row__value--danger';
                clientsValue.textContent = _('admin.wifi.notAvailable', 'N/A');
                clientsValue.title = _('admin.wifi.clientsUnavailable', 'Unable to retrieve connected devices count');
            } else {
                clientsValue.className = 'wifi-row__value--info';
                clientsValue.textContent = _deviceCount(status.connected_clients);
            }

            clientsDiv.appendChild(clientsLabel);
            clientsDiv.appendChild(clientsValue);
            statusContainer.appendChild(clientsDiv);

            wifiCard.appendChild(statusContainer);

            const btnContainer = document.createElement('div');
            btnContainer.className = 'wifi-row--btn wifi-dashboard-actions';

            const settingsBtn = document.createElement('a');
            settingsBtn.href = '/admin/wifi';
            settingsBtn.className = 'btn btn-sm btn-outline wifi-card-btn';
            settingsBtn.textContent = _('admin.wifi.settingsBtn', 'WiFi Settings');
            btnContainer.appendChild(settingsBtn);

            const setupBtn = document.createElement('button');
            setupBtn.type = 'button';
            setupBtn.className = 'btn btn-sm btn-outline wifi-card-btn wifi-new-network-btn';
            setupBtn.textContent = _('admin.wifi.newNetworkBtn', 'Set up a new Wi-Fi network');
            setupBtn.addEventListener('click', () => this.showWiFiSettingsModal());
            btnContainer.appendChild(setupBtn);

            if (status.service_active && status.ssid) {
                const qrBtn = document.createElement('button');
                qrBtn.className = 'btn btn-sm btn-secondary wifi-card-btn wifi-qr-btn';
                qrBtn.textContent = _('admin.wifi.showQrBtn', 'Show QR Code');
                qrBtn.addEventListener('click', () => this.showWiFiQRCodeModal(status.ssid));
                btnContainer.appendChild(qrBtn);
            }

            wifiCard.appendChild(btnContainer);
        }

        updateWiFiSettingsDisplay(status) {
            const wifiContent = document.getElementById('wifi-settings-content');
            const wifiBadge = document.getElementById('wifi-settings-badge');
            if (!wifiContent) return;

            if (wifiBadge) {
                wifiBadge.classList.remove('wifi-status-success', 'wifi-status-danger');
                if (status.error) {
                    wifiBadge.textContent = _('toast.error', 'Error');
                    wifiBadge.classList.add('wifi-status-danger');
                } else {
                    wifiBadge.textContent = status.service_active ? _('status.active', 'Active') : _('status.inactive', 'Inactive');
                    wifiBadge.classList.add(status.service_active ? 'wifi-status-success' : 'wifi-status-danger');
                }
            }

            DOMBuilder.replaceContent(wifiContent, []);

            if (status.error) {
                const errorDiv = document.createElement('div');
                errorDiv.className = 'wifi-banner wifi-banner--error';
                errorDiv.textContent = status.error;
                wifiContent.appendChild(errorDiv);
                return;
            }

            if (status.mode === 'setup_ap') {
                const notice = document.createElement('div');
                notice.className = 'wifi-banner wifi-banner--warning wifi-banner--with-bottom-margin';
                notice.textContent = _('admin.wifi.setupApActiveBelow', 'Temporary Setup AP is active. Configure your permanent WiFi network below.');
                wifiContent.appendChild(notice);
            }

            const hasAnyDetail = !!(status.ssid || status.channel || status.security_mode);
            if (!status.config_exists && !hasAnyDetail) {
                const notice = document.createElement('div');
                notice.className = 'wifi-banner wifi-banner--info';
                notice.textContent = _('admin.wifi.notConfiguredHint', 'WiFi not configured yet. Use the Configure button to set up your WiFi network.');
                wifiContent.appendChild(notice);
                return;
            }

            const detailsContainer = document.createElement('div');
            detailsContainer.className = 'wifi-settings-details';

            const createInfoRow = (label, value) => {
                const row = document.createElement('div');
                row.className = 'wifi-info-row';

                const rowLabel = document.createElement('span');
                rowLabel.className = 'wifi-info-label';
                rowLabel.textContent = label;

                const rowValue = document.createElement('span');
                rowValue.className = 'wifi-info-value';
                rowValue.textContent = value;

                row.appendChild(rowLabel);
                row.appendChild(rowValue);
                return row;
            };

            if (status.ssid) {
                detailsContainer.appendChild(createInfoRow('SSID:', status.ssid));
            }

            if (status.channel) {
                const band = status.band || (status.channel > 14 ? '5GHz' : '2.4GHz');
                const width = status.effective_channel_width || status.channel_width;
                let channelText = `${status.channel} (${band}`;
                if (width && width !== 'auto') channelText += `, ${width} MHz`;
                if (status.wifi6_11ax === true) channelText += ', 802.11ax';
                channelText += ')';
                detailsContainer.appendChild(createInfoRow(_('admin.wifi.channelLabel', 'Channel:'), channelText));
            }

            if (status.security_mode) {
                detailsContainer.appendChild(createInfoRow(_('admin.wifi.securityLabel', 'Security:'), status.security_mode.toUpperCase().replace(/_/g, '/')));
            }

            if (status.pmf_mode) {
                detailsContainer.appendChild(createInfoRow(
                    _('admin.wifi.pmf.short', 'Management frames:'), status.pmf_mode));
            }

            if (status.tx_power_dbm) {
                detailsContainer.appendChild(createInfoRow(
                    _('admin.wifi.txPower.short', 'Transmit power:'),
                    `${status.tx_power_dbm} dBm`));
            }

            let clientsText = _('admin.wifi.notAvailable', 'N/A');
            if (status.connected_clients !== null && status.connected_clients !== undefined && !status.connected_clients_error) {
                clientsText = _deviceCount(status.connected_clients);
            }
            detailsContainer.appendChild(createInfoRow(_('admin.wifi.connectedLabel', 'Connected:'), clientsText));

            if (status.hidden !== undefined) {
                detailsContainer.appendChild(createInfoRow(_('admin.wifi.hiddenLabel', 'Hidden:'), status.hidden ? _('common.yes', 'Yes') : _('common.no', 'No')));
            }

            wifiContent.appendChild(detailsContainer);
        }

        setupSettingsListeners() {
            const configureBtn = document.getElementById('btn-configure-wifi');
            const refreshBtn = document.getElementById('btn-refresh-wifi');

            if (configureBtn && !configureBtn.dataset.listenerAttached) {
                configureBtn.addEventListener('click', () => this.showWiFiSettingsModal());
                configureBtn.dataset.listenerAttached = 'true';
            }

            if (refreshBtn && !refreshBtn.dataset.listenerAttached) {
                refreshBtn.addEventListener('click', async () => {
                    refreshBtn.disabled = true;
                    try {
                        await this.loadWiFiConfig('settings');
                        if (window.AdminUI && typeof window.AdminUI.showToast === 'function') {
                            window.AdminUI.showToast(_('admin.wifi.statusRefreshed', 'WiFi status refreshed'), 'success');
                        }
                    } finally {
                        refreshBtn.disabled = false;
                    }
                });
                refreshBtn.dataset.listenerAttached = 'true';
            }
        }

        async showWiFiSettingsModal(options = {}) {
            if (_modalOpenInProgress()) {
                const existing = document.querySelector('.wifi-modal');
                const firstField = existing && existing.querySelector('#wifi-ssid');
                if (firstField) firstField.focus();
                return;
            }
            global[MODAL_OPENING_FLAG] = true;
            let slowNotice = null;
            if (global.Toast && typeof global.Toast.info === 'function') {
                slowNotice = setTimeout(() => {
                    global.Toast.info(_('admin.wifi.opening', 'Opening WiFi configuration...'));
                }, 600);
            }
            try {
                await this._buildWiFiSettingsModal(options);
            } finally {
                if (slowNotice) clearTimeout(slowNotice);
                global[MODAL_OPENING_FLAG] = false;
            }
        }

        async _buildWiFiSettingsModal(options = {}) {
            let currentConfig = {};
            let wifiDefaults = null;

            try {
                const [configResponse, defaultsResponse] = await Promise.all([
                    this.admin.apiCall('/wifi/config').catch(e => {
                        GadnetLogger.warn('Error fetching current WiFi config:', e);
                        return null;
                    }),
                    this.admin.apiCall('/wifi/defaults').catch(e => {
                        GadnetLogger.error('Error fetching WiFi defaults:', e);
                        return null;
                    })
                ]);

                if (!options.createNew && configResponse && (configResponse.configured || options.editCurrent)) {
                    currentConfig = configResponse.config || {};
                }
                if (defaultsResponse) {
                    wifiDefaults = defaultsResponse;
                }
            } catch (error) {
                GadnetLogger.error('Error loading WiFi configuration:', error);
            }

            if (!wifiDefaults) {
                if (window.Toast) {
                    window.Toast.error(_('admin.wifi.defaultsLoadFailed', 'Could not load default WiFi settings from the router. Check the connection and retry.'));
                }
                return;
            }

            let currentPassword = '';
            if (options.editCurrent) {
                try {
                    if (!currentConfig.ssid) throw new Error('No current WiFi configuration');
                    const credentials = await this.admin.apiCall('/wifi/password');
                    if (!credentials || typeof credentials.password !== 'string'
                            || credentials.password.length < 8) {
                        throw new Error('Current WiFi password unavailable');
                    }
                    currentPassword = credentials.password;
                } catch (_error) {
                    if (window.Toast) {
                        window.Toast.error(_('admin.wifi.currentLoadFailed', 'Could not load the current network settings. Check the connection and retry.'));
                    }
                    return;
                }
            }

            const modal = document.createElement('div');
            modal.className = 'modal-overlay wifi-modal';

            const modalContent = document.createElement('div');
            modalContent.className = 'modal-container';

            const title = document.createElement('h3');
            title.id = 'wifi-modal-title';
            title.className = 'modal-title';
            title.textContent = options.editCurrent
                ? _('admin.wifi.currentSettings', 'Current network settings')
                : (options.createNew
                    ? _('admin.wifi.createNetwork', 'Create a new network')
                    : _('admin.wifi.configuration', 'WiFi Configuration'));
            modalContent.appendChild(title);

            const form = document.createElement('form');
            form.id = 'wifi-config-form';

            const networkSection = this._formSection(
                form, _('admin.wifi.section.network', 'Network'));
            const ssidInput = this._buildSsidGroup(networkSection, currentConfig, form);
            this._buildPasswordGroup(networkSection);
            if (options.createNew) {
                const hint = document.createElement('p');
                hint.className = 'wifi-form-section__hint';
                hint.textContent = _('admin.wifi.createNetworkHint', 'Choose a name and password for the new network. Saving will replace the current WiFi network on this router.');
                networkSection.appendChild(hint);
            }
            if (options.editCurrent) {
                form.querySelector('#wifi-password').value = currentPassword;
                currentPassword = '';
                const hint = document.createElement('p');
                hint.className = 'wifi-form-section__hint';
                hint.textContent = _('admin.wifi.currentSettingsHint', 'You are editing the existing network. Its name and password stay the same unless you change them.');
                networkSection.appendChild(hint);
            }
            this._buildRadioGroup(form, currentConfig, wifiDefaults);
            this._buildSecurityGroup(form, currentConfig, wifiDefaults);
            this._buildAdvancedOptions(form, currentConfig, wifiDefaults);
            this._buildConnectionProfileSection(form);

            modalContent.appendChild(form);

            const statusDiv = document.createElement('div');
            statusDiv.id = 'wifi-config-status';
            statusDiv.className = 'wifi-config-status';
            form.appendChild(statusDiv);

            const buttonGroup = document.createElement('div');
            buttonGroup.className = 'modal-footer';

            const saveButton = document.createElement('button');
            saveButton.type = 'submit';
            saveButton.className = 'btn';
            saveButton.textContent = _('admin.wifi.saveConfiguration', 'Save Configuration');

            const cancelButton = document.createElement('button');
            cancelButton.type = 'button';
            cancelButton.id = 'wifi-modal-cancel';
            cancelButton.className = 'btn btn-secondary';
            cancelButton.textContent = _('action.cancel', 'Cancel');

            buttonGroup.appendChild(saveButton);
            buttonGroup.appendChild(cancelButton);
            form.appendChild(buttonGroup);

            modal.appendChild(modalContent);
            document.body.appendChild(modal);

            modal.setAttribute('role', 'dialog');
            modal.setAttribute('aria-modal', 'true');
            modal.setAttribute('aria-labelledby', 'wifi-modal-title');

            const focusTrap = new FocusTrap(modalContent);
            focusTrap.activate();
            this.admin.activeFocusTraps.set(modal, focusTrap);

            this._wireWiFiModalEvents(modal, form, cancelButton, focusTrap);

            ssidInput.focus();
        }

        _buildSsidGroup(parent, currentConfig, form) {
            const ssidGroup = document.createElement('div');
            ssidGroup.className = 'form-group';

            const ssidLabel = document.createElement('label');
            ssidLabel.textContent = _('admin.wifi.ssidLabel', 'Network Name (SSID)');

            const ssidRow = document.createElement('div');
            ssidRow.className = 'wifi-ssid-row';

            const ssidInput = document.createElement('input');
            ssidInput.type = 'text';
            ssidInput.id = 'wifi-ssid';
            ssidInput.value = currentConfig.ssid || '';
            ssidInput.placeholder = _('admin.wifi.ssidPlaceholder', 'Enter network name');
            ssidInput.required = true;
            ssidInput.maxLength = 32;

            const generateBothBtn = document.createElement('button');
            generateBothBtn.type = 'button';
            generateBothBtn.textContent = _('admin.wifi.generate', 'Generate');
            generateBothBtn.title = _('admin.wifi.generateTitle', 'Generate random SSID and password');
            generateBothBtn.className = 'btn btn-secondary';

            generateBothBtn.addEventListener('mousedown', (e) => {
                e.preventDefault();
            });

            generateBothBtn.addEventListener('click', async () => {
                generateBothBtn.disabled = true;
                generateBothBtn.textContent = '...';
                try {
                    const resp = await this.admin.apiCall('/wifi/generate-credentials', { method: 'POST' });
                    if (resp && resp.ssid) {
                        ssidInput.value = resp.ssid;
                        this._clearFieldError(ssidInput);
                    }
                    if (resp && resp.password) {
                        const pwInput = form.querySelector('#wifi-password');
                        if (pwInput) {
                            pwInput.value = resp.password;
                            pwInput.type = 'text';
                            this._clearFieldError(pwInput);
                            this._updatePasswordStrength(pwInput, form.querySelector('#password-strength'));
                        }
                    }
                } catch (err) {
                    GadnetLogger.error('Failed to generate credentials:', err);
                    if (window.Toast && typeof window.Toast.error === 'function') {
                        const reason = (err && err.message) ? err.message : _('admin.wifi.unknownError', 'unknown error');
                        window.Toast.error(_('admin.wifi.generateFailed', 'Could not generate WiFi credentials: {error}', { error: reason }));
                    }
                } finally {
                    generateBothBtn.disabled = false;
                    generateBothBtn.textContent = _('admin.wifi.generate', 'Generate');
                }
            });

            ssidRow.appendChild(ssidInput);
            ssidRow.appendChild(generateBothBtn);

            ssidGroup.appendChild(ssidLabel);
            ssidGroup.appendChild(ssidRow);
            parent.appendChild(ssidGroup);

            ssidInput.addEventListener('blur', () => {
                const value = ssidInput.value.trim();
                if (!value) {
                    this._showFieldError(ssidInput, _('admin.wifi.ssidRequired', 'Network name is required'));
                } else if (!this._ssidPattern.test(value)) {
                    this._showFieldError(ssidInput, _('admin.wifi.ssidInvalid', 'Invalid characters in network name (use printable ASCII only)'));
                } else {
                    this._clearFieldError(ssidInput);
                }
            });

            return ssidInput;
        }

        _buildPasswordGroup(parent) {
            const passwordGroup = document.createElement('div');
            passwordGroup.className = 'form-group';

            const passwordLabel = document.createElement('label');
            passwordLabel.textContent = _('admin.wifi.passwordLabel', 'Password');

            const passwordInput = document.createElement('input');
            passwordInput.type = 'password';
            passwordInput.id = 'wifi-password';
            passwordInput.placeholder = _('admin.wifi.passwordPlaceholder', 'Enter password (8-63 characters)');
            passwordInput.required = true;
            passwordInput.minLength = 8;
            passwordInput.maxLength = 63;

            const strengthIndicator = document.createElement('div');
            strengthIndicator.id = 'password-strength';
            strengthIndicator.className = 'wifi-strength-indicator';

            const barsContainer = document.createElement('div');
            barsContainer.className = 'wifi-strength-bars';
            for (let i = 0; i < 5; i++) {
                const bar = document.createElement('div');
                bar.className = 'wifi-strength-bar';
                barsContainer.appendChild(bar);
            }

            const strengthLabel = document.createElement('span');
            strengthLabel.className = 'wifi-strength-label';

            strengthIndicator.appendChild(barsContainer);
            strengthIndicator.appendChild(strengthLabel);

            passwordInput.addEventListener('input', () => {
                this._updatePasswordStrength(passwordInput, strengthIndicator);
            });

            passwordInput.addEventListener('blur', () => {
                const value = passwordInput.value;
                if (value.length > 0 && value.length < this._passwordMinLength) {
                    this._showFieldError(passwordInput, _('admin.wifi.passwordTooShort', 'Password must be at least {min} characters', { min: this._passwordMinLength }));
                } else if (value.length > this._passwordMaxLength) {
                    this._showFieldError(passwordInput, _('admin.wifi.passwordTooLong', 'Password must be at most {max} characters', { max: this._passwordMaxLength }));
                } else {
                    this._clearFieldError(passwordInput);
                }
            });

            passwordGroup.appendChild(passwordLabel);
            passwordGroup.appendChild(passwordInput);
            passwordGroup.appendChild(strengthIndicator);
            parent.appendChild(passwordGroup);
        }

        _detectClientPlatform() {
            const ua = (navigator.userAgent || '');
            const hinted = navigator.userAgentData && navigator.userAgentData.platform;
            const platform = String(hinted || navigator.platform || '');
            const probe = (platform + ' ' + ua).toLowerCase();
            if (/android/.test(probe)) return 'android';
            if (/windows|win32|win64/.test(probe)) return 'windows';
            if (/iphone|ipad|ipod|mac/.test(probe)) return 'apple';
            if (/linux|x11|cros/.test(probe)) return 'linux';
            return null;
        }

        _profileInstallSteps(platform) {
            switch (platform) {
                case 'windows':
                    return [
                        _('admin.wifi.profile.win.1',
                            'Open a Command Prompt or PowerShell as Administrator.'),
                        _('admin.wifi.profile.win.2',
                            'Run: netsh wlan add profile filename="<downloaded file>" user=all'),
                        _('admin.wifi.profile.win.3',
                            'Then save the WiFi settings here - Windows joins the new network on its own.')
                    ];
                case 'apple':
                    return [
                        _('admin.wifi.profile.apple.1',
                            'Open the downloaded .mobileconfig (on iPhone/iPad: Files, then Settings > Profile Downloaded).'),
                        _('admin.wifi.profile.apple.2',
                            'Install the profile. It adds the new WiFi network and, on the administrator\'s phone, ' +
                            'a certificate of this device by which the router recognises it on the new network.'),
                        _('admin.wifi.profile.apple.3',
                            'Then save the WiFi settings here - the device auto-joins the new network.')
                    ];
                case 'linux':
                    return [
                        _('admin.wifi.profile.linux.1',
                            'Copy the file: sudo install -m 600 <downloaded file> /etc/NetworkManager/system-connections/'),
                        _('admin.wifi.profile.linux.2',
                            'Run: sudo nmcli connection reload'),
                        _('admin.wifi.profile.linux.3',
                            'Then save the WiFi settings here - NetworkManager auto-connects to the new network.')
                    ];
                default:
                    return [];
            }
        }

        _buildConnectionProfileSection(form) {
            const section = this._formSection(
                form,
                _('admin.wifi.section.profile', 'Keep this device connected'),
                {
                    hint: _('admin.wifi.profile.hint',
                        'Saving restarts the WiFi. If you manage the router over its own WiFi, ' +
                        'install a connection profile for the NEW network on this device first, ' +
                        'so it rejoins automatically instead of leaving you locked out.')
                }
            );
            section.classList.add('wifi-form-section--profile');

            const warning = document.createElement('p');
            warning.id = 'wifi-profile-warning';
            warning.className = 'wifi-profile-warning';
            warning.setAttribute('role', 'status');
            warning.style.display = 'none';
            section.appendChild(warning);

            const detected = this._detectClientPlatform();
            const isAndroid = detected === 'android';

            if (isAndroid) {
                section.appendChild(this._buildAndroidProfileBlock(form, section));
            }

            const buttons = document.createElement('div');
            buttons.className = 'wifi-profile-buttons';

            const platforms = [
                { id: 'windows', label: _('admin.wifi.profile.windows', 'Windows (.xml)') },
                { id: 'apple', label: _('admin.wifi.profile.apple', 'macOS / iOS (.mobileconfig)') },
                { id: 'linux', label: _('admin.wifi.profile.linux', 'Linux NetworkManager (.nmconnection)') }
            ];
            platforms.sort((a, b) => (a.id === detected ? -1 : 0) - (b.id === detected ? -1 : 0));
            platforms.forEach(({ id, label }) => {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = id === detected ? 'btn' : 'btn btn-secondary';
                btn.dataset.platform = id;
                btn.textContent = label;
                btn.addEventListener('click', () => this._downloadConnectionProfile(form, id, section, btn));
                buttons.appendChild(btn);
            });

            const steps = document.createElement('ol');
            steps.id = 'wifi-profile-steps';
            steps.className = 'wifi-profile-steps';

            if (isAndroid) {
                const other = document.createElement('details');
                other.className = 'wifi-profile-other admin-disclosure';
                const summary = document.createElement('summary');
                summary.className = 'wifi-profile-other__summary';
                summary.textContent = _('admin.wifi.profile.otherDevice',
                    'Preparing a Windows, Mac or Linux device instead?');
                other.appendChild(summary);
                other.appendChild(buttons);
                other.appendChild(steps);
                section.appendChild(other);
            } else {
                section.appendChild(buttons);
                section.appendChild(steps);
            }

            form.dataset.viaWifi = 'unknown';
            form.dataset.profileDownloaded = 'false';
            this._loadClientLink(form, section, warning);
        }

        _buildAndroidProfileBlock(form, section) {
            const block = document.createElement('div');
            block.className = 'wifi-profile-android';

            const note = document.createElement('p');
            note.className = 'wifi-profile-note wifi-profile-note--lead';
            note.textContent = _('admin.wifi.profile.android',
                'Android cannot import a WiFi profile from a file. Copy the new name and ' +
                'password now; after saving, add the network under Settings > Network & ' +
                'internet > WiFi and paste them.');
            block.appendChild(note);

            const row = document.createElement('div');
            row.className = 'wifi-profile-buttons';
            const copyBtn = (label, fieldId, doneLabel) => {
                const btn = document.createElement('button');
                btn.type = 'button';
                btn.className = 'btn';
                btn.textContent = label;
                btn.addEventListener('click', async () => {
                    const value = (form.querySelector('#' + fieldId)?.value || '').trim();
                    if (!value) {
                        this.showWiFiConfigStatus(
                            _('admin.wifi.profile.copyEmpty', 'Fill in the field first.'),
                            'error', form);
                        return;
                    }
                    const ok = await this._copyText(value);
                    if (ok) {
                        form.dataset.profileDownloaded = 'true';
                        const previous = btn.textContent;
                        btn.textContent = doneLabel;
                        setTimeout(() => { btn.textContent = previous; }, 1800);
                    } else {
                        this.showWiFiConfigStatus(
                            _('admin.wifi.profile.copyFailed',
                                'Could not copy - select the field and copy it by hand.'),
                            'error', form);
                    }
                });
                return btn;
            };
            row.appendChild(copyBtn(
                _('admin.wifi.profile.copySsid', 'Copy network name'), 'wifi-ssid',
                _('admin.wifi.profile.copied', 'Copied')));
            row.appendChild(copyBtn(
                _('admin.wifi.profile.copyPassword', 'Copy password'), 'wifi-password',
                _('admin.wifi.profile.copied', 'Copied')));

            const qrBtn = document.createElement('button');
            qrBtn.type = 'button';
            qrBtn.className = 'btn btn-secondary';
            qrBtn.textContent = _('admin.wifi.profile.showQr', 'QR code for another device');
            qrBtn.addEventListener('click', () => this._showPendingQr(form, section, qrBtn));
            row.appendChild(qrBtn);
            block.appendChild(row);

            const qrHost = document.createElement('div');
            qrHost.id = 'wifi-profile-qr';
            qrHost.className = 'wifi-qr-container';
            block.appendChild(qrHost);

            return block;
        }

        async _copyText(text) {
            try {
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    await navigator.clipboard.writeText(text);
                    return true;
                }
            } catch (e) {
                GadnetLogger.debug('clipboard API refused, trying execCommand:', e);
            }
            try {
                const ta = document.createElement('textarea');
                ta.value = text;
                ta.setAttribute('readonly', '');
                ta.style.position = 'fixed';
                ta.style.opacity = '0';
                document.body.appendChild(ta);
                ta.select();
                const ok = document.execCommand('copy');
                document.body.removeChild(ta);
                return ok;
            } catch (e) {
                return false;
            }
        }

        async _showPendingQr(form, section, button) {
            const host = section.querySelector('#wifi-profile-qr');
            if (!host) return;
            const originalLabel = button.textContent;
            button.disabled = true;
            button.textContent = '...';
            try {
                const profile = await this._fetchPendingProfile(form, 'qr');
                if (!profile) return;
                while (host.firstChild) host.removeChild(host.firstChild);
                const img = document.createElement('img');
                img.src = profile.content;
                img.alt = _('admin.wifi.profile.qrAlt', 'WiFi QR code for the new network');
                img.className = 'wifi-qr-img wifi-qr-img--medium';
                host.appendChild(img);
                const hint = document.createElement('p');
                hint.className = 'wifi-modal-hint wifi-modal-hint--scan';
                hint.textContent = _('admin.wifi.profile.qrHint',
                    'Scan it with the other device now - it joins the new network after you save.');
                host.appendChild(hint);
                host.classList.add('is-visible');
                form.dataset.profileDownloaded = 'true';
            } finally {
                button.disabled = false;
                button.textContent = originalLabel;
            }
        }

        async _fetchPendingProfile(form, platform, opts = {}) {
            const field = (id) => form.querySelector('#' + id);
            const ssid = (field('wifi-ssid')?.value || '').trim();
            const password = field('wifi-password')?.value || '';
            if (!ssid || password.length < 8 || password.length > 63) {
                if (!opts.quiet) {
                    this.showWiFiConfigStatus(
                        _('admin.wifi.profile.needCreds',
                            'Enter the new network name and an 8-63 character password first - ' +
                            'the profile is built from those values.'),
                        'error', form);
                }
                return null;
            }
            try {
                const profile = await this.admin.apiCall('/wifi/connection-profile', {
                    method: 'POST',
                    allowDuplicate: true,
                    timeout: opts.timeout,
                    body: JSON.stringify({
                        ssid: ssid,
                        password: password,
                        security_mode: field('wifi-security')?.value || 'wpa2_wpa3',
                        hidden: !!field('wifi-hidden')?.checked,
                        platform: platform
                    })
                });
                if (!profile || typeof profile.content !== 'string') {
                    throw new Error('Empty profile response');
                }
                if (profile.device_recognize_url) {
                    this._deviceRecognizeUrl = profile.device_recognize_url;
                }
                return profile;
            } catch (err) {
                GadnetLogger.error('Connection profile request failed:', err);
                if (!opts.quiet) {
                    this.showWiFiConfigStatus(
                        _('admin.wifi.profile.failed', 'Could not build the connection profile: ') +
                        window.extractError(err).message,
                        'error', form);
                }
                return null;
            }
        }

        async _loadClientLink(form, section, warning) {
            if (_mockOn()) return;
            try {
                const link = await this.admin.apiCall('/wifi/client-link');
                if (!link || !link.via_wifi) {
                    form.dataset.viaWifi = 'false';
                    return;
                }
                form.dataset.viaWifi = 'true';
                section.classList.add('is-on-wifi');
                const who = link.hostname ? ` (${link.hostname})` : '';
                warning.textContent = _('admin.wifi.profile.onWifi',
                    'This device is connected over the router\'s WiFi{who}. It will lose this page ' +
                    'the moment you save - install a profile for the new network first.')
                    .replace('{who}', who);
                warning.style.display = 'block';
            } catch (err) {
                GadnetLogger.debug('client-link lookup skipped:', err);
            }
        }

        async _downloadConnectionProfile(form, platform, section, button) {
            const originalLabel = button.textContent;
            button.disabled = true;
            button.textContent = '...';
            try {
                const profile = await this._fetchPendingProfile(form, platform);
                if (!profile) return;
                this._downloadBlob(profile.content, profile.content_type, profile.filename);
                form.dataset.profileDownloaded = 'true';

                const steps = section.querySelector('#wifi-profile-steps');
                if (steps) {
                    while (steps.firstChild) steps.removeChild(steps.firstChild);
                    this._profileInstallSteps(platform).forEach((text) => {
                        const li = document.createElement('li');
                        li.textContent = text;
                        steps.appendChild(li);
                    });
                    steps.classList.add('is-visible');
                }
                this.showWiFiConfigStatus(
                    _('admin.wifi.profile.downloaded',
                        'Profile downloaded. Install it, then save the WiFi settings.'),
                    'success', form);
            } finally {
                button.disabled = false;
                button.textContent = originalLabel;
            }
        }

        _downloadBlob(content, mime, filename) {
            const blob = new Blob([content], { type: mime });
            const url = URL.createObjectURL(blob);
            const anchor = document.createElement('a');
            anchor.href = url;
            anchor.download = filename;
            anchor.rel = 'noopener';
            document.body.appendChild(anchor);
            anchor.click();
            document.body.removeChild(anchor);
            setTimeout(() => URL.revokeObjectURL(url), 0);
        }

        _formSection(form, title, opts = {}) {
            if (opts.collapsible) {
                const details = document.createElement('details');
                details.className = 'wifi-form-section wifi-form-section--collapsible admin-disclosure';
                const summary = document.createElement('summary');
                summary.className = 'wifi-form-section__summary';
                summary.textContent = title;
                details.appendChild(summary);
                if (opts.hint) {
                    const hint = document.createElement('p');
                    hint.className = 'wifi-form-section__hint';
                    hint.textContent = opts.hint;
                    details.appendChild(hint);
                }
                form.appendChild(details);
                return details;
            }

            const fieldset = document.createElement('fieldset');
            fieldset.className = 'wifi-form-section';
            const legend = document.createElement('legend');
            legend.className = 'wifi-form-section__legend';
            legend.textContent = title;
            fieldset.appendChild(legend);
            if (opts.hint) {
                const hint = document.createElement('p');
                hint.className = 'wifi-form-section__hint';
                hint.textContent = opts.hint;
                fieldset.appendChild(hint);
            }
            form.appendChild(fieldset);
            return fieldset;
        }

        _appendField(parent, control, spec) {
            const group = document.createElement('div');
            group.className = 'form-group';

            const label = document.createElement('label');
            label.textContent = spec.label;
            label.htmlFor = spec.id;
            group.appendChild(label);
            group.appendChild(control);

            if (spec.hint) {
                const hint = document.createElement('div');
                hint.className = 'form-hint';
                hint.id = `${spec.id}-hint`;
                hint.textContent = spec.hint;
                group.appendChild(hint);
            }
            parent.appendChild(group);
            return control;
        }

        _selectField(parent, spec) {
            const select = document.createElement('select');
            select.id = spec.id;
            this._fillSelect(select, spec.options, spec.value);
            return this._appendField(parent, select, spec);
        }

        _fillSelect(select, options, value) {
            select.replaceChildren();
            const wanted = String(value);
            let matched = false;
            (options || []).forEach(opt => {
                const option = document.createElement('option');
                option.value = String(opt.value);
                option.textContent = opt.label;
                if (opt.hint) option.title = opt.hint;
                if (opt.disabled) option.disabled = true;
                if (option.value === wanted && !opt.disabled) {
                    option.selected = true;
                    matched = true;
                }
                select.appendChild(option);
            });
            if (!matched) {
                const first = Array.from(select.options).find(o => !o.disabled);
                if (first) first.selected = true;
            }
        }

        _numberField(parent, spec) {
            const input = document.createElement('input');
            input.type = 'number';
            input.id = spec.id;
            input.min = String(spec.min);
            input.max = String(spec.max);
            input.value = String(spec.value);
            input.addEventListener('blur', () => {
                const val = parseInt(input.value, 10);
                if (Number.isNaN(val) || val < spec.min || val > spec.max) {
                    this._showFieldError(input, _('admin.wifi.range',
                        'Must be between {min} and {max}')
                        .replace('{min}', spec.min).replace('{max}', spec.max));
                } else {
                    this._clearFieldError(input);
                }
            });
            return this._appendField(parent, input, spec);
        }

        _checkField(parent, spec) {
            const group = document.createElement('div');
            group.className = 'form-group';

            const label = document.createElement('label');
            label.className = 'checkbox-label';

            const box = document.createElement('input');
            box.type = 'checkbox';
            box.id = spec.id;
            box.checked = !!spec.checked;

            label.appendChild(box);
            label.appendChild(document.createTextNode(spec.label));
            group.appendChild(label);

            if (spec.hint) {
                const hint = document.createElement('div');
                hint.className = 'form-hint';
                hint.textContent = spec.hint;
                group.appendChild(hint);
            }
            parent.appendChild(group);
            return box;
        }

        _channelsForBand(wifiDefaults, band) {
            const detail = Array.isArray(wifiDefaults.channels_detail)
                ? wifiDefaults.channels_detail.filter(c => c.band === band)
                : [];
            if (detail.length) return detail;

            const flat = band === '5GHz'
                ? (wifiDefaults.channels_5ghz || [])
                : (wifiDefaults.channels_2ghz || []);
            return flat.map(ch => ({
                channel: ch, band, dfs: false, selectable: true,
                max_width: band === '5GHz' ? '80' : '40'
            }));
        }

        _buildRadioGroup(form, currentConfig, wifiDefaults) {
            const caps = wifiDefaults.capabilities || {};
            const limits = wifiDefaults.radio_limits || {};
            const radioDefaults = wifiDefaults.radio_defaults || {};
            const section = this._formSection(form, _('admin.wifi.section.radio', 'Radio'));

            const defaultChannel = currentConfig.channel
                || wifiDefaults.default_channel || 6;
            const currentBand = currentConfig.band
                || (defaultChannel > 14 ? '5GHz' : '2.4GHz');

            const bandOptions = (wifiDefaults.bands && wifiDefaults.bands.length
                ? wifiDefaults.bands
                : [
                    { value: '2.4GHz', label: '2.4 GHz (802.11b/g/n)' },
                    { value: '5GHz', label: '5 GHz (802.11a/n/ac)' }
                ]
            ).map(b => ({
                value: b.value,
                label: b.label,
                disabled: b.value === '5GHz'
                    && !this._channelsForBand(wifiDefaults, '5GHz').some(c => c.selectable)
            }));

            const bandSelect = this._selectField(section, {
                id: 'wifi-band',
                label: _('admin.wifi.band', 'Band'),
                value: currentBand,
                options: bandOptions,
                hint: _('admin.wifi.band.hint',
                    '2.4 GHz reaches further through walls; 5 GHz is faster and much less crowded.')
            });

            const autoChannel = this._checkField(section, {
                id: 'wifi-auto-channel',
                label: _('admin.wifi.autoChannel', 'Pick the channel automatically'),
                checked: false,
                hint: _('admin.wifi.autoChannel.hint',
                    'Surveys the band on save and settles on the least busy permitted channel.')
            });

            const channelSelect = this._selectField(section, {
                id: 'wifi-channel',
                label: _('admin.wifi.channel', 'Channel'),
                value: defaultChannel,
                options: [],
                hint: _('admin.wifi.channel.hint24',
                    '2.4 GHz - 802.11n. Channels 1, 6 and 11 are the only three that do not overlap.')
            });

            const widthCatalogue = wifiDefaults.channel_widths && wifiDefaults.channel_widths.length
                ? wifiDefaults.channel_widths
                : [
                    { value: 'auto', label: _('admin.wifi.auto', 'Auto') },
                    { value: '20', label: '20 MHz' },
                    { value: '40', label: '40 MHz' },
                    { value: '80', label: '80 MHz' }
                ];
            const widthSelect = this._selectField(section, {
                id: 'wifi-channel-width',
                label: _('admin.wifi.width', 'Channel width'),
                value: currentConfig.channel_width || radioDefaults.channel_width || 'auto',
                options: widthCatalogue,
                hint: _('admin.wifi.width.hint',
                    'Wider is faster but overlaps more neighbours. A width the channel cannot carry is narrowed automatically.')
            });

            const txLimit = limits.tx_power_dbm || [0, 30];
            const txPower = this._numberField(section, {
                id: 'wifi-tx-power',
                label: _('admin.wifi.txPower', 'Transmit power (dBm)'),
                value: currentConfig.tx_power_dbm != null
                    ? currentConfig.tx_power_dbm
                    : (radioDefaults.tx_power_dbm || 0),
                min: txLimit[0],
                max: txLimit[1],
                hint: _('admin.wifi.txPower.hint',
                    '0 keeps the regulatory maximum. Lowering it shrinks coverage - useful to keep the signal inside the building.')
            });
            if (caps.tx_power_control === false) {
                txPower.disabled = true;
            }

            const syncRadioControls = () => {
                const band = bandSelect.value;
                const entries = this._channelsForBand(wifiDefaults, band);
                const options = entries.map(entry => {
                    const mhz = entry.frequency_mhz ? ` - ${entry.frequency_mhz} MHz` : '';
                    let label = `${_('admin.wifi.channelN', 'Channel')} ${entry.channel}${mhz}`;
                    if (entry.dfs) {
                        label += ` ${_('admin.wifi.channel.dfs', '(DFS - radar detection)')}`;
                    }
                    return {
                        value: entry.channel,
                        label,
                        disabled: entry.selectable === false,
                        hint: entry.selectable === false
                            ? _('admin.wifi.channel.dfsBlocked',
                                'This radio cannot run radar detection in access-point mode, so hostapd would refuse to start on a DFS channel.')
                            : ''
                    };
                });
                this._fillSelect(channelSelect, options, channelSelect.value || defaultChannel);

                const selected = entries.find(
                    e => String(e.channel) === String(channelSelect.value));
                const maxWidth = (selected && selected.max_width) || (band === '5GHz' ? '80' : '40');
                const ceiling = parseInt(maxWidth, 10);
                this._fillSelect(widthSelect, widthCatalogue.map(w => ({
                    value: w.value,
                    label: w.label,
                    hint: w.hint,
                    disabled: w.value !== 'auto' && parseInt(w.value, 10) > ceiling
                })), widthSelect.value);

                const channelHint = section.querySelector('#wifi-channel-hint');
                if (channelHint) {
                    const he = Array.isArray(caps.wifi6_bands)
                        && caps.wifi6_bands.includes(band);
                    if (band === '5GHz') {
                        channelHint.textContent = he
                            ? _('admin.wifi.channel.hint5.ax',
                                '5 GHz - 802.11ax (WiFi 6). Shorter range, far more room.')
                            : _('admin.wifi.channel.hint5',
                                '5 GHz - 802.11ac (WiFi 5). Shorter range, far more room.');
                    } else {
                        channelHint.textContent = he
                            ? _('admin.wifi.channel.hint24.ax',
                                '2.4 GHz - 802.11ax (WiFi 6). Channels 1, 6 and 11 are the only three that do not overlap.')
                            : _('admin.wifi.channel.hint24',
                                '2.4 GHz - 802.11n. Channels 1, 6 and 11 are the only three that do not overlap.');
                    }
                }
                const widthHint = section.querySelector('#wifi-channel-width-hint');
                if (widthHint && ceiling) {
                    widthHint.textContent = _('admin.wifi.width.max',
                        'Widest this channel can carry here: {max} MHz.')
                        .replace('{max}', maxWidth);
                }

                channelSelect.disabled = autoChannel.checked;
            };

            bandSelect.addEventListener('change', syncRadioControls);
            channelSelect.addEventListener('change', syncRadioControls);
            autoChannel.addEventListener('change', syncRadioControls);
            syncRadioControls();
        }

        _buildSecurityGroup(form, currentConfig, wifiDefaults) {
            const caps = wifiDefaults.capabilities || {};
            const limits = wifiDefaults.radio_limits || {};
            const radioDefaults = wifiDefaults.radio_defaults || {};
            const section = this._formSection(form, _('admin.wifi.section.security', 'Security'));

            const defaultSecurityMode = currentConfig.security_mode || wifiDefaults.security_mode || 'wpa2_wpa3';
            const securitySelect = this._selectField(section, {
                id: 'wifi-security',
                label: _('admin.wifi.securityMode', 'Security mode'),
                value: defaultSecurityMode,
                options: (wifiDefaults.security_modes || []).map(mode => ({
                    value: mode.value,
                    label: mode.label || mode.text
                        || mode.value.toUpperCase().replace('_', '/')
                })),
                hint: _('admin.wifi.securityMode.hint', 'Authentication used by WiFi clients.')
            });

            const securityHint = section.querySelector('#wifi-security-hint');
            const updateSecurityHint = () => {
                if (!securityHint) return;
                const mode = securitySelect.value;
                if (mode === 'wpa2_wpa3') {
                    securityHint.textContent = caps.wpa3_sae
                        ? _('admin.wifi.security.hint.wpa2_wpa3.sae',
                            'WPA3-Personal with a WPA2 fallback on one network - the recommended setting.')
                        : _('admin.wifi.security.hint.wpa2_wpa3',
                            'WPA2 with Protected Management Frames - works on all devices (including iOS 17+).');
                } else if (mode === 'wpa3') {
                    securityHint.textContent = caps.wpa3_sae
                        ? _('admin.wifi.security.hint.wpa3.sae',
                            'WPA3-only. Devices older than roughly 2019 will not connect.')
                        : _('admin.wifi.security.hint.wpa3',
                            "WPA3-only isn't supported on this router's built-in WiFi - it will run as WPA2.");
                } else if (mode === 'wpa2') {
                    securityHint.textContent = _('admin.wifi.security.hint.wpa2',
                        'WPA2-Personal - broad device compatibility.');
                } else {
                    securityHint.textContent = '';
                }
            };
            securitySelect.addEventListener('change', updateSecurityHint);

            const pmfSelect = this._selectField(section, {
                id: 'wifi-pmf',
                label: _('admin.wifi.pmf', 'Protected Management Frames'),
                value: currentConfig.pmf_mode || radioDefaults.pmf_mode || 'auto',
                options: (wifiDefaults.pmf_modes && wifiDefaults.pmf_modes.length
                    ? wifiDefaults.pmf_modes
                    : [
                        { value: 'auto', label: _('admin.wifi.pmf.auto', 'Auto (follow security mode)') },
                        { value: 'disabled', label: _('admin.wifi.pmf.disabled', 'Disabled') },
                        { value: 'optional', label: _('admin.wifi.pmf.optional', 'Optional') },
                        { value: 'required', label: _('admin.wifi.pmf.required', 'Required') }
                    ]),
                hint: _('admin.wifi.pmf.hint',
                    '802.11w signs management frames, which is what stops an attacker forcing your devices off the network. Required refuses older clients.')
            });
            pmfSelect.addEventListener('change', () => {
                const pmfHint = section.querySelector('#wifi-pmf-hint');
                if (!pmfHint) return;
                if (pmfSelect.value === 'disabled') {
                    pmfHint.textContent = _('admin.wifi.pmf.hint.disabled',
                        'Leaves deauthentication frames unsigned - any nearby device can knock yours off the network.');
                } else if (pmfSelect.value === 'required') {
                    pmfHint.textContent = _('admin.wifi.pmf.hint.required',
                        'Strongest, but devices without 802.11w support will not associate at all.');
                } else {
                    pmfHint.textContent = _('admin.wifi.pmf.hint',
                        '802.11w signs management frames, which is what stops an attacker forcing your devices off the network. Required refuses older clients.');
                }
            });

            this._checkField(section, {
                id: 'wifi-hidden',
                label: _('admin.wifi.hidden', 'Hide network (SSID)'),
                checked: currentConfig.hidden || false,
                hint: _('admin.wifi.hidden.hint',
                    "Hidden networks won't appear in WiFi scan lists. Devices must enter the name manually, and it is not a security measure - the name still travels in every client's probe requests.")
            });

            const clientLimit = limits.max_clients || [1, 200];
            this._numberField(section, {
                id: 'wifi-max-clients',
                label: _('admin.wifi.maxClients', 'Maximum connected devices'),
                value: currentConfig.max_clients || wifiDefaults.max_clients || 50,
                min: clientLimit[0],
                max: clientLimit[1],
                hint: _('admin.wifi.maxClients.hint',
                    'Associations the access point will accept at once.')
            });

            if (caps.wps === false) {
                const note = document.createElement('p');
                note.className = 'wifi-form-section__hint';
                note.textContent = _('admin.wifi.wps.absent',
                    'WPS is deliberately not offered: its PIN exchange can be brute-forced offline, and pairing an unidentified device by button press has no place here. Use the WiFi QR code instead.');
                section.appendChild(note);
            }

            updateSecurityHint();
        }

        _buildAdvancedOptions(form, currentConfig, wifiDefaults) {
            const limits = wifiDefaults.radio_limits || {};
            const radioDefaults = wifiDefaults.radio_defaults || {};
            const pick = (key, fallback) => (
                currentConfig[key] != null
                    ? currentConfig[key]
                    : (radioDefaults[key] != null ? radioDefaults[key] : fallback)
            );

            const section = this._formSection(
                form,
                _('admin.wifi.section.advanced', 'Advanced'),
                {
                    collapsible: true,
                    hint: _('admin.wifi.section.advanced.hint',
                        'Airtime and power-saving tuning. The defaults suit almost every network - change these only against a symptom you can name.')
                }
            );

            const countryInput = document.createElement('input');
            countryInput.type = 'text';
            countryInput.id = 'wifi-country';
            countryInput.value = currentConfig.country_code || wifiDefaults.country_code || 'PL';
            countryInput.maxLength = 2;
            countryInput.placeholder = 'PL';
            countryInput.className = 'wifi-country-input';
            countryInput.addEventListener('blur', () => {
                const val = countryInput.value.trim().toUpperCase();
                countryInput.value = val;
                if (val && !/^[A-Z]{2}$/.test(val)) {
                    this._showFieldError(countryInput, _('admin.wifi.country.invalid',
                        'Must be a 2-letter country code (e.g. PL, US, DE)'));
                } else {
                    this._clearFieldError(countryInput);
                }
            });
            this._appendField(section, countryInput, {
                id: 'wifi-country',
                label: _('admin.wifi.country', 'Country code'),
                hint: _('admin.wifi.country.hint',
                    'ISO 3166-1 code. Sets the legal channel list and power limits - saving a country you are not in is a regulatory offence, not a workaround.')
            });

            this._checkField(section, {
                id: 'wifi-wmm',
                label: _('admin.wifi.wmm', 'WMM / QoS (802.11e)'),
                checked: pick('wmm_enabled', true) !== false,
                hint: _('admin.wifi.wmm.hint',
                    'Prioritises voice and video traffic. Also a prerequisite for 802.11n and ac rates - turning it off drops the network to legacy speeds.')
            });

            const beaconLimit = limits.beacon_interval || [15, 65535];
            this._numberField(section, {
                id: 'wifi-beacon-interval',
                label: _('admin.wifi.beacon', 'Beacon interval (TU)'),
                value: pick('beacon_interval', 100),
                min: beaconLimit[0],
                max: beaconLimit[1],
                hint: _('admin.wifi.beacon.hint',
                    '1 TU is 1.024 ms, so the default 100 is about every 102 ms. Higher frees airtime and saves battery; it also slows how fast devices find and rejoin the network.')
            });

            const dtimLimit = limits.dtim_period || [1, 255];
            this._numberField(section, {
                id: 'wifi-dtim-period',
                label: _('admin.wifi.dtim', 'DTIM period (beacons)'),
                value: pick('dtim_period', 2),
                min: dtimLimit[0],
                max: dtimLimit[1],
                hint: _('admin.wifi.dtim.hint',
                    'How long a sleeping device may stay asleep before the access point delivers buffered multicast. Raising it helps battery life and delays discovery - casting and printer discovery notice above 3.')
            });

            const inactivityLimit = limits.ap_max_inactivity || [10, 86400];
            this._numberField(section, {
                id: 'wifi-max-inactivity',
                label: _('admin.wifi.inactivity', 'Inactivity timeout (seconds)'),
                value: pick('ap_max_inactivity', 300),
                min: inactivityLimit[0],
                max: inactivityLimit[1],
                hint: _('admin.wifi.inactivity.hint',
                    'Silence after which the access point probes a device and then disconnects it. Raise it for sleepy sensors that would otherwise be dropped.')
            });

            const rtsLimit = limits.rts_threshold || [-1, 2347];
            this._numberField(section, {
                id: 'wifi-rts-threshold',
                label: _('admin.wifi.rts', 'RTS/CTS threshold (bytes)'),
                value: pick('rts_threshold', -1),
                min: rtsLimit[0],
                max: rtsLimit[1],
                hint: _('admin.wifi.rts.hint',
                    '-1 leaves it off. Lowering it makes devices reserve the air before large frames, which helps only when two devices cannot hear each other but both reach the router.')
            });

            const fragmLimit = limits.fragm_threshold || [-1, 2346];
            this._numberField(section, {
                id: 'wifi-fragm-threshold',
                label: _('admin.wifi.fragm', 'Fragmentation threshold (bytes)'),
                value: pick('fragm_threshold', -1),
                min: fragmLimit[0],
                max: fragmLimit[1],
                hint: _('admin.wifi.fragm.hint',
                    '-1 leaves it off, otherwise 256-2346. Splitting frames costs throughput and only pays off on a link so noisy that whole frames keep failing.')
            });

            this._checkField(section, {
                id: 'wifi-disable-legacy-rates',
                label: _('admin.wifi.legacyRates', 'Drop 802.11b rates (2.4 GHz)'),
                checked: pick('disable_legacy_rates', false) === true,
                hint: _('admin.wifi.legacyRates.hint',
                    'Beacons and broadcasts go out at the slowest supported rate, so one 11 Mbit/s device slows the whole network. Dropping those rates frees airtime and refuses association to devices that only speak 802.11b.')
            });

            if (radioDefaults.ap_isolation !== undefined) {
                const note = document.createElement('p');
                note.className = 'wifi-form-section__hint';
                note.textContent = radioDefaults.ap_isolation
                    ? _('admin.wifi.apIsolation.on',
                        'Client isolation is on: traffic between WiFi devices is routed through the firewall and judged by the zone rules, like every other path. Set in system.conf (AP_ISOLATION).')
                    : _('admin.wifi.apIsolation.off',
                        'Client isolation is off: the access point relays traffic between WiFi devices internally, where no zone rule can see it. Set in system.conf (AP_ISOLATION).');
                section.appendChild(note);
            }
        }

        _wireWiFiModalEvents(modal, form, cancelButton, focusTrap) {
            form.addEventListener('submit', async (e) => {
                e.preventDefault();
                await this.updateWiFiSettings(modal, focusTrap, form);
            });

            cancelButton.addEventListener('click', () => {
                this.admin.closeModalWithFocusTrap(modal, focusTrap);
            });

            this.admin.addEscapeKeyHandler(modal, focusTrap);
        }

        async updateWiFiSettings(modal, focusTrap, form) {
            const scope = form || modal || document;
            const field = (id) => scope.querySelector('#' + id);

            const ssid = field('wifi-ssid').value.trim();
            const password = field('wifi-password').value;
            const channel = parseInt(field('wifi-channel').value);
            const securityMode = field('wifi-security').value;

            const num = (id, fallback) => {
                const el = field(id);
                if (!el) return fallback;
                const parsed = parseInt(el.value, 10);
                return Number.isNaN(parsed) ? fallback : parsed;
            };
            const flag = (id, fallback) => {
                const el = field(id);
                return el ? el.checked : fallback;
            };
            const pickValue = (id, fallback) => {
                const el = field(id);
                return el && el.value ? el.value : fallback;
            };

            if (!ssid) {
                this.showWiFiConfigStatus(_('admin.wifi.ssidMissing', 'Please enter a network name'), 'error', scope);
                return;
            }

            if (password.length < 8 || password.length > 63) {
                this.showWiFiConfigStatus(_('admin.wifi.passwordLength', 'Password must be 8-63 characters'), 'error', scope);
                return;
            }

            const maxClients = parseInt(field('wifi-max-clients').value);
            if (isNaN(maxClients) || maxClients < 1 || maxClients > 200) {
                this.showWiFiConfigStatus(_('admin.wifi.maxClientsRange', 'Maximum connected devices must be between 1 and 200'), 'error', scope);
                return;
            }

            const countryCode = (field('wifi-country')?.value || '').trim().toUpperCase();
            if (countryCode && !/^[A-Z]{2}$/.test(countryCode)) {
                this.showWiFiConfigStatus(_('admin.wifi.countryCodeInvalid', 'Country code must be a 2-letter code (e.g. PL, US, DE)'), 'error', scope);
                return;
            }

            const fragm = num('wifi-fragm-threshold', -1);
            if (fragm !== -1 && fragm < 256) {
                this.showWiFiConfigStatus(
                    _('admin.wifi.fragm.invalid',
                        'Fragmentation threshold must be -1 (off) or at least 256 bytes'),
                    'error', scope);
                return;
            }

            const onWifiUnprepared = scope.dataset
                && scope.dataset.viaWifi === 'true'
                && scope.dataset.profileDownloaded !== 'true';
            const unpreparedNote = onWifiUnprepared
                ? _('admin.wifi.confirm.noProfile',
                    'This device is on the router\'s WiFi and has no connection profile for ' +
                    'the new network - it will NOT reconnect by itself. Cancel and download ' +
                    'one from "Keep this device connected" if you want to stay connected.') + '\n\n'
                : '';

            const confirmed = await DOMBuilder.confirm(
                _('admin.wifi.confirm.title', 'WiFi Configuration Change'),
                _('admin.wifi.confirm.disconnectWarning', 'WARNING: After saving, all WiFi devices will be disconnected!') + '\n\n' +
                unpreparedNote +
                _('admin.wifi.confirm.reconnectHint', 'You will need to reconnect using the new network name/password.') + '\n\n' +
                _('admin.wifi.confirm.panelAfterReconnect', 'The {host} panel will be available after you reconnect.', { host: window.location.hostname }) + '\n\n' +
                _('admin.wifi.reconnect.pinNotice',
                    'Phones randomise their Wi-Fi address per network, so after reconnecting you will be asked for your certificate PIN once.'),
                {
                    confirmText: _('admin.wifi.confirm.save', 'Save Changes'),
                    cancelText: _('action.cancel', 'Cancel'),
                    type: 'warning',
                    dangerous: true
                }
            );

            if (!confirmed) {
                return;
            }

            try {
                this.showWiFiConfigStatus(_('admin.wifi.saving', 'Saving WiFi configuration...'), 'info', scope);

                const pendingQr = (scope instanceof HTMLFormElement)
                    ? await this._fetchPendingProfile(scope, 'qr', { quiet: true, timeout: 8000 })
                    : null;

                let response = null;
                let networkErrorDuringPut = false;

                try {
                    response = await this.admin.apiCall('/wifi/config', {
                        method: 'PUT',
                        body: JSON.stringify({
                            ssid: ssid,
                            password: password,
                            channel: channel,
                            security_mode: securityMode,
                            hidden: flag('wifi-hidden', false),
                            max_clients: maxClients || 50,
                            country_code: countryCode || 'PL',
                            band: pickValue('wifi-band', null),
                            auto_channel: flag('wifi-auto-channel', false),
                            channel_width: pickValue('wifi-channel-width', 'auto'),
                            tx_power_dbm: num('wifi-tx-power', 0),
                            pmf_mode: pickValue('wifi-pmf', 'auto'),
                            wmm_enabled: flag('wifi-wmm', true),
                            beacon_interval: num('wifi-beacon-interval', 100),
                            dtim_period: num('wifi-dtim-period', 2),
                            ap_max_inactivity: num('wifi-max-inactivity', 300),
                            rts_threshold: num('wifi-rts-threshold', -1),
                            fragm_threshold: num('wifi-fragm-threshold', -1),
                            disable_legacy_rates: flag('wifi-disable-legacy-rates', false)
                        })
                    });
                } catch (putError) {
                    if (putError.message?.includes('Failed to fetch') || putError.message === 'Request timeout') {
                        networkErrorDuringPut = true;
                    } else if (putError.status === 409 && putError.errorCode === 'certificate_not_presented') {
                        this.showWiFiConfigStatus(_('admin.wifi.certificateNotPresented',
                            'Not applied: your browser is not presenting the device certificate, and a new Wi-Fi means a new address that requires it. Import the .p12 from setup on this device, reload, choose the certificate when asked, then apply.'), 'error', scope);
                        if (window.SharedAuthService && typeof window.SharedAuthService.renderCertificateBanner === 'function') {
                            window.SharedAuthService.renderCertificateBanner(false);
                        }
                        return;
                    } else {
                        throw putError;
                    }
                }

                this.admin.closeModalWithFocusTrap(modal, focusTrap);

                localStorage.setItem('gadnet_wifi_config_updated', JSON.stringify({
                    ssid: ssid,
                    timestamp: Date.now(),
                    applied: response ? {
                        channel: response.channel,
                        band: response.band,
                        channel_width: response.channel_width,
                        channel_width_note: response.channel_width_note
                    } : null
                }));

                if (response && response.channel_width_note && global.Toast
                        && typeof global.Toast.warning === 'function') {
                    global.Toast.warning(_('admin.wifi.widthDowngraded',
                        'Saved, but the channel width was narrowed to {w} MHz: {why}',
                        { w: response.channel_width, why: response.channel_width_note }));
                }

                if (global.InstantCache && global.InstantCache.invalidate) {
                    global.InstantCache.invalidate(WIFI_CACHE_KEY);
                    global.InstantCache.invalidate(WIFI_SWR_KEY);
                }

                if ((response && response.success) || networkErrorDuringPut) {
                    this._showReconnectionOverlay(ssid);

                    this._fetchQRCodeForOverlay(ssid, pendingQr ? pendingQr.content : null);

                    const reconnected = await this._pollHealthUntilReconnected();

                    if (reconnected) {
                        this._updateOverlayStatus(_('admin.wifi.reconnect.connected', 'Connected! Opening the admin panel...'), 'connected');
                        await new Promise(r => setTimeout(r, 1000));
                        window.location.href = this._adminPanelUrl();
                    } else {
                        this._showOverlayTimeout();
                    }
                } else {
                    throw new Error(response?.message || _('admin.wifi.updateFailed', 'Failed to update configuration'));
                }

            } catch (error) {
                GadnetLogger.error('Error updating WiFi configuration:', error);
                this.showWiFiConfigStatus(_('admin.wifi.updateFailedWith', 'Failed to update configuration: {error}', { error: window.extractError(error).message }), 'error', scope);
            }
        }

        _showReconnectionOverlay(ssid) {
            if (!document.getElementById('wifi-reconnect-styles')) {
                const style = document.createElement('style');
                style.id = 'wifi-reconnect-styles';
                style.textContent = `
                    .wifi-reconnect-overlay {
                        position: fixed; top: 0; left: 0; width: 100%; height: 100%;
                        background: rgba(0, 0, 0, 0.85); backdrop-filter: blur(8px);
                        z-index: 1001; display: flex; align-items: center; justify-content: center;
                    }
                    .wifi-reconnect-content {
                        background: var(--surface); border-radius: 16px; padding: 40px 32px;
                        max-width: 440px; width: 90%; text-align: center;
                        border: 1px solid var(--border-primary);
                    }
                    .wifi-reconnect-spinner {
                        width: 48px; height: 48px; margin: 0 auto 24px;
                        border: 4px solid var(--border-secondary);
                        border-top-color: var(--accent); border-radius: 50%;
                        animation: wifiReconnectSpin 1s linear infinite;
                    }
                    .wifi-reconnect-ssid-badge {
                        display: inline-block; padding: 6px 16px; margin: 12px 0 16px;
                        background: var(--accent-soft); color: var(--accent);
                        border-radius: 20px; font-weight: 600; font-size: 1.1rem;
                        border: 1px solid var(--accent-border);
                    }
                    .wifi-reconnect-dots::after {
                        content: ''; animation: wifiReconnectDots 1.5s steps(4, end) infinite;
                    }
                    @keyframes wifiReconnectSpin {
                        from { transform: rotate(0deg); } to { transform: rotate(360deg); }
                    }
                    @keyframes wifiReconnectDots {
                        0% { content: ''; } 25% { content: '.'; }
                        50% { content: '..'; } 75% { content: '...'; }
                    }
                `;
                document.head.appendChild(style);
            }

            const existing = document.getElementById('wifi-reconnect-overlay');
            if (existing) existing.remove();

            const overlay = document.createElement('div');
            overlay.id = 'wifi-reconnect-overlay';
            overlay.className = 'wifi-reconnect-overlay';

            const content = document.createElement('div');
            content.className = 'wifi-reconnect-content';

            const spinner = document.createElement('div');
            spinner.className = 'wifi-reconnect-spinner';
            content.appendChild(spinner);

            const title = document.createElement('h3');
            title.className = 'wifi-modal-title';
            title.textContent = _('admin.wifi.reconnect.title', 'Reconnecting to WiFi');
            content.appendChild(title);

            const badge = document.createElement('div');
            badge.className = 'wifi-reconnect-ssid-badge';
            badge.textContent = ssid;
            content.appendChild(badge);

            const status = document.createElement('p');
            status.id = 'wifi-reconnect-status';
            status.setAttribute('aria-live', 'polite');
            status.className = 'wifi-modal-status wifi-status-info';
            const statusText = document.createElement('span');
            statusText.textContent = _('admin.wifi.reconnect.restarting', 'Restarting WiFi service');
            const dots = document.createElement('span');
            dots.className = 'wifi-reconnect-dots';
            status.appendChild(statusText);
            status.appendChild(dots);
            content.appendChild(status);

            const instructions = document.createElement('p');
            instructions.className = 'wifi-modal-instructions';
            instructions.textContent = this._isHandheld()
                ? _('admin.wifi.reconnect.instructionsPhone',
                    'Open your Wi-Fi settings and join the new network on this phone now. This page continues by itself once you are back.')
                : _('admin.wifi.reconnect.instructions', 'Connect to the new WiFi network, then this page will reconnect automatically.');
            content.appendChild(instructions);

            const pinNotice = document.createElement('p');
            pinNotice.className = 'wifi-modal-instructions';
            pinNotice.textContent = _('admin.wifi.reconnect.pinNotice',
                'Phones use a different Wi-Fi address on each network, so after joining you will sign in once more (passkey or certificate PIN) and the router will move this phone to its admin address.');
            content.appendChild(pinNotice);

            const qrContainer = document.createElement('div');
            qrContainer.id = 'wifi-reconnect-qr';
            qrContainer.className = 'wifi-qr-container';
            content.appendChild(qrContainer);

            const fallback = document.createElement('div');
            fallback.id = 'wifi-reconnect-fallback';
            fallback.className = 'wifi-qr-fallback';
            content.appendChild(fallback);

            overlay.appendChild(content);
            document.body.appendChild(overlay);

            overlay.addEventListener('keydown', (e) => {
                if (e.key === 'Escape') {
                    e.preventDefault();
                    e.stopPropagation();
                }
            });

            const focusTrap = new FocusTrap(content);
            focusTrap.activate();
            this._reconnectFocusTrap = focusTrap;
        }

        _updateOverlayStatus(message, phase) {
            const status = document.getElementById('wifi-reconnect-status');
            if (!status) return;

            while (status.firstChild) status.removeChild(status.firstChild);

            const textSpan = document.createElement('span');
            textSpan.textContent = message;
            status.appendChild(textSpan);

            status.classList.remove('wifi-status-info', 'wifi-status-success');
            if (phase === 'connected') {
                status.classList.add('wifi-status-success');
                const spinner = document.querySelector('.wifi-reconnect-spinner');
                if (spinner) {
                    spinner.classList.add('wifi-reconnect-spinner--success');
                    spinner.textContent = '';
                }
            } else {
                status.classList.add('wifi-status-info');
                const dots = document.createElement('span');
                dots.className = 'wifi-reconnect-dots';
                status.appendChild(dots);
            }
        }

        _showOverlayTimeout() {
            const fallback = document.getElementById('wifi-reconnect-fallback');
            if (!fallback) return;

            const spinner = document.querySelector('.wifi-reconnect-spinner');
            if (spinner) spinner.style.display = 'none';

            this._updateOverlayStatus(_('admin.wifi.reconnect.timeout', 'Could not reconnect automatically.'), 'timeout');

            const link = document.createElement('a');
            link.href = this._adminPanelUrl();
            link.className = 'btn btn-primary wifi-reconnect-link';
            link.textContent = _('admin.wifi.reconnect.openPanel', 'Open Admin Panel');

            const hint = document.createElement('p');
            hint.className = 'wifi-modal-hint';
            hint.textContent = _('admin.wifi.reconnect.connectFirst', 'Make sure you are connected to the new WiFi network first.');

            while (fallback.firstChild) fallback.removeChild(fallback.firstChild);
            fallback.appendChild(link);
            fallback.appendChild(hint);
            fallback.classList.add('is-visible');
        }

        async _fetchQRCodeForOverlay(ssid, preRendered = null) {
            if (this._isHandheld()) return;
            try {
                const qrData = preRendered
                    ? { qr_image: preRendered }
                    : await this.admin.apiCall('/wifi/qr-code');
                if (!qrData || !qrData.qr_image) return;

                const container = document.getElementById('wifi-reconnect-qr');
                if (!container) return;

                const qrImg = document.createElement('img');
                qrImg.src = qrData.qr_image;
                qrImg.alt = _('admin.wifi.qrAltFor', 'WiFi QR code for {ssid}', { ssid });
                qrImg.className = 'wifi-qr-img wifi-qr-img--medium';
                while (container.firstChild) container.removeChild(container.firstChild);
                container.appendChild(qrImg);

                const label = document.createElement('p');
                label.className = 'wifi-modal-hint wifi-modal-hint--scan';
                label.textContent = _('admin.wifi.scanToConnect', 'Scan to connect');
                container.appendChild(label);

                container.classList.add('is-visible');
            } catch (e) {
                GadnetLogger.debug('QR code fetch skipped (connection may be down):', e);
            }
        }

        _isHandheld() {
            const ua = (global.navigator && global.navigator.userAgent) || '';
            return /Android|iPhone|iPad|iPod|Mobile/i.test(ua);
        }

        _adminPanelUrl() {
            const host = global.location.hostname.replace(/^setup\./, 'admin.');
            const port = global.location.port ? ':' + global.location.port : '';
            return global.location.protocol + '//' + host + port + '/admin/';
        }

        _pingDeviceRecognition() {
            if (!this._deviceRecognizeUrl) return;
            const img = new Image();
            img.src = this._deviceRecognizeUrl + '?t=' + Date.now();
        }

        async _pollHealthUntilReconnected() {
            const MAX_ATTEMPTS = 150;
            const POLL_INTERVAL_MS = 2000;
            const FETCH_TIMEOUT_MS = 5000;
            const INITIAL_DELAY_MS = 3000;

            let wokeByOnline = null;
            const onOnline = () => { if (wokeByOnline) wokeByOnline(); };
            global.addEventListener('online', onOnline);
            const sleepOrOnline = (ms) => new Promise(r => {
                const t = setTimeout(() => { wokeByOnline = null; r(); }, ms);
                wokeByOnline = () => { clearTimeout(t); wokeByOnline = null; r(); };
            });

            try {
            await sleepOrOnline(INITIAL_DELAY_MS);

            for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
                if (attempt <= 5) {
                    this._updateOverlayStatus(_('admin.wifi.reconnect.restarting', 'Restarting WiFi service'), 'restarting');
                } else if (attempt <= 30) {
                    this._updateOverlayStatus(_('admin.wifi.reconnect.waiting', 'Waiting for connection'), 'waiting');
                } else {
                    this._updateOverlayStatus(_('admin.wifi.reconnect.joinNow', 'Waiting for you to join the new network'), 'waiting');
                }

                this._pingDeviceRecognition();
                try {
                    const controller = new AbortController();
                    const timeout = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

                    const resp = await fetch('/health', { signal: controller.signal });
                    clearTimeout(timeout);

                    if (resp.ok) {
                        return true;
                    }
                } catch (e) {
                }

                if (attempt < MAX_ATTEMPTS) {
                    await sleepOrOnline(POLL_INTERVAL_MS);
                }
            }

            return false;
            } finally {
                global.removeEventListener('online', onOnline);
            }
        }

        showWiFiConfigStatus(message, type, scope) {
            const statusDiv = (scope || document).querySelector('#wifi-config-status');
            if (!statusDiv) return;

            statusDiv.textContent = message;
            statusDiv.style.display = 'block';

            statusDiv.classList.remove(
                'wifi-status-pill--connected',
                'wifi-status-pill--failed',
                'wifi-status-pill--pending',
            );
            statusDiv.classList.add('wifi-status-pill');
            if (type === 'success') {
                statusDiv.classList.add('wifi-status-pill--connected');
            } else if (type === 'error') {
                statusDiv.classList.add('wifi-status-pill--failed');
            } else {
                statusDiv.classList.add('wifi-status-pill--pending');
            }
        }

        async showWiFiQRCodeModal(ssid) {
            let qrData;
            try {
                qrData = await this.admin.apiCall('/wifi/qr-code');
            } catch (err) {
                GadnetLogger.error('Failed to fetch WiFi QR code:', err);
                const info = window.extractError ? window.extractError(err) : {};
                const notConfigured = (err && err.status === 404)
                    || /not configured/i.test(info.message || '');
                const msg = notConfigured
                    ? _('admin.wifi.qr.notConfigured', 'Configure WiFi first (set an SSID and password), then generate the QR code.')
                    : _('admin.wifi.qr.failed', 'Could not generate the WiFi QR code. Please try again.');
                if (window.Toast && typeof window.Toast.info === 'function') {
                    notConfigured ? window.Toast.info(msg) : window.Toast.error(msg);
                }
                return;
            }

            if (!qrData || !qrData.qr_image) {
                if (window.Toast && typeof window.Toast.info === 'function') {
                    window.Toast.info(_('admin.wifi.qr.configureFirst', 'Configure WiFi first to generate a QR code.'));
                }
                return;
            }

            const modal = document.createElement('div');
            modal.className = 'wifi-modal-overlay';

            const content = document.createElement('div');
            content.className = 'wifi-modal-content';

            const title = document.createElement('h3');
            title.id = 'qr-modal-title';
            title.className = 'wifi-modal-title';
            title.textContent = _('admin.wifi.qr.title', 'WiFi Network Ready');
            content.appendChild(title);

            const subtitle = document.createElement('p');
            subtitle.className = 'wifi-modal-subtitle';
            subtitle.textContent = _('admin.wifi.qr.subtitle', 'Scan to connect to "{ssid}"', { ssid: qrData.ssid });
            content.appendChild(subtitle);

            const qrImg = document.createElement('img');
            qrImg.src = qrData.qr_image;
            qrImg.alt = _('admin.wifi.qrAltFor', 'WiFi QR code for {ssid}', { ssid: qrData.ssid });
            qrImg.className = 'wifi-qr-img wifi-qr-img--large';
            content.appendChild(qrImg);

            const urlInfo = document.createElement('p');
            urlInfo.className = 'wifi-url-info';
            urlInfo.textContent = _('admin.wifi.qr.adminPanel', 'Admin panel: {url}', { url: `${window.location.origin}/admin/` });
            content.appendChild(urlInfo);

            const doneBtn = document.createElement('button');
            doneBtn.className = 'btn wifi-done-btn';
            doneBtn.textContent = _('admin.wifi.qr.done', 'Done');
            content.appendChild(doneBtn);

            modal.appendChild(content);
            document.body.appendChild(modal);

            modal.setAttribute('role', 'dialog');
            modal.setAttribute('aria-modal', 'true');
            modal.setAttribute('aria-labelledby', 'qr-modal-title');

            const focusTrap = new FocusTrap(content);
            focusTrap.activate();
            this.admin.activeFocusTraps.set(modal, focusTrap);

            doneBtn.addEventListener('click', () => {
                this.admin.closeModalWithFocusTrap(modal, focusTrap);
            });
            modal.addEventListener('click', (e) => {
                if (e.target === modal) {
                    this.admin.closeModalWithFocusTrap(modal, focusTrap);
                }
            });
            this.admin.addEscapeKeyHandler(modal, focusTrap);
            doneBtn.focus();
        }
    }

    global.AdminWiFi = AdminWiFi;
})(typeof window !== 'undefined' ? window : this);
