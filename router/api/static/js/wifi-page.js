'use strict';

(function () {
    const WIFI_STATUS_RETRY_DELAYS = [800, 1500, 3000, 6000, 10000];
    const WIFI_CACHE_KEY = 'wifi:config';
    const WIFI_SWR_KEY = 'wifi:status:resp';
    const WIFI_STATIONS_SWR_KEY = 'wifi:stations:resp';

    function el(id) {
        return document.getElementById(id);
    }

    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    function _fmtDateTime(value) {
        if (!value) return '';
        const fmt = window.GadnetFormat;
        if (fmt && typeof fmt.dateTime === 'function') {
            return fmt.dateTime(value, { dateStyle: 'medium', timeStyle: 'medium' });
        }
        try { return new Date(value).toISOString(); } catch (_e) { return String(value); }
    }

    function _isTransientWifiError(error) {
        if (!error) return false;
        if (error.status === 503) return true;
        const msg = (error.message || '').toLowerCase();
        return /timeout|networkerror|failed to fetch/.test(msg);
    }

    function _sleep(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    function _mockOn() {
        return !!(window.MockDataService && window.MockDataService.useMockData);
    }

    async function fetchWifiStatusWithRetry(force) {
        if (_mockOn()) {
            return window.MockDataService.fetch('wifi', '/wifi/status');
        }
        let lastError;
        for (let attempt = 0; attempt <= WIFI_STATUS_RETRY_DELAYS.length; attempt++) {
            try {
                return await window.APIClient.get('/wifi/status', {
                    silentError: true,
                    swrKey: WIFI_SWR_KEY,
                    swrForce: force,
                });
            } catch (error) {
                lastError = error;
                if (!_isTransientWifiError(error)) throw error;
                if (attempt === WIFI_STATUS_RETRY_DELAYS.length) throw error;
                await _sleep(WIFI_STATUS_RETRY_DELAYS[attempt]);
            }
        }
        throw lastError;
    }

    function _row(labelText, valueEl) {
        const row = document.createElement('div');
        row.className = 'wifi-setting';
        const label = document.createElement('dt');
        label.textContent = labelText;
        const value = document.createElement('dd');
        value.appendChild(valueEl);
        row.appendChild(label);
        row.appendChild(value);
        return row;
    }

    function _textValue(text, extraClass) {
        const span = document.createElement('span');
        span.className = 'wifi-row__value' + (extraClass ? ' ' + extraClass : '');
        span.textContent = text;
        return span;
    }

    function _pill(text, variant) {
        const span = document.createElement('span');
        span.className = 'wifi-status-pill wifi-status-pill--' + variant;
        span.textContent = text;
        return span;
    }

    function _renderBanner(message, variant) {
        const banner = document.createElement('div');
        banner.className = 'wifi-banner wifi-banner--' + variant + ' wifi-banner--with-bottom-margin';
        banner.textContent = message;
        return banner;
    }

    function _renderStatus(payload) {
        const container = document.createElement('div');

        const data = (payload && payload.status && typeof payload.status === 'object')
            ? payload.status
            : payload;

        const editButton = el('wifi-page-edit-current');
        if (editButton) {
            editButton.disabled = !(data && !data.error && data.ssid
                && data.mode !== 'setup_ap' && (data.config_exists || data.service_active));
        }

        if (data && data.error) {
            container.appendChild(_renderBanner(String(data.error), 'error'));
            return container;
        }

        if (data && data.mode === 'setup_ap') {
            container.appendChild(_renderBanner(
                _('wifi.setupApActive', 'Setup AP active. Configure your main WiFi network.'),
                'warning'
            ));
        } else if (data && !data.service_active && !data.config_exists) {
            container.appendChild(_renderBanner(
                _('wifi.notConfigured', 'WiFi has not been configured yet.'),
                'info'
            ));
        }

        const serviceActive = !!(data && data.service_active);
        
        const tbody = document.createElement('dl');
        tbody.className = 'wifi-settings-grid';

        tbody.appendChild(_row(
            _('wifi.service', 'Service'),
            _pill(
                serviceActive ? _('wifi.active', 'Active') : _('wifi.inactive', 'Inactive'),
                serviceActive ? 'connected' : 'failed'
            )
        ));

        if (data && data.ssid) {
            tbody.appendChild(_row(_('wifi.ssid', 'SSID'), _textValue(data.ssid)));
        }

        if (data && Number.isInteger(data.channel)) {
            tbody.appendChild(_row(
                _('wifi.channel', 'Channel'),
                _textValue(String(data.channel))
            ));
        }

        const band = (data && data.band)
            || (data && Number.isInteger(data.channel)
                ? (data.channel <= 14 ? '2.4 GHz' : '5 GHz')
                : null);
        if (band) {
            tbody.appendChild(_row(_('wifi.band', 'Band'), _textValue(band)));
        }

        const width = data && (data.effective_channel_width || data.channel_width);
        if (width && width !== 'auto') {
            let widthText = width + ' MHz';
            if (data.channel_width && data.channel_width !== 'auto'
                    && data.channel_width !== width) {
                widthText += ' ' + _('wifi.widthRequested', '(requested {w} MHz)')
                    .replace('{w}', data.channel_width);
            }
            tbody.appendChild(_row(
                _('wifi.channelWidth', 'Channel width'), _textValue(widthText)));
        }

        if (band && data && typeof data.wifi6_11ax === 'boolean') {
            const is5 = String(band).indexOf('5') === 0;
            const standard = data.wifi6_11ax
                ? _('wifi.standard.ax', 'WiFi 6 (802.11ax)')
                : (is5
                    ? _('wifi.standard.ac', 'WiFi 5 (802.11ac)')
                    : _('wifi.standard.n', 'WiFi 4 (802.11n)'));
            tbody.appendChild(_row(
                _('wifi.standard', 'WiFi standard'), _textValue(standard)));
        }

        if (data && data.security_mode) {
            tbody.appendChild(_row(
                _('wifi.security', 'Security'),
                _textValue(data.security_mode)
            ));
        }

        if (data && data.pmf_mode) {
            tbody.appendChild(_row(
                _('wifi.pmf', 'Management frame protection'),
                _textValue(data.pmf_mode)
            ));
        }

        if (data && data.tx_power_dbm) {
            tbody.appendChild(_row(
                _('wifi.txPower', 'Transmit power'),
                _textValue(data.tx_power_dbm + ' dBm')
            ));
        }

        if (data && typeof data.wmm_enabled === 'boolean') {
            tbody.appendChild(_row(
                _('wifi.wmm', 'WMM / QoS'),
                _textValue(data.wmm_enabled
                    ? _('common.enabled', 'Enabled')
                    : _('common.disabled', 'Disabled'))
            ));
        }

        if (data && data.country_code) {
            tbody.appendChild(_row(
                _('wifi.country', 'Regulatory domain'),
                _textValue(data.country_code)
            ));
        }

        if (data && typeof data.hidden === 'boolean') {
            tbody.appendChild(_row(
                _('wifi.hidden', 'Hidden network'),
                _textValue(data.hidden ? _('common.yes', 'Yes') : _('common.no', 'No'))
            ));
        }

        if (data) {
            const clientsEl = document.createElement('span');
            if (data.connected_clients_error
                || data.connected_clients === null
                || data.connected_clients === undefined) {
                clientsEl.className = 'wifi-row__value--danger';
                clientsEl.textContent = _('wifi.clientsNA', 'N/A');
                clientsEl.title = _('wifi.clientsErrorTitle', 'Unable to retrieve connected devices count');
            } else {
                const count = data.connected_clients;
                clientsEl.className = 'wifi-row__value--info';
                clientsEl.textContent = count === 1
                    ? _('wifi.oneClient', '1 device')
                    : (count + ' ' + _('wifi.devices', 'devices'));
            }
            tbody.appendChild(_row(_('wifi.connected', 'Connected'), clientsEl));
        }

        if (data && data.last_modified) {
            tbody.appendChild(_row(
                _('wifi.lastModified', 'Last modified'),
                _textValue(_fmtDateTime(data.last_modified))
            ));
        }

        if (data && data.modified_by) {
            tbody.appendChild(_row(
                _('wifi.modifiedBy', 'Modified by'),
                _textValue(data.modified_by)
            ));
        }

        container.appendChild(tbody);
        return container;
    }

    async function _appendQrSection(container, d) {
        const sharing = el('wifi-page-sharing');
        const card = el('wifi-sharing-card');
        if (!sharing || !card) return;
        sharing.replaceChildren();
        card.hidden = !d || !d.ssid || d.mode === 'setup_ap'
            || !(d.config_exists || d.service_active);
        if (card.hidden) return;
        const qrSection = document.createElement('div');
        qrSection.className = 'wifi-sharing';
        const qrPlaceholder = document.createElement('p');
        qrPlaceholder.className = 'description';
        qrPlaceholder.textContent = _('wifi.qrLoading', 'Loading QR code...');
        qrSection.appendChild(qrPlaceholder);
        const details = document.createElement('div');
        details.className = 'wifi-sharing-details';
        const ssid = document.createElement('p');
        ssid.textContent = 'SSID: ' + d.ssid;
        details.appendChild(ssid);
        const controls = document.createElement('div');
        controls.className = 'wifi-password-controls';
        const label = document.createElement('strong');
        label.textContent = _('wifi.passwordLabel', 'Password') + ':';
        const btnReveal = document.createElement('button');
        btnReveal.id = 'btn-reveal-wifi-password';
        btnReveal.type = 'button';
        btnReveal.className = 'btn btn-secondary btn-sm';
        btnReveal.textContent = _('wifi.revealPassword', 'Reveal');
        btnReveal.setAttribute('aria-controls', 'wifi-password-display');
        btnReveal.setAttribute('aria-expanded', 'false');
        const passDisplay = document.createElement('span');
        passDisplay.id = 'wifi-password-display';
        passDisplay.className = 'wifi-password-value';
        passDisplay.hidden = true;
        controls.append(label, btnReveal, passDisplay);
        details.appendChild(controls);
        qrSection.appendChild(details);
        sharing.appendChild(qrSection);

        btnReveal.addEventListener('click', async () => {
            if (!passDisplay.hidden) {
                passDisplay.textContent = '';
                passDisplay.hidden = true;
                btnReveal.textContent = _('wifi.revealPassword', 'Reveal');
                btnReveal.setAttribute('aria-expanded', 'false');
                return;
            }
            btnReveal.disabled = true;
            try {
                const res = await window.APIClient.get('/wifi/password', { silentError: true });
                if (!qrSection.isConnected) return;
                passDisplay.textContent = res.password;
                passDisplay.hidden = false;
                btnReveal.textContent = _('wifi.hidePassword', 'Hide');
                btnReveal.setAttribute('aria-expanded', 'true');
            } catch (_err) {
                if (window.Toast) window.Toast.error(_('wifi.fetchPasswordFailed', 'Failed to fetch password.'));
            } finally {
                btnReveal.disabled = false;
            }
        });

        try {
            const qrData = await window.APIClient.get('/wifi/qr-code', { silentError: true });
            if (!container.isConnected || !qrSection.isConnected) return;
            const img = document.createElement('img');
            img.src = qrData.qr_image;
            img.alt = _('wifi.qrAlt', 'WiFi QR Code');
            img.className = 'wifi-sharing-qr';
            qrPlaceholder.replaceWith(img);
        } catch (_qrErr) {
            qrPlaceholder.textContent = _('wifi.qrUnavailable', 'QR code unavailable. You can still reveal the password.');
        }
    }

    async function loadStatus(force = false) {
        const status = el('wifi-page-status');
        const errorBox = el('wifi-error');
        const errorDetail = el('wifi-error-detail');
        if (errorBox) errorBox.hidden = true;
        const sharing = el('wifi-page-sharing');
        const sharingCard = el('wifi-sharing-card');
        if (sharing) sharing.replaceChildren();
        if (sharingCard) sharingCard.hidden = true;

        let painted = false;
        if (status && !_mockOn() && window.InstantCache) {
            const paint = (cached, meta) => {
                status.replaceChildren(_renderStatus(cached));
                if (window.PageFreshness) window.PageFreshness.markFrom(meta);
            };
            painted = window.InstantCache.hydrate(WIFI_CACHE_KEY, paint);
            if (!painted) {
                painted = window.InstantCache.hydrate(WIFI_SWR_KEY, paint);
            }
        }

        try {
            const data = await fetchWifiStatusWithRetry(force);
            const d = (data && data.status && typeof data.status === 'object')
                ? data.status
                : data;
            if (status) {
                const container = _renderStatus(data);
                status.replaceChildren(container);
                painted = true;
                _appendQrSection(container, d);
            }
            if (!_mockOn() && window.InstantCache && d && !d.error) {
                window.InstantCache.store(WIFI_CACHE_KEY, d);
            }
            if (window.PageFreshness) window.PageFreshness.mark();
        } catch (err) {
            if (status && !painted) status.replaceChildren();
            if (window.PageFreshness) window.PageFreshness.markFailed();
            const parsed = window.extractError
                ? window.extractError(err).message
                : (err && err.message) || String(err);
            if (errorDetail) errorDetail.textContent = parsed;
            if (errorBox) errorBox.hidden = false;
            if (window.Toast) {
                window.Toast.error(
                    _('wifi.statusFailed', 'Failed to load WiFi status.') +
                        ' ' + parsed
                );
            }
        }
    }

    function _signalLabel(dbm) {
        if (dbm == null) { return ''; }
        if (dbm >= -55) { return _('wifi.signalExcellent', 'Excellent'); }
        if (dbm >= -67) { return _('wifi.signalGood', 'Good'); }
        if (dbm >= -75) { return _('wifi.signalFair', 'Fair'); }
        return _('wifi.signalWeak', 'Weak');
    }

    function _stationCell(labelText, value) {
        const cell = document.createElement('div');
        cell.className = 'wifi-station__cell';
        const label = document.createElement('span');
        label.className = 'wifi-station__cell-label';
        label.textContent = labelText;
        const val = document.createElement('span');
        val.className = 'wifi-station__cell-value';
        val.textContent = value;
        cell.appendChild(label);
        cell.appendChild(val);
        return cell;
    }

    function _stationRow(s) {
        const row = document.createElement('div');
        row.className = 'wifi-station';

        const idCol = document.createElement('div');
        idCol.className = 'wifi-station__id';
        const dot = document.createElement('span');
        dot.className = 'status-dot';
        dot.setAttribute('data-state', s.is_online === false ? 'error' : 'ok');
        dot.title = s.is_online === false
            ? _('wifi.offline', 'Offline')
            : _('wifi.online', 'Online');
        idCol.appendChild(dot);
        const nameWrap = document.createElement('div');
        nameWrap.className = 'wifi-station__identity';
        const name = document.createElement('span');
        name.className = 'wifi-station__name';
        name.textContent = window.GadnetDeviceLabel
            ? window.GadnetDeviceLabel.label(s)
            : (s.name || (s.hostname && s.hostname !== 'unknown' ? s.hostname : (s.mac || '-')));
        const mac = document.createElement('span');
        mac.className = 'wifi-station__mac';
        mac.textContent = s.mac || '';
        nameWrap.appendChild(name);
        nameWrap.appendChild(mac);
        idCol.appendChild(nameWrap);
        row.appendChild(idCol);

        row.appendChild(_stationCell(
            _('wifi.ipAddress', 'IP address'),
            s.ip_address || '-'
        ));

        row.appendChild(_stationCell(
            _('wifi.network', 'Network'),
            s.ssid || s.network || '-'
        ));

        let signalText = '-';
        if (s.signal_dbm != null) {
            const lbl = _signalLabel(s.signal_dbm);
            signalText = s.signal_dbm + ' dBm' + (lbl ? ' · ' + lbl : '');
        }
        row.appendChild(_stationCell(_('wifi.signal', 'Signal'), signalText));

        let lastSeenText;
        if (s.is_online !== false) {
            lastSeenText = _('wifi.lastSeenNow', 'Now');
        } else {
            lastSeenText = s.last_seen
                ? _fmtDateTime(s.last_seen)
                : _('wifi.offline', 'Offline');
        }
        row.appendChild(_stationCell(_('wifi.lastSeen', 'Last seen'), lastSeenText));

        const zoneCol = document.createElement('div');
        zoneCol.className = 'wifi-station__cell';
        const zoneLabel = document.createElement('span');
        zoneLabel.className = 'wifi-station__cell-label';
        zoneLabel.textContent = _('wifi.zone', 'Zone');
        const badge = document.createElement('span');
        const zone = s.zone || 'isolation';
        badge.className = 'wifi-zone-badge zone-type-' + zone;
        badge.textContent = zone;
        zoneCol.appendChild(zoneLabel);
        zoneCol.appendChild(badge);
        row.appendChild(zoneCol);

        return row;
    }

    function _renderStations(payload) {
        const container = el('wifi-stations');
        const empty = el('wifi-stations-empty');
        if (!container) { return; }
        const stations = (payload && Array.isArray(payload.stations))
            ? payload.stations
            : (Array.isArray(payload) ? payload : []);
        container.replaceChildren();
        if (empty) { empty.hidden = stations.length > 0; }
        stations.forEach(function (s) { container.appendChild(_stationRow(s)); });
    }

    function loadStations(force = false) {
        const container = el('wifi-stations');
        const empty = el('wifi-stations-empty');
        const error = el('wifi-stations-error');
        if (error) error.hidden = true;
        if (!_mockOn()) {
            window.InstantCache?.hydrate(WIFI_STATIONS_SWR_KEY, _renderStations, { storage: 'session' });
        }
        const p = _mockOn()
            ? window.MockDataService.fetch('wifi-stations', '/wifi/stations')
            : APIClient.get('/wifi/stations', {
                silentError: true,
                swrKey: WIFI_STATIONS_SWR_KEY,
                swrStorage: 'session',
                swrForce: force,
            });
        return p
            .then(function (data) { _renderStations(data); })
            .catch(function () {
                if (container) container.querySelectorAll('.skeleton-card-content').forEach(node => node.remove());
                if (empty) empty.hidden = true;
                if (error) error.hidden = false;
            });
    }

    function openWiFiSettings(editCurrent = false) {
        if (typeof window.openWiFiConfigModal !== 'function') {
            if (window.Toast) {
                window.Toast.error(_('wifi.bridgeNotLoaded', 'WiFi configuration module is not loaded.'));
            }
            return;
        }
        window.openWiFiConfigModal({ editCurrent, createNew: !editCurrent, onClose: () => loadStatus(true) });
    }

    let refreshPending = false;
    async function refreshAll() {
        if (refreshPending) return;
        refreshPending = true;
        const button = el('wifi-page-refresh');
        if (button) { button.disabled = true; button.setAttribute('aria-busy', 'true'); }
        try {
            await Promise.all([loadStatus(true), loadStations(true)]);
        } finally {
            refreshPending = false;
            if (button) { button.disabled = false; button.removeAttribute('aria-busy'); }
        }
    }

    function init() {
        const editButton = el('wifi-page-edit-current');
        if (editButton) editButton.addEventListener('click', () => openWiFiSettings(true));
        const refreshBtn = el('wifi-page-refresh');
        if (refreshBtn) refreshBtn.addEventListener('click', refreshAll);
        document.querySelectorAll('[data-open-wifi-modal]').forEach((link) => {
            link.addEventListener('click', (ev) => {
                ev.preventDefault();
                openWiFiSettings();
            });
        });
        loadStatus();
        loadStations();
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('wifi', init);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
