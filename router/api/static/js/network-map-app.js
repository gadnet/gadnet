'use strict';

function _nmZoneCssKey(zone) {
    if (typeof ConfigOptions !== 'undefined' && ConfigOptions.zoneCssKey) {
        return ConfigOptions.zoneCssKey(zone);
    }
    return zone === 'isolation' ? 'isolated' : (zone || 'unknown');
}

const NetworkMapAppI18n = Object.freeze({
    _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }
});

window.NetworkMapApp = {
    networkMap: null,
    deviceEditor: null,
    connectionBuilder: null,
    _wiredConnectionBuilder: null,
    deviceContextMenu: null,
    reachability: null,
    isInitialized: false,
    currentView: 'map',
    selectedDeviceIndex: undefined,
    _cleanupHandlers: [],
    _spaCleanupListener: null,
    _beforeUnloadHandler: null,
    _authTimeoutId: null,

    cleanup() {
        if (this._authTimeoutId) {
            clearTimeout(this._authTimeoutId);
            this._authTimeoutId = null;
        }
        for (const handler of this._cleanupHandlers) {
            try { handler(); } catch (e) { }
        }
        this._cleanupHandlers = [];
        this.isInitialized = false;
        document.body.classList.remove('network-map-active');
        this._settingsListenersSetup = false;
        if (this.reachability) {
            try { this.reachability.destroy(); } catch (e) { }
            this.reachability = null;
        }
        if (this.networkMap && typeof this.networkMap.destroy === 'function') {
            try { this.networkMap.destroy(); } catch (e) { }
        }
        this.networkMap = null;

        window.GadnetLazy?.forgetModule?.('connection-builder', this);
        window.GadnetLazy?.forgetModule?.('device-context-menu', this);
        for (const key of ['deviceEditor', 'connectionBuilder', 'deviceContextMenu', 'firewallTerminal']) {
            const mod = this[key];
            if (mod) {
                try {
                    if (typeof mod.destroy === 'function') mod.destroy();
                    else if (typeof mod.close === 'function') mod.close();
                } catch (e) { }
            }
            this[key] = null;
        }
        this._wiredConnectionBuilder = null;
        if (typeof DebugLogger !== 'undefined') {
            DebugLogger.log('[NetworkMap] Application cleaned up.');
        }
    },

    async init() {
        if (this.isInitialized) return;
        document.body.classList.add('network-map-active');

        if (!this._spaCleanupListener) {
            this._spaCleanupListener = (e) => {
                if (e.detail && e.detail.page !== 'network-map') {
                    this.cleanup();
                }
            };
            window.addEventListener('admin:page-ready', this._spaCleanupListener);
        }

        const _perf = (typeof window !== 'undefined') ? window.perfTracer : null;
        if (_perf) _perf.mark('network_map_init_start');

        try {
            this.showLoading(NetworkMapAppI18n._('networkMap.loading.initializing', 'Initializing network map...'));

            await this.waitForAuth();

            if (!window.GadnetAuth || !window.GadnetAuth.user) {
                throw new Error('Authentication verification failed - user not loaded');
            }

            await this.initializeComponents();

            if (_perf) {
                _perf.mark('network_map_components_ready');
                _perf.measure('time_to_data_ready', 'network_map_init_start', 'network_map_components_ready');
            }

            this.setupEventListeners();

            this._wireConnectionsBus();

            this.setupKeyboardShortcuts();

            this.setupNetworkStatusListeners();

            if (!this._beforeUnloadHandler) {
                this._beforeUnloadHandler = () => this.cleanup();
                window.addEventListener('beforeunload', this._beforeUnloadHandler);
            }

            this.isInitialized = true;

            this.hideLoading();

            this.announceStatus(t('networkMap.announce.mapLoaded'));

            if (_perf) {
                _perf.mark('network_map_dom_ready');
                _perf.measure('time_to_interactive', 'network_map_init_start', 'network_map_dom_ready');
            }

            DebugLogger.log('[NetworkMap] Application initialized successfully');

        } catch (error) {
            console.error('[NetworkMap] Failed to initialize:', error);

            this.hideLoading();

            const isAuthError = error.message.includes('Authentication') ||
                                error.message.includes('auth');

            if (isAuthError) {
                this.announceError(t('networkMap.announce.authFailed'));
                this.showError(NetworkMapAppI18n._('networkMap.error.authFailedLink', 'Authentication failed. Please <a href="/login">log in</a> and try again.'));
            } else {
                this.announceError(t('networkMap.announce.loadFailed'));
                this.showError(NetworkMapAppI18n._('networkMap.error.initFailed', 'Failed to initialize network map. Please refresh the page.'));
            }
        }
    },

    registerCleanup(handler) {
        this._cleanupHandlers.push(handler);
    },

    async waitForAuth() {
        const TIMEOUT_MS = 15000;
        const INITIAL_BACKOFF_MS = 100;
        const MAX_BACKOFF_MS = 1000;

        return new Promise((resolve, reject) => {
            const startTime = Date.now();
            let backoff = INITIAL_BACKOFF_MS;

            const checkAuth = async () => {
                if (Date.now() - startTime > TIMEOUT_MS) {
                    reject(new Error('Authentication timeout: service not ready within 15 seconds'));
                    return;
                }

                try {
                    if (typeof SharedAuthService === 'undefined') {
                        scheduleNextCheck();
                        return;
                    }

                    if (!window.GadnetAuth) {
                        scheduleNextCheck();
                        return;
                    }

                    if (!window.GadnetAuth.user && typeof window.GadnetAuth.checkAuth === 'function') {
                        try {
                            await window.GadnetAuth.checkAuth();
                        } catch (e) {
                            console.warn('[NetworkMap] Failed to load user:', e);
                        }
                    } else if (typeof window.GadnetAuth === 'function' && typeof window.GadnetAuth.init === 'function') {
                        try {
                            await window.GadnetAuth.init();
                        } catch (e) {
                            console.warn('[NetworkMap] Failed to initialise auth:', e);
                        }
                    }

                    if (!window.GadnetAuth.user) {
                        scheduleNextCheck();
                        return;
                    }

                    const validationError = this.validateUserObject(window.GadnetAuth.user);
                    if (validationError) {
                        reject(new Error(`Authentication failed: ${validationError}`));
                        return;
                    }

                    const roleError = this.verifyUserRole(window.GadnetAuth.user);
                    if (roleError) {
                        reject(new Error(`Authorization failed: ${roleError}`));
                        return;
                    }

                    const sessionValid = await this.verifySessionValid();
                    if (!sessionValid) {
                        reject(new Error('Session verification failed: session may have expired'));
                        return;
                    }

                    DebugLogger.log('[NetworkMap] Authentication verified successfully');
                    resolve();
                } catch (e) {
                    console.error('[NetworkMap] Auth check error:', e);
                    scheduleNextCheck();
                }
            };

            const scheduleNextCheck = () => {
                if (!this.isInitialized && !this._cleanupHandlers.length) {
                    if (this._authTimeoutId) {
                        clearTimeout(this._authTimeoutId);
                        this._authTimeoutId = null;
                    }
                }
                this._authTimeoutId = setTimeout(checkAuth, backoff);
                backoff = Math.min(backoff * 2, MAX_BACKOFF_MS);
            };

            checkAuth();
        });
    },

    validateUserObject(user) {
        if (!user) {
            return 'User object is null or undefined';
        }

        const requiredFields = ['username'];
        for (const field of requiredFields) {
            if (!user[field]) {
                return `Missing required field: ${field}`;
            }
        }

        return null;
    },

    verifyUserRole(user) {
        if (!user) {
            return 'User object is null';
        }

        const allowedRoles = ['admin', 'viewer', 'superadmin'];
        const userRoles = user.roles || [];

        const hasAllowedRole = userRoles.some(role =>
            allowedRoles.includes(role.toLowerCase())
        );

        if (!hasAllowedRole) {
            return `Insufficient permissions: requires admin or viewer role`;
        }

        return null;
    },

    async verifySessionValid() {
        try {
            if (typeof SharedAuthService !== 'undefined' && SharedAuthService.getInstance) {
                const authService = SharedAuthService.getInstance();
                if (authService && typeof authService.isAuthenticated === 'function') {
                    return await authService.isAuthenticated();
                }
            }

            if (window.GadnetAuth && window.GadnetAuth.user) {
                return true;
            }

            return false;
        } catch (e) {
            console.warn('[NetworkMap] Session verification error:', e);
            return false;
        }
    },

    async initializeComponents() {
        if (window.VMConfig && typeof VMConfig.loadFromApi === 'function') {
            try {
                await VMConfig.loadFromApi();
            } catch (e) {
                console.warn('[NetworkMap] VMConfig.loadFromApi() failed, using static fallback:', e);
            }
        }

        const canvasContainer = document.querySelector('.network-map-canvas-container');
        if (canvasContainer) {
            this.networkMap = new NetworkMap(canvasContainer);

            this.networkMap.on('deviceSelected', this.handleDeviceSelected.bind(this));
            this.networkMap.on('deviceDeselected', () => this.reachability?.hide());

            const reachPanel = document.getElementById('reach-panel');
            if (reachPanel && typeof window.NetworkMapReachability === 'function') {
                this.reachability = new window.NetworkMapReachability({
                    networkMap: this.networkMap,
                    panel: reachPanel,
                    announce: (message) => this.announceStatus(message)
                });
            }
            this.networkMap.on('contextMenu', this.handleContextMenu.bind(this));
            this.networkMap.on('loading', this.handleMapLoading.bind(this));
            this.networkMap.on('error', this.handleMapError.bind(this));
        }

        await this.initializeZoneFilter();

        this.setupDeviceList();

        if (this.networkMap) {
            await this.networkMap.loadNetworkMap();
        }
    },

    async initializeZoneFilter() {
        if (typeof ConfigOptions !== 'undefined') {
            try {
                await ConfigOptions.populateSelect('map-menu-zone', 'zones', {
                    includeAll: true,
                    allLabel: NetworkMapAppI18n._('networkMap.filter.allZones', 'All Zones')
                });
            } catch (error) {
                console.warn('[NetworkMap] Failed to populate zone filter:', error);
            }
        }
    },

    setupMapMenu() {
        const menuBtn = document.getElementById('map-menu-btn');
        const menuDropdown = document.getElementById('map-menu-dropdown');

        if (!menuBtn || !menuDropdown) return;

        menuBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            this.toggleMapMenu();
        });

        const outsideClickHandler = (e) => {
            if (!menuDropdown.contains(e.target) && !menuBtn.contains(e.target)) {
                this.closeMapMenu();
            }
        };
        document.addEventListener('click', outsideClickHandler);
        this.registerCleanup(() => document.removeEventListener('click', outsideClickHandler));

        menuDropdown.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                this.closeMapMenu();
                menuBtn.focus();
            }
        });

        this.setupMapMenuFilters();

        this.setupMapMenuLayers();

        this.setupMapMenuActions();
    },

    toggleMapMenu() {
        const menuBtn = document.getElementById('map-menu-btn');
        const menuDropdown = document.getElementById('map-menu-dropdown');

        if (!menuBtn || !menuDropdown) return;

        const isExpanded = menuBtn.getAttribute('aria-expanded') === 'true';

        if (isExpanded) {
            this.closeMapMenu();
        } else {
            this.openMapMenu();
        }
    },

    openMapMenu() {
        const menuBtn = document.getElementById('map-menu-btn');
        const menuDropdown = document.getElementById('map-menu-dropdown');

        if (!menuBtn || !menuDropdown) return;

        menuBtn.setAttribute('aria-expanded', 'true');
        menuDropdown.classList.remove('hidden');
        menuDropdown.setAttribute('aria-hidden', 'false');

        const firstInput = menuDropdown.querySelector('input, select, button');
        firstInput?.focus();

        this.announceStatus(t('networkMap.announce.menuOpened'));
    },

    closeMapMenu() {
        const menuBtn = document.getElementById('map-menu-btn');
        const menuDropdown = document.getElementById('map-menu-dropdown');

        if (!menuBtn || !menuDropdown) return;

        const wasOpen = menuBtn.getAttribute('aria-expanded') === 'true';
        menuBtn.setAttribute('aria-expanded', 'false');
        menuDropdown.classList.add('hidden');
        menuDropdown.setAttribute('aria-hidden', 'true');
        if (wasOpen) {
            this.announceStatus(t('networkMap.announce.menuClosed'));
        }
    },

    setupMapMenuFilters() {
        const searchInput = document.getElementById('map-menu-search');
        const zoneSelect = document.getElementById('map-menu-zone');
        const typeSelect = document.getElementById('map-menu-type');
        const onlineCheckbox = document.getElementById('map-menu-online');
        const offlineCheckbox = document.getElementById('map-menu-offline');

        let debounceTimer;

        const applyFilters = () => {
            clearTimeout(debounceTimer);
            debounceTimer = setTimeout(() => {
                if (this.networkMap) {
                    const searchQuery = searchInput?.value || '';
                    const zone = zoneSelect?.value || null;
                    const type = typeSelect?.value || null;
                    const includeOffline = offlineCheckbox?.checked ?? true;

                    this.networkMap.setSearch(searchQuery);
                    this.networkMap.setZoneFilter(zone);
                    this.networkMap.setDeviceTypeFilter(type);
                    this.networkMap.setIncludeOffline(includeOffline);

                    this.updateDeviceCount();

                    this.updateDeviceList(this.networkMap.getFilteredDevices?.() || []);
                }
            }, 300);
        };

        searchInput?.addEventListener('input', applyFilters);
        zoneSelect?.addEventListener('change', applyFilters);
        typeSelect?.addEventListener('change', applyFilters);
        onlineCheckbox?.addEventListener('change', applyFilters);
        offlineCheckbox?.addEventListener('change', applyFilters);
    },

    setupMapMenuLayers() {
        const showConnections = document.getElementById('map-menu-show-connections');
        const showLabels = document.getElementById('map-menu-show-labels');
        const showIps = document.getElementById('map-menu-show-ips');
        const showZones = document.getElementById('map-menu-show-zones');

        const applyLayers = () => {
            if (this.networkMap) {
                this.networkMap.setDisplayOptions({
                    showConnections: showConnections?.checked ?? true,
                    showLabels: showLabels?.checked ?? true,
                    showIps: showIps?.checked ?? true,
                    showZones: showZones?.checked ?? true
                });
            }

            try {
                const layerSettings = {
                    showConnections: showConnections?.checked ?? true,
                    showLabels: showLabels?.checked ?? true,
                    showIps: showIps?.checked ?? true,
                    showZones: showZones?.checked ?? true
                };
                localStorage.setItem('networkMapLayers', JSON.stringify(layerSettings));
            } catch (e) {
                console.warn('Failed to save layer settings:', e);
            }
        };

        showConnections?.addEventListener('change', applyLayers);
        showLabels?.addEventListener('change', applyLayers);
        showIps?.addEventListener('change', applyLayers);
        showZones?.addEventListener('change', applyLayers);

        this.restoreMapMenuLayers();
    },

    restoreMapMenuLayers() {
        try {
            const saved = localStorage.getItem('networkMapLayers');
            if (saved) {
                const settings = JSON.parse(saved);

                const showConnections = document.getElementById('map-menu-show-connections');
                const showLabels = document.getElementById('map-menu-show-labels');
                const showIps = document.getElementById('map-menu-show-ips');
                const showZones = document.getElementById('map-menu-show-zones');

                if (showConnections) showConnections.checked = settings.showConnections ?? true;
                if (showLabels) showLabels.checked = settings.showLabels ?? true;
                if (showIps) showIps.checked = settings.showIps ?? true;
                if (showZones) showZones.checked = settings.showZones ?? true;

                if (this.networkMap) {
                    this.networkMap.setDisplayOptions(settings);
                }
            }
        } catch (e) {
            console.warn('Failed to restore layer settings:', e);
        }
    },

    setupMapMenuActions() {
        document.getElementById('map-menu-refresh')?.addEventListener('click', () => {
            this.networkMap?.refreshData();
            this.announceStatus(t('networkMap.announce.refreshing'));
            this.closeMapMenu();
        });

        document.getElementById('map-menu-export')?.addEventListener('click', () => {
            this.exportMap();
            this.closeMapMenu();
        });

        document.getElementById('map-menu-settings')?.addEventListener('click', () => {
            this.showSettingsModal();
            this.closeMapMenu();
        });
    },

    exportMap() {
        const dateSlug = new Date().toISOString().slice(0, 10);
        let pngOk = false;
        let svgOk = false;

        const canvas = document.getElementById('network-map-canvas');
        if (canvas) {
            try {
                const link = document.createElement('a');
                link.download = `network-map-${dateSlug}.png`;
                link.href = canvas.toDataURL('image/png');
                link.click();
                pngOk = true;
            } catch (e) {
                console.error('Failed to export PNG:', e);
            }
        } else {
            console.warn('Network map canvas not found; skipping PNG export');
        }

        try {
            const svgString = this.buildSvgExport(canvas);
            if (svgString) {
                const blob = new Blob([svgString], { type: 'image/svg+xml;charset=utf-8' });
                const url = URL.createObjectURL(blob);
                const link = document.createElement('a');
                link.download = `network-map-${dateSlug}.svg`;
                link.href = url;
                link.click();
                URL.revokeObjectURL(url);
                svgOk = true;
            }
        } catch (e) {
            console.error('Failed to export SVG:', e);
        }

        if (pngOk && svgOk) {
            this.announceStatus(t('networkMap.announce.exportedBoth'));
        } else if (pngOk) {
            this.announceStatus(t('networkMap.announce.exportedPng'));
        } else if (svgOk) {
            this.announceStatus(t('networkMap.announce.exportedSvg'));
        } else {
            this.announceError(t('networkMap.announce.exportFailed'));
        }
    },

    buildSvgExport(canvas) {
        const devices = this.networkMap?.devices || [];
        const connections = this.networkMap?.connections || [];
        if (!devices.length) {
            return null;
        }

        const { vbX, vbY, vbW, vbH } = this._computeSvgViewBox(devices, canvas);

        const zoneColors = this.networkMap?.renderer?.zoneColors || {};
        const computedStyle = getComputedStyle(document.documentElement);
        const resolveColor = (cssExpr) => {
            if (!cssExpr || typeof cssExpr !== 'string') return '#888';
            const varMatch = cssExpr.match(/var\(\s*(--[\w-]+)\s*\)/);
            if (varMatch) {
                const resolved = computedStyle.getPropertyValue(varMatch[1]).trim();
                return resolved || '#888';
            }
            return cssExpr;
        };

        const deviceByMac = new Map();
        for (const device of devices) {
            if (device?.mac_address) deviceByMac.set(device.mac_address, device);
        }

        const escapeXml = (s) => String(s ?? '').replace(/[<>&"']/g, (c) => ({
            '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&apos;',
        }[c]));

        const parts = [];
        parts.push(
            `<?xml version="1.0" encoding="UTF-8"?>\n` +
            `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${vbX} ${vbY} ${vbW} ${vbH}" ` +
            `role="img" aria-label="${escapeXml(NetworkMapAppI18n._('networkMap.export.title', 'Network topology map'))}">`
        );
        parts.push(`<title>${escapeXml(NetworkMapAppI18n._('networkMap.export.title', 'Network topology map'))}</title>`);
        parts.push(
            `<desc>${escapeXml(NetworkMapAppI18n._('networkMap.export.desc', 'Network topology export with {devices} device(s) and {connections} connection(s).', { devices: devices.length, connections: connections.length }))}</desc>`
        );
        parts.push(`<rect x="${vbX}" y="${vbY}" width="${vbW}" height="${vbH}" fill="#ffffff"/>`);

        parts.push(`<g id="connections" stroke-width="2">`);
        for (const conn of connections) {
            const from = deviceByMac.get(conn?.from_device);
            const to = deviceByMac.get(conn?.to_device);
            if (!from?.position || !to?.position) continue;
            const stroke = conn?.rule_type === 'block_communication' ? '#d44' : '#888';
            const dash = conn?._auto_generated ? ' stroke-dasharray="4,4"' : '';
            parts.push(
                `<line x1="${from.position.x}" y1="${from.position.y}" ` +
                `x2="${to.position.x}" y2="${to.position.y}" stroke="${stroke}"${dash}>` +
                `<title>${escapeXml(conn.from_device)} → ${escapeXml(conn.to_device)}` +
                (conn?.rule_type ? ` (${escapeXml(conn.rule_type)})` : '') +
                `</title></line>`
            );
        }
        parts.push(`</g>`);

        parts.push(`<g id="devices">`);
        for (const device of devices) {
            const pos = device?.position;
            if (!pos) continue;
            const fill = resolveColor(zoneColors[device.zone]) || '#4a90e2';
            const status = device.online ? 'online' : 'offline';
            const opacity = device.online ? '1' : '0.55';
            const name = window.GadnetDeviceLabel
                ? window.GadnetDeviceLabel.label(device)
                : (device.name || device.hostname || device.mac_address || 'unknown');
            const label = `${name} (${device.mac_address || ''})`;
            const desc = NetworkMapAppI18n._('networkMap.export.deviceDesc', 'Device {name}, zone {zone}, status {status}', { name, zone: device.zone || 'unassigned', status }) +
                (device.ip_address ? NetworkMapAppI18n._('networkMap.export.deviceIp', ', IP {ip}', { ip: device.ip_address }) : '');
            parts.push(
                `<g class="device" opacity="${opacity}">` +
                `<title>${escapeXml(desc)}</title>` +
                `<circle cx="${pos.x}" cy="${pos.y}" r="14" fill="${fill}" stroke="#222" stroke-width="1"/>` +
                `<text x="${pos.x}" y="${pos.y + 30}" text-anchor="middle" ` +
                `font-family="sans-serif" font-size="12" fill="#222">${escapeXml(label)}</text>` +
                `</g>`
            );
        }
        parts.push(`</g>`);
        parts.push(`</svg>`);
        return parts.join('\n');
    },

    _computeSvgViewBox(devices, canvas) {
        const margin = 80;
        let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
        for (const device of devices) {
            const pos = device?.position;
            if (!pos || typeof pos.x !== 'number' || typeof pos.y !== 'number') continue;
            if (pos.x < minX) minX = pos.x;
            if (pos.y < minY) minY = pos.y;
            if (pos.x > maxX) maxX = pos.x;
            if (pos.y > maxY) maxY = pos.y;
        }
        if (!isFinite(minX)) {
            minX = 0; minY = 0;
            maxX = canvas?.width || 1024;
            maxY = canvas?.height || 768;
        }
        return {
            vbX: minX - margin,
            vbY: minY - margin,
            vbW: (maxX - minX) + margin * 2,
            vbH: (maxY - minY) + margin * 2,
        };
    },

    setupNetworkStatusListeners() {
        if (typeof window === 'undefined' || typeof window.addEventListener !== 'function') {
            return;
        }
        this._wasOnline = navigator.onLine !== false;
        this._savedRefreshIntervalMs = null;

        const onOffline = () => {
            if (!this._wasOnline) return;
            this._wasOnline = false;
            try {
                const settings = JSON.parse(localStorage.getItem('networkMapSettings') || '{}');
                const seconds = parseInt(settings.refreshInterval, 10) || 60;
                this._savedRefreshIntervalMs = seconds * 1000;
            } catch (_e) {
                this._savedRefreshIntervalMs = 60000;
            }
            if (this.networkMap) {
                this.networkMap.stopAutoRefresh();
            }
            this._setConnectionIndicator(false);
            this.announceStatus(t('networkMap.announce.offline'));
            if (window.Toast && typeof window.Toast.warning === 'function') {
                window.Toast.warning(t('networkMap.error.offline'));
            }
        };

        const onOnline = () => {
            if (this._wasOnline) return;
            this._wasOnline = true;
            if (this.networkMap) {
                if (this._savedRefreshIntervalMs) {
                    this.networkMap.setAutoRefresh(this._savedRefreshIntervalMs);
                }
                if (typeof this.networkMap.refreshData === 'function') {
                    this.networkMap.refreshData();
                }
            }
            this._setConnectionIndicator(true);
            this.announceStatus(t('networkMap.announce.onlineRestored'));
        };

        window.addEventListener('offline', onOffline);
        window.addEventListener('online', onOnline);
        this.registerCleanup(() => {
            window.removeEventListener('offline', onOffline);
            window.removeEventListener('online', onOnline);
        });
    },

    setupEventListeners() {
        this.setupMapMenu();

        document.getElementById('refresh-btn')?.addEventListener('click', () => {
            this.networkMap?.refreshData();
            this.announceStatus(t('networkMap.announce.refreshing'));
        });

        document.getElementById('view-toggle-btn')?.addEventListener('click', () => {
            this.toggleView();
        });

        document.getElementById('settings-btn')?.addEventListener('click', () => {
            this.showSettingsModal();
        });

        document.getElementById('firewall-terminal-btn')?.addEventListener('click', () => {
            this.openFirewallTerminal();
        });

        document.getElementById('fit-to-content-btn')?.addEventListener('click', () => {
            this.networkMap?.renderer?.fitToContent();
            this.announceStatus(t('networkMap.announce.fittedToContent'));
        });

        document.getElementById('zoom-in-btn')?.addEventListener('click', () => {
            this.networkMap?.renderer?.zoomBy(1.2);
        });

        document.getElementById('zoom-out-btn')?.addEventListener('click', () => {
            this.networkMap?.renderer?.zoomBy(0.8);
        });

        document.getElementById('auto-layout-btn')?.addEventListener('click', () => {
            this.networkMap?.autoLayout();
            this.announceStatus(t('networkMap.announce.autoArranged'));
        });

        document.getElementById('fullscreen-btn')?.addEventListener('click', () => {
            this.toggleFullscreen();
        });

        const fullscreenChangeHandler = () => {
            const icon = document.getElementById('fullscreen-icon');
            if (icon) {
                icon.src = document.fullscreenElement
                    ? '/static/images/icons/16/minimize.png'
                    : '/static/images/icons/16/maximize.png';
            }
        };
        document.addEventListener('fullscreenchange', fullscreenChangeHandler);
        this.registerCleanup(
            () => document.removeEventListener('fullscreenchange', fullscreenChangeHandler)
        );

        document.getElementById('filters-toggle-btn')?.addEventListener('click', () => {
            this.toggleAdvancedFilters();
        });

        document.getElementById('clear-filters-btn')?.addEventListener('click', () => {
            this.clearAllFilters();
        });

        this.setupContextMenu();

        this.setupConnectionModeToolbar();
    },

    setupDeviceList() {
        if (this.networkMap) {
            this.networkMap.on('loaded', (data) => {
                const visible = data.filteredDevices ?? data.devices;
                this.updateDeviceList(visible);
                this.updateDeviceCount();
                this.handleEmptyState(visible);
                if (window.PageFreshness) window.PageFreshness.mark();
                this.reachability?.refresh();
            });

            this.networkMap.on('filtersChanged', () => {
                this.updateDeviceCount();
                if (this.currentView === 'table') {
                    this.populateDeviceTable();
                }
            });
        }
    },

    handleEmptyState(devices) {
        const banner = document.getElementById('empty-state-banner');
        if (!banner) return;
        const count = Array.isArray(devices) ? devices.length : 0;
        if (count <= 1) {
            banner.classList.remove('hidden');
            banner.removeAttribute('aria-hidden');
        } else {
            banner.classList.add('hidden');
            banner.setAttribute('aria-hidden', 'true');
        }
    },

    updateDeviceList(devices) {
        const deviceList = document.getElementById('map-menu-device-list');
        if (!deviceList || !devices) return;

        while (deviceList.firstChild) {
            deviceList.removeChild(deviceList.firstChild);
        }

        const fragment = document.createDocumentFragment();
        devices.forEach(device => {
            const item = this.createDeviceListItemElement(device);
            item.addEventListener('click', () => {
                this.networkMap?.selectDevice(device.mac_address);
            });
            fragment.appendChild(item);
        });
        deviceList.appendChild(fragment);

        this.updateMenuDeviceCount(devices.length);
    },

    updateMenuDeviceCount(count) {
        const countBadge = document.getElementById('map-menu-device-count');
        if (countBadge) {
            countBadge.textContent = count;
        }
    },

    createDeviceListItemElement(device) {
        const statusClass = device.online ? 'online' : 'offline';
        const statusText = device.online ? t('networkMap.device.online') : t('networkMap.device.offline');

        const item = document.createElement('div');
        item.className = 'map-menu-device-item';
        item.dataset.mac = device.mac_address;
        item.setAttribute('role', 'option');
        item.setAttribute('aria-label',
            `${device.name} - ${device.device_type} in ${device.zone} zone, ${statusText}`);
        item.setAttribute('tabindex', '0');

        const iconSpan = document.createElement('span');
        iconSpan.className = 'device-icon';
        iconSpan.setAttribute('aria-hidden', 'true');
        if (window.GadnetDeviceLabel) {
            iconSpan.appendChild(window.GadnetDeviceLabel.iconEl(device, 18));
        } else if (typeof LucideIcons !== 'undefined') {
            iconSpan.appendChild(LucideIcons.createDeviceIcon(device.device_type));
        }

        const details = document.createElement('div');
        details.className = 'device-details';

        const nameDiv = document.createElement('div');
        nameDiv.className = 'device-name';
        nameDiv.textContent = device.name;

        const metaDiv = document.createElement('div');
        metaDiv.className = 'device-meta';

        const zoneSpan = document.createElement('span');
        zoneSpan.className = `device-zone zone-${_nmZoneCssKey(device.zone)}`;
        zoneSpan.textContent = device.zone;

        const statusSpan = document.createElement('span');
        statusSpan.className = `device-status ${statusClass}`;
        statusSpan.textContent = statusText;

        if (device.vendor) {
            const vendorSpan = document.createElement('span');
            vendorSpan.className = 'device-vendor';
            vendorSpan.textContent = device.vendor;
            metaDiv.appendChild(vendorSpan);
        }
        if (device.os) {
            const osSpan = document.createElement('span');
            osSpan.className = 'device-vendor device-os';
            osSpan.textContent = device.os;
            metaDiv.appendChild(osSpan);
        }

        metaDiv.appendChild(zoneSpan);
        metaDiv.appendChild(statusSpan);

        if (device.pending_ip_change && device.target_ip) {
            const pendingSpan = document.createElement('span');
            pendingSpan.className = 'device-pending-ip';
            pendingSpan.textContent = t('networkMap.pendingIpChange', { ip: device.target_ip });
            pendingSpan.title = pendingSpan.textContent;
            metaDiv.appendChild(pendingSpan);
        }

        details.appendChild(nameDiv);
        details.appendChild(metaDiv);

        item.appendChild(iconSpan);
        item.appendChild(details);

        return item;
    },

    updateDeviceCount() {
        if (!this.networkMap) return;

        const stats = this.networkMap.getStats();
        const total = stats.totalDevices;
        const filtered = stats.filteredDevices;

        const countBadge = document.getElementById('map-menu-device-count');
        if (countBadge) {
            countBadge.textContent = filtered;
            countBadge.title = filtered === total
                ? t('networkMap.deviceCount.all', { count: total })
                : t('networkMap.deviceCount.filtered', { filtered, total });
        }
    },

    setupKeyboardShortcuts() {
        const shortcuts = document.getElementById('keyboard-shortcuts');
        const closeBtn = shortcuts?.querySelector('.shortcuts-close');

        closeBtn?.addEventListener('click', () => {
            this.hideKeyboardShortcuts();
        });

        shortcuts?.addEventListener('click', (event) => {
            if (event.target === shortcuts) {
                this.hideKeyboardShortcuts();
            }
        });

        const keydownHandler = (event) => {
            if (event.target.matches('input, textarea, select')) {
                return;
            }

            if (event.key === 'Escape' && shortcuts?.style.display === 'block') {
                this.hideKeyboardShortcuts();
                return;
            }

            if (event.key === '?') {
                event.preventDefault();
                this.showKeyboardShortcuts();
                return;
            }

            switch (event.key) {
                case 'F1':
                    event.preventDefault();
                    this.showKeyboardShortcuts();
                    break;
                case 'r':
                    if (event.ctrlKey || event.metaKey) {
                        event.preventDefault();
                        this.networkMap?.refreshData();
                    }
                    break;
                case 'f':
                    if (event.ctrlKey || event.metaKey) {
                        event.preventDefault();
                        this.openMapMenu();
                        document.getElementById('map-menu-search')?.focus();
                    }
                    break;
                case 't':
                    if (event.ctrlKey || event.metaKey) {
                        event.preventDefault();
                        this.toggleView();
                    }
                    break;
                case 'F11':
                    event.preventDefault();
                    this.toggleFullscreen();
                    break;
                case 'ArrowUp':
                case 'ArrowDown':
                case 'ArrowLeft':
                case 'ArrowRight':
                    if (this.currentView === 'table' && !event.target.matches('input, textarea, select')) {
                        event.preventDefault();
                        this.navigateTableRows(event.key === 'ArrowUp' ? -1 : 1);
                    } else if (this.currentView === 'map' && event.target.id === 'network-map-canvas') {
                        event.preventDefault();
                        this.navigateCanvasDevices(event.key);
                    }
                    break;
                case 'Enter':
                    if (this.currentView === 'map' && event.target.id === 'network-map-canvas') {
                        event.preventDefault();
                        this.selectCanvasDevice();
                    }
                    break;
                case 'Escape':
                    if (this.currentView === 'map') {
                        event.preventDefault();
                        this.deselectCanvasDevice();
                    }
                    break;
            }
        };
        document.addEventListener('keydown', keydownHandler);
        this.registerCleanup(() => document.removeEventListener('keydown', keydownHandler));
    },

    setupContextMenu() {
        const contextMenu = document.getElementById('context-menu');
        let currentDevice = null;
        let selectedIndex = 0;

        const closeContextMenu = () => {
            if (!contextMenu) return;
            contextMenu.hidden = true;
            contextMenu.classList.add('hidden');
            contextMenu.style.display = 'none';
            contextMenu.setAttribute('aria-hidden', 'true');
            selectedIndex = 0;
        };

        document.addEventListener('click', closeContextMenu);
        this.registerCleanup(() => document.removeEventListener('click', closeContextMenu));

        contextMenu?.addEventListener('keydown', (event) => {
            const items = Array.from(contextMenu.querySelectorAll('[data-action]'));

            switch(event.key) {
                case 'ArrowDown':
                    event.preventDefault();
                    selectedIndex = (selectedIndex + 1) % items.length;
                    items[selectedIndex]?.focus();
                    break;
                case 'ArrowUp':
                    event.preventDefault();
                    selectedIndex = (selectedIndex - 1 + items.length) % items.length;
                    items[selectedIndex]?.focus();
                    break;
                case 'Enter':
                case ' ':
                    event.preventDefault();
                    items[selectedIndex]?.click();
                    break;
                case 'Escape':
                    event.preventDefault();
                    closeContextMenu();
                    break;
            }
        });

        contextMenu?.addEventListener('click', (event) => {
            const action = event.target.closest('[data-action]')?.dataset.action;
            if (action && currentDevice) {
                this.handleContextMenuAction(action, currentDevice);
            }
            closeContextMenu();
        });

        this.showContextMenu = (device, x, y) => {
            if (!contextMenu) return;
            currentDevice = device;
            contextMenu.hidden = false;
            contextMenu.classList.remove('hidden');
            contextMenu.style.display = 'block';
            const rect = contextMenu.getBoundingClientRect();
            contextMenu.style.left = `${Math.max(8, Math.min(x, window.innerWidth - rect.width - 8))}px`;
            contextMenu.style.top = `${Math.max(8, Math.min(y, window.innerHeight - rect.height - 8))}px`;
            contextMenu.setAttribute('aria-hidden', 'false');

            const firstItem = contextMenu.querySelector('[data-action]');
            firstItem?.focus();
            selectedIndex = 0;
        };
    },

    async handleDeviceClick(device) {
        if (!device) return;

        if (this.networkMap) {
            this.networkMap.emit('deviceSelected', device);
        }

        try {
            await this._ensureDeviceEditor();
            this.deviceEditor.open(device);
        } catch (err) {
            console.warn('[NetworkMap] Failed to load device editor:', err);
        }
    },

    handleDeviceSelected(device) {
        document.querySelectorAll('.map-menu-device-item').forEach(item => {
            item.classList.remove('selected');
        });

        const listItem = document.querySelector(`#map-menu-device-list [data-mac="${CSS.escape(device.mac_address)}"]`);
        if (listItem) {
            listItem.classList.add('selected');
            listItem.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }

        this.announceStatus(t('networkMap.announce.deviceSelected', { name: device.name }));
        this.reachability?.show(device, { panel: !this.networkMap?.selectedFromCanvas });
    },

    async handleContextMenu({ device, x, y }) {
        try {
            await this._ensureDeviceContextMenu();
            this.deviceContextMenu.open(device, x, y);
        } catch (err) {
            console.warn('[NetworkMap] Failed to load device context menu, using fallback:', err);
            this.showContextMenu(device, x, y);
        }
    },

    async handleContextMenuAction(action, device) {
        switch (action) {
            case 'edit':
                try {
                    await this._ensureDeviceEditor();
                    this.deviceEditor.open(device);
                } catch (err) {
                    console.warn('[NetworkMap] Failed to load device editor:', err);
                }
                break;
            case 'connect':
                try {
                    const builder = await this._ensureConnectionBuilder();
                    builder?.open(device);
                } catch (err) {
                    console.warn('[NetworkMap] Failed to load connection builder:', err);
                }
                break;
            case 'ping':
                this.pingDevice(device);
                break;
            case 'logs':
                this.showDeviceLogs(device);
                break;
            case 'remove':
                this.removeDevice(device);
                break;
        }
    },

    handleDeviceUpdated(device) {
        this.networkMap?.refreshData();
        this.announceStatus(t('networkMap.announce.deviceUpdated', { name: device.name }));
    },

    handleDeviceDeleted(macAddress) {
        this.networkMap?.refreshData();
        this.announceStatus(t('networkMap.announce.deviceDeleted'));
    },

    handleConnectionRuleCreated(rule) {
        this.networkMap?.refreshData();
        this.announceStatus(t('networkMap.announce.ruleCreated'));
    },

    _wireConnectionsBus() {
        if (!window.adminEventBus) return;
        try {
            const channels = ['connections', 'devices', 'zones'];
            if (typeof window.adminEventBus.ensureChannels === 'function') {
                window.adminEventBus.ensureChannels(channels);
            } else if (typeof window.adminEventBus.connect === 'function'
                && (!window.adminEventBus._channels || window.adminEventBus._channels.length === 0)) {
                window.adminEventBus.connect(channels);
            }
            const refresh = () => {
                if (this.networkMap && typeof this.networkMap.refreshData === 'function') {
                    this.networkMap.refreshData();
                }
            };
            const refreshOnTerminalStage = (payload) => {
                const stage = payload && (payload.stage || payload.status);
                if (stage && stage !== 'done') return;
                refresh();
            };
            const subs = [
                ['rule_added', refresh],
                ['rule_removed', refresh],
                ['rule_reordered', refresh],
                ['device_added', refresh],
                ['device_removed', refresh],
                ['device_updated', refresh],
                ['device_authorized', refresh],
                ['device_blocked', refresh],
                ['zone_changed', refresh],
                ['zone_change_progress', refreshOnTerminalStage],
            ];
            subs.forEach(([name, handler]) => window.adminEventBus.on(name, handler));
            this.registerCleanup(() => {
                if (window.adminEventBus && typeof window.adminEventBus.off === 'function') {
                    subs.forEach(([name, handler]) => window.adminEventBus.off(name, handler));
                }
            });
        } catch (err) {
            console.warn('[NetworkMap] adminEventBus wire-up failed:', err);
        }
    },

    _emitLazyLoadError(moduleName, error) {
        if (window.Toast) {
            const msg = (typeof t === 'function')
                ? t('networkMap.error.moduleLoadFailed', { module: moduleName })
                : NetworkMapAppI18n._('networkMap.error.moduleLoadRetry', 'Failed to load {module}. Retry?', { module: moduleName });
            window.Toast.error(msg, {
                duration: 8000,
                action: {
                    label: (typeof t === 'function') ? t('action.retry') : 'Retry',
                    onClick: () => window.location.reload(),
                },
            });
        }
        console.warn(`[NetworkMap] Failed to load ${moduleName}:`, error);
    },

    async _ensureDeviceEditor() {
        if (!this.deviceEditor) {
            if (!window.GadnetLazy) {
                const err = new Error('GadnetLazy unavailable - cannot load device-editor');
                this._emitLazyLoadError('device-editor', err);
                throw err;
            }
            try {
                await window.GadnetLazy.loadModule('device-editor', this);
            } catch (err) {
                this._emitLazyLoadError('device-editor', err);
                throw err;
            }
            this.deviceEditor.on('deviceUpdated', this.handleDeviceUpdated.bind(this));
            this.deviceEditor.on('deviceDeleted', this.handleDeviceDeleted.bind(this));
        }
        return this.deviceEditor;
    },

    async _ensureConnectionBuilder() {
        try {
            if (!this.connectionBuilder && !window.GadnetLazy) {
                throw new Error('GadnetLazy unavailable - cannot load connection-builder');
            }
            const builder = this.connectionBuilder || await window.GadnetLazy.loadModule('connection-builder', this);
            await builder.init();
            if (this.connectionBuilder !== builder) return null;
            if (this._wiredConnectionBuilder !== builder) {
                builder.on('ruleCreated', this.handleConnectionRuleCreated.bind(this));
                this._wiredConnectionBuilder = builder;
            }
            return builder;
        } catch (err) {
            this._emitLazyLoadError('connection-builder', err);
            throw err;
        }
    },

    async _ensureDeviceContextMenu() {
        if (!this.deviceContextMenu) {
            if (!window.GadnetLazy) {
                const err = new Error('GadnetLazy unavailable - cannot load device-context-menu');
                this._emitLazyLoadError('device-context-menu', err);
                throw err;
            }
            try {
                await window.GadnetLazy.loadModule('device-context-menu', this);
            } catch (err) {
                this._emitLazyLoadError('device-context-menu', err);
                throw err;
            }
        }
        return this.deviceContextMenu;
    },

    async _ensureVmModules() {
        if (window.VMConfig && window.VMWindowManager
            && typeof window.VMTerminal !== 'undefined'
            && typeof window.VMBrowser !== 'undefined') {
            return true;
        }
        if (this._vmModulesPromise) {
            return this._vmModulesPromise;
        }
        let version = '2.0.0';
        try {
            const link = document.querySelector('link[rel="stylesheet"]');
            const match = link && link.href && link.href.match(/v=([^&]+)/);
            version = (match && match[1])
                || document.querySelector('meta[name="frontend-version"]')?.content
                || '2.0.0';
        } catch (_) { }
        const sources = [
            '/static/js/vm-config.js',
            '/static/js/vm-window-manager.js',
            '/static/js/vm-terminal.js',
            '/static/js/vm-browser.js',
        ];
        const injectOne = (src) => new Promise((resolve, reject) => {
            const script = document.createElement('script');
            script.src = `${src}?v=${version}`;
            script.async = false;
            script.onload = () => resolve();
            script.onerror = () => reject(new Error(`Failed to load ${src}`));
            document.head.appendChild(script);
        });
        this._vmModulesPromise = (async () => {
            for (const src of sources) {
                await injectOne(src);
            }
            return true;
        })().catch((err) => {
            this._vmModulesPromise = null;
            this._emitLazyLoadError('vm-modules', err);
            throw err;
        });
        return this._vmModulesPromise;
    },

    handleMapLoading(isLoading) {
        const loadingOverlay = document.getElementById('map-loading');
        if (loadingOverlay) {
            loadingOverlay.style.display = isLoading ? 'flex' : 'none';
            loadingOverlay.setAttribute('aria-hidden', isLoading ? 'false' : 'true');

            if (isLoading && !this._initialMapLoadDone) {
                this._renderLoadingSkeleton(loadingOverlay);
            } else if (!isLoading) {
                this._initialMapLoadDone = true;
                this._restoreLoadingSpinner(loadingOverlay);
            }
        }
    },

    _renderLoadingSkeleton(container) {
        if (!container || container.dataset.skeletonRendered === '1') return;
        container.innerHTML = '';
        const wrapper = document.createElement('div');
        wrapper.className = 'skeleton-list';
        for (let i = 0; i < 5; i += 1) {
            const item = document.createElement('div');
            item.className = 'skeleton-device-item';
            const icon = document.createElement('div');
            icon.className = 'skeleton skeleton-device-icon';
            const content = document.createElement('div');
            content.className = 'skeleton-device-content';
            const name = document.createElement('div');
            name.className = 'skeleton skeleton-text skeleton-device-name';
            const meta = document.createElement('div');
            meta.className = 'skeleton skeleton-text small skeleton-device-meta';
            content.appendChild(name);
            content.appendChild(meta);
            item.appendChild(icon);
            item.appendChild(content);
            wrapper.appendChild(item);
        }
        container.appendChild(wrapper);
        container.dataset.skeletonRendered = '1';
    },

    _restoreLoadingSpinner(container) {
        if (!container || container.dataset.skeletonRendered !== '1') return;
        container.innerHTML = '';
        const spinner = document.createElement('div');
        spinner.className = 'loading-spinner';
        container.appendChild(spinner);
        container.dataset.skeletonRendered = '0';
    },

    handleMapError(error) {
        console.error('Map error:', error);
        const status = this._extractErrorStatus(error);
        const detail =
            (typeof window !== 'undefined' && typeof window.extractError === 'function'
                ? window.extractError(error).message
                : (error && (error.message || error.detail))) ||
            (typeof error === 'string' ? error : '');

        if (typeof navigator !== 'undefined' && navigator.onLine === false) {
            const msg = t('networkMap.error.offline');
            this.announceError(msg);
            if (window.Toast && typeof window.Toast.warning === 'function') {
                window.Toast.warning(msg);
            }
            return;
        }

        if (status === 401) {
            const msg = t('networkMap.error.sessionExpired');
            this.announceError(msg);
            if (window.Toast && typeof window.Toast.error === 'function') {
                window.Toast.error(msg);
            }
            setTimeout(() => {
                if (window.GadnetAuth && typeof window.GadnetAuth.redirectToLogin === 'function') {
                    window.GadnetAuth.redirectToLogin();
                } else {
                    window.location.href = '/login';
                }
            }, 3000);
            return;
        }

        if (status === 403) {
            const msg = t('networkMap.error.forbidden');
            this.announceError(msg);
            if (window.Toast && typeof window.Toast.error === 'function') {
                window.Toast.error(msg);
            }
            return;
        }

        if (status >= 500) {
            const msg = t('networkMap.error.serverError');
            this.announceError(msg);
            if (window.Toast && typeof window.Toast.error === 'function') {
                window.Toast.error(msg);
            }
            return;
        }

        const fallbackDetail = detail || 'unknown';
        const msg = t('networkMap.error.generic', { detail: fallbackDetail });
        this.announceError(msg);
        if (window.Toast && typeof window.Toast.error === 'function') {
            window.Toast.error(msg);
        }
    },

    _extractErrorStatus(error) {
        if (!error) return 0;
        if (typeof error.status === 'number') return error.status;
        if (typeof error.statusCode === 'number') return error.statusCode;
        if (error.response && typeof error.response.status === 'number') {
            return error.response.status;
        }
        return 0;
    },

    clearAllFilters() {
        const mapMenuSearch = document.getElementById('map-menu-search');
        const mapMenuZone = document.getElementById('map-menu-zone');
        const mapMenuType = document.getElementById('map-menu-type');
        const mapMenuOnline = document.getElementById('map-menu-online');
        const mapMenuOffline = document.getElementById('map-menu-offline');

        if (mapMenuSearch) mapMenuSearch.value = '';
        if (mapMenuZone) mapMenuZone.value = '';
        if (mapMenuType) mapMenuType.value = '';
        if (mapMenuOnline) mapMenuOnline.checked = true;
        if (mapMenuOffline) mapMenuOffline.checked = true;

        this.networkMap?.clearFilters();
        this.announceStatus(t('networkMap.announce.filtersCleared'));
    },

    showKeyboardShortcuts() {
        const shortcuts = document.getElementById('keyboard-shortcuts');
        if (shortcuts) {
            shortcuts.hidden = false;
            shortcuts.classList.remove('hidden');
            shortcuts.style.display = 'block';
            shortcuts.setAttribute('aria-hidden', 'false');
            shortcuts.querySelector('.shortcuts-close')?.focus();
            if (typeof FocusTrap !== 'undefined') {
                this._shortcutsFocusTrap = new FocusTrap(shortcuts);
                this._shortcutsFocusTrap.activate();
            }
        }
    },

    hideKeyboardShortcuts() {
        const shortcuts = document.getElementById('keyboard-shortcuts');
        if (shortcuts) {
            shortcuts.hidden = true;
            shortcuts.classList.add('hidden');
            shortcuts.style.display = 'none';
            shortcuts.setAttribute('aria-hidden', 'true');
            this._shortcutsFocusTrap?.deactivate();
            this._shortcutsFocusTrap = null;
        }
    },

    showSettingsModal() {
        const modal = document.getElementById('settings-modal');
        if (modal) {
            modal.hidden = false;
            modal.classList.remove('hidden');
            modal.setAttribute('aria-hidden', 'false');
            this.loadSettings();
            this.setupSettingsListeners();
            modal.querySelector('.settings-close')?.focus();
            if (typeof FocusTrap !== 'undefined') {
                this._settingsFocusTrap = new FocusTrap(modal);
                this._settingsFocusTrap.activate();
            }
        }
    },

    hideSettingsModal() {
        const modal = document.getElementById('settings-modal');
        if (modal) {
            modal.hidden = true;
            modal.classList.add('hidden');
            modal.setAttribute('aria-hidden', 'true');
            this._settingsFocusTrap?.deactivate();
            this._settingsFocusTrap = null;
        }
    },

    loadSettings() {
        const settings = this.getStoredSettings();

        const refreshInterval = document.getElementById('settings-refresh-interval');
        if (refreshInterval) refreshInterval.value = settings.refreshInterval || '60';

        const showLabels = document.getElementById('settings-show-labels');
        if (showLabels) showLabels.checked = settings.showLabels !== false;

        const showIps = document.getElementById('settings-show-ips');
        if (showIps) showIps.checked = settings.showIps !== false;

        const showConnections = document.getElementById('settings-show-connections');
        if (showConnections) showConnections.checked = settings.showConnections !== false;

        const showOffline = document.getElementById('settings-show-offline');
        if (showOffline) showOffline.checked = settings.showOffline !== false;

        const iconSize = document.getElementById('settings-icon-size');
        if (iconSize) iconSize.value = settings.iconSize || 'medium';

        const lineThickness = document.getElementById('settings-line-thickness');
        if (lineThickness) lineThickness.value = settings.lineThickness || '2';
    },

    getStoredSettings() {
        try {
            const stored = localStorage.getItem('networkMapSettings');
            const layers = localStorage.getItem('networkMapLayers');
            const settings = stored ? JSON.parse(stored) : {};
            const layerSettings = layers ? JSON.parse(layers) : {};
            if (layers) {
                if ('showConnections' in layerSettings) settings.showConnections = layerSettings.showConnections;
                if ('showLabels' in layerSettings) settings.showLabels = layerSettings.showLabels;
                if ('showIps' in layerSettings) settings.showIps = layerSettings.showIps;
                if ('showZones' in layerSettings) settings.showZones = layerSettings.showZones;
            }
            return settings;
        } catch (e) {
            console.warn('Failed to load settings:', e);
            return {};
        }
    },

    saveSettings() {
        const settings = {
            refreshInterval: document.getElementById('settings-refresh-interval')?.value || '60',
            showLabels: document.getElementById('settings-show-labels')?.checked !== false,
            showIps: document.getElementById('settings-show-ips')?.checked !== false,
            showConnections: document.getElementById('settings-show-connections')?.checked !== false,
            showOffline: document.getElementById('settings-show-offline')?.checked !== false,
            iconSize: document.getElementById('settings-icon-size')?.value || 'medium',
            lineThickness: document.getElementById('settings-line-thickness')?.value || '2'
        };

        try {
            localStorage.setItem('networkMapSettings', JSON.stringify(settings));
            const layerSettings = {
                showConnections: settings.showConnections,
                showLabels: settings.showLabels,
                showIps: settings.showIps,
                showZones: settings.showZones ?? true
            };
            localStorage.setItem('networkMapLayers', JSON.stringify(layerSettings));
            this._syncLayerCheckboxes(layerSettings);
            this.applySettings(settings);
            this.hideSettingsModal();
            this.announceStatus(t('networkMap.announce.settingsSaved'));
        } catch (e) {
            console.error('Failed to save settings:', e);
            this.announceError(t('networkMap.announce.settingsFailed'));
        }
    },

    _syncLayerCheckboxes(layerSettings) {
        const showConnections = document.getElementById('map-menu-show-connections');
        const showLabels = document.getElementById('map-menu-show-labels');
        const showIps = document.getElementById('map-menu-show-ips');
        const showZones = document.getElementById('map-menu-show-zones');

        if (showConnections) showConnections.checked = layerSettings.showConnections ?? true;
        if (showLabels) showLabels.checked = layerSettings.showLabels ?? true;
        if (showIps) showIps.checked = layerSettings.showIps ?? true;
        if (showZones) showZones.checked = layerSettings.showZones ?? true;
    },

    resetSettings() {
        const defaultSettings = {
            refreshInterval: '60',
            showLabels: true,
            showIps: true,
            showConnections: true,
            showOffline: true,
            iconSize: 'medium',
            lineThickness: '2'
        };

        try {
            localStorage.setItem('networkMapSettings', JSON.stringify(defaultSettings));
            const layerSettings = {
                showConnections: true,
                showLabels: true,
                showIps: true,
                showZones: true
            };
            localStorage.setItem('networkMapLayers', JSON.stringify(layerSettings));
            this._syncLayerCheckboxes(layerSettings);
            this.loadSettings();
            this.applySettings(defaultSettings);
            this.announceStatus(t('networkMap.announce.settingsReset'));
        } catch (e) {
            console.error('Failed to reset settings:', e);
        }
    },

    applySettings(settings) {
        if (!this.networkMap) return;

        const interval = parseInt(settings.refreshInterval, 10) * 1000;
        if (interval > 0) {
            this.networkMap.setAutoRefresh(interval);
        } else {
            this.networkMap.stopAutoRefresh();
        }

        this.networkMap.setDisplayOptions({
            showLabels: settings.showLabels,
            showIps: settings.showIps,
            showConnections: settings.showConnections,
            showOffline: settings.showOffline,
            iconSize: settings.iconSize,
            lineThickness: parseInt(settings.lineThickness, 10)
        });
    },

    openFirewallTerminal() {
        if (!this.firewallTerminal) {
            this.firewallTerminal = new FirewallTerminal();
        }
        this.firewallTerminal.open();
        this.announceStatus(t('networkMap.announce.terminalOpened'));
    },

    setupSettingsListeners() {
        if (this._settingsListenersSetup) return;
        this._settingsListenersSetup = true;

        document.querySelector('#settings-modal .settings-close')?.addEventListener('click', () => {
            this.hideSettingsModal();
        });

        document.querySelector('#settings-modal .settings-overlay')?.addEventListener('click', (e) => {
            if (e.target.classList.contains('settings-overlay')) {
                this.hideSettingsModal();
            }
        });

        document.getElementById('settings-save-btn')?.addEventListener('click', () => {
            this.saveSettings();
        });

        document.getElementById('settings-reset-btn')?.addEventListener('click', () => {
            this.resetSettings();
        });

        document.getElementById('settings-modal')?.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                this.hideSettingsModal();
            }
        });
    },

    async toggleFullscreen() {
        const icon = document.getElementById('fullscreen-icon');
        try {
            if (document.fullscreenElement) {
                await document.exitFullscreen();
                if (icon) icon.src = '/static/images/icons/16/maximize.png';
            } else {
                await document.documentElement.requestFullscreen();
                if (icon) icon.src = '/static/images/icons/16/minimize.png';
            }
        } catch (error) {
            console.warn('Fullscreen not supported or failed:', error);
        }
    },

    navigateCanvasDevices(key) {
        if (!this.networkMap || !this.networkMap.devices) return;

        const devices = this.networkMap.devices;
        if (!devices || devices.length === 0) return;

        if (this.selectedDeviceIndex === undefined) {
            this.selectedDeviceIndex = 0;
        }

        switch (key) {
            case 'ArrowRight':
                this.selectedDeviceIndex = (this.selectedDeviceIndex + 1) % devices.length;
                break;
            case 'ArrowLeft':
                this.selectedDeviceIndex = (this.selectedDeviceIndex - 1 + devices.length) % devices.length;
                break;
            case 'ArrowDown':
                this.selectedDeviceIndex = Math.min(this.selectedDeviceIndex + 5, devices.length - 1);
                break;
            case 'ArrowUp':
                this.selectedDeviceIndex = Math.max(this.selectedDeviceIndex - 5, 0);
                break;
        }

        const device = devices[this.selectedDeviceIndex];
        if (device) {
            this.announceStatus(t('networkMap.announce.deviceSelected', { name: device.name || device.mac_address }));
            if (this.networkMap.highlightDevice) {
                this.networkMap.highlightDevice(device);
            }
        }
    },

    selectCanvasDevice() {
        if (!this.networkMap || !this.networkMap.devices) return;
        if (this.selectedDeviceIndex === undefined) return;

        const device = this.networkMap.devices[this.selectedDeviceIndex];
        if (device) {
            this.handleDeviceClick(device);
            this.announceStatus(t('networkMap.announce.deviceActivated', { name: device.name || device.mac_address }));
        }
    },

    deselectCanvasDevice() {
        this.selectedDeviceIndex = undefined;
        if (this.networkMap && this.networkMap.clearHighlight) {
            this.networkMap.clearHighlight();
        }
        this.announceStatus(t('networkMap.announce.deviceDeselected'));
    },

    async pingDevice(device) {
        if (window.Toast) {
            window.Toast.info(t('networkMap.announce.pingUnavailable', { name: device.name }));
        }
        this.announceStatus(t('networkMap.announce.pingUnavailable', { name: device.name }));
    },

    showDeviceLogs(device) {
        if (window.Toast) {
            window.Toast.info(t('networkMap.announce.logsUnavailable', { name: device.name }));
        }
        this.announceStatus(t('networkMap.announce.logsUnavailable', { name: device.name }));
    },

    async removeDevice(device) {
        const confirmed = await DOMBuilder.confirm(
            t('networkMap.deviceEditor.removeTitle'),
            t('networkMap.deviceEditor.removeConfirm', { name: device.name }),
            {
                confirmText: t('networkMap.deviceEditor.removeAction'),
                type: 'danger',
                dangerous: true
            }
        );
        if (!confirmed) return;
        const mac = device.mac_address;
        if (!mac || !this.networkMap) {
            this.announceError(t('networkMap.announce.removeFailed'));
            return;
        }
        try {
            await this.networkMap._apiCall(
                'network-map',
                `/devices/revoke?mac_address=${encodeURIComponent(mac)}`,
                { method: 'POST' }
            );
            this.announceStatus(t('networkMap.announce.deviceRemoved', { name: device.name }));
            this.networkMap?.refreshData();
        } catch (error) {
            DebugLogger.error('Remove failed:', error);
            this.announceError(t('networkMap.announce.removeFailed'));
        }
    },

    _setConnectionIndicator(online) {
        const text = document.getElementById('connection-text');
        if (text) {
            text.textContent = online
                ? t('networkMap.status.connected')
                : t('networkMap.status.offline');
        }
        document.getElementById('connection-status')
            ?.classList.toggle('is-offline', !online);
    },

    showLoading(message = NetworkMapAppI18n._('action.loading', 'Loading...')) {
        const loadingScreen = document.getElementById('loading-screen');
        const loadingText = loadingScreen?.querySelector('.loading-text');

        if (loadingScreen) {
            loadingScreen.style.display = 'flex';
            loadingScreen.setAttribute('aria-hidden', 'false');
        }

        if (loadingText) {
            loadingText.textContent = message;
        }
    },

    hideLoading() {
        const loadingScreen = document.getElementById('loading-screen');
        if (loadingScreen) {
            loadingScreen.style.display = 'none';
            loadingScreen.setAttribute('aria-hidden', 'true');
        }
    },

    showError(message) {
        console.error('App error:', message);
        if (window.Toast) {
            const textOnly = message.replace(/<[^>]*>/g, '');
            window.Toast.error(textOnly);
        }
    },

    announceStatus(message) {
        const announcer = document.getElementById('status-announcements');
        if (announcer) {
            announcer.textContent = message;
        }
    },

    announceError(message) {
        const announcer = document.getElementById('error-announcements');
        if (announcer) {
            announcer.textContent = message;
        }
    },

    toggleView() {
        const canvasView = document.getElementById('network-map-canvas');
        const tableView = document.getElementById('network-table-view');
        const toggleBtn = document.getElementById('view-toggle-btn');
        if (!canvasView || !tableView) return;
        const toggleIcon = toggleBtn?.querySelector('span[aria-hidden="true"]');
        const toggleText = toggleBtn?.querySelector('.btn-text');

        if (this.currentView === 'map') {
            canvasView.style.display = 'none';
            tableView.classList.remove('hidden');
            tableView.style.display = 'block';
            this.currentView = 'table';

            if (toggleIcon) LucideIcons.replace(toggleIcon, 'map');
            if (toggleText) toggleText.textContent = t('networkMap.view.map');
            toggleBtn?.setAttribute('title', NetworkMapAppI18n._('networkMap.view.switchToMap', 'Switch to map view'));
            toggleBtn?.setAttribute('aria-label', NetworkMapAppI18n._('networkMap.view.switchToMap', 'Switch to map view'));

            this.populateDeviceTable();
            this.announceStatus(t('networkMap.announce.switchedToTable'));
        } else {
            tableView.style.display = 'none';
            tableView.classList.add('hidden');
            canvasView.style.display = 'block';
            this.currentView = 'map';

            if (toggleIcon) LucideIcons.replace(toggleIcon, 'table');
            if (toggleText) toggleText.textContent = t('networkMap.view.table');
            toggleBtn?.setAttribute('title', NetworkMapAppI18n._('networkMap.view.switchToTable', 'Switch to table view'));
            toggleBtn?.setAttribute('aria-label', NetworkMapAppI18n._('networkMap.view.switchToTable', 'Switch to table view'));

            this.announceStatus(t('networkMap.announce.switchedToMap'));
        }
    },

    populateDeviceTable() {
        const tableBody = document.getElementById('network-table-body');
        if (!tableBody) return;

        const devices = this.networkMap?.getFilteredDevices?.()
            || this.networkMap?.devices
            || this.getMockDevices();

        while (tableBody.firstChild) {
            tableBody.removeChild(tableBody.firstChild);
        }

        const fragment = document.createDocumentFragment();
        devices.forEach(device => {
            const row = this.createTableRowElement(device);
            fragment.appendChild(row);
        });
        tableBody.appendChild(fragment);
    },

    createTableRowElement(device) {
        const statusClass = device.online ? 'online' : 'offline';
        const statusText = device.online ? t('networkMap.device.online') : t('networkMap.device.offline');
        const connections = device.connections || [];

        const row = document.createElement('tr');
        row.dataset.deviceId = device.mac_address;
        row.setAttribute('tabindex', '0');
        row.setAttribute('role', 'row');

        row.addEventListener('click', () => this.selectTableDevice(device));
        row.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                this.selectTableDevice(device);
            }
        });

        const td1 = this._buildTableDeviceInfoCell(device);

        const td2 = document.createElement('td');
        td2.textContent = device.ip_address || NetworkMapAppI18n._('networkMap.table.noIp', 'No IP');

        const td3 = document.createElement('td');
        const zoneBadge = document.createElement('span');
        zoneBadge.className = `table-zone-badge device-zone zone-${_nmZoneCssKey(device.zone)}`;
        zoneBadge.textContent = device.zone;
        td3.appendChild(zoneBadge);

        const td4 = document.createElement('td');
        const statusBadge = document.createElement('span');
        statusBadge.className = `table-status-badge table-status-${statusClass}`;

        const statusDot = document.createElement('span');
        statusDot.className = 'table-status-dot';
        statusBadge.appendChild(statusDot);
        statusBadge.appendChild(document.createTextNode(statusText));
        td4.appendChild(statusBadge);

        const td5 = document.createElement('td');
        const connectionsSpan = document.createElement('span');
        connectionsSpan.className = 'table-connections';
        connectionsSpan.textContent = NetworkMapAppI18n._('networkMap.table.connections', '{n} connections', { n: connections.length });
        td5.appendChild(connectionsSpan);

        const td6 = this._buildTableActionsCell(device);

        const headings = document.querySelectorAll('.network-devices-table thead th');
        [td1, td2, td3, td4, td5, td6].forEach((cell, index) => {
            cell.dataset.label = headings[index]?.textContent.trim() || '';
        });
        row.appendChild(td1);
        row.appendChild(td2);
        row.appendChild(td3);
        row.appendChild(td4);
        row.appendChild(td5);
        row.appendChild(td6);

        return row;
    },

    _buildTableDeviceInfoCell(device) {
        const td1 = document.createElement('td');
        const deviceInfo = document.createElement('div');
        deviceInfo.className = 'table-device-info';

        const iconSpan = document.createElement('span');
        iconSpan.className = 'table-device-icon';
        iconSpan.setAttribute('aria-hidden', 'true');
        if (window.GadnetDeviceLabel) {
            iconSpan.appendChild(window.GadnetDeviceLabel.iconEl(device, 18));
        } else if (typeof LucideIcons !== 'undefined') {
            iconSpan.appendChild(LucideIcons.createDeviceIcon(device.device_type));
        }

        const infoDiv = document.createElement('div');
        const nameDiv = document.createElement('div');
        nameDiv.className = 'table-device-name';
        nameDiv.textContent = device.name;

        const macDiv = document.createElement('div');
        macDiv.className = 'table-device-mac';
        macDiv.textContent = device.mac_address;

        infoDiv.appendChild(nameDiv);
        infoDiv.appendChild(macDiv);
        deviceInfo.appendChild(iconSpan);
        deviceInfo.appendChild(infoDiv);
        td1.appendChild(deviceInfo);
        return td1;
    },

    _buildTableActionsCell(device) {
        const td6 = document.createElement('td');
        const actionsDiv = document.createElement('div');
        actionsDiv.className = 'table-actions';

        const editBtn = document.createElement('button');
        editBtn.className = 'table-action-btn';
        editBtn.textContent = t('common.edit');
        editBtn.setAttribute('aria-label', NetworkMapAppI18n._('networkMap.table.editAria', 'Edit {name}', { name: device.name }));
        editBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            this.editDevice(device.mac_address);
        });

        const pingBtn = document.createElement('button');
        pingBtn.className = 'table-action-btn';
        pingBtn.textContent = t('networkMap.action.ping');
        pingBtn.setAttribute('aria-label', NetworkMapAppI18n._('networkMap.table.pingAria', 'Ping {name}', { name: device.name }));
        pingBtn.addEventListener('click', (e) => {
            e.stopPropagation();
            this.pingDeviceByMac(device.mac_address);
        });

        actionsDiv.appendChild(editBtn);
        actionsDiv.appendChild(pingBtn);
        td6.appendChild(actionsDiv);
        return td6;
    },

    getMockDevices() {
        return [];
    },

    selectTableDevice(device) {
        document.querySelectorAll('#network-table-body tr').forEach(row => {
            row.classList.remove('selected');
        });

        const row = document.querySelector(`tr[data-device-id="${CSS.escape(device.mac_address)}"]`);
        if (row) {
            row.classList.add('selected');
            row.focus();
        }

        this.announceStatus(t('networkMap.announce.deviceSelected', { name: device.name }));
        this.reachability?.show(device);
    },

    navigateTableRows(direction) {
        const rows = Array.from(document.querySelectorAll('#network-table-body tr'));
        const currentRow = document.activeElement.closest('tr');
        const currentIndex = rows.indexOf(currentRow);

        if (currentIndex === -1) {
            if (rows[0]) {
                rows[0].focus();
            }
            return;
        }

        const newIndex = currentIndex + direction;
        if (newIndex >= 0 && newIndex < rows.length) {
            rows[newIndex].focus();
        }
    },

    async editDevice(macAddress) {
        const devices = this.networkMap?.devices || this.getMockDevices();
        const device = devices.find(d => d.mac_address === macAddress);
        if (!device) return;
        try {
            await this._ensureDeviceEditor();
            await this.deviceEditor.open(device);
        } catch (err) {
            console.warn('[NetworkMap] Failed to load device editor:', err);
        }
    },

    pingDeviceByMac(macAddress) {
        const devices = this.networkMap?.devices || [];
        const device = devices.find(d => d.mac_address === macAddress);
        if (device) {
            const name = device.name || device.mac_address;
            if (window.Toast) {
                window.Toast.info(t('networkMap.announce.pingUnavailable', { name }));
            }
            this.announceStatus(t('networkMap.announce.pingUnavailable', { name }));
        }
    },

    toggleAdvancedFilters() {
        this.openMapMenu();
        this.announceStatus(t('networkMap.announce.filtersInMenu'));
    },

    setupConnectionModeToolbar() {
        const toolbar = document.getElementById('connection-mode-toolbar');
        if (!toolbar) return;

        const modeButtons = toolbar.querySelectorAll('.mode-btn');
        modeButtons.forEach(btn => {
            btn.addEventListener('click', () => {
                const mode = btn.dataset.mode;
                this.changeConnectionMode(mode);

                modeButtons.forEach(b => {
                    b.classList.remove('active');
                    b.setAttribute('aria-pressed', 'false');
                });
                btn.classList.add('active');
                btn.setAttribute('aria-pressed', 'true');
            });
        });

        document.getElementById('mode-done-btn')?.addEventListener('click', () => {
            this.networkMap?.completeMultiSelect();
        });

        document.getElementById('mode-cancel-btn')?.addEventListener('click', () => {
            this.exitConnectionMode();
        });

        const cancelOnEscape = (event) => {
            if (event.key === 'Escape' && this.networkMap?.connectionMode.active) {
                event.preventDefault();
                event.stopPropagation();
                this.exitConnectionMode();
                document.getElementById('add-connection-btn')?.focus();
            }
        };
        toolbar.addEventListener('keydown', cancelOnEscape);

        if (this.networkMap) {
            this.networkMap.on('connectionModeEntered', (data) => {
                this.showConnectionModeToolbar();
                this.updateConnectionModeUI(data);
            });

            this.networkMap.on('connectionModeUpdated', (data) => {
                this.updateConnectionModeUI(data);
            });

            this.networkMap.on('connectionModeExited', () => {
                this.hideConnectionModeToolbar();
            });

            this.networkMap.on('connectionModeError', (data) => {
                this.announceError(data.message);
            });

            this.networkMap.on('openConnectionBuilder', (data) => {
                this.openConnectionBuilderWithSelection(data);
            });

            this.networkMap.on('showIPRangeDialog', () => {
                this.showIPRangeDialog();
            });
        }

        const addConnectionBtn = document.getElementById('add-connection-btn');
        if (addConnectionBtn) {
            if (this._addConnectionAbort) {
                this._addConnectionAbort.abort();
            }
            this._addConnectionAbort = new AbortController();
            addConnectionBtn.addEventListener('keydown', cancelOnEscape,
                { signal: this._addConnectionAbort.signal });
            addConnectionBtn.addEventListener('click', () => {
                if (this.networkMap?.connectionMode.active) {
                    this.exitConnectionMode();
                } else {
                    this.enterConnectionMode('one-to-one');
                }
            }, { signal: this._addConnectionAbort.signal });
        }
    },

    enterConnectionMode(mode = 'one-to-one') {
        if (this.networkMap) {
            this.networkMap.enterConnectionMode(mode);
        }
    },

    exitConnectionMode() {
        if (this.networkMap) {
            this.networkMap.exitConnectionMode();
        }
        this.hideConnectionModeToolbar();
    },

    changeConnectionMode(mode) {
        if (this.networkMap) {
            this.networkMap.changeConnectionModeType(mode);
        }
    },

    showConnectionModeToolbar() {
        const toolbar = document.getElementById('connection-mode-toolbar');
        if (toolbar) {
            toolbar.hidden = false;
            toolbar.classList.remove('hidden');
        }
        document.getElementById('add-connection-btn')?.setAttribute('aria-pressed', 'true');
    },

    hideConnectionModeToolbar() {
        const toolbar = document.getElementById('connection-mode-toolbar');
        if (toolbar) {
            toolbar.hidden = true;
            toolbar.classList.add('hidden');
        }
        document.getElementById('add-connection-btn')?.setAttribute('aria-pressed', 'false');

        const modeButtons = toolbar?.querySelectorAll('.mode-btn');
        modeButtons?.forEach((btn, index) => {
            btn.classList.toggle('active', index === 0);
            btn.setAttribute('aria-pressed', index === 0 ? 'true' : 'false');
        });

        const doneBtn = document.getElementById('mode-done-btn');
        if (doneBtn) {
            doneBtn.classList.add('hidden');
        }

        const instruction = document.getElementById('mode-instruction');
        if (instruction) {
            instruction.textContent = t('networkMap.connectionMode.startPrompt');
        }

        const selectionCount = document.getElementById('selection-count');
        if (selectionCount) {
            selectionCount.classList.add('hidden');
        }
    },

    updateConnectionModeUI(data) {
        const instruction = document.getElementById('mode-instruction');
        const selectionCount = document.getElementById('selection-count');
        const selectionCountNumber = document.getElementById('selection-count-number');
        const doneBtn = document.getElementById('mode-done-btn');

        if (instruction && data.instruction) {
            instruction.textContent = data.instruction;
        }

        const count = data.selectedDevices?.length || 0;
        if (selectionCount && selectionCountNumber) {
            if (count > 0) {
                selectionCount.classList.remove('hidden');
                selectionCountNumber.textContent = count;
            } else {
                selectionCount.classList.add('hidden');
            }
        }

        if (doneBtn) {
            const showDone = (
                (data.type === 'one-to-many' && data.phase === CONNECTION_PHASES.SELECTING_TARGETS) ||
                (data.type === 'many-to-one' && data.phase === CONNECTION_PHASES.SELECTING_SOURCES)
            );
            doneBtn.classList.toggle('hidden', !showDone);
        }

        this.announceStatus(data.instruction || t('networkMap.announce.connectionModeUpdated'));
    },

    async openConnectionBuilderWithSelection(data) {
        let builder;
        try {
            builder = await this._ensureConnectionBuilder();
        } catch (err) {
            console.warn('[NetworkMap] Failed to load connection builder:', err);
            return;
        }
        if (!builder) return;

        switch (data.mode) {
            case 'one-to-one':
                builder.open(data.fromDevice, data.toDevice, 'one-to-one');
                break;

            case 'one-to-many':
                if (data.toDevices && data.toDevices.length > 0) {
                    builder.open(data.fromDevice, data.toDevices, 'one-to-many');
                }
                break;

            case 'many-to-one':
                if (data.fromDevices && data.fromDevices.length > 0) {
                    builder.open(data.fromDevices, data.toDevice, 'many-to-one');
                }
                break;

            case 'ip-range':
                DebugLogger.log('[NetworkMap] IP Range connection:', data.ipRange, data.device);
                builder.open(data.device, null, 'ip-range');
                break;
        }
    },

    showIPRangeDialog() {
        this.hideIPRangeDialog();

        const { overlay, dialog, input, errorDiv, closeBtn, cancelBtn, confirmBtn } =
            this._buildIPRangeDialogElements();

        document.body.appendChild(overlay);
        document.body.appendChild(dialog);
        if (typeof FocusTrap !== 'undefined') {
            this._ipRangeFocusTrap = new FocusTrap(dialog);
            this._ipRangeFocusTrap.activate();
        }
        dialog.addEventListener('keydown', (event) => {
            if (event.key === 'Escape') {
                this.hideIPRangeDialog();
                this.exitConnectionMode();
            }
        });

        input.focus();

        closeBtn.addEventListener('click', () => {
            this.hideIPRangeDialog();
        });

        cancelBtn.addEventListener('click', () => {
            this.hideIPRangeDialog();
            this.exitConnectionMode();
        });

        confirmBtn.addEventListener('click', () => {
            const value = input.value?.trim();
            if (value && this.networkMap?.setIPRange(value)) {
                this.hideIPRangeDialog();
            } else {
                errorDiv.textContent = t('networkMap.ipRange.invalid');
                errorDiv.style.display = 'block';
            }
        });

        input.addEventListener('keydown', (e) => {
            if (e.key === 'Enter') {
                confirmBtn.click();
            }
        });
    },

    _buildIPRangeDialogElements() {
        const overlay = document.createElement('div');
        overlay.id = 'ip-range-overlay';
        overlay.className = 'ip-range-overlay';
        overlay.addEventListener('click', () => this.hideIPRangeDialog());

        const dialog = document.createElement('div');
        dialog.id = 'ip-range-dialog';
        dialog.className = 'ip-range-dialog';
        dialog.setAttribute('role', 'dialog');
        dialog.setAttribute('aria-labelledby', 'ip-range-title');
        dialog.setAttribute('aria-modal', 'true');

        const D = DOMBuilder;

        const header = D.createElement('div', { className: 'dialog-header' });
        const title = D.createElement('h3', { className: 'dialog-title', textContent: t('networkMap.ipRange.title') });
        title.id = 'ip-range-title';
        const closeBtn = D.createElement('button', { className: 'dialog-close', textContent: '×' });
        closeBtn.type = 'button';
        closeBtn.setAttribute('aria-label', t('networkMap.ipRange.close'));
        header.appendChild(title);
        header.appendChild(closeBtn);

        const body = D.createElement('div', { className: 'dialog-body' });
        const formGroup = D.createElement('div', { className: 'form-group' });
        const label = D.createElement('label', { className: 'form-label', textContent: t('networkMap.ipRange.label') });
        label.setAttribute('for', 'ip-range-input');
        const input = D.createElement('input', { className: 'form-input' });
        input.type = 'text';
        input.id = 'ip-range-input';
        input.placeholder = 'e.g., 192.168.1.0/24';
        input.setAttribute('aria-describedby', 'ip-range-help');
        const helpDiv = D.createElement('div', { className: 'form-help', textContent: t('networkMap.ipRange.help') });
        helpDiv.id = 'ip-range-help';
        const errorDiv = D.createElement('div', { className: 'form-error' });
        errorDiv.id = 'ip-range-error';
        errorDiv.setAttribute('aria-live', 'polite');
        formGroup.appendChild(label);
        formGroup.appendChild(input);
        formGroup.appendChild(helpDiv);
        formGroup.appendChild(errorDiv);
        body.appendChild(formGroup);

        const actions = D.createElement('div', { className: 'dialog-actions' });
        const cancelBtn = D.createElement('button', { className: 'btn btn-secondary', textContent: t('common.cancel') });
        cancelBtn.type = 'button';
        cancelBtn.id = 'ip-range-cancel';
        const confirmBtn = D.createElement('button', { className: 'btn btn-primary', textContent: t('common.apply') });
        confirmBtn.type = 'button';
        confirmBtn.id = 'ip-range-confirm';
        actions.appendChild(cancelBtn);
        actions.appendChild(confirmBtn);

        dialog.appendChild(header);
        dialog.appendChild(body);
        dialog.appendChild(actions);

        return { overlay, dialog, input, errorDiv, closeBtn, cancelBtn, confirmBtn };
    },

    hideIPRangeDialog() {
        this._ipRangeFocusTrap?.deactivate();
        this._ipRangeFocusTrap = null;
        document.getElementById('ip-range-overlay')?.remove();
        document.getElementById('ip-range-dialog')?.remove();
    }
};

window.registerPageBootstrap('network-map', () => {
    NetworkMapApp.init();
});
