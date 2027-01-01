'use strict';

function _cbZoneCssKey(zone) {
    if (typeof ConfigOptions !== 'undefined' && ConfigOptions.zoneCssKey) {
        return ConfigOptions.zoneCssKey(zone);
    }
    return zone === 'isolation' ? 'isolated' : (zone || 'unknown');
}

function _cb(key, fallback, params) {
    if (typeof window !== 'undefined' && typeof window.t === 'function') {
        return window.t(key, fallback, params);
    }
    return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
}

function _cbh(key, fallback, params) {
    return HTMLSecurity.escapeHtml(_cb(key, fallback, params));
}

if (typeof HTMLSecurity === 'undefined') {
    throw new Error('HTMLSecurity utility required. Include shared-auth.js first.');
}

if (typeof GadnetAuth === 'undefined') {
    throw new Error('GadnetAuth required. Include auth.js first.');
}

const CONNECTION_RULE_FIELDS = [
    'from_device',
    'to_device',
    'from_device_uuid',
    'to_device_uuid',
    'rule_type',
    'ports',
    'all_traffic',
    'protocols',
    'direction',
    'temporary',
    'duration_hours',
    'user_specific'
];

const IMPLEMENTED_TYPES = ['allow_communication', 'block_communication', 'log_only', 'quarantine'];

class ConnectionBuilder {
    constructor() {
        this.modal = null;
        this.isBuilding = false;
        this._boundDocumentEscapeKeydown = null;
        this.fromDevice = null;
        this.toDevice = null;
        this.sourceDevices = [];
        this.targetDevices = [];
        this.connectionMode = 'one-to-one';
        this.currentStep = 'devices';

        this.texts = null;
        this.currentLang = document.documentElement.lang || 'en';

        this.connectionTypes = {
            allow_communication: {
                label: _cb('connectionBuilder.type.allow_communication.label', 'Allow Communication'),
                icon: '<img src="/static/images/icons/18/check.png" alt="" class="icon-png">',
                description: _cb('connectionBuilder.type.allow_communication.description', 'Allow network traffic between devices'),
                actionVerb: 'ALLOW',
                contextClass: 'allow'
            },
            see_network: {
                label: _cb('connectionBuilder.type.see_network.label', 'See Network'),
                icon: '<img src="/static/images/icons/18/eye.png" alt="" class="icon-png">',
                description: _cb('connectionBuilder.type.see_network.description', 'Allow network discovery but not communication'),
                actionVerb: 'DISCOVER',
                contextClass: 'see'
            },
            block_communication: {
                label: _cb('connectionBuilder.type.block_communication.label', 'Block Communication'),
                icon: '<img src="/static/images/icons/18/shield-off.png" alt="" class="icon-png">',
                description: _cb('connectionBuilder.type.block_communication.description', 'Explicitly block communication between devices'),
                actionVerb: 'BLOCK',
                contextClass: 'block'
            },
            log_only: {
                label: _cb('connectionBuilder.type.log_only.label', 'Log Only'),
                icon: '<img src="/static/images/icons/18/clipboard.png" alt="" class="icon-png">',
                description: _cb('connectionBuilder.type.log_only.description', 'Log connection attempts; the zone policy still decides whether they pass'),
                actionVerb: 'LOG',
                contextClass: 'log'
            },
            priority_traffic: {
                label: _cb('connectionBuilder.type.priority_traffic.label', 'Priority Traffic'),
                icon: '<img src="/static/images/icons/18/zap.png" alt="" class="icon-png">',
                description: _cb('connectionBuilder.type.priority_traffic.description', 'Allow with QoS priority (gaming, video, VoIP)'),
                actionVerb: 'PRIORITIZE',
                contextClass: 'priority'
            },
            rate_limited: {
                label: _cb('connectionBuilder.type.rate_limited.label', 'Rate Limited'),
                icon: '<img src="/static/images/icons/18/activity.png" alt="" class="icon-png">',
                description: _cb('connectionBuilder.type.rate_limited.description', 'Allow with bandwidth limit'),
                actionVerb: 'LIMIT',
                contextClass: 'limited'
            },
            scheduled_access: {
                label: _cb('connectionBuilder.type.scheduled_access.label', 'Scheduled Access'),
                icon: '<img src="/static/images/icons/18/clock.png" alt="" class="icon-png">',
                description: _cb('connectionBuilder.type.scheduled_access.description', 'Allow only during specified hours'),
                actionVerb: 'SCHEDULE',
                contextClass: 'scheduled'
            },
            internet_only: {
                label: _cb('connectionBuilder.type.internet_only.label', 'Internet Only'),
                icon: '<img src="/static/images/icons/18/globe.png" alt="" class="icon-png">',
                description: _cb('connectionBuilder.type.internet_only.description', 'Allow internet but block LAN access'),
                actionVerb: 'ISOLATE',
                contextClass: 'internet'
            },
            hub_only: {
                label: _cb('connectionBuilder.type.hub_only.label', 'Hub Only'),
                icon: '<img src="/static/images/icons/18/home.png" alt="" class="icon-png">',
                description: _cb('connectionBuilder.type.hub_only.description', 'Allow communication only through designated hub'),
                actionVerb: 'HUB',
                contextClass: 'hub'
            },
            quarantine: {
                label: _cb('connectionBuilder.type.quarantine.label', 'Quarantine'),
                icon: '<img src="/static/images/icons/18/alert-triangle.png" alt="" class="icon-png">',
                description: _cb('connectionBuilder.type.quarantine.description', 'Block all traffic between these devices while one is under review'),
                actionVerb: 'QUARANTINE',
                contextClass: 'quarantine'
            }
        };

        this.trafficDirections = {
            bidirectional: {
                label: _cb('connectionBuilder.direction.bidirectional.label', 'Bidirectional'),
                icon: '<img src="/static/images/icons/18/link.png" alt="" class="icon-png">',
                description: _cb('connectionBuilder.direction.bidirectional.description', 'Both devices can initiate communication')
            },
            from_to: {
                label: _cb('connectionBuilder.direction.from_to.label', 'One-way (From → To)'),
                icon: '<img src="/static/images/icons/18/chevron-right.png" alt="" class="icon-png">',
                description: _cb('connectionBuilder.direction.from_to.description', 'Only source device can initiate communication')
            },
            to_from: {
                label: _cb('connectionBuilder.direction.to_from.label', 'One-way (To → From)'),
                icon: '<img src="/static/images/icons/18/chevron-left.png" alt="" class="icon-png">',
                description: _cb('connectionBuilder.direction.to_from.description', 'Only destination device can initiate communication')
            }
        };

        this.directionLabelsMultiDevice = {
            'one-to-many': {
                bidirectional: {
                    label: _cb('connectionBuilder.multi.both', 'Both directions'),
                    description: _cb('connectionBuilder.multi.bothTargets', 'Bidirectional communication with all target devices')
                },
                from_to: {
                    label: _cb('connectionBuilder.multi.outbound', 'Outbound only'),
                    description: _cb('connectionBuilder.multi.sourceSendsToTargets', 'Source device sends to all targets (no responses)')
                },
                to_from: {
                    label: _cb('connectionBuilder.multi.inbound', 'Inbound only'),
                    description: _cb('connectionBuilder.multi.targetsSendToSource', 'All target devices send to source (no responses)')
                }
            },
            'many-to-one': {
                bidirectional: {
                    label: _cb('connectionBuilder.multi.both', 'Both directions'),
                    description: _cb('connectionBuilder.multi.bothSources', 'Bidirectional communication with all source devices')
                },
                from_to: {
                    label: _cb('connectionBuilder.multi.inbound', 'Inbound only'),
                    description: _cb('connectionBuilder.multi.sourcesSendToTarget', 'All source devices send to target (no responses)')
                },
                to_from: {
                    label: _cb('connectionBuilder.multi.outbound', 'Outbound only'),
                    description: _cb('connectionBuilder.multi.targetSendsToSources', 'Target device sends to all sources (no responses)')
                }
            }
        };

        this.servicePresets = {
            http: { label: 'HTTP/HTTPS', ports: [80, 443], protocols: ['tcp'] },
            ssh: { label: 'SSH', ports: [22], protocols: ['tcp'] },
            ftp: { label: 'FTP', ports: [21, 22], protocols: ['tcp'] },
            email: { label: _cb('connectionBuilder.service.email', 'Email'), ports: [25, 110, 143, 993, 995], protocols: ['tcp'] },
            dns: { label: 'DNS', ports: [53], protocols: ['tcp', 'udp'] },
            dhcp: { label: 'DHCP', ports: [67, 68], protocols: ['udp'] },
            snmp: { label: 'SNMP', ports: [161, 162], protocols: ['udp'] },
            ping: { label: 'Ping (ICMP)', ports: [], protocols: ['icmp'] },
            syslog: { label: 'Syslog', ports: [514], protocols: ['udp'] },
            syslog_tls: { label: 'Syslog TLS', ports: [6514], protocols: ['tcp'] },
            gaming: { label: _cb('connectionBuilder.service.gaming', 'Gaming'), ports: [3074, 3478, 3479, 3480, 27015, 27036], protocols: ['udp', 'tcp'] },
            voip: { label: 'VoIP/SIP', ports: [5060, 5061, 10000, 20000], protocols: ['udp', 'tcp'] },
            video_conf: { label: _cb('connectionBuilder.service.video_conf', 'Video Conferencing'), ports: [3478, 3479, 3480, 3481, 19302, 19305], protocols: ['udp', 'tcp'] },
            streaming: { label: _cb('connectionBuilder.service.streaming', 'Streaming'), ports: [1935, 554, 8554], protocols: ['tcp'] },
            matter: { label: 'Matter', ports: [5540, 5541, 5353], protocols: ['udp', 'tcp'] },
            mqtt: { label: 'MQTT', ports: [1883, 8883], protocols: ['tcp'] },
            coap: { label: 'CoAP', ports: [5683, 5684], protocols: ['udp'] }
        };

        this.serviceCategories = {
            discovery: ['dns', 'dhcp', 'snmp', 'ping'],
            logging: ['syslog', 'syslog_tls'],
            general: ['http', 'ssh', 'ftp', 'email'],
            realtime: ['gaming', 'voip', 'video_conf', 'streaming'],
            iot: ['matter', 'mqtt', 'coap']
        };

        this.validationErrors = new Map();
        this._events = new EventEmitter();

        this._deviceCache = null;
        this._deviceCacheExpiry = 0;

        this.init();
    }

    init() {
        this._initPromise ??= this._init();
        return this._initPromise;
    }

    async _init() {
        await this.loadTexts();
        if (this._destroyed) return;
        this.createModal();
        this.setupEventListeners();
    }

    async loadTexts() {
        const langPath = `/static/data/i18n/${this.currentLang}/connection-builder.json`;
        const fallbackPath = '/static/data/i18n/en/connection-builder.json';
        try {
            this.texts = await window.APIClient.get(langPath, {
                absolute: true,
                silentError: true
            });
        } catch (primaryError) {
            try {
                this.texts = await window.APIClient.get(fallbackPath, {
                    absolute: true,
                    silentError: true
                });
            } catch (fallbackError) {
                GadnetLogger.error('[ConnectionBuilder] Failed to load i18n texts:', primaryError, fallbackError);
                this.texts = this.getDefaultTexts();
            }
        }
    }

    getDefaultTexts() {
        return {
            trafficDirections: {
                allow_communication: {
                    bidirectional: { label: 'Bidirectional', description: 'Both devices can initiate communication' },
                    from_to: { label: 'One-way (From → To)', description: 'Only source device can initiate communication' },
                    to_from: { label: 'One-way (To → From)', description: 'Only destination device can initiate communication' }
                },
                see_network: {
                    bidirectional: { label: 'Bidirectional', description: 'Allow discovery in both directions' },
                    from_to: { label: 'One-way (From → To)', description: 'Source can discover destination only' },
                    to_from: { label: 'One-way (To → From)', description: 'Destination can discover source only' }
                },
                block_communication: {
                    bidirectional: { label: 'Bidirectional', description: 'Block traffic in both directions' },
                    from_to: { label: 'One-way (From → To)', description: 'Block traffic from source to destination' },
                    to_from: { label: 'One-way (To → From)', description: 'Block traffic from destination to source' }
                },
                log_only: {
                    bidirectional: { label: 'Bidirectional', description: 'Log traffic in both directions' },
                    from_to: { label: 'One-way (From → To)', description: 'Log traffic from source to destination only' },
                    to_from: { label: 'One-way (To → From)', description: 'Log traffic from destination to source only' }
                }
            }
        };
    }

    async fetchDevicesCached() {
        const now = Date.now();
        if (this._deviceCache && now < this._deviceCacheExpiry) {
            return this._deviceCache;
        }

        let response;
        if (window.MockDataService && window.MockDataService.useMockData) {
            response = await window.MockDataService.fetch('network-map', '/network-map/devices');
        } else {
            response = await window.GadnetAuth.apiCall('/network-map/devices');
        }

        const devices = Array.isArray(response) ? response : (response.devices || []);
        this._deviceCache = devices;
        this._deviceCacheExpiry = now + 30000;
        return devices;
    }

    getDirectionDescription(connectionType, direction) {
        return this.texts?.trafficDirections?.[connectionType]?.[direction]?.description
            || this.trafficDirections[direction]?.description
            || '';
    }

    getDirectionLabel(connectionType, direction) {
        return this.texts?.trafficDirections?.[connectionType]?.[direction]?.label
            || this.trafficDirections[direction]?.label
            || '';
    }

    createModal() {
        this.modal = document.createElement('div');
        this.modal.className = 'connection-builder-modal';
        this.modal.hidden = true;

        this.modal.innerHTML = this.getModalHTML();
        document.body.appendChild(this.modal);

        this.setupModalEventListeners();
    }

    getModalHTML() {
        return `
            <div class="modal-overlay" role="dialog" aria-modal="true" aria-labelledby="connection-builder-title">
                <div class="modal-container large">
                    <div class="modal-header">
                        <h2 id="connection-builder-title" class="modal-title">
                            <img src="/static/images/icons/16/link.png" alt="" class="icon-png" loading="lazy" width="16" height="16">
                            ${_cbh('connectionBuilder.ui.modalTitle', 'Create Connection Rule')}
                        </h2>
                        <button type="button" class="modal-close" aria-label="${_cbh('connectionBuilder.ui.closeDialog', 'Close dialog')}">
                            <span aria-hidden="true">×</span>
                        </button>
                    </div>

                    <div class="modal-body">
                        <!-- Progress Steps -->
                        <div class="progress-steps">
                            <div class="step active" data-step="devices">
                                <span class="step-number">1</span>
                                <span class="step-label">${_cbh('connectionBuilder.ui.steps.devices', 'Select Devices')}</span>
                            </div>
                            <div class="step" data-step="configuration">
                                <span class="step-number">2</span>
                                <span class="step-label">${_cbh('connectionBuilder.ui.steps.configuration', 'Configure Rule')}</span>
                            </div>
                            <div class="step" data-step="review">
                                <span class="step-number">3</span>
                                <span class="step-label">${_cbh('connectionBuilder.ui.steps.review', 'Review & Create')}</span>
                            </div>
                        </div>

                        <!-- Step 1: Device Selection -->
                        ${this._modalStepDevices()}

                        <!-- Step 2: Rule Configuration -->
                        ${this._modalStepConfiguration()}

                        <!-- Step 3: Review -->
                        ${this._modalStepReview()}
                    </div>

                    <div class="modal-footer">
                        ${this._modalFooter()}
                    </div>
                </div>
            </div>
        `;
    }

    _modalStepDevices() {
        return `<div class="step-content" id="step-devices">
                            <div class="device-selection">
                                <div class="selection-header">
                                    <h3>${_cbh('connectionBuilder.devices.title', 'Select Source and Destination Devices')}</h3>
                                    <p>${_cbh('connectionBuilder.devices.intro', 'Choose the devices that will participate in this connection rule.')}</p>
                                </div>

                                <div class="device-selection-grid">
                                    <div class="device-selector source">
                                        <h4>${_cbh('connectionBuilder.devices.source', 'Source Device')}</h4>
                                        <div class="selected-device" id="source-device">
                                            <div class="device-placeholder">
                                                <span class="placeholder-icon"><svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="14" height="20" x="5" y="2" rx="2" ry="2"/><path d="M12 18h.01"/></svg></span>
                                                <span class="placeholder-text">${_cbh('connectionBuilder.devices.clickSource', 'Click to select source device')}</span>
                                            </div>
                                        </div>
                                        <button type="button" class="btn btn-secondary select-device-btn" data-type="source">
                                            ${_cbh('connectionBuilder.devices.selectSource', 'Select Source Device')}
                                        </button>
                                    </div>

                                    <div class="connection-arrow">
                                        <span class="arrow-icon">→</span>
                                    </div>

                                    <div class="device-selector destination">
                                        <h4>${_cbh('connectionBuilder.devices.destination', 'Destination Device')}</h4>
                                        <div class="selected-device" id="destination-device">
                                            <div class="device-placeholder">
                                                <span class="placeholder-icon"><svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="20" height="14" x="2" y="3" rx="2"/><line x1="8" x2="16" y1="21" y2="21"/><line x1="12" x2="12" y1="17" y2="21"/></svg></span>
                                                <span class="placeholder-text">${_cbh('connectionBuilder.devices.clickDestination', 'Click to select destination device')}</span>
                                            </div>
                                        </div>
                                        <button type="button" class="btn btn-secondary select-device-btn" data-type="destination">
                                            ${_cbh('connectionBuilder.devices.selectDestination', 'Select Destination Device')}
                                        </button>
                                    </div>
                                </div>

                                <!-- Device Browser -->
                                <div class="device-browser" style="display: none;">
                                    <div class="browser-header">
                                        <h4>${_cbh('connectionBuilder.devices.available', 'Available Devices')}</h4>
                                        <div class="browser-filters">
                                            <input type="text" class="form-input device-search" placeholder="${_cbh('connectionBuilder.devices.search', 'Search devices...')}">
                                            <!-- Options are filled from ConfigOptions
                                                 (see _populateZoneFilter): a hardcoded list
                                                 here omitted the admin zone and every zone
                                                 the operator creates, so those devices could
                                                 not be filtered for at all. -->
                                            <select class="form-select zone-filter">
                                                <option value="">${_cbh('connectionBuilder.devices.allZones', 'All Zones')}</option>
                                            </select>
                                        </div>
                                    </div>
                                    <div class="device-list"></div>
                                </div>
                            </div>
                        </div>`;
    }

    _modalStepConfiguration() {
        return `<div class="step-content" id="step-configuration" style="display: none;">
                            <form class="rule-configuration-form" novalidate>
                                <div class="config-section">
                                    <h3>${_cbh('connectionBuilder.ui.sections.connectionType', 'Connection Type')}</h3>
                                    <div class="connection-type-grid">
                                        ${this.getConnectionTypeOptions()}
                                    </div>
                                </div>

                                <div class="config-section" data-context="allow">
                                    <h3>${_cbh('connectionBuilder.ui.sections.trafficDirection', 'Traffic Direction')}</h3>
                                    <div class="direction-grid">
                                        ${this.getDirectionOptions()}
                                    </div>
                                </div>

                                <div class="config-section" data-context="allow">
                                    <h3>${_cbh('connectionBuilder.ui.sections.trafficScope', 'Traffic Scope')}</h3>

                                    <div class="traffic-scope-context" data-context="allow">
                                        <span class="context-icon"></span>
                                        <span class="context-text">${_cbh('connectionBuilder.scope.trafficTo', 'Traffic to ')}<strong>${_cbh('connectionBuilder.verb.ALLOW', 'ALLOW')}</strong></span>
                                    </div>

                                    <div class="traffic-scope-options">
                                        <label class="radio-card">
                                            <input type="radio" name="traffic_scope" value="all" checked>
                                            <span class="radio-card-content">
                                                <span class="radio-card-title">${_cbh('connectionBuilder.scope.all', 'All Traffic')}</span>
                                                <span class="radio-card-desc">${_cbh('connectionBuilder.scope.allDesc', 'Allow/block all ports and protocols')}</span>
                                            </span>
                                        </label>
                                        <label class="radio-card">
                                            <input type="radio" name="traffic_scope" value="services">
                                            <span class="radio-card-content">
                                                <span class="radio-card-title">${_cbh('connectionBuilder.scope.services', 'Specific Services')}</span>
                                                <span class="radio-card-desc">${_cbh('connectionBuilder.scope.servicesDesc', 'Select common services (HTTP, SSH, etc.)')}</span>
                                            </span>
                                        </label>
                                        <label class="radio-card">
                                            <input type="radio" name="traffic_scope" value="custom">
                                            <span class="radio-card-content">
                                                <span class="radio-card-title">${_cbh('connectionBuilder.scope.custom', 'Custom Ports')}</span>
                                                <span class="radio-card-desc">${_cbh('connectionBuilder.scope.customDesc', 'Specify exact ports and protocols')}</span>
                                            </span>
                                        </label>
                                    </div>

                                    <!-- Services Selection (hidden by default) -->
                                    <div class="services-selection" style="display: none;">
                                        <div class="services-grid">
                                            ${this.getServicesCheckboxes()}
                                        </div>
                                    </div>

                                    <!-- Custom Ports (hidden by default) -->
                                    <div class="custom-ports-section" style="display: none;">
                                        <div class="form-group">
                                            <label for="custom-ports" class="form-label">
                                                ${_cbh('connectionBuilder.ports.label', 'Ports')} <span class="required">*</span>
                                            </label>
                                            <input
                                                type="text"
                                                id="custom-ports"
                                                name="ports"
                                                class="form-input"
                                                placeholder="80, 443, 8080-8090"
                                                aria-describedby="ports-help ports-error"
                                            />
                                            <div id="ports-help" class="form-help">
                                                ${_cbh('connectionBuilder.ports.help', 'Enter ports separated by commas. Use dashes for ranges (e.g., 8080-8090)')}
                                            </div>
                                            <div id="ports-error" class="form-error" aria-live="polite"></div>
                                        </div>

                                        <div class="form-group">
                                            <label class="form-label">${_cbh('connectionBuilder.ports.protocols', 'Protocols')}</label>
                                            <div class="protocol-checkboxes">
                                                <label class="checkbox-label">
                                                    <input type="checkbox" name="protocols" value="tcp" checked>
                                                    <span class="checkbox-text">TCP</span>
                                                </label>
                                                <label class="checkbox-label">
                                                    <input type="checkbox" name="protocols" value="udp">
                                                    <span class="checkbox-text">UDP</span>
                                                </label>
                                            </div>
                                        </div>
                                    </div>
                                </div>

                                <div class="config-section">
                                    <h3>${_cbh('connectionBuilder.ui.sections.advancedOptions', 'Advanced Options')}</h3>

                                    <div class="form-group">
                                        <label class="checkbox-label">
                                            <input type="checkbox" id="temporary-rule" name="temporary">
                                            <span class="checkbox-text">${_cbh('connectionBuilder.advanced.temporary', 'Temporary Rule')}</span>
                                        </label>
                                        <div class="form-help">${_cbh('connectionBuilder.advanced.temporaryHelp', 'Enable if this rule should expire automatically')}</div>
                                    </div>

                                    <div class="temporary-options" style="display: none;">
                                        <div class="form-group">
                                            <label for="duration" class="form-label">${_cbh('connectionBuilder.advanced.duration', 'Duration (hours)')}</label>
                                            <select id="duration" name="duration_hours" class="form-select">
                                                <option value="1">${_cbh('connectionBuilder.advanced.duration1h', '1 hour')}</option>
                                                <option value="4">${_cbh('connectionBuilder.advanced.duration4h', '4 hours')}</option>
                                                <option value="8" selected>${_cbh('connectionBuilder.advanced.duration8h', '8 hours')}</option>
                                                <option value="24">${_cbh('connectionBuilder.advanced.duration1d', '1 day')}</option>
                                                <option value="168">${_cbh('connectionBuilder.advanced.duration1w', '1 week')}</option>
                                                <option value="720">${_cbh('connectionBuilder.advanced.duration1mo', '1 month')}</option>
                                            </select>
                                        </div>
                                    </div>

                                    <div class="form-group">
                                        <label for="user-specific" class="form-label">${_cbh('connectionBuilder.advanced.userSpecific', 'User-Specific Rule')}</label>
                                        <input
                                            type="text"
                                            id="user-specific"
                                            name="user_specific"
                                            class="form-input"
                                            placeholder="${_cbh('connectionBuilder.advanced.userPlaceholder', 'Leave empty for all users')}"
                                        />
                                        <div class="form-help">
                                            ${_cbh('connectionBuilder.advanced.userHelp', 'Restrict this rule to a specific username (optional)')}
                                        </div>
                                    </div>
                                </div>
                            </form>
                        </div>`;
    }

    _modalStepReview() {
        return `<div class="step-content" id="step-review" style="display: none;">
                            <div class="rule-review">
                                <h3>${_cbh('connectionBuilder.review.title', 'Review Connection Rule')}</h3>
                                <p>${_cbh('connectionBuilder.review.intro', 'Please review the connection rule details before creating.')}</p>

                                <div class="review-summary">
                                    <div class="summary-section">
                                        <h4>${_cbh('connectionBuilder.review.devices', 'Devices')}</h4>
                                        <div class="device-connection-visual">
                                            <div class="review-device source-review"></div>
                                            <div class="connection-visual">
                                                <div class="connection-line"></div>
                                                <div class="connection-arrow"></div>
                                            </div>
                                            <div class="review-device destination-review"></div>
                                        </div>
                                    </div>

                                    <div class="summary-section">
                                        <h4>${_cbh('connectionBuilder.review.configuration', 'Rule Configuration')}</h4>
                                        <div class="summary-grid">
                                            <div class="summary-item">
                                                <label>${_cbh('connectionBuilder.review.type', 'Type:')}</label>
                                                <span id="review-type"></span>
                                            </div>
                                            <div class="summary-item">
                                                <label>${_cbh('connectionBuilder.review.direction', 'Direction:')}</label>
                                                <span id="review-direction"></span>
                                            </div>
                                            <div class="summary-item">
                                                <label>${_cbh('connectionBuilder.review.ports', 'Ports:')}</label>
                                                <span id="review-ports"></span>
                                            </div>
                                            <div class="summary-item">
                                                <label>${_cbh('connectionBuilder.review.protocols', 'Protocols:')}</label>
                                                <span id="review-protocols"></span>
                                            </div>
                                            <div class="summary-item">
                                                <label>${_cbh('connectionBuilder.review.duration', 'Duration:')}</label>
                                                <span id="review-duration"></span>
                                            </div>
                                            <div class="summary-item">
                                                <label>${_cbh('connectionBuilder.review.user', 'User:')}</label>
                                                <span id="review-user"></span>
                                            </div>
                                        </div>
                                    </div>

                                    <!-- Security Validation Results -->
                                    <div class="summary-section">
                                        <h4>${_cbh('connectionBuilder.review.security', 'Security Validation')}</h4>
                                        <div class="validation-results">
                                            <div class="validation-status">
                                                <span class="status-icon">⏳</span>
                                                <span class="status-text">${_cbh('connectionBuilder.validation.checking', 'Checking zone compatibility (client-side)...')}</span>
                                            </div>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>`;
    }

    _modalFooter() {
        return `<div class="form-actions">
                            <button type="button" class="btn btn-secondary cancel-btn">
                                ${_cbh('action.cancel', 'Cancel')}
                            </button>
                            <button type="button" class="btn btn-secondary back-btn" style="display: none;">
                                ← ${_cbh('connectionBuilder.action.back', 'Back')}
                            </button>
                            <button type="button" class="btn btn-primary next-btn">
                                ${_cbh('connectionBuilder.action.next', 'Next')} →
                            </button>
                            <button type="button" class="btn btn-success create-btn" style="display: none;">
                                <span class="btn-text">${_cbh('connectionBuilder.action.create', 'Create Rule')}</span>
                                <span class="btn-spinner" style="display: none;">
                                    <span class="spinner"></span>
                                </span>
                            </button>
                        </div>`;
    }

    getConnectionTypeOptions() {
        return Object.entries(this.connectionTypes)
            .filter(([type]) => IMPLEMENTED_TYPES.includes(type))
            .map(([type, config]) => `
                <div class="connection-type-option" data-type="${type}" tabindex="0" role="radio" aria-checked="false" aria-label="${HTMLSecurity.escapeHtml(config.label)}">
                    <div class="option-header">
                        <span class="option-icon">${config.icon}</span>
                        <span class="option-label">${HTMLSecurity.escapeHtml(config.label)}</span>
                    </div>
                    <div class="option-description">${HTMLSecurity.escapeHtml(config.description)}</div>
                </div>
            `).join('');
    }

    getDirectionOptions() {
        return Object.entries(this.trafficDirections)
            .map(([direction, config]) => `
                <div class="direction-option" data-direction="${direction}" tabindex="0" role="radio" aria-checked="false" aria-label="${HTMLSecurity.escapeHtml(config.label)}">
                    <div class="option-header">
                        <span class="option-icon">${config.icon}</span>
                        <span class="option-label">${HTMLSecurity.escapeHtml(config.label)}</span>
                    </div>
                    <div class="option-description">${HTMLSecurity.escapeHtml(config.description)}</div>
                </div>
            `).join('');
    }

    getServicesCheckboxes() {
        return Object.entries(this.servicePresets)
            .map(([key, config]) => `
                <label class="service-checkbox">
                    <input type="checkbox" name="services" value="${key}">
                    <span class="service-label">${HTMLSecurity.escapeHtml(config.label)}</span>
                    <span class="service-ports">${config.ports.length ? config.ports.join(', ') : 'ICMP'}</span>
                </label>
            `).join('');
    }

    setupModalEventListeners() {
        const closeBtn = this.modal.querySelector('.modal-close');
        const cancelBtn = this.modal.querySelector('.cancel-btn');
        const overlay = this.modal.querySelector('.modal-overlay');

        closeBtn.addEventListener('click', () => this.close());
        cancelBtn.addEventListener('click', () => this.close());
        overlay.addEventListener('click', (event) => {
            if (event.target === overlay) {
                this.close();
            }
        });

        this.modal.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                this.close();
                return;
            }
            if (e.key === 'Tab') {
                const focusable = this.modal.querySelectorAll(
                    'button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex="0"]'
                );
                if (focusable.length === 0) return;
                const first = focusable[0];
                const last = focusable[focusable.length - 1];
                if (e.shiftKey && document.activeElement === first) {
                    e.preventDefault();
                    last.focus();
                } else if (!e.shiftKey && document.activeElement === last) {
                    e.preventDefault();
                    first.focus();
                }
            }
        });

        const nextBtn = this.modal.querySelector('.next-btn');
        const backBtn = this.modal.querySelector('.back-btn');
        const createBtn = this.modal.querySelector('.create-btn');

        nextBtn.addEventListener('click', () => this.nextStep());
        backBtn.addEventListener('click', () => this.previousStep());
        createBtn.addEventListener('click', () => this.createRule());

        const selectDeviceBtns = this.modal.querySelectorAll('.select-device-btn');
        selectDeviceBtns.forEach(btn => {
            btn.addEventListener('click', (event) => {
                this.showDeviceBrowser(event.target.dataset.type);
            });
        });

        const typeOptions = this.modal.querySelectorAll('.connection-type-option');
        typeOptions.forEach(option => {
            option.addEventListener('click', () => {
                this.selectConnectionType(option.dataset.type);
            });
            option.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    this.selectConnectionType(option.dataset.type);
                }
                this._handleGridArrowKeys(e, typeOptions);
            });
        });

        const directionOptions = this.modal.querySelectorAll('.direction-option');
        directionOptions.forEach(option => {
            option.addEventListener('click', () => {
                this.selectDirection(option.dataset.direction);
            });
            option.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    this.selectDirection(option.dataset.direction);
                }
                this._handleGridArrowKeys(e, directionOptions);
            });
        });

        const presetBtns = this.modal.querySelectorAll('.preset-btn');
        presetBtns.forEach(btn => {
            btn.addEventListener('click', () => {
                this.applyPortPreset(btn.dataset.preset);
            });
        });

        const trafficScopeRadios = this.modal.querySelectorAll('input[name="traffic_scope"]');
        trafficScopeRadios.forEach(radio => {
            radio.addEventListener('change', (event) => {
                this.toggleTrafficScope(event.target.value);
            });
        });

        const temporaryCheckbox = this.modal.querySelector('#temporary-rule');
        temporaryCheckbox.addEventListener('change', () => {
            this.toggleTemporaryOptions();
        });

        this.setupFormValidation();

        this._boundDocumentEscapeKeydown = (event) => {
            if (event.key === 'Escape' && this.isOpen()) {
                this.close();
            }
        };
        document.addEventListener('keydown', this._boundDocumentEscapeKeydown);
    }

    setupEventListeners() {
        if (window.NetworkMapApp?.registerCleanup) {
            window.NetworkMapApp.registerCleanup(() => this.destroy());
        }
    }

    setupFormValidation() {
        const portsInput = this.modal.querySelector('#custom-ports');
        portsInput.addEventListener('input', () => this.validatePorts());
        portsInput.addEventListener('blur', () => this.validatePorts());
    }

    setStep(step) {
        this.currentStep = step;

        const steps = this.modal.querySelectorAll('.step');
        steps.forEach(s => s.classList.remove('active', 'completed'));

        const currentStepElement = this.modal.querySelector(`[data-step="${step}"]`);
        if (currentStepElement) {
            currentStepElement.classList.add('active');

            let prevStep = currentStepElement.previousElementSibling;
            while (prevStep) {
                prevStep.classList.add('completed');
                prevStep = prevStep.previousElementSibling;
            }
        }

        const stepContents = this.modal.querySelectorAll('.step-content');
        stepContents.forEach(content => {
            content.style.display = 'none';
        });

        const currentContent = this.modal.querySelector(`#step-${step}`);
        if (currentContent) {
            currentContent.style.display = 'block';
        }

        this.updateNavigationButtons();
    }

    updateNavigationButtons() {
        const nextBtn = this.modal.querySelector('.next-btn');
        const backBtn = this.modal.querySelector('.back-btn');
        const createBtn = this.modal.querySelector('.create-btn');

        switch (this.currentStep) {
            case 'devices':
                nextBtn.style.display = 'inline-block';
                nextBtn.disabled = !this.fromDevice || !this.toDevice;
                backBtn.style.display = 'none';
                createBtn.style.display = 'none';
                break;
            case 'configuration':
                nextBtn.style.display = 'inline-block';
                backBtn.style.display = 'inline-block';
                createBtn.style.display = 'none';
                break;
            case 'review':
                nextBtn.style.display = 'none';
                backBtn.style.display = 'inline-block';
                createBtn.style.display = 'inline-block';
                break;
        }
    }

    nextStep() {
        switch (this.currentStep) {
            case 'devices':
                if (this.fromDevice && this.toDevice) {
                    this.setStep('configuration');
                }
                break;
            case 'configuration':
                if (this.validateConfiguration()) {
                    this.setStep('review');
                    this.populateReview();
                }
                break;
        }
    }

    previousStep() {
        switch (this.currentStep) {
            case 'configuration':
                this.setStep('devices');
                break;
            case 'review':
                this.setStep('configuration');
                break;
        }
    }

    async showDeviceBrowser(type) {
        const browser = this.modal.querySelector('.device-browser');
        const deviceList = browser.querySelector('.device-list');
        const browserHeader = browser.querySelector('.browser-header');

        browser.style.display = 'block';
        browser.dataset.selectionType = type;

        const isMultiSelect = this.shouldAllowMultiSelect(type);
        let doneBtn = browser.querySelector('.multi-select-done-btn');

        if (isMultiSelect) {
            if (!doneBtn) {
                doneBtn = document.createElement('button');
                doneBtn.className = 'btn btn-primary multi-select-done-btn';
                doneBtn.textContent = _cb('connectionBuilder.action.done', 'Done');
                doneBtn.addEventListener('click', () => this.finishMultiSelect());
                const filtersDiv = browserHeader.querySelector('.browser-filters');
                browserHeader.insertBefore(doneBtn, filtersDiv);
            }
            doneBtn.style.display = 'inline-flex';

            const targetArray = type === 'source' ? this.sourceDevices : this.targetDevices;
            browserHeader.querySelector('h4').textContent =
                _cb('connectionBuilder.devices.selectedCount', 'Select Devices ({n} selected)', { n: targetArray.length });
        } else {
            if (doneBtn) {
                doneBtn.style.display = 'none';
            }
            browserHeader.querySelector('h4').textContent = _cb('connectionBuilder.devices.available', 'Available Devices');
        }

        try {
            const devices = await this.fetchDevicesCached();

            DOMBuilder.replaceContent(deviceList, []);
            devices.forEach(device => {
                const deviceElement = this.createDeviceListElement(device);
                deviceList.appendChild(deviceElement);
            });

            const deviceItems = deviceList.querySelectorAll('.device-list-item');
            deviceItems.forEach(item => {
                item.addEventListener('click', () => {
                    this.selectDevice(type, item._deviceData);
                });
            });

            if (isMultiSelect) {
                this.updateBrowserSelection(type);
            }

            this.setupDeviceBrowserFilters(devices);

        } catch (error) {
            GadnetLogger.error('[ConnectionBuilder] Failed to load devices:', error);
            const errorDiv = DOMBuilder.createDiv({
                className: 'error-message',
                textContent: _cb('connectionBuilder.devices.loadFailed', 'Failed to load devices')
            });
            DOMBuilder.replaceContent(deviceList, [errorDiv]);
        }
    }

    createDeviceIconElement(deviceType, size = 24) {
        const iconName = window.GadnetDeviceLabel
            ? window.GadnetDeviceLabel.iconName({ device_type: deviceType })
            : 'help-circle';
        const img = document.createElement('img');
        img.src = `/static/images/icons/${size}/${iconName}.png`;
        img.alt = '';
        img.className = 'icon-png device-type-icon';
        return img;
    }

    async _populateZoneFilter(zoneFilter, devices) {
        if (!zoneFilter) return;
        let zones = [];
        try {
            if (typeof ConfigOptions !== 'undefined' && ConfigOptions.getZones) {
                zones = await ConfigOptions.getZones();
            }
        } catch (err) {
            GadnetLogger.warn('[ConnectionBuilder] zone list unavailable:', err);
        }
        if (!Array.isArray(zones) || zones.length === 0) {
            const seen = new Set();
            (devices || []).forEach(d => { if (d && d.zone) seen.add(d.zone); });
            zones = [...seen].sort().map(value => ({ value, label: value }));
        }
        const previous = zoneFilter.value;
        while (zoneFilter.options.length > 1) zoneFilter.remove(1);
        zones.forEach(zone => {
            const option = document.createElement('option');
            option.value = zone.value;
            option.textContent = zone.label || zone.value;
            zoneFilter.appendChild(option);
        });
        if (previous && [...zoneFilter.options].some(o => o.value === previous)) {
            zoneFilter.value = previous;
        }
    }

    setupDeviceBrowserFilters(devices) {
        const searchInput = this.modal.querySelector('.device-search');
        const zoneFilter = this.modal.querySelector('.zone-filter');
        const deviceList = this.modal.querySelector('.device-list');

        this._populateZoneFilter(zoneFilter, devices);

        const filterDevices = () => {
            const searchTerm = searchInput.value.toLowerCase();
            const selectedZone = zoneFilter.value;

            const filteredDevices = devices.filter(device => {
                const matchesSearch = !searchTerm ||
                    (device.name || '').toLowerCase().includes(searchTerm) ||
                    (device.mac_address || '').toLowerCase().includes(searchTerm) ||
                    (device.ip_address && device.ip_address.includes(searchTerm));

                const matchesZone = !selectedZone || device.zone === selectedZone;

                return matchesSearch && matchesZone;
            });

            DOMBuilder.replaceContent(deviceList, []);
            filteredDevices.forEach(device => {
                const deviceElement = this.createDeviceListElement(device);
                deviceList.appendChild(deviceElement);
            });

            const deviceItems = deviceList.querySelectorAll('.device-list-item');
            deviceItems.forEach(item => {
                item.addEventListener('click', () => {
                    const type = this.modal.querySelector('.device-browser').dataset.selectionType;
                    this.selectDevice(type, item._deviceData);
                });
            });

            const type = this.modal.querySelector('.device-browser').dataset.selectionType;
            if (this.shouldAllowMultiSelect(type)) {
                this.updateBrowserSelection(type);
            }
        };

        const debouncedFilter = (typeof debounce === 'function')
            ? debounce(filterDevices, 200)
            : (() => {
                let timer = null;
                return () => {
                    if (timer) clearTimeout(timer);
                    timer = setTimeout(filterDevices, 200);
                };
            })();

        if (this._deviceFilterHandlers) {
            searchInput.removeEventListener('input', this._deviceFilterHandlers.input);
            zoneFilter.removeEventListener('change', this._deviceFilterHandlers.change);
        }
        this._deviceFilterHandlers = { input: debouncedFilter, change: filterDevices };
        searchInput.addEventListener('input', debouncedFilter);
        zoneFilter.addEventListener('change', filterDevices);
    }

    shouldAllowMultiSelect(selectionType) {
        if (this.connectionMode === 'one-to-many' && selectionType === 'destination') {
            return true;
        }
        if (this.connectionMode === 'many-to-one' && selectionType === 'source') {
            return true;
        }
        return false;
    }

    selectDevice(type, device) {
        const isMultiSelect = this.shouldAllowMultiSelect(type);

        if (isMultiSelect) {
            const targetArray = type === 'source' ? this.sourceDevices : this.targetDevices;
            const index = targetArray.findIndex(d => d.mac_address === device.mac_address);

            if (index >= 0) {
                targetArray.splice(index, 1);
            } else {
                targetArray.push(device);
            }
            if (type === 'source') this.fromDevice = targetArray[0] || null;
            else this.toDevice = targetArray[0] || null;
            this.updateNavigationButtons();

            this.updateBrowserSelection(type);

            const containerId = type === 'source' ? 'source-device' : 'destination-device';
            this.updateSelectedDevices(containerId, targetArray);

            const browser = this.modal.querySelector('.device-browser');
            const headerTitle = browser.querySelector('.browser-header h4');
            headerTitle.textContent = _cb('connectionBuilder.devices.selectedCount', 'Select Devices ({n} selected)', { n: targetArray.length });

            return;
        }

        if (type === 'source') {
            this.fromDevice = device;
            this.sourceDevices = [device];
            this.updateSelectedDevice('source-device', device);
        } else {
            this.toDevice = device;
            this.targetDevices = [device];
            this.updateSelectedDevice('destination-device', device);
        }

        this.modal.querySelector('.device-browser').style.display = 'none';

        this.updateNavigationButtons();

        this.validateDeviceCompatibility();
    }

    updateBrowserSelection(type) {
        const browser = this.modal.querySelector('.device-browser');
        const targetArray = type === 'source' ? this.sourceDevices : this.targetDevices;
        const selectedMacs = new Set(targetArray.map(d => d.mac_address));

        browser.querySelectorAll('.device-list-item').forEach(item => {
            const mac = item._deviceData?.mac_address;
            if (selectedMacs.has(mac)) {
                item.classList.add('selected');
            } else {
                item.classList.remove('selected');
            }
        });
    }

    finishMultiSelect() {
        const browser = this.modal.querySelector('.device-browser');
        const type = browser.dataset.selectionType;

        if (type === 'source' && this.sourceDevices.length > 0) {
            this.fromDevice = this.sourceDevices[0];
        } else if (type === 'source') {
            this.fromDevice = null;
        } else if (type === 'destination') {
            this.toDevice = this.targetDevices[0] || null;
        }

        browser.style.display = 'none';
        this.updateNavigationButtons();
        this.validateDeviceCompatibility();
    }

    updateSelectedDevice(containerId, device) {
        const container = this.modal.querySelector(`#${containerId}`);

        const deviceInfo = DOMBuilder.createDiv({ className: 'selected-device-info' });

        const icon = document.createElement('span');
        icon.className = 'device-icon';
        icon.appendChild(this.createDeviceIconElement(device.device_type, 24));

        const details = DOMBuilder.createDiv({ className: 'device-details' });

        const name = DOMBuilder.createDiv({ className: 'device-name' });
        name.textContent = device.name;

        const meta = DOMBuilder.createDiv({ className: 'device-meta' });

        const zone = document.createElement('span');
        zone.className = `device-zone zone-${_cbZoneCssKey(device.zone)}`;
        zone.textContent = device.zone;

        const ip = document.createElement('span');
        ip.className = 'device-ip';
        ip.textContent = device.ip_address || _cb('connectionBuilder.device.noIp', 'No IP');

        meta.appendChild(zone);
        meta.appendChild(ip);

        details.appendChild(name);
        details.appendChild(meta);

        deviceInfo.appendChild(icon);
        deviceInfo.appendChild(details);

        DOMBuilder.replaceContent(container, [deviceInfo]);
    }

    updateSelectedDevices(containerId, devices) {
        const container = this.modal.querySelector(`#${containerId}`);
        if (!container) return;

        DOMBuilder.replaceContent(container, []);

        if (devices.length === 1) {
            this.updateSelectedDevice(containerId, devices[0]);
            return;
        }

        const chipsContainer = DOMBuilder.createDiv({ className: 'device-chips-container' });

        devices.forEach(device => {
            const chip = DOMBuilder.createDiv({ className: 'device-chip' });

            const icon = document.createElement('span');
            icon.className = 'device-chip-icon';
            icon.appendChild(this.createDeviceIconElement(device.device_type, 16));

            const name = document.createElement('span');
            name.className = 'device-chip-name';
            name.textContent = device.name || device.ip_address || device.mac_address;

            chip.appendChild(icon);
            chip.appendChild(name);
            chipsContainer.appendChild(chip);
        });

        container.appendChild(chipsContainer);
    }

    validateDeviceCompatibility() {
        if (!this.fromDevice || !this.toDevice) return;

        if (this.fromDevice.mac_address === this.toDevice.mac_address) {
            this.showValidationWarning(_cb('connectionBuilder.validation.sameDevice', 'Cannot create rule between the same device'));
            return false;
        }

        const zoneWarnings = this.checkZoneCompatibility(this.fromDevice.zone, this.toDevice.zone);
        if (zoneWarnings.length > 0) {
            this.showValidationWarning(_cb('connectionBuilder.validation.zoneCompat', 'Zone compatibility: {warnings}', { warnings: zoneWarnings.join(', ') }));
        }

        return true;
    }

    checkZoneCompatibility(fromZone, toZone) {
        const warnings = [];

        const isIso = z => (typeof ConfigOptions !== 'undefined' && ConfigOptions.isIsolationZone)
            ? ConfigOptions.isIsolationZone(z)
            : ['isolation', 'isolated'].includes(z);
        if (isIso(fromZone) || isIso(toZone)) {
            warnings.push(_cb('connectionBuilder.warn.isolated', 'Isolated zone devices have restricted communication'));
        }

        if (fromZone === 'guest' && toZone === 'trusted') {
            warnings.push(_cb('connectionBuilder.warn.guestTrusted', 'Guest to trusted communication requires special approval'));
        }

        if (fromZone === 'iot' && toZone === 'trusted') {
            warnings.push(_cb('connectionBuilder.warn.iotTrusted', 'IoT to trusted communication should be limited'));
        }

        return warnings;
    }

    showValidationWarning(message) {
        if (!this.modal) return;
        let warningContainer = this.modal.querySelector('.validation-warnings');
        if (!warningContainer) {
            warningContainer = document.createElement('div');
            warningContainer.className = 'validation-warnings';
            warningContainer.setAttribute('role', 'alert');
            const stepContent = this.modal.querySelector('.step-content');
            if (stepContent) {
                stepContent.prepend(warningContainer);
            }
        }
        const warningEl = document.createElement('div');
        warningEl.className = 'validation-warning';
        warningEl.textContent = message;
        warningContainer.appendChild(warningEl);
    }

    validateConfiguration() {
        this.clearAllErrors();

        const trafficScope = this.modal.querySelector('input[name="traffic_scope"]:checked')?.value || 'all';

        if (trafficScope === 'all') {
            return true;
        }

        if (trafficScope === 'services') {
            return this.validateServices();
        }

        const portsValid = this.validatePorts();
        const protocolsValid = this.validateProtocols();

        return portsValid && protocolsValid;
    }

    validateServices() {
        const selectedServices = this.modal.querySelectorAll('input[name="services"]:checked');

        if (selectedServices.length === 0) {
            this.showValidationWarning(_cb('connectionBuilder.validation.selectService', 'Please select at least one service'));
            return false;
        }

        return true;
    }

    validatePorts() {
        const portsInput = this.modal.querySelector('#custom-ports');
        const value = portsInput.value.trim();

        this.clearFieldError('ports');

        if (!value) {
            this.setFieldError('ports', _cb('connectionBuilder.validation.portsRequired', 'Ports are required'));
            return false;
        }

        const portPattern = /^(\d+(-\d+)?)(,\s*\d+(-\d+)?)*$/;
        if (!portPattern.test(value)) {
            this.setFieldError('ports', _cb('connectionBuilder.validation.portFormat', 'Invalid port format. Use commas and dashes for ranges.'));
            return false;
        }

        const parts = value.split(',').map(p => p.trim());
        for (const part of parts) {
            if (part.includes('-')) {
                const [start, end] = part.split('-').map(Number);
                if (start < 1 || start > 65535 || end < 1 || end > 65535 || start >= end) {
                    this.setFieldError('ports', _cb('connectionBuilder.validation.portRange', 'Invalid port range. Ports must be 1-65535.'));
                    return false;
                }
            } else {
                const port = Number(part);
                if (port < 1 || port > 65535) {
                    this.setFieldError('ports', _cb('connectionBuilder.validation.portBounds', 'Ports must be between 1 and 65535.'));
                    return false;
                }
            }
        }

        return true;
    }

    validateProtocols() {
        const protocolCheckboxes = this.modal.querySelectorAll('input[name="protocols"]:checked');

        if (protocolCheckboxes.length === 0) {
            this.setFieldError('protocols', _cb('connectionBuilder.validation.protocolRequired', 'At least one protocol must be selected'));
            return false;
        }

        return true;
    }

    setFieldError(fieldName, message) {
        this.validationErrors.set(fieldName, message);

        const errorDiv = this.modal.querySelector(`#${fieldName}-error`);
        const inputField = this.modal.querySelector(`#custom-${fieldName}`);

        if (errorDiv) {
            errorDiv.textContent = message;
            errorDiv.style.display = 'block';
        }

        if (inputField) {
            inputField.classList.add('error');
            inputField.setAttribute('aria-invalid', 'true');
        }
    }

    clearFieldError(fieldName) {
        this.validationErrors.delete(fieldName);

        const errorDiv = this.modal.querySelector(`#${fieldName}-error`);
        const inputField = this.modal.querySelector(`#custom-${fieldName}`);

        if (errorDiv) {
            errorDiv.textContent = '';
            errorDiv.style.display = 'none';
        }

        if (inputField) {
            inputField.classList.remove('error');
            inputField.setAttribute('aria-invalid', 'false');
        }
    }

    clearAllErrors() {
        for (const fieldName of this.validationErrors.keys()) {
            this.clearFieldError(fieldName);
        }
    }

    _handleGridArrowKeys(e, options) {
        const keys = ['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight'];
        if (!keys.includes(e.key)) return;
        e.preventDefault();

        const optionsArray = Array.from(options);
        const currentIndex = optionsArray.indexOf(document.activeElement);
        if (currentIndex === -1) return;

        let nextIndex;
        if (e.key === 'ArrowDown' || e.key === 'ArrowRight') {
            nextIndex = (currentIndex + 1) % optionsArray.length;
        } else {
            nextIndex = (currentIndex - 1 + optionsArray.length) % optionsArray.length;
        }

        optionsArray[nextIndex].focus();
    }

    selectConnectionType(type) {
        const options = this.modal.querySelectorAll('.connection-type-option');
        options.forEach(option => {
            option.classList.remove('selected');
            option.setAttribute('aria-checked', 'false');
        });

        const selectedOption = this.modal.querySelector(`[data-type="${type}"]`);
        selectedOption.classList.add('selected');
        selectedOption.setAttribute('aria-checked', 'true');

        this.updateTrafficScopeContext(type);

        this.updateDirectionDescriptions(type);
        this.updateDirectionSectionContext(type);

    }

    updateDirectionDescriptions(connectionType) {
        const directionOptions = this.modal.querySelectorAll('.direction-option');

        directionOptions.forEach(option => {
            const direction = option.dataset.direction;
            const descEl = option.querySelector('.option-description');
            const labelEl = option.querySelector('.option-label');

            if (descEl) {
                descEl.textContent = this.getDirectionDescription(connectionType, direction);
            }

            if (labelEl && this.connectionMode === 'one-to-one') {
                const label = this.getDirectionLabel(connectionType, direction);
                if (label) {
                    labelEl.textContent = label;
                }
            }
        });
    }

    updateDirectionSectionContext(connectionType) {
        const config = this.connectionTypes[connectionType];
        const directionSection = this.modal.querySelector('.direction-grid')?.closest('.config-section');

        if (directionSection && config) {
            directionSection.dataset.context = config.contextClass;
        }
    }

    updateTrafficScopeContext(connectionType) {
        const config = this.connectionTypes[connectionType];
        const contextEl = this.modal.querySelector('.traffic-scope-context');
        const configSection = this.modal.querySelector('.config-section[data-context]');

        if (contextEl && config) {
            const textEl = contextEl.querySelector('.context-text');
            if (textEl) {
                textEl.textContent = '';
                textEl.appendChild(document.createTextNode(_cb('connectionBuilder.scope.trafficTo', 'Traffic to ')));
                const strong = document.createElement('strong');
                strong.textContent = _cb(`connectionBuilder.verb.${config.actionVerb}`, config.actionVerb);
                textEl.appendChild(strong);
            }

            contextEl.dataset.context = config.contextClass;
        }

        if (configSection && config) {
            configSection.dataset.context = config.contextClass;
        }

        this.restrictTrafficScopeOptions(connectionType, true);
    }

    restrictTrafficScopeOptions(connectionType, typeChanged = false) {
        const allTrafficRadio = this.modal.querySelector('input[name="traffic_scope"][value="all"]');
        const allTrafficLabel = allTrafficRadio?.closest('.radio-card');
        const customPortsRadio = this.modal.querySelector('input[name="traffic_scope"][value="custom"]');
        const customPortsLabel = customPortsRadio?.closest('.radio-card');
        const servicesRadio = this.modal.querySelector('input[name="traffic_scope"][value="services"]');
        const serviceCheckboxes = this.modal.querySelectorAll('input[name="services"]');

        let allowedCategories = [];
        let hideAllTraffic = false;
        let hideCustomPorts = false;

        switch (connectionType) {
            case 'see_network':
                allowedCategories = ['discovery'];
                hideAllTraffic = true;
                hideCustomPorts = true;
                break;
            case 'log_only':
                allowedCategories = ['logging'];
                hideAllTraffic = true;
                hideCustomPorts = false;
                break;
            case 'priority_traffic':
                allowedCategories = ['realtime'];
                hideAllTraffic = false;
                hideCustomPorts = false;
                break;
            case 'internet_only':
                allowedCategories = ['general', 'realtime', 'iot'];
                hideAllTraffic = false;
                hideCustomPorts = false;
                break;
            case 'hub_only':
                allowedCategories = ['iot'];
                hideAllTraffic = true;
                hideCustomPorts = false;
                break;
            case 'quarantine':
                allowedCategories = [];
                hideAllTraffic = true;
                hideCustomPorts = true;
                break;
            default:
                allowedCategories = ['discovery', 'logging', 'general', 'realtime', 'iot'];
        }

        if (allTrafficLabel) {
            allTrafficLabel.style.display = hideAllTraffic ? 'none' : '';
        }

        if (customPortsLabel) {
            customPortsLabel.style.display = hideCustomPorts ? 'none' : '';
        }

        if (((hideAllTraffic || (typeChanged && connectionType === 'allow_communication')) && allTrafficRadio?.checked) ||
            (hideCustomPorts && customPortsRadio?.checked)) {
            if (servicesRadio) {
                servicesRadio.checked = true;
                this.toggleTrafficScope('services');
            }
        }

        serviceCheckboxes.forEach(checkbox => {
            const serviceKey = checkbox.value;
            const checkboxLabel = checkbox.closest('.service-checkbox');

            const isAllowed = allowedCategories.some(cat =>
                this.serviceCategories[cat]?.includes(serviceKey)
            );

            if (checkboxLabel) {
                checkboxLabel.style.display = isAllowed ? '' : 'none';
            }

            if (!isAllowed) {
                checkbox.checked = false;
            }
        });
    }

    selectDirection(direction) {
        const options = this.modal.querySelectorAll('.direction-option');
        options.forEach(option => {
            option.classList.remove('selected');
            option.setAttribute('aria-checked', 'false');
        });

        const selectedOption = this.modal.querySelector(`[data-direction="${direction}"]`);
        selectedOption.classList.add('selected');
        selectedOption.setAttribute('aria-checked', 'true');
    }

    updateDirectionLabels() {
        const directionOptions = this.modal.querySelectorAll('.direction-option');

        const modeLabels = this.directionLabelsMultiDevice[this.connectionMode];

        directionOptions.forEach(option => {
            const direction = option.dataset.direction;
            const config = modeLabels
                ? { ...this.trafficDirections[direction], ...modeLabels[direction] }
                : this.trafficDirections[direction];

            const labelEl = option.querySelector('.option-label');
            const descEl = option.querySelector('.option-description');

            if (labelEl) labelEl.textContent = config.label;
            if (descEl) descEl.textContent = config.description;
        });
    }

    applyPortPreset(preset) {
        const config = this.servicePresets[preset];
        if (!config) return;

        const portsInput = this.modal.querySelector('#custom-ports');
        const protocolCheckboxes = this.modal.querySelectorAll('input[name="protocols"]');

        if (preset === 'custom') {
            portsInput.value = '';
            portsInput.focus();
            return;
        }

        portsInput.value = config.ports.join(',');

        protocolCheckboxes.forEach(checkbox => {
            checkbox.checked = config.protocols.includes(checkbox.value);
        });

        this.validatePorts();
    }

    toggleTemporaryOptions() {
        const checkbox = this.modal.querySelector('#temporary-rule');
        const options = this.modal.querySelector('.temporary-options');

        options.style.display = checkbox.checked ? 'block' : 'none';
    }

    toggleTrafficScope(scope) {
        const servicesSection = this.modal.querySelector('.services-selection');
        const customSection = this.modal.querySelector('.custom-ports-section');

        servicesSection.style.display = scope === 'services' ? 'block' : 'none';
        customSection.style.display = scope === 'custom' ? 'block' : 'none';

        const selectedType = this.modal.querySelector('.connection-type-option.selected')?.dataset.type;
        if (selectedType) {
            this.restrictTrafficScopeOptions(selectedType);
        }
    }

    collectPortsFromServices() {
        const selected = this.modal.querySelectorAll('input[name="services"]:checked');
        const ports = new Set();
        const protocols = new Set();

        selected.forEach(checkbox => {
            const config = this.servicePresets[checkbox.value];
            if (config) {
                config.ports.forEach(p => ports.add(p));
                config.protocols.forEach(p => protocols.add(p));
            }
        });

        return {
            ports: Array.from(ports).sort((a, b) => a - b),
            protocols: Array.from(protocols)
        };
    }

    populateReview() {
        this.updateReviewDevice('source-review', this.connectionMode === 'many-to-one' ? this.sourceDevices : [this.fromDevice]);
        this.updateReviewDevice('destination-review', this.connectionMode === 'one-to-many' ? this.targetDevices : [this.toDevice]);

        const form = this.modal.querySelector('.rule-configuration-form');
        const formData = new FormData(form);

        const selectedType = this.modal.querySelector('.connection-type-option.selected')?.dataset.type;
        const selectedDirection = this.modal.querySelector('.direction-option.selected')?.dataset.direction;

        this.modal.querySelector('#review-type').textContent =
            this.connectionTypes[selectedType]?.label || _cb('connectionBuilder.review.notSelected', 'Not selected');
        this.modal.querySelector('#review-direction').textContent =
            this.trafficDirections[selectedDirection]?.label || _cb('connectionBuilder.review.notSelected', 'Not selected');

        const trafficScope = formData.get('traffic_scope') || 'all';
        let portsText = '';
        let protocolsText = '';

        if (trafficScope === 'all') {
            portsText = _cb('connectionBuilder.review.allPorts', 'All Ports');
            protocolsText = 'TCP, UDP, ICMP';
        } else if (trafficScope === 'services') {
            const serviceData = this.collectPortsFromServices();
            const selectedServices = Array.from(this.modal.querySelectorAll('input[name="services"]:checked'))
                .map(cb => this.servicePresets[cb.value]?.label)
                .filter(Boolean);
            portsText = selectedServices.length > 0 ? selectedServices.join(', ') : _cb('connectionBuilder.review.noServices', 'No services selected');
            protocolsText = serviceData.protocols.length > 0
                ? serviceData.protocols.join(', ').toUpperCase()
                : _cb('connectionBuilder.review.notSelected', 'Not selected');
        } else {
            portsText = formData.get('ports') || _cb('connectionBuilder.review.notConfigured', 'Not configured');
            const protocols = Array.from(formData.getAll('protocols'));
            protocolsText = protocols.length > 0 ? protocols.join(', ').toUpperCase() : _cb('connectionBuilder.review.notSelected', 'Not selected');
        }

        this.modal.querySelector('#review-ports').textContent = portsText;
        this.modal.querySelector('#review-protocols').textContent = protocolsText;

        const temporary = formData.get('temporary') === 'on';
        const duration = formData.get('duration_hours');
        this.modal.querySelector('#review-duration').textContent =
            temporary ? _cb('connectionBuilder.review.hours', '{n} hours', { n: duration }) : _cb('connectionBuilder.review.permanent', 'Permanent');

        const userSpecific = formData.get('user_specific');
        this.modal.querySelector('#review-user').textContent =
            userSpecific || _cb('connectionBuilder.review.allUsers', 'All users');

        this.performSecurityValidation();
    }

    updateReviewDevice(containerId, device) {
        const container = this.modal.querySelector(`.${containerId}`);
        if (Array.isArray(device)) {
            DOMBuilder.replaceContent(container, []);
            for (const entry of device) {
                const holder = document.createElement('div');
                this.updateSelectedDeviceInReview(holder, entry);
                container.appendChild(holder);
            }
            return;
        }
        this.updateSelectedDeviceInReview(container, device);
    }

    updateSelectedDeviceInReview(container, device) {

        const deviceInfo = DOMBuilder.createDiv({ className: 'review-device-info' });

        const icon = document.createElement('span');
        icon.className = 'device-icon';
        icon.appendChild(this.createDeviceIconElement(device.device_type, 24));

        const details = DOMBuilder.createDiv({ className: 'device-details' });

        const name = DOMBuilder.createDiv({ className: 'device-name' });
        name.textContent = device.name;

        const zone = DOMBuilder.createDiv({ className: `device-zone zone-${_cbZoneCssKey(device.zone)}` });
        zone.textContent = device.zone;

        details.appendChild(name);
        details.appendChild(zone);

        deviceInfo.appendChild(icon);
        deviceInfo.appendChild(details);

        DOMBuilder.replaceContent(container, [deviceInfo]);
    }

    async performSecurityValidation() {
        const validationElement = this.modal.querySelector('.validation-status');

        try {
            this.setValidationStatus(validationElement, 'clock', _cb('connectionBuilder.validation.checking', 'Checking zone compatibility (client-side)...'), 'pending');

            await new Promise(resolve => setTimeout(resolve, 1000));

            const warnings = this.checkZoneCompatibility(this.fromDevice.zone, this.toDevice.zone);

            if (warnings.length === 0) {
                this.setValidationStatus(validationElement, 'checkCircle', _cb('connectionBuilder.validation.passed', 'Client-side compatibility check passed'), 'success');
            } else {
                this.setValidationStatus(
                    validationElement,
                    'alertTriangle',
                    _cb('connectionBuilder.validation.warnings', 'Rule has security warnings: {warnings}', { warnings: warnings.join(', ') }),
                    'warning'
                );
            }

        } catch (error) {
            this.setValidationStatus(validationElement, 'xCircle', _cb('connectionBuilder.validation.failed', 'Security validation failed. Please try again.'), 'error');
        }
    }

    setValidationStatus(container, iconName, text, cssClass = '') {
        const iconSpan = document.createElement('span');
        iconSpan.className = `status-icon ${cssClass}`;

        if (typeof LucideIcons !== 'undefined' && LucideIcons.icons[iconName]) {
            iconSpan.appendChild(LucideIcons.createSafe(iconName, { size: 18 }));
        } else {
            const fallbackPng = {
                'checkCircle': 'check.png',
                'xCircle': 'x.png',
                'alertTriangle': 'alert-circle.png',
                'clock': 'clock.png'
            };
            const file = fallbackPng[iconName];
            if (file) {
                const img = document.createElement('img');
                img.src = `/static/images/icons/16/${file}`;
                img.alt = '';
                img.className = 'icon-png';
                img.loading = 'lazy';
                img.width = 16;
                img.height = 16;
                iconSpan.appendChild(img);
            } else {
                iconSpan.textContent = '•';
            }
        }

        const textSpan = document.createElement('span');
        textSpan.className = 'status-text';
        textSpan.textContent = text;

        DOMBuilder.replaceContent(container, [iconSpan, textSpan]);
    }

    async createRule() {
        if (this._creatingRules) return;
        if (!this.fromDevice || !this.toDevice) {
            this.showNotification(_cb('connectionBuilder.validation.devicesRequired', 'Source and destination devices are required'), 'error');
            return;
        }

        this._creatingRules = true;
        this.setLoading(true);

        try {
            const requests = this.collectRuleRequests();
            const responses = [];
            this._createdRequests ||= new Map();
            for (const ruleData of requests) {
                const requestKey = JSON.stringify(ruleData);
                if (this._createdRequests.has(requestKey)) {
                    responses.push(this._createdRequests.get(requestKey));
                    continue;
                }

                let response;
                if (window.MockDataService && window.MockDataService.useMockData) {
                    response = await window.MockDataService.fetch('network-map', '/network-map/connection-rules', {
                        method: 'POST',
                        body: JSON.stringify(ruleData)
                    });
                } else {
                    response = await window.GadnetAuth.apiCall('/network-map/connection-rules', {
                        method: 'POST',
                        body: JSON.stringify(ruleData)
                    });
                }

                this._createdRequests.set(requestKey, response);
                responses.push(response);
                this.emit('ruleCreated', response);
                this._notifyRuleCreated(response);
            }

            if (responses.some(response => response && response.enforced === false)) {
                this.showNotification(t('networkMap.builder.ruleNotEnforced'), 'warning');
            } else if (responses.some(response => response && Array.isArray(response.unresolved_peers)
                       && response.unresolved_peers.length > 0)) {
                this.showNotification(t('networkMap.builder.rulePeerUnresolved'), 'warning');
            } else {
                this.showNotification(t('networkMap.builder.ruleCreated'), 'success');
            }
            setTimeout(() => this.close(), 1000);

        } catch (error) {
            GadnetLogger.error('[ConnectionBuilder] Failed to create connection rule:', error);
            const saved = this._createdRequests?.size || 0;
            this.showNotification(
                (saved ? _cb('connectionBuilder.ui.partialSave', '{n} rules saved. Retry to save the remaining rules. ', { n: saved }) : '') +
                (window.extractError(error).message || _cb('connectionBuilder.createFailed', 'Failed to create connection rule. Please try again.')),
                'error'
            );
        } finally {
            this._creatingRules = false;
            this.setLoading(false);
        }
    }

    collectRuleRequests() {
        const base = this.collectRuleData();
        const sources = this.connectionMode === 'many-to-one' ? this.sourceDevices : [this.fromDevice];
        const targets = this.connectionMode === 'one-to-many' ? this.targetDevices : [this.toDevice];
        const requests = new Map();
        for (const source of sources) {
            for (const target of targets) {
                if (source.mac_address.toLowerCase() === target.mac_address.toLowerCase()) {
                    throw new Error(_cb('connectionBuilder.validation.sameDevice', 'Cannot create rule between the same device'));
                }
                const payload = { ...base,
                    from_device: source.mac_address, to_device: target.mac_address,
                    from_device_uuid: source.device_uuid || null,
                    to_device_uuid: target.device_uuid || null
                };
                requests.set(`${payload.from_device.toLowerCase()}/${payload.to_device.toLowerCase()}`, payload);
            }
        }
        if (!requests.size) throw new Error(_cb('connectionBuilder.validation.devicesRequired', 'Source and destination devices are required'));
        return [...requests.values()];
    }

    collectRuleData() {
        const form = this.modal.querySelector('.rule-configuration-form');
        const formData = new FormData(form);

        const selectedType = this.modal.querySelector('.connection-type-option.selected')?.dataset.type;
        const selectedDirection = this.modal.querySelector('.direction-option.selected')?.dataset.direction;

        const trafficScope = formData.get('traffic_scope') || 'all';

        let ports = [];
        let protocols = [];

        if (trafficScope === 'all') {
            ports = [];
            protocols = ['tcp', 'udp', 'icmp'];
        } else if (trafficScope === 'services') {
            const serviceData = this.collectPortsFromServices();
            ports = serviceData.ports;
            protocols = serviceData.protocols;
        } else {
            const portsString = formData.get('ports') || '';
            ports = portsString ? this.parsePorts(portsString) : [];
            protocols = Array.from(formData.getAll('protocols'));
        }

        const temporary = formData.get('temporary') === 'on';
        const durationHours = temporary ? parseInt(formData.get('duration_hours'), 10) : null;

        return this._pickAcceptedFields({
            from_device: this.fromDevice.mac_address,
            to_device: this.toDevice.mac_address,
            from_device_uuid: this.fromDevice.device_uuid || null,
            to_device_uuid: this.toDevice.device_uuid || null,
            rule_type: selectedType || 'allow_communication',
            ports: ports,
            all_traffic: trafficScope === 'all',
            protocols: protocols.length > 0 ? protocols : ['tcp'],
            direction: selectedDirection || 'bidirectional',
            temporary: temporary,
            duration_hours: durationHours,
            user_specific: formData.get('user_specific') || null
        });
    }

    _pickAcceptedFields(payload) {
        const out = {};
        for (const field of CONNECTION_RULE_FIELDS) {
            if (field in payload) out[field] = payload[field];
        }
        const rejected = Object.keys(payload).filter(k => !CONNECTION_RULE_FIELDS.includes(k));
        if (rejected.length > 0) {
            DebugLogger.warn(
                '[ConnectionBuilder] dropping fields the API forbids:',
                rejected.join(', ')
            );
        }
        return out;
    }

    parsePorts(portsString) {
        if (!portsString || !portsString.trim()) {
            return [];
        }

        const ports = [];
        const parts = portsString.split(',').map(p => p.trim()).filter(p => p);

        for (const part of parts) {
            if (part.includes('-')) {
                const [start, end] = part.split('-').map(Number);
                for (let port = start; port <= end; port++) {
                    ports.push(port);
                }
            } else {
                const port = Number(part);
                if (!isNaN(port)) {
                    ports.push(port);
                }
            }
        }

        return [...new Set(ports)].sort((a, b) => a - b);
    }

    open(fromDevices = null, toDevices = null, mode = 'one-to-one') {
        this._createdRequests = new Map();
        this._deviceCache = null;
        this._deviceCacheExpiry = 0;

        this.sourceDevices = fromDevices ? (Array.isArray(fromDevices) ? fromDevices : [fromDevices]) : [];
        this.targetDevices = toDevices ? (Array.isArray(toDevices) ? toDevices : [toDevices]) : [];
        this.connectionMode = mode;

        this.fromDevice = this.sourceDevices[0] || null;
        this.toDevice = this.targetDevices[0] || null;

        if (this.sourceDevices.length > 0) {
            this.updateSelectedDevices('source-device', this.sourceDevices);
        }
        if (this.targetDevices.length > 0) {
            this.updateSelectedDevices('destination-device', this.targetDevices);
        }

        this.updateDirectionLabels();

        this.modal.hidden = false;
        this.modal.style.display = 'block';
        this.modal.setAttribute('aria-hidden', 'false');
        this.isBuilding = true;

        this.setStep('devices');
        this.emit('opened', { fromDevices: this.sourceDevices, toDevices: this.targetDevices, mode });
    }

    close() {
        this.modal.hidden = true;
        this.modal.style.display = 'none';
        this.modal.setAttribute('aria-hidden', 'true');
        this.isBuilding = false;
        this.reset();
        this.emit('closed');
    }

    isOpen() {
        return this.isBuilding;
    }

    reset() {
        this.fromDevice = null;
        this.toDevice = null;
        this.sourceDevices = [];
        this.targetDevices = [];
        this.connectionMode = 'one-to-one';
        this.currentStep = 'devices';
        this.clearAllErrors();
        this.setLoading(false);

        this.updateDirectionLabels();

        const form = this.modal.querySelector('.rule-configuration-form');
        if (form) form.reset();

        const selections = this.modal.querySelectorAll('.selected');
        selections.forEach(el => el.classList.remove('selected'));

        this.resetDevicePlaceholder('source-device', 'smartphone', _cb('connectionBuilder.devices.clickSource', 'Click to select source device'));
        this.resetDevicePlaceholder('destination-device', 'monitor', _cb('connectionBuilder.devices.clickDestination', 'Click to select destination device'));

        this.modal.querySelector('.device-browser').style.display = 'none';

        this.updateTrafficScopeContext('allow_communication');

        this.updateDirectionDescriptions('allow_communication');
        this.updateDirectionSectionContext('allow_communication');
    }

    resetDevicePlaceholder(containerId, iconName, text) {
        const container = this.modal.querySelector(`#${containerId}`);

        const placeholder = DOMBuilder.createDiv({ className: 'device-placeholder' });

        const iconSpan = document.createElement('span');
        iconSpan.className = 'placeholder-icon';
        if (typeof LucideIcons !== 'undefined' && LucideIcons.icons[iconName]) {
            iconSpan.appendChild(LucideIcons.createSafe(iconName, { size: 32 }));
        } else {
            const img = document.createElement('img');
            img.src = '/static/images/icons/16/smartphone.png';
            img.alt = '';
            img.className = 'icon-png';
            img.loading = 'lazy';
            img.width = 32;
            img.height = 32;
            iconSpan.appendChild(img);
        }

        const textSpan = document.createElement('span');
        textSpan.className = 'placeholder-text';
        textSpan.textContent = text;

        placeholder.appendChild(iconSpan);
        placeholder.appendChild(textSpan);

        DOMBuilder.replaceContent(container, [placeholder]);
    }

    setLoading(loading) {
        const createBtn = this.modal.querySelector('.create-btn');
        const spinner = createBtn.querySelector('.btn-spinner');
        const text = createBtn.querySelector('.btn-text');

        if (loading) {
            createBtn.disabled = true;
            spinner.style.display = 'inline-block';
            text.textContent = _cb('connectionBuilder.action.creating', 'Creating...');
        } else {
            createBtn.disabled = false;
            spinner.style.display = 'none';
            text.textContent = _cb('connectionBuilder.action.create', 'Create Rule');
        }
    }

    showNotification(message, type = 'info') {
        if (window.Toast) {
            window.Toast[type]?.(message) || window.Toast.info(message);
        }
    }

    on(event, callback) { this._events.on(event, callback); }
    off(event, callback) { this._events.off(event, callback); }
    emit(event, data) { this._events.emit(event, data); }

    _notifyRuleCreated(rule) {
        if (typeof DataSyncManager === 'undefined' || !rule) return;
        try {
            DataSyncManager.getInstance().notifyRuleCreated(rule);
        } catch (err) {
            GadnetLogger.warn('[ConnectionBuilder] rule-created notify failed:', err);
        }
    }

    createDeviceListElement(device) {
        const deviceItem = document.createElement('div');
        deviceItem.className = 'device-list-item';

        deviceItem._deviceData = device;

        const deviceInfo = document.createElement('div');
        deviceInfo.className = 'device-info';

        const deviceIcon = document.createElement('span');
        deviceIcon.className = 'device-icon';
        deviceIcon.appendChild(this.createDeviceIconElement(device.device_type, 24));
        deviceInfo.appendChild(deviceIcon);

        const deviceDetails = document.createElement('div');
        deviceDetails.className = 'device-details';

        const deviceName = document.createElement('div');
        deviceName.className = 'device-name';
        deviceName.textContent = window.GadnetDeviceLabel
            ? window.GadnetDeviceLabel.label(device)
            : (device.name || _cb('connectionBuilder.device.unknown', 'Unknown Device'));
        deviceDetails.appendChild(deviceName);

        const deviceMeta = document.createElement('div');
        deviceMeta.className = 'device-meta';

        const deviceZone = document.createElement('span');
        deviceZone.className = `device-zone zone-${device.zone ? _cbZoneCssKey(device.zone) : 'unknown'}`;
        deviceZone.textContent = device.zone || _cb('connectionBuilder.device.unknownZone', 'Unknown Zone');
        deviceMeta.appendChild(deviceZone);

        const deviceIp = document.createElement('span');
        deviceIp.className = 'device-ip';
        deviceIp.textContent = device.ip_address || _cb('connectionBuilder.device.noIp', 'No IP');
        deviceMeta.appendChild(deviceIp);

        const deviceStatus = document.createElement('span');
        const statusClass = device.online ? 'online' : 'offline';
        const statusText = device.online ? _cb('status.online', 'Online') : _cb('status.offline', 'Offline');
        deviceStatus.className = `device-status ${statusClass}`;
        deviceStatus.textContent = statusText;
        deviceMeta.appendChild(deviceStatus);

        deviceDetails.appendChild(deviceMeta);
        deviceInfo.appendChild(deviceDetails);
        deviceItem.appendChild(deviceInfo);

        return deviceItem;
    }

    destroy() {
        this._destroyed = true;
        if (this._boundDocumentEscapeKeydown) {
            document.removeEventListener('keydown', this._boundDocumentEscapeKeydown);
            this._boundDocumentEscapeKeydown = null;
        }

        if (this.modal) {
            this.modal.remove();
        }

        this._events.removeAllListeners();
    }
}

window.ConnectionBuilder = ConnectionBuilder;

