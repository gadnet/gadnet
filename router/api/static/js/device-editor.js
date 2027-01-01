'use strict';

if (typeof HTMLSecurity === 'undefined') {
    throw new Error('HTMLSecurity utility required. Include shared-auth.js first.');
}

if (typeof GadnetAuth === 'undefined') {
    throw new Error('GadnetAuth required. Include auth.js first.');
}

function _deT(key, fallback, params) {
    if (typeof window.t === 'function') return window.t(key, fallback, params);
    return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
}

class DeviceEditor {
    static _isDebugMode() {
        return window.DEBUG_MODE || window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1';
    }

    constructor() {
        this.modal = null;
        this.form = null;
        this.currentDevice = null;
        this.isEditing = false;
        this.validationErrors = new Map();
        this.initialized = false;
        this._events = new EventEmitter();

        this._boundEscapeKeydown = null;

        this.deviceTypes = {};
        this.networkZones = {};
        this.qosPriorities = [];

        this._syncManager = null;
        this._syncManagerListeners = [];

        this.initPromise = this.init();
    }

    async ensureReady() {
        if (this.initialized) return;
        await this.initPromise;
    }

    async init() {
        await this.loadConfiguration();

        this.createModal();
        this.setupFormEventListeners();
        this._initSyncManager();

        if (window.NetworkMapApp?.registerCleanup) {
            window.NetworkMapApp.registerCleanup(() => this.destroy());
        }

        this.initialized = true;
    }

    _initSyncManager() {
        if (typeof DataSyncManager === 'undefined') return;

        this._syncManager = DataSyncManager.getInstance();

        const onZoneChange = () => {
            if (DeviceEditor._isDebugMode()) {
                DebugLogger.log('[DeviceEditor] Zone change detected, refreshing zones');
            }
            this.reloadConfiguration();
        };
        this._syncManager.on('zones:*', onZoneChange);
        this._syncManagerListeners.push({ event: 'zones:*', handler: onZoneChange });

        const onTagChange = () => {
            if (DeviceEditor._isDebugMode()) {
                DebugLogger.log('[DeviceEditor] Tag change detected, refreshing tags');
            }
            this.loadAvailableTags();
        };
        this._syncManager.on('tags:*', onTagChange);
        this._syncManagerListeners.push({ event: 'tags:*', handler: onTagChange });
    }

    _cleanupSyncManager() {
        if (this._syncManager) {
            this._syncManagerListeners.forEach(({ event, handler }) => {
                this._syncManager.off(event, handler);
            });
            this._syncManagerListeners = [];
        }
    }

    async loadConfiguration() {
        try {
            if (typeof ConfigOptions === 'undefined') {
                DebugLogger.warn('[DeviceEditor] ConfigOptions not available, using fallback');
                this._useFallbackConfig();
                return;
            }

            const options = await ConfigOptions.load();

            if (options.device_types && Array.isArray(options.device_types)) {
                this.deviceTypes = {};
                options.device_types.forEach(dt => {
                    this.deviceTypes[dt.value] = {
                        label: dt.label,
                        iconName: dt.icon || 'help-circle'
                    };
                });
            } else {
                this._useFallbackDeviceTypes();
            }

            if (options.zones && Array.isArray(options.zones)) {
                this.networkZones = {};
                options.zones.forEach(zone => {
                    this.networkZones[zone.value] = {
                        label: zone.label,
                        color: zone.color || '#6b7280',
                        description: zone.description || _deT('deviceEditor.zoneDefaultDesc', '{zone} network zone', { zone: zone.label })
                    };
                });
            } else {
                this._useFallbackNetworkZones();
            }

            if (options.qos_priorities && Array.isArray(options.qos_priorities)) {
                this.qosPriorities = options.qos_priorities;
            } else {
                this._useFallbackQosPriorities();
            }

            if (DeviceEditor._isDebugMode()) {
                DebugLogger.log('[DeviceEditor] Configuration loaded from API');
            }
        } catch (error) {
            DebugLogger.error('[DeviceEditor] Failed to load configuration:', error);
            this._useFallbackConfig();
        }
    }

    _useFallbackConfig() {
        this._useFallbackDeviceTypes();
        this._useFallbackNetworkZones();
        this._useFallbackQosPriorities();
    }

    _useFallbackDeviceTypes() {
        this.deviceTypes = {
            desktop: { label: _deT('devicePicker.type.desktop', 'Desktop'), iconName: 'monitor' },
            laptop: { label: _deT('devicePicker.type.laptop', 'Laptop'), iconName: 'laptop' },
            mobile: { label: _deT('devicePicker.type.mobile', 'Mobile'), iconName: 'smartphone' },
            unknown: { label: _deT('devices.unknown', 'Unknown'), iconName: 'help-circle' }
        };
    }

    _useFallbackNetworkZones() {
        this.networkZones = {
            trusted: { label: _deT('devices.zone.trusted', 'Trusted'), color: '#22c55e', description: _deT('deviceEditor.zone.fullAccess', 'Full access') },
            guest: { label: _deT('devices.zone.guest', 'Guest'), color: '#f59e0b', description: _deT('deviceEditor.zone.limitedAccess', 'Limited access') },
            isolation: { label: _deT('deviceMenu.zone.isolation', 'Isolation'), color: '#ef4444', description: _deT('deviceEditor.zone.noAccess', 'No access') }
        };
    }

    _useFallbackQosPriorities() {
        this.qosPriorities = [
            { value: 0, label: _deT('deviceEditor.qos.0', 'Lowest (0)') },
            { value: 1, label: _deT('deviceEditor.qos.1', 'Low (1)') },
            { value: 2, label: _deT('deviceEditor.qos.2', 'Below Normal (2)') },
            { value: 3, label: _deT('deviceEditor.qos.3', 'Normal (3)') },
            { value: 4, label: _deT('deviceEditor.qos.4', 'Above Normal (4)') },
            { value: 5, label: _deT('deviceEditor.qos.5', 'High (5)') },
            { value: 6, label: _deT('deviceEditor.qos.6', 'Higher (6)') },
            { value: 7, label: _deT('deviceEditor.qos.7', 'Highest (7)') }
        ];
    }

    getQosPriorityOptions(selectedValue = 3) {
        const fragment = document.createDocumentFragment();

        this.qosPriorities.forEach(priority => {
            const option = document.createElement('option');
            option.value = priority.value;
            option.textContent = priority.label;
            if (priority.value === selectedValue) {
                option.selected = true;
            }
            fragment.appendChild(option);
        });

        return fragment;
    }

    async reloadConfiguration() {
        await this.loadConfiguration();

        if (this.modal) {
            const deviceTypeSelect = this.modal.querySelector('#device-type');
            if (deviceTypeSelect) {
                while (deviceTypeSelect.firstChild) deviceTypeSelect.removeChild(deviceTypeSelect.firstChild);
                deviceTypeSelect.appendChild(this.getDeviceTypeOptions());
            }

            const deviceZoneSelect = this.modal.querySelector('#device-zone');
            if (deviceZoneSelect) {
                while (deviceZoneSelect.firstChild) deviceZoneSelect.removeChild(deviceZoneSelect.firstChild);
                deviceZoneSelect.appendChild(this.getNetworkZoneOptions());
            }

            const devicePrioritySelect = this.modal.querySelector('#device-priority');
            if (devicePrioritySelect) {
                const currentValue = devicePrioritySelect.value;
                while (devicePrioritySelect.firstChild) devicePrioritySelect.removeChild(devicePrioritySelect.firstChild);
                devicePrioritySelect.appendChild(this.getQosPriorityOptions(parseInt(currentValue, 10) || 3));
            }
        }
    }

    createModal() {
        this.modal = document.createElement('div');
        this.modal.className = 'device-editor-modal';
        this.modal.hidden = true;

        this.modal.appendChild(this.createModalDOM());

        const deviceTypeSelect = this.modal.querySelector('#device-type');
        if (deviceTypeSelect) {
            deviceTypeSelect.appendChild(this.getDeviceTypeOptions());
        }

        const deviceZoneSelect = this.modal.querySelector('#device-zone');
        if (deviceZoneSelect) {
            deviceZoneSelect.appendChild(this.getNetworkZoneOptions());
        }

        const devicePrioritySelect = this.modal.querySelector('#device-priority');
        if (devicePrioritySelect) {
            while (devicePrioritySelect.firstChild) devicePrioritySelect.removeChild(devicePrioritySelect.firstChild);
            devicePrioritySelect.appendChild(this.getQosPriorityOptions(3));
        }

        document.body.appendChild(this.modal);

        this.form = this.modal.querySelector('.device-editor-form');
        this.setupFormValidation();
    }

    createModalDOM() {
        const D = DOMBuilder;

        const overlay = D.createElement('div', {
            className: 'modal-overlay',
            role: 'dialog'
        });
        overlay.setAttribute('aria-labelledby', 'device-editor-title');
        overlay.setAttribute('aria-modal', 'true');

        const container = D.createElement('div', { className: 'modal-container' });

        const header = D.createElement('div', { className: 'modal-header' });

        const title = D.createElement('h2', {
            id: 'device-editor-title',
            className: 'modal-title'
        }, [
            D.createElement('span', { className: 'device-icon' }),
            _deT('deviceEditor.title', 'Edit Device')
        ]);
        header.appendChild(title);

        const closeBtn = D.createElement('button', {
            type: 'button',
            className: 'modal-close'
        });
        closeBtn.setAttribute('aria-label', _deT('devices.closeDialog', 'Close dialog'));
        closeBtn.appendChild(D.createElement('span', {}, '×'));
        closeBtn.firstChild.setAttribute('aria-hidden', 'true');
        header.appendChild(closeBtn);

        container.appendChild(header);

        const body = D.createElement('div', { className: 'modal-body' });

        const form = D.createElement('form', { className: 'device-editor-form' });
        form.setAttribute('novalidate', '');

        form.appendChild(this._buildBasicFields());

        form.appendChild(this._buildNetworkFields());

        form.appendChild(this._buildTagFields());

        form.appendChild(this._buildAdvancedFields());

        form.appendChild(this._buildInfoFields());

        body.appendChild(form);
        container.appendChild(body);

        const footer = D.createElement('div', { className: 'modal-footer' });
        const actions = D.createElement('div', { className: 'form-actions' });

        const cancelBtn = D.createElement('button', {
            type: 'button',
            className: 'btn btn-secondary cancel-btn'
        }, _deT('action.cancel', 'Cancel'));
        actions.appendChild(cancelBtn);

        const deleteBtn = D.createElement('button', {
            type: 'button',
            className: 'btn btn-danger delete-btn',
            id: 'delete-device-btn'
        }, _deT('deviceEditor.delete', 'Delete Device'));
        actions.appendChild(deleteBtn);

        const saveBtn = D.createElement('button', {
            type: 'submit',
            className: 'btn btn-primary save-btn',
            form: 'device-editor-form'
        });
        const saveBtnText = D.createElement('span', { className: 'btn-text' }, _deT('deviceEditor.save', 'Save Changes'));
        const saveBtnSpinner = D.createElement('span', {
            className: 'btn-spinner',
            style: { display: 'none' }
        });
        saveBtnSpinner.appendChild(D.createElement('span', { className: 'spinner' }));
        saveBtn.appendChild(saveBtnText);
        saveBtn.appendChild(saveBtnSpinner);
        actions.appendChild(saveBtn);

        footer.appendChild(actions);
        container.appendChild(footer);

        overlay.appendChild(container);
        return overlay;
    }

    _buildBasicFields() {
        const D = DOMBuilder;
        const basicFieldset = D.createElement('fieldset', { className: 'form-section' });
        basicFieldset.appendChild(D.createElement('legend', {}, _deT('deviceEditor.basic', 'Basic Information')));

        const nameGroup = this._createFormGroup({
            id: 'device-name',
            name: 'name',
            type: 'text',
            label: _deT('device.field.deviceName', 'Device Name'),
            required: true,
            maxlength: '64',
            autocomplete: 'off',
            helpText: _deT('deviceEditor.nameHelp', 'Friendly name for this device (1-64 characters)'),
            showError: true
        });
        basicFieldset.appendChild(nameGroup);

        const descGroup = D.createElement('div', { className: 'form-group' });
        descGroup.appendChild(D.createElement('label', {
            className: 'form-label',
            for: 'device-description'
        }, _deT('deviceEditor.description', 'Description')));
        const descTextarea = D.createElement('textarea', {
            id: 'device-description',
            name: 'description',
            className: 'form-textarea',
            rows: '3',
            maxlength: '256',
            placeholder: _deT('deviceEditor.descriptionPlaceholder', 'Optional description or notes about this device')
        });
        descTextarea.setAttribute('aria-describedby', 'device-description-help');
        descGroup.appendChild(descTextarea);
        descGroup.appendChild(D.createElement('div', {
            id: 'device-description-help',
            className: 'form-help'
        }, _deT('deviceEditor.descriptionHelp', 'Optional description (max 256 characters)')));
        basicFieldset.appendChild(descGroup);

        const typeGroup = D.createElement('div', { className: 'form-group' });
        const typeLabel = D.createElement('label', {
            className: 'form-label required',
            for: 'device-type'
        }, _deT('devices.details.deviceType', 'Device Type'));
        typeGroup.appendChild(typeLabel);
        const typeSelect = D.createElement('select', {
            id: 'device-type',
            name: 'device_type',
            className: 'form-select',
            required: 'true'
        });
        typeSelect.setAttribute('aria-describedby', 'device-type-help');
        typeGroup.appendChild(typeSelect);
        typeGroup.appendChild(D.createElement('div', {
            id: 'device-type-help',
            className: 'form-help'
        }, _deT('deviceEditor.typeIdentityHelp', 'Device type helps identification. Access is assigned separately by zone; simple IoT devices and printers do not need a certificate.')));
        basicFieldset.appendChild(typeGroup);

        return basicFieldset;
    }

    _buildNetworkFields() {
        const D = DOMBuilder;
        const networkFieldset = D.createElement('fieldset', { className: 'form-section' });
        networkFieldset.appendChild(D.createElement('legend', {}, _deT('deviceEditor.network', 'Network Configuration')));

        const zoneGroup = D.createElement('div', { className: 'form-group' });
        zoneGroup.appendChild(D.createElement('label', {
            className: 'form-label required',
            for: 'device-zone'
        }, _deT('device.field.networkZone', 'Network Zone')));
        const zoneSelect = D.createElement('select', {
            id: 'device-zone',
            name: 'zone',
            className: 'form-select zone-select',
            required: 'true'
        });
        zoneSelect.setAttribute('aria-describedby', 'device-zone-help');
        zoneGroup.appendChild(zoneSelect);
        zoneGroup.appendChild(D.createElement('div', {
            id: 'device-zone-help',
            className: 'form-help'
        }, _deT('deviceEditor.zoneHelp', 'Network security zone determines access policies')));
        zoneGroup.appendChild(D.createElement('div', { className: 'zone-description' }));
        zoneGroup.appendChild(D.createElement('div', {
            id: 'device-zone-application', className: 'form-help', role: 'status'
        }));
        zoneGroup.appendChild(D.createElement('div', {
            id: 'device-policy-summary',
            className: 'device-policy-summary'
        }));
        networkFieldset.appendChild(zoneGroup);

        const subnetGroup = this._createFormGroup({
            id: 'device-subnet',
            name: 'subnet',
            type: 'text',
            label: _deT('deviceEditor.subnet', 'Subnet Override'),
            placeholder: 'e.g., 192.168.10.0/24',
            pattern: '^(?:[0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}$',
            helpText: _deT('deviceEditor.subnetHelp', 'Custom subnet (CIDR notation) - leave empty for zone default'),
            showError: true
        });
        networkFieldset.appendChild(subnetGroup);

        const vlanGroup = this._createFormGroup({
            id: 'device-vlan',
            name: 'vlan_id',
            type: 'number',
            label: _deT('deviceEditor.vlan', 'VLAN ID'),
            min: '1',
            max: '4094',
            placeholder: _deT('deviceEditor.vlanPlaceholder', 'Auto-assigned by zone'),
            helpText: _deT('deviceEditor.vlanHelp', 'VLAN ID (1-4094) - leave empty for automatic assignment')
        });
        networkFieldset.appendChild(vlanGroup);

        return networkFieldset;
    }

    _buildTagFields() {
        const D = DOMBuilder;
        const tagsFieldset = D.createElement('fieldset', { className: 'form-section' });
        tagsFieldset.appendChild(D.createElement('legend', {}, _deT('deviceEditor.tags', 'Device Tags')));

        const tagsGroup = D.createElement('div', { className: 'form-group' });
        tagsGroup.appendChild(D.createElement('label', {
            className: 'form-label',
            for: 'device-tags-input'
        }, _deT('devices.col.tags', 'Tags')));
        tagsGroup.appendChild(D.createElement('div', {
            className: 'tags-container',
            id: 'device-tags-container'
        }));

        const tagsInputWrapper = D.createElement('div', { className: 'tags-input-wrapper' });
        const tagsInput = D.createElement('input', {
            type: 'text',
            id: 'device-tags-input',
            name: 'new_tag',
            className: 'form-input tags-input',
            placeholder: _deT('deviceEditor.tagPlaceholder', 'Add tag...'),
            maxlength: '32',
            autocomplete: 'off',
            list: 'available-tags'
        });
        tagsInput.setAttribute('aria-describedby', 'device-tags-help');
        tagsInputWrapper.appendChild(tagsInput);

        const addTagBtn = D.createElement('button', {
            type: 'button',
            className: 'btn-add-tag',
            id: 'btn-add-tag'
        }, '+');
        addTagBtn.setAttribute('aria-label', _deT('deviceEditor.addTag', 'Add tag'));
        tagsInputWrapper.appendChild(addTagBtn);
        tagsGroup.appendChild(tagsInputWrapper);

        tagsGroup.appendChild(D.createElement('datalist', { id: 'available-tags' }));
        tagsGroup.appendChild(D.createElement('div', {
            id: 'device-tags-help',
            className: 'form-help'
        }, _deT('deviceEditor.tagsHelp', 'Tags help organize and filter devices (max 10 tags per device)')));
        tagsFieldset.appendChild(tagsGroup);

        return tagsFieldset;
    }

    _buildAdvancedFields() {
        const D = DOMBuilder;
        const advancedFieldset = D.createElement('fieldset', { className: 'form-section advanced-section' });
        const advancedLegend = D.createElement('legend');
        const sectionToggle = D.createElement('button', {
            type: 'button',
            className: 'section-toggle'
        }, [
            D.createElement('span', { className: 'toggle-icon' }, '▶'),
            _deT('deviceEditor.advanced', 'Advanced Settings')
        ]);
        sectionToggle.setAttribute('aria-expanded', 'false');
        advancedLegend.appendChild(sectionToggle);
        advancedFieldset.appendChild(advancedLegend);

        const advancedContent = D.createElement('div', {
            className: 'section-content',
            style: { display: 'none' }
        });

        const bandwidthGroup = this._createFormGroup({
            id: 'device-bandwidth',
            name: 'bandwidth_limit',
            type: 'number',
            label: _deT('deviceEditor.bandwidth', 'Bandwidth Limit (Mbps)'),
            min: '1',
            max: '10000',
            placeholder: _deT('deviceEditor.unlimited', 'Unlimited'),
            helpText: _deT('deviceEditor.bandwidthHelp', 'Maximum bandwidth for this device (leave empty for unlimited)')
        });
        advancedContent.appendChild(bandwidthGroup);

        const priorityGroup = D.createElement('div', { className: 'form-group' });
        priorityGroup.appendChild(D.createElement('label', {
            className: 'form-label',
            for: 'device-priority'
        }, _deT('deviceEditor.qos', 'QoS Priority')));
        const prioritySelect = D.createElement('select', {
            id: 'device-priority',
            name: 'priority',
            className: 'form-select'
        });
        prioritySelect.setAttribute('aria-describedby', 'device-priority-help');
        prioritySelect.appendChild(D.createElement('option', { value: '' }, _deT('deviceEditor.loading', 'Loading...')));
        priorityGroup.appendChild(prioritySelect);
        priorityGroup.appendChild(D.createElement('div', {
            id: 'device-priority-help',
            className: 'form-help'
        }, _deT('deviceEditor.qosHelp', 'Quality of Service priority (0 = lowest, 7 = highest)')));
        advancedContent.appendChild(priorityGroup);

        const firewallGroup = D.createElement('div', { className: 'form-group' });
        firewallGroup.appendChild(D.createElement('label', {
            className: 'form-label',
            for: 'device-firewall-rules'
        }, _deT('deviceEditor.firewallRules', 'Custom Firewall Rules')));
        const firewallContainer = D.createElement('div', { className: 'firewall-rules-container' });
        firewallContainer.appendChild(D.createElement('div', { className: 'firewall-rules-list' }));
        const addRuleBtn = D.createElement('button', {
            type: 'button',
            className: 'btn btn-secondary add-firewall-rule'
        }, _deT('deviceEditor.addRule', '+ Add Rule'));
        firewallContainer.appendChild(addRuleBtn);
        firewallGroup.appendChild(firewallContainer);
        firewallGroup.appendChild(D.createElement('div', { className: 'form-help' }, _deT('deviceEditor.firewallHelp', 'Custom firewall rules for this device')));
        advancedContent.appendChild(firewallGroup);

        advancedFieldset.appendChild(advancedContent);

        return advancedFieldset;
    }

    _buildInfoFields() {
        const D = DOMBuilder;
        const infoFieldset = D.createElement('fieldset', { className: 'form-section info-section' });
        infoFieldset.appendChild(D.createElement('legend', {}, _deT('deviceEditor.info', 'Device Information')));

        const infoGrid = D.createElement('div', { className: 'info-grid' });

        const infoItems = [
            { label: _deT('devices.col.mac', 'MAC Address'), id: 'device-mac' },
            { label: _deT('devices.col.ip', 'IP Address'), id: 'device-ip' },
            { label: _deT('devices.col.status', 'Status'), id: 'device-status', className: 'status' },
            { label: _deT('devices.col.lastSeen', 'Last Seen'), id: 'device-last-seen' },
            { label: _deT('deviceEditor.discoveryMethod', 'Discovery Method'), id: 'device-discovery' },
            { label: _deT('deviceEditor.firstDiscovered', 'First Discovered'), id: 'device-discovered' }
        ];

        infoItems.forEach(item => {
            const infoItem = D.createElement('div', { className: 'info-item' });
            infoItem.appendChild(D.createElement('label', { className: 'info-label' }, item.label));
            const valueSpan = D.createElement('span', {
                className: item.className ? `info-value ${item.className}` : 'info-value',
                id: item.id
            });
            infoItem.appendChild(valueSpan);
            infoGrid.appendChild(infoItem);
        });

        infoFieldset.appendChild(infoGrid);

        return infoFieldset;
    }

    _createFormGroup(options) {
        const D = DOMBuilder;
        const group = D.createElement('div', { className: 'form-group' });

        const label = D.createElement('label', {
            className: options.required ? 'form-label required' : 'form-label',
            for: options.id
        }, options.label);
        group.appendChild(label);

        const inputAttrs = {
            type: options.type || 'text',
            id: options.id,
            name: options.name,
            className: 'form-input'
        };
        if (options.required) inputAttrs.required = 'true';
        if (options.maxlength) inputAttrs.maxlength = options.maxlength;
        if (options.autocomplete) inputAttrs.autocomplete = options.autocomplete;
        if (options.placeholder) inputAttrs.placeholder = options.placeholder;
        if (options.pattern) inputAttrs.pattern = options.pattern;
        if (options.min) inputAttrs.min = options.min;
        if (options.max) inputAttrs.max = options.max;

        const input = D.createElement('input', inputAttrs);
        if (options.helpText || options.showError) {
            const ariaDescribedBy = [];
            if (options.helpText) ariaDescribedBy.push(`${options.id}-help`);
            if (options.showError) ariaDescribedBy.push(`${options.id}-error`);
            input.setAttribute('aria-describedby', ariaDescribedBy.join(' '));
        }
        group.appendChild(input);

        if (options.helpText) {
            group.appendChild(D.createElement('div', {
                id: `${options.id}-help`,
                className: 'form-help'
            }, options.helpText));
        }

        if (options.showError) {
            const errorDiv = D.createElement('div', {
                id: `${options.id}-error`,
                className: 'form-error'
            });
            errorDiv.setAttribute('aria-live', 'polite');
            group.appendChild(errorDiv);
        }

        return group;
    }

    getDeviceTypeOptions() {
        const fragment = document.createDocumentFragment();
        Object.entries(this.deviceTypes).forEach(([type, config]) => {
            const option = document.createElement('option');
            option.value = type;
            option.textContent = config.label;
            option.dataset.iconName = config.iconName;
            fragment.appendChild(option);
        });
        return fragment;
    }

    getNetworkZoneOptions() {
        const fragment = document.createDocumentFragment();
        Object.entries(this.networkZones).forEach(([zone, config]) => {
            const option = document.createElement('option');
            option.value = zone;
            option.dataset.color = config.color;
            option.dataset.description = config.description;
            option.textContent = config.label;
            fragment.appendChild(option);
        });
        return fragment;
    }

    setupFormEventListeners() {
        this.form.addEventListener('submit', this.handleFormSubmit.bind(this));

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

        const deleteBtn = this.modal.querySelector('.delete-btn');
        deleteBtn.addEventListener('click', this.handleDeleteDevice.bind(this));

        const sectionToggle = this.modal.querySelector('.section-toggle');
        sectionToggle.addEventListener('click', this.toggleAdvancedSection.bind(this));

        const zoneSelect = this.modal.querySelector('#device-zone');
        zoneSelect.addEventListener('change', this.handleZoneChange.bind(this));

        const addRuleBtn = this.modal.querySelector('.add-firewall-rule');
        addRuleBtn.addEventListener('click', this.addFirewallRule.bind(this));

        const addTagBtn = this.modal.querySelector('#btn-add-tag');
        const tagInput = this.modal.querySelector('#device-tags-input');

        if (addTagBtn) {
            addTagBtn.addEventListener('click', () => this.addTag());
        }
        if (tagInput) {
            tagInput.addEventListener('keypress', (e) => {
                if (e.key === 'Enter') {
                    e.preventDefault();
                    this.addTag();
                }
            });
            this.loadAvailableTags();
        }

        this.setupRealTimeValidation();

        this._boundEscapeKeydown = (event) => {
            if (event.key === 'Escape' && this.isOpen()) {
                this.close();
            }
        };
        document.addEventListener('keydown', this._boundEscapeKeydown);
    }

    setupFormValidation() {
        const nameInput = this.form.querySelector('#device-name');
        nameInput.addEventListener('input', this.validateDeviceName.bind(this));
        nameInput.addEventListener('blur', this.validateDeviceName.bind(this));

        const subnetInput = this.form.querySelector('#device-subnet');
        subnetInput.addEventListener('input', this.validateSubnet.bind(this));
        subnetInput.addEventListener('blur', this.validateSubnet.bind(this));
    }

    setupRealTimeValidation() {
        const nameInput = this.form.querySelector('#device-name');
        const nameHelp = this.form.querySelector('#device-name-help');

        nameInput.addEventListener('input', () => {
            const remaining = 64 - nameInput.value.length;
            nameHelp.textContent = _deT('deviceEditor.nameRemaining', 'Friendly name for this device ({remaining} characters remaining)', { remaining });
        });

        const descInput = this.form.querySelector('#device-description');
        const descHelp = this.form.querySelector('#device-description-help');

        descInput.addEventListener('input', () => {
            const remaining = 256 - descInput.value.length;
            descHelp.textContent = _deT('deviceEditor.descriptionRemaining', 'Optional description ({remaining} characters remaining)', { remaining });
        });
    }

    validateDeviceName() {
        const nameInput = this.form.querySelector('#device-name');
        const errorDiv = this.form.querySelector('#device-name-error');
        const value = nameInput.value.trim();

        this.clearFieldError('name');

        if (!value) {
            this.setFieldError('name', _deT('deviceEditor.error.nameRequired', 'Device name is required'));
            return false;
        }

        if (value.length < 1 || value.length > 64) {
            this.setFieldError('name', _deT('deviceEditor.error.nameLength', 'Device name must be between 1 and 64 characters'));
            return false;
        }

        if (!/^[a-zA-Z0-9\s\-_.()]+$/.test(value)) {
            this.setFieldError('name', _deT('deviceEditor.error.nameChars', 'Device name contains invalid characters'));
            return false;
        }

        return true;
    }

    validateSubnet() {
        const subnetInput = this.form.querySelector('#device-subnet');
        const value = subnetInput.value.trim();

        this.clearFieldError('subnet');

        if (!value) {
            return true;
        }

        const cidrPattern = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}\/([0-9]|[1-2][0-9]|3[0-2])$/;
        if (!cidrPattern.test(value)) {
            this.setFieldError('subnet', _deT('deviceEditor.error.cidr', 'Invalid CIDR notation (e.g., 192.168.1.0/24)'));
            return false;
        }

        const [ip, prefix] = value.split('/');
        const octets = ip.split('.').map(Number);

        for (const octet of octets) {
            if (octet < 0 || octet > 255) {
                this.setFieldError('subnet', _deT('deviceEditor.error.subnetIp', 'Invalid IP address in subnet'));
                return false;
            }
        }

        return true;
    }

    setFieldError(fieldName, message) {
        this.validationErrors.set(fieldName, message);

        const errorDiv = this.form.querySelector(`#device-${fieldName.replace('_', '-')}-error`);
        const inputField = this.form.querySelector(`#device-${fieldName.replace('_', '-')}`);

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

        const errorDiv = this.form.querySelector(`#device-${fieldName.replace('_', '-')}-error`);
        const inputField = this.form.querySelector(`#device-${fieldName.replace('_', '-')}`);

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

    validateForm() {
        this.clearAllErrors();

        const isNameValid = this.validateDeviceName();
        const isSubnetValid = this.validateSubnet();

        return isNameValid && isSubnetValid && this.validationErrors.size === 0;
    }

    handleZoneChange() {
        const zoneSelect = this.form.querySelector('#device-zone');
        const zoneDescription = this.form.querySelector('.zone-description');
        const selectedOption = zoneSelect.selectedOptions[0];

        if (selectedOption) {
            const description = selectedOption.dataset.description;
            const color = selectedOption.dataset.color;

            const safeColor = HTMLSecurity.sanitizeColor(color);
            const safeName = selectedOption.textContent;
            const safeDescription = description;

            DOMBuilder.replaceContent(zoneDescription, []);
            const zoneInfo = DOMBuilder.createDiv({
                className: 'zone-info',
                style: { borderLeft: `4px solid ${safeColor}` }
            });

            const strong = document.createElement('strong');
            strong.textContent = safeName;
            zoneInfo.appendChild(strong);
            zoneInfo.appendChild(document.createElement('br'));
            zoneInfo.appendChild(document.createTextNode(safeDescription));

            zoneDescription.appendChild(zoneInfo);
        }
    }

    toggleAdvancedSection() {
        const toggle = this.modal.querySelector('.section-toggle');
        const content = this.modal.querySelector('.section-content');
        const icon = toggle.querySelector('.toggle-icon');

        const isExpanded = toggle.getAttribute('aria-expanded') === 'true';

        toggle.setAttribute('aria-expanded', !isExpanded);
        content.style.display = isExpanded ? 'none' : 'block';
        icon.textContent = isExpanded ? '▶' : '▼';
    }

    addFirewallRule() {
        const rulesList = this.modal.querySelector('.firewall-rules-list');
        const ruleIndex = rulesList.children.length;

        const ruleDiv = DOMBuilder.createDiv({ className: 'firewall-rule' });
        const ruleRow = DOMBuilder.createDiv({ className: 'rule-row' });

        const actionSelect = DOMBuilder.createSelect([
            { value: 'allow', label: _deT('deviceEditor.rule.allow', 'Allow') },
            { value: 'deny', label: _deT('deviceEditor.rule.deny', 'Deny') },
            { value: 'log', label: _deT('deviceEditor.rule.log', 'Log Only') }
        ], { className: 'form-select rule-action', dataset: { index: ruleIndex } });

        const portsInput = DOMBuilder.createInput({
            type: 'text',
            className: 'form-input rule-ports',
            placeholder: '80,443,22-25',
            dataset: { index: ruleIndex }
        });

        const protocolSelect = DOMBuilder.createSelect([
            { value: 'tcp', label: 'TCP' },
            { value: 'udp', label: 'UDP' },
            { value: 'both', label: _deT('deviceEditor.rule.both', 'Both') }
        ], { className: 'form-select rule-protocol', dataset: { index: ruleIndex } });

        const removeBtn = DOMBuilder.createButton('×', {
            type: 'button',
            className: 'btn btn-sm btn-danger remove-rule'
        });

        ruleRow.appendChild(actionSelect);
        ruleRow.appendChild(portsInput);
        ruleRow.appendChild(protocolSelect);
        ruleRow.appendChild(removeBtn);
        ruleDiv.appendChild(ruleRow);
        rulesList.appendChild(ruleDiv);

        removeBtn.addEventListener('click', () => {
            ruleDiv.remove();
        });
    }

    async handleFormSubmit(event) {
        event.preventDefault();

        if (!this.validateForm()) {
            this.showNotification(_deT('deviceEditor.fixErrors', 'Please fix validation errors before saving'), 'error');
            return;
        }

        if (!this.currentDevice) {
            this.showNotification(_deT('deviceEditor.noDevice', 'No device selected for editing'), 'error');
            return;
        }

        this.setLoading(true);

        const oldZone = this.currentDevice.zone;
        const oldTags = this.currentDevice.tags ? [...this.currentDevice.tags] : [];

        try {
            const formData = new FormData(this.form);
            const updateData = this.collectFormData(formData);

            updateData.tags = this.getFormTags();

            const newZone = updateData.zone;
            const zoneChanged = Boolean(newZone) && newZone !== oldZone;
            delete updateData.zone;
            if (zoneChanged) {
                await this.assignZone(newZone);
            }

            let response;

            if (window.MockDataService && window.MockDataService.useMockData) {
                response = await window.MockDataService.updateDevice(
                    this.currentDevice.mac_address,
                    updateData
                );
            } else {
                response = await GadnetAuth.apiCall(
                    `/network-map/device/${this.currentDevice.mac_address}`,
                    {
                        method: 'PUT',
                        body: JSON.stringify(updateData)
                    }
                );

                if (this._syncManager) {
                    const macAddress = this.currentDevice.mac_address;

                    if (zoneChanged) {
                        this._syncManager.notifyDeviceZoneChanged(macAddress, oldZone, newZone);
                    }

                    if (JSON.stringify(updateData.tags) !== JSON.stringify(oldTags)) {
                        this._syncManager.notifyDeviceTagsChanged(macAddress, oldTags, updateData.tags);
                    }
                }
            }

            this.showNotification(_deT('deviceEditor.updated', 'Device updated successfully'), 'success');

            this.emit('deviceUpdated', response);

            setTimeout(() => this.close(), 1000);

        } catch (error) {
            DebugLogger.error('Failed to update device:', error);
            this.showNotification(
                window.extractError(error).message || _deT('deviceEditor.updateFailed', 'Failed to update device. Please try again.'),
                'error'
            );
        } finally {
            this.setLoading(false);
        }
    }

    async assignZone(zoneId) {
        const device = this.currentDevice;
        const deviceId = device.device_uuid || device.mac_address;
        const body = JSON.stringify({
            device_mac: device.mac_address,
            device_name: device.name || 'Unknown',
            zone_id: zoneId
        });

        if (window.MockDataService && window.MockDataService.useMockData) {
            await window.MockDataService.fetch('devices', `/devices/${deviceId}/assign-zone`, {
                method: 'POST',
                body
            });
        } else {
            await GadnetAuth.apiCall(`/devices/${deviceId}/assign-zone`, {
                method: 'POST',
                body
            });
        }
        device.zone = zoneId;
    }

    collectFormData(formData) {
        const updateData = {};

        const name = formData.get('name')?.trim();
        if (name) updateData.name = name;

        const description = formData.get('description')?.trim();
        if (description !== '') updateData.description = description || null;

        const deviceType = formData.get('device_type');
        if (deviceType && deviceType !== this._initialDeviceType) {
            updateData.device_type = deviceType;
        }

        const zone = formData.get('zone');
        if (zone) updateData.zone = zone;

        const parameters = {};

        const subnet = formData.get('subnet')?.trim();
        if (subnet) parameters.subnet = subnet;

        const vlanId = formData.get('vlan_id');
        if (vlanId) parameters.vlan_id = parseInt(vlanId, 10);

        const bandwidthLimit = formData.get('bandwidth_limit');
        if (bandwidthLimit) parameters.bandwidth_limit = parseInt(bandwidthLimit, 10);

        const priority = formData.get('priority');
        if (priority) parameters.priority = parseInt(priority, 10);

        const firewallRules = this.collectFirewallRules();
        if (firewallRules.length > 0) {
            parameters.firewall_rules = firewallRules;
        }

        if (Object.keys(parameters).length > 0) {
            updateData.parameters = parameters;
        }

        return updateData;
    }

    collectFirewallRules() {
        const rules = [];
        const ruleElements = this.modal.querySelectorAll('.firewall-rule');

        for (const ruleElement of ruleElements) {
            const action = ruleElement.querySelector('.rule-action').value;
            const ports = ruleElement.querySelector('.rule-ports').value.trim();
            const protocol = ruleElement.querySelector('.rule-protocol').value;

            if (ports) {
                rules.push(`${action}:${protocol}:${ports}`);
            }
        }

        return rules;
    }

    async handleDeleteDevice() {
        if (!this.currentDevice) return;

        const confirmed = await this.showConfirmDialog(
            t('networkMap.deviceEditor.removeTitle'),
            t('networkMap.deviceEditor.removeConfirm', { name: this.currentDevice.name }),
            t('networkMap.deviceEditor.removeAction'),
            'danger'
        );

        if (!confirmed) return;

        this.setLoading(true);

        try {
            await GadnetAuth.apiCall(
                `/devices/revoke?mac_address=${encodeURIComponent(this.currentDevice.mac_address)}`,
                { method: 'POST' }
            );

            this.showNotification(t('networkMap.deviceEditor.removeSuccess'), 'success');
            this.emit('deviceDeleted', this.currentDevice.mac_address);
            this.close();

        } catch (error) {
            DebugLogger.error('Failed to delete device:', error);
            this.showNotification(
                window.extractError(error).message || _deT('deviceEditor.deleteFailed', 'Failed to delete device. Please try again.'),
                'error'
            );
        } finally {
            this.setLoading(false);
        }
    }

    async open(device) {
        if (!device) {
            console.error('Device data required to open editor');
            return;
        }

        await this.ensureReady();

        this.currentDevice = device;
        this.populateForm(device);
        this.modal.hidden = false;
        this.modal.style.display = 'block';
        this.modal.setAttribute('aria-hidden', 'false');

        const firstInput = this.form.querySelector('#device-name');
        if (firstInput) {
            setTimeout(() => firstInput.focus(), 100);
        }

        this.isEditing = true;
        this.emit('opened', device);
    }

    close() {
        this.modal.hidden = true;
        this.modal.style.display = 'none';
        this.modal.setAttribute('aria-hidden', 'true');
        this.currentDevice = null;
        this.isEditing = false;
        this.clearAllErrors();
        this.setLoading(false);
        this.emit('closed');
    }

    isOpen() {
        return this.isEditing;
    }

    _mountPolicySummary(device) {
        const slot = this.form && this.form.querySelector('#device-policy-summary');
        if (!slot) return;
        slot.textContent = '';
        if (!window.PolicySummary || !device || (!device.device_uuid && !device.zone)) return;
        const heading = DOMBuilder.createElement('strong', {}, _deT('devices.details.dnsPolicy', 'DNS policy:') + ' ');
        slot.appendChild(heading);
        try {
            window.PolicySummary.mount(slot, {
                deviceUuid: device.device_uuid || undefined,
                zoneId: device.zone
                    ? ((typeof ConfigOptions !== 'undefined' && ConfigOptions.canonicalZone)
                        ? ConfigOptions.canonicalZone(device.zone) : device.zone)
                    : undefined,
                username: device.owner || device.owner_username || undefined
            });
        } catch (err) {
            DebugLogger.warn('[DeviceEditor] policy summary unavailable:', err);
            slot.textContent = '';
        }
    }

    populateForm(device) {
        this.form.querySelector('#device-name').value = device.name || '';
        this.form.querySelector('#device-description').value = device.description || '';
        this.form.querySelector('#device-type').value = device.device_type || 'unknown';
        this._initialDeviceType = this.form.querySelector('#device-type').value;
        this.form.querySelector('#device-zone').value = (typeof ConfigOptions !== 'undefined' && ConfigOptions.canonicalZone)
            ? ConfigOptions.canonicalZone(device.zone)
            : (device.zone || 'isolation');
        this._mountPolicySummary(device);

        const params = device.parameters || {};
        this.form.querySelector('#device-subnet').value = params.subnet || '';
        this.form.querySelector('#device-vlan').value = params.vlan_id || '';
        this.form.querySelector('#device-bandwidth').value = params.bandwidth_limit || '';
        this.form.querySelector('#device-priority').value = params.priority ?? 3;

        const deviceIcon = this.modal.querySelector('.device-icon');
        const typeConfig = this.deviceTypes[device.device_type]
            || this.deviceTypes.unknown
            || { label: _deT('devices.unknown', 'Unknown'), iconName: 'help-circle' };
        if (typeof LucideIcons !== 'undefined') {
            LucideIcons.replace(deviceIcon, typeConfig.iconName, { filled: true });
        } else {
            deviceIcon.textContent = typeConfig.label.charAt(0);
        }

        this.handleZoneChange();

        const application = device.identity?.zone_application || device.zone_application;
        const applicationElement = this.modal.querySelector('#device-zone-application');
        if (applicationElement) {
            const stateLabels = {
                pending: _deT('deviceEditor.zonePending', 'Pending'),
                applying: _deT('deviceEditor.zoneApplying', 'Applying'),
                configured: _deT('deviceEditor.zoneConfigured', 'Configuration applied'),
                failed: _deT('deviceEditor.zoneFailed', 'Configuration failed')
            };
            applicationElement.textContent = application
                ? `${stateLabels[application.state] || application.state}: ${application.desired_zone || '—'}. ` +
                  `${_deT('deviceEditor.lastConfiguredZone', 'Last applied zone')}: ${application.configured_zone || '—'}. ` +
                  (application.error || '')
                : _deT('deviceEditor.zoneUnverified', 'Application status unknown. Zone membership alone does not confirm device connectivity.');
            if (application?.retry_exhausted) {
                applicationElement.textContent += ' ' + _deT('devices.details.zoneRetryStopped', 'Retry limit reached. Fix the error and reapply the zone.');
            }
        }

        this.modal.querySelector('#device-mac').textContent = device.mac_address;
        this.modal.querySelector('#device-ip').textContent = device.ip_address || _deT('deviceEditor.notAssigned', 'Not assigned');

        const statusElement = this.modal.querySelector('#device-status');
        statusElement.textContent = device.online ? _deT('status.online', 'Online') : _deT('status.offline', 'Offline');
        statusElement.className = `info-value status ${device.online ? 'online' : 'offline'}`;

        this.modal.querySelector('#device-last-seen').textContent =
            device.last_seen ? this.formatDateTime(device.last_seen) : _deT('deviceEditor.never', 'Never');
        this.modal.querySelector('#device-discovery').textContent =
            device.discovery_method || _deT('devices.unknown', 'Unknown');
        this.modal.querySelector('#device-discovered').textContent =
            device.discovered_at ? this.formatDateTime(device.discovered_at) : _deT('devices.unknown', 'Unknown');

        this.populateFirewallRules(params.firewall_rules || []);
    }

    populateFirewallRules(rules) {
        const rulesList = this.modal.querySelector('.firewall-rules-list');
        DOMBuilder.replaceContent(rulesList, []);

        for (const rule of rules) {
            const parts = rule.split(':');
            if (parts.length === 3) {
                this.addFirewallRule();
                const lastRule = rulesList.lastElementChild;

                lastRule.querySelector('.rule-action').value = parts[0];
                lastRule.querySelector('.rule-protocol').value = parts[1];
                lastRule.querySelector('.rule-ports').value = parts[2];
            }
        }
    }

    setLoading(loading) {
        const saveBtn = this.modal.querySelector('.save-btn');
        const spinner = saveBtn.querySelector('.btn-spinner');
        const text = saveBtn.querySelector('.btn-text');

        if (loading) {
            saveBtn.disabled = true;
            saveBtn.setAttribute('aria-busy', 'true');
            spinner.style.display = 'inline-block';
            text.textContent = _deT('deviceEditor.saving', 'Saving...');
        } else {
            saveBtn.disabled = false;
            saveBtn.removeAttribute('aria-busy');
            spinner.style.display = 'none';
            text.textContent = _deT('deviceEditor.save', 'Save Changes');
        }
    }

    showNotification(message, type = 'info') {
        if (window.Toast) {
            window.Toast[type]?.(message) || window.Toast.info(message);
        }
    }

    async showConfirmDialog(title, message, confirmText = _deT('action.confirm', 'Confirm'), type = 'primary') {
        return DOMBuilder.confirm(title, message, { confirmText, type });
    }

    formatDateTime(dateString) {
        try {
            const date = new Date(dateString);
            return date.toLocaleString();
        } catch (error) {
            return _deT('deviceEditor.invalidDate', 'Invalid date');
        }
    }

    on(event, callback) { this._events.on(event, callback); }
    off(event, callback) { this._events.off(event, callback); }
    emit(event, data) { this._events.emit(event, data); }

    get deviceTags() {
        if (!this._deviceTags) {
            this._deviceTags = [];
        }
        return this._deviceTags;
    }

    set deviceTags(tags) {
        this._deviceTags = Array.isArray(tags) ? tags : [];
    }

    async loadAvailableTags() {
        try {
            if (typeof ConfigOptions !== 'undefined') {
                this.availablePredefinedTags = await ConfigOptions.getDeviceTags();
            } else {
                const response = await GadnetAuth.apiCall('/config/device-tags', { method: 'GET' });

                if (response.ok) {
                    const data = await response.json();
                    this.availablePredefinedTags = data.tags || [];
                }
            }

            const datalist = this.modal.querySelector('#available-tags');
            if (datalist && this.availablePredefinedTags) {
                while (datalist.firstChild) datalist.removeChild(datalist.firstChild);
                this.availablePredefinedTags.forEach(tag => {
                    const option = document.createElement('option');
                    option.value = tag.value;
                    option.textContent = tag.label;
                    datalist.appendChild(option);
                });
            }

            if (DeviceEditor._isDebugMode()) {
                DebugLogger.log('[DeviceEditor] Loaded predefined tags:', this.availablePredefinedTags?.length || 0);
            }
        } catch (error) {
            DebugLogger.warn('[DeviceEditor] Failed to load available tags:', error);
            this.availablePredefinedTags = [];
        }
    }

    renderTags() {
        const container = this.modal.querySelector('#device-tags-container');
        if (!container) return;

        while (container.firstChild) container.removeChild(container.firstChild);

        this.deviceTags.forEach((tagValue, index) => {
            const predefinedTag = this.availablePredefinedTags?.find(t => t.value === tagValue);
            const tagColor = predefinedTag?.color || '#6b7280';
            const tagLabel = predefinedTag?.label || tagValue;

            const tagElement = document.createElement('span');
            tagElement.className = 'device-tag';
            tagElement.dataset.index = index;
            tagElement.style.setProperty('--device-tag-color', tagColor);

            const tagText = document.createElement('span');
            tagText.className = 'tag-text';
            tagText.textContent = tagLabel;

            const removeBtn = document.createElement('button');
            removeBtn.type = 'button';
            removeBtn.className = 'tag-remove';
            removeBtn.setAttribute('aria-label', _deT('deviceMenu.tags.removeNamed', 'Remove tag {tag}', { tag: tagLabel }));
            removeBtn.textContent = '×';
            removeBtn.addEventListener('click', () => this.removeTag(index));

            tagElement.appendChild(tagText);
            tagElement.appendChild(removeBtn);
            container.appendChild(tagElement);
        });
    }

    getContrastColor(hexColor) {
        const hex = hexColor.replace('#', '');
        const r = parseInt(hex.substr(0, 2), 16);
        const g = parseInt(hex.substr(2, 2), 16);
        const b = parseInt(hex.substr(4, 2), 16);
        const luminance = (0.299 * r + 0.587 * g + 0.114 * b) / 255;
        return luminance > 0.5 ? '#000000' : '#ffffff';
    }

    addTag() {
        const input = this.modal.querySelector('#device-tags-input');
        if (!input) return;

        const tagValue = input.value.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');

        if (!tagValue) {
            return;
        }

        if (!this.availablePredefinedTags || this.availablePredefinedTags.length === 0) {
            this.showTagError(_deT('deviceEditor.tags.nonePredefined', 'No predefined tags available'));
            return;
        }

        const predefinedTag = this.availablePredefinedTags.find(t => t.value === tagValue);
        if (!predefinedTag) {
            const availableValues = this.availablePredefinedTags.map(t => t.value).join(', ');
            this.showTagError(_deT('deviceEditor.tags.mustBePredefined', 'Tag must be from predefined list: {list}', { list: availableValues }));
            return;
        }

        if (this.deviceTags.includes(tagValue)) {
            this.showTagError(_deT('deviceEditor.tags.alreadyAssigned', 'Tag already assigned to this device'));
            return;
        }

        if (this.deviceTags.length >= 10) {
            this.showTagError(_deT('deviceEditor.tags.max', 'Maximum 10 tags allowed per device'));
            return;
        }

        this.deviceTags.push(tagValue);
        this.renderTags();

        input.value = '';
        input.focus();

        if (DeviceEditor._isDebugMode()) {
            DebugLogger.log(`[DeviceEditor] Tag '${tagValue}' added to device`);
        }
    }

    removeTag(index) {
        if (index >= 0 && index < this.deviceTags.length) {
            this.deviceTags.splice(index, 1);
            this.renderTags();
        }
    }

    showTagError(message) {
        const help = this.modal.querySelector('#device-tags-help');
        if (help) {
            const originalText = help.textContent;
            help.textContent = message;
            help.classList.add('form-error');

            setTimeout(() => {
                help.textContent = originalText;
                help.classList.remove('form-error');
            }, 3000);
        }
    }

    getFormTags() {
        return [...this.deviceTags];
    }

    destroy() {
        this._cleanupSyncManager();

        if (this._boundEscapeKeydown) {
            document.removeEventListener('keydown', this._boundEscapeKeydown);
            this._boundEscapeKeydown = null;
        }

        if (this.modal) {
            this.modal.remove();
        }

        this._events.removeAllListeners();

        this._deviceTags = [];
    }
}

window.DeviceEditor = DeviceEditor;

