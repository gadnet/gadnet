'use strict';

(function() {
    let addDeviceModal = null;
    let blockDeviceModal = null;
    let settingsModal = null;

    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    function initBottomBar() {
        addDeviceModal = document.getElementById('addDeviceModal');
        blockDeviceModal = document.getElementById('blockDeviceModal');
        settingsModal = document.getElementById('settingsModal');

        if (!addDeviceModal || !blockDeviceModal) {
            return;
        }

        bindButtonHandlers();

        bindModalCloseHandlers();

        bindFormHandlers();

        bindDialogCancelHandlers();

        loadZonesForModal();
    }

    function bindButtonHandlers() {
        let addDeviceBtn = document.getElementById('bottomBarAddDevice');
        if (addDeviceBtn) {
            addDeviceBtn.addEventListener('click', function() {
                if (window.DevicePicker) {
                    window.DevicePicker.show(function(device) {
                        let nameDisplay = document.getElementById('addDeviceNameDisplay');
                        if (nameDisplay) {
                            nameDisplay.innerHTML = '<p><strong>' +
                                HTMLSecurity.escapeHtml(device.device_name || _('admin.bottomBar.unknown', 'Unknown')) +
                                '</strong> (' + HTMLSecurity.escapeHtml(device.mac_address) + ')</p>';
                        }
                        let macInput = document.getElementById('addDeviceMac');
                        if (macInput) {
                            macInput.value = device.mac_address;
                        }
                        applySuggestedZone(device.suggested_zone);
                        loadOwnersForModal();
                        showModal('addDeviceModal');
                    }, {
                        title: _('admin.bottomBar.pickAddTitle', 'Select Device to Add'),
                        returnFocusId: 'bottomBarAddDevice'
                    });
                }
            });
        }

        let blockDeviceBtn = document.getElementById('bottomBarBlockDevice');
        if (blockDeviceBtn) {
            blockDeviceBtn.addEventListener('click', function() {
                if (window.DevicePicker) {
                    window.DevicePicker.show(function(device) {
                        showBlockDevice(device.mac_address, device.device_name);
                    }, {
                        title: _('admin.bottomBar.pickBlockTitle', 'Select Device to Block'),
                        returnFocusId: 'bottomBarBlockDevice'
                    });
                } else {
                    showModal('blockDeviceModal');
                }
            });
        }

        let settingsBtn = document.getElementById('bottomBarSettings');
        if (settingsBtn) {
            settingsBtn.addEventListener('click', function() {
                showModal('settingsModal');
            });
        }
    }

    let blockDeviceTrigger = null;
    function showBlockDevice(mac, name, trigger = null) {
        const modal = document.getElementById('blockDeviceModal');
        const input = document.getElementById('blockDeviceMac');
        if (!modal || !input || !mac) return;
        blockDeviceTrigger = trigger;
        input.value = mac;
        input.readOnly = true;
        let display = modal.querySelector('#blockDeviceNameDisplay');
        if (!display) {
            display = document.createElement('div');
            display.id = 'blockDeviceNameDisplay';
            display.className = 'info-box info-box-info';
            display.style.marginBottom = 'var(--space-4, 1rem)';
            modal.querySelector('.modal-body').prepend(display);
        }
        const text = document.createElement('p');
        const label = document.createElement('strong');
        label.textContent = _('admin.bottomBar.deviceLabel', 'Device:');
        text.append(label, ' ', name || _('admin.bottomBar.unknownDevice', 'Unknown Device'));
        display.replaceChildren(text);
        showModal('blockDeviceModal');
    }
    window.GadnetBottomBar = { showBlockDevice };

    function bindModalCloseHandlers() {
        document.querySelectorAll('[data-modal-close]').forEach(function(btn) {
            btn.addEventListener('click', function() {
                let modalId = btn.getAttribute('data-modal-close');
                hideModal(modalId);
            });
        });

        [addDeviceModal, blockDeviceModal, settingsModal].forEach(function(modal) {
            if (modal) {
                modal.addEventListener('click', function(e) {
                    if (e.target === modal) {
                        hideModal(modal.id);
                    }
                });
            }
        });
    }

    function bindDialogCancelHandlers() {
        [addDeviceModal, blockDeviceModal, settingsModal].forEach(function(modal) {
            if (modal) {
                modal.addEventListener('cancel', function(e) {
                    e.preventDefault();
                    hideModal(modal.id);
                });
            }
        });
    }

    function bindFormHandlers() {
        let addDeviceForm = document.getElementById('addDeviceForm');
        if (addDeviceForm) {
            addDeviceForm.addEventListener('submit', handleAddDevice);
        }

        let blockDeviceForm = document.getElementById('blockDeviceForm');
        if (blockDeviceForm) {
            blockDeviceForm.addEventListener('submit', handleBlockDevice);
        }
    }

    function showModal(modalId) {
        let modal = document.getElementById(modalId);
        if (!modal) return;

        modal.showModal();

        let firstInput = modal.querySelector('input:not([type="hidden"]), select');
        if (firstInput) {
            setTimeout(function() {
                firstInput.focus();
            }, 50);
        }
    }

    function hideModal(modalId) {
        let modal = document.getElementById(modalId);
        if (!modal || !modal.open) return;

        modal.close();

        let form = modal.querySelector('form');
        if (form) {
            form.reset();
        }

        if (modalId === 'blockDeviceModal') {
            let macInput = document.getElementById('blockDeviceMac');
            if (macInput) {
                macInput.readOnly = false;
            }

            let nameDisplay = document.getElementById('blockDeviceNameDisplay');
            if (nameDisplay) {
                nameDisplay.remove();
            }
        }

        let triggerBtn = null;
        if (modalId === 'addDeviceModal') {
            triggerBtn = document.getElementById('bottomBarAddDevice');
        } else if (modalId === 'blockDeviceModal') {
            triggerBtn = blockDeviceTrigger || document.getElementById('bottomBarBlockDevice');
            blockDeviceTrigger = null;
        } else if (modalId === 'settingsModal') {
            triggerBtn = document.getElementById('bottomBarSettings');
        }
        if (triggerBtn) {
            triggerBtn.focus();
        }
    }

    async function loadZonesForModal() {
        let zoneSelect = document.getElementById('addDeviceZone');
        if (!zoneSelect) return;

        try {
            let data;
            if (window.MockDataService && window.MockDataService.useMockData) {
                data = await window.MockDataService.fetch('zones', '/admin/api/zones');
            } else {
                data = await window.APIClient.get('/zones', { silentError: true });
            }

            let zones;
            if (Array.isArray(data && data.zones)) {
                zones = data.zones;
            } else if (Array.isArray(data)) {
                zones = data;
            } else {
                zones = [];
                if (window.Toast) {
                    window.Toast.warning(_(
                        'admin.bottomBar.zonesShapeMismatch',
                        'Unexpected zones response shape.'
                    ));
                }
                console.warn('[bottom-bar] loadZonesForModal: unexpected shape', data);
            }

            zoneSelect.replaceChildren();
            let placeholder = document.createElement('option');
            placeholder.value = '';
            placeholder.textContent = _('admin.bottomBar.selectZone', 'Select zone');
            zoneSelect.appendChild(placeholder);
            zones.forEach(function(zone) {
                let option = document.createElement('option');
                option.value = zone.zone_id || zone.id;
                option.textContent = zone.zone_name || zone.name;
                zoneSelect.appendChild(option);
            });

        } catch (error) {
            console.error('Error loading zones:', error);
            zoneSelect.innerHTML = '<option value="">' + HTMLSecurity.escapeHtml(_('admin.bottomBar.noZones', 'No zones available')) + '</option>';
        }
    }

    function applySuggestedZone(suggested) {
        let zoneSelect = document.getElementById('addDeviceZone');
        if (!zoneSelect) return;
        let tag = _('devices.zone.suggested', 'suggested for this device type');
        let found = false;
        Array.prototype.forEach.call(zoneSelect.options, function(option) {
            if (option.dataset.baseLabel === undefined) {
                option.dataset.baseLabel = option.textContent;
            }
            let isSuggested = Boolean(suggested) && option.value === suggested;
            option.textContent = isSuggested
                ? option.dataset.baseLabel + ' (' + tag + ')'
                : option.dataset.baseLabel;
            found = found || isSuggested;
        });
        zoneSelect.value = found ? suggested : '';
    }

    async function loadOwnersForModal() {
        let ownerSelect = document.getElementById('addDeviceOwner');
        if (!ownerSelect || !window.DeviceOwnerOptions) return;
        ownerSelect.replaceChildren();
        let options = await window.DeviceOwnerOptions.load({ placeholder: true });
        if (!options) {
            ownerSelect.required = false;
            let fallback = document.createElement('option');
            fallback.value = '';
            fallback.textContent = _('devices.owner.unavailable', 'Keep current owner');
            ownerSelect.appendChild(fallback);
            return;
        }
        ownerSelect.required = true;
        options.forEach(function(opt) {
            let option = document.createElement('option');
            option.value = opt.value;
            option.textContent = opt.label;
            ownerSelect.appendChild(option);
        });
        ownerSelect.value = '';
    }

    function showToast(message, type) {
        if (window.Toast) {
            if (type === 'success') {
                window.Toast.success(message);
            } else if (type === 'error') {
                window.Toast.error(message);
            } else if (type === 'warning') {
                window.Toast.warning(message);
            } else {
                window.Toast.info(message);
            }
        } else if (window.DebugLogger) {
            window.DebugLogger.log('[' + type.toUpperCase() + '] ' + message);
        }
    }

    function refreshNetworkMapData() {
        document.dispatchEvent(new Event('gadnet:bottom-bar-updated'));
        if (window.NetworkMapApp && window.NetworkMapApp.networkMap) {
            window.NetworkMapApp.networkMap.refreshData();
        } else if (window.networkMap && typeof window.networkMap.refreshData === 'function') {
            window.networkMap.refreshData();
        } else if (typeof window.refreshDashboard === 'function') {
            window.refreshDashboard();
        }
    }

    async function handleAddDevice(e) {
        e.preventDefault();

        let form = e.target;
        let submitBtn = form.querySelector('button[type="submit"]');
        let originalText = submitBtn.textContent;
        submitBtn.disabled = true;
        submitBtn.textContent = _('admin.bottomBar.authorizing', 'Authorizing...');

        try {
            let formData = new FormData(form);
            let payload = {
                mac_address: (formData.get('mac_address') || '').toLowerCase(),
                zone: formData.get('zone'),
                duration_hours: parseInt(formData.get('duration_hours'), 10)
            };
            let owner = formData.get('owner_username');
            if (owner && window.DeviceOwnerOptions) {
                payload.owner_username = window.DeviceOwnerOptions.toUsername(owner);
            }

            await window.APIClient.post('/devices/authorize', payload, {
                silentError: true
            });

            showToast(_('admin.bottomBar.authorized', 'Device authorized.'), 'success');
            hideModal('addDeviceModal');

            refreshNetworkMapData();

        } catch (error) {
            console.error('Error authorizing device:', error);
            showToast(_('admin.bottomBar.errorPrefix', 'Error: {message}', { message: window.extractError(error).message }), 'error');
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = originalText;
        }
    }

    async function handleBlockDevice(e) {
        e.preventDefault();

        let form = e.target;
        let submitBtn = form.querySelector('button[type="submit"]');
        let originalText = submitBtn.textContent;
        submitBtn.disabled = true;
        submitBtn.textContent = _('admin.bottomBar.blocking', 'Blocking...');

        try {
            let formData = new FormData(form);
            let payload = {
                mac_address: (formData.get('mac_address') || '').toLowerCase(),
                reason: formData.get('reason'),
                duration: formData.get('duration'),
                notes: formData.get('notes') || null
            };

            await window.APIClient.post('/devices/block', payload, {
                silentError: true
            });

            showToast(_('admin.bottomBar.blocked', 'Device blocked successfully!'), 'success');
            hideModal('blockDeviceModal');

            refreshNetworkMapData();

        } catch (error) {
            console.error('Error blocking device:', error);
            showToast(_('admin.bottomBar.errorPrefix', 'Error: {message}', { message: window.extractError(error).message }), 'error');
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = originalText;
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', initBottomBar);
    } else {
        initBottomBar();
    }
})();
