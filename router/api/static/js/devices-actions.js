'use strict';

(function (global) {
    function _(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    class DevicesActions {
        constructor(host) {
            this.host = host;
        }

        async manageTags(mac, currentTags) {
            const device = this.host.getDevice(mac);
            const deviceId = (device && device.device_uuid) || mac;
            let availableTags;
            if (window.MockDataService?.useMockData) {
                availableTags = await ConfigOptions.getDeviceTags();
            } else {
                try {
                    const [definitions, assigned] = await Promise.all([
                        window.APIClient.get('/config/device-tags', { silentError: true }),
                        window.APIClient.get(`/devices/${encodeURIComponent(deviceId)}/tags`, { silentError: true })
                    ]);
                    availableTags = definitions.tags || [];
                    currentTags = assigned.tags || [];
                    this.host.updateDeviceTags?.(mac, currentTags);
                } catch (err) {
                    DebugLogger.error('Error loading device tags:', err);
                    window.Toast?.error(_('devices.tags.loadFailed', 'Failed to load device tags'));
                    return;
                }
            }

            const modal = this.createTagsManagerModal(mac, currentTags, availableTags, deviceId);
            document.body.appendChild(modal);

            requestAnimationFrame(() => {
                modal.setAttribute('aria-hidden', 'false');
                modal.classList.add('active');
                modal.querySelector('button')?.focus();
            });
        }

        createTagsManagerModal(mac, currentTags, availableTags, deviceId) {
            const D = DOMBuilder;
            const apiCall = this.host.apiCall;
            const loadDevices = this.host.loadDevices;
            const API_BASE = this.host.API_BASE;

            let assignedTags = [...currentTags];
            let saving = false;
            const setSaving = (value) => {
                saving = value;
                modal.setAttribute('aria-busy', String(value));
                modal.querySelectorAll('.tag-badge').forEach(button => { button.disabled = value; });
            };
            const applySavedTags = async (response, fallback) => {
                const result = await response.json();
                assignedTags = Array.isArray(result?.data?.tags) ? [...result.data.tags] : fallback;
                this.host.invalidateDeviceCaches?.();
                this.host.updateDeviceTags?.(mac, assignedTags);
                renderTagsSections();
            };
            const previousFocus = document.activeElement;

            const closeModal = () => {
                modal.classList.remove('active');
                modal.setAttribute('aria-hidden', 'true');
                previousFocus?.focus();
                setTimeout(() => modal.remove(), 200);
                loadDevices({ force: true, preserveOnError: true });
            };

            const tagStyle = (color) => `--device-tag-color: ${/^#[0-9a-f]{6}$/i.test(color || '') ? color : '#6b7280'};`;

            const renderTagsSections = () => {
                assignedContainer.innerHTML = '';
                availableContainer.innerHTML = '';

                if (assignedTags.length === 0) {
                    const emptyMsg = D.createElement('span', {
                        className: 'tags-empty-message',
                        style: 'color: var(--text-secondary); font-style: italic;'
                    }, _('devices.tags.noneAssigned', 'No tags assigned'));
                    assignedContainer.appendChild(emptyMsg);
                } else {
                    assignedTags.forEach(tagValue => {
                        const tagDef = availableTags.find(t => t.value === tagValue) ||
                            { value: tagValue, label: tagValue, color: '#6b7280' };

                        const badge = D.createElement('button', {
                            type: 'button',
                            className: 'tag-badge tag-badge-removable',
                            style: tagStyle(tagDef.color)
                        });

                        const labelSpan = D.createElement('span', {}, tagDef.label);
                        badge.appendChild(labelSpan);

                        badge.setAttribute('aria-label', _('devices.tags.removeNamed', 'Remove {tag}', { tag: tagDef.label }));
                        const removeBtn = D.createElement('span', {
                            className: 'tag-remove-btn',
                            style: `font-weight: bold; margin-left: 4px; opacity: 0.8;`,
                            title: _('devices.tags.removeNamed', 'Remove {tag}', { tag: tagDef.label })
                        }, '×');

                        removeBtn.setAttribute('aria-hidden', 'true');
                        badge.appendChild(removeBtn);

                        badge.addEventListener('click', async () => {
                            if (saving) return;
                            setSaving(true);
                            try {
                                const response = await apiCall(
                                    `${API_BASE}/devices/${encodeURIComponent(deviceId)}/tags/${encodeURIComponent(tagValue)}`,
                                    { method: 'DELETE' }
                                );

                                if (response.ok) {
                                    await applySavedTags(response, assignedTags.filter(t => t !== tagValue));
                                    if (window.Toast) {
                                        window.Toast.success(_('devices.tags.removed', "Tag '{tag}' removed", { tag: tagDef.label }));
                                    }
                                } else {
                                    const error = await response.json();
                                    if (window.Toast) {
                                        window.Toast.error(_('devices.tags.removeFailed', 'Failed to remove tag:') + ' ' + (window.extractError(error).message || _('toast.unknownError', 'Unknown error')));
                                    }
                                }
                            } catch (err) {
                                DebugLogger.error('Error removing tag:', err);
                                if (window.Toast) {
                                    window.Toast.error(_('devices.tags.removeFailed', 'Failed to remove tag:') + ' ' + err.message);
                                }
                            } finally {
                                setSaving(false);
                            }
                        });

                        assignedContainer.appendChild(badge);
                    });
                }

                const unassignedTags = availableTags.filter(t => !assignedTags.includes(t.value));

                if (unassignedTags.length === 0) {
                    const emptyMsg = D.createElement('span', {
                        className: 'tags-empty-message',
                        style: 'color: var(--text-secondary); font-style: italic;'
                    }, _('devices.tags.allAssigned', 'All tags assigned'));
                    availableContainer.appendChild(emptyMsg);
                } else {
                    unassignedTags.forEach(tagDef => {
                        const badge = D.createElement('button', {
                            type: 'button',
                            className: 'tag-badge tag-badge-addable',
                            style: tagStyle(tagDef.color)
                        });

                        const addIcon = D.createElement('span', {
                            style: 'font-weight: bold; opacity: 0.8;'
                        }, '+');
                        badge.appendChild(addIcon);

                        const labelSpan = D.createElement('span', {}, tagDef.label);
                        badge.appendChild(labelSpan);

                        badge.addEventListener('click', async () => {
                            if (saving) return;
                            setSaving(true);
                            try {
                                const response = await apiCall(
                                    `${API_BASE}/devices/${encodeURIComponent(deviceId)}/tags?tag=${encodeURIComponent(tagDef.value)}`,
                                    { method: 'POST' }
                                );

                                if (response.ok) {
                                    await applySavedTags(response, [...assignedTags, tagDef.value]);
                                    if (window.Toast) {
                                        window.Toast.success(_('devices.tags.added', "Tag '{tag}' added", { tag: tagDef.label }));
                                    }
                                } else {
                                    const error = await response.json();
                                    if (window.Toast) {
                                        window.Toast.error(_('devices.tags.addFailed', 'Failed to add tag:') + ' ' + (window.extractError(error).message || _('toast.unknownError', 'Unknown error')));
                                    }
                                }
                            } catch (err) {
                                DebugLogger.error('Error adding tag:', err);
                                if (window.Toast) {
                                    window.Toast.error(_('devices.tags.addFailed', 'Failed to add tag:') + ' ' + err.message);
                                }
                            } finally {
                                setSaving(false);
                            }
                        });

                        availableContainer.appendChild(badge);
                    });
                }
            };

            const modal = D.createElement('div', {
                className: 'modal-overlay tags-manager-modal',
                role: 'dialog'
            });
            modal.setAttribute('aria-modal', 'true');
            modal.setAttribute('aria-labelledby', 'tags-manager-title');
            modal.setAttribute('aria-hidden', 'true');

            const container = D.createElement('div', {
                className: 'modal-container',
                style: 'max-width: 450px;'
            });

            const header = D.createElement('div', { className: 'modal-header' });

            const title = D.createElement('h2', {
                id: 'tags-manager-title',
                className: 'modal-title'
            }, _('devices.action.manage_tags', 'Manage Tags'));
            header.appendChild(title);

            const closeBtn = D.createElement('button', {
                type: 'button',
                className: 'modal-close'
            });
            closeBtn.setAttribute('aria-label', _('devices.closeDialog', 'Close dialog'));
            closeBtn.textContent = '×';
            closeBtn.addEventListener('click', closeModal);
            header.appendChild(closeBtn);

            container.appendChild(header);

            const body = D.createElement('div', { className: 'modal-body' });

            const assignedSection = D.createElement('div', {
                className: 'tags-section',
                style: 'margin-bottom: 1.5rem;'
            });
            const assignedLabel = D.createElement('div', {
                className: 'tags-section-label',
                style: 'font-weight: 500; color: var(--text-secondary); margin-bottom: 0.5rem;'
            }, _('devices.tags.assigned', 'Assigned Tags:'));
            assignedSection.appendChild(assignedLabel);

            const assignedContainer = D.createElement('div', {
                className: 'tags-container',
                style: 'display: flex; flex-wrap: wrap; gap: 8px; min-height: 32px;'
            });
            assignedSection.appendChild(assignedContainer);
            body.appendChild(assignedSection);

            const availableSection = D.createElement('div', { className: 'tags-section' });
            const availableLabel = D.createElement('div', {
                className: 'tags-section-label',
                style: 'font-weight: 500; color: var(--text-secondary); margin-bottom: 0.5rem;'
            }, _('devices.tags.available', 'Available Tags:'));
            availableSection.appendChild(availableLabel);

            const availableContainer = D.createElement('div', {
                className: 'tags-container',
                style: 'display: flex; flex-wrap: wrap; gap: 8px; min-height: 32px;'
            });
            availableSection.appendChild(availableContainer);
            body.appendChild(availableSection);

            container.appendChild(body);

            const footer = D.createElement('div', { className: 'modal-footer' });
            const closeButton = D.createElement('button', {
                type: 'button',
                className: 'btn btn-secondary'
            }, _('action.close', 'Close'));
            closeButton.addEventListener('click', closeModal);
            footer.appendChild(closeButton);

            container.appendChild(footer);
            modal.appendChild(container);

            modal.addEventListener('click', (e) => {
                if (e.target === modal) {
                    closeModal();
                }
            });

            modal.addEventListener('keydown', (e) => {
                if (e.key === 'Escape') {
                    closeModal();
                } else if (e.key === 'Tab') {
                    const buttons = Array.from(modal.querySelectorAll('button:not([disabled])'));
                    const first = buttons[0];
                    const last = buttons[buttons.length - 1];
                    if (e.shiftKey && document.activeElement === first) {
                        e.preventDefault();
                        last?.focus();
                    } else if (!e.shiftKey && document.activeElement === last) {
                        e.preventDefault();
                        first?.focus();
                    }
                }
            });

            renderTagsSections();

            return modal;
        }

        async editDeviceName(mac, currentName) {
            const apiCall = this.host.apiCall;
            const loadDevices = this.host.loadDevices;
            const API_BASE = this.host.API_BASE;

            const newName = await DOMBuilder.prompt(
                _('devices.editName.title', 'Edit Device Name'),
                _('devices.editName.prompt', 'Enter new name for device:'),
                {
                    type: 'text',
                    defaultValue: (currentName !== 'Unknown' && currentName !== _('devices.unknown', 'Unknown')) ? currentName : '',
                    placeholder: _('devices.editName.placeholder', 'Device name')
                }
            );

            if (!newName || newName === currentName) return;

            const nameElement = document.querySelector(`.editable-name[data-device-mac="${mac}"]`);
            const originalText = nameElement ? nameElement.textContent : '';
            if (nameElement) {
                nameElement.style.opacity = '0.5';
                nameElement.style.pointerEvents = 'none';
                nameElement.textContent = _('devices.editName.updating', 'Updating...');
            }

            try {
                const device = this.host.getDevice(mac);
                const deviceId = (device && device.device_uuid) || mac;
                const response = await apiCall(
                    `${API_BASE}/devices/${encodeURIComponent(deviceId)}/name?name=${encodeURIComponent(newName)}`,
                    { method: 'PUT' }
                );

                if (response.ok) {
                    if (nameElement) {
                        nameElement.textContent = newName;
                        nameElement.dataset.deviceName = newName;
                        nameElement.style.opacity = '1';
                        nameElement.style.pointerEvents = 'auto';
                    }
                    if (window.Toast) {
                        window.Toast.success(_('devices.editName.updated', 'Device name updated'));
                    }
                    loadDevices();
                } else {
                    if (nameElement) {
                        nameElement.textContent = originalText;
                        nameElement.style.opacity = '1';
                        nameElement.style.pointerEvents = 'auto';
                    }
                    const error = await response.json();
                    if (window.Toast) {
                        window.Toast.error(_('devices.editName.failed', 'Update failed:') + ' ' + (window.extractError(error).message || _('toast.unknownError', 'Unknown error')));
                    }
                }
            } catch (err) {
                if (nameElement) {
                    nameElement.textContent = originalText;
                    nameElement.style.opacity = '1';
                    nameElement.style.pointerEvents = 'auto';
                }
                DebugLogger.error('Error updating device name:', err);
                if (window.Toast) {
                    window.Toast.error(_('devices.editName.failed', 'Update failed:') + ' ' + err.message);
                }
            }
        }
    }

    DevicesActions.prototype.authorizeDevice = async function (mac) {
        const zoneOptions = await this.host._getZoneOptions();
        const suggested = this.host._suggestedZone(mac, zoneOptions);

        const choice = await window.DeviceOwnerOptions.promptZoneAndOwner(
            _('devices.authorize.title', 'Authorize Device'),
            this.host._markSuggestedZone(zoneOptions, suggested),
            suggested || 'guest'
        );

        if (!choice) return;

        await this.host._authorizeDeviceToZone(mac, choice.zone, 'authorized', choice.owner);
    };

    DevicesActions.prototype.assignOwner = async function (mac) {
        const apiCall = this.host.apiCall;
        const API_BASE = this.host.API_BASE;
        const device = this.host.getDevice(mac);
        const current = (device && device.owner) || '';
        const owners = window.DeviceOwnerOptions;

        const options = await owners.load();
        if (!options) {
            if (window.Toast) {
                window.Toast.error(_('devices.owner.noUsers', 'No people to assign to. Create one on the Users page first.'));
            }
            return;
        }

        const choice = await DOMBuilder.prompt(
            _('devices.owner.title', 'Assign to person'),
            _('devices.owner.prompt', 'Whose device is this? Their DNS rules and role apply to it.'),
            { type: 'select', options, defaultValue: current || owners.NONE }
        );
        if (choice === null || choice === undefined) return;
        const username = owners.toUsername(choice);
        if ((username || '') === current) return;

        const deviceId = (device && device.device_uuid) || mac;
        try {
            const response = await apiCall(
                `${API_BASE}/devices/${encodeURIComponent(deviceId)}/owner`,
                { method: 'PUT', body: JSON.stringify({ username }) }
            );
            const data = await response.json().catch(() => ({}));
            if (!response.ok) {
                throw new Error(window.extractError(data).message || _('toast.unknownError', 'Unknown error'));
            }
            if (window.Toast) {
                window.Toast.success(data.message || _('devices.owner.updated', 'Device owner updated'));
            }
            if (this.host.invalidateDeviceCaches) this.host.invalidateDeviceCaches();
            this.host.loadDevices();
        } catch (err) {
            DebugLogger.error('Error assigning device owner:', err);
            if (window.Toast) {
                window.Toast.error(_('devices.owner.failed', 'Could not assign the device:') + ' ' + err.message);
            }
        }
    };

    DevicesActions.prototype.setStaticIp = async function (mac, deviceName) {
        const apiCall = this.host.apiCall;
        const API_BASE = this.host.API_BASE;
        const name = deviceName || mac;
        const DYNAMIC = '__dynamic__';
        const url = `${API_BASE}/devices/${encodeURIComponent(mac)}/static-ip`;

        let state;
        try {
            const response = await apiCall(url, { method: 'GET' });
            state = await response.json().catch(() => ({}));
            if (!response.ok) {
                throw new Error(window.extractError(state).message || _('toast.unknownError', 'Unknown error'));
            }
        } catch (err) {
            DebugLogger.error('Error loading fixed address options:', err);
            if (window.Toast) {
                window.Toast.error(_('devices.staticIp.loadFailed', 'Could not read the address options:') + ' ' + err.message);
            }
            return;
        }

        if (!state.supported) {
            if (window.Toast) {
                window.Toast.warning(state.reason_text
                    || _('devices.staticIp.unsupported', 'A fixed address is not available for this device.'));
            }
            return;
        }

        const options = [];
        if (state.static_ip) {
            options.push({
                value: state.static_ip,
                label: state.static_ip_effective
                    ? _('devices.staticIp.optionKeep', '{ip} (fixed now)', { ip: state.static_ip })
                    : _('devices.staticIp.optionNotServed', '{ip} (saved, not in effect - choose another address)', { ip: state.static_ip })
            });
        } else if (state.current_ip_pinnable && state.current_ip) {
            options.push({
                value: state.current_ip,
                label: _('devices.staticIp.optionCurrent', '{ip} (current address)', { ip: state.current_ip })
            });
        }
        for (const ip of state.free_addresses || []) {
            if (ip === state.static_ip || ip === state.current_ip) continue;
            options.push({ value: ip, label: ip });
        }
        if (state.static_ip) {
            options.push({
                value: DYNAMIC,
                label: _('devices.staticIp.optionDynamic', 'No fixed address (dynamic)')
            });
        }
        if (options.length === 0) {
            if (window.Toast) {
                window.Toast.warning(_('devices.staticIp.noneFree',
                    'There is no free address left in the {start} - {end} range of this zone.',
                    { start: state.range_start, end: state.range_end }));
            }
            return;
        }

        const choice = await DOMBuilder.prompt(
            _('devices.staticIp.title', 'Fixed IP address'),
            _('devices.staticIp.prompt',
                'Address for {name} in zone {zone} ({start} - {end}). Current address: {current}. Only free addresses are listed; if you choose a new one, the device reconnects to take it.',
                {
                    name,
                    zone: state.zone_id,
                    start: state.range_start,
                    end: state.range_end,
                    current: state.current_ip || _('devices.staticIp.noLease', 'none')
                }),
            {
                type: 'select',
                options,
                defaultValue: options[0].value,
                confirmText: _('action.save', 'Save')
            }
        );
        if (choice === null || choice === undefined) return;
        if (choice === (state.static_ip || '') && choice !== DYNAMIC) return;

        try {
            const response = choice === DYNAMIC
                ? await apiCall(url, { method: 'DELETE' })
                : await apiCall(url, { method: 'PUT', body: JSON.stringify({ ip_address: choice }) });
            const data = await response.json().catch(() => ({}));
            if (!response.ok) {
                throw new Error(window.extractError(data).message || _('toast.unknownError', 'Unknown error'));
            }
            if (window.Toast) {
                window.Toast.success(data.message || _('devices.staticIp.saved', 'Address saved'));
            }
            const liveRegion = document.getElementById('devices-live-region');
            if (liveRegion && data.message) liveRegion.textContent = data.message;
            if (this.host.invalidateDeviceCaches) this.host.invalidateDeviceCaches();
            this.host.loadDevices();
        } catch (err) {
            DebugLogger.error('Error saving fixed address:', err);
            if (window.Toast) {
                window.Toast.error(_('devices.staticIp.failed', 'Could not save the address:') + ' ' + err.message);
            }
        }
    };

    DevicesActions.prototype.revokeDevice = async function (mac) {
        const apiCall = this.host.apiCall;
        const API_BASE = this.host.API_BASE;

        const confirmed = await DOMBuilder.confirm(
            _('devices.revoke.title', 'Revoke Device Access'),
            _('devices.revoke.confirm', 'Are you sure you want to revoke access for this device? It will be moved to the isolated zone.'),
            { confirmText: _('devices.action.revoke', 'Revoke'), type: 'danger', dangerous: true }
        );

        if (!confirmed) return;

        try {
            const response = await apiCall(`${API_BASE}/devices/revoke?mac_address=${encodeURIComponent(mac)}`, {
                method: 'POST'
            });

            if (response.ok) {
                if (window.Toast) {
                    window.Toast.success(_('devices.revoke.done', 'Device access revoked'));
                }
                if (this.host.invalidateDeviceCaches) this.host.invalidateDeviceCaches();
                this.host.loadDevices();
                this.host.loadStats();
            } else {
                const error = await response.json();
                if (window.Toast) {
                    window.Toast.error(_('devices.revoke.failed', 'Revocation failed:') + ' ' + (window.extractError(error).message || _('toast.unknownError', 'Unknown error')));
                }
            }
        } catch (err) {
            DebugLogger.error('Error revoking device:', err);
            if (window.Toast) {
                window.Toast.error(_('devices.revoke.failed', 'Revocation failed:') + ' ' + err.message);
            }
        }
    };

    DevicesActions.prototype.isolateDevice = async function (mac, deviceName) {
        const apiCall = this.host.apiCall;
        const API_BASE = this.host.API_BASE;

        const confirmed = await DOMBuilder.confirm(
            _('devices.isolate.title', 'Isolate Device'),
            _('devices.isolate.confirm', 'Are you sure you want to isolate "{name}"? The device will lose all network access except for the isolated zone.', { name: deviceName }),
            { confirmText: _('devices.action.isolate', 'Isolate'), type: 'warning' }
        );

        if (!confirmed) return;

        const isolateBtn = document.querySelector(`[data-action="isolate"][data-device-mac="${mac}"]`);
        const originalBtnText = isolateBtn ? isolateBtn.textContent : '';
        if (isolateBtn) {
            isolateBtn.disabled = true;
            isolateBtn.textContent = _('devices.isolate.running', 'Isolating...');
        }

        try {
            const device = this.host.getDevice(mac);
            const deviceId = (device && device.device_uuid) || mac;
            const response = await apiCall(
                `${API_BASE}/devices/${encodeURIComponent(deviceId)}/isolate?device_name=${encodeURIComponent(deviceName)}`,
                { method: 'POST' }
            );

            if (response.ok) {
                if (window.Toast) {
                    window.Toast.success(_('devices.isolate.done', 'Device isolated successfully'));
                }
                if (this.host.invalidateDeviceCaches) this.host.invalidateDeviceCaches();
                this.host.loadDevices();
                this.host.loadStats();
            } else {
                if (isolateBtn) {
                    isolateBtn.disabled = false;
                    isolateBtn.textContent = originalBtnText;
                }
                const error = await response.json();
                if (window.Toast) {
                    window.Toast.error(_('devices.isolate.failed', 'Isolation failed:') + ' ' + (window.extractError(error).message || _('toast.unknownError', 'Unknown error')));
                }
            }
        } catch (err) {
            if (isolateBtn) {
                isolateBtn.disabled = false;
                isolateBtn.textContent = originalBtnText;
            }
            DebugLogger.error('Error isolating device:', err);
            if (window.Toast) {
                window.Toast.error(_('devices.isolate.failed', 'Isolation failed:') + ' ' + err.message);
            }
        }
    };

    DevicesActions.prototype.blockDevice = async function (mac, deviceName) {
        const apiCall = this.host.apiCall;
        const API_BASE = this.host.API_BASE;

        const durationOptions = [
            { value: '1h', label: _('devices.block.duration.1h', '1 Hour') },
            { value: '24h', label: _('devices.block.duration.24h', '24 Hours') },
            { value: '7d', label: _('devices.block.duration.7d', '7 Days') },
            { value: 'permanent', label: _('devices.block.duration.permanent', 'Permanent') }
        ];

        const reasonOptions = [
            { value: 'suspicious', label: _('devices.block.reason.suspicious', 'Suspicious Activity') },
            { value: 'policy', label: _('devices.block.reason.policy', 'Policy Violation') },
            { value: 'unauthorized', label: _('devices.block.reason.unauthorized', 'Unauthorized Access') },
            { value: 'unknown', label: _('devices.block.reason.unknown', 'Unknown Threat') },
            { value: 'other', label: _('devices.block.reason.other', 'Other') }
        ];

        const duration = await DOMBuilder.prompt(
            _('devices.action.block', 'Block Device'),
            _('devices.block.durationPrompt', 'Select block duration for "{name}":', { name: deviceName }),
            {
                type: 'select',
                options: durationOptions,
                defaultValue: '24h'
            }
        );

        if (!duration) return;

        const reason = await DOMBuilder.prompt(
            _('devices.block.reasonTitle', 'Block Reason'),
            _('devices.block.reasonPrompt', 'Select reason for blocking:'),
            {
                type: 'select',
                options: reasonOptions,
                defaultValue: 'policy_violation'
            }
        );

        if (!reason) return;

        const durationLabel = durationOptions.find(d => d.value === duration)?.label || duration;
        const confirmed = await DOMBuilder.confirm(
            _('devices.block.confirmTitle', 'Confirm Block'),
            _('devices.block.confirm', 'Are you sure you want to block "{name}" for {duration}? The device will be completely blocked from the network.', { name: deviceName, duration: durationLabel }),
            { confirmText: _('devices.action.block', 'Block Device'), type: 'danger', dangerous: true }
        );

        if (!confirmed) return;

        try {
            const response = await apiCall(`${API_BASE}/devices/block`, {
                method: 'POST',
                body: JSON.stringify({
                    mac_address: mac,
                    duration: duration,
                    reason: reason
                })
            });

            if (response.ok) {
                if (window.Toast) {
                    window.Toast.success(_('devices.block.done', 'Device blocked for {duration}', { duration: durationLabel }));
                }
                if (this.host.invalidateDeviceCaches) this.host.invalidateDeviceCaches();
                this.host.loadDevices();
                this.host.loadStats();
            } else {
                const error = await response.json();
                if (window.Toast) {
                    window.Toast.error(_('devices.block.failed', 'Block failed:') + ' ' + (window.extractError(error).message || _('toast.unknownError', 'Unknown error')));
                }
            }
        } catch (err) {
            DebugLogger.error('Error blocking device:', err);
            if (window.Toast) {
                window.Toast.error(_('devices.block.failed', 'Block failed:') + ' ' + err.message);
            }
        }
    };

    DevicesActions.prototype.bulkRegister = async function () {
        const tableManager = this.host.getTableManager();
        if (!tableManager || tableManager.selectedItems.size === 0) return;

        const zoneOptions = await this.host._getZoneOptions();

        const choice = await window.DeviceOwnerOptions.promptZoneAndOwner(
            _('devices.bulkRegister.title', 'Bulk Register Devices')
                + ` (${tableManager.selectedItems.size})`,
            zoneOptions
        );

        if (!choice) return;

        const results = await Promise.allSettled(
            tableManager.getSelectedIds().map(mac =>
                this.host._authorizeDeviceToZone(mac, choice.zone, 'registered', choice.owner)
            )
        );

        const succeeded = results.filter(r => r.status === 'fulfilled' && r.value === true).length;
        const failed = results.length - succeeded;

        if (window.Toast) {
            if (failed === 0) {
                window.Toast.success(_('devices.bulkRegister.done', '{count} device(s) registered successfully', { count: succeeded }));
            } else {
                window.Toast.warning(_('devices.bulkRegister.partial', '{ok} registered, {failed} failed', { ok: succeeded, failed }));
            }
        }

        tableManager.clearSelection();
        if (this.host.invalidateDeviceCaches) this.host.invalidateDeviceCaches();
        this.host.loadDevices();
        this.host.loadStats();
    };

    DevicesActions.prototype.bulkDelete = async function () {
        const tableManager = this.host.getTableManager();
        if (!tableManager || tableManager.selectedItems.size === 0) return;

        const apiCall = this.host.apiCall;
        const API_BASE = this.host.API_BASE;

        const confirmed = await DOMBuilder.confirm(
            _('devices.bulkDelete.title', 'Delete Devices'),
            _('devices.bulkDelete.confirm', 'Are you sure you want to delete {count} selected device(s)? This action cannot be undone.', { count: tableManager.selectedItems.size }),
            { confirmText: _('devices.bulkDelete.confirmButton', 'Delete All'), type: 'danger', dangerous: true }
        );

        if (!confirmed) return;

        const results = await Promise.allSettled(
            tableManager.getSelectedIds().map(mac =>
                apiCall(`${API_BASE}/devices/revoke?mac_address=${encodeURIComponent(mac)}`, {
                    method: 'POST'
                })
            )
        );

        const succeeded = results.filter(r => r.status === 'fulfilled' && r.value.ok).length;
        const failed = results.length - succeeded;

        if (window.Toast) {
            if (failed === 0) {
                window.Toast.success(_('devices.bulkDelete.done', '{count} device(s) deleted successfully', { count: succeeded }));
            } else {
                window.Toast.warning(_('devices.bulkDelete.partial', '{ok} deleted, {failed} failed', { ok: succeeded, failed }));
            }
        }

        tableManager.clearSelection();
        if (this.host.invalidateDeviceCaches) this.host.invalidateDeviceCaches();
        this.host.loadDevices();
        this.host.loadStats();
    };

    DevicesActions.prototype.showDeviceDetails = async function (mac) {
        const device = this.host.getDevice(mac);
        if (!device) {
            if (window.Toast) {
                window.Toast.error(_('devices.notFound', 'Device not found'));
            }
            return;
        }

        const D = DOMBuilder;

        const modal = D.createElement('dialog', {
            className: 'device-details-modal',
            'data-config-sheet': '',
            'aria-labelledby': 'device-details-title'
        });
        const closeModal = () => modal.close();

        const header = D.createElement('div', { className: 'modal-header' });
        const heading = D.createElement('div', { className: 'entity-timeline-modal__heading' });
        heading.appendChild(D.createElement('h2', {
            id: 'device-details-title',
            className: 'modal-title'
        }, _('devices.details.title', 'Device Details')));
        heading.appendChild(D.createElement('p', {
            className: 'entity-timeline-modal__subject'
        }, this._deviceName(device)));
        header.appendChild(heading);

        const closeBtn = D.createElement('button', {
            type: 'button',
            className: 'modal-close'
        });
        closeBtn.setAttribute('aria-label', _('devices.closeDialog', 'Close dialog'));
        closeBtn.autofocus = true;
        closeBtn.textContent = '×';
        closeBtn.addEventListener('click', closeModal);
        header.appendChild(closeBtn);

        const body = D.createElement('div', { className: 'modal-body device-details-body' });

        body.appendChild(this._buildDeviceInfoSection(device));

        const scanSection = this._detailsSection(_('devices.details.scanSection', 'Scan'));
        const scanPlaceholder = D.createElement('div', { className: 'scan-results-section' });
        scanPlaceholder.appendChild(D.createElement('p', {
            className: 'device-details__muted'
        }, _('devices.details.loadingScan', 'Loading scan data...')));
        scanSection.appendChild(scanPlaceholder);
        body.appendChild(scanSection);

        const footer = D.createElement('div', { className: 'modal-footer' });
        if (window.GadnetTimeline) {
            const historyButton = D.createElement('button', {
                type: 'button',
                className: 'btn btn-secondary'
            }, _('devices.action.history', 'History'));
            historyButton.addEventListener('click', () => this.showDeviceHistory(mac));
            footer.appendChild(historyButton);
        }
        const closeButton = D.createElement('button', {
            type: 'button',
            className: 'btn btn-secondary'
        }, _('action.close', 'Close'));
        closeButton.addEventListener('click', closeModal);
        footer.appendChild(closeButton);

        modal.append(header, body, footer);
        modal.addEventListener('close', () => modal.remove(), { once: true });
        document.body.appendChild(modal);
        modal.showModal();

        const familyDns = this._mountFamilyDns(body, mac);
        const result = await this.loadDeviceScanResults(mac);
        if (modal.open) this._renderDeviceDetails(body, mac, result);
        await familyDns;
    };

    DevicesActions.prototype._mountFamilyDns = async function (body, mac) {
        const path = `/admin/api/devices/${encodeURIComponent(mac)}/family-dns`;
        const call = (method) => this.host.apiCall(path, { method });
        const D = DOMBuilder;
        const section = this._detailsSection(_('devices.familyDns.title', 'Family DNS'));
        section.classList.add('device-family-dns');
        const notice = D.createElement('p', { role: 'status' }, _('devices.familyDns.loading', 'Checking Family DNS status…'));
        section.appendChild(notice);
        body.insertBefore(section, body.children[1] || null);

        let state;
        try {
            const response = await call('GET');
            if ([401, 403, 404].includes(response?.status)) {
                section.remove();
                return;
            }
            if (!response?.ok) throw new Error();
            state = await response.json();
        } catch {
            notice.textContent = _('devices.familyDns.statusError', 'Could not check Family DNS status.');
            return;
        }
        if (!body.isConnected || !body.closest('dialog')?.open) return;
        if (!state.enabled && !state.configured) {
            notice.textContent = _('devices.familyDns.disabled',
                'Family DNS is off. Link this router to the Family DNS service, then enable it in the router configuration.');
            return;
        }

        const enrollment = D.createElement('div', { className: 'flex flex-col items-start gap-6' });
        const status = D.createElement('p', { role: 'status' });
        const refresh = D.createElement('button', { type: 'button', className: 'btn btn-secondary' },
            _('devices.familyDns.refresh', 'Refresh status'));
        const invite = D.createElement('button', { type: 'button', className: 'btn btn-secondary' });
        const revoke = D.createElement('button', { type: 'button', className: 'btn btn-danger' },
            _('devices.familyDns.revoke', 'Revoke DNS access'));
        const actions = D.createElement('div', { className: 'form-actions' });
        actions.append(invite, revoke, refresh);
        section.insertBefore(status, notice);
        section.append(actions, enrollment);

        const renderStatus = () => {
            const registration = state.registration;
            if (state.revoking) {
                status.textContent = _('devices.familyDns.revoking', 'Revocation is pending.');
            } else if (registration?.state === 'not_enrolled') {
                status.textContent = _('devices.familyDns.notEnrolled', 'Phone not added.');
            } else if (registration?.state === 'invited') {
                status.textContent = _('devices.familyDns.invited', 'Invitation awaiting setup on the phone.');
            } else if (registration?.state === 'enrolled' && registration.last_dns_answer) {
                const time = new Date(registration.last_dns_answer * 1000);
                status.textContent = _('devices.familyDns.dnsConfirmed', 'Phone added. Last successful DNS response')
                    + ' · ' + time.toLocaleString(document.documentElement.lang || undefined);
            } else if (registration?.state === 'enrolled') {
                status.textContent = _('devices.familyDns.awaitingDns', 'Phone added. Waiting for its first confirmed DNS response.');
            } else {
                status.textContent = _('devices.familyDns.statusError', 'Could not check Family DNS status.');
            }
        };
        const render = () => {
            renderStatus();
            invite.textContent = state.configured
                ? _('devices.familyDns.renew', 'Replace invitation and certificate')
                : _('devices.familyDns.invite', 'Create phone invitation');
            refresh.disabled = false;
            invite.disabled = !state.enabled || Boolean(state.revoking);
            revoke.hidden = !state.configured;
            revoke.disabled = Boolean(state.revoking);
        };
        const change = async (method) => {
            if (method === 'POST' && state.configured && !window.confirm(
                _('devices.familyDns.confirmRenew', 'Replace the invitation and revoke the current phone certificate?')
            )) return;
            refresh.disabled = invite.disabled = revoke.disabled = true;
            enrollment.replaceChildren();
            try {
                const result = await call(method);
                if (!result.ok) {
                    if (method === 'DELETE' && result.status === 503) {
                        const latest = await call('GET');
                        if (latest.ok) state = await latest.json();
                    }
                    const error = await result.json();
                    throw new Error(typeof error.detail === 'string' ? error.detail : '');
                }
                state.configured = method === 'POST';
                state.revoking = false;
                state.registration = { state: method === 'POST' ? 'invited' : 'not_enrolled' };
                notice.textContent = hint;
                render();
                if (method === 'POST') {
                    const { url } = await result.json();
                    const link = D.createElement('a', { href: url, rel: 'noreferrer' },
                        _('devices.familyDns.open', 'Open phone invitation'));
                    enrollment.appendChild(link);
                    if (window.QRCode) {
                        const qr = D.createElement('div', { className: 'enrol-link-qr' });
                        enrollment.appendChild(qr);
                        new window.QRCode(qr, {
                            text: url,
                            width: 224,
                            height: 224,
                            colorDark: '#000000',
                            colorLight: '#ffffff',
                            correctLevel: window.QRCode.CorrectLevel.M
                        });
                        qr.removeAttribute('title');
                        const symbol = qr.querySelector('canvas');
                        const image = D.createElement('canvas', { className: 'family-dns-invite-qr', 'aria-hidden': 'true' });
                        const context = image.getContext('2d');
                        if (symbol && context) {
                            const margin = 40;
                            image.width = symbol.width + 2 * margin;
                            image.height = symbol.height + 2 * margin;
                            context.fillStyle = '#ffffff';
                            context.fillRect(0, 0, image.width, image.height);
                            context.drawImage(symbol, margin, margin);
                            qr.replaceWith(image);
                        }
                    }
                    notice.textContent = _('devices.familyDns.scan', 'Scan the code with the phone. The invitation expires in 10 minutes.');
                }
            } catch (error) {
                render();
                notice.textContent = error.message || _('devices.familyDns.error', 'Could not change DNS protection.');
            }
        };
        refresh.addEventListener('click', async () => {
            refresh.disabled = invite.disabled = revoke.disabled = true;
            status.textContent = _('devices.familyDns.loading', 'Checking Family DNS status…');
            try {
                const latest = await call('GET');
                if (!latest?.ok) throw new Error();
                state = await latest.json();
            } catch {
                state.registration = null;
            }
            render();
        });
        const hint = _('devices.familyDns.hint', 'Domain rules follow the device and its assigned person.');
        notice.textContent = hint;
        invite.addEventListener('click', () => change('POST'));
        revoke.addEventListener('click', () => change('DELETE'));
        render();
    };

    DevicesActions.prototype._mergeDeviceIdentity = function (device, payload) {
        const record = { ...device };
        const identity = payload && payload.identity;
        if (!identity) return record;
        ['hostname', 'vendor', 'nic_vendor', 'device_type'].forEach(key => {
            const value = identity[key];
            if (typeof value === 'string' && value.trim() && value !== 'unknown') record[key] = value;
        });
        if (typeof identity.os === 'string' && identity.os.trim() && identity.os !== 'unknown') {
            record.os = identity.os;
            record.identity_source = identity.identity_source;
            record.identity_confidence = Number.isFinite(identity.confidence)
                ? identity.confidence : identity.identity_confidence;
        }
        if (identity.fingerprint) record.fingerprint = identity.fingerprint;
        return record;
    };

    DevicesActions.prototype._renderDeviceDetails = function (body, mac, payload) {
        const device = this._mergeDeviceIdentity(this.host.getDevice(mac), payload);
        const info = this._buildDeviceInfoSection(device);
        const scan = this._detailsSection(_('devices.details.scanSection', 'Scan'));
        const results = document.createElement('div');
        results.className = 'scan-results-section';
        results.appendChild(this._buildScanResultsContent(payload, mac));
        scan.appendChild(results);

        const evidence = document.createElement('details');
        evidence.className = 'device-details-evidence admin-disclosure';
        const summary = document.createElement('summary');
        summary.textContent = _('devices.details.evidence', 'Fingerprints and detection sources');
        evidence.appendChild(summary);
        evidence.appendChild(this._buildKnownIdentity(payload && payload.identity, device));
        if (device.device_uuid) {
            evidence.appendChild(this._facts([[_('devices.details.uuid', 'Device UUID'), device.device_uuid, 'mono wide']]));
        }
        const familyDns = body.querySelector('.device-family-dns');
        body.replaceChildren(...[info, familyDns, scan, evidence].filter(Boolean));
    };

    DevicesActions.prototype.loadDeviceScanResults = async function (mac) {
        const apiCall = this.host.apiCall;
        const API_BASE = this.host.API_BASE;
        try {
            const response = await apiCall(`${API_BASE}/devices/${encodeURIComponent(mac)}/scan-results`);
            if (!response.ok) return null;
            const data = await response.json();
            return { result: data.result || null, identity: data.identity || null };
        } catch (err) {
            DebugLogger.error('[Devices] Failed to load scan results:', err);
            return null;
        }
    };

    DevicesActions.prototype._buildKnownIdentity = function (identity, device, options = {}) {
        const block = document.createElement('div');
        block.className = 'scan-known-identity';
        identity = identity || device;
        if (!identity) return block;

        const heading = document.createElement('h4');
        heading.className = 'scan-section-title';
        heading.textContent = _('devices.details.knownIdentity', 'Known identity');
        block.appendChild(heading);

        const shown = (value, recorded) => Boolean(device) && Boolean(recorded)
            && String(value).toLowerCase() === String(recorded).toLowerCase();
        let anyKnown = false;
        const rows = [];
        const hostname = identity.hostname && identity.hostname !== 'unknown' ? identity.hostname : '';
        if (hostname) {
            anyKnown = true;
            if (!shown(hostname, device && device.hostname)) {
                const src = identity.hostname_source ? ` (${identity.hostname_source})` : '';
                rows.push([_('devices.details.hostname', 'Hostname'), hostname + src]);
            } else if (identity.hostname_source) {
                rows.push([_('devices.details.hostnameSource', 'Hostname from'), identity.hostname_source]);
            }
        } else if (identity.name) {
            anyKnown = true;
            if (!shown(identity.name, device && this._deviceName(device))) {
                rows.push([_('devices.details.name', 'Name'), identity.name]);
            }
        }
        if (identity.os) {
            anyKnown = true;
            const os = this._describeOs({
                os: identity.os,
                identity_source: identity.identity_source,
                identity_confidence: identity.confidence ?? identity.identity_confidence
            });
            if (options.alwaysOs || !shown(os, device && this._describeOs(device))) rows.push([_('devices.details.os', 'OS'), os]);
        }
        if (identity.device_type && identity.device_type !== 'unknown') {
            anyKnown = true;
            if (!shown(identity.device_type, device && device.device_type)) {
                rows.push([_('devices.details.deviceType', 'Device Type'), identity.device_type]);
            }
        }
        if (identity.vendor) {
            anyKnown = true;
            if (!shown(identity.vendor, device && device.vendor)) rows.push([_('devices.details.vendor', 'Vendor'), identity.vendor]);
        }
        if (identity.nic_vendor && identity.nic_vendor !== identity.vendor) {
            anyKnown = true;
            if (!shown(identity.nic_vendor, device && device.nic_vendor)) {
                rows.push([_('devices.details.nicVendor', 'NIC Vendor'), identity.nic_vendor]);
            }
        }
        const fp = identity.fingerprint || (device && device.fingerprint) || {};
        if (options.fingerprints !== false) {
            if (fp.dhcp_vendor_class) rows.push([_('devices.details.dhcpVendorClass', 'DHCP vendor class (opt 60)'), fp.dhcp_vendor_class, 'mono wide']);
            if (fp.dhcp_param_list) rows.push([_('devices.details.dhcpParamList', 'DHCP parameter list (opt 55)'), fp.dhcp_param_list, 'mono wide']);
            if (fp.dhcp_fp) rows.push([_('devices.details.dhcpHash', 'DHCP fingerprint'), fp.dhcp_fp, 'mono wide']);
        }

        if (rows.length) anyKnown = true;
        if (!anyKnown) {
            const note = document.createElement('p');
            note.className = 'device-details__muted';
            note.textContent = _('devices.details.nothingIdentified', 'Nothing identified this device yet - DHCP fingerprint and hostname arrive with its next lease.');
            block.appendChild(note);
            return block;
        }
        if (!rows.length) {
            block.replaceChildren();
        } else {
            block.appendChild(this._facts(rows));
        }
        if (options.fingerprints !== false && !fp.dhcp_vendor_class && !fp.dhcp_param_list && !fp.dhcp_fp) {
            const note = document.createElement('p');
            note.className = 'device-details__muted';
            note.textContent = _('devices.details.noDhcpFingerprint',
                'No DHCP fingerprint reported. The operating system and device brand may remain unidentified. The NIC vendor identifies the network adapter, not the device brand.');
            block.appendChild(note);
        }
        return block;
    };

    DevicesActions.prototype._deviceName = function (device) {
        if (window.GadnetDeviceLabel) return window.GadnetDeviceLabel.label(device);
        return device.name || device.hostname || device.mac_address || _('devices.unknown', 'Unknown');
    };

    DevicesActions.prototype.showDeviceHistory = function (mac) {
        if (!window.GadnetTimeline) return;
        const device = this.host.getDevice(mac);
        window.GadnetTimeline.openModal({
            kind: 'device',
            id: mac,
            title: device ? this._deviceName(device) : mac
        });
    };

    DevicesActions.prototype._detailsSection = function (title) {
        const section = document.createElement('section');
        section.className = 'device-details__section';
        const heading = document.createElement('h3');
        heading.className = 'device-details__heading';
        heading.textContent = title;
        section.appendChild(heading);
        return section;
    };

    DevicesActions.prototype._facts = function (rows) {
        const list = document.createElement('dl');
        list.className = 'device-facts';
        rows.forEach(([label, value, flags]) => {
            const item = document.createElement('div');
            item.className = 'device-facts__item';
            const f = String(flags || '').split(' ');
            if (f.includes('wide')) item.classList.add('device-facts__item--wide');
            const dt = document.createElement('dt');
            dt.textContent = label;
            const dd = document.createElement('dd');
            dd.textContent = value === undefined || value === null || value === '' ? '-' : String(value);
            if (f.includes('mono')) dd.classList.add('font-mono');
            item.appendChild(dt);
            item.appendChild(dd);
            list.appendChild(item);
        });
        return list;
    };

    DevicesActions.prototype._describeOs = function (record) {
        return window.GadnetDeviceLabel.describeOs(record) || '-';
    };

    DevicesActions.prototype._buildDeviceInfoSection = function (device) {
        const status = device.status || (device.is_online ? 'connected' : 'discovered');
        const unknown = _('devices.unknown', 'Unknown');

        const wrapper = document.createElement('div');
        wrapper.className = 'device-details';

        const zoneLabel = (typeof ConfigOptions !== 'undefined' && ConfigOptions.zoneLabelSync)
            ? ConfigOptions.zoneLabelSync(device.zone) : (device.zone || 'isolation');

        const network = this._detailsSection(_('devices.details.networkSection', 'Network'));
        network.appendChild(this._facts([
            [_('devices.col.ip', 'IP Address'), device.ip_address || '-', 'mono'],
            [_('devices.col.mac', 'MAC Address'), device.mac_address, 'mono'],
            [_('devices.col.zone', 'Zone'), zoneLabel],
            [_('devices.details.connection', 'Connection'), device.connection_type || unknown],
            [_('devices.col.status', 'Status'), this._getStatusLabel(status)],
            [_('devices.col.lastSeen', 'Last Seen'), device.last_seen ? new Date(device.last_seen).toLocaleString() : '-']
        ]));
        const application = device.zone_application || device.identity?.zone_application;
        if (application) {
            const stateLabels = {
                pending: _('deviceEditor.zonePending', 'Pending'),
                applying: _('deviceEditor.zoneApplying', 'Applying'),
                configured: _('deviceEditor.zoneConfigured', 'Configuration applied'),
                failed: _('deviceEditor.zoneFailed', 'Configuration failed')
            };
            network.appendChild(this._facts([
                [_('devices.details.zoneApplication', 'Zone application'), stateLabels[application.state] || unknown],
                [_('devices.details.desiredZone', 'Requested zone'), application.desired_zone || unknown],
                [_('deviceEditor.lastConfiguredZone', 'Last applied zone'), application.configured_zone || unknown],
                ...(application.attempts != null ? [[_('devices.details.zoneAttempts', 'Application attempts'), `${application.attempts}/${application.retry_limit}`]] : []),
                ...(application.next_retry_at ? [[_('devices.details.zoneNextRetry', 'Next retry'), new Date(application.next_retry_at * 1000).toLocaleString()]] : []),
                ...(application.retry_exhausted ? [[_('devices.details.zoneRetry', 'Automatic retry'), _('devices.details.zoneRetryStopped', 'Retry limit reached. Fix the error and reapply the zone.')]] : []),
                ...(application.error ? [[_('devices.details.zoneError', 'Application error'), application.error]] : [])
            ]));
        }

        const identityRows = [
            [_('devices.details.hostname', 'Hostname'), device.hostname || unknown],
            [_('devices.details.deviceType', 'Device Type'), device.device_type || unknown],
            [_('devices.details.os', 'OS'), this._describeOs(device) === '-' ? _('devices.details.notIdentified', 'Not identified') : this._describeOs(device)],
            [_('devices.details.vendor', 'Vendor'), device.vendor || device.manufacturer || _('devices.details.notIdentified', 'Not identified')],
            [_('devices.details.nicVendor', 'NIC Vendor'), device.nic_vendor || _('devices.details.notIdentified', 'Not identified')]
        ];
        if (device.model) identityRows.push([_('devices.details.model', 'Model'), device.model]);
        if (device.vendor_mismatch_status === 'suspicious') {
            identityRows.push([_('devices.details.vendorStatus', 'Vendor Status'), _('devices.details.vendorChanged', 'NIC vendor changed - review device')]);
        } else if (device.vendor_mismatch_status === 'normal') {
            identityRows.push([_('devices.details.vendorStatus', 'Vendor Status'), _('devices.details.vendorExternal', 'External NIC adapter (expected)')]);
        } else if (device.vendor_mismatch_status === 'info') {
            identityRows.push([_('devices.details.vendorStatus', 'Vendor Status'), _('devices.vendor.nicOnly', 'Only NIC vendor identified')]);
        }
        if (device.tags && device.tags.length > 0) {
            identityRows.push([_('devices.col.tags', 'Tags'), device.tags.join(', ')]);
        }
        const identity = this._detailsSection(_('devices.details.identitySection', 'Identity'));
        identity.appendChild(this._facts(identityRows));
        wrapper.appendChild(identity);
        wrapper.appendChild(network);

        const earlier = [];
        if (device.previous_macs && device.previous_macs.length > 0) {
            earlier.push([_('devices.details.previousMacs', 'Previous MACs'), device.previous_macs.join(', '), 'mono wide']);
        }
        if (device.previous_ips && device.previous_ips.length > 0) {
            earlier.push([_('devices.details.previousIps', 'Previous IPs'), device.previous_ips.join(', '), 'mono wide']);
        }
        if (device.previous_nic_vendors && device.previous_nic_vendors.length > 0) {
            earlier.push([_('devices.details.previousNicVendors', 'Previous NIC Vendors'), device.previous_nic_vendors.join(', '), 'wide']);
        }
        if (earlier.length) {
            const section = this._detailsSection(_('devices.details.earlierSection', 'Earlier identifiers'));
            section.appendChild(this._facts(earlier));
            wrapper.appendChild(section);
        }

        if (window.PolicySummary && (device.device_uuid || device.zone)) {
            const section = this._detailsSection(_('devices.details.dnsPolicySection', 'DNS policy'));
            const policyRow = document.createElement('div');
            policyRow.className = 'device-policy-summary';
            section.appendChild(policyRow);
            window.PolicySummary.mount(policyRow, {
                deviceUuid: device.device_uuid || undefined,
                zoneId: device.zone
                    ? ((typeof ConfigOptions !== 'undefined' && ConfigOptions.canonicalZone)
                        ? ConfigOptions.canonicalZone(device.zone) : device.zone)
                    : undefined,
                username: device.owner || device.owner_username || undefined
            });
            wrapper.appendChild(section);
        }
        return wrapper;
    };

    DevicesActions.prototype._buildScanResultsContent = function (payload, mac) {
        const container = document.createElement('div');
        container.className = 'scan-results-container';

        const isEnvelope = payload && Object.prototype.hasOwnProperty.call(payload, 'result');
        const result = isEnvelope ? payload.result : payload;
        const identity = isEnvelope ? payload.identity : null;
        container.appendChild(this._buildKnownIdentity(identity, this.host.getDevice(mac), {
            alwaysOs: true, fingerprints: false
        }));

        if (!result) {
            const noResults = document.createElement('div');
            noResults.className = 'scan-no-results';

            const iconSpan = document.createElement('span');
            iconSpan.className = 'scan-no-results-icon';
            if (window.GadnetIcons && window.GadnetIcons.buildPngIcon) {
                iconSpan.appendChild(window.GadnetIcons.buildPngIcon('info', ''));
            }
            noResults.appendChild(iconSpan);

            const msgSpan = document.createElement('span');
            msgSpan.textContent = _('devices.scan.noResults', 'No scan results available.');
            noResults.appendChild(msgSpan);

            const scanBtn = document.createElement('button');
            scanBtn.type = 'button';
            scanBtn.className = 'btn btn-primary scan-now-btn';
            scanBtn.textContent = _('devices.scan.now', 'Scan Now');
            scanBtn.addEventListener('click', () => {
                this._scanDeviceWithFeedback(mac, container.parentElement || container);
            });
            noResults.appendChild(scanBtn);

            container.appendChild(noResults);
            return container;
        }

        const timestamp = result.scan_timestamp
            ? new Date(result.scan_timestamp).toLocaleString()
            : _('devices.na', 'N/A');

        const duration = result.scan_duration
            ? `${result.scan_duration.toFixed(1)}s`
            : _('devices.na', 'N/A');
        const noPorts = !(result.open_ports && result.open_ports.length > 0);

        const lastScan = document.createElement('div');
        lastScan.className = 'scan-results-summary';
        const lastScanTitle = document.createElement('h4');
        lastScanTitle.className = 'scan-section-title';
        lastScanTitle.textContent = _('devices.scan.lastScan', 'Last scan');
        lastScan.appendChild(lastScanTitle);
        const osNmap = result.os_detection
            || (noPorts ? _('devices.scan.notDetectedNoPorts', 'not detected (no open ports)') : _('devices.scan.notDetected', 'not detected'));
        lastScan.appendChild(this._facts([
            [_('devices.scan.time', 'Scan Time'), timestamp],
            [_('devices.scan.duration', 'Duration'), duration],
            [_('devices.scan.scannedAddress', 'Scanned address'), result.ip || _('devices.na', 'N/A'), 'mono'],
            [_('devices.scan.hostnameNmap', 'Hostname (nmap rDNS)'), result.hostname_nmap || _('devices.scan.notResolved', 'not resolved')],
            [_('devices.scan.osNmap', 'OS (nmap)'), osNmap + (result.os_accuracy ? ` (${result.os_accuracy}%)` : '')],
            [_('devices.scan.deviceTypeNmap', 'Device Type (nmap)'), result.device_type_nmap || _('devices.scan.notDetected', 'not detected')]
        ]));
        container.appendChild(lastScan);

        let portsHtml = '';
        if (result.open_ports && result.open_ports.length > 0) {
            const portRows = result.open_ports.map(p => `
                <tr>
                    <td>${window.HTMLSecurity.escapeHtml(String(p.port))}</td>
                    <td>${window.HTMLSecurity.escapeHtml(p.protocol || 'tcp')}</td>
                    <td><span class="port-state port-state-${window.HTMLSecurity.escapeHtml(p.state || 'open')}">${window.HTMLSecurity.escapeHtml(p.state || 'open')}</span></td>
                    <td>${window.HTMLSecurity.escapeHtml(p.service || '-')}</td>
                    <td>${window.HTMLSecurity.escapeHtml(p.version || '-')}</td>
                </tr>
            `).join('');

            portsHtml = `
                <div class="scan-results-ports">
                    <h4 class="scan-section-title">${window.HTMLSecurity.escapeHtml(_('devices.scan.openPorts', 'Open Ports'))} (${result.open_ports.length})</h4>
                    <div class="table-responsive">
                        <table class="scan-ports-table">
                            <thead>
                                <tr>
                                    <th>${window.HTMLSecurity.escapeHtml(_('devices.scan.port', 'Port'))}</th>
                                    <th>${window.HTMLSecurity.escapeHtml(_('devices.scan.protocol', 'Protocol'))}</th>
                                    <th>${window.HTMLSecurity.escapeHtml(_('devices.scan.state', 'State'))}</th>
                                    <th>${window.HTMLSecurity.escapeHtml(_('devices.scan.service', 'Service'))}</th>
                                    <th>${window.HTMLSecurity.escapeHtml(_('devices.scan.version', 'Version'))}</th>
                                </tr>
                            </thead>
                            <tbody>${portRows}</tbody>
                        </table>
                    </div>
                </div>
            `;
        } else {
            portsHtml = `
                <div class="scan-results-ports">
                    <h4 class="scan-section-title">${window.HTMLSecurity.escapeHtml(_('devices.scan.openPorts', 'Open Ports'))}</h4>
                    <p class="scan-no-ports">${window.HTMLSecurity.escapeHtml(_('devices.scan.noOpenPorts', 'No open ports detected.'))}</p>
                </div>
            `;
        }

        let servicesHtml = '';
        if (result.services && result.services.length > 0) {
            const serviceTags = result.services.map(s =>
                `<span class="scan-service-tag">${window.HTMLSecurity.escapeHtml(s)}</span>`
            ).join('');

            servicesHtml = `
                <div class="scan-results-services">
                    <h4 class="scan-section-title">${window.HTMLSecurity.escapeHtml(_('devices.scan.services', 'Services'))}</h4>
                    <div class="scan-services-list">${serviceTags}</div>
                </div>
            `;
        }

        const rescanHtml = `
            <div class="scan-results-actions">
                <button type="button" class="btn btn-secondary scan-rescan-btn">${window.HTMLSecurity.escapeHtml(_('devices.scan.rescan', 'Re-scan Device'))}</button>
            </div>
        `;

        container.insertAdjacentHTML('beforeend', portsHtml + servicesHtml + rescanHtml);

        const rescanBtn = container.querySelector('.scan-rescan-btn');
        if (rescanBtn) {
            rescanBtn.addEventListener('click', () => {
                this._scanDeviceWithFeedback(mac, container.parentElement || container);
            });
        }

        return container;
    };

    DevicesActions.prototype._scanDeviceWithFeedback = async function (mac, scanPlaceholder) {
        const apiCall = this.host.apiCall;
        const API_BASE = this.host.API_BASE;
        const startTime = Date.now();
        let timerInterval = null;

        const progressEl = document.createElement('div');
        progressEl.className = 'scan-progress-container';
        progressEl.innerHTML = `
            <div class="scan-progress-status">
                <span class="scan-progress-spinner"></span>
                <span class="scan-progress-text">${window.HTMLSecurity.escapeHtml(_('devices.scan.starting', 'Starting scan...'))}</span>
            </div>
            <div class="scan-progress-details">
                <div class="scan-progress-row"><span class="scan-progress-label">${window.HTMLSecurity.escapeHtml(_('devices.scan.profile', 'Profile:'))}</span> <span class="scan-progress-profile">-</span></div>
                <div class="scan-progress-row"><span class="scan-progress-label">${window.HTMLSecurity.escapeHtml(_('devices.scan.timeLabel', 'Time:'))}</span> <span class="scan-progress-time">0s</span></div>
                <div class="scan-progress-row"><span class="scan-progress-label">${window.HTMLSecurity.escapeHtml(_('devices.scan.devicesFound', 'Devices found:'))}</span> <span class="scan-progress-found">0</span></div>
            </div>
        `;

        scanPlaceholder.replaceChildren(progressEl);

        const textEl = progressEl.querySelector('.scan-progress-text');
        const profileEl = progressEl.querySelector('.scan-progress-profile');
        const timeEl = progressEl.querySelector('.scan-progress-time');
        const foundEl = progressEl.querySelector('.scan-progress-found');

        timerInterval = setInterval(() => {
            const elapsed = Math.floor((Date.now() - startTime) / 1000);
            timeEl.textContent = `${elapsed}s`;
        }, 1000);

        try {
            const response = await apiCall(`${API_BASE}/devices/${encodeURIComponent(mac)}/scan`, {
                method: 'POST'
            });
            const data = await response.json();
            if (!response.ok || !data.success) {
                throw new Error(data.detail || _('devices.scan.failedGeneric', 'Device scan failed'));
            }

            const target = data.target || '';
            textEl.textContent = target ? _('devices.scan.scanningTarget', 'Scanning {target}...', { target }) : _('devices.discover.scanning', 'Scanning...');
            DebugLogger.log(`[Devices] Device scan started: ${data.scan_id}`);

            const onCompleteCallback = async (pollData) => {
                clearInterval(timerInterval);
                if (pollData.status === 'completed') {
                    const result = await this.loadDeviceScanResults(mac);
                    const body = scanPlaceholder.closest('.device-details-body');
                    if (body) this._renderDeviceDetails(body, mac, result);
                    else scanPlaceholder.replaceChildren(this._buildScanResultsContent(result, mac));
                } else if (pollData.status === 'failed') {
                    const failEl = document.createElement('div');
                    failEl.className = 'scan-failed-container';

                    const icon = document.createElement('span');
                    icon.className = 'scan-failed-icon';
                    if (window.GadnetIcons && window.GadnetIcons.buildPngIcon) {
                        icon.appendChild(window.GadnetIcons.buildPngIcon('alert-circle', ''));
                    }
                    failEl.appendChild(icon);

                    const msg = document.createElement('span');
                    msg.className = 'scan-failed-text';
                    msg.textContent = ' ' + _('devices.scan.failed', 'Scan failed: {error}', { error: pollData.error || _('toast.unknownError', 'Unknown error') });
                    failEl.appendChild(msg);

                    const retryBtn = document.createElement('button');
                    retryBtn.type = 'button';
                    retryBtn.className = 'btn btn-primary scan-now-btn';
                    retryBtn.textContent = _('devices.scan.tryAgain', 'Try Again');
                    retryBtn.addEventListener('click', () => {
                        this._scanDeviceWithFeedback(mac, scanPlaceholder);
                    });
                    failEl.appendChild(retryBtn);

                    scanPlaceholder.replaceChildren(failEl);
                }
            };

            onCompleteCallback.onProgress = (pollData) => {
                foundEl.textContent = pollData.devices_found || 0;
                if (pollData.profile) profileEl.textContent = pollData.profile;
                if (pollData.target) textEl.textContent = _('devices.scan.scanningTarget', 'Scanning {target}...', { target: pollData.target });
            };

            this.host.pollScanStatus(data.scan_id, onCompleteCallback);
        } catch (err) {
            clearInterval(timerInterval);
            DebugLogger.error('[Devices] Device scan failed:', err);

            const failEl = document.createElement('div');
            failEl.className = 'scan-failed-container';

            const icon = document.createElement('span');
            icon.className = 'scan-failed-icon';
            if (window.GadnetIcons && window.GadnetIcons.buildPngIcon) {
                icon.appendChild(window.GadnetIcons.buildPngIcon('alert-circle', ''));
            }
            failEl.appendChild(icon);

            const msg = document.createElement('span');
            msg.className = 'scan-failed-text';
            msg.textContent = ' ' + _('devices.scan.failed', 'Scan failed: {error}', { error: err.message });
            failEl.appendChild(msg);

            const retryBtn = document.createElement('button');
            retryBtn.type = 'button';
            retryBtn.className = 'btn btn-primary scan-now-btn';
            retryBtn.textContent = _('devices.scan.tryAgain', 'Try Again');
            retryBtn.addEventListener('click', () => {
                this._scanDeviceWithFeedback(mac, scanPlaceholder);
            });
            failEl.appendChild(retryBtn);

            scanPlaceholder.replaceChildren(failEl);
        }
    };

    DevicesActions.prototype._getStatusLabel = function (status) {
        const labels = {
            'connected': _('devices.status.registered', 'Registered'),
            'authorized': _('devices.status.registered', 'Registered'),
            'registered': _('devices.status.registered', 'Registered'),
            'discovered': _('devices.status.discovered', 'Discovered')
        };
        return labels[status] || _('devices.unknown', 'Unknown');
    };

    global.DevicesActions = DevicesActions;
})(typeof window !== 'undefined' ? window : this);
