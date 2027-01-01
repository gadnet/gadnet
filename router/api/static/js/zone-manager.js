'use strict';

class ZoneManager {
    constructor(signal) {
        this._pageSignal = signal;
        this.zones = [];
        this.editingZoneId = null;
        this.API_BASE = '/admin/api/zones';

        this._eventListeners = [];
        this._searchDebounceTimeout = null;

        this._syncManager = null;

        this.elements = {
            zonesList: document.getElementById('zones-list'),
            zonesEmpty: document.getElementById('zones-empty'),
            zoneModal: document.getElementById('zone-modal'),
            deleteModal: document.getElementById('delete-modal'),
            zoneForm: document.getElementById('zone-form'),
            statTotal: document.getElementById('stat-total'),
            statActive: document.getElementById('stat-active'),
            statDevices: document.getElementById('stat-devices'),
            statVlans: document.getElementById('stat-vlans'),
            filterSearch: document.getElementById('filter-search'),
            filterType: document.getElementById('filter-type'),
            filterStatus: document.getElementById('filter-status'),
            statTopology: document.getElementById('stat-topology'),
            statMode: document.getElementById('stat-mode'),
            topologyModal: document.getElementById('topology-modal'),
        };

        this._topology = null;

        this._init();
    }

    async _init() {

        this._initSyncManager();

        this._bindEvents();
        await this.loadZones();
        const editId = new URLSearchParams(window.location.search).get('edit');
        if (editId && this.zones.some(zone => zone.zone_id === editId)) this.openEditModal(editId);
    }

    _initSyncManager() {
        if (typeof DataSyncManager !== 'undefined') {
            this._syncManager = DataSyncManager.getInstance();

            this._onExternalZoneChange = ({ event }) => {
                if (this._skipExternalSync) return;

                GadnetLogger.log('[ZoneManager] External zone change detected, reloading...');
                this._invalidateZonesCache();
                this.loadZones();
            };

            this._syncManager.on('zones:*', this._onExternalZoneChange);

            this._onDeviceZoneChange = () => {
                this._invalidateZonesCache();
                this.loadZones(true);
            };
            this._syncManager.on('devices:zone-changed', this._onDeviceZoneChange);
        }
    }

    _bindEvents() {
        document.getElementById('btn-create-zone')?.addEventListener('click', () => this.openCreateModal());
        document.getElementById('btn-create-zone-empty')?.addEventListener('click', () => this.openCreateModal());

        document.getElementById('btn-refresh')?.addEventListener('click', () => this.loadZones(true));

        document.querySelectorAll('.modal-close').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const modal = e.target.closest('.modal');
                if (modal) this._closeModal(modal);
            });
        });

        document.getElementById('btn-cancel')?.addEventListener('click', () => {
            this._closeModal(this.elements.zoneModal);
        });

        this.elements.zoneForm?.addEventListener('submit', (e) => this._handleSubmit(e));

        document.getElementById('btn-delete-cancel')?.addEventListener('click', () => {
            this._closeModal(this.elements.deleteModal);
        });
        document.getElementById('btn-delete-confirm')?.addEventListener('click', () => this._confirmDelete());

        this.elements.filterSearch?.addEventListener('input', () => {
            clearTimeout(this._searchDebounceTimeout);
            this._searchDebounceTimeout = setTimeout(() => this._filterZones(), 300);
        });
        this.elements.filterType?.addEventListener('change', () => this._filterZones());
        this.elements.filterStatus?.addEventListener('change', () => this._filterZones());

        this.elements.statTopology?.addEventListener('click', () => this._showTopologyModal());
        this.elements.statTopology?.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                this._showTopologyModal();
            }
        });

        document.getElementById('btn-topology-redetect')?.addEventListener('click', () => this._redetectTopology());
        document.getElementById('btn-topology-apply')?.addEventListener('click', () => this._applyTopologyMode());

        document.getElementById('zone-name')?.addEventListener('input', (e) => {
            if (!this.editingZoneId) {
                const slug = this._slugify(e.target.value);
                document.getElementById('zone-id').value = slug;
            }
        });

        document.getElementById('dhcp-enabled')?.addEventListener('change', (e) => {
            const dhcpConfig = document.getElementById('dhcp-config');
            if (dhcpConfig) {
                dhcpConfig.classList.toggle('disabled', !e.target.checked);
            }
        });

        document.getElementById('qos-priority')?.addEventListener('input', (e) => {
            document.getElementById('qos-value').textContent = e.target.value;
        });
        document.getElementById('qos-suggest')?.addEventListener('click', () => this._suggestQosLimits());
        document.getElementById('bandwidth-limit')?.addEventListener('input', (event) => {
            const upload = document.getElementById('upload-bandwidth-limit');
            if (upload) {
                upload.disabled = !event.target.value;
                if (upload.disabled) upload.value = '';
            }
        });

        document.querySelectorAll('.modal').forEach(modal => {
            modal.addEventListener('click', (e) => {
                if (e.target === modal) this._closeModal(modal);
            });
        });

        const escapeHandler = (e) => {
            if (e.key === 'Escape') {
                document.querySelectorAll('.modal[open]').forEach(modal => {
                    this._closeModal(modal);
                });
            }
        };
        document.addEventListener('keydown', escapeHandler);
        this._eventListeners.push({ element: document, event: 'keydown', handler: escapeHandler });

        const unloadHandler = () => this.destroy();
        window.addEventListener('beforeunload', unloadHandler);
        this._eventListeners.push({ element: window, event: 'beforeunload', handler: unloadHandler });
    }

    _hydrateFromCache() {
        if (!window.InstantCache || this.zones.length > 0) return false;
        if (window.MockDataService && window.MockDataService.useMockData) return false;
        try {
            const entry = window.InstantCache.readEntry('zones:list');
            const cached = entry && entry.payload;
            if (!cached || !Array.isArray(cached.zones) || !cached.zones.length) return false;
            this.networkMode = cached.network_mode || 'vlan';
            this.zones = cached.zones;
            this._updateStats();
            this._renderZones();
            this._updateInterZoneCheckboxes();
            if (window.PageFreshness) window.PageFreshness.markFrom(entry);
            return true;
        } catch (e) {
            GadnetLogger.warn('[ZoneManager] instant-cache hydrate failed:', e);
            return false;
        }
    }

    _invalidateZonesCache() {
        if (window.InstantCache && window.InstantCache.invalidate) {
            window.InstantCache.invalidate('zones:list');
        }
    }

    async loadZones(force = false) {
        const hydrated = !force && this._hydrateFromCache();
        if (!hydrated) {
            this._showLoading();
        }
        if (hydrated && window.InstantCache) {
            const floorSec = window.InstantCache.swrFloorSeconds();
            const fresh = window.InstantCache.read('zones:list', { maxAgeSeconds: floorSec });
            if (fresh) {
                if (window.PageFreshness) window.PageFreshness.mark();
                this._loadTopology();
                this._loadIPv6Status();
                return;
            }
        }
        try {
            let data;

            if (window.MockDataService && window.MockDataService.useMockData) {
                data = await window.MockDataService.fetch('zones', this.API_BASE);
                GadnetLogger.log('[ZoneManager] Loaded zones from MockDataService');
            } else {
                const response = await this._apiCall(this.API_BASE, { method: 'GET' });

                if (!response.ok) {
                    const errorData = await response.json().catch(() => ({}));
                    throw new Error(errorData.detail || this._t('zones.toast.loadFailedShort', 'Failed to load zones'));
                }

                data = await response.json();
            }

            if (!data || typeof data !== 'object') {
                throw new Error(this._t('zones.toast.invalidResponse', 'Invalid response format from server'));
            }

            const rawZones = Array.isArray(data.zones) ? data.zones :
                             Array.isArray(data) ? data : [];

            if (!Array.isArray(data.zones) && !Array.isArray(data)) {
                throw new Error(this._t('zones.toast.invalidResponse', 'Invalid response format from server'));
            }
            document.getElementById('zones-error')?.classList.add('hidden');
            this.networkMode = data.network_mode || 'vlan';

            this.zones = rawZones.map(z => ({
                ...z,
                zone_id: z.zone_id || z.id,
                zone_name: z.zone_name || z.name,
            }));

            this._updateStats();
            this._renderZones();
            this._updateInterZoneCheckboxes();
            if (window.PageFreshness) window.PageFreshness.mark();

            if (window.InstantCache && !(window.MockDataService && window.MockDataService.useMockData)) {
                window.InstantCache.store('zones:list', {
                    zones: this.zones,
                    network_mode: this.networkMode,
                });
            }

            this._loadTopology();
            this._loadIPv6Status();

        } catch (error) {
            GadnetLogger.error('[ZoneManager] Error loading zones:', error);
            document.getElementById('zones-error')?.classList.remove('hidden');
            const detail = document.getElementById('zones-error-detail');
            if (detail) detail.textContent = window.extractError(error).message;
            if (!this.zones.length) this.elements.zonesList.replaceChildren();
            if (window.Toast) {
                window.Toast.error(this._t('zones.toast.loadFailed', 'Failed to load zones: {error}', { error: window.extractError(error).message }));
            }
        } finally {
            this._hideLoading();
        }
    }

    async createZone(zoneData) {
        this._showLoading();
        try {
            let result;

            if (window.MockDataService && window.MockDataService.useMockData) {
                result = await window.MockDataService.createZone(zoneData);
            } else {
                const response = await this._apiCall(this.API_BASE, {
                    method: 'POST',
                    body: JSON.stringify(zoneData)
                });

                if (!response.ok) {
                    const error = await response.json();
                    throw new Error(window.extractError(error).message || this._t('zones.toast.createFailedShort', 'Failed to create zone'));
                }

                result = await response.json();

                if (this._syncManager) {
                    this._skipExternalSync = true;
                    this._syncManager.notifyZoneCreated(result.zone || result);
                    this._skipExternalSync = false;
                }
            }

            if (window.Toast) {
                window.Toast.success(this._t('zones.toast.created', `Zone "${zoneData.zone_name}" created successfully`, { name: zoneData.zone_name }));
            }
            this._invalidateZonesCache();

            await this.loadZones(true);
            return result;

        } catch (error) {
            GadnetLogger.error('[ZoneManager] Error creating zone:', error);
            if (window.Toast) {
                window.Toast.error(this._t('zones.toast.createFailed', 'Failed to create zone: {error}', { error: window.extractError(error).message }));
            }
            throw error;
        } finally {
            this._hideLoading();
        }
    }

    async updateZone(zoneId, zoneData) {
        this._showLoading();
        try {
            let result;

            if (window.MockDataService && window.MockDataService.useMockData) {
                result = await window.MockDataService.updateZone(zoneId, zoneData);
            } else {
                const response = await this._apiCall(`${this.API_BASE}/${encodeURIComponent(zoneId)}`, {
                    method: 'PUT',
                    body: JSON.stringify(zoneData)
                });

                if (!response.ok) {
                    const error = await response.json();
                    throw new Error(window.extractError(error).message || this._t('zones.toast.updateFailedShort', 'Failed to update zone'));
                }

                result = await response.json();

                if (this._syncManager) {
                    this._skipExternalSync = true;
                    this._syncManager.notifyZoneUpdated(zoneId, result.zone || result, zoneData);
                    this._skipExternalSync = false;
                }
            }

            if (window.Toast) {
                window.Toast.success(this._t('zones.toast.updated', `Zone "${zoneId}" updated successfully`, { name: zoneId }));
            }
            this._invalidateZonesCache();

            await this.loadZones(true);
            return result;

        } catch (error) {
            GadnetLogger.error('[ZoneManager] Error updating zone:', error);
            if (window.Toast) {
                window.Toast.error(this._t('zones.toast.updateFailed', 'Failed to update zone: {error}', { error: window.extractError(error).message }));
            }
            throw error;
        } finally {
            this._hideLoading();
        }
    }

    async deleteZone(zoneId, targetZoneId = null) {
        this._showLoading();
        try {
            if (window.MockDataService && window.MockDataService.useMockData) {
                await window.MockDataService.deleteZone(zoneId, targetZoneId);
            } else {
                let url = `${this.API_BASE}/${encodeURIComponent(zoneId)}`;
                if (targetZoneId) {
                    url += `?target_zone=${encodeURIComponent(targetZoneId)}`;
                }

                const response = await this._apiCall(url, {
                    method: 'DELETE'
                });

                if (!response.ok) {
                    const error = await response.json();
                    throw new Error(window.extractError(error).message || this._t('zones.toast.deleteFailedShort', 'Failed to delete zone'));
                }

                if (this._syncManager) {
                    this._skipExternalSync = true;
                    this._syncManager.notifyZoneDeleted(zoneId);
                    this._skipExternalSync = false;
                }
            }

            if (window.Toast) {
                window.Toast.success(this._t('zones.toast.deleted', `Zone "${zoneId}" deleted successfully`, { name: zoneId }));
            }
            this._invalidateZonesCache();

            await this.loadZones(true);

        } catch (error) {
            GadnetLogger.error('[ZoneManager] Error deleting zone:', error);
            if (window.Toast) {
                window.Toast.error(this._t('zones.toast.deleteFailed', 'Failed to delete zone: {error}', { error: window.extractError(error).message }));
            }
            throw error;
        } finally {
            this._hideLoading();
        }
    }

    _configureFormMode() {
        const flat = this.networkMode === 'flat';
        const editing = Boolean(this.editingZoneId);
        const vlan = document.getElementById('vlan-id');
        vlan.disabled = flat;
        vlan.required = !flat;
        vlan.closest('.form-group').classList.toggle('hidden', flat);
        document.getElementById('flat-range-config').classList.toggle('hidden', !flat);
        ['flat-range-start', 'flat-range-end'].forEach(id => {
            document.getElementById(id).required = flat;
            document.getElementById(id).disabled = !flat;
        });
        document.getElementById('dhcp-range-config').classList.toggle('hidden', flat);
        ['dhcp-range-start', 'dhcp-range-end'].forEach(id => { document.getElementById(id).disabled = flat; });
        const subnet = document.getElementById('subnet');
        subnet.readOnly = flat && (editing || this.zones.length > 0);
        if (flat && !editing && this.zones.length) subnet.value = this.zones[0].subnet;
        document.getElementById('subnet-v6').required = flat && !editing;
        document.getElementById('dhcp-max-leases').disabled = flat;
        document.getElementById('dhcp-enabled').disabled = flat && this.editingZoneId === 'isolation';
    }

    async _loadIPv6Status() {
        const node = document.getElementById('zones-ipv6-warning');
        if (!node || (window.MockDataService && window.MockDataService.useMockData)) return;
        try {
            const response = await this._apiCall('/admin/api/zones/ipv6-status');
            if (!response.ok) throw new Error('IPv6 status unavailable');
            const data = await response.json();
            if (data.verified === false) throw new Error('IPv6 status unavailable');
            const zones = data.unprotected_zones || [];
            node.textContent = zones.length ? this._t('zones.ipv6.unprotected', 'IPv6 isolation is missing for: {zones}', { zones: zones.map(z => z.zone_name || z.zone_id).join(', ') }) : '';
            node.classList.toggle('hidden', zones.length === 0);
        } catch (error) {
            node.textContent = this._t('zones.ipv6.unknown', 'IPv6 protection status could not be verified. Refresh to retry.');
            node.classList.remove('hidden');
        }
    }

    openCreateModal() {
        this.editingZoneId = null;
        this.elements.zoneForm.reset();

        document.getElementById('modal-title').textContent = this._t('zones.modal.create', 'Create Zone');
        document.getElementById('btn-submit').textContent = this._t('zones.modal.create', 'Create Zone');

        document.getElementById('zone-id').disabled = false;
        document.getElementById('vlan-id').readOnly = false;
        document.getElementById('zone-type').disabled = false;
        this._configureFormMode();

        document.getElementById('dhcp-config').classList.remove('disabled');

        document.getElementById('qos-value').textContent = '3';
        const upload = document.getElementById('upload-bandwidth-limit');
        if (upload) upload.disabled = true;
        const suggestion = document.getElementById('qos-suggestion');
        if (suggestion) suggestion.textContent = '';

        this._updateInterZoneCheckboxes();
        this._openModal(this.elements.zoneModal);
    }

    openEditModal(zoneId) {
        const zone = this.zones.find(z => z.zone_id === zoneId);
        if (!zone) return;

        this.editingZoneId = zoneId;
        this.elements.zoneForm.reset();

        document.getElementById('modal-title').textContent = this._t('zones.modal.edit', 'Edit Zone');
        document.getElementById('btn-submit').textContent = this._t('dnsFilter.modal.saveChanges', 'Save Changes');

        document.getElementById('zone-name').value = zone.zone_name || '';
        document.getElementById('zone-id').value = zone.zone_id || '';
        document.getElementById('zone-id').disabled = true;
        document.getElementById('zone-type').value = zone.zone_type || 'guest';
        document.getElementById('zone-type').disabled = true;
        document.getElementById('vlan-id').value = zone.vlan_id || '';
        document.getElementById('vlan-id').readOnly = true;
        document.getElementById('subnet').value = zone.subnet || '';
        document.getElementById('dns-servers').value = (zone.dns_servers || []).join(', ');

        const dhcpEnabled = document.getElementById('dhcp-enabled');
        dhcpEnabled.checked = zone.dhcp_enabled !== false;
        document.getElementById('dhcp-config').classList.toggle('disabled', !dhcpEnabled.checked);
        document.getElementById('flat-range-start').value = zone.flat_mode_ip_start || '';
        document.getElementById('flat-range-end').value = zone.flat_mode_ip_end || '';
        document.getElementById('dhcp-range-start').value = zone.dhcp_range_start || '';
        document.getElementById('dhcp-range-end').value = zone.dhcp_range_end || '';
        document.getElementById('subnet-v6').value = zone.subnet_v6 || '';
        document.getElementById('gateway-v6').value = zone.gateway_v6 || '';
        document.getElementById('ipv6-enabled').checked = zone.ipv6_enabled === true;
        document.getElementById('dhcp-max-leases').value = zone.dhcp_max_leases ?? '';
        this._configureFormMode();
        document.getElementById('dhcp-lease-time').value = zone.dhcp_lease_time || '12h';
        document.getElementById('dhcp-domain').value = zone.dhcp_domain_name || 'gadnet.lan';

        document.getElementById('internet-access').checked = zone.internet_access !== false;

        const qosPriority = zone.qos_priority || 0;
        document.getElementById('qos-priority').value = qosPriority;
        document.getElementById('qos-value').textContent = qosPriority;
        document.getElementById('bandwidth-limit').value = zone.bandwidth_limit_mbps || '';
        const uploadLimit = document.getElementById('upload-bandwidth-limit');
        if (uploadLimit) {
            uploadLimit.value = zone.upload_bandwidth_limit_mbps || '';
            uploadLimit.disabled = !zone.bandwidth_limit_mbps;
        }
        const suggestion = document.getElementById('qos-suggestion');
        if (suggestion) suggestion.textContent = '';

        let interZoneAccess = zone.inter_zone_access || {};
        if (Array.isArray(interZoneAccess)) {
            interZoneAccess = interZoneAccess.reduce((acc, zoneId) => {
                acc[zoneId] = true;
                return acc;
            }, {});
        }
        this._updateInterZoneCheckboxes(interZoneAccess);

        this._openModal(this.elements.zoneModal);
    }

    openDeleteModal(zoneId) {
        const zone = this.zones.find(z => z.zone_id === zoneId);
        if (!zone) return;

        document.getElementById('delete-zone-id').value = zoneId;
        document.getElementById('delete-zone-name').textContent = zone.zone_name || zoneId;

        const deviceCount = zone.device_count || 0;
        const migrationSection = document.getElementById('delete-migration');
        const migrationTarget = document.getElementById('migration-target');

        if (deviceCount > 0) {
            document.getElementById('delete-device-count').textContent = deviceCount;
            migrationSection.classList.remove('hidden');

            while (migrationTarget.firstChild) migrationTarget.removeChild(migrationTarget.firstChild);
            const defaultOption = document.createElement('option');
            defaultOption.value = '';
            defaultOption.textContent = this._t('zones.modal.selectZone', 'Select zone...');
            migrationTarget.appendChild(defaultOption);
            this.zones
                .filter(z => z.zone_id !== zoneId)
                .forEach(z => {
                    const option = document.createElement('option');
                    option.value = z.zone_id;
                    option.textContent = `${z.zone_name} (${z.zone_id})`;
                    migrationTarget.appendChild(option);
                });
        } else {
            migrationSection.classList.add('hidden');
        }

        this._openModal(this.elements.deleteModal);
    }

    async _handleSubmit(e) {
        e.preventDefault();

        const form = e.target;
        if (!form.checkValidity()) {
            form.reportValidity();
            return;
        }

        const zoneData = this._getFormData();

        if (!this.editingZoneId) {
            const existingVlan = this.zones.find(z => z.vlan_id === zoneData.vlan_id);
            if (zoneData.vlan_id && existingVlan) {
                if (window.Toast) {
                    window.Toast.error(this._t('zones.toast.vlanInUse', `VLAN ID ${zoneData.vlan_id} is already used by zone "${existingVlan.zone_name}"`, { vlan: zoneData.vlan_id, zone: existingVlan.zone_name }));
                }
                return;
            }
        }

        try {
            if (this.editingZoneId) {
                const { zone_id: _id, zone_type: _type, vlan_id: _vlan, ...candidates } = zoneData;
                const current = this.zones.find(z => z.zone_id === this.editingZoneId);
                const stable = value => value && typeof value === 'object' && !Array.isArray(value)
                    ? JSON.stringify(Object.keys(value).sort().map(key => [key, value[key]])) : JSON.stringify(value ?? null);
                const changes = Object.fromEntries(Object.entries(candidates).filter(([key, value]) => stable(value) !== stable(current[key])));
                if (!Object.keys(changes).length) { this._closeModal(this.elements.zoneModal); return; }
                await this.updateZone(this.editingZoneId, changes);
            } else {
                await this.createZone(zoneData);
            }
            this._closeModal(this.elements.zoneModal);
        } catch (error) {
        }
    }

    async _confirmDelete() {
        const zoneId = document.getElementById('delete-zone-id').value;
        const migrationTarget = document.getElementById('migration-target').value;

        const zone = this.zones.find(z => z.zone_id === zoneId);
        if (zone && zone.device_count > 0 && !migrationTarget) {
            if (window.Toast) {
                window.Toast.warning(this._t('zones.toast.selectMigrationTarget', 'Please select a target zone for device migration'));
            }
            return;
        }

        try {
            await this.deleteZone(zoneId, migrationTarget || null);
            this._closeModal(this.elements.deleteModal);
        } catch (error) {
        }
    }

    _suggestQosLimits() {
        const output = document.getElementById('qos-suggestion');
        try {
            const limits = window.ZoneQoSAssistant.recommend(
                document.getElementById('qos-measured-download').value,
                document.getElementById('qos-measured-upload').value,
                document.getElementById('qos-headroom').value
            );
            document.getElementById('bandwidth-limit').value = String(limits.download);
            document.getElementById('upload-bandwidth-limit').value = String(limits.upload);
            document.getElementById('upload-bandwidth-limit').disabled = false;
            output.textContent = this._t('zones.qos.suggestion', 'Filled download {download} Mbps and upload {upload} Mbps. Save the zone to apply; compare latency during transfers afterwards.', limits);
        } catch (error) {
            output.textContent = this._t('zones.qos.invalidMeasurements', 'Enter download and upload speeds from 2 to 10000 Mbps and available capacity from 5 to 30 percent.');
        }
    }

    _getFormData() {
        const dnsServersInput = document.getElementById('dns-servers').value;
        const dnsServers = dnsServersInput
            ? dnsServersInput.split(',').map(s => s.trim()).filter(s => s)
            : [];

        const bandwidthLimit = document.getElementById('bandwidth-limit').value;

        const interZoneAccess = {};
        document.querySelectorAll('#inter-zone-access input[type="checkbox"]').forEach(cb => {
            interZoneAccess[cb.value] = cb.checked;
        });

        return {
            zone_id: document.getElementById('zone-id').value.toLowerCase(),
            zone_name: document.getElementById('zone-name').value,
            zone_type: document.getElementById('zone-type').value,
            ...(this.networkMode === 'flat' ? {} : { vlan_id: parseInt(document.getElementById('vlan-id').value, 10) }),
            subnet: document.getElementById('subnet').value,
            dhcp_enabled: document.getElementById('dhcp-enabled').checked,
            ...(this.networkMode === 'flat' ? {
                flat_mode_ip_start: document.getElementById('flat-range-start').value.trim() || null,
                flat_mode_ip_end: document.getElementById('flat-range-end').value.trim() || null,
            } : {
                dhcp_range_start: document.getElementById('dhcp-range-start').value || null,
                dhcp_range_end: document.getElementById('dhcp-range-end').value || null,
            }),
            dhcp_lease_time: document.getElementById('dhcp-lease-time').value.trim(),
            ...(this.networkMode === 'flat' ? {} : { dhcp_max_leases: document.getElementById('dhcp-max-leases').value ? Number(document.getElementById('dhcp-max-leases').value) : null }),
            subnet_v6: document.getElementById('subnet-v6').value.trim() || null,
            gateway_v6: document.getElementById('gateway-v6').value.trim() || null,
            ipv6_enabled: document.getElementById('ipv6-enabled').checked,
            dhcp_domain_name: document.getElementById('dhcp-domain').value || 'gadnet.lan',
            dns_servers: dnsServers,
            internet_access: document.getElementById('internet-access').checked,
            inter_zone_access: interZoneAccess,
            qos_priority: parseInt(document.getElementById('qos-priority').value, 10),
            bandwidth_limit_mbps: bandwidthLimit ? Number(bandwidthLimit) : null,
            upload_bandwidth_limit_mbps: bandwidthLimit && document.getElementById('upload-bandwidth-limit')?.value
                ? Number(document.getElementById('upload-bandwidth-limit').value) : null
        };
    }

    _updateStats() {
        const total = this.zones.length;
        const active = this.zones.filter(z => z.status === 'active').length;
        const devices = this.zones.reduce((sum, z) => sum + (z.device_count || 0), 0);

        this.elements.statTotal.textContent = total;
        this.elements.statActive.textContent = active;
        this.elements.statDevices.textContent = devices;

        const vlanCard = this.elements.statVlans ? this.elements.statVlans.closest('.stat-card') : null;
        if (this.networkMode === 'flat') {
            if (vlanCard) vlanCard.hidden = true;
        } else {
            if (vlanCard) vlanCard.hidden = false;
            const vlans = new Set(this.zones.map(z => z.vlan_id)).size;
            this.elements.statVlans.textContent = vlans;
        }
    }

    _renderZones() {
        const filteredZones = this._getFilteredZones();

        if (filteredZones.length === 0) {
            while (this.elements.zonesList.firstChild) this.elements.zonesList.removeChild(this.elements.zonesList.firstChild);
            this.elements.zonesEmpty.classList.remove('hidden');
            const filtered = this.zones.length > 0;
            this.elements.zonesEmpty.querySelector('h3').textContent = filtered ? this._t('zones.empty.filtered', 'No zones match the filters') : this._t('zones.empty.none', 'No zones configured');
            this.elements.zonesEmpty.querySelector('p').textContent = filtered ? this._t('zones.empty.clear', 'Change or clear the search and filters.') : this._t('zones.empty.create', 'Create your first network zone to get started.');
            document.getElementById('btn-create-zone-empty').classList.toggle('hidden', filtered);
            return;
        }

        this.elements.zonesEmpty.classList.add('hidden');

        const fragment = document.createDocumentFragment();

        filteredZones.forEach(zone => {
            const card = this._createZoneCard(zone);
            fragment.appendChild(card);
        });

        this.elements.zonesList.replaceChildren(fragment);
    }

    _createZoneCard(zone) {
        const card = document.createElement('div');
        card.className = 'zone-card';
        card.setAttribute('role', 'listitem');
        card.dataset.zoneId = zone.zone_id;

        const header = document.createElement('div');
        header.className = 'zone-card-header';

        const titleDiv = document.createElement('div');
        titleDiv.className = 'zone-card-title';

        const typeBadge = document.createElement('span');
        typeBadge.className = `zone-type-badge zone-type-${zone.zone_type}`;
        typeBadge.textContent = this._t('zones.type.' + zone.zone_type, zone.zone_type);
        titleDiv.appendChild(typeBadge);

        const title = document.createElement('h3');
        title.textContent = zone.zone_name || zone.zone_id;
        titleDiv.appendChild(title);

        header.appendChild(titleDiv);

        const statusBadge = document.createElement('span');
        statusBadge.className = `zone-status-badge zone-status-${zone.status || 'inactive'}`;
        statusBadge.textContent = this._t('zones.status.' + (zone.status || 'inactive'), zone.status || 'inactive');
        statusBadge.title = this._t('zones.status.saved', 'Saved zone status; this does not verify every runtime service.');
        header.appendChild(statusBadge);

        card.appendChild(header);

        const infoGrid = document.createElement('div');
        infoGrid.className = 'zone-card-info';

        const isFlat = this.networkMode === 'flat';
        let ipRangeValue;
        if (isFlat && zone.flat_mode_ip_start && zone.flat_mode_ip_end) {
            ipRangeValue = `${zone.flat_mode_ip_start} - ${zone.flat_mode_ip_end}`;
        } else if (zone.dhcp_range_start && zone.dhcp_range_end) {
            ipRangeValue = `${zone.dhcp_range_start} - ${zone.dhcp_range_end}`;
        } else {
            ipRangeValue = zone.subnet || 'N/A';
        }

        const infoItems = [
            { label: isFlat ? this._t('zones.card.mode', 'Mode') : 'VLAN ID', value: isFlat ? this._t('zones.mode.flat', 'Flat') : zone.vlan_id },
            { label: this._t('zones.card.ipRange', 'IP Range'), value: ipRangeValue },
            { label: this._t('zones.card.assignments', 'Assigned devices'), value: zone.device_count || 0 },
            { label: 'QoS', value: this._t('zones.card.storedPriority', `Stored priority ${zone.qos_priority || 0}`, { n: zone.qos_priority || 0 }) }
        ];

        infoItems.forEach(item => {
            const infoItem = document.createElement('div');
            infoItem.className = 'zone-info-item';

            const label = document.createElement('span');
            label.className = 'zone-info-label';
            label.textContent = item.label;
            infoItem.appendChild(label);

            const value = document.createElement('span');
            value.className = 'zone-info-value';
            value.textContent = item.value;
            infoItem.appendChild(value);

            infoGrid.appendChild(infoItem);
        });

        card.appendChild(infoGrid);

        if (window.PolicySummary) {
            const policyRow = document.createElement('div');
            policyRow.className = 'zone-policy-summary';
            const heading = document.createElement('span');
            heading.className = 'zone-info-label';
            heading.textContent = this._t('zones.card.dnsPolicy', 'DNS policy');
            policyRow.appendChild(heading);
            window.PolicySummary.mount(policyRow, { zoneId: zone.zone_id });
            card.appendChild(policyRow);
        }

        const features = document.createElement('div');
        features.className = 'zone-card-features';

        features.appendChild(this._internetFeature(zone));
        const dhcp = document.createElement('span');
        const dhcpOn = zone.dhcp_enabled !== false;
        dhcp.className = `zone-feature ${dhcpOn ? 'enabled' : 'disabled'}`;
        dhcp.textContent = `DHCP: ${dhcpOn ? this._t('zones.card.on', 'On') : this._t('zones.card.off', 'Off')}`;
        features.appendChild(dhcp);

        if (zone.bandwidth_limit_mbps) {
            const bwFeature = document.createElement('span');
            bwFeature.className = 'zone-feature';
            bwFeature.textContent = this._t('zones.qos.summary', 'Download {download} Mbps · upload {upload} Mbps', { download: zone.bandwidth_limit_mbps, upload: zone.upload_bandwidth_limit_mbps || zone.bandwidth_limit_mbps });
            features.appendChild(bwFeature);
        }

        card.appendChild(features);

        const details = document.createElement('details');
        details.className = 'admin-disclosure zone-config-details';
        const summary = document.createElement('summary');
        summary.textContent = this._t('zones.card.configuration', 'Full configuration');
        details.appendChild(summary);
        const config = document.createElement('dl');
        const automatic = this._t('zones.card.automatic', 'Automatic');
        const on = this._t('zones.card.on', 'On');
        const off = this._t('zones.card.off', 'Off');
        const fields = [
            [this._t('zones.field.id', 'Zone ID'), zone.zone_id],
            [this._t('zones.field.subnet', 'IPv4 subnet'), zone.subnet],
            [this._t('zones.field.gateway', 'IPv4 gateway'), zone.default_gateway || automatic],
            [this._t('zones.field.interface', 'Interface'), zone.interface_name || automatic],
            [this._t('zones.field.bridge', 'Bridge'), zone.bridge_name || automatic],
            [this._t('zones.field.dns', 'DHCP DNS servers'), (zone.dns_servers || []).join(', ') || automatic],
            [this._t('zones.field.lease', 'DHCP lease time'), zone.dhcp_lease_time || automatic],
            [this._t('zones.field.domain', 'DHCP domain'), zone.dhcp_domain_name || automatic],
            [this._t('zones.field.maxLeases', 'Maximum DHCP leases'), isFlat ? this._t('zones.field.shared', 'Shared (flat network)') : (zone.dhcp_max_leases ?? automatic)],
            [this._t('zones.field.ipv6Rules', 'IPv6 zone rules'), zone.ipv6_enabled === true ? on : off],
            [this._t('zones.field.subnetV6', 'IPv6 subnet'), zone.subnet_v6 || this._t('zones.field.unset', 'Not configured')],
            [this._t('zones.field.gatewayV6', 'IPv6 gateway'), zone.gateway_v6 || automatic],
            [this._t('zones.field.bandwidth', 'Configured bandwidth limit'), zone.bandwidth_limit_mbps ? `${zone.bandwidth_limit_mbps} Mbps` : this._t('zones.field.unlimited', 'Unlimited')],
            [this._t('zones.qos.uploadLimit', 'Upload limit'), zone.bandwidth_limit_mbps ? `${zone.upload_bandwidth_limit_mbps || zone.bandwidth_limit_mbps} Mbps` : this._t('zones.field.unlimited', 'Unlimited')],
            [this._t('zones.field.created', 'Created'), zone.created_at ? new Date(zone.created_at).toLocaleString() : '—'],
            [this._t('zones.field.modified', 'Last modified'), zone.last_modified ? new Date(zone.last_modified).toLocaleString() : '—'],
            [this._t('zones.field.ports', 'Assigned ports'), (zone.assigned_ports || []).join(', ') || this._t('zones.field.none', 'None')],
        ];
        fields.forEach(([name, value]) => {
            const term = document.createElement('dt'); term.textContent = name;
            const definition = document.createElement('dd'); definition.textContent = String(value);
            config.append(term, definition);
        });
        details.appendChild(config);
        card.appendChild(details);

        const access = zone.inter_zone_access || {};
        const interZoneAccess = Array.isArray(access) ? access : Object.keys(access).filter(id => access[id] === true);
        if (interZoneAccess.length > 0) {
            const accessSection = document.createElement('div');
            accessSection.className = 'zone-card-access';

            const accessLabel = document.createElement('span');
            accessLabel.className = 'zone-access-label';
            accessLabel.textContent = this._t('zones.card.accessTo', 'Access to:');
            accessSection.appendChild(accessLabel);

            const accessTags = document.createElement('div');
            accessTags.className = 'zone-access-tags';

            interZoneAccess.forEach(targetZoneId => {
                const targetZone = this.zones.find(z => z.zone_id === targetZoneId);
                const zoneName = targetZone ? targetZone.zone_name : targetZoneId;

                const tag = document.createElement('span');
                tag.className = `zone-access-tag zone-type-${targetZone ? targetZone.zone_type : 'custom'}`;
                tag.textContent = zoneName;
                accessTags.appendChild(tag);
            });

            accessSection.appendChild(accessTags);
            card.appendChild(accessSection);
        }

        if (!interZoneAccess.length) {
            const denied = document.createElement('p');
            denied.className = 'zone-access-label';
            denied.textContent = this._t('zones.card.noAccess', 'No outgoing access to other zones.');
            card.appendChild(denied);
        }

        const actions = document.createElement('div');
        actions.className = 'zone-card-actions';

        if (window.GadnetTimeline) {
            const historyBtn = document.createElement('button');
            historyBtn.type = 'button';
            historyBtn.className = 'btn btn-secondary';
            historyBtn.textContent = this._t('zones.action.history', 'History');
            historyBtn.addEventListener('click', () => window.GadnetTimeline.openModal({
                kind: 'zone',
                id: zone.zone_id,
                title: zone.zone_name || zone.zone_id
            }));
            actions.appendChild(historyBtn);
        }

        const editBtn = document.createElement('button');
        editBtn.type = 'button';
        editBtn.className = 'btn btn-secondary';
        editBtn.textContent = this._t('common.edit', 'Edit');
        editBtn.addEventListener('click', () => this.openEditModal(zone.zone_id));
        actions.appendChild(editBtn);

        const deleteBtn = document.createElement('button');
        deleteBtn.type = 'button';
        deleteBtn.className = 'btn btn-danger';
        deleteBtn.textContent = this._t('common.delete', 'Delete');
        deleteBtn.disabled = zone.is_default === true || (zone.assigned_ports || []).length > 0;
        if (deleteBtn.disabled) deleteBtn.title = this._t('zones.delete.protected', 'System zones and zones assigned to ports cannot be deleted here.');
        deleteBtn.addEventListener('click', () => this.openDeleteModal(zone.zone_id));
        actions.appendChild(deleteBtn);

        card.appendChild(actions);

        return card;
    }

    _updateInterZoneCheckboxes(checkedZones = {}) {
        const container = document.getElementById('inter-zone-access');
        if (!container) return;

        container.replaceChildren();

        const availableZones = this.zones.filter(zone => zone.zone_id !== this.editingZoneId);
        if (availableZones.length === 0) {
            const emptyMsg = document.createElement('span');
            emptyMsg.className = 'text-muted';
            emptyMsg.textContent = this._t('zones.modal.noOtherZones', 'No other zones available');
            container.appendChild(emptyMsg);
            return;
        }

        availableZones.forEach(zone => {
            const label = document.createElement('label');
            label.className = 'zone-access-option';

            const checkbox = document.createElement('input');
            checkbox.type = 'checkbox';
            checkbox.value = zone.zone_id;
            checkbox.checked = checkedZones[zone.zone_id] === true;
            const text = document.createElement('span');
            text.textContent = zone.zone_name || zone.zone_id;
            label.append(checkbox, text);

            container.appendChild(label);
        });
    }

    _getFilteredZones() {
        const search = this.elements.filterSearch?.value.toLowerCase() || '';
        const type = this.elements.filterType?.value || '';
        const status = this.elements.filterStatus?.value || '';

        return this.zones.filter(zone => {
            if (search) {
                const searchText = `${zone.zone_id} ${zone.zone_name} ${zone.subnet}`.toLowerCase();
                if (!searchText.includes(search)) return false;
            }

            if (type && zone.zone_type !== type) return false;

            if (status && zone.status !== status) return false;

            return true;
        });
    }

    _filterZones() {
        this._renderZones();
    }

    _openModal(modal) {
        if (modal) {
            modal.showModal();
            const firstInput = modal.querySelector('input:not([type="hidden"]):not(:disabled), select:not(:disabled)');
            if (firstInput) {
                setTimeout(() => firstInput.focus(), 100);
            }
        }
    }

    _closeModal(modal) {
        if (modal) {
            modal.close();
        }
    }

    async _apiCall(url, options = {}) {
        const stripped = String(url).replace(/^\/admin\/api/, '');
        const method = (options.method || 'GET').toUpperCase();
        const requestOpts = { silentError: true };
        if (options.signal !== undefined) requestOpts.signal = options.signal;
        if (options.allowDuplicate !== undefined) requestOpts.allowDuplicate = options.allowDuplicate;
        if (options.headers !== undefined) requestOpts.headers = options.headers;
        if (options.body !== undefined) requestOpts.body = options.body;
        if (options.timeout !== undefined) requestOpts.timeout = options.timeout;

        try {
            const data = await window.APIClient.request(method, stripped, requestOpts);
            return {
                ok: true,
                status: 200,
                json: async () => data
            };
        } catch (error) {
            GadnetLogger.error('[ZoneManager] API call failed:', error);
            const status = error && typeof error.status === 'number' ? error.status : 500;
            const body = error && error.body
                ? error.body
                : { detail: (error && error.message) || this._t('zones.toast.requestFailed', 'Request failed') };
            return {
                ok: false,
                status,
                json: async () => body
            };
        }
    }

    _slugify(str) {
        return str
            .toLowerCase()
            .replace(/[^\w\s-]/g, '')
            .replace(/[\s_-]+/g, '_')
            .replace(/^-+|-+$/g, '')
            .replace(/^[^a-z]+/, '')
            .substring(0, 10);
    }

    _showLoading() {
        if (window.LoadingManager && typeof window.LoadingManager.show === 'function') {
            window.LoadingManager.show();
        }
        this.elements.zonesList?.classList.add('loading');
    }

    _hideLoading() {
        if (window.LoadingManager && typeof window.LoadingManager.hide === 'function') {
            window.LoadingManager.hide();
        }
        this.elements.zonesList?.classList.remove('loading');
    }

    _internetFeature(zone) {
        const effective = zone.internet_effective || null;
        const state = effective ? effective.state : (zone.internet_access === false ? 'off' : 'on');
        const label = this._t('zones.card.internet', 'Internet');
        const values = {
            off: this._t('zones.card.off', 'Off'),
            on: this._t('zones.card.on', 'On'),
            allowlist: this._t('zones.card.internetAllowlist', 'Allowed destinations only'),
            blocked: this._t('zones.card.internetBlocked', 'Blocked by a rule')
        };
        let text = `${label}: ${values[state] || values.on}`;
        if (effective && effective.rule_id && effective.scheduled) {
            text += ` (${this._t('zones.card.internetScheduled', 'rule on a schedule')})`;
        }
        const cls = state === 'on' ? 'enabled' : (state === 'allowlist' ? 'restricted' : 'disabled');
        const chip = document.createElement(effective && effective.rule_id ? 'a' : 'span');
        chip.className = `zone-feature ${cls}`;
        chip.textContent = text;
        if (effective && effective.rule_id) {
            chip.href = '/admin/internet-access';
            chip.title = this._t('zones.card.internetRuleHint', 'Set on the Internet access page');
        }
        return chip;
    }

    _t(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) => (params && n in params ? String(params[n]) : m));
    }

    async _loadTopology() {
        try {
            const response = await this._apiCall('/admin/api/network/topology', { method: 'GET' });
            if (!response.ok) return;

            const result = await response.json();
            const data = result.data || result;
            this._topology = data;

            const modeLabel = data.mode === 'vlan' ? 'VLAN' : data.mode === 'flat' ? this._t('zones.mode.flat', 'Flat') : data.mode || '-';
            if (this.elements.statMode) {
                this.elements.statMode.textContent = modeLabel;
            }

            if (data.upgrade_available && data.upgrade_available.available) {
                if (window.Toast) {
                    window.Toast.info(this._t('zones.topology.upgradeToast', 'Managed switch detected - open Network Mode to switch to VLAN isolation.'));
                }
            }
        } catch (error) {
            GadnetLogger.debug('[ZoneManager] Failed to load topology:', error);
        }
    }

    _showTopologyModal() {
        if (!this.elements.topologyModal) return;

        const currentMode = document.getElementById('topology-current-mode');
        const reason = document.getElementById('topology-reason');
        const detectedAt = document.getElementById('topology-detected-at');
        const upgradeEl = document.getElementById('topology-upgrade');

        if (this._topology) {
            const modeLabel = this._topology.mode === 'vlan' ? 'VLAN (802.1Q)' :
                              this._topology.mode === 'flat' ? this._t('zones.topology.flatLong', 'Flat (IP isolation)') : this._topology.mode || this._t('zones.topology.unknown', 'Unknown');
            if (currentMode) currentMode.textContent = modeLabel;

            const reasonMap = {
                'config_override': this._t('zones.topology.reason.config_override', 'Manual configuration'),
                'tagged_traffic_detected': this._t('zones.topology.reason.tagged_traffic_detected', 'Managed switch detected'),
                'confirmed_after_device_connect': this._t('zones.topology.reason.confirmed_after_device_connect', 'Confirmed after device connection'),
                'no_tagged_traffic': this._t('zones.topology.reason.no_tagged_traffic', 'No tagged traffic detected'),
                'no_vlan_interface': this._t('zones.topology.reason.no_vlan_interface', 'VLAN interface not found'),
                'no_8021q_module': this._t('zones.topology.reason.no_8021q_module', '802.1Q kernel module unavailable'),
                'vlan_creation_failed': this._t('zones.topology.reason.vlan_creation_failed', 'VLAN creation failed'),
                'not_detected': this._t('zones.topology.reason.not_detected', 'Not yet detected'),
            };
            if (reason) reason.textContent = reasonMap[this._topology.reason] || this._topology.reason || '-';

            if (detectedAt && this._topology.detected_at) {
                try {
                    const date = new Date(this._topology.detected_at);
                    detectedAt.textContent = date.toLocaleString();
                } catch {
                    detectedAt.textContent = this._topology.detected_at;
                }
            } else if (detectedAt) {
                detectedAt.textContent = '-';
            }

            const switchList = document.getElementById('topology-switch-list');
            if (switchList) {
                const switches = this._topology.switches || [];
                switchList.replaceChildren(...switches.map((sw) => {
                    const item = document.createElement('li');
                    item.textContent = [sw.name, sw.ip || sw.mac, sw.router_port].filter(Boolean).join(' · ');
                    return item;
                }));
                switchList.parentElement.hidden = switches.length === 0;
            }

            if (upgradeEl) {
                const hasUpgrade = this._topology.upgrade_available && this._topology.upgrade_available.available;
                upgradeEl.classList.toggle('hidden', !hasUpgrade);
            }

            const override = this._topology.override;
            let selectedValue = 'auto';
            if (override) {
                selectedValue = this._topology.mode === 'vlan' ? 'vlan' : 'flat';
            }
            const radio = document.querySelector(`input[name="topology-mode"][value="${selectedValue}"]`);
            if (radio) radio.checked = true;
        }

        this._openModal(this.elements.topologyModal);
    }

    async _redetectTopology() {
        const btn = document.getElementById('btn-topology-redetect');
        if (btn) btn.disabled = true;

        try {
            const response = await this._apiCall('/admin/api/network/topology/redetect', { method: 'POST' });
            const result = await response.json();

            if (!response.ok) {
                throw new Error(result.detail || this._t('zones.topology.redetectFailedShort', 'Re-detection failed'));
            }

            const data = result.data || result;
            if (window.Toast) {
                const detected = data.detected_mode === 'vlan' ? 'VLAN' : this._t('zones.mode.flat', 'Flat');
                const current = data.current_mode === 'vlan' ? 'VLAN' : this._t('zones.mode.flat', 'Flat');
                if (data.mode_changed) {
                    window.Toast.info(this._t('zones.topology.detectedChanged', `Detected: ${detected} (current: ${current}). Apply to switch.`, { detected, current }));
                } else {
                    window.Toast.success(this._t('zones.topology.confirmed', `Topology confirmed: ${detected}`, { detected }));
                }
            }

            await this._loadTopology();
            this._showTopologyModal();

        } catch (error) {
            GadnetLogger.error('[ZoneManager] Topology re-detection failed:', error);
            if (window.Toast) {
                window.Toast.error(this._t('zones.topology.redetectFailed', 'Re-detection failed: {error}', { error: window.extractError(error).message }));
            }
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    async _applyTopologyMode() {
        const selected = document.querySelector('input[name="topology-mode"]:checked');
        if (!selected) {
            if (window.Toast) window.Toast.warning(this._t('zones.topology.selectMode', 'Select a network mode first.'));
            return;
        }

        const mode = selected.value;
        const btn = document.getElementById('btn-topology-apply');
        if (btn?.disabled) return;
        if (btn) btn.disabled = true;

        const expectedCurrentMode = this._topology?.mode === 'vlan' ? 'vlan' : 'flat';
        try {
            const result = await window.GadnetStepUp.send('POST', '/admin/api/network/topology/apply', {
                mode,
                confirm: true,
                expected_current_mode: expectedCurrentMode,
            }, undefined, this._pageSignal);

            const data = result.data || result;
            const newMode = data.new_mode === 'vlan' ? 'VLAN' : this._t('zones.mode.flat', 'Flat');
            if (window.Toast) {
                window.Toast.success(this._t('zones.topology.applied', `Network mode changed to ${newMode}. Zones adapted: ${data.zones_adapted}`, { mode: newMode, n: data.zones_adapted }));
            }

            this._closeModal(this.elements.topologyModal);

            this._invalidateZonesCache();
            await this.loadZones();

        } catch (error) {
            if (error?.name === 'AbortError') return;
            let message = window.extractError(error).message;
            if (error?.status === 409) {
                await this._loadTopology();
                message = this._t('zones.topology.conflict', 'Network mode changed in the meantime. Review the current mode and try again.');
            }
            GadnetLogger.error('[ZoneManager] Apply topology failed:', error);
            if (window.Toast) {
                window.Toast.error(this._t('zones.topology.applyFailed', 'Failed to apply mode: {error}', { error: message }));
            }
        } finally {
            if (btn) btn.disabled = false;
        }
    }

    destroy() {
        if (this._searchDebounceTimeout) {
            clearTimeout(this._searchDebounceTimeout);
            this._searchDebounceTimeout = null;
        }

        this._eventListeners.forEach(({ element, event, handler }) => {
            element.removeEventListener(event, handler);
        });
        this._eventListeners = [];

        if (this._syncManager && this._onExternalZoneChange) {
            this._syncManager.off('zones:*', this._onExternalZoneChange);
        }
        if (this._syncManager && this._onDeviceZoneChange) {
            this._syncManager.off('devices:zone-changed', this._onDeviceZoneChange);
        }

        GadnetLogger.log('[ZoneManager] Destroyed and cleaned up');
    }
}

function _bootstrapZoneManager(ctx) {
    if (window.zoneManager && typeof window.zoneManager.destroy === 'function') {
        try { window.zoneManager.destroy(); } catch (_) { }
    }
    window.zoneManager = new ZoneManager(ctx?.signal);
}
if (window.registerPageBootstrap) {
    window.registerPageBootstrap('zones', _bootstrapZoneManager);
} else if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', _bootstrapZoneManager);
} else {
    _bootstrapZoneManager();
}
