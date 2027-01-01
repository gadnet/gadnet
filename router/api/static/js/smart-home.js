(function (global) {
    'use strict';
    const APIClient = global.APIClient;
    const t = (key, fallback) => {
        const value = typeof global.t === 'function' ? global.t(key) : key;
        return value && value !== key ? value : fallback;
    };
    const escapeHtml = (value) => global.HTMLSecurity.escapeHtml(String(value ?? ''));
    let disposePrevious = () => {};

    function init(ctx = {}) {
        disposePrevious();
        const root = document.querySelector('.smart-home-page');
        if (!root) return;
        let live = true;
        let statusReady = false;
        let knobsReady = false;
        let refreshing = false;
        let masterBusy = false;
        let knobsBusy = false;
        let knobsDirty = false;
        let deviceWrites = 0;
        let passthrough = null;
        const timers = new Map();
        const errors = new Map();
        const listeners = [];
        const byId = (id) => root.querySelector('#' + id);
        const master = byId('smart-home-master-toggle');
        const form = byId('smart-home-knobs-form');
        const tbody = byId('smart-home-devices-tbody');
        const refreshButton = byId('smart-home-refresh');
        const saveButton = byId('knobs-save-btn');
        const alive = () => live && root.isConnected && !ctx.signal?.aborted;
        const readOptions = { signal: ctx.signal, silentError: true };
        const mockOn = () => !!global.MockDataService?.useMockData;
        const listen = (target, event, fn) => {
            target.addEventListener(event, fn);
            listeners.push(() => target.removeEventListener(event, fn));
        };
        disposePrevious = () => {
            live = false;
            timers.forEach(clearTimeout);
            listeners.forEach((remove) => remove());
        };
        if (ctx.onCleanup) ctx.onCleanup(disposePrevious);

        function error(section, message) {
            if (!alive()) return;
            if (message) errors.set(section, message); else errors.delete(section);
            byId('smart-home-error-detail').textContent = [...errors.values()].join(' ');
            byId('smart-home-error').classList.toggle('hidden', errors.size === 0);
        }
        function controls() {
            master.disabled = !statusReady || masterBusy || refreshing || deviceWrites > 0 || timers.size > 0 || knobsBusy;
            refreshButton.disabled = refreshing || masterBusy || deviceWrites > 0 || timers.size > 0 || knobsBusy;
            saveButton.disabled = !knobsReady || knobsBusy || masterBusy || refreshing || deviceWrites > 0 || timers.size > 0;
            for (const field of form.querySelectorAll('input, select')) field.disabled = !knobsReady || knobsBusy;
            for (const cb of tbody.querySelectorAll('input')) cb.disabled = masterBusy || refreshing || knobsBusy || cb.closest('tr').dataset.saving === 'true';
        }
        function renderStatus(status) {
            const enabled = !!status.master_enabled;
            const running = status.service_running;
            master.checked = enabled;
            const healthy = enabled && running === true;
            const mismatch = (enabled && running === false) || (!enabled && running === true);
            byId('smart-home-master-mode-label').textContent = enabled
                ? t('smart_home.config.on', 'Configuration: enabled') : t('smart_home.config.off', 'Configuration: disabled');
            byId('smart-home-master-headline').textContent = running === true
                ? t('smart_home.service.running', 'Service running') : running === false
                    ? t('smart_home.service.stopped', 'Service stopped') : t('smart_home.service.unknown', 'Service status unavailable');
            const dot = byId('smart-home-master-dot');
            dot.classList.toggle('verdict-dot--success', healthy);
            dot.classList.toggle('verdict-dot--neutral', !healthy);
            byId('smart-home-master-card').dataset.state = mismatch ? 'warning' : healthy ? 'enabled' : 'disabled';
            byId('smart-home-master-source').textContent = t('smart_home.source.prefix', 'source:') + ' ' + (status.master_source || '—');
            byId('smart-home-receiver-count').textContent = String(status.total_receivers ?? 0);
            byId('smart-home-discoverer-count').textContent = String(status.total_discoverers ?? 0);
            byId('smart-home-single-bridge-note').hidden = !status.single_bridge;
            const rows = status.counts_by_zone || [];
            // eslint-disable-next-line no-restricted-syntax
            byId('smart-home-zones-tbody').innerHTML = rows.length ? rows.map((r) =>
                `<tr><td>${escapeHtml(r.zone_id)}</td><td class="num">${escapeHtml(r.receiver_count)}</td><td class="num">${escapeHtml(r.discoverer_count)}</td></tr>`).join('')
                : `<tr><td colspan="3" class="empty">${escapeHtml(t('smart_home.zones.empty', 'No zones with capability flags yet.'))}</td></tr>`;
        }
        async function refreshStatus() {
            try {
                const status = mockOn() ? await global.MockDataService.fetch('smart-home-status', '/smart-home/status')
                    : await APIClient.get('/smart-home/status', Object.assign({ swrKey: 'smarthome:status' }, readOptions));
                if (!alive()) return false;
                renderStatus(status);
                statusReady = true;
                if (global.InstantCache) global.InstantCache.store('smarthome:status', status);
                error('status', null);
                return true;
            } catch (e) {
                if (!alive() || e.name === 'AbortError') return false;
                statusReady = false;
                const message = t('smart_home.status.unavailable', 'Status unavailable');
                error('status', message);
                byId('smart-home-master-headline').textContent = message;
                byId('smart-home-master-card').dataset.state = 'error';
                byId('smart-home-master-dot').classList.remove('verdict-dot--success');
                byId('smart-home-master-dot').classList.add('verdict-dot--neutral');
                // eslint-disable-next-line no-restricted-syntax
                byId('smart-home-zones-tbody').innerHTML = `<tr><td colspan="3" class="empty">${escapeHtml(message)}</td></tr>`;
                if (window.PageFreshness) window.PageFreshness.markFailed();
                return false;
            } finally { if (alive()) controls(); }
        }
        function renderDevices(devices) {
            byId('smart-home-devices-table').hidden = !devices.length;
            byId('smart-home-devices-empty').classList.toggle('hidden', !!devices.length);
            // eslint-disable-next-line no-restricted-syntax
            tbody.innerHTML = devices.map((d) => {
                const name = d.device_name || d.device_mac;
                return `<tr data-mac="${escapeHtml(d.device_mac)}"><td>${escapeHtml(name)}</td><td><code>${escapeHtml(d.device_mac)}</code></td><td>${escapeHtml(d.zone_id)}</td>
                    <td><label class="sh-cap-toggle"><input type="checkbox" class="cap-receiver" ${d.cast_receiver ? 'checked' : ''} aria-label="${escapeHtml(t('smart_home.role.receiver', 'Receiver') + ': ' + name)}"></label></td>
                    <td><label class="sh-cap-toggle"><input type="checkbox" class="cap-discoverer" ${d.cast_discoverer ? 'checked' : ''} aria-label="${escapeHtml(t('smart_home.role.discoverer', 'Discoverer') + ': ' + name)}"></label></td></tr>`;
            }).join('');
        }
        async function refreshDevices() {
            try {
                const payload = mockOn() ? await global.MockDataService.fetch('smart-home-devices', '/smart-home/devices')
                    : await APIClient.get('/smart-home/devices?candidates=true', Object.assign({ swrKey: 'smarthome:devices' }, readOptions));
                if (!alive()) return false;
                renderDevices(payload.devices || []);
                if (global.InstantCache) global.InstantCache.store('smarthome:devices', payload);
                error('devices', null);
                return true;
            } catch (e) {
                if (!alive() || e.name === 'AbortError') return false;
                const message = t('smart_home.devices.unavailable', 'Device list unavailable');
                error('devices', message);
                byId('smart-home-devices-empty').classList.add('hidden');
                byId('smart-home-devices-table').hidden = false;
                // eslint-disable-next-line no-restricted-syntax
                tbody.innerHTML = `<tr><td colspan="5" class="empty">${escapeHtml(message)}</td></tr>`;
                return false;
            }
        }
        async function loadKnobs() {
            knobsReady = false;
            controls();
            try {
                const data = mockOn() ? await global.MockDataService.fetch('smart-home-knobs', '/smart-home/knobs')
                    : await APIClient.get('/smart-home/knobs', readOptions);
                if (!alive()) return;
                form.elements.avahi_log_level.value = data.avahi_log_level;
                form.elements.mdns_filter_drop_log_limit.value = data.mdns_filter_drop_log_limit;
                passthrough = { cast_receiver_tcp_ports: data.cast_receiver_tcp_ports, cast_receiver_udp_ports: data.cast_receiver_udp_ports };
                knobsReady = true;
                knobsDirty = false;
                byId('knobs-source-hint').textContent = t('smart_home.knobs.source', 'source:') + ' ' + data.source;
                error('knobs', null);
            } catch (e) {
                if (!alive() || e.name === 'AbortError') return;
                const message = t('smart_home.knobs.loadFailed', 'Failed to load knobs.');
                byId('knobs-source-hint').textContent = message;
                error('knobs', message);
            } finally { if (alive()) controls(); }
        }
        async function refresh(includeKnobs = false) {
            if (refreshing || masterBusy || knobsBusy || deviceWrites || timers.size) return;
            refreshing = true;
            controls();
            try {
                const results = await Promise.all([refreshStatus(), refreshDevices(), includeKnobs && !knobsDirty ? loadKnobs() : Promise.resolve()]);
                if (alive() && window.PageFreshness) {
                    if (results[0] && results[1]) window.PageFreshness.mark(); else window.PageFreshness.markFailed();
                }
            } finally { refreshing = false; if (alive()) controls(); }
        }
        function invalidateCache() {
            if (global.InstantCache && global.InstantCache.invalidate) {
                global.InstantCache.invalidate('smarthome:status');
                global.InstantCache.invalidate('smarthome:devices');
            }
        }
        const partialMessage = () => t('smart_home.apply.failed', 'Saved, but not applied. Retry the change.');
        async function saveCapability(row) {
            if (!alive()) return;
            const mac = row.dataset.mac;
            row.dataset.saving = 'true';
            deviceWrites++;
            controls();
            byId('smart-home-save-state').textContent = t('smart_home.saving', 'Saving...');
            try {
                const receiver = row.querySelector('.cap-receiver').checked;
                const discoverer = row.querySelector('.cap-discoverer').checked;
                const response = mockOn() ? await global.MockDataService.updateSmartHomeDevice(mac, receiver, discoverer)
                    : await APIClient.put(`/smart-home/devices/${encodeURIComponent(mac)}/capability`, { cast_receiver: receiver, cast_discoverer: discoverer });
                if (!alive()) return;
                invalidateCache();
                if (response?.applied === false || response?.success === false) {
                    error('save:' + mac, partialMessage());
                    byId('smart-home-save-state').textContent = partialMessage();
                } else {
                    error('save:' + mac, null);
                    byId('smart-home-save-state').textContent = t('smart_home.saved', 'Changes applied.');
                }
            } catch (e) {
                if (!alive()) return;
                const message = t('smart_home.cap.saveFailed', 'Could not save the capability change. The checkbox may not match the device.');
                error('save:' + mac, message);
                byId('smart-home-save-state').textContent = message;
                row.dataset.readFailed = 'true';
            } finally {
                deviceWrites--;
                if (alive()) {
                    row.dataset.saving = 'false';
                    if (!deviceWrites && !timers.size) {
                        await Promise.all([refreshStatus(), tbody.querySelector('[data-read-failed="true"]') ? refreshDevices() : Promise.resolve()]);
                    }
                    controls();
                }
            }
        }
        listen(tbody, 'change', (event) => {
            if (!event.target.matches('.cap-receiver, .cap-discoverer')) return;
            const row = event.target.closest('tr');
            const mac = row.dataset.mac;
            clearTimeout(timers.get(mac));
            timers.set(mac, setTimeout(() => { timers.delete(mac); saveCapability(row); }, 500));
            byId('smart-home-save-state').textContent = t('smart_home.saving', 'Saving…');
            controls();
        });
        listen(master, 'change', async () => {
            if (!statusReady || masterBusy) return;
            const enabled = master.checked;
            masterBusy = true;
            controls();
            try {
                const response = mockOn() ? await global.MockDataService.setSmartHomeMaster(enabled)
                    : await APIClient.post('/smart-home/reflector/toggle', { enabled });
                if (!alive()) return;
                invalidateCache();
                error('toggle', response.success ? null : partialMessage());
            } catch (e) {
                if (alive()) error('toggle', t('smart_home.toggle.failed', 'Reflector toggle failed'));
            } finally {
                if (alive()) await refreshStatus();
                masterBusy = false;
                if (alive()) controls();
            }
        });
        listen(form, 'input', () => { knobsDirty = true; });
        listen(form, 'submit', async (event) => {
            event.preventDefault();
            if (!knobsReady || knobsBusy || !form.reportValidity()) return;
            knobsBusy = true;
            controls();
            try {
                const payload = { ...passthrough, avahi_log_level: form.elements.avahi_log_level.value,
                    mdns_filter_drop_log_limit: form.elements.mdns_filter_drop_log_limit.value.trim() };
                const response = mockOn() ? await global.MockDataService.updateSmartHomeKnobs(payload)
                    : await APIClient.put('/smart-home/knobs', payload);
                if (!alive()) return;
                knobsDirty = false;
                const failed = response.applied === false || response.success === false;
                error('knobs-save', failed ? partialMessage() : null);
                invalidateCache();
                byId('knobs-source-hint').textContent = failed ? partialMessage() : t('smart_home.saved', 'Changes applied.');
                await refreshStatus();
            } catch (e) {
                if (alive()) {
                    const message = t('smart_home.knobs.saveFailed', 'Failed to save smart-home knobs.');
                    error('knobs-save', message);
                    byId('knobs-source-hint').textContent = message;
                }
            } finally { knobsBusy = false; if (alive()) controls(); }
        });
        listen(refreshButton, 'click', () => refresh(true));
        listen(root, 'click', (event) => {
            const summary = event.target.closest('.sh-help > summary');
            if (!summary) return;
            for (const help of root.querySelectorAll('.sh-help[open]')) {
                if (help !== summary.parentElement) help.open = false;
            }
        });
        listen(root, 'keydown', (event) => {
            if (event.key !== 'Escape') return;
            for (const help of root.querySelectorAll('.sh-help[open]')) {
                help.open = false;
                help.querySelector('summary').focus();
            }
        });
        if (global.InstantCache) {
            global.InstantCache.hydrate('smarthome:status', (status, meta) => {
                if (status) {
                    renderStatus(status);
                    statusReady = true;
                    if (global.PageFreshness) global.PageFreshness.markFrom(meta);
                }
            });
            global.InstantCache.hydrate('smarthome:devices', (payload) => {
                if (payload && payload.devices) renderDevices(payload.devices);
            });
        }
        refresh(true);
        if (ctx.setInterval) ctx.setInterval(() => {
            if (alive() && !document.hidden) refresh();
        }, 30000);
    }
    if (global.registerPageBootstrap) global.registerPageBootstrap('smart-home', init);
    else if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => init());
    else init();
})(window);
