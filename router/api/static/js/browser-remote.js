'use strict';
(() => {
    let controller = null;
    let loading = false;
    let refreshTimer = null;
    let busRefresh = null;
    const el = id => document.getElementById(`remote-lan-${id}`);
    const t = text => typeof window.t === 'function' ? window.t(text, text) : text;
    const api = (method, path, body) => window.APIClient.request(method, `/browser/remote${path}`, {
        body: body === undefined ? undefined : JSON.stringify(body), signal: controller.signal,
        headers: body === undefined ? {} : { 'Content-Type': 'application/json' }, silentError: true
    });
    function notice(text) {
        for (const name of ['status', 'overview-status']) if (el(name)) el(name).textContent = text;
    }
    function resourceNotice(text) { el('resource-status').textContent = text; }
    function availability(resource, data) {
        const device = data.devices.find(d => d.device_mac === resource.device_mac);
        if (device?.is_online === false) return t('Offline');
        if (!resource.enabled) return t('Disabled — enable this resource to show it in the browser.');
        if (resource.expires_at && new Date(resource.expires_at) <= new Date()) return t('Access expired');
        if (!data.devices.some(d => d.device_mac === resource.device_mac && d.current_ip)) return t('Device unavailable — check its approval and zone.');
        if (!data.settings.requested_enabled) return t('Remote access is off');
        if (!data.operational) return t('Waiting for the router connection');
        return t('Shared');
    }
    const IDENTITY = { https: 'tls', ssh: 'ssh', sftp: 'ssh' };
    let identity = null;
    function showIdentity(value) {
        identity = value || null;
        const box = el('identity');
        if (!identity) { box.textContent = t('Not read'); return; }
        const lines = [identity.kind === 'ssh' ? `${identity.algorithm} ${identity.sha256}` : `SHA-256 ${identity.sha256.match(/.{2}/g).join(':')}`];
        if (identity.subject) lines.push(identity.subject);
        if (identity.not_after) lines.push(t('Valid until {date}').replace('{date}', identity.not_after.slice(0, 10)));
        box.replaceChildren(...lines.map(line => { const row = document.createElement('span'); row.className = 'remote-lan-identity-line'; row.textContent = line; return row; }));
    }
    function reset() { el('resource').reset(); el('id').value = ''; resourceNotice(''); showIdentity(null); serviceHint(); nativeGroup(); }
    function nativeGroup() { el('native-group').classList.toggle('hidden', !el('native').checked); }
    function nativeBody() {
        if (!el('native').checked) return { native_access:false, extra_ports:[], allowed_packages:[] };
        return { native_access:true,
            extra_ports: el('native-ports').value.split(/[\s,]+/).filter(Boolean).map(Number),
            allowed_packages: el('native-packages').value.split(/\s+/).filter(Boolean),
            device_grant_hours: Number(el('native-hours').value) || 8 };
    }
    function option(select, value, label) {
        const node = document.createElement('option'); node.value = value; node.textContent = label; select.append(node);
    }
    function initPartnerProfiles(opts) {
        const details = el('partners');
        if (!details) return;
        const select = el('partner-id');
        const status = el('partner-status');
        const fields = el('partner-fields');
        let profiles;
        let busy = false;
        fields.disabled = true;

        function showProfile() {
            const profile = profiles?.[select.value];
            el('partner-name').value = profile?.name || '';
            el('partner-relay').value = profile?.relay_url || '';
            el('partner-policy').value = profile?.access_policy || 'device_passkey';
            el('partner-delete').disabled = !profile;
        }

        function renderProfiles(selected = '') {
            select.options.length = 1;
            for (const [id, profile] of Object.entries(profiles)) option(select, id, profile.name);
            select.value = Object.hasOwn(profiles, selected) ? selected : '';
            showProfile();
        }

        async function loadProfiles() {
            const stored = await api('GET', '/partners');
            if (opts.signal.aborted) return;
            profiles = stored;
            renderProfiles();
        }

        async function run(action) {
            if (busy || opts.signal.aborted) return;
            busy = true;
            fields.disabled = true;
            status.textContent = '';
            try { await action(); }
            catch (error) {
                if (!opts.signal.aborted) status.textContent = t('Could not save or load remote access settings. Please try again.');
            } finally {
                if (!opts.signal.aborted) fields.disabled = !profiles;
                busy = false;
            }
        }

        details.addEventListener('toggle', () => {
            if (details.open && !profiles) run(loadProfiles);
        }, opts);
        select.addEventListener('change', showProfile, opts);
        el('partner-form').addEventListener('submit', event => {
            event.preventDefault();
            run(async () => {
                const id = select.value || window.crypto.randomUUID();
                const profile = await api('PUT', `/partners/${encodeURIComponent(id)}`, {
                    name: el('partner-name').value,
                    relay_url: el('partner-relay').value,
                    access_policy: el('partner-policy').value
                });
                if (opts.signal.aborted) return;
                profiles[id] = profile;
                renderProfiles(id);
            });
        }, opts);
        el('partner-delete').addEventListener('click', () => {
            const id = select.value;
            if (!id || !window.confirm(t('Are you sure you want to delete this item?'))) return;
            run(async () => {
                await api('DELETE', `/partners/${encodeURIComponent(id)}`);
                if (opts.signal.aborted) return;
                delete profiles[id];
                renderProfiles();
            });
        }, opts);
        if (details.open) run(loadProfiles);
    }
    async function load() {
        const activeController = controller;
        const [data, people] = await Promise.all([api('GET', ''), window.APIClient.request('GET', '/users', { signal: controller.signal })]);
        if (controller !== activeController || activeController.signal.aborted) return;
        el('relay').textContent = data.settings.relay_url || '';
        el('enabled').checked = data.settings.requested_enabled;
        el('unlock').value = data.settings.unlock_minutes;
        el('sensitive').value = data.settings.sensitive_unlock_minutes;
        el('device').replaceChildren(); el('users').replaceChildren();
        option(el('device'), '', t('Choose a device'));
        for (const d of data.devices) option(el('device'), d.device_mac, `${d.label} — ${d.zone_id}${d.current_ip ? ` (${d.current_ip})` : ''}`);
        for (const u of people.users || []) if (u.is_active !== false) option(el('users'), u.username, u.display_name || u.username);
        el('overview-resources').replaceChildren();
        if (!data.resources.length) {
            const row = document.createElement('tr'); const cell = document.createElement('td'); cell.colSpan = 7;
            cell.textContent = t('No device services have been shared. Choose Share a device service to add one.');
            row.append(cell); el('overview-resources').append(row);
        }
        for (const r of data.resources) {
            const device = data.devices.find(d => d.device_mac === r.device_mac);
            const deviceLabel = device ? `${device.label} (${device.current_ip || r.device_mac})` : r.device_mac;
            const state = availability(r, data);
            const editResource = () => {
                reset(); el('id').value = r.id; el('label').value = r.label;
                if (![...el('device').options].some(o => o.value === r.device_mac)) option(el('device'), r.device_mac, r.device_mac);
                el('device').value = r.device_mac; el('service').value = r.service; el('port').value = r.port;
                for (const o of el('users').options) o.selected = r.users.includes(o.value);
                el('sensitive-resource').checked = r.sensitive; el('resource-enabled').checked = r.enabled; serviceHint(); showIdentity(r.identity);
                el('native').checked = !!r.native_access; el('native-ports').value = (r.extra_ports || []).join(', ');
                el('native-packages').value = (r.allowed_packages || []).join('\n'); el('native-hours').value = r.device_grant_hours || 8; nativeGroup();
                if (r.expires_at) { const date = new Date(r.expires_at); date.setMinutes(date.getMinutes() - date.getTimezoneOffset()); el('expiry').value = date.toISOString().slice(0, 16); }
                el('label').focus();
            };
            const removeResource = () => perform(async () => {
                const message = `${r.label} — ${t('Are you sure you want to delete this item?')}`;
                const wasOpen = el('resource-modal').open;
                if (wasOpen) el('resource-modal').close();
                let confirmed;
                try {
                    confirmed = window.DOMBuilder?.confirm
                        ? await window.DOMBuilder.confirm(t('Remove access'), message, { confirmText: t('Remove access'), type: 'danger', dangerous: true })
                        : window.confirm(message);
                } finally {
                    if (wasOpen && controller && !controller.signal.aborted) el('resource-modal').showModal();
                }
                if (!confirmed || !controller || controller.signal.aborted) return;
                await api('DELETE', `/resources/${encodeURIComponent(r.id)}`); reset(); await load();
            });
            const row = document.createElement('tr');
            const ports = [r.port, ...(r.native_access ? r.extra_ports || [] : [])];
            const headings = ['', t('Device'), t('Service'), t('Port'), t('People with access'), t('Status')];
            for (const [index, value] of [r.label, deviceLabel, r.service.toUpperCase(), ports.join(', '), r.users.join(', '), state].entries()) {
                const cell = document.createElement('td'); cell.dataset.label = headings[index];
                if (index === 0) cell.className = 'remote-lan-resource-name';
                if (index === 1 && device) {
                    const name = document.createElement('span'); name.className = 'remote-lan-device-name'; name.textContent = device.label;
                    const address = document.createElement('span'); address.className = 'remote-lan-device-address'; address.textContent = device.current_ip || r.device_mac;
                    cell.append(name, address);
                    const presence = document.createElement('span'); presence.className = `badge ${device.is_online === true ? 'badge-green' : 'badge-gray'}`;
                    presence.textContent = device.is_online === true ? t('Online') : device.is_online === false ? t('Offline') : t('Unknown');
                    cell.append(presence);
                } else cell.textContent = value;
                row.append(cell);
            }
            const cell = document.createElement('td'); const open = document.createElement('button');
            open.type = 'button'; open.className = 'btn btn-sm btn-secondary'; open.textContent = t('Edit');
            open.addEventListener('click', () => { el('resource-modal').showModal(); editResource(); });
            open.setAttribute('aria-label', `${t('Edit')}: ${r.label}`);
            const deleteButton = document.createElement('button'); deleteButton.type = 'button';
            deleteButton.className = 'btn btn-sm btn-danger'; deleteButton.textContent = t('Remove access');
            deleteButton.setAttribute('aria-label', `${t('Remove access')}: ${r.label}`);
            deleteButton.addEventListener('click', removeResource);
            const overviewActions = document.createElement('div'); overviewActions.className = 'remote-lan-row-actions';
            overviewActions.append(open, deleteButton); cell.dataset.label = ''; cell.className = 'remote-lan-actions-cell';
            cell.append(overviewActions); row.append(cell); el('overview-resources').append(row);
        }
        serviceHint();
        notice(statusText(data));
    }
    const errorText = {
        registration_refused_401: () => t('The relay did not accept the device certificate of this router.'),
        registration_refused_409: () => t('The relay already knows this router under other credentials. Rotate the relay credentials, or ask the operator to release the channel.'),
        registration_refused_503: () => t('The relay has no free channel for this router.'),
        registration_refused_device_key_changed: () => t('The relay knows this router under a different device key (the router was reinstalled). Ask the relay operator to release this router, then save the settings again.'),
        registration_refused_channel_taken: () => t('The relay channel name is already in use. Rotate the relay credentials.'),
        registration_refused_network_quota: () => t('Too many routers registered from this network recently. The router will try again later.'),
        registration_refused_fleet_quota: () => t('The relay has no free channel for this router.'),
        registration_refused_relay_full: () => t('The relay has no free channel for this router.'),
        registration_refused_relay_not_granted: () => t('The relay operator has not allowed this router. Ask the operator for relay access; updates work without it.'),
        relay_refused_401: () => t('The relay no longer knows this router. It registers again automatically.'),
        relay_unreachable: () => t('The relay could not be reached from the router.'),
        relay_timeout: () => t('The relay did not answer in time.'),
        tls_failed: () => t('The TLS connection to the relay failed.')
    };
    function statusText(data) {
        if (data.operational) return t('Router connected to the relay. Access requires passkey verification.');
        if (!data.settings.requested_enabled) return t('Remote access is off. Enable it and save the settings to register the router with the relay.');
        if (data.last_error) {
            const known = errorText[data.last_error];
            return (known ? known() : t('Last error: {code}').replace('{code}', data.last_error)) + (data.last_error_at ? ` (${data.last_error_at})` : '');
        }
        return t('Waiting for relay configuration or a connection from the router.');
    }
    function serviceHint() {
        const service = el('service').value;
        for (const hint of document.querySelectorAll('.remote-lan-service-hint')) hint.classList.toggle('hidden', !hint.dataset.service.split(' ').includes(service));
        const group = el('identity-group'); if (group) group.classList.toggle('hidden', !IDENTITY[service]);
    }
    const probeText = {
        device_unreachable: () => t('The device did not answer on this port.'),
        device_timeout: () => t('The device did not answer in time.'),
        tls_failed: () => t('The device did not complete a TLS handshake on this port.'),
        not_ssh: () => t('No SSH server answers on this port.'),
        ssh_kex_unsupported: () => t('The SSH server offers no key exchange the GADNET Browser supports.'),
        ssh_host_key_unsupported: () => t('The SSH server offers no host key type the GADNET Browser supports.'),
        ssh_signature_invalid: () => t('The SSH server could not prove it holds its host key.')
    };
    async function perform(action) {
        if (loading || !controller || controller.signal.aborted) return;
        const activeController = controller;
        loading = true;
        try { await action(); }
        catch (error) {
            if (controller === activeController && !activeController.signal.aborted && error.name !== 'AbortError') {
                const detail = typeof window.extractError === 'function' ? window.extractError(error).message : error.body?.detail;
                const message = typeof detail === 'string' ? t(detail) : t('Could not save or load remote access settings. Please try again.');
                notice(message); resourceNotice(message);
            }
        }
        finally {
            if (controller === activeController) loading = false;
        }
    }
    function init() {
        teardown(); const button = document.getElementById('btn-remote-lan'); if (!button) return;
        controller = new AbortController(); const opts = { signal: controller.signal };
        initPartnerProfiles(opts);
        const refreshOverview = () => {
            if (!document.hidden && !document.getElementById('devices-panel-shared')?.hidden
                && !el('modal').open && !el('resource-modal').open) perform(load);
        };
        refreshTimer = setInterval(refreshOverview, 30000);
        document.addEventListener('visibilitychange', refreshOverview, opts);
        el('modal').addEventListener('close', refreshOverview, opts);
        el('resource-modal').addEventListener('close', refreshOverview, opts);
        busRefresh = refreshOverview;
        window.adminEventBus?.on('device_updated', busRefresh);
        const tabs = [...document.querySelectorAll('[data-devices-tab]')];
        function selectTab(selected, updateHash = true) {
            for (const tab of tabs) {
                const active = tab === selected;
                tab.classList.toggle('active', active);
                tab.setAttribute('aria-selected', String(active));
                tab.tabIndex = active ? 0 : -1;
                document.getElementById(tab.getAttribute('aria-controls')).hidden = !active;
            }
            if (selected.dataset.devicesTab === 'shared') refreshOverview();
            const panel = document.getElementById(selected.getAttribute('aria-controls'));
            panel.dispatchEvent(new Event('devices:tab-open'));
            if (updateHash) {
                const url = new URL(window.location.href);
                url.hash = selected.dataset.devicesTab === 'shared' ? 'shared' : '';
                const state = history.state?.url ? { ...history.state, url: url.toString() } : history.state;
                history.replaceState(state, '', url.toString());
            }
        }
        function tabFromHash() {
            const anchor = window.location.hash.slice(1);
            const selected = tabs.find(tab => tab.dataset.devicesTab === (anchor === 'shared' ? 'shared' : 'network'));
            if (selected) selectTab(selected, false);
            if (['devices-add-device', 'devices-block-device', 'devices-merge-proposals'].includes(anchor)) {
                const target = document.getElementById(anchor);
                const panel = document.getElementById('devices-panel-network');
                if (target?.getClientRects().length) {
                    target.scrollIntoView({ block: 'start' });
                    if (target.matches('button:not(:disabled)')) target.focus({ preventScroll: true });
                } else {
                    panel?.scrollIntoView({ block: 'start' });
                }
            }
        }
        window.addEventListener('hashchange', tabFromHash, opts);
        if (tabs.length) tabFromHash();
        else perform(load);
        for (const tab of tabs) {
            tab.addEventListener('click', () => selectTab(tab), opts);
            tab.addEventListener('keydown', event => {
                const index = tabs.indexOf(tab);
                let next;
                if (event.key === 'ArrowRight') next = tabs[(index + 1) % tabs.length];
                else if (event.key === 'ArrowLeft') next = tabs[(index + tabs.length - 1) % tabs.length];
                else if (event.key === 'Home') next = tabs[0];
                else if (event.key === 'End') next = tabs[tabs.length - 1];
                if (next) { event.preventDefault(); selectTab(next); next.focus(); }
            }, opts);
        }
        button.addEventListener('click', () => { el('modal').showModal(); perform(load); }, opts);
        el('add').addEventListener('click', () => { reset(); el('resource-modal').showModal(); el('label').focus(); }, opts);
        el('refresh').addEventListener('click', () => perform(load), opts);
        el('close').addEventListener('click', () => el('modal').close(), opts);
        el('resource-close').addEventListener('click', () => el('resource-modal').close(), opts);
        el('reset').addEventListener('click', reset, opts);
        el('native').addEventListener('change', () => { if (el('native').checked) el('sensitive-resource').checked = false; nativeGroup(); }, opts);
        el('sensitive-resource').addEventListener('change', () => { if (el('sensitive-resource').checked) { el('native').checked = false; nativeGroup(); } }, opts);
        el('service').addEventListener('change', () => { el('port').value = ({ https:443,http:80,ssh:22,sftp:22,rdp:3389,vnc:5900,smb:445,tcp:443 })[el('service').value]; showIdentity(null); serviceHint(); }, opts);
        el('device').addEventListener('change', () => showIdentity(null), opts);
        el('port').addEventListener('change', () => showIdentity(null), opts);
        el('identity-clear').addEventListener('click', () => showIdentity(null), opts);
        el('identity-read').addEventListener('click', () => perform(async () => {
            if (!el('device').value) { notice(t('Choose a device')); return; }
            el('identity').textContent = t('Reading…');
            const result = await api('POST', '/identity', { device_mac:el('device').value, service:el('service').value, port:Number(el('port').value) });
            if (result.success) { showIdentity(result.identity); notice(t('Compare the fingerprint with the device, then save the resource.')); }
            else { showIdentity(null); const known = probeText[result.error]; notice(known ? known() : t('Last error: {code}').replace('{code}', result.error)); }
        }), opts);
        el('rotate').addEventListener('click', () => perform(async () => {
            await api('POST', '/transport/rotate');
            notice(t('Relay credentials rotated. Paired browsers must prepare remote access on the home network again.'));
            await load();
        }), opts);
        el('settings').addEventListener('submit', e => { e.preventDefault(); perform(async () => {
            await api('PUT', '/settings', { requested_enabled:el('enabled').checked, unlock_minutes:Number(el('unlock').value), sensitive_unlock_minutes:Number(el('sensitive').value) });
            await load();
        }); }, opts);
        el('resource').addEventListener('submit', e => { e.preventDefault(); perform(async () => {
            if (!el('resource').reportValidity()) { resourceNotice(t('Complete the device, port and people with access before saving.')); return; }
            if (['ssh', 'sftp'].includes(el('service').value) && !identity) { resourceNotice(t('Read the device identity again before saving this resource.')); return; }
            const id = el('id').value;
            const body = { label:el('label').value, device_mac:el('device').value, service:el('service').value, port:Number(el('port').value),
                users:[...el('users').selectedOptions].map(o => o.value), sensitive:el('sensitive-resource').checked, enabled:el('resource-enabled').checked,
                expires_at:el('expiry').value ? new Date(el('expiry').value).toISOString() : null,
                identity: IDENTITY[el('service').value] ? identity : null, ...nativeBody() };
            await api(id ? 'PUT' : 'POST', id ? `/resources/${id}` : '/resources', body); reset(); await load();
            resourceNotice(body.enabled ? t('Resource saved. People with access can refresh LAN devices in their GADNET Browser.') : t('Resource saved as disabled. Edit it and enable sharing to show it in the browser.'));
        }); }, opts);
    }
    function teardown() {
        clearInterval(refreshTimer); refreshTimer = null;
        if (busRefresh) window.adminEventBus?.off('device_updated', busRefresh);
        busRefresh = null;
        if (controller) controller.abort(); controller = null; loading = false;
    }
    window.GadnetRemote = { init, teardown };
})();
