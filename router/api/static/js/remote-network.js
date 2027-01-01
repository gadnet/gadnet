'use strict';
(() => {
    let cleanup;
    const CACHE_KEY = 'remote-network:state';
    const CACHE_OPTIONS = { storage: 'session' };
    function init({ signal } = {}) {
        const page = document.getElementById('remote-network-page');
        if (!page) return;
        cleanup?.();
        const controller = new AbortController();
        signal?.addEventListener('abort', () => controller.abort(), { once: true });
        const ownSignal = controller.signal;
        const labels = JSON.parse(page.dataset.labels);
        const ownedNodes = new Map([...document.querySelectorAll('[id^="rn-"]')].map((node) => [node.id.slice(3), node]));
        const el = (name) => ownedNodes.get(name);
        let state = null;
        let statusUnavailable = false;
        let awaitingLiveState = true;
        let busy = false;
        let initialized = false;
        let clockOffset = 0;
        let poll;
        const responsiveView = () => window.innerWidth <= 768 ? 'cards' : 'table';
        let peerView = responsiveView();
        let manualPeerView = false;
        let peerFingerprint = '';
        try {
            const saved = localStorage.getItem('gadnet-remote-network-view');
            if (['cards', 'table'].includes(saved)) { peerView = saved; manualPeerView = true; }
        } catch (_) {}
        const tr = (name) => labels[name] || labels.failed;
        function message(text, error = false) {
            el('message').textContent = text;
            el('message').hidden = !text;
            el('message').className = `info-box ${error ? 'info-box-danger' : 'info-box-info'}`;
        }
        function csrf() {
            const cookie = document.cookie.match(/(?:^|;\s*)(?:__Host-)?csrf_token=([^;]+)/);
            return cookie ? decodeURIComponent(cookie[1]) : document.getElementById('csrf-token').value;
        }
        function ask(text, title = tr('confirm')) {
            return new Promise((resolve) => {
                const dialog = el('confirm');
                el('confirm-title').textContent = title;
                el('confirm-text').textContent = text;
                let answer = false;
                const ok = () => { answer = true; dialog.close(); };
                const cancel = () => dialog.close();
                const abort = () => resolve(false);
                const close = () => {
                    ownSignal.removeEventListener('abort', abort);
                    el('confirm-ok').removeEventListener('click', ok);
                    el('confirm-cancel').removeEventListener('click', cancel);
                    resolve(answer);
                };
                ownSignal.addEventListener('abort', abort, { once: true });
                el('confirm-ok').addEventListener('click', ok, { signal: ownSignal });
                el('confirm-cancel').addEventListener('click', cancel, { signal: ownSignal });
                dialog.addEventListener('close', close, { once: true, signal: ownSignal });
                dialog.showModal();
                el('confirm-cancel').focus();
            });
        }
        async function stepUp(username) {
            const wa = window.WebAuthnUtils;
            if (!wa?.isSupported() || !username || !await ask(tr('stepup'), tr('stepup_title'))) throw new Error(tr('stepup'));
            const begin = await fetch(`/auth/webauthn/authenticate/begin?username=${encodeURIComponent(username)}`, { method: 'POST', credentials: 'same-origin', signal: ownSignal });
            if (!begin.ok) throw new Error(tr('stepup'));
            const data = await begin.json();
            const publicKey = data.options || data;
            wa.prepareAuthenticationOptions(publicKey);
            const credential = await navigator.credentials.get({ publicKey });
            const done = await fetch('/auth/webauthn/authenticate/complete', {
                method: 'POST', credentials: 'same-origin', signal: ownSignal,
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(wa.processAuthenticationResponse(credential)),
            });
            if (!done.ok || !(await done.json()).success) throw new Error(tr('stepup'));
        }
        async function request(method, path = '', body, retry = false) {
            const headers = { Accept: 'application/json', 'X-CSRF-Token': csrf() };
            if (body !== undefined) headers['Content-Type'] = 'application/json';
            const response = await fetch(`/admin/api/remote-network${path}`, {
                method, headers, credentials: 'same-origin', cache: 'no-store', signal: ownSignal,
                ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
            });
            const data = await response.json().catch(() => ({}));
            if (!response.ok) {
                if (data.detail?.step_up_required && !retry) {
                    await stepUp(data.detail.username);
                    return request(method, path, body, true);
                }
                throw new Error(typeof data.detail === 'string' ? data.detail : tr('failed'));
            }
            return data;
        }
        function controls() {
            const pending = Boolean(state?.server.pending);
            const readOnly = busy || awaitingLiveState;
            el('ddns-fields').disabled = readOnly || !state;
            el('relay-fields').disabled = readOnly || !state;
            el('server-fields').disabled = readOnly || !state?.server_available || pending;
            let peerReason = '';
            if (statusUnavailable) peerReason = 'status_unavailable';
            else if (!state) peerReason = 'loading';
            else if (!state.server_available) peerReason = 'unavailable';
            else if (pending) peerReason = 'peer_confirm_change';
            else if (!state.server.plan.settings.enabled) peerReason = 'peer_enable_server';
            else if (state.devices_available === false) peerReason = 'devices_error';
            else if (!state.devices.length) peerReason = 'no_devices';
            el('peer-fields').disabled = readOnly || Boolean(peerReason);
            const notice = el('peer-notice');
            if (notice) {
                const reason = peerReason ? tr(peerReason) : '';
                if (el('peer-reason').textContent !== reason) el('peer-reason').textContent = reason;
                notice.hidden = !peerReason;
                el('peer-setup').hidden = peerReason !== 'peer_enable_server';
            }
            const view = el('peer-view-switch');
            if (view) view.hidden = !state?.server.plan.peers.length;
            for (const button of page.querySelectorAll('[data-peer-id]')) button.disabled = readOnly;
            el('server-submit').textContent = tr(state?.server.plan.settings.enabled && !el('server-enabled').checked ? 'disable' : 'apply');
            el('keep').disabled = readOnly || !pending;
            el('undo').disabled = readOnly || !pending;
        }
        function provider() {
            const selected = el('provider').value;
            for (const [selector, shown] of [['.rn-cloudflare', selected === 'cloudflare'], ['.rn-basic', ['dynu', 'noip'].includes(selected)], ['.rn-noip', selected === 'noip']]) {
                for (const field of page.querySelectorAll(selector)) {
                    field.hidden = !shown;
                    for (const input of field.querySelectorAll('input')) { input.disabled = !shown; input.required = shown; }
                }
            }
        }
        function badge(name, text, tone) {
            const element = el(name);
            if (!element) return;
            if (element.textContent !== text) element.textContent = text;
            element.className = `badge badge-${tone}`;
        }
        function renderServiceStatuses(current) {
            const show = (service, key, tone, detailed = key) => {
                badge(`overview-${service}-status`, tr(key), tone);
                badge(`${service}-status`, tr(detailed), tone);
            };
            const detail = (service, text) => {
                const element = el(`overview-${service}-detail`);
                if (!element) return;
                element.textContent = text;
                element.hidden = !text;
            };
            if (!current) {
                for (const service of ['relay', 'server', 'ddns']) show(service, 'status_unavailable', 'gray');
                badge('overview-peers-status', tr('status_unavailable'), 'gray');
                detail('server', '');
                detail('ddns', '');
                return;
            }

            const { relay, server, ddns } = current;
            if (relay.connected) show('relay', 'connected', 'green');
            else if (relay.stage === 'disabled') show('relay', 'relay_inactive', 'gray');
            else if (['registering', 'connecting'].includes(relay.stage)) show('relay', 'relay_connecting', 'yellow');
            else if (relay.stage === 'retrying') show('relay', 'relay_retrying', 'yellow');
            else show('relay', 'disconnected', 'yellow');

            const settings = server.plan.settings;
            const peers = server.plan.peers;
            if (!current.server_available) show('server', 'server_unavailable', 'gray', 'unavailable');
            else if (server.pending) show('server', 'awaiting_confirmation', 'yellow');
            else if (!settings.enabled) show('server', settings.endpoint ? 'disabled' : 'not_configured', 'gray');
            else if (server.operational) show('server', 'interface_active', 'green', 'listening');
            else show('server', 'interface_down', 'yellow');

            let handshake = '';
            if (current.server_available && settings.enabled && server.operational && peers.length) {
                const lastHandshake = Math.max(0, ...peers.map(peer => server.handshakes?.[peer.public_key] || 0));
                if (lastHandshake) handshake = `${tr('last_handshake')} · ${new Date(lastHandshake * 1000).toLocaleString()}`;
                else handshake = tr('never');
            }
            detail('server', handshake);
            if (!current.server_available) badge('overview-peers-status', tr('status_unavailable'), 'gray');
            else if (server.pending) badge('overview-peers-status', tr('awaiting_confirmation'), 'yellow');
            else if (!settings.enabled) badge('overview-peers-status', tr('peer_server_off'), 'gray');
            else if (!peers.length) badge('overview-peers-status', tr('empty'), 'gray');
            else badge('overview-peers-status', tr('configured_clients').replace('{count}', peers.length.toLocaleString()), 'blue');

            const hostname = ddns.config.hostname || '';
            detail('ddns', hostname);
            if (!ddns.config.enabled) show('ddns', hostname ? 'disabled' : 'not_configured', 'gray');
            else if (ddns.status.blocked) show('ddns', 'ddns_provider_blocked', 'yellow', 'provider_blocked');
            else if (ddns.status.state === 'updated') show('ddns', 'updated', 'green');
            else if (ddns.status.state === 'public_ip_required') show('ddns', 'ddns_ipv4_required', 'yellow', 'public_ip_required');
            else if (ddns.status.state === 'wan_error') show('ddns', 'ddns_wan_unavailable', 'yellow', 'wan_error');
            else if (['disabled', 'pending'].includes(ddns.status.state)) show('ddns', 'pending', 'yellow');
            else show('ddns', 'ddns_update_failed', 'yellow', ddns.status.state);
        }
        function grantRow() {
            if (el('grants').children.length >= 32) return;
            const row = el('grant-template').content.firstElementChild.cloneNode(true);
            const select = row.querySelector('.rn-grant-device');
            deviceOptions(select);
            row.querySelector('.rn-remove-grant').addEventListener('click', () => row.remove(), { signal: ownSignal });
            el('grants').append(row);
        }
        function deviceOptions(select) {
            const selected = select.value;
            select.replaceChildren(new Option(tr('choose'), ''));
            for (const device of state?.devices || []) select.append(new Option(`${device.label} (${device.current_ip || device.device_mac})`, device.device_mac));
            if ([...select.options].some((option) => option.value === selected)) select.value = selected;
        }
        function clearProfile() {
            el('profile-text').value = '';
            el('profile-qr').removeAttribute('src');
            el('profile-qr').hidden = true;
        }
        function profile(data) {
            if (!data.client_config) return;
            clearProfile();
            el('profile-text').value = data.client_config;
            if (data.qr_png) {
                el('profile-qr').src = `data:image/png;base64,${data.qr_png}`;
                el('profile-qr').hidden = false;
            }
            delete data.client_config;
            delete data.qr_png;
            el('profile').showModal();
            el('profile-download').focus();
        }
        function renderPeers() {
            const server = state.server;
            const list = el('peer-list');
            const fingerprint = JSON.stringify([peerView, server.plan.peers, server.handshakes, state.devices, state.grant_status]);
            if (fingerprint === peerFingerprint) return;
            peerFingerprint = fingerprint;
            list.replaceChildren();
            list.className = peerView === 'table' ? 'rn-peer-list table-responsive' : 'rn-peer-list session-cards';
            list.setAttribute('role', peerView === 'table' ? 'region' : 'list');
            list.setAttribute('aria-label', tr('client'));
            for (const view of ['cards', 'table']) el('view-' + view).setAttribute('aria-pressed', String(peerView === view));
            if (!server.plan.peers.length) { list.textContent = tr('empty'); return; }
            let body = list;
            if (peerView === 'table') {
                const table = document.createElement('table');
                table.className = 'admin-table rn-peer-table';
                const caption = document.createElement('caption');
                caption.className = 'sr-only'; caption.textContent = tr('client');
                const head = document.createElement('thead');
                const row = document.createElement('tr');
                const iconHeader = document.createElement('th'); iconHeader.scope = 'col'; iconHeader.className = 'col-icon';
                const iconLabel = document.createElement('span'); iconLabel.className = 'sr-only'; iconLabel.textContent = 'WireGuard';
                iconHeader.append(iconLabel); row.append(iconHeader);
                for (const name of ['client', 'address', 'last_handshake', 'services', 'actions']) {
                    const cell = document.createElement('th'); cell.scope = 'col'; cell.textContent = tr(name); row.append(cell);
                }
                head.append(row); body = document.createElement('tbody'); table.append(caption, head, body); list.append(table);
            }
            for (const peer of server.plan.peers) {
                const card = document.createElement(peerView === 'table' ? 'tr' : 'article');
                card.className = peerView === 'table' ? 'rn-peer-row' : 'session-card rn-peer';
                if (peerView === 'cards') card.setAttribute('role', 'listitem');
                const icon = document.createElement('img');
                icon.src = '/static/images/icons/18/monitor.png'; icon.alt = ''; icon.className = 'icon-png icon-md device-type-icon';
                const title = document.createElement('strong'); title.className = 'rn-peer-name'; title.textContent = peer.name;
                const address = document.createElement('span'); address.className = 'font-mono'; address.textContent = peer.address;
                const detail = document.createElement('span');
                const handshake = server.handshakes[peer.public_key];
                detail.textContent = handshake ? new Date(handshake * 1000).toLocaleString() : tr('never');
                const grants = document.createElement('ul'); grants.className = 'rn-service-list';
                for (const [index, grant] of peer.grants.entries()) {
                    const target = state.devices.find((device) => device.device_mac === grant.device_mac);
                    const access = state.grant_status?.[peer.id]?.[index];
                    const item = document.createElement('li');
                    const heading = document.createElement('div'); heading.className = 'rn-service-heading';
                    const name = document.createElement('strong');
                    name.textContent = target?.label || grant.device_mac;
                    const protocol = document.createElement('span'); protocol.className = 'badge badge-sm rn-service-protocol';
                    protocol.textContent = `${grant.protocol.toUpperCase()}/${grant.port}`;
                    heading.append(name, protocol);
                    const status = document.createElement('span');
                    status.textContent = tr(access?.state || 'unverified');
                    item.append(heading);
                    if (access?.address) {
                        const endpoint = document.createElement('span'); endpoint.className = 'rn-service-endpoint'; endpoint.textContent = access.address;
                        item.append(endpoint);
                    }
                    item.append(status); grants.append(item);
                }
                const remove = document.createElement('button');
                remove.type = 'button'; remove.className = 'btn btn-sm btn-secondary'; remove.dataset.peerId = peer.id; remove.dataset.action = 'revoke';
                remove.textContent = tr('remove'); remove.disabled = busy;
                if (peerView === 'table') {
                    const iconCell = document.createElement('td'); iconCell.className = 'col-icon'; iconCell.append(icon);
                    const nameCell = document.createElement('td'); nameCell.className = 'device-name-cell'; nameCell.append(title);
                    const addressCell = document.createElement('td'); addressCell.append(address);
                    const handshakeCell = document.createElement('td'); handshakeCell.append(detail);
                    const services = document.createElement('td'); services.append(grants);
                    const actions = document.createElement('td'); actions.className = 'actions-cell';
                    const trigger = document.createElement('button'); trigger.type = 'button'; trigger.className = 'btn-icon kebab-menu';
                    trigger.setAttribute('aria-label', `${tr('actions')}: ${peer.name}`);
                    trigger.setAttribute('aria-haspopup', 'menu'); trigger.setAttribute('aria-expanded', 'false');
                    const more = document.createElement('img'); more.src = '/static/images/icons/18/more-vertical.png'; more.alt = ''; more.className = 'icon-png icon-sm';
                    trigger.append(more);
                    const menu = document.createElement('div'); menu.className = 'dropdown-menu hidden'; menu.setAttribute('role', 'menu');
                    remove.className = 'dropdown-item'; remove.setAttribute('role', 'menuitem'); menu.append(remove);
                    actions.append(trigger, menu);
                    card.append(iconCell, nameCell, addressCell, handshakeCell, services, actions);
                } else {
                    const header = document.createElement('div'); header.className = 'session-card-header';
                    const protocol = document.createElement('span'); protocol.className = 'badge badge-sm'; protocol.textContent = 'WireGuard'; header.append(protocol);
                    const content = document.createElement('div'); content.className = 'session-card-body';
                    const user = document.createElement('div'); user.className = 'session-card-user'; user.append(icon, title);
                    const details = document.createElement('div'); details.className = 'session-card-details';
                    const addressLabel = document.createElement('span'); addressLabel.textContent = `${tr('address')}:`; details.append(addressLabel, address);
                    const meta = document.createElement('div'); meta.className = 'session-card-meta';
                    const handshakeLabel = document.createElement('span'); handshakeLabel.textContent = `${tr('last_handshake')}:`; meta.append(handshakeLabel, detail);
                    const servicesLabel = document.createElement('div'); servicesLabel.className = 'rn-services-label'; servicesLabel.textContent = tr('services');
                    content.append(user, details, meta, servicesLabel, grants);
                    const actions = document.createElement('div'); actions.className = 'session-card-actions'; actions.append(remove);
                    card.append(header, content, actions);
                }
                body.append(card);
            }
        }
        function render(fill = false) {
            const server = state.server;
            const settings = server.plan.settings;
            if (server.server_time) clockOffset = server.server_time * 1000 - Date.now();
            if (!initialized || fill) {
                const ddns = state.ddns.config;
                el('ddns-enabled').checked = ddns.enabled;
                el('provider').value = ddns.provider;
                el('hostname').value = ddns.hostname;
                el('zone-id').value = ddns.zone_id;
                el('record-id').value = ddns.record_id;
                el('username').value = ddns.username || '';
                el('user-agent').value = ddns.user_agent || '';
                el('relay-url').value = state.relay.url || '';
                el('server-enabled').checked = settings.enabled;
                el('endpoint').value = settings.endpoint;
                el('listen-port').value = settings.listen_port;
                el('tunnel-address').value = settings.address;
                el('mtu').value = settings.mtu;
                provider();
            }
            renderServiceStatuses(state);
            el('ddns-detail').textContent = [state.ddns.status.interface, state.ddns.status.address,
                state.ddns.status.updated_at ? new Date(state.ddns.status.updated_at * 1000).toLocaleString() : ''].filter(Boolean).join(' · ');
            el('public-key').textContent = server.public_key ? `${tr('key')}: ${server.public_key}` : '';
            el('pending').hidden = !server.pending;
            renderPeers();
            const history = el('history');
            history.replaceChildren();
            for (const entry of [...server.history].reverse()) {
                const row = document.createElement('li');
                row.textContent = `${new Date(entry.at * 1000).toLocaleString()} · ${entry.actor} · ${tr(entry.action)}`;
                history.append(row);
            }
            if (!server.history.length) {
                const row = document.createElement('li');
                row.textContent = tr('history_empty');
                history.append(row);
            }
            if (!initialized) grantRow();
            else for (const select of el('grants').querySelectorAll('.rn-grant-device')) deviceOptions(select);
            initialized = true;
            controls();
            countdown();
        }
        function countdown() {
            const pending = state?.server.pending;
            if (!pending) return;
            const seconds = Math.max(0, Math.ceil((pending.deadline * 1000 - Date.now() - clockOffset) / 1000));
            el('countdown').textContent = `${tr('seconds')}: ${seconds}`;
            if (!seconds) {
                el('keep').disabled = true;
                if (el('profile').open) el('profile').close();
                clearProfile();
            }
        }
        async function refresh(fill = false) {
            const previousPending = state?.server.pending?.nonce;
            try {
                state = await request('GET');
                statusUnavailable = false;
            } catch (error) {
                if (!ownSignal.aborted) {
                    statusUnavailable = true;
                    renderServiceStatuses(null);
                    controls();
                    window.PageFreshness?.markFailed();
                }
                throw error;
            }
            if (previousPending && !state.server.pending) {
                fill = true;
                if (el('profile').open) el('profile').close();
            }
            const fillForm = fill || awaitingLiveState;
            awaitingLiveState = false;
            render(fillForm);
            window.PageFreshness?.mark();
            if (window.InstantCache && state && !state.error) {
                window.InstantCache.store(CACHE_KEY, state, CACHE_OPTIONS);
            }
        }
        async function action(work, fill = true, resultMessage) {
            if (busy || awaitingLiveState) return;
            busy = true;
            controls();
            message('');
            try {
                const data = await work();
                if (window.InstantCache && window.InstantCache.invalidate) {
                    window.InstantCache.invalidate(CACHE_KEY, CACHE_OPTIONS);
                }
                await refresh(fill);
                if (resultMessage) {
                    const outcome = resultMessage(data);
                    message(outcome.text, outcome.error);
                } else message(tr('saved'));
                if (data) profile(data);
            } catch (error) {
                if (!ownSignal.aborted) message(error.message || tr('failed'), true);
            } finally {
                busy = false;
                controls();
            }
        }
        const on = (name, event, callback) => el(name).addEventListener(event, callback, { signal: ownSignal });
        on('provider', 'change', provider);
        for (const view of ['cards', 'table']) on('view-' + view, 'click', () => {
            peerView = view; manualPeerView = true;
            try { localStorage.setItem('gadnet-remote-network-view', view); } catch (_) {}
            if (state) renderPeers();
        });
        window.addEventListener('resize', () => {
            if (manualPeerView || !state || peerView === responsiveView()) return;
            peerView = responsiveView(); renderPeers();
        }, { signal: ownSignal });
        on('relay-form', 'submit', async (event) => {
            event.preventDefault();
            if (busy || !await ask(tr('relay_change'))) return;
            action(() => request('PUT', '/relay', { url: el('relay-url').value.trim() }), true, () => ({ text: tr('relay_saved'), error: false }));
        });
        on('ddns-form', 'submit', (event) => {
            event.preventDefault();
            const body = { enabled: el('ddns-enabled').checked, provider: el('provider').value,
                hostname: el('hostname').value.trim(), zone_id: el('zone-id').value.trim(), record_id: el('record-id').value.trim() };
            body.username = ['dynu', 'noip'].includes(body.provider) ? el('username').value.trim() : '';
            body.user_agent = body.provider === 'noip' ? el('user-agent').value.trim() : '';
            if (el('token').value.trim()) body.token = el('token').value.trim();
            action(async () => {
                try { return await request('PUT', '/ddns', body); }
                finally { delete body.token; el('token').value = ''; }
            }, true, (data) => ({
                text: data.status?.state === 'updated' || data.status?.state === 'disabled' ? tr('saved') : `${tr('ddns_saved_failed')} ${tr(data.status?.blocked ? 'provider_blocked' : data.status?.state || 'failed')}`,
                error: data.status?.state !== 'updated' && data.status?.state !== 'disabled',
            }));
        });
        on('ddns-check', 'click', () => action(() => request('POST', '/ddns/check'), false, (data) => ({
            text: tr(data.status?.blocked ? 'provider_blocked' : data.status?.state || 'failed'),
            error: data.status?.state !== 'updated' && data.status?.state !== 'disabled',
        })));
        on('server-enabled', 'change', controls);
        on('server-form', 'submit', (event) => {
            event.preventDefault();
            action(() => request('PUT', '/server', { enabled: el('server-enabled').checked,
                endpoint: el('endpoint').value.trim(), listen_port: Number(el('listen-port').value),
                address: el('tunnel-address').value.trim(), mtu: Number(el('mtu').value) }));
        });
        on('peer-form', 'submit', (event) => {
            event.preventDefault();
            const grants = [...el('grants').children].map((row) => ({ device_mac: row.querySelector('.rn-grant-device').value,
                protocol: row.querySelector('.rn-grant-protocol').value, port: Number(row.querySelector('.rn-grant-port').value) }));
            action(() => request('POST', '/peers', { name: el('peer-name').value.trim(), public_key: el('peer-key').value.trim(), grants }));
        });
        on('add-grant', 'click', grantRow);
        on('peer-list', 'click', async (event) => {
            const trigger = event.target.closest('.kebab-menu');
            if (trigger) {
                const menu = trigger.nextElementSibling;
                const opening = menu.classList.contains('hidden');
                window.closeAllTableDropdowns?.();
                menu.classList.toggle('hidden', !opening); trigger.setAttribute('aria-expanded', String(opening));
                if (opening) { window.positionTableDropdown?.(trigger, menu); menu.querySelector('button')?.focus(); }
                return;
            }
            const button = event.target.closest('[data-peer-id]');
            if (!button || busy) return;
            window.closeAllTableDropdowns?.();
            if (!await ask(tr('remove_prompt'))) return;
            action(() => request('DELETE', `/peers/${encodeURIComponent(button.dataset.peerId)}`));
        });
        document.addEventListener('click', (event) => {
            if (!event.target.closest('#rn-peer-list .kebab-menu, #rn-peer-list .dropdown-menu')) window.closeAllTableDropdowns?.();
        }, { signal: ownSignal });
        document.addEventListener('keydown', (event) => {
            if (event.key !== 'Escape') return;
            const trigger = page.querySelector('.kebab-menu[aria-expanded="true"]');
            if (trigger) { window.closeAllTableDropdowns?.(); trigger.focus(); }
        }, { signal: ownSignal });
        for (const [button, verb] of [['keep', 'confirm'], ['undo', 'undo']]) on(button, 'click', () => {
            if (state?.server.pending) action(() => request('POST', `/changes/${state.server.pending.nonce}/${verb}`));
        });
        on('profile-close', 'click', () => el('profile').close());
        on('profile', 'close', clearProfile);
        on('profile-download', 'click', () => {
            const value = el('profile-text').value;
            if (!value) return;
            const url = URL.createObjectURL(new Blob([value], { type: 'text/plain' }));
            const link = document.createElement('a');
            link.href = url;
            link.download = 'gadnet-wireguard.conf';
            link.dataset.noRouter = 'true';
            document.body.append(link);
            link.click();
            link.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        });
        async function tick() {
            if (ownSignal.aborted) return;
            if (!busy) {
                try { await refresh(); }
                catch (error) {
                    if (!ownSignal.aborted) {
                        message(error.message || tr('failed'), true);
                    }
                }
            }
            if (!ownSignal.aborted) poll = setTimeout(tick, 5000);
        }
        const sharing = window.GadnetRemote;
        const clock = setInterval(countdown, 1000);
        const clear = () => {
            clearTimeout(poll);
            clearInterval(clock);
            clearProfile();
            el('token').value = '';
            sharing?.teardown();
            for (const name of ['profile', 'confirm']) if (el(name)?.open) el(name).close();
        };
        window.addEventListener('pagehide', clear, { signal: ownSignal });
        ownSignal.addEventListener('abort', clear, { once: true });
        cleanup = () => controller.abort();
        function applyCachedState(cached, meta) {
            if (!cached || !cached.server) return;
            state = cached;
            render(false);
            window.PageFreshness?.markFrom(meta);
        }
        if (window.InstantCache) {
            window.InstantCache.invalidate(CACHE_KEY);
            window.InstantCache.hydrate(CACHE_KEY, applyCachedState, CACHE_OPTIONS);
        }
        tick();
        sharing?.init();
    }
    if (window.registerPageBootstrap) window.registerPageBootstrap('remote-network', init, () => cleanup?.());
    else if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => init());
    else init();
})();
