'use strict';

(function () {
    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    const apiBase = '/admin/api/cameras';

    let gridTimer = null;
    let keepaliveTimer = null;
    let liveSessionId = null;
    let pageSignal = null;
    let currentMode = null;
    let serviceReady = false;
    let modeBusy = false;
    let gridBusy = false;
    let generation = 0;
    let refreshInFlight = null;
    let refreshTimer = null;
    let liveBusy = false;
    let deviceActionBusy = 0;
    const verifiedWebPanels = new Map();

    function readCsrfToken() {
        const cookie = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)
            || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
        if (cookie) return decodeURIComponent(cookie[1]);
        const input = document.getElementById('csrf-token');
        return input ? input.value : '';
    }

    async function send(method, path, payload, extraOptions) {
        const started = generation;
        const headers = { Accept: 'application/json' };
        const token = readCsrfToken();
        if (token) headers['X-CSRF-Token'] = token;
        const options = Object.assign({
            method,
            credentials: 'same-origin',
            headers,
        }, extraOptions || {});
        if (payload !== undefined && payload !== null) {
            headers['Content-Type'] = 'application/json';
            options.body = JSON.stringify(payload);
        }
        const resp = await fetch(apiBase + path, options);
        if (!resp.ok) {
            let detail = 'status ' + resp.status;
            try {
                const body = await resp.json();
                if (body && body.detail) detail = body.detail;
            } catch (e) { }
            throw new Error(detail);
        }
        const data = await resp.json();
        if (started !== generation && !(extraOptions && extraOptions.keepalive)) {
            if (method === 'POST' && path.endsWith('/live') && data.session_id) {
                await send('DELETE', '/live/' + encodeURIComponent(data.session_id), null, {keepalive: true});
            }
            throw new DOMException('Page changed', 'AbortError');
        }
        if (method !== 'GET' && !path.startsWith('/live') && window.InstantCache && window.InstantCache.invalidate) {
            window.InstantCache.invalidate('cameras:status');
        }
        return data;
    }

    function showError(message) {
        const box = document.getElementById('cameras-error');
        const detail = document.getElementById('cameras-error-detail');
        if (!box || !detail) return;
        detail.textContent = message;
        box.classList.remove('hidden');
    }

    function clearError() {
        const box = document.getElementById('cameras-error');
        if (box) box.classList.add('hidden');
    }

    function setStatusText(id, value) {
        const el = document.getElementById(id);
        if (el) el.textContent = value;
    }

    function modeLabel(mode) {
        const card = document.querySelector(
            '.mode-radio-card[data-mode="' + CSS.escape(mode) + '"] strong'
        );
        return card ? card.textContent.trim() : mode;
    }

    function modeSourceLabel(source) {
        if (source === 'override') {
            return _('admin.cameras.sourceOverride', 'Set on this page');
        }
        if (source === 'system.conf') {
            return _('admin.cameras.sourceConf', 'From system.conf');
        }
        return _('admin.cameras.sourceDefault', 'Default');
    }

    function selectModeCard(mode) {
        document.querySelectorAll('.mode-radio-card').forEach((card) => {
            card.classList.toggle('selected', card.dataset.mode === mode);
        });
        const radio = document.querySelector(
            'input[name="camera-mode"][value="' + CSS.escape(mode) + '"]'
        );
        if (radio) radio.checked = true;
    }

    function applyStatus(data, meta) {
        if (!data) return;
        currentMode = data.mode;
        serviceReady = data.service_ready === true;
        setStatusText('cameras-stat-mode', modeLabel(data.mode));
        setStatusText('cameras-stat-source', modeSourceLabel(data.mode_source));
        setStatusText('cameras-stat-cameras', String(data.camera_count));
        setStatusText('cameras-stat-recorders', String(data.recorder_count));

        selectModeCard(data.mode);
        updateAvailability();
        setStatusText('cameras-runtime',
            (serviceReady ? _('admin.cameras.ready', 'Camera service ready')
                : _('admin.cameras.unavailable', 'Camera service unavailable'))
            + ' - TCP: ' + (data.pinhole_ports || []).join(', ')
            + ' - ' + _('admin.cameras.gridLimit', 'Preview limit') + ': ' + data.grid_max
            + ' - ' + _('admin.cameras.interval', 'Snapshot interval') + ': ' + data.snapshot_interval_sec + ' s'
            + ' - ' + _('admin.cameras.recDiscovery', 'Recorder discovery') + ': '
            + (data.recorder_discovery_enabled ? _('common.enabled', 'Enabled') : _('common.disabled', 'Disabled')));

        const gridSection = document.getElementById('cameras-grid-section');
        if (gridSection) gridSection.hidden = (data.mode !== 'preview');

        const warn = document.getElementById('cameras-no-recorder');
        if (warn) {
            warn.hidden = !(data.mode !== 'disabled' && data.camera_count > 0 && data.recorder_count === 0);
        }
        if (window.PageFreshness) window.PageFreshness.markFrom(meta);
    }

    async function refreshStatus() {
        try {
            const data = await send('GET', '/status', null, { signal: pageSignal });
            applyStatus(data);
            if (window.InstantCache) {
                window.InstantCache.store('cameras:status', data);
            }
            if (data.mode !== 'preview' && liveSessionId) await closeLive();
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            if (window.PageFreshness) window.PageFreshness.markFailed();
            showError(_('admin.cameras.statusFailed', 'Could not load camera status')
                + ': ' + err.message);
            currentMode = null;
            serviceReady = false;
            updateAvailability();
            setStatusText('cameras-stat-mode', _('admin.cameras.unknown', 'Unknown'));
            return false;
        }
        return true;
    }

    function updateAvailability() {
        document.querySelectorAll('input[name="camera-mode"]').forEach(r => { r.disabled = modeBusy || !serviceReady; });
        const discover = document.getElementById('cameras-discover-btn');
        if (discover) discover.disabled = !serviceReady || !currentMode || currentMode === 'disabled';
        document.querySelectorAll('[data-camera-probe]').forEach(b => { b.disabled = !serviceReady || currentMode !== 'preview'; });
    }

    async function setMode(mode) {
        if (modeBusy) return;
        modeBusy = true;
        clearError();
        updateAvailability();
        try {
            const data = await send('POST', '/mode', { mode: mode });
            await refreshStatus();
            await refreshDevices();
            await refreshGrid();
            if (!data.success) showError(data.message);
        } catch (err) {
            if (err.name === 'AbortError') return;
            await refreshStatus();
            showError(_('admin.cameras.modeFailed', 'Mode change failed')
                + ': ' + err.message);
        } finally {
            modeBusy = false;
            updateAvailability();
        }
    }

    function deviceRow(device) {
        const tr = document.createElement('tr');
        tr.classList.toggle('is-camera', !!device.camera_target);
        tr.classList.toggle('is-recorder', !!device.camera_recorder);

        const nameTd = document.createElement('td');
        nameTd.textContent = device.device_name || device.device_mac;
        const macLabel = document.createElement('small');
        macLabel.textContent = device.device_mac;
        nameTd.appendChild(macLabel);
        if (!device.is_active) {
            const inactive = document.createElement('small');
            inactive.textContent = _('admin.cameras.inactiveAssignment', 'Inactive assignment');
            nameTd.appendChild(inactive);
        }
        tr.appendChild(nameTd);

        const recognitionTd = document.createElement('td');
        const recognition = document.createElement('div');
        recognition.className = 'camera-recognition';
        const brand = document.createElement('span');
        brand.textContent = [device.manufacturer || _('admin.cameras.brandUnknown', 'Brand unknown'), device.model].filter(Boolean).join(' · ');
        recognition.appendChild(brand);
        const type = document.createElement('small');
        type.textContent = _('admin.cameras.detectedType', 'Detected type') + ': '
            + _('devicePicker.type.' + (device.detected_type || 'unknown'),
                device.detected_type && device.detected_type !== 'unknown' ? device.detected_type : _('admin.cameras.unknown', 'Unknown'));
        recognition.appendChild(type);
        const source = document.createElement('small');
        source.textContent = device.manufacturer_source === 'onvif'
            ? _('admin.cameras.identityOnvif', 'Brand/model reported by ONVIF')
            : device.manufacturer_source === 'device_identity'
                ? _('admin.cameras.identityNetwork', 'Brand from network identification (may be approximate)')
                : _('admin.cameras.identityMissing', 'Brand not confirmed');
        recognition.appendChild(source);
        if (device.probed_at) {
            const date = document.createElement('small');
            const parsed = new Date(device.probed_at);
            if (!Number.isNaN(parsed.getTime())) date.textContent = _('admin.cameras.lastProbe', 'Last probe') + ': ' + parsed.toLocaleString();
            recognition.appendChild(date);
        }
        recognitionTd.appendChild(recognition);
        tr.appendChild(recognitionTd);

        const zoneTd = document.createElement('td');
        zoneTd.textContent = device.zone_name || device.zone_id;
        zoneTd.title = device.zone_id;
        tr.appendChild(zoneTd);

        const ipTd = document.createElement('td');
        ipTd.textContent = device.current_ip || '-';
        tr.appendChild(ipTd);

        const internetTd = document.createElement('td');
        internetTd.textContent = device.zone_internet_access === true ? _('admin.cameras.zoneInternetYes', 'Allowed by zone')
            : device.zone_internet_access === false ? _('admin.cameras.zoneInternetNo', 'Blocked by zone')
                : _('admin.cameras.unknown', 'Unknown');
        tr.appendChild(internetTd);

        const camTd = document.createElement('td');
        camTd.className = 'cameras-col-flag';
        const camBox = document.createElement('input');
        camBox.type = 'checkbox';
        camBox.checked = device.camera_target;
        camBox.setAttribute('aria-label',
            _('admin.cameras.isCamera', 'This device is a camera'));
        camTd.appendChild(camBox);
        tr.appendChild(camTd);

        const recTd = document.createElement('td');
        recTd.className = 'cameras-col-flag';
        const recBox = document.createElement('input');
        recBox.type = 'checkbox';
        recBox.checked = device.camera_recorder;
        recBox.setAttribute('aria-label',
            _('admin.cameras.isRecorder', 'This device is my recorder'));
        recTd.appendChild(recBox);
        tr.appendChild(recTd);

        async function save(changed) {
            camBox.disabled = recBox.disabled = true;
            clearError();
            if (changed === 'camera' && camBox.checked) recBox.checked = false;
            if (changed === 'recorder' && recBox.checked) camBox.checked = false;
            try {
                const result = await send('PUT',
                    '/devices/' + encodeURIComponent(device.device_mac) + '/capability',
                    { camera_target: camBox.checked, camera_recorder: recBox.checked });
                await refreshStatus();
                await refreshDevices();
                await refreshGrid();
                if (!result.success) showError(result.message);
            } catch (err) {
                if (err.name === 'AbortError') return;
                camBox.checked = device.camera_target;
                recBox.checked = device.camera_recorder;
                showError(_('admin.cameras.flagFailed', 'Could not update this device')
                    + ': ' + err.message);
            } finally {
                camBox.disabled = recBox.disabled = false;
            }
        }

        camBox.addEventListener('change', () => save('camera'));
        recBox.addEventListener('change', () => save('recorder'));

        const actionTd = document.createElement('td');
        actionTd.className = 'cameras-col-action';
        const webButton = document.createElement('button');
        webButton.type = 'button';
        webButton.className = 'btn btn-secondary btn-sm';
        webButton.textContent = _('admin.cameras.checkWeb', 'Check web panel');
        webButton.disabled = !device.current_ip;
        const webResult = document.createElement('span');
        webResult.className = 'cameras-web-result';
        webResult.setAttribute('role', 'status');
        webButton.addEventListener('click', async () => {
            deviceActionBusy += 1;
            webButton.disabled = true;
            webResult.textContent = _('admin.cameras.checkingWeb', 'Checking the current device address…');
            try {
                const result = await send('POST', '/' + encodeURIComponent(device.device_mac) + '/web-panel');
                webResult.textContent = result.message || '';
                if (result.success && result.url) {
                    const url = new URL(result.url);
                    const expectedHost = new URL('http://' + (device.current_ip.includes(':')
                        ? '[' + device.current_ip + ']' : device.current_ip)).hostname;
                    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password
                        || url.hostname !== expectedHost) return;
                    const link = document.createElement('a');
                    link.href = url.href;
                    link.target = '_blank';
                    link.rel = 'noopener noreferrer';
                    link.className = 'btn btn-secondary btn-sm';
                    link.textContent = _('admin.cameras.openWeb', 'Open device web panel');
                    verifiedWebPanels.set(device.device_mac + '|' + device.current_ip, url.href);
                    webButton.replaceWith(link);
                }
            } catch (err) { if (err.name !== 'AbortError') webResult.textContent = err.message; }
            finally { webButton.disabled = false; deviceActionBusy -= 1; }
        });
        const knownPanel = verifiedWebPanels.get(device.device_mac + '|' + device.current_ip);
        if (knownPanel) {
            const link = document.createElement('a');
            link.href = knownPanel;
            link.target = '_blank';
            link.rel = 'noopener noreferrer';
            link.className = 'btn btn-secondary btn-sm';
            link.textContent = _('admin.cameras.openWeb', 'Open device web panel');
            actionTd.appendChild(link);
        } else actionTd.appendChild(webButton);
        if (device.camera_target) {
            const credBtn = document.createElement('button');
            credBtn.type = 'button';
            credBtn.className = 'btn btn-secondary btn-sm';
            credBtn.textContent = _('admin.cameras.credentialsAction', 'Preview credentials');
            credBtn.title = _('admin.cameras.signInHint',
                'Put this camera into the sign-in form');
            credBtn.addEventListener('click', () => prefillCredentialForm(device));
            actionTd.appendChild(credBtn);

            const probeBtn = document.createElement('button');
            probeBtn.type = 'button';
            probeBtn.className = 'btn btn-secondary btn-sm';
            probeBtn.textContent = _('admin.cameras.probe', 'Probe');
            probeBtn.dataset.cameraProbe = '';
            probeBtn.disabled = !serviceReady || currentMode !== 'preview';
            probeBtn.title = _('admin.cameras.probeHint', 'Requires preview mode and a discovery result');
            probeBtn.addEventListener('click', async () => {
                probeBtn.disabled = true;
                probeBtn.textContent = _('admin.cameras.probing', 'Probing...');
                try {
                    const result = await send('POST',
                        '/' + encodeURIComponent(device.device_mac) + '/probe');
                    if (!result.success) showError(result.message);
                    await refreshDevices();
                    await refreshGrid();
                } catch (err) {
                    showError(_('admin.cameras.probeFailed', 'Probe failed')
                        + ': ' + err.message);
                } finally {
                    updateAvailability();
                    probeBtn.textContent = _('admin.cameras.probe', 'Probe');
                }
            });
            actionTd.appendChild(probeBtn);
        }
        actionTd.appendChild(webResult);
        tr.appendChild(actionTd);
        const headings = document.querySelectorAll('#cameras-devices-table th');
        Array.from(tr.children).forEach((td, index) => { td.dataset.label = headings[index]?.textContent.trim() || ''; });

        return tr;
    }

    async function refreshDevices() {
        const tbody = document.getElementById('cameras-devices-body');
        if (!tbody) return;
        try {
            const data = await send('GET', '/devices?include_candidates=true', null,
                { signal: pageSignal });
            tbody.textContent = '';
            if (!data.devices.length) {
                const tr = document.createElement('tr');
                const td = document.createElement('td');
                td.colSpan = 8;
                td.className = 'empty-state';
                td.textContent = _('admin.cameras.noDevices',
                    'No assigned devices available. Add devices to a zone first.');
                tr.appendChild(td);
                tbody.appendChild(tr);
                return;
            }
            data.devices.forEach((d) => tbody.appendChild(deviceRow(d)));
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            showError(_('admin.cameras.devicesFailed', 'Could not load devices')
                + ': ' + err.message);
        }
    }

    async function runDiscovery() {
        clearError();
        const btn = document.getElementById('cameras-discover-btn');
        if (btn) {
            btn.disabled = true;
            btn.textContent = _('admin.cameras.searching', 'Searching...');
        }
        try {
            const data = await send('POST', '/discover');
            setStatusText('cameras-discover-result',
                _('admin.cameras.candidatesFound', 'Camera candidates found (roles unchanged)') + ': ' + data.found);
            const results = document.getElementById('cameras-discovery-results');
            if (results) {
                results.textContent = '';
                (data.cameras || []).forEach(camera => {
                    const item = document.createElement('li');
                    item.textContent = [camera.name || camera.mac, camera.ip || '—',
                        (camera.evidence || []).join(', ')].join(' · ');
                    results.appendChild(item);
                });
                results.hidden = !(data.cameras || []).length;
            }
            await refreshDevices();
            await refreshGrid();
        } catch (err) {
            showError(_('admin.cameras.discoverFailed', 'Search failed')
                + ': ' + err.message);
        } finally {
            if (btn) {
                updateAvailability();
                btn.textContent = _('admin.cameras.search', 'Search for cameras');
            }
        }
    }

    async function prefillCredentialForm(device) {
        const macEl = document.getElementById('cameras-cred-mac');
        const userEl = document.getElementById('cameras-cred-user');
        if (!macEl) return;
        macEl.value = device.device_mac;
        document.getElementById('cameras-cred-pass').value = '';
        userEl.value = '';
        setStatusText('cameras-cred-result', '');
        macEl.scrollIntoView({ block: 'center', behavior: 'smooth' });
        if (userEl) userEl.focus({ preventScroll: true });
        await loadCredentialStatus();
    }

    async function loadCredentialStatus() {
        const mac = document.getElementById('cameras-cred-mac').value.trim().toLowerCase();
        const remove = document.getElementById('cameras-cred-delete');
        if (remove) remove.disabled = true;
        if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) return;
        try {
            const data = await send('GET', '/' + encodeURIComponent(mac) + '/credentials', null, {signal: pageSignal});
            if (document.getElementById('cameras-cred-mac').value.trim().toLowerCase() !== mac) return;
            document.getElementById('cameras-cred-user').value = data.username || '';
            document.getElementById('cameras-cred-pass').value = '';
            if (remove) remove.disabled = !data.configured;
            setStatusText('cameras-cred-result', data.configured
                ? _('admin.cameras.credConfigured', 'Sign-in details are saved; password is never returned.')
                : _('admin.cameras.credMissing', 'No saved sign-in details.'));
        } catch (err) { if (err.name !== 'AbortError') showError(err.message); }
    }

    async function deleteCredential() {
        const mac = document.getElementById('cameras-cred-mac').value.trim().toLowerCase();
        if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) return;
        const remove = document.getElementById('cameras-cred-delete');
        remove.disabled = true;
        try {
            await send('DELETE', '/' + encodeURIComponent(mac) + '/credentials');
            await loadCredentialStatus();
        } catch (err) { if (err.name !== 'AbortError') showError(err.message); }
    }

    async function saveCredential(event) {
        if (event) event.preventDefault();
        const form = document.getElementById('cameras-cred-form');
        const macEl = document.getElementById('cameras-cred-mac');
        const userEl = document.getElementById('cameras-cred-user');
        const passEl = document.getElementById('cameras-cred-pass');
        if (!macEl || !userEl || !passEl) return;
        if (form && !form.reportValidity()) return;
        const saveBtn = document.getElementById('cameras-cred-save');
        if (saveBtn) saveBtn.disabled = true;
        try {
            await send('PUT',
                '/' + encodeURIComponent(macEl.value.trim().toLowerCase()) + '/credentials',
                { username: userEl.value, password: passEl.value });
            passEl.value = '';
            setStatusText('cameras-cred-result',
                _('admin.cameras.credSaved', 'Sign-in details saved.'));
            await refreshGrid();
            document.getElementById('cameras-cred-delete').disabled = false;
        } catch (err) {
            showError(_('admin.cameras.credFailed', 'Could not save sign-in details')
                + ': ' + err.message);
        } finally {
            if (saveBtn) saveBtn.disabled = false;
        }
    }

    function tileNode(tile) {
        const card = document.createElement('div');
        card.className = 'camera-tile card-glass';
        card.dataset.mac = tile.device_mac;

        const img = document.createElement('img');
        img.className = 'camera-tile-image';
        img.alt = _('admin.cameras.tileAlt', 'Latest picture from') + ' '
            + (tile.name || tile.device_mac);
        img.addEventListener('error', () => {
            img.hidden = true;
            const meta = card.querySelector('.camera-tile-meta');
            if (meta) meta.textContent = _('admin.cameras.frameFailed', 'Picture unavailable. The cached image may be stale.');
        });
        img.addEventListener('load', () => { img.hidden = false; });
        img.hidden = !tile.has_frame;
        card.appendChild(img);

        const caption = document.createElement('div');
        caption.className = 'camera-tile-caption';

        const title = document.createElement('strong');
        title.textContent = tile.name || tile.device_mac;
        caption.appendChild(title);

        const meta = document.createElement('span');
        meta.className = 'camera-tile-meta';
        if (tile.probe_error) {
            meta.textContent = tile.probe_error;
            meta.classList.add('is-error');
        } else {
            const parts = [];
            if (tile.vendor) parts.push(tile.vendor);
            if (tile.model) parts.push(tile.model);
            if (tile.encodings && tile.encodings.length) {
                parts.push(tile.encodings.join('/'));
            }
            if (tile.frame_age_sec !== null && tile.frame_age_sec !== undefined) {
                parts.push(_('admin.cameras.frameAge', 'Image age') + ': ' + Math.round(tile.frame_age_sec) + ' s');
            }
            if (!tile.has_frame) parts.push(_('admin.cameras.noFrame', 'No image received yet'));
            parts.push(tile.live_transport === 'snapshot_burst' ? _('admin.cameras.snapshots', 'Snapshot sequence')
                : tile.live_transport === 'mjpeg' ? 'MJPEG' : _('admin.cameras.noTransport', 'No verified preview transport'));
            meta.textContent = parts.join(' - ');
        }
        caption.appendChild(meta);

        if (tile.live_transport !== 'none') {
            const liveBtn = document.createElement('button');
            liveBtn.type = 'button';
            liveBtn.className = 'btn btn-primary btn-sm';
            liveBtn.textContent = _('admin.cameras.watch', 'Watch live');
            liveBtn.addEventListener('click', () => openLive(tile));
            caption.appendChild(liveBtn);
        } else {
            const note = document.createElement('span');
            note.className = 'camera-tile-meta';
            note.textContent = _('admin.cameras.noLive',
                'No live view available from this camera.');
            caption.appendChild(note);
        }

        card.appendChild(caption);
        return card;
    }

    async function refreshGrid() {
        const host = document.getElementById('cameras-grid');
        if (!host || gridBusy || currentMode !== 'preview' || document.hidden) return;
        gridBusy = true;
        try {
            const data = await send('GET', '/grid', null, { signal: pageSignal });
            if (data.mode !== 'preview') {
                host.textContent = '';
                return;
            }
            if (!data.tiles.length) {
                host.textContent = '';
                const empty = document.createElement('p');
                empty.className = 'empty-state';
                empty.textContent = _('admin.cameras.noTiles',
                    'Mark a device as a camera to see it here.');
                host.appendChild(empty);
            } else {
                const existing = new Map(Array.from(host.querySelectorAll('.camera-tile')).map(card => [card.dataset.mac, card]));
                host.querySelectorAll('.empty-state').forEach(el => el.remove());
                data.tiles.forEach(tile => {
                    const old = existing.get(tile.device_mac);
                    const next = tileNode(tile);
                    if (old && old.dataset.transport === tile.live_transport) {
                        const img = old.querySelector('img');
                        if (tile.has_frame) img.src = apiBase + '/' + encodeURIComponent(tile.device_mac) + '/frame?t=' + Date.now();
                        else { img.removeAttribute('src'); img.hidden = true; }
                        const meta = old.querySelector('.camera-tile-meta');
                        const nextMeta = next.querySelector('.camera-tile-meta');
                        meta.textContent = nextMeta.textContent;
                        meta.className = nextMeta.className;
                        existing.delete(tile.device_mac);
                    } else {
                        next.dataset.transport = tile.live_transport;
                        if (tile.has_frame) next.querySelector('img').src = apiBase + '/' + encodeURIComponent(tile.device_mac) + '/frame?t=' + Date.now();
                        if (old) old.replaceWith(next); else host.appendChild(next);
                        existing.delete(tile.device_mac);
                    }
                });
                existing.forEach(card => card.remove());
            }
            const truncNote = document.getElementById('cameras-truncated');
            if (truncNote) truncNote.hidden = !data.truncated;
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            showError(_('admin.cameras.gridFailed', 'Could not load the camera grid')
                + ': ' + err.message);
        } finally {
            gridBusy = false;
        }
    }

    function startGridTimer() {
        stopGridTimer();
        gridTimer = setInterval(refreshGrid, 3000);
    }

    function stopGridTimer() {
        if (gridTimer) {
            clearInterval(gridTimer);
            gridTimer = null;
        }
    }

    async function openLive(tile) {
        if (liveBusy) return;
        liveBusy = true;
        await closeLive();
        try {
            const data = await send('POST',
                '/' + encodeURIComponent(tile.device_mac) + '/live');
            if (!data.success) {
                showError(data.message);
                return;
            }
            liveSessionId = data.session_id;

            const panel = document.getElementById('cameras-live-panel');
            const img = document.getElementById('cameras-live-image');
            const label = document.getElementById('cameras-live-label');
            if (panel) panel.hidden = false;
            if (label) {
                label.textContent = (tile.name || tile.device_mac)
                    + ' (' + data.transport + ')';
            }
            if (img) {
                img.hidden = false;
                img.onerror = async () => {
                    await closeLive();
                    showError(_('admin.cameras.streamFailed', 'Live preview stopped: no image stream is available.'));
                };
                img.alt = _('admin.cameras.liveAlt', 'Live view of') + ' '
                    + (tile.name || tile.device_mac);
                img.src = apiBase + '/live/' + encodeURIComponent(liveSessionId)
                    + '/stream';
            }

            startKeepalive();
        } catch (err) {
            if (err.name === 'AbortError') return;
            showError(_('admin.cameras.liveFailed', 'Could not open the live view')
                + ': ' + err.message);
        } finally {
            liveBusy = false;
        }
    }

    function startKeepalive() {
        stopKeepalive();
        keepaliveTimer = setInterval(async () => {
            if (!liveSessionId) return;
            try {
                const data = await send('POST',
                    '/live/' + encodeURIComponent(liveSessionId) + '/keepalive');
                if (!data.success) await closeLive();
            } catch (e) {
                await closeLive();
            }
        }, 5000);
    }

    function stopKeepalive() {
        if (keepaliveTimer) {
            clearInterval(keepaliveTimer);
            keepaliveTimer = null;
        }
    }

    async function closeLive() {
        stopKeepalive();
        const sessionId = liveSessionId;
        liveSessionId = null;

        const panel = document.getElementById('cameras-live-panel');
        const img = document.getElementById('cameras-live-image');
        if (img) { img.onerror = null; img.removeAttribute('src'); }
        if (panel) panel.hidden = true;

        if (!sessionId) return;
        try {
            await send('DELETE', '/live/' + encodeURIComponent(sessionId), null,
                { keepalive: true });
        } catch (e) {
        }
    }

    function init(ctx) {
        generation += 1;
        currentMode = null;
        serviceReady = false;
        gridBusy = false;
        pageSignal = ctx && ctx.signal ? ctx.signal : null;

        document.querySelectorAll('input[name="camera-mode"]').forEach((radio) => {
            radio.addEventListener('change', (ev) => {
                if (!ev.target.checked) return;
                selectModeCard(ev.target.value);
                setMode(ev.target.value);
            });
        });

        const discoverBtn = document.getElementById('cameras-discover-btn');
        if (discoverBtn) discoverBtn.addEventListener('click', runDiscovery);

        const credForm = document.getElementById('cameras-cred-form');
        if (credForm) credForm.addEventListener('submit', saveCredential);

        const closeBtn = document.getElementById('cameras-live-close');
        if (closeBtn) closeBtn.addEventListener('click', closeLive);

        window.addEventListener('pagehide', closeLive);
        document.addEventListener('visibilitychange', visibilityChanged);
        document.getElementById('cameras-cred-mac')?.addEventListener('change', loadCredentialStatus);
        document.getElementById('cameras-cred-delete')?.addEventListener('click', deleteCredential);
        document.getElementById('cameras-refresh')?.addEventListener('click', () => { clearError(); refreshAll(); });

        if (window.InstantCache) {
            window.InstantCache.hydrate('cameras:status', applyStatus);
        }
        updateAvailability();
        refreshAll();
        startGridTimer();
        refreshTimer = setInterval(() => { if (!document.hidden && !modeBusy) refreshAll(); }, 15000);
    }

    function refreshAll() {
        if (refreshInFlight) return refreshInFlight;
        const started = generation;
        const pending = (async () => {
            const [ok] = await Promise.all([
                refreshStatus(),
                deviceActionBusy ? Promise.resolve() : refreshDevices(),
            ]);
            if (started !== generation) return;
            if (ok) await refreshGrid();
            if (started === generation && ok && document.getElementById('cameras-error')?.classList.contains('hidden') && window.PageFreshness) window.PageFreshness.mark();
        })();
        refreshInFlight = pending;
        pending.finally(() => {
            if (refreshInFlight === pending) refreshInFlight = null;
        }).catch(() => {});
        return pending;
    }

    function visibilityChanged() {
        if (document.hidden) { stopGridTimer(); closeLive(); }
        else { refreshAll(); startGridTimer(); }
    }

    function teardown() {
        generation += 1;
        refreshInFlight = null;
        window.removeEventListener('pagehide', closeLive);
        document.removeEventListener('visibilitychange', visibilityChanged);
        clearInterval(refreshTimer);
        refreshTimer = null;
        stopGridTimer();
        closeLive();
    }

    if (typeof window.registerPageBootstrap === 'function') {
        window.registerPageBootstrap('cameras', init, teardown);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
