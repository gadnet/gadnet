(function () {
    'use strict';

    const API = '/admin/api';
    const MODAL_ID = 'device-enrol-modal';
    const POLL_MS = 4000;

    function tr(key, fallback, params) {
        if (typeof window.t === 'function') return window.t(key, fallback, params);
        let text = fallback;
        Object.entries(params || {}).forEach(([k, v]) => {
            text = text.replace('{' + k + '}', String(v));
        });
        return text;
    }

    function readCsrfToken() {
        const cookie = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)
            || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
        if (cookie) return decodeURIComponent(cookie[1]);
        const input = document.getElementById('csrf-token');
        return input ? input.value : '';
    }

    function el(tag, attrs, children) {
        const node = document.createElement(tag);
        Object.entries(attrs || {}).forEach(([k, v]) => {
            if (v === null || v === undefined || v === false) return;
            if (k === 'text') node.textContent = v;
            else if (k === 'class') node.className = v;
            else node.setAttribute(k, v === true ? '' : String(v));
        });
        (children || []).forEach((c) => { if (c) node.appendChild(c); });
        return node;
    }

    async function request(method, path, payload) {
        const headers = { Accept: 'application/json' };
        const token = readCsrfToken();
        if (token) headers['X-CSRF-Token'] = token;
        const options = { method, credentials: 'same-origin', headers };
        if (payload !== undefined) {
            headers['Content-Type'] = 'application/json';
            options.body = JSON.stringify(payload);
        }
        const resp = await fetch(API + path, options);
        let body = null;
        try { body = await resp.json(); } catch (e) { }
        if (!resp.ok) {
            const detail = (body && body.detail) || {};
            const err = new Error(
                (typeof detail === 'string' ? detail : detail.message) || ('HTTP ' + resp.status)
            );
            err.status = resp.status;
            err.stepUp = !!detail.step_up_required;
            err.username = detail.username;
            throw err;
        }
        return body;
    }

    async function confirmWithPasskey(username) {
        const WA = window.WebAuthnUtils;
        if (!WA || !WA.isSupported() || !username) {
            throw new Error(tr('credentials.deviceEnrol.stepUpUnsupported',
                'This browser cannot confirm with a passkey. Sign in again, then retry.'));
        }
        const failed = tr('credentials.deviceEnrol.stepUpFailed',
            'The passkey confirmation did not succeed. Try again.');
        const begin = await fetch('/auth/webauthn/authenticate/begin?username=' + encodeURIComponent(username), {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
        });
        if (!begin.ok) throw new Error(failed);
        const data = await begin.json();
        const publicKey = data.options || data;
        WA.prepareAuthenticationOptions(publicKey);
        const credential = await navigator.credentials.get({ publicKey });
        const done = await fetch('/auth/webauthn/authenticate/complete', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(WA.processAuthenticationResponse(credential)),
        });
        const result = await done.json().catch(() => ({}));
        if (!done.ok || !result.success) throw new Error(failed);
    }

    function reasonText(reason) {
        switch (reason) {
            case 'not_admin_zone':
                return tr('credentials.deviceEnrol.reasonZone',
                    'Not in the admin zone. Move it there on the Devices page first.');
            case 'offline':
                return tr('credentials.deviceEnrol.reasonOffline', 'Not connected to the router right now.');
            case 'this_device':
                return tr('credentials.deviceEnrol.reasonHere',
                    'The device you are using. Use Add New Device instead.');
            default:
                return '';
        }
    }

    class DeviceEnrol {
        constructor(manager, host) {
            this.manager = manager;
            this.host = host;
            this.modal = null;
            this.body = null;
            this.pollTimer = null;
            this.countdownTimer = null;
            this.knownIds = new Set();
        }

        open() {
            this._ensureModal();
            this.modal.style.display = 'flex';
            this._loadDevices();
        }

        close() {
            this._stopTimers();
            if (this.body) this.body.replaceChildren();
            if (this.modal) this.modal.style.display = 'none';
        }

        _stopTimers() {
            if (this.pollTimer) clearInterval(this.pollTimer);
            if (this.countdownTimer) clearInterval(this.countdownTimer);
            this.pollTimer = null;
            this.countdownTimer = null;
        }

        _ensureModal() {
            if (this.modal && this.modal.isConnected) return;
            const closeBtn = el('button', {
                type: 'button',
                class: 'modal-close',
                'aria-label': tr('common.close', 'Close'),
                text: '×',
            });
            closeBtn.addEventListener('click', () => this.close());
            this.body = el('div', { class: 'modal-body device-enrol-body' });
            this.modal = el('div', {
                id: MODAL_ID,
                class: 'modal',
                role: 'dialog',
                'aria-modal': 'true',
                'aria-labelledby': MODAL_ID + '-title',
            }, [
                el('div', { class: 'modal-content' }, [
                    el('div', { class: 'modal-header' }, [
                        el('h3', {
                            id: MODAL_ID + '-title',
                            text: tr('credentials.deviceEnrol.title', 'Add a passkey on another of my devices'),
                        }),
                        closeBtn,
                    ]),
                    this.body,
                ]),
            ]);
            this.modal.style.display = 'none';
            this.modal.addEventListener('keydown', (e) => { if (e.key === 'Escape') this.close(); });
            this.host.appendChild(this.modal);
        }

        _status(text, kind) {
            return el('p', { class: 'device-enrol-status' + (kind ? ' ' + kind : ''), role: 'status', text });
        }

        async _loadDevices() {
            this._stopTimers();
            this.body.replaceChildren(this._status(tr('credentials.deviceEnrol.loading', 'Loading your devices...')));
            let data;
            try {
                data = await request('GET', '/webauthn/enrol-devices');
            } catch (e) {
                this.body.replaceChildren(this._status(e.message, 'error'));
                return;
            }
            const devices = (data && data.devices) || [];
            const intro = el('p', {
                class: 'description',
                text: tr('credentials.deviceEnrol.intro',
                    'Pick the device that should hold the passkey. The setup code works only on that device, for {minutes} minutes.',
                    { minutes: Math.round(((data && data.ttl_seconds) || 600) / 60) }),
            });
            if (!devices.length) {
                this.body.replaceChildren(intro, this._status(tr('credentials.deviceEnrol.none',
                    'You own no devices yet. On the Devices page set yourself as the owner of the device, and put it in the admin zone.')));
                return;
            }
            const list = el('ul', { class: 'device-enrol-list' });
            devices.forEach((d) => {
                const button = el('button', {
                    type: 'button',
                    class: 'btn ' + (d.eligible ? 'btn-primary' : 'btn-secondary'),
                    disabled: !d.eligible,
                    text: tr('credentials.deviceEnrol.choose', 'Make setup code'),
                });
                button.addEventListener('click', () => this._issue(d));
                list.appendChild(el('li', { class: 'device-enrol-item' + (d.eligible ? '' : ' disabled') }, [
                    el('div', { class: 'device-enrol-info' }, [
                        el('strong', { text: d.name }),
                        el('span', { class: 'device-enrol-zone', text: d.zone_name || d.zone || '' }),
                        d.eligible ? null : el('span', { class: 'device-enrol-reason', text: reasonText(d.reason) }),
                    ]),
                    button,
                ]));
            });
            this.body.replaceChildren(intro, list);
        }

        async _issue(device, retried) {
            this.body.replaceChildren(this._status(tr('credentials.deviceEnrol.making', 'Making the setup code...')));
            try {
                const link = await request('POST', '/webauthn/device-enrol-link', { mac: device.mac });
                await this._rememberCredentials();
                this._showCode(device, link);
            } catch (e) {
                if (e.stepUp && !retried) {
                    this._askStepUp(device, e.username);
                    return;
                }
                this.body.replaceChildren(this._status(e.message, 'error'), this._backButton());
            }
        }

        _askStepUp(device, username) {
            const confirm = el('button', {
                type: 'button',
                class: 'btn btn-primary',
                text: tr('credentials.deviceEnrol.stepUpButton', 'Confirm with passkey'),
            });
            confirm.addEventListener('click', async () => {
                confirm.disabled = true;
                try {
                    await confirmWithPasskey(username);
                } catch (e) {
                    this.body.replaceChildren(this._status(e.message, 'error'), this._backButton());
                    return;
                }
                this._issue(device, true);
            });
            this.body.replaceChildren(
                this._status(tr('credentials.deviceEnrol.stepUp',
                    'Adding a passkey on another device needs a fresh confirmation. Confirm with your passkey.')),
                el('div', { class: 'form-actions' }, [confirm, this._backButton()]),
            );
        }

        _backButton() {
            const back = el('button', {
                type: 'button',
                class: 'btn btn-secondary',
                text: tr('credentials.deviceEnrol.back', 'Back to my devices'),
            });
            back.addEventListener('click', () => this._loadDevices());
            return back;
        }

        _showCode(device, link) {
            const qr = el('div', { class: 'device-enrol-qr', 'aria-hidden': 'true' });
            if (typeof QRCode !== 'undefined') {
                new QRCode(qr, {
                    text: link.enrol_guided_url,
                    width: 220,
                    height: 220,
                    colorDark: '#000000',
                    colorLight: '#ffffff',
                    correctLevel: QRCode.CorrectLevel.M,
                });
            }
            const countdown = el('p', { class: 'device-enrol-expiry' });
            const expires = new Date(link.expires_at).getTime();
            const tick = () => {
                const left = Math.max(0, Math.round((expires - Date.now()) / 1000));
                countdown.textContent = left > 0
                    ? tr('credentials.deviceEnrol.expiresIn', 'The code expires in {time}.',
                        { time: Math.floor(left / 60) + ':' + String(left % 60).padStart(2, '0') })
                    : tr('credentials.deviceEnrol.expired', 'The code has expired. Make a new one.');
                if (left <= 0) this._stopTimers();
            };
            tick();
            this.countdownTimer = setInterval(tick, 1000);

            const url = el('input', {
                type: 'text',
                class: 'form-input',
                readonly: true,
                value: link.enrol_guided_url,
                'aria-label': tr('credentials.deviceEnrol.linkLabel', 'Setup link'),
            });
            this.body.replaceChildren(
                el('p', {
                    text: tr('credentials.deviceEnrol.scan',
                        'On {device}, scan this code with the camera (or open the link). It opens the router setup page; create the passkey there.',
                        { device: link.device_name || device.name }),
                }),
                qr,
                url,
                countdown,
                this._status(tr('credentials.deviceEnrol.waiting', 'Waiting for the passkey on the device...')),
                el('div', { class: 'form-actions' }, [this._backButton()]),
            );
            this.pollTimer = setInterval(() => this._checkAdded(device), POLL_MS);
        }

        async _rememberCredentials() {
            try {
                const data = await request('GET', '/credentials');
                this.knownIds = new Set(((data && data.credentials) || []).map((c) => c.credential_id));
            } catch (e) {
                this.knownIds = new Set();
            }
        }

        async _checkAdded(device) {
            let data;
            try {
                data = await request('GET', '/credentials');
            } catch (e) {
                return;
            }
            const added = ((data && data.credentials) || []).find(
                (c) => !this.knownIds.has(c.credential_id) && c.device_mac === device.mac
            );
            if (!added) return;
            this._stopTimers();
            this.body.replaceChildren(
                this._status(tr('credentials.deviceEnrol.done',
                    'Passkey added on {device}. Sign in to the panel from that device with it.',
                    { device: added.device_name || device.name }), 'success'),
                el('div', { class: 'form-actions' }, [this._backButton()]),
            );
            if (this.manager && typeof this.manager.loadCredentials === 'function') {
                this.manager.loadCredentials(true);
            }
        }
    }

    window.GADNET = window.GADNET || {};
    window.GADNET.credentialsDeviceEnrol = {
        attach(manager, host) {
            const flow = new DeviceEnrol(manager, host);
            return () => flow.open();
        },
    };
})();
