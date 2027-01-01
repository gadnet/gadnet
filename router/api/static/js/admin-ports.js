'use strict';

(function () {
    const API = '/admin/api/ports';
    const POLL_MS = 3000;
    const ICONS = '/static/images/icons/24/';

    let timer = null;
    let selectedMac = null;
    let animateChassis = true;
    let last = null;
    let pageSignal = null;
    let topologyRevision = 0;
    let countdownTimer = null;
    let currentSegment = null;

    function segmentValues() {
        return currentSegment ? currentSegment.values() : {};
    }

    function tr(key, fallback, params) {
        let text = fallback;
        if (typeof window.t === 'function') {
            const translated = window.t(key, fallback, params);
            if (translated && translated !== key) return translated;
        }
        if (params) {
            Object.keys(params).forEach((k) => {
                text = text.split('{' + k + '}').join(String(params[k]));
            });
        }
        return text;
    }

    function confirmDialog(message, confirmLabel, titleText) {
        return new Promise((resolve) => {
            const dialog = document.createElement('dialog');
            dialog.className = 'modal ports-confirm-dialog';
            dialog.setAttribute('aria-labelledby', 'ports-confirm-title');
            const content = document.createElement('div');
            content.className = 'modal-content card-glass';
            const header = document.createElement('div');
            header.className = 'modal-header';
            const title = document.createElement('h2');
            title.id = 'ports-confirm-title';
            title.textContent = titleText || tr('ports.confirmTitle', 'Change the internet port?');
            header.appendChild(title);
            const body = document.createElement('div');
            body.className = 'modal-body';
            const text = document.createElement('p');
            text.textContent = message;
            body.appendChild(text);
            const footer = document.createElement('div');
            footer.className = 'modal-footer';
            const cancel = document.createElement('button');
            cancel.type = 'button';
            cancel.className = 'btn btn-secondary';
            cancel.textContent = tr('action.cancel', 'Cancel');
            const ok = document.createElement('button');
            ok.type = 'button';
            ok.className = 'btn btn-primary';
            ok.textContent = confirmLabel;
            footer.append(cancel, ok);
            content.append(header, body, footer);
            dialog.appendChild(content);
            let answer = false;
            ok.addEventListener('click', () => { answer = true; dialog.close(); });
            cancel.addEventListener('click', () => dialog.close());
            dialog.addEventListener('click', (event) => { if (event.target === dialog) dialog.close(); });
            dialog.addEventListener('close', () => { dialog.remove(); resolve(answer); });
            document.body.appendChild(dialog);
            if (typeof dialog.showModal === 'function') dialog.showModal();
            else dialog.setAttribute('open', '');
            cancel.focus();
        });
    }

    function confirmWanChange() {
        return confirmDialog(tr(
            'ports.confirmWan',
            'The network restarts and this page disconnects for up to a minute. Afterwards confirm within {seconds} s, or the change is undone. Continue?',
            { seconds: last ? last.confirm_seconds : 120 }
        ), tr('ports.confirmWanButton', 'Change and restart'));
    }

    function readCsrfToken() {
        const cookie = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)
            || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
        if (cookie) return decodeURIComponent(cookie[1]);
        const input = document.getElementById('csrf-token');
        return input ? input.value : '';
    }

    let stepUpInFlight = null;

    async function confirmWithPasskey(username) {
        const WA = window.WebAuthnUtils;
        if (!WA || !WA.isSupported() || !username) return false;
        const go = await confirmDialog(
            tr('ports.stepUpPrompt', 'Changing a network port needs a fresh confirmation. Confirm with your passkey to save the change.'),
            tr('ports.stepUpButton', 'Confirm with passkey'),
            tr('ports.stepUpTitle', 'Confirm it is you')
        );
        if (!go) return false;
        const begin = await fetch('/auth/webauthn/authenticate/begin?username=' + encodeURIComponent(username), {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
        });
        if (!begin.ok) throw new Error(tr('ports.stepUpFailed', 'The passkey confirmation did not succeed. Try again.'));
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
        if (!done.ok || !result.success) {
            throw new Error(tr('ports.stepUpFailed', 'The passkey confirmation did not succeed. Try again.'));
        }
        return true;
    }

    async function send(method, path, payload, retried) {
        try {
            return await sendOnce(method, path, payload);
        } catch (err) {
            if (!err.stepUp || retried) throw err;
            if (!stepUpInFlight) {
                stepUpInFlight = confirmWithPasskey(err.username).finally(() => { stepUpInFlight = null; });
            }
            let confirmed = false;
            try {
                confirmed = await stepUpInFlight;
            } catch (e) {
                if (e && e.name === 'NotAllowedError') throw err;
                throw e;
            }
            if (!confirmed) throw err;
            return send(method, path, payload, true);
        }
    }

    async function sendOnce(method, path, payload) {
        const headers = { Accept: 'application/json' };
        const token = readCsrfToken();
        if (token) headers['X-CSRF-Token'] = token;
        const options = { method, credentials: 'same-origin', headers };
        if (pageSignal) options.signal = pageSignal;
        if (payload !== undefined) {
            headers['Content-Type'] = 'application/json';
            options.body = JSON.stringify(payload);
        }
        const resp = await fetch(path.startsWith('/admin/') ? path : API + path, options);
        let body = null;
        try { body = await resp.json(); } catch (e) { }
        if (!resp.ok) {
            const detail = body && body.detail;
            const err = new Error(
                (detail && (detail.message || (typeof detail === 'string' ? detail : ''))) || ('HTTP ' + resp.status)
            );
            err.status = resp.status;
            err.code = detail && detail.code;
            err.stepUp = !!(detail && detail.step_up_required);
            err.username = detail && detail.username;
            throw err;
        }
        if (method !== 'GET') {
            topologyRevision++;
            window.InstantCache?.invalidate?.('ports:overview');
            window.InstantCache?.invalidate?.('ports:switches', { storage: 'session' });
        }
        return body;
    }

    function el(tag, attrs, children) {
        const node = document.createElement(tag);
        Object.entries(attrs || {}).forEach(([k, v]) => {
            if (v === null || v === undefined || v === false) return;
            if (k === 'text') node.textContent = v;
            else if (k === 'class') node.className = v;
            else node.setAttribute(k, v === true ? '' : String(v));
        });
        if (tag === 'select') {
            node.classList.add('form-select');
        } else if (tag === 'input' && !['checkbox', 'radio', 'hidden'].includes(node.type)) {
            node.classList.add('form-input');
        }
        (children || []).forEach((c) => { if (c) node.appendChild(c); });
        return node;
    }

    function showError(message) {
        const box = document.getElementById('ports-error');
        const detail = document.getElementById('ports-error-detail');
        if (!box || !detail) return;
        detail.textContent = message;
        box.classList.remove('hidden');
        if (box.scrollIntoView) box.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }

    function clearError() {
        const box = document.getElementById('ports-error');
        if (box) box.classList.add('hidden');
    }

    const NEW_SEGMENT = '__new_segment__';

    function zoneLabel(z, short) {
        const parts = [z.name || z.id];
        if (z.vlan_id) parts.push(tr('ports.zoneVlan', 'VLAN {vid}', { vid: z.vlan_id }));
        if (z.subnet && !short) parts.push(z.subnet);
        return parts.join(' · ');
    }

    function slugify(name) {
        const base = String(name || '').toLowerCase()
            .normalize('NFD').replace(/[\u0300-\u036f]/g, '')
            .replace(/[^a-z0-9]+/g, '_').replace(/^[^a-z]+/, '').replace(/_+$/, '');
        return base.slice(0, 10);
    }

    function segmentForm(port) {
        const input = (id, attrs) => el('input', Object.assign({ id, type: 'text' }, attrs || {}));
        const name = input('ports-seg-name', { maxlength: '64', placeholder: tr('ports.segment.namePlaceholder', 'for example: Cameras') });
        const zoneId = input('ports-seg-id', { maxlength: '10', pattern: '[a-z][a-z0-9_]*' });
        const vid = input('ports-seg-vid', { type: 'number', min: '2', max: '4094' });
        const subnet = input('ports-seg-subnet', { placeholder: '192.168.40.0/24' });
        const start = input('ports-seg-start');
        const end = input('ports-seg-end');
        const internet = el('input', { type: 'checkbox', id: 'ports-seg-internet', checked: true });
        let idTouched = false;
        zoneId.addEventListener('input', () => { idTouched = true; });
        name.addEventListener('input', () => { if (!idTouched) zoneId.value = slugify(name.value); });
        subnet.addEventListener('change', () => {
            const m = /^(\d{1,3}\.\d{1,3}\.\d{1,3})\.0\/24$/.exec(subnet.value.trim());
            if (m) { start.value = m[1] + '.100'; end.value = m[1] + '.200'; }
        });
        const row = (label, node, help) => el('label', { class: 'ports-setting' }, [
            el('span', { text: label }), node, help ? el('small', { class: 'description', text: help }) : null,
        ]);
        const node = el('div', { class: 'ports-segment info-box', id: 'ports-segment', hidden: true }, [
            el('strong', { text: tr('ports.segment.title', 'New segment') }),
            el('p', { class: 'description', text: tr('ports.segment.help', 'Creates a zone with its own VLAN id and address range (DHCP, firewall rules and DNS policy like any zone, editable on the Zones page). Devices behind this port, or in this VLAN on a switch, get addresses from it and wait for approval in isolation.') }),
            row(tr('ports.segment.name', 'Name'), name, null),
            row(tr('ports.segment.id', 'Identifier'), zoneId, tr('ports.segment.idHelp', 'Lowercase letters, digits and _; at most 10 characters.')),
            row(tr('ports.segment.vid', 'VLAN id'), vid, tr('ports.segment.vidHelp', 'Set the same VLAN id on the switch for the ports of this segment.')),
            row(tr('ports.segment.subnet', 'Subnet'), subnet, tr('ports.segment.subnetHelp', 'The router takes the first address as the gateway.')),
            row(tr('ports.segment.start', 'DHCP from'), start, null),
            row(tr('ports.segment.end', 'DHCP to'), end, null),
            el('label', { class: 'ports-setting' }, [internet, document.createTextNode(' ' + tr('ports.segment.internet', 'Internet access'))]),
        ]);
        let filled = false;
        async function fill() {
            if (filled) return;
            filled = true;
            try {
                const s = await sendOnce('GET', '/segment-suggest');
                if (s && !vid.value && s.vlan_id) vid.value = s.vlan_id;
                if (s && !subnet.value && s.subnet) {
                    subnet.value = s.subnet;
                    start.value = s.dhcp_range_start || '';
                    end.value = s.dhcp_range_end || '';
                }
            } catch (e) { }
        }
        function values() {
            return {
                zone_id: zoneId.value.trim(),
                zone_name: name.value.trim(),
                vlan_id: Number(vid.value),
                subnet: subnet.value.trim(),
                dhcp_range_start: start.value.trim(),
                dhcp_range_end: end.value.trim(),
                internet_access: internet.checked,
            };
        }
        return { node, fill, values, port };
    }

    function roleLabel(role) {
        switch (role) {
            case 'wan': return tr('ports.role.wan', 'Internet (WAN)');
            case 'lan': return tr('ports.role.lan', 'LAN');
            case 'trunk': return tr('ports.role.trunk', 'VLAN trunk');
            case 'off': return tr('ports.role.off', 'Unused');
            case 'zone': return tr('ports.role.zone', 'Zone');
            case 'wan2': return tr('ports.role.wan2', 'Spare internet');
            default: return tr('ports.role.new', 'New');
        }
    }

    function zoneName(id) {
        const z = ((last && last.zones) || []).find((item) => item.id === id);
        return z ? (z.name || z.id) : (id || '?');
    }

    function portRoleText(port) {
        if (port.role === 'zone') {
            return tr('ports.role.zoneNamed', 'Zone: {zone}', { zone: zoneName(port.zone) });
        }
        return roleLabel(port.role);
    }

    function busLabel(bus) {
        switch (bus) {
            case 'usb': return tr('ports.bus.usb', 'USB adapter');
            case 'pci': return tr('ports.bus.pci', 'Built-in (PCIe)');
            case 'builtin': return tr('ports.bus.builtin', 'Built-in');
            default: return tr('ports.bus.unknown', 'Unknown');
        }
    }

    function speedLabel(port) {
        if (port.carrier === false) return tr('ports.noCable', 'No cable');
        if (port.carrier === null || port.carrier === undefined) return tr('ports.down', 'Off');
        const s = port.speed_mbps;
        if (!s) return tr('ports.linkUp', 'Connected');
        return s >= 1000 ? (s / 1000).toLocaleString() + ' Gb/s' : s + ' Mb/s';
    }

    function portNode(port) {
        const btn = el('button', {
            type: 'button',
            class: 'port',
            role: 'listitem',
            'data-mac': port.mac,
        }, [
            el('span', { class: 'port-leds', 'aria-hidden': 'true' }, [
                el('span', { class: 'ports-led link' }),
                el('span', { class: 'ports-led activity' }),
            ]),
            el('span', { class: 'port-socket', 'aria-hidden': 'true' }),
            el('span', { class: 'port-name' }),
            el('span', { class: 'port-role' }),
            el('span', { class: 'port-speed' }),
        ]);
        btn.addEventListener('click', () => select(port.mac));
        return btn;
    }

    function updatePortNode(node, port) {
        const cls = ['port', 'role-' + port.role, 'bus-' + port.bus];
        if (port.carrier !== true) cls.push('no-cable');
        if (node.classList.contains('leaving')) node.classList.remove('leaving');
        node.className = cls.join(' ');
        node.setAttribute('aria-pressed', port.mac === selectedMac ? 'true' : 'false');
        node.setAttribute('aria-label', tr(
            'ports.aria', '{name}: {role}, {state}',
            { name: port.name, role: portRoleText(port), state: speedLabel(port) }
        ));
        node.title = [port.label, port.name, port.adapter].filter(Boolean).join(' - ');
        node.querySelector('.port-name').textContent = port.label || port.name;
        node.querySelector('.port-role').textContent = portRoleText(port);
        node.querySelector('.port-speed').textContent = speedLabel(port);
        node.querySelector('.ports-led.link').classList.toggle('on', port.carrier === true);
        node.querySelector('.ports-led.activity').classList.toggle(
            'on', port.carrier === true && ['wan', 'lan', 'trunk'].includes(port.role)
        );
    }

    function renderChassis(data) {
        const chassis = document.getElementById('ports-chassis');
        if (!chassis) return;
        const empty = document.getElementById('ports-chassis-empty');
        const ports = data.ports || [];
        if (animateChassis && ports.length > 0) {
            animateChassis = false;
            chassis.classList.add('is-entering');
        }
        if (empty) {
            empty.textContent = tr('ports.none', 'This router reports no wired ports.');
            empty.hidden = ports.length > 0;
        }
        const existing = new Map();
        chassis.querySelectorAll('.port').forEach((n) => existing.set(n.dataset.mac, n));

        const orderedPorts = [
            ...ports.filter((p) => p.bus !== 'usb'),
            ...ports.filter((p) => p.bus === 'usb'),
        ];
        const order = [];
        orderedPorts.forEach((port) => {
            let node = existing.get(port.mac);
            if (!node) node = portNode(port);
            existing.delete(port.mac);
            updatePortNode(node, port);
            order.push(node);
        });
        order.forEach((node, i) => {
            const at = chassis.children[i + (empty ? 1 : 0)];
            if (at !== node) chassis.insertBefore(node, at || null);
        });
        existing.forEach((node) => {
            if (node.classList.contains('leaving')) return;
            node.classList.add('leaving');
            setTimeout(() => node.remove(), 400);
        });
        const live = document.getElementById('ports-live');
        if (live) {
            const waiting = ports.filter((p) => p.role === 'new').length;
            live.textContent = waiting
                ? tr('ports.waitingCount', '{count} new port(s) waiting for a role', { count: waiting })
                : tr('ports.count', '{count} port(s)', { count: ports.length });
        }
    }

    const ROLE_HELP = {
        wan2: ['ports.help.wan2', 'A second internet link (for example an LTE router). It waits unused and takes over when the main link stops answering.'],
        zone: ['ports.help.zone', 'Every device behind this port is in the chosen zone - like a switch port set to that zone. Needs VLAN mode.'],
        wan: ['ports.help.wan', 'Connect this port to your modem or provider. The router restarts its network; confirm within the time shown or the change is undone.'],
        lan: ['ports.help.lan', 'Devices behind this port join your network. New devices start in isolation until you approve them.'],
        trunk: ['ports.help.trunk', 'For a managed switch with VLANs: the zones travel tagged on this port. Takes effect after the router restarts.'],
        off: ['ports.help.off', 'The port is switched off and carries nothing.'],
    };

    function fact(label, value) {
        if (value === null || value === undefined || value === '') return [];
        return [el('dt', { text: label }), el('dd', { text: String(value) })];
    }

    function portDuplexText(mode) {
        if (mode === 'full') return tr('switches.fullDuplex', 'Full duplex');
        if (mode === 'half') return tr('switches.halfDuplex', 'Half duplex');
        return null;
    }

    function portFactGroup(title, facts, inDiagram = false) {
        const entries = facts.filter(([, value]) => value != null && value !== '');
        if (!entries.length) return null;
        return el('section', {}, [
            el('h5', { text: title }),
            el('dl', { class: inDiagram ? 'port-traffic-metrics' : 'port-setting-grid' },
                entries.map(([label, value]) => el('div', {
                    class: inDiagram ? 'port-traffic-metric' : 'port-setting',
                }, fact(label, value)))),
        ]);
    }

    function portDiagram({ name, interfaceName, link, duplex, active, start, end, directional = false }) {
        const duplexLabel = portDuplexText(duplex);
        return el('div', { class: 'port-diagram' + (directional ? ' is-directional' : '') }, [
            el('div', { class: 'port-diagram-link' + (active ? ' is-up' : '') }, [
                el('h4', { text: name }),
                interfaceName && el('span', { class: 'port-interface-name', text: interfaceName }),
                el('span', { class: 'port-socket', 'aria-hidden': 'true' }),
                el('strong', { text: link }),
                duplexLabel && el('span', { text: duplexLabel }),
                directional && el('span', { class: 'port-diagram-arrow port-diagram-arrow-in', 'aria-hidden': 'true', text: '→' }),
                directional && el('span', { class: 'port-diagram-arrow port-diagram-arrow-out', 'aria-hidden': 'true', text: '→' }),
            ]),
            el('div', { class: 'port-diagram-side port-diagram-side-start' }, [start]),
            el('div', { class: 'port-diagram-side port-diagram-side-end' }, [end]),
        ]);
    }

    function routerPortSummary(port) {
        return el('div', { class: 'port-detail router-port-summary' }, [
            portDiagram({
                name: port.label || port.name,
                interfaceName: port.label && port.label !== port.name ? port.name : null,
                link: speedLabel(port),
                duplex: port.duplex,
                active: port.carrier === true,
                start: portFactGroup(tr('ports.fact.name', 'Interface'), [
                    [tr('ports.fact.role', 'Role'), portRoleText(port)],
                    [tr('ports.fact.mac', 'MAC'), port.mac],
                    [tr('ports.fact.description', 'Description'), port.description],
                    [tr('ports.fact.mtu', 'MTU'), port.mtu],
                ], true),
                end: portFactGroup(port.adapter || tr('ports.fact.adapter', 'Adapter'), [
                    [tr('ports.fact.type', 'Type'), busLabel(port.bus)],
                    [tr('ports.fact.driver', 'Driver'), port.driver],
                    [tr('ports.fact.usb', 'USB id'), port.usb_id],
                ], true),
            }),
        ]);
    }

    function renderDetail() {
        const box = document.getElementById('ports-detail');
        if (!box || !last) return;
        const port = (last.ports || []).find((p) => p.mac === selectedMac);
        if (!port) {
            box.replaceChildren(el('p', {
                class: 'description',
                text: selectedMac
                    ? tr('ports.detailGone', 'This port was unplugged.')
                    : tr('ports.selectHint', 'Select a port on the panel above.'),
            }));
            return;
        }
        if (box.dataset.mac === port.mac && box.dataset.dirty === '1') {
            return;
        }
        if (box.dataset.mac === port.mac && box.contains(document.activeElement)
            && document.activeElement.tagName !== 'BODY') {
            return;
        }
        box.dataset.mac = port.mac;
        delete box.dataset.dirty;
        if (!box.dataset.dirtyHook) {
            box.dataset.dirtyHook = '1';
            box.addEventListener('input', () => { box.dataset.dirty = '1'; });
            box.addEventListener('change', () => { box.dataset.dirty = '1'; });
        }

        const parts = [routerPortSummary(port)];

        if (port.role === 'new' && port.suggestion) {
            const reasonKey = 'ports.reason.' + port.suggestion.reason;
            const reasons = {
                no_working_uplink: 'The router has no working internet port and this one has a cable - probably your modem.',
                no_cable_yet: 'No cable is connected yet. Most new ports are for more LAN devices.',
                new_lan_port: 'The internet already works through another port, so this one is probably for more devices.',
            };
            parts.push(el('div', { class: 'info-box ports-suggestion' }, [
                el('strong', { text: tr('ports.suggested', 'Suggested: {role}', { role: roleLabel(port.suggestion.role) }) }),
                el('p', { class: 'description', text: tr(reasonKey, reasons[port.suggestion.reason] || '') }),
            ]));
        }
        if (port.admin_port) {
            parts.push(el('p', { class: 'description', text: tr('ports.adminPort', 'Your own device is connected through this port.') }));
        }

        if (port.role === 'wan') {
            if (port.unapproved_wan) {
                const approve = el('button', {
                    type: 'button', class: 'btn btn-primary',
                    text: tr('ports.approveWan', 'Approve as the internet port'),
                });
                approve.addEventListener('click', () => approveWan(port, approve));
                const toLan = el('button', {
                    type: 'button', class: 'btn btn-secondary',
                    text: tr('ports.releaseWanLan', 'Use it for the LAN instead'),
                });
                toLan.addEventListener('click', () => approveWan(port, toLan, 'lan'));
                const toOff = el('button', {
                    type: 'button', class: 'btn btn-secondary',
                    text: tr('ports.releaseWanOff', 'Do not use it'),
                });
                toOff.addEventListener('click', () => approveWan(port, toOff, 'off'));
                parts.push(el('div', { class: 'info-box ports-suggestion' }, [
                    el('strong', { text: tr('ports.unapprovedWanTitle', 'Chosen without your approval') }),
                    el('p', {
                        class: 'description',
                        text: tr('ports.unapprovedWan', 'The router had no internet port, so it took this one because it has a cable. If something else is plugged in here (a switch with your devices), unplug it and connect the modem. Until you approve it, the router takes it again at each start only while it has no other internet port.'),
                    }),
                    approve, toLan, toOff,
                ]));
            } else if (port.wan_release_pending) {
                parts.push(el('div', { class: 'info-box ports-suggestion' }, [
                    el('p', {
                        class: 'description',
                        text: tr('ports.wanReleasePending', 'This port no longer carries the internet. Its new role ({role}) applies after the router restarts.', { role: roleLabel(port.pinned_role) }),
                    }),
                ]));
            }
            parts.push(el('p', {
                class: 'description',
                text: tr('ports.wanLocked', 'This is the internet port. To change it, choose another port as the internet port.'),
            }));
            parts.push(wanSection(port));
            parts.push(failoverSection());
            parts.push(settingsSection(port));
            box.replaceChildren(...parts);
            return;
        }

        const current = port.role === 'new' ? (port.suggestion ? port.suggestion.role : 'lan') : port.role;
        const fieldset = el('fieldset', { class: 'ports-roles' }, [
            el('legend', { class: 'sr-only', text: tr('ports.chooseRole', 'Role of this port') }),
        ]);
        const vlan = !!last.vlan_mode;
        ['wan', 'wan2', 'lan', 'zone', 'trunk', 'off'].forEach((role) => {
            const id = 'ports-role-' + role;
            const input = el('input', {
                type: 'radio', name: 'ports-role', id, value: role,
                checked: role === current,
                disabled: ((role === 'wan' || role === 'wan2') && port.admin_port)
                    || (role === 'wan2' && !last.wan)
                    || (role === 'zone' && (!vlan || port.admin_port)),
            });
            fieldset.appendChild(el('label', { class: 'ports-role-option', for: id }, [
                input,
                el('span', {}, [
                    el('strong', { text: roleLabel(role) }),
                    el('small', { text: tr(ROLE_HELP[role][0], ROLE_HELP[role][1]) }),
                ]),
            ]));
        });
        parts.push(fieldset);
        if (!vlan) {
            parts.push(el('p', { class: 'description' }, [
                document.createTextNode(tr('ports.flatNote2', 'Zones on ports and trunks with chosen zones need VLAN mode. In flat mode there is one LAN and zones are address ranges inside it: a port cannot separate them, so a port given to a zone stays disconnected.') + ' '),
                el('a', { href: '/admin/zones', text: tr('ports.flatLink', 'Network topology (Zones page)') }),
            ]));
        }

        const zoneSel = el('select', { id: 'ports-zone' });
        (last.zones || []).forEach((z) => {
            zoneSel.appendChild(el('option', { value: z.id, text: zoneLabel(z), selected: z.id === port.zone }));
        });
        zoneSel.appendChild(el('option', { value: NEW_SEGMENT, text: tr('ports.segment.newOption', '+ New segment (VLAN and address range)') }));
        const zoneWrap = el('label', { class: 'ports-setting', hidden: current !== 'zone' }, [
            el('span', { text: tr('ports.zonePick', 'Zone') }), zoneSel,
        ]);
        parts.push(zoneWrap);

        const trunk = port.trunk || { native: 'lan', tagged: [] };
        const nativeSel = el('select', { id: 'ports-trunk-native', disabled: !vlan });
        nativeSel.appendChild(el('option', { value: 'lan', text: tr('ports.trunk.nativeLan', 'LAN (untagged)'), selected: trunk.native === 'lan' }));
        nativeSel.appendChild(el('option', { value: 'none', text: tr('ports.trunk.nativeNone', 'Nothing - drop untagged frames'), selected: trunk.native === 'none' }));
        (last.zones || []).forEach((z) => {
            nativeSel.appendChild(el('option', { value: z.id, text: z.name || z.id, selected: trunk.native === z.id }));
        });
        const tagRows = (last.zones || []).map((z) => {
            const t = (trunk.tagged || []).find((item) => item.zone === z.id);
            const box = el('input', { type: 'checkbox', class: 'ports-trunk-zone', value: z.id, checked: !!t, disabled: !vlan });
            const vid = el('input', {
                type: 'number', class: 'ports-trunk-vid', 'data-zone': z.id, min: '1', max: '4094',
                value: t && t.vid !== z.vlan_id ? t.vid : '', placeholder: String(z.vlan_id), disabled: !vlan,
            });
            return el('div', { class: 'ports-trunk-row' }, [
                el('label', {}, [box, document.createTextNode(' ' + zoneLabel(z, true))]),
                el('span', { class: 'ports-trunk-vid-label', text: tr('ports.trunk.vid', 'VLAN id') }), vid,
            ]);
        });
        const trunkWrap = el('div', { class: 'ports-trunk', hidden: current !== 'trunk' }, [
            el('p', { class: 'description', text: port.vlan_base
                ? tr('ports.trunk.baseNote', 'This is the main VLAN trunk: it carries every zone with its own VLAN id. Choose zones below to turn it into a trunk with only those zones.')
                : tr('ports.trunk.note', 'Tagged zones travel on this port with their VLAN id; leave the id empty to use the zone\'s own.') }),
            el('label', { class: 'ports-setting' }, [el('span', { text: tr('ports.trunk.native', 'Untagged frames go to') }), nativeSel]),
            ...tagRows,
        ]);
        parts.push(trunkWrap);

        const segment = segmentForm(port);
        currentSegment = segment;
        const trunkNew = el('input', { type: 'checkbox', id: 'ports-trunk-new', disabled: !vlan || port.vlan_base });
        trunkWrap.appendChild(el('label', { class: 'ports-trunk-row' }, [
            trunkNew,
            document.createTextNode(' ' + tr('ports.segment.trunkOption', '+ Tag a new segment on this port (the other zones above are kept as saved)')),
        ]));
        parts.push(segment.node);
        const syncSegment = () => {
            const chosen = fieldset.querySelector('input:checked');
            const value = chosen ? chosen.value : '';
            const show = (value === 'zone' && zoneSel.value === NEW_SEGMENT)
                || (value === 'trunk' && trunkNew.checked);
            segment.node.hidden = !show;
            if (show) segment.fill();
        };
        zoneSel.addEventListener('change', syncSegment);
        trunkNew.addEventListener('change', syncSegment);

        const prevWrap = el('label', { class: 'ports-prev-wan', hidden: current !== 'wan' }, [
            el('span', { text: tr('ports.prevWan', 'The current internet port ({name}) becomes:', { name: last.wan || '-' }) + ' ' }),
            (() => {
                const sel = el('select', { id: 'ports-prev-wan' });
                sel.appendChild(el('option', { value: 'off', text: roleLabel('off') + ' - ' + tr('ports.prevWanOffHint', 'recommended, the modem cable may still be in it') }));
                sel.appendChild(el('option', { value: 'lan', text: roleLabel('lan') }));
                return sel;
            })(),
        ]);
        if (last.wan) parts.push(prevWrap);
        fieldset.addEventListener('change', () => {
            const chosen = fieldset.querySelector('input:checked');
            const value = chosen ? chosen.value : '';
            prevWrap.hidden = value !== 'wan';
            zoneWrap.hidden = value !== 'zone';
            trunkWrap.hidden = value !== 'trunk';
            syncSegment();
        });
        syncSegment();

        const apply = el('button', { type: 'button', class: 'btn btn-primary', text: tr('ports.apply', 'Apply') });
        apply.addEventListener('click', () => applyRole(port, apply));
        const actions = el('div', { class: 'ports-actions' }, [apply]);
        if (port.role === 'new' && !port.dismissed) {
            const later = el('button', { type: 'button', class: 'btn btn-secondary', text: tr('ports.later', 'Leave unused for now') });
            later.addEventListener('click', async () => {
                try { await send('POST', '/' + encodeURIComponent(port.mac) + '/dismiss'); await refresh(); }
                catch (e) { showError(e.message); }
            });
            actions.appendChild(document.createTextNode(' '));
            actions.appendChild(later);
        }
        parts.push(actions);
        if (port.role === 'wan2') parts.push(failoverSection());
        parts.push(settingsSection(port));
        box.replaceChildren(...parts);
    }

    function wanSection(port) {
        const cfg = (last && last.wan_config) || { mode: 'dhcp' };
        const field = (id, labelText, input, help) => el('label', { class: 'ports-setting', id: id + '-row' }, [
            el('span', { text: labelText }), input, help ? el('small', { text: help }) : null,
        ]);
        const mode = el('select', { id: 'wan-mode' });
        [
            ['dhcp', tr('ports.wan.dhcp', 'Automatic (DHCP)')],
            ['static', tr('ports.wan.static', 'Static address')],
            ['pppoe', tr('ports.wan.pppoe', 'PPPoE (user name and password)')],
        ].forEach(([v, t]) => mode.appendChild(el('option', { value: v, text: t, selected: v === cfg.mode })));
        const vlan = el('input', { type: 'number', id: 'wan-vlan', min: '1', max: '4094', value: cfg.vlan_id || '', placeholder: tr('ports.wan.vlanNone', 'none') });
        const mac = el('input', { type: 'text', id: 'wan-mac', maxlength: '17', value: cfg.mac_clone || '', placeholder: port.mac });
        const addr = el('input', { type: 'text', id: 'wan-addr', value: cfg.static_address || '', placeholder: 'a.b.c.d/24' });
        const gw = el('input', { type: 'text', id: 'wan-gw', value: cfg.static_gateway || '' });
        const dns = el('input', { type: 'text', id: 'wan-dns', value: (cfg.static_dns || []).join(', ') });
        const user = el('input', { type: 'text', id: 'wan-user', maxlength: '64', value: cfg.pppoe_user || '', autocomplete: 'off' });
        const pass = el('input', {
            type: 'password', id: 'wan-pass', maxlength: '128', autocomplete: 'new-password',
            placeholder: cfg.pppoe_password_set ? tr('ports.wan.passKeep', 'leave empty to keep the saved password') : '',
        });
        const mtu = el('input', { type: 'number', id: 'wan-mtu', min: '576', max: '1492', value: cfg.pppoe_mtu || 1492 });
        const staticBox = el('div', {}, [
            field('wan-addr', tr('ports.wan.addr', 'Address / prefix'), addr, null),
            field('wan-gw', tr('ports.wan.gw', 'Gateway'), gw, null),
            field('wan-dns', tr('ports.wan.dns', 'DNS servers'), dns, tr('ports.wan.dnsHelp', 'Only for the router\'s own lookups; devices keep GADNET\'s encrypted DNS.')),
        ]);
        const pppoeBox = el('div', {}, [
            last.pppoe_available ? null : el('p', { class: 'info-box info-box-warning', text: tr('ports.wan.pppoeMissing', 'PPPoE needs a router update (package ppp-pppoe). Install the update first.') }),
            field('wan-user', tr('ports.wan.user', 'User name'), user, null),
            field('wan-pass', tr('ports.wan.pass', 'Password'), pass, null),
            field('wan-mtu', tr('ports.wan.mtu', 'MTU'), mtu, tr('ports.wan.mtuHelp', '1492 is the PPPoE standard (RFC 2516).')),
        ]);
        const sync = () => {
            staticBox.hidden = mode.value !== 'static';
            pppoeBox.hidden = mode.value !== 'pppoe';
        };
        mode.addEventListener('change', sync);
        sync();
        const apply = el('button', { type: 'button', class: 'btn btn-primary', text: tr('ports.wan.apply', 'Apply connection settings') });
        apply.addEventListener('click', () => applyWan(apply));
        return el('details', { class: 'ports-settings', open: true }, [
            el('summary', { text: tr('ports.wan.title', 'Internet connection') }),
            field('wan-mode', tr('ports.wan.mode', 'Connection type'), mode, null),
            staticBox,
            pppoeBox,
            field('wan-vlan', tr('ports.wan.vlan', 'Provider VLAN'), vlan, tr('ports.wan.vlanHelp', 'Only if your provider requires one (for example 35). Leave empty otherwise.')),
            field('wan-mac', tr('ports.wan.mac', 'MAC address seen by the provider'), mac, tr('ports.wan.macHelp', 'Empty = the port\'s own. Set it only if the provider registered another device\'s MAC.')),
            el('div', { class: 'ports-actions' }, [apply]),
        ]);
    }

    function ageText(epoch) {
        const t = Number(epoch || 0);
        if (!t) return tr('ports.fo.never', 'never');
        const when = new Date(t * 1000);
        try { return when.toLocaleString(document.documentElement.lang || undefined); } catch (e) { return when.toISOString(); }
    }

    function failoverSection() {
        const fo = (last && last.failover) || {};
        const st = fo.status || {};
        const set = fo.settings || {};
        const bk = fo.backup || { mode: 'dhcp' };
        const spare = (last.ports || []).find((p) => p.role === 'wan2');
        const okText = (v) => (v === 'true' ? tr('ports.fo.ok', 'answers') : (v === 'false' ? tr('ports.fo.down', 'does not answer') : '-'));
        const parts = [];
        if (!spare) {
            parts.push(el('p', { class: 'description', text: tr('ports.fo.noSpare', 'No spare link yet. Give another port the role "Spare internet" (for example the port your LTE router is plugged into).') }));
        } else {
            parts.push(el('dl', { class: 'ports-facts' }, [
                el('dt', { text: tr('ports.fo.active', 'Carries the traffic') }),
                el('dd', { text: (st.ACTIVE_IFACE || last.wan || '-') + (st.ON_BACKUP === 'true' ? ' - ' + tr('ports.fo.onSpare', 'spare link') : '') }),
                el('dt', { text: tr('ports.fo.activeHealth', 'Active link') }), el('dd', { text: okText(st.ACTIVE_OK) }),
                el('dt', { text: tr('ports.fo.standbyHealth', 'Standby link') }), el('dd', { text: (st.STANDBY_IFACE || spare.name) + ': ' + okText(st.STANDBY_OK) }),
                el('dt', { text: tr('ports.fo.lastSwitch', 'Last switch') }), el('dd', { text: ageText(st.LAST_SWAP_AT) }),
            ]));
        }
        const enabled = el('input', { type: 'checkbox', id: 'fo-enabled', checked: !!set.enabled, disabled: !spare });
        const failback = el('input', { type: 'checkbox', id: 'fo-failback', checked: set.failback !== false });
        const ips = el('input', { type: 'text', id: 'fo-ips', value: (set.check_ips || []).join(' '), placeholder: '1.1.1.1 9.9.9.9' });
        const failN = el('input', { type: 'number', id: 'fo-fail', min: '1', max: '30', value: set.fail_count || 3 });
        const recN = el('input', { type: 'number', id: 'fo-rec', min: '1', max: '60', value: set.recover_count || 6 });
        const hold = el('input', { type: 'number', id: 'fo-hold', min: '60', max: '3600', value: set.hold_seconds || 300 });
        const row = (labelText, input, help) => el('label', { class: 'ports-setting' }, [
            el('span', { text: labelText }), input, help ? el('small', { text: help }) : null,
        ]);
        const saveFo = el('button', { type: 'button', class: 'btn btn-secondary', text: tr('ports.fo.save', 'Save failover settings') });
        saveFo.addEventListener('click', () => saveFailover(saveFo));

        const bMode = el('select', { id: 'fo-bmode' });
        [['dhcp', tr('ports.wan.dhcp', 'Automatic (DHCP)')], ['static', tr('ports.wan.static', 'Static address')]]
            .forEach(([v, t]) => bMode.appendChild(el('option', { value: v, text: t, selected: v === bk.mode })));
        const bAddr = el('input', { type: 'text', id: 'fo-baddr', value: bk.static_address || '', placeholder: 'a.b.c.d/24' });
        const bGw = el('input', { type: 'text', id: 'fo-bgw', value: bk.static_gateway || '' });
        const bStatic = el('div', { hidden: bk.mode !== 'static' }, [
            row(tr('ports.wan.addr', 'Address / prefix'), bAddr, null),
            row(tr('ports.wan.gw', 'Gateway'), bGw, null),
        ]);
        bMode.addEventListener('change', () => { bStatic.hidden = bMode.value !== 'static'; });
        const saveB = el('button', { type: 'button', class: 'btn btn-secondary', text: tr('ports.fo.saveBackup', 'Save spare link settings') });
        saveB.addEventListener('click', () => saveBackup(saveB));

        return el('details', { class: 'ports-settings', open: !!spare }, [
            el('summary', { text: tr('ports.fo.title', 'Spare link and failover') }),
            ...parts,
            row(tr('ports.fo.enabled', 'Switch to the spare link automatically'), enabled, tr('ports.fo.enabledHelp', 'The switch restarts the network and this panel (about a minute). Devices reconnect by themselves.')),
            row(tr('ports.fo.failback', 'Go back to the main link when it recovers'), failback, null),
            row(tr('ports.fo.ips', 'Check addresses'), ips, tr('ports.fo.ipsHelp', 'Public addresses pinged through each link every 10 s. Empty = 1.1.1.1 and 9.9.9.9.')),
            row(tr('ports.fo.fail', 'Failed checks before switching'), failN, null),
            row(tr('ports.fo.rec', 'Good checks before going back'), recN, null),
            row(tr('ports.fo.hold', 'Minimum time between switches (s)'), hold, null),
            el('div', { class: 'ports-actions' }, [saveFo]),
            spare ? row(tr('ports.fo.bmode', 'Spare link connection'), bMode, null) : null,
            spare ? bStatic : null,
            spare ? el('div', { class: 'ports-actions' }, [saveB]) : null,
        ]);
    }

    async function saveFailover(button) {
        const val = (id) => (document.getElementById(id) || {}).value || '';
        const body = {
            enabled: !!(document.getElementById('fo-enabled') || {}).checked,
            failback: !!(document.getElementById('fo-failback') || {}).checked,
            check_ips: val('fo-ips').split(/[\s,]+/).filter(Boolean),
            fail_count: Number(val('fo-fail') || 3),
            recover_count: Number(val('fo-rec') || 6),
            hold_seconds: Number(val('fo-hold') || 300),
        };
        await submit(button, 'PUT', '/wan/failover', body);
    }

    async function saveBackup(button) {
        const val = (id) => (document.getElementById(id) || {}).value || '';
        await submit(button, 'PUT', '/wan/backup', {
            mode: val('fo-bmode') || 'dhcp',
            static_address: val('fo-baddr').trim(),
            static_gateway: val('fo-bgw').trim(),
        });
    }

    async function submit(button, method, path, body) {
        button.disabled = true;
        clearError();
        try {
            await send(method, path, body);
            showToast(tr('ports.saved', 'Saved.'));
            const box = document.getElementById('ports-detail');
            if (box) { delete box.dataset.mac; delete box.dataset.dirty; }
            await refresh();
        } catch (e) {
            showError(e.stepUp
                ? tr('ports.stepUp', 'The change was not saved: it needs a fresh passkey confirmation (or the admin certificate). Try again and confirm with your passkey.')
                : e.message);
        } finally {
            button.disabled = false;
        }
    }

    async function applyWan(button) {
        const val = (id) => (document.getElementById(id) || {}).value || '';
        const body = {
            mode: val('wan-mode') || 'dhcp',
            vlan_id: val('wan-vlan') ? Number(val('wan-vlan')) : null,
            mac_clone: val('wan-mac').trim(),
            static_address: val('wan-addr').trim(),
            static_gateway: val('wan-gw').trim(),
            static_dns: val('wan-dns').split(/[\s,]+/).filter(Boolean),
            pppoe_user: val('wan-user').trim(),
            pppoe_password: val('wan-pass'),
            pppoe_mtu: Number(val('wan-mtu') || 1492),
        };
        if (!await confirmWanChange()) {
            return;
        }
        button.disabled = true;
        clearError();
        try {
            await send('PUT', '/wan/config', body);
            await refresh();
        } catch (e) {
            showError(e.stepUp
                ? tr('ports.stepUp', 'The change was not saved: it needs a fresh passkey confirmation (or the admin certificate). Try again and confirm with your passkey.')
                : e.message);
        } finally {
            button.disabled = false;
        }
    }

    const LINK_MODES = [
        ['auto', 'ports.link.auto', 'Automatic (recommended)'],
        ['10-half', 'ports.link.10half', '10 Mb/s half duplex'],
        ['10-full', 'ports.link.10full', '10 Mb/s full duplex'],
        ['100-half', 'ports.link.100half', '100 Mb/s half duplex'],
        ['100-full', 'ports.link.100full', '100 Mb/s full duplex'],
        ['1000-full', 'ports.link.1000full', '1 Gb/s'],
        ['2500-full', 'ports.link.2500full', '2.5 Gb/s'],
        ['5000-full', 'ports.link.5000full', '5 Gb/s'],
        ['10000-full', 'ports.link.10000full', '10 Gb/s'],
    ];

    function settingsSection(port) {
        const s = port.settings || { mtu: null, link: 'auto' };
        const name = el('input', { type: 'text', id: 'ports-set-name', maxlength: '32', value: port.label || '', placeholder: port.name });
        const desc = el('input', { type: 'text', id: 'ports-set-desc', maxlength: '120', value: port.description || '' });
        const mtu = el('input', { type: 'number', id: 'ports-set-mtu', min: '576', max: '9216', step: '1', value: s.mtu || '', placeholder: String(port.mtu || 1500) });
        const link = el('select', { id: 'ports-set-link', disabled: port.admin_port });
        LINK_MODES.forEach(([value, key, fallback]) => {
            link.appendChild(el('option', { value, text: tr(key, fallback), selected: value === (s.link || 'auto') }));
        });
        const save = el('button', { type: 'button', class: 'btn btn-secondary', text: tr('ports.saveSettings', 'Save settings') });
        save.addEventListener('click', () => saveSettings(port, save));
        const row = (labelText, input, help) => el('label', { class: 'ports-setting' }, [
            el('span', { text: labelText }), input,
            help ? el('small', { text: help }) : null,
        ]);
        return el('details', { class: 'ports-settings', open: !!(port.label || s.mtu || (s.link && s.link !== 'auto')) }, [
            el('summary', { text: tr('ports.settings', 'Settings') }),
            row(tr('ports.set.name', 'Name'), name, tr('ports.set.nameHelp', 'Shown on the panel instead of the interface name, for example: Office switch.')),
            row(tr('ports.set.desc', 'Description'), desc, null),
            row(tr('ports.set.mtu', 'MTU'), mtu, tr('ports.set.mtuHelp', 'Empty = default (1500). Larger values (jumbo frames) only help when every device on the segment uses them.')),
            row(tr('ports.set.link', 'Speed and duplex'), link, port.admin_port
                ? tr('ports.set.linkAdmin', 'Locked: your own device is connected through this port.')
                : tr('ports.set.linkHelp', 'Leave on automatic. Force a mode only when the other end is forced to the same one, or the link runs with a duplex mismatch.')),
            el('div', { class: 'ports-actions' }, [save]),
        ]);
    }

    async function saveSettings(port, button) {
        const s = port.settings || { mtu: null, link: 'auto' };
        const body = {
            name: document.getElementById('ports-set-name').value,
            description: document.getElementById('ports-set-desc').value,
        };
        const mtuRaw = document.getElementById('ports-set-mtu').value.trim();
        const mtuVal = mtuRaw ? Number(mtuRaw) : null;
        if (mtuVal !== (s.mtu || null)) {
            if (mtuVal === null) body.clear_mtu = true; else body.mtu = mtuVal;
        }
        const linkSel = document.getElementById('ports-set-link');
        if (linkSel && !linkSel.disabled && linkSel.value !== (s.link || 'auto')) body.link = linkSel.value;
        button.disabled = true;
        clearError();
        try {
            await send('PUT', '/' + encodeURIComponent(port.mac) + '/settings', body);
            showToast(tr('ports.saved', 'Saved.'));
            const box = document.getElementById('ports-detail');
            if (box) { delete box.dataset.mac; delete box.dataset.dirty; }
            await refresh();
        } catch (e) {
            showError(e.stepUp
                ? tr('ports.stepUp', 'The change was not saved: it needs a fresh passkey confirmation (or the admin certificate). Try again and confirm with your passkey.')
                : e.message);
        } finally {
            button.disabled = false;
        }
    }

    async function approveWan(port, button, role) {
        role = role || 'wan';
        button.disabled = true;
        clearError();
        try {
            await send('POST', '/' + encodeURIComponent(port.mac) + '/role', { role });
            showToast(role === 'wan'
                ? tr('ports.saved', 'Saved.')
                : tr('ports.wanReleased', 'Saved. The port no longer carries the internet; its new role applies after the router restarts.'));
            const box = document.getElementById('ports-detail');
            if (box) { delete box.dataset.mac; delete box.dataset.dirty; }
            await refresh();
        } catch (e) {
            showError(e.stepUp
                ? tr('ports.stepUp', 'The change was not saved: it needs a fresh passkey confirmation (or the admin certificate). Try again and confirm with your passkey.')
                : e.message);
        } finally {
            button.disabled = false;
        }
    }

    async function applyRole(port, button) {
        const chosen = document.querySelector('input[name="ports-role"]:checked');
        if (!chosen) return;
        const role = chosen.value;
        const prev = document.getElementById('ports-prev-wan');
        if (role === 'wan' && !await confirmWanChange()) {
            return;
        }
        button.disabled = true;
        clearError();
        try {
            let result;
            const tagged = Array.from(document.querySelectorAll('.ports-trunk-zone:checked')).map((box) => {
                const vidInput = document.querySelector('.ports-trunk-vid[data-zone="' + CSS.escape(box.value) + '"]');
                const vid = vidInput && vidInput.value ? Number(vidInput.value) : null;
                return { zone: box.value, vid };
            });
            const nativeSel = document.getElementById('ports-trunk-native');
            const zonePick = document.getElementById('ports-zone');
            const trunkNew = document.getElementById('ports-trunk-new');
            const newSegment = (role === 'zone' && zonePick && zonePick.value === NEW_SEGMENT)
                || (role === 'trunk' && trunkNew && trunkNew.checked);
            if (newSegment) {
                const v = segmentValues();
                result = await send('POST', '/' + encodeURIComponent(port.mac) + '/segment',
                    Object.assign(v, { mode: role === 'zone' ? 'access' : 'trunk' }));
                if (result && result.pin_error) {
                    showError(tr('ports.segment.pinFailed', 'The zone {zone} was created, but the port could not take it: {reason}. Choose it again for this port.',
                        { zone: v.zone_name, reason: result.pin_error.message }));
                    await refresh();
                    return;
                }
            } else if (role === 'trunk' && last.vlan_mode && (tagged.length || (nativeSel && nativeSel.value !== 'lan'))) {
                result = await send('PUT', '/' + encodeURIComponent(port.mac) + '/trunk', {
                    native: nativeSel ? nativeSel.value : 'lan',
                    tagged,
                });
            } else {
                const zoneSel = document.getElementById('ports-zone');
                result = await send('POST', '/' + encodeURIComponent(port.mac) + '/role', {
                    role,
                    previous_wan_role: prev ? prev.value : 'off',
                    zone_id: role === 'zone' && zoneSel ? zoneSel.value : null,
                });
            }
            if (result && result.restart_required) {
                showToast(tr('ports.restartNeeded', 'Saved. The VLAN trunk takes effect after the router restarts.'));
            } else if (role !== 'wan') {
                showToast(tr('ports.saved', 'Saved.'));
            }
            const box = document.getElementById('ports-detail');
            if (box) { delete box.dataset.mac; delete box.dataset.dirty; }
            await refresh();
        } catch (e) {
            if (e.stepUp) {
                showError(tr('ports.stepUp', 'The change was not saved: it needs a fresh passkey confirmation (or the admin certificate). Try again and confirm with your passkey.'));
            } else {
                showError(e.message);
            }
        } finally {
            button.disabled = false;
        }
    }

    function showToast(message) {
        if (typeof window.showToast === 'function') {
            window.showToast(message, 'success');
        }
    }

    function select(mac) {
        selectedMac = mac;
        const box = document.getElementById('ports-detail');
        if (box) { delete box.dataset.mac; delete box.dataset.dirty; }
        document.querySelectorAll('#ports-chassis .port').forEach((n) => {
            n.setAttribute('aria-pressed', n.dataset.mac === mac ? 'true' : 'false');
        });
        renderDetail();
    }

    const CHECK_TEXT = {
        'no_wan.warning': 'No internet port: the router has no uplink. Choose a port as Internet (WAN).',
        'wan_in_bridge.critical': 'The internet port {port} is inside the LAN bridge {bridge}. Your provider\'s network and your devices share one segment - assign it again.',
        'wan_separate.ok': 'The internet port {port} is kept apart from the LAN.',
        'wan_cable.ok': 'The internet port {port} has a cable.',
        'wan_cable.warning': 'The internet port {port} has no cable.',
        'wan_rp_filter.ok': 'Spoofed source addresses arriving from the internet are dropped (reverse path filter {mode}).',
        'wan_rp_filter.warning': 'Reverse path filtering is off on {port}: packets with forged source addresses are not dropped.',
        'half_duplex.warning': '{port} runs half duplex - usually a failed speed negotiation. Try another cable or switch port.',
        'mtu_mismatch.warning': '{port} uses MTU {mtu} while the bridge uses {bridge_mtu}; large frames from its devices may be lost.',
        'usb2_bottleneck.warning': '{port} is a fast adapter in a USB 2.0 socket and is limited to about 300 Mb/s. Use a blue USB 3 socket.',
        'loop_risk.info': '{count} ports of {bridge} have a cable. Connect each one to a different device - two cables into the same switch create a loop. The router blocks one port of a loop it sees.',
        'loop_blocked.critical': 'Port {port} ({bridge}) is blocked: it closed a network loop. Remove the extra cable - for example a second cable from the router into the same switch. The router tries the port again in a few minutes, or at once when its cable is replugged.',
        'ports_waiting.warning': 'Waiting for a role: {ports}.',
        'zone_ports_flat.warning': 'Ports given to zones ({ports}) are detached because the router runs in flat mode. Turn on VLAN mode or assign them to the LAN.',
        'no_driver.warning': 'The USB adapter {product} ({usb_id}) has no driver in this router\'s system.',
    };

    function renderChecks(data) {
        const list = document.getElementById('ports-checks');
        if (!list) return;
        const icon = { ok: 'check.png', info: 'info.png', warning: 'alert-triangle.png', critical: 'alert-circle.png' };
        list.replaceChildren(...(data.checks || []).map((c) => {
            const key = c.id + '.' + c.severity;
            const text = tr('ports.check.' + key, CHECK_TEXT[key] || key, c.params || {});
            return el('li', { class: 'ports-check sev-' + c.severity }, [
                el('img', { src: ICONS + (icon[c.severity] || 'info.png'), alt: '', class: 'icon-png' }),
                el('span', {}, [
                    document.createTextNode(text),
                    c.ref ? el('span', { class: 'ports-check-ref', text: c.ref }) : null,
                ]),
            ]);
        }));
    }

    function renderUnsupported(data) {
        const card = document.getElementById('ports-unsupported-card');
        const list = document.getElementById('ports-unsupported');
        if (!card || !list) return;
        const items = data.unsupported || [];
        card.classList.toggle('hidden', items.length === 0);
        list.replaceChildren(...items.map((a) => el('li', {}, [
            el('strong', { text: (a.adapter || a.product || tr('ports.unknownAdapter', 'Unknown adapter')) + ' (' + a.usb_id + ')' }),
            el('p', {
                class: 'description',
                text: tr('ports.noDriverHelp',
                    'The kernel {kernel} has no driver for it, so it cannot become a port. A newer GADNET image may support it - check Settings > Updates - or use an adapter with a Realtek RTL8153/8156 or ASIX AX88179 chip.',
                    { kernel: data.kernel || '' }),
            }),
        ])));
    }

    function renderAbsent(data) {
        const card = document.getElementById('ports-absent-card');
        const list = document.getElementById('ports-absent');
        if (!card || !list) return;
        const items = data.absent_pins || [];
        card.classList.toggle('hidden', items.length === 0);
        list.replaceChildren(...items.map((pin) => {
            const role = pin.pinned_role && pin.zone
                ? tr('ports.role.zoneNamed', 'Zone: {zone}', { zone: zoneName(pin.zone) })
                : roleLabel(pin.pinned_role);
            const forget = el('button', {
                type: 'button',
                class: 'btn btn-secondary btn-sm',
                text: tr('ports.absent.forget', 'Forget'),
            });
            forget.addEventListener('click', async () => {
                forget.disabled = true;
                try {
                    await send('DELETE', '/' + encodeURIComponent(pin.mac) + '/pin');
                    await refresh();
                } catch (e) {
                    forget.disabled = false;
                    showError(e.message);
                }
            });
            return el('li', {}, [
                el('strong', { text: pin.mac + ' - ' + role }),
                forget,
            ]);
        }));
    }

    function renderSwitch(data) {
        const box = document.getElementById('ports-switch');
        const title = document.getElementById('ports-switch-title');
        const text = document.getElementById('ports-switch-text');
        const keep = document.getElementById('ports-switch-keep');
        if (!box || !title || !text || !keep) return;
        const sw = data && data.wan_switch;
        if (countdownTimer) { clearInterval(countdownTimer); countdownTimer = null; }
        if (!sw || (sw.finished && Date.now() / 1000 - (sw.deadline || 0) > 600)) {
            box.classList.add('hidden');
            return;
        }
        box.classList.remove('hidden');
        if (sw.finished) {
            keep.hidden = true;
            title.textContent = sw.result === 'ok'
                ? tr('ports.switch.ok', 'Internet port changed to {name}.', { name: sw.target_name })
                : tr('ports.switch.undone', 'The change to {name} was undone.', { name: sw.target_name });
            text.textContent = sw.result === 'ok' ? '' : tr('ports.switch.undoneText', '{name} is the internet port again.', { name: sw.previous_name || '-' });
            return;
        }
        if (sw.confirmed) {
            keep.hidden = true;
            title.textContent = tr('ports.switch.kept', 'Kept. Finishing the change...');
            text.textContent = '';
            return;
        }
        title.textContent = tr('ports.switch.title', 'Internet port moved to {name}', { name: sw.target_name });
        if (!sw.waiting) {
            keep.hidden = true;
            text.textContent = tr('ports.switch.restarting', 'The router is restarting the network. Keep the setting once the countdown appears.');
            return;
        }
        keep.hidden = false;
        const tick = () => {
            const left = Math.max(0, Math.round((sw.deadline || 0) - Date.now() / 1000));
            text.textContent = tr('ports.switch.countdown',
                'If this page works and you have internet, keep the setting. Otherwise it is undone in {seconds} s.',
                { seconds: left });
        };
        tick();
        countdownTimer = setInterval(tick, 1000);
    }

    async function keepSwitch() {
        try {
            const res = await send('POST', '/wan-switch/confirm');
            renderSwitch({ wan_switch: res && res.wan_switch });
        } catch (e) {
            if (e.status === 409 && e.code === 'ports.error.switch_not_ready') {
                await refresh();
                return;
            }
            showError(e.message);
        }
    }

    function applyPorts(data, meta) {
        if (!data || !data.ports) return;
        last = data;
        clearError();
        renderChassis(data);
        renderDetail();
        renderChecks(data);
        renderUnsupported(data);
        renderAbsent(data);
        renderSwitch(data);
        if (window.PageFreshness) window.PageFreshness.markFrom(meta);
    }

    async function refresh() {
        try {
            const data = await send('GET', '');
            applyPorts(data);
            if (window.PageFreshness) window.PageFreshness.mark();
            if (window.InstantCache && data) {
                window.InstantCache.store('ports:overview', data);
            }
        } catch (e) {
            if (e.name === 'AbortError') return;
            if (window.PageFreshness) window.PageFreshness.markFailed();
            if (last && last.wan_switch && !last.wan_switch.finished) {
                const live = document.getElementById('ports-live');
                if (live) live.textContent = tr('ports.reconnecting', 'Reconnecting to the router...');
                return;
            }
            showError(e.message);
        }
    }

    function schedule() {
        stop();
        timer = setInterval(() => {
            if (!document.hidden) refresh();
        }, POLL_MS);
    }

    function stop() {
        if (timer) { clearInterval(timer); timer = null; }
    }

    function init(ctx) {
        pageSignal = ctx && ctx.signal ? ctx.signal : null;
        selectedMac = null;
        animateChassis = true;
        last = null;
        const keep = document.getElementById('ports-switch-keep');
        if (keep) keep.addEventListener('click', keepSwitch);
        if (window.InstantCache) {
            window.InstantCache.hydrate('ports:overview', applyPorts);
        }
        refresh();
        schedule();
    }

    function teardown() {
        stop();
        if (countdownTimer) { clearInterval(countdownTimer); countdownTimer = null; }
    }

    window.GadnetPortsKit = {
        send, el, tr, confirmDialog, showToast, portDiagram, portFactGroup, portDuplexText,
        get topologyRevision() { return topologyRevision; },
    };

    if (typeof window.registerPageBootstrap === 'function') {
        window.registerPageBootstrap('ports', init, teardown);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => init());
    } else {
        init();
    }
})();
