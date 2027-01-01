'use strict';

(function () {
    const API = '/admin/api/network/switch';
    const OVERVIEW = '/admin/api/network/switches/overview';
    const REFRESH_MS = 60000;
    const RECONNECT_REFRESH_MS = 3000;
    const CACHE_KEY = 'ports:switches';
    const CACHE_OPTIONS = { storage: 'session' };
    const ICONS = '/static/images/icons/24/';

    let kit = null;
    let timer = null;
    let reconnectTimer = null;
    let overview = null;
    const statuses = new Map();
    const cachedStatuses = new Set();
    const selected = new Map();
    let renderedData = null;
    let renderedTopology = null;
    let topologyTarget = null;
    let busy = false;
    let cachedOverview = false;
    let readGeneration = 0;
    let refreshing = null;

    const tr = (key, fallback, params) => kit.tr(key, fallback, params);
    const el = (tag, attrs, children) => kit.el(tag, attrs, children);

    function showError(message) {
        const box = document.getElementById('switches-error');
        const detail = document.getElementById('switches-error-detail');
        if (!box || !detail) return;
        detail.textContent = message;
        box.classList.remove('hidden');
        if (box.scrollIntoView) box.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }

    function clearError() {
        const box = document.getElementById('switches-error');
        if (box) box.classList.add('hidden');
    }

    function managementUnreachableText() {
        return tr('switches.managementUnreachable', 'The router cannot reach the switch on its management LAN. Check its IP address and DHCP settings.');
    }

    function errorText(e) {
        if (e?.code === 'switch.error.management_unreachable') return managementUnreachableText();
        if (e?.code === 'switch.error.credentials_rejected') {
            return tr('switches.credentialsRejected', 'The switch refused the login. Check the username and password.');
        }
        if (e?.code === 'switch.error.credentials_storage') {
            return tr('switches.credentialsStorage', 'The switch accepted the login, but the router could not save the credentials. Try again.');
        }
        if (e && e.stepUp) {
            return tr('switches.stepUp', 'The change was not saved: it needs a fresh passkey confirmation (or the admin certificate). Try again and confirm with your passkey.');
        }
        return (e && e.message) || tr('switches.failed', 'The switch did not accept the change.');
    }

    async function run(button, work) {
        if (busy) return;
        busy = true;
        readGeneration++;
        if (button) button.disabled = true;
        clearError();
        try {
            await work();
        } catch (e) {
            if (e && e.name === 'AbortError') return;
            showError(errorText(e));
        } finally {
            busy = false;
            if (button && button.isConnected) button.disabled = false;
        }
    }

    function zonesOf(sw) {
        return (sw && sw.zones) || (overview && overview.zones) || [];
    }

    function zoneOfVlan(sw, vid) {
        return zonesOf(sw).find((z) => z.vlan_id === vid) || null;
    }

    function uplinkOf(sw) {
        const up = sw.uplink || {};
        return typeof up.effective === 'number' ? up.effective : null;
    }

    function uplinkUnverified(sw) {
        return !!(sw.uplink && sw.uplink.uplink_verified === false && sw.uplink.effective);
    }

    function uplinkUnverifiedText(sw) {
        return tr('switches.uplinkUnverified', 'The router cannot check that port {port} is the cable to the router: this switch shows no address table. If it is not, moving a port disconnects the switch - check the cable first.', { port: sw.uplink.effective });
    }

    function uplinkBlocked(sw) {
        return !!(sw.uplink && sw.uplink.refusal);
    }

    function speedText(p, includeDuplex = true) {
        if (!p || !p.state || p.state === 'unknown') return tr('switches.unknown', 'Unknown');
        if (p.state !== 'up') return tr('switches.noCable', 'No cable');
        const speed = p.speed_mbps >= 1000 ? numberText(p.speed_mbps / 1000) + ' Gb/s'
            : p.speed_mbps > 0 ? numberText(p.speed_mbps) + ' Mb/s'
                : p.speed && p.speed !== 'unknown' ? p.speed.replace('M', ' Mb/s').replace('G', ' Gb/s') : '';
        const duplex = includeDuplex && p.duplex === 'half' ? tr('switches.halfDuplex', 'half duplex') : '';
        return [speed, duplex].filter(Boolean).join(', ') || tr('switches.linkUp', 'Connected');
    }

    function memberships(status, port) {
        const out = { untagged: [], tagged: [] };
        (status.vlans || []).forEach((v) => {
            (v.ports || []).forEach((m) => {
                if (m.port === port) (m.tagged ? out.tagged : out.untagged).push(v.vlan_id);
            });
        });
        return out;
    }

    function pvidOf(status, port) {
        const ps = (status.port_status || []).find((p) => p.port === port);
        if (ps && ps.vlan_id) return ps.vlan_id;
        const m = memberships(status, port);
        return m.untagged.length === 1 ? m.untagged[0] : null;
    }

    function portRole(sw, status, port) {
        if (!overview.vlan_mode) return null;
        if (port === uplinkOf(sw)) {
            return { cls: 'role-trunk', text: tr('switches.uplink', 'To the router') };
        }
        if (!status || status.error || status.vlan_error) return { cls: 'role-off', text: tr('switches.unknown', 'Unknown') };
        const pvid = pvidOf(status, port);
        const zone = pvid ? zoneOfVlan(sw, pvid) : null;
        if (zone) return { cls: 'role-zone', text: zone.name };
        if (pvid === 1 || pvid === null) return { cls: 'role-lan', text: tr('switches.vlan1', 'VLAN 1 (LAN)') };
        return { cls: 'role-orphan', text: tr('switches.vlanNoZone', 'VLAN {vid}, no zone', { vid: pvid }) };
    }

    const ROLE_TEXT = {
        lan: ['switches.role.lan', 'LAN'],
        zone: ['switches.role.zone', 'zone'],
        trunk: ['switches.role.trunk', 'VLAN trunk'],
        wan: ['switches.role.wan', 'internet'],
        wan2: ['switches.role.wan2', 'spare internet'],
        off: ['switches.role.off', 'unused'],
        new: ['switches.role.new', 'new'],
    };

    function uplinkCheck(sw) {
        const rp = sw.router_port;
        if (!rp) {
            return ['info', tr('switches.uplink.unseen', 'The router has not seen this switch\'s address on any of its ports yet, so it cannot check the cable to the router.')];
        }
        const port = rp.name;
        const role = rp.role && ROLE_TEXT[rp.role] ? tr(ROLE_TEXT[rp.role][0], ROLE_TEXT[rp.role][1]) : (rp.role || '?');
        switch (rp.uplink) {
            case 'flat':
                return ['ok', tr('switches.uplink.flat', 'Connected to router port {port}.', { port })];
            case 'trunk':
                return ['ok', tr('switches.uplink.trunk', 'Connected to router port {port}, which carries every zone VLAN.', { port })];
            case 'tagged':
                return ['ok', tr('switches.uplink.tagged', 'The switch is managed over VLAN {vid} on router port {port}.', { port, vid: rp.vid })];
            case 'partial':
                return ['warning', tr('switches.uplink.partial', 'Router port {port} does not carry VLAN {vlans}. Switch ports in those VLANs would have no connection - add the zones to the trunk of {port} above.', { port, vlans: (rp.missing_vlans || []).join(', ') })];
            default:
                return ['critical', tr('switches.uplink.notTrunk', 'Router port {port} is a {role} port, not a VLAN trunk: the router drops the tagged zone VLANs the switch sends there. Make {port} the VLAN trunk above, or plug the switch into the trunk port.', { port, role })];
        }
    }

    function switchUplinkCheck(sw) {
        const up = sw.uplink || {};
        if (up.refusal === 'uplink_mismatch') {
            return ['critical', tr('switches.uplinkPort.mismatch', 'Port {chosen} is set as the port to the router, but the switch sees the router on port {detected}. Nothing is written to the switch until you confirm which port is right below.', { chosen: up.override, detected: up.detected })];
        }
        if (up.refusal === 'uplink_unknown') {
            return ['warning', tr('switches.uplinkPort.unknown', 'The router cannot tell which port of this switch leads to it. Choose it below - until then the router does not change the switch.')];
        }
        if (up.source === 'admin') {
            return ['ok', tr('switches.uplinkPort.chosen', 'Port {port} leads to the router (your choice).', { port: up.effective })];
        }
        return ['ok', tr('switches.uplinkPort.detected', 'Port {port} leads to the router (found in the switch\'s address table).', { port: up.effective })];
    }

    function checkItem(severity, text) {
        const icon = { ok: 'check.png', info: 'info.png', warning: 'alert-triangle.png', critical: 'alert-circle.png' };
        return el('li', { class: 'ports-check sev-' + severity }, [
            el('img', { src: ICONS + (icon[severity] || 'info.png'), alt: '', class: 'icon-png' }),
            el('span', { text }),
        ]);
    }

    function renderModeNote() {
        const note = document.getElementById('switches-mode');
        if (!note || !overview) return;
        let text;
        if (!overview.vlan_mode) {
            text = tr('switches.mode.flat', 'The router runs without VLANs (flat mode). Switches are listed, but moving their ports to zones needs VLAN mode on the Zones page.');
        } else if (overview.auto_sync) {
            text = tr('switches.mode.auto', 'A new or deleted zone is written to the switches automatically (SWITCH_AUTO_SYNC).');
        } else {
            text = tr('switches.mode.manual', 'The router writes to a switch only when you press "Sync zone VLANs" or move a port. A new zone is not added to the switches by itself.');
        }
        note.textContent = text;
    }

    function socket(sw, status, n, onSelect) {
        const ps = status && status.port_status ? status.port_status.find((p) => p.port === n) : null;
        const role = portRole(sw, status, n);
        const up = !!(ps && ps.state === 'up');
        const name = tr('switches.portName', 'Port {n}', { n });
        const link = speedText(ps);
        const cls = ['port', role?.cls || 'role-off'];
        if (!up) cls.push('no-cable');
        const btn = el('button', {
            type: 'button',
            id: 'switch-port-' + sw.mac.replace(/:/g, '') + '-' + n,
            class: cls.join(' '),
            'aria-controls': portDetailId(sw),
            'aria-pressed': selected.get(sw.mac) === n ? 'true' : 'false',
            'aria-label': role
                ? tr('switches.portAria', 'Port {n}: {role}, {state}', { n, role: role.text, state: link })
                : [name, link].join(', '),
        }, [
            el('span', { class: 'port-leds', 'aria-hidden': 'true' }, [
                el('span', { class: 'ports-led link' + (up ? ' on' : '') }),
                el('span', { class: 'ports-led activity' + (up ? ' on' : '') }),
            ]),
            el('span', { class: 'port-socket', 'aria-hidden': 'true' }),
            el('span', { class: 'port-name', text: name }),
            role && el('span', { class: 'port-role', text: role.text }),
            el('span', { class: 'port-speed', text: link }),
        ]);
        btn.addEventListener('click', () => onSelect(n));
        return btn;
    }

    function portDetailId(sw) {
        return 'switch-details-' + sw.mac.replace(/:/g, '');
    }

    function renderPortSelection(box, sw, status) {
        const n = selected.get(sw.mac);
        box.replaceChildren();
        if (n && status && !status.error && sw.connected) {
            box.appendChild(portDetail(sw, status, n));
        } else if (n) {
            box.appendChild(el('p', { class: 'description', text: tr('switches.portUnavailable', "The switch's port settings cannot be read now.") }));
        }
    }

    function onOff(value) {
        if (value === true) return tr('switches.fact.on', 'On');
        if (value === false) return tr('switches.fact.off', 'Off');
        return null;
    }

    function configuredMode(port) {
        if (port?.autonegotiation === true) return tr('switches.fact.auto', 'Auto-negotiation');
        if (!port?.configured_speed) return null;
        return [speedText({ state: 'up', speed: port.configured_speed }, false), kit.portDuplexText(port.configured_duplex)]
            .filter(Boolean).join(', ');
    }

    function counterId(mac, field) {
        return 'switch-counter-' + mac.replace(/:/g, '') + '-' + field;
    }

    function numberText(value) {
        return new Intl.NumberFormat(document.documentElement?.lang || undefined).format(
            typeof value === 'string' ? BigInt(value) : value
        );
    }

    function counterValues(port) {
        return { ...port?.packets, ...port?.interface_counters };
    }

    function updateSelectedCounters() {
        for (const [mac, n] of selected) {
            const port = statuses.get(mac)?.port_status?.find((p) => p.port === n);
            for (const [field, value] of Object.entries(counterValues(port))) {
                if (value == null) continue;
                const cell = document.getElementById(counterId(mac, field));
                if (cell) cell.textContent = numberText(value);
            }
        }
    }

    function trafficDirection(sw, counters, direction) {
        const receiving = direction === 'rx';
        const metrics = [
            ['good', tr('switches.diagram.packets', 'Good packets')],
            ['bad', tr('switches.diagram.markedBad', 'Packets marked bad')],
            ['octets', tr('switches.diagram.bytes', 'Bytes')],
            ['errors', tr('switches.diagram.errors', 'Packet errors')],
            ['discards', tr('switches.diagram.discards', 'Packets discarded')],
        ];
        const entries = [];
        for (const [kind, label] of metrics) {
            const field = direction + '_' + kind;
            const value = counters[field];
            if (value == null) continue;
            entries.push(el('div', { class: 'port-traffic-metric' }, [
                el('dt', { text: label }),
                el('dd', { id: counterId(sw.mac, field), text: numberText(value) }),
            ]));
        }
        return el('section', { class: 'port-traffic port-traffic-' + direction }, [
            el('h5', { text: receiving ? tr('switches.diagram.receive', 'Receive')
                : tr('switches.diagram.transmit', 'Transmit') }),
            entries.length ? el('dl', { class: 'port-traffic-metrics' }, entries)
                : el('p', { class: 'description', text: tr('switches.diagram.noCounters', 'Counters unavailable') }),
        ]);
    }

    function portDetail(sw, status, n) {
        const ps = (status.port_status || []).find((p) => p.port === n);
        const m = memberships(status, n);
        const pvid = pvidOf(status, n);
        const counters = counterValues(ps);
        const box = el('div', { class: 'port-detail' }, [
            kit.portDiagram({
                name: tr('switches.portName', 'Port {n}', { n }),
                interfaceName: ps?.interface_name,
                link: ps?.state === 'down' ? tr('switches.diagram.linkDown', 'Link down') : speedText(ps, false),
                duplex: ps?.duplex,
                active: ps?.state === 'up',
                start: trafficDirection(sw, counters, 'rx'),
                end: trafficDirection(sw, counters, 'tx'),
                directional: true,
            }),
            kit.portFactGroup(tr('switches.diagram.settings', 'Link settings'), [
                [tr('switches.fact.portEnabled', 'Port enabled'), onOff(ps?.enabled)],
                [tr('switches.fact.configuredMode', 'Speed setting'), configuredMode(ps)],
                [tr('switches.fact.flowConfigured', 'Flow control setting'), onOff(ps?.flow_control_configured)],
                [tr('switches.fact.flowActive', 'Flow control active'), onOff(ps?.flow_control_active)],
                [tr('switches.fact.lag', 'Link aggregation'), ps?.lag_group == null ? null
                    : ps.lag_group || tr('switches.fact.noLag', 'No group')],
            ]),
            kit.portFactGroup(tr('switches.vlansTitle', 'VLANs on the switch'), [
                [tr('switches.fact.pvid', 'Untagged traffic enters'), pvid ? tr('ports.zoneVlan', 'VLAN {vid}', { vid: pvid }) : null],
                [tr('switches.fact.untagged', 'Untagged in'), status.vlan_error ? null : m.untagged.join(', ') || '-'],
                [tr('switches.fact.tagged', 'Tagged in'), status.vlan_error ? null : m.tagged.join(', ') || '-'],
            ]),
        ]);

        if (!overview.vlan_mode) {
            box.appendChild(el('p', { class: 'description' }, [
                el('span', { text: tr('switches.needsVlanMode', 'To assign this port to a zone, enable VLAN mode.') + ' ' }),
                el('a', { href: '/admin/zones', text: tr('ports.flatLink', 'Network topology (Zones page)') }),
            ]));
            return box;
        }
        if (status.vlan_error || cachedOverview || cachedStatuses.has(sw.mac)) return box;

        if (n === uplinkOf(sw)) {
            box.appendChild(el('p', { class: 'description', text: tr('switches.uplinkHelp', 'This port leads to the router and carries every zone tagged. It cannot become an access port - "Sync zone VLANs" keeps it up to date.') }));
            return box;
        }
        if (uplinkBlocked(sw)) {
            box.appendChild(el('p', { class: 'description', text: tr('switches.uplinkFirst', 'Choose the switch\'s port to the router first (above the ports).') }));
            return box;
        }
        const zones = zonesOf(sw);
        if (!zones.length) {
            box.appendChild(el('p', { class: 'description', text: tr('switches.noZoneVlans', 'No zone has a VLAN id, so there is nothing to move this port to.') }));
            return box;
        }
        const lan = el('option', { value: '1', text: tr('switches.backToLan', 'LAN (VLAN 1, no zone)') });
        if (pvid === 1 || pvid === null) lan.selected = true;
        const select = el('select', { id: 'switch-zone-' + sw.mac.replace(/:/g, '') + '-' + n, 'aria-label': tr('switches.zoneFor', 'Zone for port {n}', { n }) },
            [lan].concat(zones.map((z) => {
                const o = el('option', { value: String(z.vlan_id), text: z.name + ' · ' + tr('ports.zoneVlan', 'VLAN {vid}', { vid: z.vlan_id }) });
                if (z.vlan_id === pvid) o.selected = true;
                return o;
            })));
        const button = el('button', { type: 'button', class: 'btn btn-primary', text: tr('switches.move', 'Move port to this zone') });
        button.addEventListener('click', () => movePort(sw, n, Number(select.value), button));
        if (uplinkUnverified(sw)) {
            box.appendChild(el('p', { class: 'description', text: uplinkUnverifiedText(sw) }));
        }
        box.append(
            el('label', { class: 'ports-setting' }, [
                el('span', { text: tr('switches.zoneLabel', 'Zone') }),
                select,
                el('small', { text: tr('switches.moveHelp', 'The port becomes an access port of the zone: everything plugged into it is in that zone, and it leaves VLAN 1. A device behind it gets a new address from the zone.') }),
            ]),
            button,
        );
        return box;
    }

    function vlanTable(sw, status) {
        const vlans = (status.vlans || []).slice().sort((a, b) => a.vlan_id - b.vlan_id);
        if (!vlans.length) return el('p', { class: 'description', text: tr('switches.noVlans', 'The switch reports no VLANs.') });
        const head = el('tr', {}, [
            tr('switches.col.vlan', 'VLAN'), tr('switches.col.zone', 'Zone'),
            tr('switches.col.untagged', 'Untagged ports'), tr('switches.col.tagged', 'Tagged ports'),
        ].map((t) => el('th', { scope: 'col', text: t })));
        const rows = vlans.map((v) => {
            const zone = zoneOfVlan(sw, v.vlan_id);
            const ports = (tagged) => (v.ports || []).filter((p) => !!p.tagged === tagged).map((p) => p.port).join(', ') || '-';
            return el('tr', {}, [
                el('td', { text: String(v.vlan_id) + (v.name ? ' · ' + v.name : '') }),
                el('td', { text: zone ? zone.name : (v.vlan_id === 1 ? tr('switches.vlan1Short', 'LAN') : tr('switches.noZone', 'no zone')) }),
                el('td', { text: ports(false) }),
                el('td', { text: ports(true) }),
            ]);
        });
        return el('div', { class: 'switch-vlans' }, [
            el('table', { class: 'switch-vlan-table' }, [el('thead', {}, [head]), el('tbody', {}, rows)]),
        ]);
    }

    function actions(sw) {
        const bar = el('div', { class: 'switch-actions' });
        const add = (text, cls, handler, disabled = false) => {
            const b = el('button', { type: 'button', class: 'btn ' + cls, text, disabled });
            b.addEventListener('click', () => handler(b));
            bar.appendChild(b);
        };
        add(tr('switches.refresh', 'Refresh'), 'btn-secondary', (b) => run(b, async () => {
            if (cachedOverview) return refresh(true);
            await loadStatus(sw.mac, readGeneration);
            render();
            storeSnapshot();
        }));
        if (cachedOverview) return bar;
        if (overview.vlan_mode) {
            const status = statuses.get(sw.mac);
            const blocked = !sw.connected || !status || cachedStatuses.has(sw.mac) || !!status.error || !!status.vlan_error
                || uplinkBlocked(sw) || !uplinkOf(sw);
            add(tr('switches.sync', 'Sync zone VLANs'), 'btn-primary', (b) => syncVlans(sw, b), blocked);
        }
        if (sw.uses_password) {
            add(tr('switches.password', 'Sign-in details'), 'btn-secondary', (b) => passwordDialog(sw, b));
        } else {
            add(tr('switches.rekey', 'Replace SNMP keys'), 'btn-secondary', () => snmpDialog(sw));
        }
        if (sw.added_by_address) {
            add(tr('switches.remove', 'Remove'), 'btn-danger', (b) => removeSwitch(sw, b));
        }
        return bar;
    }

    function portNumbers(sw, status) {
        const reported = (status?.port_status || []).map((port) => port.port);
        if (reported.length) return [...new Set(reported)].sort((a, b) => a - b);
        const count = Math.max(0, Math.min(Number(sw.ports) || 0, 64));
        return Array.from({ length: count }, (_, index) => index + 1);
    }

    function uplinkChooser(sw, status) {
        const up = sw.uplink || {};
        const id = 'switch-uplink-' + sw.mac.replace(/:/g, '');
        const auto = el('option', { value: '', text: tr('switches.uplinkPort.auto', 'Find it automatically') });
        const options = [auto];
        for (const n of portNumbers(sw, status)) {
            const text = n === up.detected
                ? tr('switches.uplinkPort.optionSeen', 'Port {n} (the switch sees the router here)', { n })
                : tr('switches.portName', 'Port {n}', { n });
            const o = el('option', { value: String(n), text });
            if (n === up.override) o.selected = true;
            options.push(o);
        }
        if (up.override === null || up.override === undefined) auto.selected = true;
        const select = el('select', { id }, options);
        const save = el('button', { type: 'button', class: 'btn btn-secondary', text: tr('switches.uplinkPort.save', 'Save') });
        save.addEventListener('click', () => setUplink(sw, select.value ? Number(select.value) : null, save));
        const box = el('div', { class: 'switch-uplink-choice' }, [
            el('label', { class: 'ports-setting', for: id }, [
                el('span', { text: tr('switches.uplinkPort.label', 'Port to the router') }),
                select,
                el('small', { text: tr('switches.uplinkPort.help', 'The switch port with the cable to the router. It carries every zone VLAN tagged and stays in VLAN 1; the next sync moves the zone VLANs to it.') }),
            ]),
            save,
        ]);
        if (up.mismatch && up.detected) {
            const use = el('button', { type: 'button', class: 'btn btn-primary', text: tr('switches.uplinkPort.useDetected', 'Use port {port}', { port: up.detected }) });
            use.addEventListener('click', () => setUplink(sw, up.detected, use));
            box.appendChild(use);
        }
        return box;
    }

    function deviceTitle(sw) {
        return sw.name || [sw.manufacturer, sw.model].filter(Boolean).join(' ') || sw.mac;
    }

    function deviceAnchor(sw) {
        return 'ports-device-switch-' + sw.mac.replace(/:/g, '').toLowerCase();
    }

    function focusTopologyDevice(event) {
        const id = event.currentTarget.getAttribute('aria-controls');
        const device = document.getElementById(id);
        if (!device) return;
        if (topologyTarget) document.getElementById(topologyTarget)?.classList.remove('is-topology-target');
        topologyTarget = id;
        device.classList.add('is-topology-target');
        device.focus({ preventScroll: true });
        device.scrollIntoView({ block: 'start', inline: 'nearest' });
    }

    function topologySwitch(node) {
        const button = el('button', { type: 'button', class: 'ports-topology-node', 'aria-controls': node.anchor }, [
            el('span', { class: 'ports-topology-icon ports-topology-switch', 'aria-hidden': 'true' }),
            el('span', {}, [
                el('strong', { text: node.name }),
                el('small', { text: node.address }),
            ]),
        ]);
        button.addEventListener('click', focusTopologyDevice);
        return el('li', {}, [button]);
    }

    function switchCardAttributes(sw, title) {
        const id = deviceAnchor(sw);
        return {
            class: 'ports-device switch-unit' + (topologyTarget === id ? ' is-topology-target' : ''),
            id,
            'aria-label': title,
            tabindex: '-1',
        };
    }

    function renderTopology(switches) {
        const box = document.getElementById('ports-topology-branches');
        if (!box) return;
        const nodes = switches.map((sw) => ({
            anchor: deviceAnchor(sw),
            name: deviceTitle(sw),
            address: sw.ip || sw.mac,
            routerPort: typeof sw.router_port === 'string' ? sw.router_port : sw.router_port?.name,
        }));
        const data = JSON.stringify(nodes);
        if (data === renderedTopology) return;
        renderedTopology = data;

        const groups = new Map();
        for (const node of nodes) {
            const port = node.routerPort || '';
            if (!groups.has(port)) groups.set(port, []);
            groups.get(port).push(node);
        }
        const branch = (label, members) => el('li', {}, [
            el('span', { class: 'ports-topology-branch-label', text: label }),
            el('ul', { class: 'ports-topology-switches' }, members.map(topologySwitch)),
        ]);
        const attached = [...groups.keys()].filter(Boolean).sort();
        box.replaceChildren();
        if (attached.length) {
            box.appendChild(el('ul', { class: 'ports-topology-tree' }, attached.map((port) =>
                branch(port, groups.get(port)))));
        }
        if (groups.has('')) {
            box.appendChild(el('ul', { class: 'ports-topology-unknown' }, [
                branch(tr('switches.topology.unknown', 'Connection not identified'), groups.get('')),
            ]));
        }
    }

    function switchCard(sw, animate) {
        const status = statuses.get(sw.mac);
        const title = deviceTitle(sw);
        const badge = sw.connected
            ? el('span', { class: 'switch-badge on', text: tr('switches.connected', 'Managed') })
            : el('span', { class: 'switch-badge off', text: tr('switches.notConnected', 'Not connected') });
        const card = el('article', switchCardAttributes(sw, title), [
            el('header', { class: 'switch-unit-header' }, [
                el('div', {}, [
                    el('h3', { class: 'switch-unit-title', text: title }),
                    el('p', { class: 'switch-unit-sub', text: [sw.ip, sw.mac, sw.driver_label, sw.hardware_version, sw.firmware].filter(Boolean).join(' · ') }),
                ]),
                badge,
            ]),
        ]);
        const [sev, text] = uplinkCheck(sw);
        const checks = el('ul', { class: 'ports-checks switch-checks' }, [checkItem(sev, text)]);
        if (sw.connected && overview.vlan_mode) {
            const [usev, utext] = switchUplinkCheck(sw);
            checks.appendChild(checkItem(usev, utext));
        }
        if (status?.error_code === 'management_unreachable') {
            checks.appendChild(checkItem('warning', managementUnreachableText()));
        } else if (!sw.connected) {
            checks.appendChild(checkItem('warning', sw.uses_password
                ? tr('switches.noSession', 'The router cannot sign in to this switch. Enter its admin user and password under "Sign-in details".')
                : tr('switches.noSessionSnmp', 'The switch does not answer over SNMPv3 with the stored keys. Check it is on, or replace the keys.')));
        } else if (status?.error) {
            checks.appendChild(checkItem('warning', tr('switches.readFailed', 'The switch did not answer: {error}', { error: status.error })));
        } else if (overview.vlan_mode && status?.vlan_error) {
            checks.appendChild(checkItem('warning', tr('switches.vlanTableUnavailable', 'The VLAN table could not be read. {error}', { error: status.vlan_error })));
        }
        card.appendChild(checks);
        if (sw.connected && overview.vlan_mode && !cachedOverview && !cachedStatuses.has(sw.mac)) {
            card.appendChild(uplinkChooser(sw, status));
        }

        const numbers = portNumbers(sw, status);
        const chassis = switchChassis(title, animate && numbers.length > 0);
        const detail = el('div', { class: 'ports-device-detail', id: portDetailId(sw) });
        const sockets = new Map();
        const onSelect = (n) => {
            const previous = selected.get(sw.mac);
            const next = previous === n ? null : n;
            sockets.get(previous)?.setAttribute('aria-pressed', 'false');
            if (next !== null) sockets.get(next).setAttribute('aria-pressed', 'true');
            selected.set(sw.mac, next);
            renderPortSelection(detail, sw, statuses.get(sw.mac));
        };
        for (const n of numbers) {
            const button = socket(sw, status, n, onSelect);
            sockets.set(n, button);
            chassis.appendChild(button);
        }
        renderPortSelection(detail, sw, status);
        card.appendChild(chassis);
        card.appendChild(detail);

        if (status && !status.error && !status.vlan_error && sw.connected) {
            card.appendChild(el('details', { class: 'ports-settings' }, [
                el('summary', { text: tr('switches.vlansTitle', 'VLANs on the switch') }),
                vlanTable(sw, status),
            ]));
        }
        card.appendChild(actions(sw));
        return card;
    }

    function switchChassis(title, animate, role = 'group') {
        return el('div', {
            class: 'ports-chassis switch-chassis' + (animate ? ' is-entering' : ''),
            role,
            'aria-label': tr('switches.portsOf', 'Ports of {name}', { name: title }),
        });
    }

    function observedCard(sw, animate) {
        const title = sw.name;
        const numbers = portNumbers(sw);
        const chassis = switchChassis(title, animate && numbers.length > 0, 'list');
        for (const n of numbers) chassis.appendChild(el('div', { class: 'port role-off', role: 'listitem' }, [
            el('span', { class: 'port-socket', 'aria-hidden': 'true' }),
            el('span', { class: 'port-name', text: tr('switches.portName', 'Port {n}', { n }) }),
            el('span', { class: 'port-role', text: tr('switches.unknown', 'Unknown') }),
        ]));
        return el('article', switchCardAttributes(sw, title), [
            el('header', { class: 'switch-unit-header' }, [
                el('div', {}, [
                    el('h3', { class: 'switch-unit-title', text: title }),
                    el('p', { class: 'switch-unit-sub', text: [sw.ip, sw.mac, sw.router_port].filter(Boolean).join(' · ') }),
                ]),
            ]),
            el('p', { class: 'description', text: tr('switches.portUnavailable', "The switch's port settings cannot be read now.") }),
            chassis,
        ]);
    }

    function render() {
        const list = document.getElementById('switches-list');
        const empty = document.getElementById('switches-empty');
        const live = document.getElementById('switches-live');
        if (!list || !overview) return;
        const data = JSON.stringify([overview, cachedOverview, [...cachedStatuses], Array.from(statuses.entries()).map(([mac, status]) => [
            mac,
            status.port_status?.map(({ packets, interface_counters, ...port }) => ({
                ...port,
                counters: Object.entries(counterValues({ packets, interface_counters }))
                    .filter(([, value]) => value != null).map(([key]) => key),
            })),
            status.vlans, status.error, status.error_code, status.vlan_error,
        ])]);
        if (data === renderedData) {
            updateSelectedCounters();
            return;
        }
        const animate = renderedData === null;
        renderedData = data;
        renderModeNote();
        const switches = overview.switches || [];
        const observed = overview.observed_switches || [];
        renderTopology([...switches, ...observed]);
        const count = switches.length + observed.length;
        if (empty) empty.hidden = count > 0;
        if (live) {
            const countText = tr('switches.count', '{count} switch(es)', { count });
            live.textContent = cachedOverview || cachedStatuses.size
                ? countText + ' · ' + tr('switches.cachedReadings', 'Last saved readings')
                : countText;
        }
        const focusId = document.activeElement && document.activeElement.id;
        const choice = focusId && document.activeElement.tagName === 'SELECT' ? document.activeElement.value : null;
        list.replaceChildren(
            ...switches.map((sw) => switchCard(sw, animate)),
            ...observed.map((sw) => observedCard(sw, animate)),
        );
        if (focusId) {
            const again = document.getElementById(focusId);
            if (again) {
                if (choice !== null) again.value = choice;
                again.focus({ preventScroll: true });
            }
        }
    }

    function storeSnapshot(topologyRevision = kit.topologyRevision) {
        if (!overview || cachedOverview || topologyRevision !== kit.topologyRevision) return;
        window.InstantCache?.store(CACHE_KEY, {
            overview,
            statuses: [...statuses].filter(([mac, status]) =>
                status.connected && !status.error && !cachedStatuses.has(mac)),
        }, CACHE_OPTIONS);
    }

    async function loadOverview(generation) {
        const body = await kit.send('GET', OVERVIEW);
        if (generation !== readGeneration) return;
        overview = body.data || { switches: [], zones: [] };
        cachedOverview = false;
        const connected = new Set((overview.switches || []).filter(s => s.connected).map(s => s.mac));
        for (const mac of statuses.keys()) {
            if (connected.has(mac)) continue;
            statuses.delete(mac);
            cachedStatuses.delete(mac);
        }
    }

    async function loadStatus(mac, generation = readGeneration) {
        try {
            const body = await kit.send('GET', API + '/' + encodeURIComponent(mac));
            if (generation !== readGeneration) return;
            const status = body.data || {};
            cachedStatuses.delete(mac);
            statuses.set(mac, status.connected ? status : {
                error: status.error || tr('switches.unreachable', 'not reachable'),
                error_code: status.error_code,
            });
        } catch (e) {
            if (e && e.name === 'AbortError') throw e;
            if (generation !== readGeneration) return;
            statuses.set(mac, { error: e.message });
            cachedStatuses.delete(mac);
        }
    }

    async function refresh(withStatus) {
        const generation = readGeneration;
        const topologyRevision = kit.topologyRevision;
        if (refreshing === generation) return;
        refreshing = generation;
        if (reconnectTimer !== null) {
            clearTimeout(reconnectTimer);
            reconnectTimer = null;
        }
        try {
            await loadOverview(generation);
            if (generation !== readGeneration) return;
            const connected = (overview.switches || []).filter((sw) => sw.connected);
            render();
            if (withStatus) {
                await Promise.all(connected.map(async (sw) => {
                    await loadStatus(sw.mac, generation);
                    if (generation === readGeneration) render();
                }));
            }
            if (generation === readGeneration) storeSnapshot(topologyRevision);
            if (generation === readGeneration && overview.reconnecting) {
                reconnectTimer = setTimeout(() => {
                    reconnectTimer = null;
                    poll();
                }, RECONNECT_REFRESH_MS);
            }
        } catch (e) {
            if (generation !== readGeneration || e?.name === 'AbortError') return;
            showError(errorText(e));
        } finally {
            if (refreshing === generation) refreshing = null;
        }
    }

    async function movePort(sw, port, vlanId, button) {
        const zone = zoneOfVlan(sw, vlanId);
        const zoneName = vlanId === 1 ? tr('switches.vlan1Short', 'LAN') : (zone ? zone.name : vlanId);
        const question = vlanId === 1
            ? tr('switches.moveLanConfirm', 'Port {port} of {name} goes back to the LAN (VLAN 1) and leaves every zone VLAN. The device plugged into it loses its connection for a moment and gets a LAN address. Continue?',
                { port, name: sw.model || sw.mac })
            : tr('switches.moveConfirm', 'Port {port} of {name} becomes a port of the zone {zone} (VLAN {vid}). The device plugged into it loses its connection for a moment and gets an address from that zone. Continue?',
                { port, name: sw.model || sw.mac, zone: zoneName, vid: vlanId });
        const ok = await kit.confirmDialog(
            uplinkUnverified(sw) ? uplinkUnverifiedText(sw) + ' ' + question : question,
            tr('switches.moveButton', 'Move port'),
            tr('switches.moveTitle', 'Move the switch port?'));
        if (!ok) return;
        await run(button, async () => {
            await kit.send('PUT', API + '/' + encodeURIComponent(sw.mac) + '/ports/' + port, { vlan_id: vlanId });
            kit.showToast(sw.save_required
                ? tr('switches.movedSave', 'Port {port} is now in {zone}. Save the configuration on the switch itself, or it loses the change when it restarts.', { port, zone: zoneName })
                : tr('switches.moved', 'Port {port} is now in {zone}.', { port, zone: zoneName }));
            await loadStatus(sw.mac);
            render();
            storeSnapshot();
        });
    }

    async function syncVlans(sw, button) {
        const vids = zonesOf(sw).map((z) => z.vlan_id).join(', ');
        const params = { vlans: vids, port: uplinkOf(sw) };
        const ok = await kit.confirmDialog(
            sw.save_required
                ? tr('switches.syncConfirmSnmp', 'The router creates the zone VLANs ({vlans}) on the switch and tags them on port {port} (to the router). Ports it has moved to a zone get their zone back; other ports leave the zone VLANs. Over SNMP the switch does not save this by itself: save its configuration in its own interface afterwards, or it loses the change when it restarts. Continue?', params)
                : tr('switches.syncConfirm', 'The router creates the zone VLANs ({vlans}) on the switch, tags them on port {port} (to the router) and verifies the VLAN table afterwards. Ports it has moved to a zone get their zone back; other ports leave the zone VLANs. Continue?', params),
            tr('switches.syncButton', 'Sync'),
            tr('switches.syncTitle', 'Write the zone VLANs to the switch?'));
        if (!ok) return;
        await run(button, async () => {
            const body = await kit.send('POST', API + '/' + encodeURIComponent(sw.mac) + '/vlans/sync');
            const data = (body && body.data) || {};
            if (data.synced && data.save_required) kit.showToast(tr('switches.syncedSave', 'The zone VLANs are on the switch. Save its configuration in its own interface, or it loses them when it restarts.'));
            else if (data.synced) kit.showToast(tr('switches.synced', 'The zone VLANs are on the switch.'));
            else showError(tr('switches.syncErrors', 'The switch refused part of the change. Its VLANs below show what it has now.'));
            await loadStatus(sw.mac);
            render();
            storeSnapshot();
        });
    }

    async function setUplink(sw, port, button) {
        await run(button, async () => {
            await kit.send('PUT', API + '/' + encodeURIComponent(sw.mac) + '/uplink', { port });
            kit.showToast(port
                ? tr('switches.uplinkPort.saved', 'Port {port} is the switch\'s port to the router. "Sync zone VLANs" moves the zone VLANs to it.', { port })
                : tr('switches.uplinkPort.savedAuto', 'The router finds the switch\'s port to it by itself.'));
            await refresh(true);
        });
    }

    async function removeSwitch(sw, button) {
        const ok = await kit.confirmDialog(
            tr('switches.removeConfirm', 'The router forgets {name} and its SNMP keys. The switch keeps its own settings and VLANs. Continue?', { name: sw.model || sw.mac }),
            tr('switches.removeButton', 'Remove'),
            tr('switches.removeTitle', 'Remove the switch?'));
        if (!ok) return;
        await run(button, async () => {
            await kit.send('DELETE', API + '/' + encodeURIComponent(sw.mac));
            statuses.delete(sw.mac);
            cachedStatuses.delete(sw.mac);
            selected.delete(sw.mac);
            await refresh(false);
        });
    }

    async function discover(button) {
        await run(button, async () => {
            const live = document.getElementById('switches-live');
            if (live) live.textContent = tr('switches.searching', 'Looking for switches...');
            await kit.send('POST', API + '/discover');
            await refresh(true);
        });
    }

    function formDialog(titleText, intro, fields, submitLabel, save) {
        return new Promise((resolve) => {
            const dialog = el('dialog', { class: 'modal switch-dialog ports-page', 'aria-labelledby': 'switch-form-title' });
            const form = el('form', { class: 'modal-content switch-form', method: 'dialog', novalidate: true });
            const inputs = {};
            const error = el('p', { class: 'switch-form-error', role: 'alert', hidden: true });
            const body = el('div', { class: 'modal-body' }, [intro ? el('p', { class: 'description', text: intro }) : null]);
            fields.forEach((f) => {
                let input;
                if (f.options) {
                    input = el('select', { id: 'switch-f-' + f.name, name: f.name },
                        f.options.map(([value, text]) => el('option', { value, text, selected: value === f.value })));
                } else {
                    input = el('input', {
                        id: 'switch-f-' + f.name, name: f.name, type: f.type || 'text',
                        autocomplete: f.autocomplete || 'off', inputmode: f.inputmode, maxlength: f.maxlength,
                        placeholder: f.placeholder, spellcheck: 'false',
                    });
                    if (f.value !== undefined) input.value = String(f.value);
                }
                inputs[f.name] = input;
                body.appendChild(el('label', { class: 'ports-setting', for: input.id }, [
                    el('span', { text: f.label }), input, f.help ? el('small', { text: f.help }) : null,
                ]));
            });
            body.appendChild(error);
            const cancel = el('button', { type: 'button', class: 'btn btn-secondary', text: tr('action.cancel', 'Cancel') });
            const ok = el('button', { type: 'submit', class: 'btn btn-primary', text: submitLabel });
            form.append(
                el('div', { class: 'modal-header' }, [el('h2', { id: 'switch-form-title', text: titleText })]),
                body,
                el('div', { class: 'modal-footer' }, [cancel, ok]),
            );
            dialog.appendChild(form);
            let answer = null;
            let saving = false;
            form.addEventListener('submit', async (event) => {
                event.preventDefault();
                if (saving) return;
                const values = {};
                fields.forEach((field) => {
                    const value = inputs[field.name].value;
                    values[field.name] = field.type === 'password' ? value : value.trim();
                });
                const problem = fields.map((f) => f.check && f.check(values[f.name], values)).find(Boolean);
                if (problem) {
                    error.textContent = problem;
                    error.hidden = false;
                    return;
                }
                if (save) {
                    saving = true;
                    error.hidden = true;
                    ok.disabled = true;
                    cancel.disabled = true;
                    try {
                        await save(values);
                    } catch (e) {
                        if (e?.name !== 'AbortError') {
                            error.textContent = errorText(e);
                            error.hidden = false;
                        }
                        return;
                    } finally {
                        saving = false;
                        ok.disabled = false;
                        cancel.disabled = false;
                    }
                }
                answer = save ? true : values;
                dialog.close();
            });
            dialog.addEventListener('cancel', (event) => { if (saving) event.preventDefault(); });
            cancel.addEventListener('click', () => dialog.close());
            dialog.addEventListener('close', () => { dialog.remove(); resolve(answer); });
            document.body.appendChild(dialog);
            if (typeof dialog.showModal === 'function') dialog.showModal();
            else dialog.setAttribute('open', '');
            const first = fields.find((f) => f.value === undefined || f.value === '');
            (inputs[first ? first.name : fields[0].name]).focus();
        });
    }

    const required = (label) => (v) => (v ? null : tr('switches.form.required', '{field} is required.', { field: label }));
    const keyCheck = (label) => (v) => (v && v.length >= 8 && v.length <= 64 ? null
        : tr('switches.form.keyLength', '{field} must be 8 to 64 characters.', { field: label }));

    async function snmpDialog(sw) {
        const L = {
            ip: tr('switches.form.ip', 'Switch address'),
            uplink: tr('switches.form.uplink', 'Port that leads to the router'),
            user: tr('switches.form.user', 'SNMPv3 user'),
            authProto: tr('switches.form.authProto', 'Authentication'),
            authKey: tr('switches.form.authKey', 'Authentication key'),
            privProto: tr('switches.form.privProto', 'Encryption'),
            privKey: tr('switches.form.privKey', 'Encryption key'),
        };
        const values = await formDialog(
            sw ? tr('switches.rekeyTitle', 'Replace the SNMP keys') : tr('switches.addTitle', 'Add a switch over SNMPv3'),
            tr('switches.addIntro', 'For a switch of any brand that speaks the 802.1Q bridge MIB (Cisco, HPE/Aruba, Zyxel, D-Link, Netgear, MikroTik...). On the switch create an SNMPv3 user with authentication and encryption (authPriv) and write access to the bridge MIB. The router never uses SNMP v1/v2c, MD5 or DES.'),
            [
                { name: 'ip', label: L.ip, value: sw ? sw.ip : '', placeholder: '192.168.1.2', inputmode: 'decimal', maxlength: 45, check: required(L.ip) },
                { name: 'uplink_port', label: L.uplink, value: sw && sw.uplink && sw.uplink.override ? sw.uplink.override : '', inputmode: 'numeric', maxlength: 3,
                    help: tr('switches.form.uplinkHelpAuto', 'The switch port with the cable to the router. It stays a trunk and is never moved to a zone. Leave it empty and the router finds it in the switch\'s address table.'),
                    check: (v) => (v === '' || (/^\d{1,3}$/.test(v) && Number(v) >= 1) ? null : tr('switches.form.uplinkInvalid', 'Enter the port number, for example 1.')) },
                { name: 'username', label: L.user, maxlength: 32, check: required(L.user) },
                { name: 'auth_protocol', label: L.authProto, value: 'sha256',
                    options: [['sha256', 'SHA-256'], ['sha384', 'SHA-384'], ['sha512', 'SHA-512'], ['sha224', 'SHA-224'], ['sha', 'SHA-1']] },
                { name: 'auth_key', label: L.authKey, type: 'password', autocomplete: 'new-password', maxlength: 64, check: keyCheck(L.authKey) },
                { name: 'priv_protocol', label: L.privProto, value: 'aes128',
                    options: [['aes128', 'AES-128'], ['aes192', 'AES-192'], ['aes256', 'AES-256'], ['aes192c', 'AES-192 (Cisco)'], ['aes256c', 'AES-256 (Cisco)']] },
                { name: 'priv_key', label: L.privKey, type: 'password', autocomplete: 'new-password', maxlength: 64, check: keyCheck(L.privKey) },
            ],
            sw ? tr('switches.rekeyButton', 'Check and save') : tr('switches.addButton', 'Check and add'));
        if (!values) return;
        values.uplink_port = values.uplink_port ? Number(values.uplink_port) : null;
        await run(document.getElementById('switches-add'), async () => {
            const live = document.getElementById('switches-live');
            if (live) live.textContent = tr('switches.probing', 'Asking the switch...');
            const body = await kit.send('POST', API + '/snmp', values);
            const info = body && body.data && body.data[0];
            kit.showToast(tr('switches.added', 'Switch {name} added.', { name: info ? (info.model || info.mac) : values.ip }));
            await refresh(true);
        });
    }

    async function passwordDialog(sw, button) {
        const L = { user: tr('switches.form.adminUser', 'Admin user'), pass: tr('switches.form.adminPassword', 'Password') };
        const values = await formDialog(
            tr('switches.passwordTitle', 'Sign-in details of the switch'),
            tr('switches.passwordIntro', 'The user and password of the switch\'s own web page. The router keeps them encrypted and signs in again at once.'),
            [
                { name: 'username', label: L.user, value: 'admin', maxlength: 64, check: required(L.user) },
                { name: 'password', label: L.pass, type: 'password', autocomplete: 'current-password', maxlength: 64, check: required(L.pass) },
            ],
            tr('switches.passwordButton', 'Save and sign in'),
            (credentials) => kit.send('POST', API + '/' + encodeURIComponent(sw.mac) + '/credentials', credentials));
        if (!values) return;
        kit.showToast(tr('switches.passwordSaved', 'Credentials saved. The router is signed in to the switch.'));
        await run(button, () => refresh(true));
    }

    function stop() {
        readGeneration++;
        if (timer) { clearInterval(timer); timer = null; }
        if (reconnectTimer !== null) {
            clearTimeout(reconnectTimer);
            reconnectTimer = null;
        }
    }

    function poll() {
        if (!document.hidden && !busy && !document.querySelector('dialog[open]')) refresh(true);
    }

    function init() {
        kit = window.GadnetPortsKit;
        if (!kit || !document.getElementById('switches-list')) return;
        stop();
        overview = null;
        cachedOverview = false;
        statuses.clear();
        cachedStatuses.clear();
        selected.clear();
        renderedData = null;
        renderedTopology = null;
        topologyTarget = null;
        document.getElementById('ports-topology-router')?.addEventListener('click', focusTopologyDevice);
        busy = false;
        const find = document.getElementById('switches-discover');
        if (find) find.addEventListener('click', () => discover(find));
        const add = document.getElementById('switches-add');
        if (add) add.addEventListener('click', () => snmpDialog(null));
        window.InstantCache?.hydrate(CACHE_KEY, (snapshot) => {
            overview = snapshot.overview;
            cachedOverview = true;
            for (const [mac, status] of snapshot.statuses) {
                statuses.set(mac, status);
                cachedStatuses.add(mac);
            }
            render();
        }, CACHE_OPTIONS);
        refresh(true);
        timer = setInterval(poll, REFRESH_MS);
    }

    if (typeof window.registerPageBootstrap === 'function') {
        window.registerPageBootstrap('ports', init, stop);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
