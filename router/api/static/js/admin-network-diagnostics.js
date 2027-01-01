(function () {
    'use strict';
    let timer = null;
    let previous = null;
    let pending = false;
    let generation = 0;
    let lastRead = 0;
    let restarting = false;
    const tr = (text) => window.t ? window.t(text, text) : text;
    const el = (tag, text) => {
        const node = document.createElement(tag);
        if (text !== undefined) node.textContent = text;
        return node;
    };
    const value = (v) => v === null || v === undefined ? '—' : String(v);
    function bytes(v) {
        if (v === null || v === undefined || !Number.isFinite(v)) return '—';
        const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
        let index = 0;
        while (v >= 1024 && index < units.length - 1) { v /= 1024; index++; }
        return `${v.toFixed(index ? 1 : 0)} ${units[index]}`;
    }
    function rate(iface, snapshot, key) {
        const old = previous && previous.interfaces.find((i) => i.name === iface.name && i.mac === iface.mac);
        const seconds = previous ? snapshot.checked_at - previous.checked_at : 0;
        if (!old || seconds <= 0 || seconds > 30 || iface[key] == null || old[key] == null || iface[key] < old[key]) return '—';
        return `${bytes((iface[key] - old[key]) / seconds)}/s`;
    }
    function row(list, label, text) {
        list.append(el('dt', tr(label)), el('dd', text));
    }
    function badge(text, state) {
        const node = el('span', text);
        node.className = `nd-status nd-status--${state}`;
        return node;
    }
    function icon(name) {
        const node = el('img');
        node.src = `/static/images/icons/24/${name}.png`;
        node.alt = '';
        node.className = 'icon-png';
        return node;
    }
    function metric(label, text, hint, state) {
        const card = el('div');
        card.className = 'nd-metric';
        const labelNode = el('span', tr(label));
        labelNode.className = 'nd-metric-label';
        const val = el('strong', text);
        val.className = 'nd-metric-value';
        if (state) val.append(badge('', state));
        const sub = el('span', hint);
        sub.className = 'nd-metric-hint';
        card.append(labelNode, val, sub);
        return card;
    }
    function reason(code) {
        const labels = {
            ok: 'OK', timeout: 'Timeout', dns_error: 'DNS lookup failed', dns_empty: 'No DNS addresses',
            certificate_error: 'Certificate validation failed', tls_error: 'TLS handshake failed',
            connection_error: 'Connection failed', unexpected_status: 'Unexpected HTTP response',
        };
        return code ? tr(labels[code] || 'Unknown') : '—';
    }
    function table(headers, rows) {
        const wrap = el('div');
        wrap.className = 'table-responsive';
        wrap.style.overflowX = 'auto';
        const node = el('table');
        node.className = 'data-table';
        const head = el('thead');
        const heading = el('tr');
        headers.forEach((label) => { const th = el('th', tr(label)); th.scope = 'col'; heading.append(th); });
        head.append(heading);
        const body = el('tbody');
        rows.forEach((cells) => {
            const r = el('tr');
            cells.forEach((c) => { const td = el('td'); if (typeof c === 'object' && c) td.append(c); else td.textContent = c; r.append(td); });
            body.append(r);
        });
        node.append(head, body);
        wrap.append(node);
        return wrap;
    }
    function render(data, host) {
        const net = data.internet || {};
        const status = { online: 'Online', degraded: 'Internet unreliable', offline: 'Offline', unknown: 'Unknown' };
        const content = el('div');
        const summary = el('div');
        summary.className = 'nd-summary';
        const wan = data.interfaces.find((i) => i.wan);
        summary.append(
            metric('Internet', tr(status[net.status] || 'Unknown'), `DNS: ${net.dns_ok == null ? '—' : tr(net.dns_ok ? 'OK' : 'Failed')} · HTTPS: ${net.https_ok == null ? '—' : tr(net.https_ok ? 'OK' : 'Failed')}`, net.status === 'online' ? 'ok' : net.status === 'offline' ? 'error' : 'unknown'),
            metric('Internet (WAN)', wan ? wan.addresses[0] || '—' : '—', wan ? `${wan.name} · ${wan.speed_mbps ? wan.speed_mbps + ' Mb/s' : '—'}` : tr('Unavailable')),
            metric('System DNS servers', data.dns_servers[0] || '—', data.dns_servers.slice(1).join(' · ') || tr('System resolver')),
            metric('Default gateway', data.gateways[0] ? data.gateways[0].address : '—', data.gateways[0] ? data.gateways[0].interface : tr('Unavailable')),
        );
        content.append(summary);
        const tests = el('div');
        tests.className = 'nd-tests';
        const testsHeader = el('div');
        testsHeader.className = 'nd-section-title';
        const duration = el('span', `${value(net.duration_ms)} ms / ${value(net.timeout_sec)} s`);
        duration.className = 'nd-meta';
        testsHeader.append(el('h3', tr('Internet test results')), duration);
        tests.append(testsHeader);
        if (net.reason) content.append(el('p', reason(net.reason)));
        tests.append(table(['Test server', 'Resolved addresses', 'DNS', 'HTTPS', 'HTTP status'], (net.targets || []).map((t) => [
            t.host, (t.addresses || []).join(', ') || '—', badge(reason(t.dns_reason), t.dns_ok ? 'ok' : 'error'), badge(reason(t.https_reason), t.https_ok ? 'ok' : 'error'), value(t.http_status),
        ])));
        const help = el('p', tr('A failed probe does not identify a country block. Check its DNS, TLS or HTTP result before changing firewall rules.'));
        help.className = 'nd-footnote';
        tests.append(help);
        content.append(tests);
        const adaptersHeading = el('div');
        adaptersHeading.className = 'nd-section-title';
        adaptersHeading.append(el('h3', tr('Network adapters')), badge(String(data.interfaces.length), 'neutral'));
        content.append(adaptersHeading);
        const adapters = el('div');
        adapters.className = 'network-diagnostics-grid';
        data.interfaces.forEach((i) => {
            const card = el('section');
            card.className = 'nd-adapter';
            const header = el('div');
            header.className = 'nd-adapter-header';
            const name = el('div');
            name.className = 'nd-adapter-name';
            name.append(icon('network'), el('h4', i.name));
            if (i.wan) name.append(badge('WAN', 'brand'));
            header.append(name, badge(i.is_up == null ? tr('Unknown') : tr(i.is_up ? 'Up' : 'Down'), i.is_up == null ? 'unknown' : i.is_up ? 'ok' : 'error'));
            card.append(header);
            const traffic = el('div');
            traffic.className = 'nd-traffic';
            traffic.append(metric('Download rate', rate(i, data, 'bytes_recv'), `${tr('Downloaded')}: ${bytes(i.bytes_recv)}`), metric('Upload rate', rate(i, data, 'bytes_sent'), `${tr('Uploaded')}: ${bytes(i.bytes_sent)}`));
            card.append(traffic);
            const fields = el('dl');
            row(fields, 'IP addresses', i.addresses.join(', ') || '—');
            row(fields, 'MAC address', value(i.mac));
            row(fields, 'Link speed', i.speed_mbps ? `${i.speed_mbps} Mb/s` : '—');
            row(fields, 'MTU', value(i.mtu));
            row(fields, 'Receive / send errors', `${value(i.errors_in)} / ${value(i.errors_out)}`);
            row(fields, 'Receive / send drops', `${value(i.drops_in)} / ${value(i.drops_out)}`);
            card.append(fields);
            const actions = el('div');
            actions.className = 'nd-adapter-footer';
            const restart = el('button', tr('Restart network adapter'));
            restart.type = 'button';
            restart.className = 'btn btn-secondary';
            restart.disabled = !i.restartable;
            restart.prepend(icon('refresh'));
            restart.onclick = () => restartAdapter(i, restart);
            actions.append(restart);
            if (!i.restartable) {
                const hint = el('p', tr('Restart is available for enabled physical Ethernet adapters.'));
                hint.className = 'nd-footnote';
                actions.append(hint);
            }
            card.append(actions);
            adapters.append(card);
        });
        content.append(adapters);
        const footer = el('p', `${tr('Checked at')}: ${data.checked_at ? new Date(data.checked_at * 1000).toLocaleString() : '—'} · ${tr('Counters since interface start. Rates use consecutive readings.')}`);
        footer.className = 'nd-footnote';
        content.append(footer);
        if (data.errors.length) content.append(el('p', tr('Some system network data is unavailable.')));
        host.replaceChildren(content);
        previous = data;
    }
    async function restartAdapter(iface, button) {
        if (restarting || pending || !iface.restartable) return;
        const stepUp = window.GadnetStepUp;
        const status = document.getElementById('network-diagnostics-status');
        if (!stepUp || !status) return;
        const requestGeneration = generation;
        restarting = true;
        button.disabled = true;
        try {
            const confirmed = await stepUp.confirmDialog(
                tr('This briefly interrupts traffic through the selected adapter. Its role and saved settings stay unchanged.'),
                tr('Restart network adapter'),
                `${tr('Restart network adapter')}: ${iface.name}`,
            );
            if (!confirmed || generation !== requestGeneration) return;
            button.textContent = tr('Restarting…');
            await stepUp.send('POST', `/admin/api/ports/${encodeURIComponent(iface.mac)}/restart`, {});
            if (generation !== requestGeneration) return;
            previous = null;
            restarting = false;
            await refresh();
            status.textContent = tr('Network adapter restarted.');
        } catch (error) {
            if (generation === requestGeneration) status.textContent = error.message ? tr(error.message) : tr('Could not restart the network adapter.');
        } finally {
            if (generation === requestGeneration) {
                restarting = false;
                button.disabled = false;
                button.replaceChildren(icon('refresh'), document.createTextNode(tr('Restart network adapter')));
            }
        }
    }
    async function refresh() {
        const host = document.getElementById('network-diagnostics-content');
        const status = document.getElementById('network-diagnostics-status');
        const button = document.getElementById('network-diagnostics-refresh');
        if (!host || !status || !button || pending || restarting) return;
        const requestGeneration = generation;
        pending = true;
        button.disabled = true;
        status.textContent = tr('Checking…');
        try {
            const data = await window.APIClient.get('/settings/network-diagnostics', { silentError: true, cache: 'no-store' });
            if (requestGeneration !== generation) return;
            render(data, host);
            status.textContent = tr('Updates every 10 seconds while this tab is visible.');
        } catch (_) {
            if (requestGeneration === generation) status.textContent = tr('Could not refresh diagnostics. Any displayed readings are out of date.');
        } finally {
            if (requestGeneration === generation) { pending = false; button.disabled = false; lastRead = Date.now(); }
        }
    }
    function tick() {
        const panel = document.getElementById('settings-tab-network');
        if (panel && !panel.hidden && !document.hidden && Date.now() - lastRead >= 10000) refresh();
    }
    function destroy() {
        if (timer) clearInterval(timer);
        timer = null;
        generation++;
        pending = false;
        restarting = false;
        previous = null;
        lastRead = 0;
    }
    function init() {
        destroy();
        const button = document.getElementById('network-diagnostics-refresh');
        if (!button) return;
        button.onclick = refresh;
        tick();
        timer = setInterval(tick, 1000);
    }
    window.NetworkDiagnostics = { init, destroy };
})();
