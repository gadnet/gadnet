'use strict';

window.GadnetWireguard = {
    mount(signal) {
        const panel = document.getElementById('wireguard-panel');
        if (!panel || panel.dataset.mounted) return;
        panel.dataset.mounted = 'true';
        const field = (name) => panel.querySelector(`#wg-${name}`);
        const fields = panel.querySelector('#wireguard-fields');
        const status = field('status');
        let keepalive = 25;
        let loaded = false;
        const syncScope = () => {
            field('selected').hidden = field('scope').value === 'all';
        };
        const lines = (value) => value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
        const request = (method, body) => window.APIClient.request(method, '/wireguard', { body, signal, silentError: true });
        const report = (result) => {
            const state = result.status.state;
            status.textContent = state === 'disabled' ? panel.dataset.disabled :
                state === 'connected' ? panel.dataset.connected :
                state === 'waiting_for_handshake' ? panel.dataset.waiting : panel.dataset.unavailable;
        };
        const load = async () => {
            try {
                const result = await request('GET');
                const c = result.config;
                if (!loaded) {
                    field('enabled').checked = c.enabled;
                    field('scope').value = c.scope;
                    field('users').value = c.users.join('\n');
                    field('devices').value = c.devices.join('\n');
                    for (const [name, key] of [['endpoint', 'endpoint_ip'], ['port', 'endpoint_port'], ['address', 'address'], ['peer', 'peer_public_key'], ['mtu', 'mtu']]) field(name).value = c[key];
                    keepalive = c.keepalive;
                    loaded = true;
                    fields.disabled = false;
                    syncScope();
                }
                report(result);
            } catch (_) {
                if (!signal?.aborted) status.textContent = panel.dataset.unavailable;
            }
        };
        panel.querySelector('#wireguard-form').addEventListener('submit', async (event) => {
            event.preventDefault();
            if (!loaded || fields.disabled) return;
            const body = {
                enabled: field('enabled').checked, scope: field('scope').value,
                users: lines(field('users').value), devices: lines(field('devices').value),
                endpoint_ip: field('endpoint').value.trim(), endpoint_port: Number(field('port').value),
                address: field('address').value.trim(), peer_public_key: field('peer').value.trim(),
                mtu: Number(field('mtu').value), keepalive,
            };
            if (field('private').value.trim()) body.private_key = field('private').value.trim();
            if (field('clear-psk').checked) body.clear_preshared_key = true;
            else if (field('psk').value.trim()) body.preshared_key = field('psk').value.trim();
            fields.disabled = true;
            try {
                const result = await request('PUT', body);
                report(result);
                status.textContent = `${panel.dataset.saved} ${status.textContent}`;
            } catch (_) {
                if (!signal?.aborted) status.textContent = panel.dataset.error;
            } finally {
                field('private').value = '';
                field('psk').value = '';
                field('clear-psk').checked = false;
                delete body.private_key;
                delete body.preshared_key;
                fields.disabled = false;
            }
        }, { signal });
        field('refresh').addEventListener('click', load, { signal });
        field('scope').addEventListener('change', syncScope, { signal });
        load();
    },
};
