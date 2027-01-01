(function () {
    'use strict';

    const API = '/admin/api/devices/merge-proposals';

    function tr(key, fallback, params) {
        return window.t ? window.t(key, fallback, params || {}) : fallback;
    }

    function text(tag, value, className) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        node.textContent = value;
        return node;
    }

    function describe(p) {
        const parts = [];
        if (p.old_name) parts.push(tr('devices.merge.name', 'name "{name}"', { name: p.old_name }));
        if (p.old_zone && p.old_zone !== 'isolation') {
            parts.push(tr('devices.merge.zone', 'zone {zone}', { zone: p.old_zone }));
        }
        if (p.rule_count) {
            parts.push(tr('devices.merge.rules', '{count} Network Map rule(s)', { count: p.rule_count }));
        }
        return parts.join(', ');
    }

    function row(p, apiCall, onChanged) {
        const li = document.createElement('li');
        li.className = 'merge-proposal';
        const body = document.createElement('div');
        body.appendChild(text('strong', tr(
            'devices.merge.headline',
            '{mac} looks like {old} with a new MAC address',
            { mac: p.mac, old: p.old_name ? p.old_name + ' (' + p.old_mac + ')' : p.old_mac }
        )));
        body.appendChild(text('p', tr(
            'devices.merge.detail',
            'Accepting moves {what} to the new address. BLOCK rules already cover it.',
            { what: describe(p) || tr('devices.merge.nothing', 'its settings') }
        ), 'description'));
        li.appendChild(body);

        const actions = document.createElement('div');
        actions.className = 'merge-proposal-actions';
        const accept = text('button', tr('devices.merge.accept', 'Same device - move'), 'btn btn-primary btn-sm');
        const dismiss = text('button', tr('devices.merge.dismiss', 'Different device'), 'btn btn-secondary btn-sm');
        accept.type = 'button';
        dismiss.type = 'button';
        const act = async (verb, button) => {
            accept.disabled = true;
            dismiss.disabled = true;
            try {
                const res = await apiCall(API + '/' + encodeURIComponent(p.mac) + '/' + verb, { method: 'POST', body: JSON.stringify({}) });
                if (!res.ok) throw new Error('HTTP ' + res.status);
                li.remove();
                if (typeof onChanged === 'function') onChanged(verb);
            } catch (err) {
                accept.disabled = false;
                dismiss.disabled = false;
                if (window.AdminUI && window.AdminUI.showToast) {
                    window.AdminUI.showToast(tr('devices.merge.failed', 'Could not apply the proposal.'), 'error');
                }
            }
            return button;
        };
        accept.addEventListener('click', () => act('accept', accept));
        dismiss.addEventListener('click', () => act('dismiss', dismiss));
        actions.appendChild(accept);
        actions.appendChild(dismiss);
        li.appendChild(actions);
        return li;
    }

    async function load(apiCall, onChanged) {
        const box = document.getElementById('devices-merge-proposals');
        const list = document.getElementById('devices-merge-list');
        if (!box || !list || typeof apiCall !== 'function') return;
        if (window.MockDataService && window.MockDataService.useMockData) return;
        try {
            const res = await apiCall(API);
            const data = res.ok ? await res.json() : null;
            const proposals = (data && data.proposals) || [];
            const wasHidden = box.classList.contains('hidden');
            list.replaceChildren(...proposals.map((p) => row(p, apiCall, (verb) => {
                if (!list.children.length) box.classList.add('hidden');
                if (typeof onChanged === 'function') onChanged(verb);
            })));
            box.classList.toggle('hidden', proposals.length === 0);
            if (wasHidden && proposals.length && box.isConnected
                && window.location.hash === '#devices-merge-proposals'
                && document.activeElement === document.body) {
                box.scrollIntoView({ block: 'start' });
            }
        } catch (err) {
            box.classList.add('hidden');
        }
    }

    window.DeviceMergeProposals = { load: load };
})();
