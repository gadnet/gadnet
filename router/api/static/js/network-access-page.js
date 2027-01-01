(function () {
    'use strict';

    const BASE = '/admin/api/network-access';
    const CACHE_KEY = 'netaccess:settings';

    let pageSignal;
    let settings = { allowed_networks: [], use_static_config: true };

    function el(id) { return document.getElementById(id); }

    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    function announce(text) {
        const live = el('netaccess-live');
        if (live) live.textContent = text;
    }

    function showError(message) {
        const box = el('netaccess-error');
        if (!box) return;
        box.textContent = message || '';
        box.classList.toggle('hidden', !message);
        if (message) announce(message);
    }

    function api(path, options) {
        return window.APIClient.request(
            (options && options.method) || 'GET',
            BASE + path,
            Object.assign({ absolute: true, signal: pageSignal }, options || {})
        );
    }

    function fmtWhen(value) {
        if (!value) return '';
        const fmt = window.GadnetFormat;
        if (fmt && typeof fmt.dateTime === 'function') return fmt.dateTime(value);
        try { return new Date(value).toLocaleString(); } catch (_e) { return String(value); }
    }

    function render() {
        const body = el('netaccess-body');
        const empty = el('netaccess-empty');
        if (!body) return;

        const networks = settings.allowed_networks || [];
        body.replaceChildren();
        if (empty) empty.hidden = networks.length > 0;

        networks.forEach(function (net) {
            const row = document.createElement('tr');

            const cidr = document.createElement('td');
            cidr.textContent = net.cidr;
            row.appendChild(cidr);

            const description = document.createElement('td');
            description.textContent = net.description || '—';
            row.appendChild(description);

            const status = document.createElement('td');
            const badge = document.createElement('span');
            badge.className = 'badge badge-sm ' + (net.enabled ? 'badge-green' : 'badge-gray');
            badge.textContent = net.enabled
                ? _('netaccess.enabled', 'Allowed')
                : _('netaccess.disabled', 'Disabled');
            status.appendChild(badge);
            if (net.is_system) {
                const system = document.createElement('span');
                system.className = 'badge badge-sm badge-yellow';
                system.style.marginInlineStart = '6px';
                system.textContent = _('netaccess.system', 'System');
                status.appendChild(system);
            }
            row.appendChild(status);

            const author = document.createElement('td');
            author.textContent = net.created_by || '—';
            row.appendChild(author);

            const actions = document.createElement('td');
            const toggle = document.createElement('button');
            toggle.type = 'button';
            toggle.className = 'btn btn-secondary btn-sm';
            toggle.textContent = net.enabled
                ? _('netaccess.disable', 'Disable')
                : _('netaccess.enable', 'Enable');
            toggle.addEventListener('click', function () { toggleNetwork(net); });
            actions.appendChild(toggle);

            if (!net.is_system) {
                const remove = document.createElement('button');
                remove.type = 'button';
                remove.className = 'btn btn-secondary btn-sm';
                remove.style.marginInlineStart = '6px';
                remove.textContent = _('netaccess.remove', 'Remove');
                remove.addEventListener('click', function () { removeNetwork(net); });
                actions.appendChild(remove);
            }
            row.appendChild(actions);

            body.appendChild(row);
        });

        const toggle = el('netaccess-static-toggle');
        if (toggle) toggle.checked = !!settings.use_static_config;

        const meta = el('netaccess-meta');
        if (meta) {
            meta.textContent = settings.last_modified
                ? _('netaccess.lastChanged', 'Last changed {when} by {who}')
                    .replace('{when}', fmtWhen(settings.last_modified))
                    .replace('{who}', settings.modified_by || '—')
                : '';
        }
    }

    function applySettings(data, meta) {
        if (!data) return;
        settings = data;
        render();
        if (window.PageFreshness) window.PageFreshness.markFrom(meta);
    }

    function invalidateCache() {
        if (window.InstantCache && window.InstantCache.invalidate) {
            window.InstantCache.invalidate(CACHE_KEY);
        }
    }

    async function load() {
        showError('');
        try {
            const data = await api('');
            if (data) settings = data;
            render();
            if (window.PageFreshness) window.PageFreshness.mark();
            if (window.InstantCache && data) {
                window.InstantCache.store(CACHE_KEY, data);
            }
        } catch (error) {
            if (error && error.name === 'AbortError') return;
            if (window.PageFreshness) window.PageFreshness.markFailed();
            showError(window.extractError
                ? window.extractError(error).message : String(error));
        }
    }

    async function addNetwork(event) {
        if (event) event.preventDefault();
        showError('');

        const cidrInput = el('netaccess-cidr');
        const descriptionInput = el('netaccess-description');
        const cidr = cidrInput ? cidrInput.value.trim() : '';
        if (!cidr) return;

        const button = el('netaccess-add-btn');
        if (button) button.disabled = true;
        try {
            await api('/networks', {
                method: 'POST',
                body: {
                    cidr: cidr,
                    description: descriptionInput ? descriptionInput.value.trim() : '',
                    enabled: true
                }
            });
            if (cidrInput) cidrInput.value = '';
            if (descriptionInput) descriptionInput.value = '';
            invalidateCache();
            await load();
            announce(_('netaccess.added', 'Network added'));
        } catch (error) {
            if (error && error.name === 'AbortError') return;
            const status = error && error.status;
            showError(status === 409
                ? _('netaccess.duplicate', 'That network is already on the list.')
                : status === 422
                    ? _('netaccess.badCidr', 'Not a valid CIDR — try 192.168.1.0/24.')
                    : (window.extractError ? window.extractError(error).message : String(error)));
        } finally {
            if (button) button.disabled = false;
        }
    }

    async function toggleNetwork(net) {
        showError('');
        try {
            await api('/networks/' + net.cidr + '/toggle', { method: 'POST' });
            invalidateCache();
            await load();
        } catch (error) {
            if (error && error.name === 'AbortError') return;
            showError(window.extractError
                ? window.extractError(error).message : String(error));
        }
    }

    async function removeNetwork(net) {
        const confirmed = window.confirm(_('netaccess.confirmRemove',
            'Remove {cidr}? If you are connected from it, you will lose access to this panel.')
            .replace('{cidr}', net.cidr));
        if (!confirmed) return;

        showError('');
        try {
            await api('/networks/' + net.cidr, { method: 'DELETE' });
            invalidateCache();
            await load();
            announce(_('netaccess.removed', 'Network removed'));
        } catch (error) {
            if (error && error.name === 'AbortError') return;
            showError(window.extractError
                ? window.extractError(error).message : String(error));
        }
    }

    async function setStaticConfig(event) {
        const enabled = !!(event && event.target && event.target.checked);

        if (!enabled) {
            const confirmed = window.confirm(_('netaccess.confirmStaticOff',
                'Stop honouring system.conf networks? If your own network is only defined there, you will lose access.'));
            if (!confirmed) {
                if (event && event.target) event.target.checked = true;
                return;
            }
        }

        showError('');
        try {
            await api('', { method: 'PUT', body: { use_static_config: enabled } });
            invalidateCache();
            await load();
        } catch (error) {
            if (error && error.name === 'AbortError') return;
            showError(window.extractError
                ? window.extractError(error).message : String(error));
            await load();
        }
    }

    async function testIp(event) {
        if (event) event.preventDefault();
        const input = el('netaccess-test-ip');
        const box = el('netaccess-test-result');
        const ip = input ? input.value.trim() : '';
        if (!ip || !box) return;

        try {
            const result = await api('/test', { method: 'POST', body: { ip_address: ip } });
            box.hidden = false;
            box.replaceChildren();
            box.className = 'dns-lookup__result ' + (result && result.allowed
                ? 'dns-lookup__result--allowed'
                : 'dns-lookup__result--blocked');

            const verdict = document.createElement('strong');
            verdict.textContent = (result && result.allowed)
                ? _('netaccess.wouldAllow', 'Allowed')
                : _('netaccess.wouldRefuse', 'Refused');
            box.appendChild(verdict);

            const detail = document.createElement('span');
            const parts = [result.ip_address];
            if (result.matched_network) {
                parts.push(_('netaccess.matched', 'matched {net}')
                    .replace('{net}', result.matched_network));
            }
            if (result.source) {
                parts.push(_('netaccess.source', 'from {source} rules')
                    .replace('{source}', result.source));
            }
            if (!result.matched_network) {
                parts.push(_('netaccess.noMatch', 'no rule matched'));
            }
            detail.textContent = ' — ' + parts.join(' · ');
            box.appendChild(detail);
        } catch (error) {
            if (error && error.name === 'AbortError') return;
            box.hidden = false;
            box.className = 'dns-lookup__result dns-lookup__result--error';
            box.textContent = window.extractError
                ? window.extractError(error).message : String(error);
        }
    }

    function init(ctx) {
        pageSignal = ctx && ctx.signal;
        if (!el('netaccess-body')) return;

        const addForm = el('netaccess-add-form');
        if (addForm) addForm.addEventListener('submit', addNetwork);

        const testForm = el('netaccess-test-form');
        if (testForm) testForm.addEventListener('submit', testIp);

        const staticToggle = el('netaccess-static-toggle');
        if (staticToggle) staticToggle.addEventListener('change', setStaticConfig);

        if (window.InstantCache) {
            window.InstantCache.hydrate(CACHE_KEY, applySettings);
        }

        load();
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('network-access', init);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () { init({}); });
    } else {
        init({});
    }
})();
