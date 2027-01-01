'use strict';

(function () {
    const CACHE_KEY_PLUGINS = 'plugins:list';
    const CACHE_KEY_WP_CONFIG = 'plugins:wp:config:v2';
    const CACHE_KEY_WP_AGENTS = 'plugins:wp:agents:v2';

    const t = (key, fallback, params) => {
        if (window.i18n && typeof window.i18n.t === 'function') {
            return window.i18n.t(key, fallback, params);
        }
        return String(fallback).replace(/\{(\w+)\}/g, (m, n) =>
            params && n in params ? String(params[n]) : m
        );
    };

    const $ = (id) => document.getElementById(id);

    const state = {
        plugins: [],
        activeTab: 'catalog',
        selectedAgentId: null,
        cachedAlerts: [],
        agents: [],
        wpLoaded: false,
        initialTab: '',
        wpConfig: null,
        editedAgent: null,
    };

    let pageController = null;
    let pageSignal = undefined;

    function csrfToken() {
        const node = $('csrf-token');
        return node ? node.value : '';
    }

    function toast(type, msg) {
        if (window.Toast && typeof window.Toast[type] === 'function') {
            window.Toast[type](msg);
        }
    }

    function el(tag, opts = {}, children = []) {
        const node = document.createElement(tag);
        if (opts.className) node.className = opts.className;
        if (opts.text !== undefined && opts.text !== null) node.textContent = String(opts.text);
        if (opts.type) node.type = opts.type;
        if (opts.title) node.title = opts.title;
        if (opts.attrs) {
            Object.entries(opts.attrs).forEach(([k, v]) => node.setAttribute(k, String(v)));
        }
        children.forEach((child) => {
            if (child) node.appendChild(child);
        });
        return node;
    }

    function icon(name) {
        return el('img', {
            className: 'icon-png icon-sm',
            attrs: { src: '/static/images/icons/18/' + name + '.png', alt: '', width: 18, height: 18 },
        });
    }

    function setBanner(id, textId, msg, isError) {
        const box = $(id);
        if (!box) return;
        if (textId) {
            const txt = $(textId);
            if (txt) txt.textContent = msg || '';
        } else {
            box.textContent = msg || '';
        }
        box.hidden = !msg;
        box.classList.toggle('is-error', Boolean(isError && msg));
    }

    function markFresh() {
        if (window.PageFreshness && typeof window.PageFreshness.mark === 'function') {
            window.PageFreshness.mark();
        }
    }

    function markFreshFromCache(meta) {
        if (window.PageFreshness && typeof window.PageFreshness.markFrom === 'function') {
            window.PageFreshness.markFrom(meta);
        }
    }

    function markFreshFailed() {
        if (window.PageFreshness && typeof window.PageFreshness.markFailed === 'function') {
            window.PageFreshness.markFailed();
        }
    }

    function cacheStore(key, payload, opts) {
        if (window.InstantCache && typeof window.InstantCache.store === 'function' && payload) {
            window.InstantCache.store(key, payload, opts);
        }
    }

    function cacheInvalidate(key, opts) {
        if (window.InstantCache && typeof window.InstantCache.invalidate === 'function') {
            window.InstantCache.invalidate(key, opts);
        }
    }

    function errorText(err, fallback) {
        if (!err) return fallback;
        const body = err.body;
        if (body && typeof window.extractError === 'function') {
            const parsed = window.extractError(body);
            if (parsed && parsed.message) return parsed.message;
        }
        if (body && body.detail) {
            if (Array.isArray(body.detail)) {
                return body.detail.map((item) => item.msg || JSON.stringify(item)).join('; ');
            }
            return String(body.detail);
        }
        return err.message || fallback;
    }

    async function apiRequest(method, path, opts = {}) {
        const signal = opts.signal || pageSignal;
        if (window.APIClient && typeof window.APIClient.request === 'function') {
            const reqOpts = { silentError: true };
            if (signal) reqOpts.signal = signal;
            if (opts.body !== undefined) reqOpts.body = opts.body;
            if (method === 'GET' && opts.swrKey && !opts.force) {
                reqOpts.swrKey = opts.swrKey;
                if (opts.storage) reqOpts.storage = opts.storage;
            }
            return window.APIClient.request(method, path, reqOpts);
        }

        const headers = { Accept: 'application/json' };
        const fetchOpts = { method, credentials: 'same-origin', headers };
        if (signal) fetchOpts.signal = signal;
        if (method !== 'GET') {
            headers['X-CSRF-Token'] = csrfToken();
            if (opts.body !== undefined) {
                headers['Content-Type'] = 'application/json';
                fetchOpts.body = JSON.stringify(opts.body);
            }
        }
        const resp = await fetch('/admin/api' + path, fetchOpts);
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
            const err = new Error(errorText({ body: data }, 'HTTP ' + resp.status));
            err.status = resp.status;
            err.body = data;
            throw err;
        }
        return data;
    }

    function visibleTabButtons() {
        const list = $('plugins-tablist');
        if (!list) return [];
        return Array.from(list.querySelectorAll('.tab-btn[role="tab"]')).filter(
            (btn) => !btn.hidden
        );
    }

    function activateTab(tabId, opts = {}) {
        const buttons = Array.from(document.querySelectorAll('#plugins-tablist .tab-btn[role="tab"]'));
        const targetBtn = buttons.find((b) => b.dataset.tab === tabId && !b.hidden);
        const resolved = targetBtn ? tabId : 'catalog';
        state.activeTab = resolved;

        buttons.forEach((btn) => {
            const isActive = btn.dataset.tab === resolved;
            btn.classList.toggle('active', isActive);
            btn.setAttribute('aria-selected', isActive ? 'true' : 'false');
            btn.setAttribute('tabindex', isActive ? '0' : '-1');
            const panelId = btn.getAttribute('aria-controls');
            const panel = panelId ? $(panelId) : null;
            if (panel) {
                panel.classList.toggle('active', isActive);
                panel.hidden = !isActive;
            }
        });

        if (opts.updateHash && window.history && typeof window.history.replaceState === 'function') {
            const nextHash = resolved === 'catalog' ? '' : ('#' + resolved);
            const url = window.location.pathname + window.location.search + nextHash;
            window.history.replaceState(window.history.state, '', url);
        }

        if (resolved === 'wp-agent' && !state.wpLoaded) {
            hydrateWpAgentCache();
            loadWpAgentData();
        }
    }

    function bindTabs(signal) {
        const list = $('plugins-tablist');
        if (!list) return;

        list.addEventListener(
            'click',
            (ev) => {
                const btn = ev.target.closest('.tab-btn[role="tab"]');
                if (!btn || btn.hidden || !btn.dataset.tab) return;
                activateTab(btn.dataset.tab, { updateHash: true });
            },
            { signal }
        );

        list.addEventListener(
            'keydown',
            (ev) => {
                const buttons = visibleTabButtons();
                if (!buttons.length) return;
                const idx = buttons.indexOf(document.activeElement);
                if (idx === -1) return;
                let nextIdx = idx;
                if (ev.key === 'ArrowRight') nextIdx = (idx + 1) % buttons.length;
                else if (ev.key === 'ArrowLeft') nextIdx = (idx - 1 + buttons.length) % buttons.length;
                else if (ev.key === 'Home') nextIdx = 0;
                else if (ev.key === 'End') nextIdx = buttons.length - 1;
                else return;
                ev.preventDefault();
                buttons[nextIdx].focus();
                activateTab(buttons[nextIdx].dataset.tab, { updateHash: true });
            },
            { signal }
        );
    }

    function updateSummaryStats() {
        const total = state.plugins.length;
        const active = state.plugins.filter((p) => p.enabled).length;
        const wp = state.plugins.find((p) => p.id === 'wp-agent');
        const hosts = wp ? (wp.hosts_count || 0) : 0;
        const alerts = wp ? (wp.open_alerts_count || 0) : 0;

        const setTxt = (id, val) => {
            const node = $(id);
            if (node) node.textContent = String(val);
        };
        setTxt('plugins-stat-total', total);
        setTxt('plugins-stat-active', active);
        setTxt('plugins-stat-wp-hosts', hosts);
        setTxt('plugins-stat-wp-alerts', alerts);

        const wpTabBtn = $('plugins-tab-btn-wp-agent');
        if (wpTabBtn) {
            wpTabBtn.hidden = !(wp && wp.enabled);
        }
        const wpBadge = $('plugins-wp-tab-badge');
        if (wpBadge) {
            wpBadge.textContent = String(alerts);
            wpBadge.hidden = !(wp && wp.enabled && alerts > 0);
        }
    }

    function localizedPluginName(plugin) {
        if (plugin.id === 'wp-agent') {
            return t('plugins.wpAgent.name', plugin.name);
        }
        return plugin.name;
    }

    function localizedPluginDesc(plugin) {
        if (plugin.id === 'wp-agent') {
            return t('plugins.wpAgent.description', plugin.description);
        }
        return plugin.description;
    }

    function renderPluginTile(plugin) {
        const name = localizedPluginName(plugin);
        const desc = localizedPluginDesc(plugin);
        const tile = el('article', {
            className: 'plugin-tile ' + (plugin.enabled ? 'is-active' : 'is-inactive'),
            attrs: { 'data-plugin-id': plugin.id },
        });

        const statusLabel = plugin.enabled
            ? t('plugins.status.active', 'Active')
            : t('plugins.status.inactive', 'Inactive');
        const statusBadge = el('span', {
            className: 'plugin-tile__badge',
            text: statusLabel,
        });
        const category = el('span', {
            className: 'plugin-tile__category',
            text: plugin.category,
        });
        const metaHead = el('div', { className: 'plugin-tile__meta-head' }, [
            statusBadge,
            category,
        ]);

        const checkbox = el('input', {
            type: 'checkbox',
            attrs: {
                role: 'switch',
                'aria-label': t('plugins.toggleLabel', 'Enable {name}', { name }),
                'aria-checked': plugin.enabled ? 'true' : 'false',
            },
        });
        checkbox.checked = Boolean(plugin.enabled);
        checkbox.addEventListener('change', () => onTogglePlugin(plugin.id, checkbox));

        const toggle = el('label', { className: 'plugin-switch' }, [
            checkbox,
            el('span', { className: 'plugin-switch__track', attrs: { 'aria-hidden': 'true' } }),
        ]);

        const top = el('div', { className: 'plugin-tile__top' }, [metaHead, toggle]);

        const body = el('div', { className: 'plugin-tile__body' }, [
            el('h3', { className: 'plugin-tile__title', text: name }),
            el('p', { className: 'plugin-tile__desc', text: desc }),
        ]);

        const metaChildren = [];
        if (plugin.id === 'wp-agent') {
            metaChildren.push(
                el('span', {
                    text: t('plugins.wpAgent.hostsMeta', 'Hosts: {count}', { count: plugin.hosts_count || 0 }),
                })
            );
            if (plugin.open_alerts_count > 0) {
                metaChildren.push(
                    el('span', {
                        className: 'badge badge-sm badge-danger',
                        text: t('plugins.wpAgent.alertsMeta', '{count} open alerts', {
                            count: plugin.open_alerts_count,
                        }),
                    })
                );
            }
            if (plugin.transport_summary) {
                metaChildren.push(el('span', { text: plugin.transport_summary }));
            }
        }
        const meta = el('div', { className: 'plugin-tile__meta' }, metaChildren);
        const footerChildren = [meta];

        if (plugin.enabled && plugin.tab_id) {
            const openBtn = el('button', {
                type: 'button',
                className: 'btn btn-secondary btn-sm plugin-tile__open',
                text: t('plugins.openSettings', 'Settings & data →'),
            });
            openBtn.addEventListener('click', () => {
                activateTab(plugin.tab_id, { updateHash: true });
            });
            footerChildren.push(openBtn);
        }

        const footer = el('div', { className: 'plugin-tile__footer' }, footerChildren);
        tile.appendChild(top);
        tile.appendChild(body);
        tile.appendChild(footer);
        return tile;
    }

    function renderPluginsGrid() {
        const grid = $('plugins-grid');
        if (!grid) return;
        grid.textContent = '';
        if (!state.plugins.length) {
            grid.appendChild(
                el('p', {
                    className: 'description',
                    text: t('plugins.empty', 'No plugins are registered on this router.'),
                })
            );
            return;
        }
        state.plugins.forEach((plugin) => grid.appendChild(renderPluginTile(plugin)));
    }

    function applyPluginsPayload(data, opts = {}) {
        state.plugins = Array.isArray(data && data.plugins) ? data.plugins : [];
        updateSummaryStats();
        renderPluginsGrid();

        const wp = state.plugins.find((p) => p.id === 'wp-agent');
        const desiredTab = opts.initialTab || state.initialTab;
        if (state.activeTab === 'wp-agent' && !(wp && wp.enabled)) {
            activateTab('catalog', { updateHash: true });
        } else if (desiredTab === 'wp-agent' && wp && wp.enabled && state.activeTab !== 'wp-agent') {
            activateTab('wp-agent', { updateHash: false });
        }
    }

    async function loadPlugins(opts = {}) {
        try {
            const data = await apiRequest('GET', '/plugins', {
                swrKey: CACHE_KEY_PLUGINS,
                force: Boolean(opts.force),
            });
            cacheStore(CACHE_KEY_PLUGINS, data);
            setBanner('plugins-status-banner', null, '', false);
            applyPluginsPayload(data, opts);
            markFresh();
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            const msg = errorText(err, t('plugins.loadError', 'Failed to load plugins: {error}', { error: err.message }));
            setBanner('plugins-status-banner', null, msg, true);
            if (!state.plugins.length) {
                const grid = $('plugins-grid');
                if (grid) {
                    grid.textContent = '';
                    grid.appendChild(el('p', { className: 'description', text: msg }));
                }
            }
            markFreshFailed();
        }
    }

    function confirmedRequest(method, path, body) {
        if (!window.GadnetStepUp) return apiRequest(method, path, { body });
        return window.GadnetStepUp.send(method, '/admin/api' + path, body, {
            prompt: t('plugins.wpAgent.stepUpPrompt', 'This turns off monitoring of the website. Confirm with your passkey to continue.'),
        }, pageSignal);
    }

    async function onTogglePlugin(pluginId, checkbox) {
        const desired = checkbox.checked;
        checkbox.disabled = true;
        checkbox.setAttribute('aria-checked', desired ? 'true' : 'false');
        try {
            const path = '/plugins/' + encodeURIComponent(pluginId);
            const body = { enabled: desired };
            const res = desired
                ? await apiRequest('PUT', path, { body })
                : await confirmedRequest('PUT', path, body);
            const updated = res.plugin;
            const idx = state.plugins.findIndex((p) => p.id === pluginId);
            if (idx >= 0) state.plugins[idx] = updated;
            else state.plugins.push(updated);

            cacheStore(CACHE_KEY_PLUGINS, { plugins: state.plugins });
            cacheInvalidate(CACHE_KEY_WP_CONFIG);
            cacheInvalidate(CACHE_KEY_WP_AGENTS, { storage: 'session' });

            updateSummaryStats();
            renderPluginsGrid();
            markFresh();

            const label = localizedPluginName(updated);
            toast(
                'success',
                updated.enabled
                    ? t('plugins.enabledToast', '{name} enabled', { name: label })
                    : t('plugins.disabledToast', '{name} disabled', { name: label })
            );

            if (updated.id === 'wp-agent') {
                state.wpLoaded = false;
                if (updated.enabled) {
                    await loadWpAgentData({ force: true });
                } else if (state.activeTab === 'wp-agent') {
                    activateTab('catalog', { updateHash: true });
                }
            }
        } catch (err) {
            checkbox.checked = !desired;
            checkbox.setAttribute('aria-checked', !desired ? 'true' : 'false');
            const msg = errorText(err, err.message);
            setBanner(
                'plugins-status-banner',
                null,
                t('plugins.toggleError', 'Failed to update plugin: {error}', { error: msg }),
                true
            );
            toast('error', msg);
        } finally {
            checkbox.disabled = false;
        }
    }

    function renderZoneChips(availableZones, selectedZones) {
        const container = $('wpa-zones');
        if (!container) return;
        container.textContent = '';

        const selected = new Set(
            (Array.isArray(selectedZones) ? selectedZones : []).map((z) => String(z).trim().toLowerCase())
        );
        const zones = Array.isArray(availableZones) ? availableZones.slice() : [];
        const known = new Set(zones.map((z) => String(z.zone_id).toLowerCase()));
        selected.forEach((zid) => {
            if (zid && !known.has(zid)) {
                zones.push({ zone_id: zid, zone_name: zid, zone_type: 'custom' });
                known.add(zid);
            }
        });

        if (!zones.length) {
            container.appendChild(
                el('span', {
                    className: 'description',
                    text: t('plugins.wpAgent.noZonesDefined', 'No eligible local zones defined.'),
                })
            );
            return;
        }

        zones.forEach((zone) => {
            const zid = String(zone.zone_id || '').trim().toLowerCase();
            if (!zid) return;
            const zname = String(zone.zone_name || zid);
            const display = zname.toLowerCase() === zid ? zname : (zname + ' (' + zid + ')');

            const cb = el('input', {
                type: 'checkbox',
                attrs: { name: 'wpa-zone', value: zid },
            });
            cb.checked = selected.has(zid);

            const chip = el('label', { className: 'wpa-zone-chip' }, [
                cb,
                el('span', { text: display }),
            ]);
            container.appendChild(chip);
        });
    }

    function setValue(id, value) {
        const node = $(id);
        if (!node) return;
        if (node.type === 'checkbox') node.checked = Boolean(value);
        else node.value = value === undefined || value === null ? '' : String(value);
    }

    function applyWpConfig(data) {
        if (!data) return;
        state.wpConfig = data;
        if (!$('wpa-connection-dialog')?.open) {
            setValue('wpa-cfg-relay-url', data.relay_url);
            setValue('wpa-cfg-direct-enabled', data.direct_enabled);
            setValue('wpa-cfg-direct-port', data.direct_port);
        }

        const hint = $('wpa-cfg-relay-hint');
        if (hint) {
            if (data.effective_relay_url) {
                hint.textContent = t(
                    'plugins.wpAgent.relayEffective',
                    'Leave empty to inherit BROWSER_REMOTE_RELAY_URL. Effective relay: {url}',
                    { url: data.effective_relay_url }
                );
            } else {
                hint.textContent = t(
                    'plugins.wpAgent.relayMissing',
                    'No relay URL configured yet. Set a wss:// URL or configure BROWSER_REMOTE_RELAY_URL.'
                );
            }
        }

        const badge = $('wpa-listener-badge');
        if (badge) {
            if (data.direct_listener_running) {
                badge.className = 'badge badge-sm ' + (data.direct_listener_error ? 'badge-warning' : 'badge-success');
                badge.textContent = t('plugins.wpAgent.listenerRunning', 'Direct mTLS running :{port}', {
                    port: data.direct_port,
                });
                if (data.direct_listener_error) badge.textContent += '. ' + data.direct_listener_error;
            } else if (data.direct_listener_error) {
                badge.className = 'badge badge-sm badge-danger';
                badge.textContent = t('plugins.wpAgent.listenerError', 'Direct listener error')
                    + ': ' + data.direct_listener_error;
            } else if (data.direct_enabled) {
                badge.className = 'badge badge-sm badge-warning';
                badge.textContent = t('plugins.wpAgent.listenerStopped', 'Direct listener inactive');
            }
            badge.hidden = !(data.direct_listener_running || data.direct_listener_error || data.direct_enabled);
        }
    }

    async function loadWpConfig(opts = {}) {
        const data = await apiRequest('GET', '/wp-agents/config', {
            swrKey: CACHE_KEY_WP_CONFIG,
            force: Boolean(opts.force),
        });
        cacheStore(CACHE_KEY_WP_CONFIG, data);
        applyWpConfig(data);
    }

    async function saveWpConfig(ev) {
        ev.preventDefault();
        const saveBtn = $('wpa-cfg-save-btn');
        if (saveBtn) saveBtn.disabled = true;
        try {
            const payload = {
                relay_url: ($('wpa-cfg-relay-url')?.value || '').trim(),
                direct_enabled: Boolean($('wpa-cfg-direct-enabled')?.checked),
                direct_port: parseInt($('wpa-cfg-direct-port')?.value || '8449', 10),
            };
            const updated = await apiRequest('PUT', '/wp-agents/config', { body: payload });
            cacheStore(CACHE_KEY_WP_CONFIG, updated);
            cacheInvalidate(CACHE_KEY_PLUGINS);
            $('wpa-connection-dialog')?.close();
            applyWpConfig(updated);
            toast('success', t('plugins.wpAgent.configSaved', 'WordPress Agent settings saved.'));
            await loadPlugins({ force: true });
        } catch (err) {
            setBanner('wpa-connection-error', '', t('plugins.wpAgent.configError', 'Failed to save settings: {error}', {
                error: errorText(err, err.message),
            }), true);
        } finally {
            if (saveBtn) saveBtn.disabled = false;
        }
    }

    const isHosting = () => !state.editedAgent && $('wpa-install')?.value === 'hosting';

    function showHostFields() {
        const agent = state.editedAgent;
        const hosting = isHosting();
        const mode = agent ? agent.transport_mode : (hosting ? 'relay' : $('wpa-mode')?.value);
        const visible = {
            'wpa-install-group': !agent,
            'wpa-cron-group': hosting,
            'wpa-hosting-note': hosting,
            'wpa-mode-group': !agent && !hosting,
            'wpa-timeout-group': !hosting,
            'wpa-token-group': !agent && !hosting,
            'wpa-zones-group': mode === 'direct',
            'wpa-tunnel-mtls-group': Boolean($('wpa-tunnel')?.checked),
        };
        for (const [id, on] of Object.entries(visible)) {
            const node = $(id);
            if (!node) continue;
            node.hidden = !on;
            node.querySelectorAll('input, select').forEach((field) => { field.disabled = !on; });
        }
    }

    async function openHostSheet(agent) {
        const dialog = $('wpa-host-dialog');
        if (!dialog || dialog.open) return;
        if (!state.wpConfig) {
            await loadWpAgentData({ force: true });
            if (!state.wpConfig) return;
        }
        const cfg = state.wpConfig;
        const settings = agent ? agent.settings : cfg.host_defaults;
        state.editedAgent = agent || null;
        $('wpa-host-form').reset();
        $('wpa-host-title').textContent = agent
            ? t('plugins.wpAgent.settingsTitle', 'Settings: {label}', { label: agent.label })
            : t('plugins.wpAgent.addTitle', 'Add WordPress host');
        $('wpa-host-submit').textContent = agent
            ? t('plugins.wpAgent.saveSettings', 'Save settings')
            : t('plugins.wpAgent.generateBundle', 'Generate one-time bundle');
        setValue('wpa-label', agent ? agent.label : '');
        setValue('wpa-site-url', agent ? agent.site_url : '');
        setValue('wpa-timeout', agent ? agent.heartbeat_timeout_s : cfg.default_heartbeat_timeout_seconds);
        setValue('wpa-token-ttl', cfg.enroll_token_ttl_seconds);
        setValue('wpa-cert-days', settings.cert_validity_days);
        setValue('wpa-vuln', settings.vuln_check_enabled);
        setValue('wpa-site-check', settings.site_check_enabled);
        setValue('wpa-tunnel', settings.tunnel_enabled);
        setValue('wpa-tunnel-mtls', settings.tunnel_require_mtls);
        renderZoneChips(cfg.available_zones, settings.allowed_zones);
        $('wpa-advanced').open = false;
        setBanner('wpa-host-error', '', '', false);
        showBundle(null, '');
        showHostFields();
        dialog.showModal();
        dialog.querySelector('.dialog-body')?.scrollTo(0, 0);
    }

    function showBundle(output, text) {
        $('wpa-bundle-json').value = text;
        for (const id of ['wpa-bundle-output', 'wpa-hosting-output']) $(id).hidden = $(id) !== output;
        $('wpa-host-form').hidden = Boolean(output);
    }

    function readHostForm() {
        const number = (id) => parseInt($(id).value, 10);
        return {
            label: $('wpa-label').value.trim(),
            site_url: $('wpa-site-url').value.trim(),
            heartbeat_timeout_s: number('wpa-timeout'),
            settings: {
                cert_validity_days: number('wpa-cert-days'),
                allowed_zones: [...$('wpa-zones').querySelectorAll('input:checked')].map((box) => box.value),
                tunnel_enabled: $('wpa-tunnel').checked,
                tunnel_require_mtls: $('wpa-tunnel-mtls').checked,
                vuln_check_enabled: $('wpa-vuln').checked,
                site_check_enabled: $('wpa-site-check').checked,
            },
        };
    }

    async function submitHost(ev) {
        ev.preventDefault();
        const button = $('wpa-host-submit');
        const agent = state.editedAgent;
        const body = readHostForm();
        const mode = agent ? agent.transport_mode : (isHosting() ? 'relay' : $('wpa-mode').value);
        if (mode === 'direct' && !body.settings.allowed_zones.length) {
            setBanner('wpa-host-error', '', t('plugins.wpAgent.zoneNeeded', 'Choose at least one zone, or the host cannot connect.'), true);
            return;
        }
        button.disabled = true;
        setBanner('wpa-host-error', '', '', false);
        try {
            if (agent) {
                await apiRequest('PUT', '/wp-agents/' + encodeURIComponent(agent.agent_id) + '/settings', { body });
                $('wpa-host-dialog').close();
                toast('success', t('plugins.wpAgent.hostSaved', 'Settings of {label} saved.', { label: body.label }));
            } else {
                const hosting = isHosting();
                body.install_method = hosting ? 'hosting' : 'server';
                body.transport_mode = mode;
                if (hosting) body.heartbeat_timeout_s = Math.max(900, 180 * parseInt($('wpa-cron').value, 10));
                else body.enroll_token_ttl_seconds = parseInt($('wpa-token-ttl').value, 10);
                const bundle = await apiRequest('POST', '/wp-agents/enroll-tokens', { body });
                showBundle($(hosting ? 'wpa-hosting-output' : 'wpa-bundle-output'), JSON.stringify(bundle, null, 2));
            }
        } catch (err) {
            setBanner('wpa-host-error', '', errorText(err, err.message), true);
            $('wpa-host-error').scrollIntoView({ block: 'nearest' });
            return;
        } finally {
            button.disabled = false;
        }
        try {
            await invalidateAfterAgentMutation();
        } catch (err) {
            setBanner('wpa-status-banner', 'wpa-status-text', errorText(err, err.message), true);
        }
    }

    function statusTone(agent) {
        if (agent.status === 'revoked') return 'danger';
        if (agent.status === 'degraded') return 'warning';
        return agent.connected ? 'success' : 'secondary';
    }

    function sensorLabel(name) {
        const labels = {
            files: t('plugins.wpAgent.sensorFiles', 'File scan'),
            live_files: t('plugins.wpAgent.sensorLiveFiles', 'Live file watch'),
            database: t('plugins.wpAgent.sensorDatabase', 'Database'),
            processes: t('plugins.wpAgent.sensorProcesses', 'Processes'),
            plugin_checksums: t('plugins.wpAgent.sensorPluginChecksums', 'Official plugin checksums'),
            web_log: t('plugins.wpAgent.sensorWebLog', 'Access log of the web server'),
        };
        return labels[name] || name;
    }

    function monitoringNotes(agent) {
        const notes = [];
        for (const sensor of agent.sensors || []) {
            if (sensor.state === 'ok') continue;
            const text = sensor.state === 'error'
                ? t('plugins.wpAgent.sensorError', '{sensor}: not working. {detail}', {
                    sensor: sensorLabel(sensor.name),
                    detail: sensorDetailText(sensor.detail),
                })
                : t('plugins.wpAgent.sensorLimited', '{sensor}: limited. {detail}', {
                    sensor: sensorLabel(sensor.name),
                    detail: sensorDetailText(sensor.detail),
                });
            notes.push(text.trim());
        }
        if (agent.newer_agent && agent.status !== 'revoked') {
            notes.push(t('plugins.wpAgent.agentOutdated', 'The agent is old ({version}). Update it to {newer}.', {
                version: agent.agent_version,
                newer: agent.newer_agent,
            }));
        }
        if (agent.ca_revocation_failed) {
            notes.push(t(
                'plugins.wpAgent.caRevocationFailed',
                'Disconnected, but the certificate is not on the revocation list yet. Try again.'
            ));
        }
        return notes;
    }

    function menuItem(iconName, text, onClick, danger) {
        const item = el('button', {
            type: 'button',
            className: 'dropdown-item' + (danger ? ' text-danger' : ''),
            attrs: { role: 'menuitem', tabindex: '-1' },
        }, [icon(iconName), el('span', { text })]);
        item.addEventListener('click', onClick);
        return item;
    }

    function menuItems(agent) {
        const items = [menuItem('bell', t('plugins.wpAgent.alertsBtn', 'Alerts'), async () => {
            await loadAlerts(agent.agent_id, agent.label);
            $('wpa-alerts-card')?.scrollIntoView({ block: 'start' });
        })];
        if (agent.connected && agent.tunnel_enabled && agent.status !== 'revoked') {
            items.push(el('a', {
                className: 'dropdown-item',
                attrs: {
                    href: '/admin/wp-tunnel/' + encodeURIComponent(agent.agent_id),
                    target: '_blank',
                    rel: 'noopener',
                    'data-router-skip': '',
                    role: 'menuitem',
                    tabindex: '-1',
                },
            }, [icon('external-link'), el('span', { text: t('plugins.wpAgent.openWpAdmin', 'Open wp-admin') })]));
        }
        if (agent.status !== 'revoked') {
            items.push(menuItem('settings', t('plugins.wpAgent.settingsBtn', 'Settings'), () => openHostSheet(agent)));
        }
        if (baselineWaits(agent)) {
            items.push(menuItem('check', t('plugins.wpAgent.approveBaseline', 'Approve baseline'),
                () => approveBaseline(agent.agent_id, agent.label, agent.latest_baseline_hash)));
        }
        const revocable = agent.status !== 'revoked' || agent.ca_revocation_failed;
        if (revocable || agent.status === 'revoked') items.push(el('hr', { className: 'dropdown-divider' }));
        if (revocable) {
            items.push(menuItem('shield-off', agent.ca_revocation_failed
                ? t('plugins.wpAgent.revokeRetryBtn', 'Retry revocation')
                : t('plugins.wpAgent.revokeBtn', 'Revoke'),
            () => revokeAgent(agent.agent_id, agent.label, agent.transport_mode), true));
        }
        if (agent.status === 'revoked') {
            items.push(menuItem('trash', t('plugins.wpAgent.deleteBtn', 'Delete'), () => deleteAgent(agent.agent_id), true));
        }
        return items;
    }

    function rowMenu(agent) {
        const button = el('button', {
            type: 'button',
            className: 'btn-icon kebab-menu',
            attrs: {
                'aria-haspopup': 'menu',
                'aria-expanded': 'false',
                'aria-label': t('plugins.wpAgent.actionsFor', 'More actions for {label}', { label: agent.label }),
            },
        }, [icon('more-vertical')]);
        const menu = el('div', { className: 'dropdown-menu hidden', attrs: { role: 'menu' } }, menuItems(agent));
        const options = () => [...menu.querySelectorAll('[role="menuitem"]')];
        const close = () => {
            menu.classList.add('hidden');
            button.setAttribute('aria-expanded', 'false');
        };
        button.addEventListener('click', (event) => {
            event.stopPropagation();
            const wasOpen = !menu.classList.contains('hidden');
            closeRowMenus();
            if (wasOpen) return;
            menu.classList.remove('hidden');
            button.setAttribute('aria-expanded', 'true');
            if (typeof window.positionTableDropdown === 'function') window.positionTableDropdown(button, menu);
            options()[0].focus({ preventScroll: true });
        });
        menu.addEventListener('click', close);
        menu.addEventListener('keydown', (event) => {
            const all = options();
            const at = all.indexOf(document.activeElement);
            const next = { ArrowDown: at + 1, ArrowUp: at - 1 + all.length, Home: 0, End: all.length - 1 }[event.key];
            if (next !== undefined) {
                event.preventDefault();
                all[next % all.length].focus({ preventScroll: true });
            } else if (event.key === 'Escape' || event.key === 'Tab') {
                close();
                if (event.key === 'Escape') button.focus();
            }
        });
        return [button, menu];
    }

    function closeRowMenus() {
        document.querySelectorAll('#wpa-agents-table .dropdown-menu:not(.hidden)').forEach((menu) => {
            menu.classList.add('hidden');
            menu.previousElementSibling?.setAttribute('aria-expanded', 'false');
        });
    }

    function baselineWaits(agent) {
        return Boolean(agent.latest_baseline_hash) && agent.latest_baseline_hash !== agent.pinned_baseline_hash;
    }

    function vulnerableSummary(agents) {
        const hosts = agents.filter((a) => a.status !== 'revoked' && a.vulnerable_count > 0);
        if (!hosts.length) return '';
        return t('plugins.wpAgent.vulnSummary', 'Plugins and themes with a known security hole: {count}. Hosts: {hosts}. Open the report of a host to see what to update.', {
            count: hosts.reduce((sum, a) => sum + a.vulnerable_count, 0),
            hosts: hosts.map((a) => a.label).join(', '),
        });
    }

    function applyAgents(data) {
        const tbody = $('wpa-agents-body');
        if (!tbody || !data) return;
        state.agents = data.agents || [];
        if (!data.enabled) {
            setBanner(
                'wpa-status-banner',
                'wpa-status-text',
                t('plugins.wpAgent.disabledBanner', 'Plugin is disabled. Turn it on in the Plugins tab to enrol or receive telemetry.'),
                false
            );
        } else if (!data.relay_configured && !data.direct_enabled) {
            setBanner(
                'wpa-status-banner',
                'wpa-status-text',
                t('plugins.wpAgent.noTransportBanner', 'No relay URL or direct LAN listener is configured yet.'),
                false
            );
        } else {
            setBanner('wpa-status-banner', 'wpa-status-text', '', false);
        }

        const summary = $('wpa-vuln-summary');
        if (summary) {
            summary.textContent = vulnerableSummary(state.agents);
            summary.hidden = !summary.textContent;
        }
        tbody.textContent = '';
        if (!data.agents || !data.agents.length) {
            const tr = el('tr');
            const td = el('td', {
                className: 'wpa-empty-cell',
                text: t('plugins.wpAgent.noHosts', 'No WordPress hosts registered yet.'),
            });
            td.colSpan = 9;
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }

        for (const agent of data.agents) {
            const tr = el('tr');
            tr.appendChild(el('td', { text: agent.label }));
            const statusText = agent.connected ? agent.status + ' (live)' : agent.status;
            const statusTd = el('td', {}, [
                el('span', { className: 'badge badge-sm badge-' + statusTone(agent), text: statusText }),
            ]);
            for (const note of monitoringNotes(agent)) {
                statusTd.appendChild(el('div', { className: 'description wpa-status-note', text: note }));
            }
            if (agent.status !== 'revoked' && baselineWaits(agent)) {
                statusTd.appendChild(el('div', {
                    className: 'description wpa-status-note',
                    text: agent.pinned_baseline_hash
                        ? t('plugins.wpAgent.baselineWaits', 'A new baseline waits for approval (see the menu).')
                        : t('plugins.wpAgent.baselineFirst', 'The first baseline waits for approval (see the menu).'),
                }));
            }
            if (agent.status !== 'revoked' && agent.vulnerable_count > 0) {
                statusTd.appendChild(el('div', {
                    className: 'description wpa-status-note',
                    text: t('plugins.wpAgent.vulnCount', 'Known security holes in plugins or themes: {count} (see the report).', { count: agent.vulnerable_count }),
                }));
            }
            tr.appendChild(statusTd);
            tr.appendChild(el('td', { text: agent.transport_mode }));
            tr.appendChild(el('td', { text: agent.wp_version || '-' }));
            const relLabel = agent.release_ok === null
                ? '-'
                : (agent.release_ok
                    ? 'OK'
                    : ('FAIL' + (agent.release_diff_count ? ' (' + agent.release_diff_count + ')' : '')));
            tr.appendChild(el('td', {
                text: relLabel,
                title: agent.release_checked_at
                    ? t('plugins.wpAgent.reportCoreChecked', 'Checked: {time}.', { time: localTime(agent.release_checked_at) })
                    : '',
            }));
            tr.appendChild(el('td', { text: agent.cert_not_after ? agent.cert_not_after.slice(0, 10) : '-' }));
            tr.appendChild(el('td', { text: agent.open_alert_count || 0 }));
            tr.appendChild(el('td', { text: agent.last_seen_at ? agent.last_seen_at.replace('T', ' ').slice(0, 19) : '-' }));

            const actions = el('td', { className: 'actions-cell' });
            const actWrap = el('div', { className: 'wpa-row-actions' });
            const reportBtn = el('button', {
                type: 'button',
                className: 'btn btn-secondary btn-sm',
                text: t('plugins.wpAgent.reportBtn', 'Report'),
                attrs: { 'aria-haspopup': 'dialog' },
            });
            reportBtn.addEventListener('click', () => openReport(agent.agent_id, agent.label));
            actWrap.appendChild(reportBtn);
            rowMenu(agent).forEach((node) => actWrap.appendChild(node));

            actions.appendChild(actWrap);
            tr.appendChild(actions);
            tbody.appendChild(tr);
        }
    }

    async function loadAgents(opts = {}) {
        const data = await apiRequest('GET', '/wp-agents', {
            swrKey: CACHE_KEY_WP_AGENTS,
            storage: 'session',
            force: Boolean(opts.force),
        });
        cacheStore(CACHE_KEY_WP_AGENTS, data, { storage: 'session' });
        applyAgents(data);
    }

    function hydrateWpAgentCache() {
        if (!window.InstantCache || typeof window.InstantCache.hydrate !== 'function') return;
        window.InstantCache.hydrate(CACHE_KEY_WP_CONFIG, applyWpConfig);
        window.InstantCache.hydrate(CACHE_KEY_WP_AGENTS, applyAgents, { storage: 'session' });
    }

    async function loadWpAgentData(opts = {}) {
        try {
            await Promise.all([loadWpConfig(opts), loadAgents(opts)]);
            state.wpLoaded = true;
            markFresh();
        } catch (err) {
            if (err && err.name === 'AbortError') return;
            setBanner(
                'wpa-status-banner',
                'wpa-status-text',
                t('plugins.wpAgent.loadError', 'Failed to load WordPress Agent data: {error}', {
                    error: errorText(err, err.message),
                }),
                true
            );
            markFreshFailed();
        }
    }

    const DETAILS_PAGE = 20;
    const SUBJECTS_SHOWN = 5;

    function diffView(diff) {
        const view = el('div', { className: 'wpa-diff', attrs: { tabindex: '0', role: 'group', 'aria-label': t('plugins.wpAgent.diffLabel', 'Changed lines') } });
        let oldNo = 0;
        let newNo = 0;
        for (const line of diff.lines) {
            const hunk = line.match(/^@@ -(\d+),\d+ \+(\d+),\d+ @@$/);
            if (hunk) {
                oldNo = Number(hunk[1]);
                newNo = Number(hunk[2]);
                view.appendChild(el('div', { className: 'wpa-diff__line wpa-diff__line--hunk', text: line }));
                continue;
            }
            const sign = line[0];
            const kind = { '+': 'add', '-': 'del' }[sign] || 'same';
            view.appendChild(el('div', { className: 'wpa-diff__line wpa-diff__line--' + kind }, [
                el('span', { className: 'wpa-diff__no', text: sign === '+' ? '' : oldNo }),
                el('span', { className: 'wpa-diff__no', text: sign === '-' ? '' : newNo }),
                el('span', { className: 'wpa-diff__sign', text: sign }),
                el('span', { className: 'wpa-diff__text', text: line.slice(1) }),
            ]));
            if (sign !== '+') oldNo += 1;
            if (sign !== '-') newNo += 1;
        }
        return view;
    }

    function diffPanel(data) {
        const { diff } = data;
        const panel = el('div', { className: 'wpa-diff-panel' }, [
            el('p', { className: 'description' }, [
                el('span', { className: 'wpa-diff-count wpa-diff-count--add', text: '+' + diff.added }),
                el('span', { className: 'wpa-diff-count wpa-diff-count--del', text: '-' + diff.removed }),
                el('span', { text: t('plugins.wpAgent.diffLegend', 'Green: added. Red: removed.') }),
            ]),
            diffView(diff),
        ]);
        if (diff.lines.some((line) => line.includes('[hidden '))) {
            panel.appendChild(el('p', { className: 'description', text: t('plugins.wpAgent.diffHidden', 'Passwords and keys are hidden: [hidden xxxx]. A different code means a different value.') }));
        }
        if (diff.truncated) {
            panel.appendChild(el('p', { className: 'description', text: t('plugins.wpAgent.diffTruncated', 'Only the first part of the changes is shown.') }));
        }
        return panel;
    }

    const DIFF_SINCE = [0, 3];
    const CHANGES_PAGE = 5;
    const CONTENT_CODE = /_modified$|^unexpected_(new_file|file_in_core|script_in_root|sensitive_file)$|^suspicious_(php|untracked)_|_in_uploads$/;

    function sendsDiffs(version) {
        const [major, minor] = String(version).split('.').map(Number);
        return major > DIFF_SINCE[0] || (major === DIFF_SINCE[0] && minor >= DIFF_SINCE[1]);
    }

    function noDiffText(alert) {
        const agent = state.agents.find((a) => a.agent_id === alert.agent_id);
        const version = agent && agent.agent_version;
        if (version && !sendsDiffs(version)) {
            return t('plugins.wpAgent.changesOldAgent', 'The changed lines are not known: the agent on this server is version {version} and does not send them. Update it to 0.3.0 or newer, then run "baseline init". Later alerts will show the lines. For this one, compare the file with a backup.', { version });
        }
        return t('plugins.wpAgent.changesNoLines', 'The changed lines were not saved with this alert. The file is not text, is too large, had no earlier copy, or an older agent sent the alert. Compare the file with a backup.');
    }

    function distinctChanges(alerts) {
        const seen = new Map();
        for (const alert of alerts) {
            const key = alert.has_diff ? alert.event_id : [alert.site_id, alert.path, alert.diff_summary, alert.sha256].join('|');
            if (seen.has(key)) seen.get(key).count += 1;
            else seen.set(key, { alert, count: 1 });
        }
        return [...seen.values()];
    }

    function changeSection({ alert, count }) {
        const time = localTime(alert.observed_at);
        const section = el('section', { className: 'wpa-report-item' }, [
            el('h4', { text: alert.path }),
            el('p', {
                className: 'description',
                text: count > 1 ? t('plugins.wpAgent.changesRepeated', '{time}, reported {count} times', { time, count }) : time,
            }),
            ...window.GadnetWpAgentAlerts.changeFacts(alert).map((text) => el('p', { text })),
        ]);
        if (!alert.has_diff) {
            if (CONTENT_CODE.test(alert.reason || '')) {
                section.appendChild(el('p', { className: 'wpa-change-note', text: noDiffText(alert) }));
            }
            return section;
        }
        const slot = el('div', {}, [el('p', { text: t('plugins.wpAgent.changesLoading', 'Loading the changed lines...') })]);
        section.appendChild(slot);
        apiRequest('GET', '/wp-agents/' + encodeURIComponent(alert.agent_id)
            + '/alerts/' + encodeURIComponent(alert.event_id) + '/diff')
            .then((data) => slot.replaceChildren(diffPanel(data)))
            .catch((err) => slot.replaceChildren(el('p', {
                attrs: { role: 'alert' },
                text: t('plugins.wpAgent.changesFailed', 'The changed lines could not be read: {error}', { error: errorText(err, err.message) }),
            })));
        return section;
    }

    function openChanges(alerts) {
        const changes = distinctChanges(alerts);
        const list = el('div', { className: 'wpa-report-list' });
        const more = el('button', { type: 'button', className: 'btn btn-secondary btn-sm' });
        let shown = 0;
        const showNext = () => {
            list.append(...changes.slice(shown, shown + CHANGES_PAGE).map(changeSection));
            shown = Math.min(shown + CHANGES_PAGE, changes.length);
            if (shown >= changes.length) {
                more.remove();
                return;
            }
            more.textContent = t('plugins.wpAgent.showMore', 'Show more ({count})', { count: changes.length - shown });
        };
        more.addEventListener('click', showNext);
        openSheet('wpa-changes', t('plugins.wpAgent.changesTitle', 'What changed'), 'wide', [list, more]);
        showNext();
    }

    function changesButton(alerts) {
        const files = alerts.filter((a) => a.category === 'fim' && a.path && (a.has_diff || a.diff_summary));
        if (!files.length) return null;
        const button = el('button', {
            type: 'button',
            className: 'btn btn-secondary btn-sm wpa-changes-btn',
            attrs: { 'aria-haspopup': 'dialog' },
        }, [icon('code'), el('span', { text: t('plugins.wpAgent.changesShow', 'Show changes') })]);
        button.addEventListener('click', () => openChanges(files));
        return button;
    }

    function alertDetailRow(alert) {
        const lines = alert.category === 'fim' && alert.path ? [alert.path] : [alert.summary, alert.path];
        lines.push(...window.GadnetWpAgentAlerts.changeFacts(alert));
        if (alert.behaviors && alert.behaviors.length) {
            lines.push(t('plugins.wpAgent.behaviorsPrefix', 'Behaviors: {items}', { items: alert.behaviors.join(', ') }));
        }
        if (alert.reason) lines.push(t('plugins.wpAgent.detailCode', 'Code: {code}', { code: alert.reason }));
        return el('li', {}, [
            el('time', { text: localTime(alert.observed_at), attrs: { datetime: alert.observed_at || '' } }),
            ...lines.filter(Boolean).map((text) => el('div', { text })),
        ]);
    }

    function alertDetails(alerts) {
        const list = el('ul', { className: 'wpa-alert-details' });
        const more = el('button', { type: 'button', className: 'btn btn-secondary btn-sm' });
        let shown = 0;
        const showNext = () => {
            alerts.slice(shown, shown + DETAILS_PAGE).forEach((a) => list.appendChild(alertDetailRow(a)));
            shown = Math.min(shown + DETAILS_PAGE, alerts.length);
            if (shown >= alerts.length) {
                more.remove();
                return;
            }
            more.textContent = t('plugins.wpAgent.showMore', 'Show more ({count})', { count: alerts.length - shown });
        };
        more.addEventListener('click', showNext);
        const details = el('details', {}, [
            el('summary', {}, [icon('info'), el('span', { text: t('plugins.wpAgent.groupDetails', 'Technical details') })]),
            list,
            more,
        ]);
        showNext();
        return details;
    }

    function alertSubjects(subjects) {
        const items = subjects.slice(0, SUBJECTS_SHOWN).join(', ');
        const more = subjects.length - SUBJECTS_SHOWN;
        return more > 0
            ? t('plugins.wpAgent.groupSubjectsMore', 'Concerns: {items} and {more} more (see details)', { items, more })
            : t('plugins.wpAgent.groupSubjects', 'Concerns: {items}', { items });
    }

    function alertGroupCard(group, reviewed) {
        const severe = isSevere(group);
        const count = group.alerts.length;
        const times = { count, first: localTime(group.first), last: localTime(group.last) };
        const card = el('article', {
            className: 'wpa-report-item wpa-report-item--' + (reviewed ? 'info' : (severe ? 'problem' : 'attention')),
        }, [
            el('div', { className: 'wpa-report-item__head' }, [
                el('h3', { text: group.title }),
                el('span', {
                    className: 'badge badge-sm badge-' + (severe ? 'danger' : 'warning'),
                    text: window.GadnetWpAgentAlerts.severityLabel(group.severity),
                }),
            ]),
            el('p', {
                className: 'description',
                text: count > 1 ? t('plugins.wpAgent.groupTimes', '{count} times, from {first} to {last}', times) : times.last,
            }),
        ]);
        if (group.what) card.appendChild(el('p', { text: group.what }));
        if (group.subjects.length) card.appendChild(el('p', { text: alertSubjects(group.subjects) }));
        const changes = changesButton(group.alerts);
        if (changes) card.appendChild(changes);
        card.appendChild(alertDetails(group.alerts));
        if (reviewed) return card;

        const actions = el('div', { className: 'wpa-row-actions' });
        const agent = state.agents.find((a) => a.agent_id === state.selectedAgentId);
        if (group.code === 'baseline_hash_changed' && agent && agent.status !== 'revoked'
            && agent.latest_baseline_hash && agent.latest_baseline_hash !== agent.pinned_baseline_hash) {
            const approve = el('button', {
                type: 'button',
                className: 'btn btn-primary btn-sm',
                text: t('plugins.wpAgent.approveBaseline', 'Approve baseline'),
            });
            approve.addEventListener('click', async () => {
                await approveBaseline(agent.agent_id, agent.label, agent.latest_baseline_hash);
                await loadAlerts(agent.agent_id, agent.label);
            });
            actions.appendChild(approve);
        }
        const done = el('button', {
            type: 'button',
            className: 'btn btn-secondary btn-sm',
            text: count > 1
                ? t('plugins.wpAgent.markReviewedCount', 'Mark all {count} as reviewed', { count })
                : t('plugins.wpAgent.markReviewed', 'Mark as reviewed'),
        });
        done.addEventListener('click', () => ackAlerts(group.alerts));
        actions.appendChild(done);
        card.appendChild(actions);
        return card;
    }

    function visibleAlerts() {
        const filterEl = $('wpa-severity-filter');
        const filter = filterEl ? filterEl.value : '';
        return state.cachedAlerts.filter((a) => !filter || a.severity === filter);
    }

    function renderAlerts() {
        const list = $('wpa-alerts-body');
        if (!list) return;
        const { group } = window.GadnetWpAgentAlerts;
        const wasOpen = Boolean(list.querySelector('.wpa-alerts-reviewed[open]'));
        const rows = visibleAlerts();
        const open = rows.filter((a) => !a.acknowledged);
        const reviewed = rows.filter((a) => a.acknowledged);
        list.textContent = '';
        for (const g of group(open)) list.appendChild(alertGroupCard(g, false));
        if (!open.length) {
            list.appendChild(el('p', { className: 'description', text: t('plugins.wpAgent.nothingToReview', 'Nothing waits for review.') }));
        }
        if (reviewed.length) {
            const section = el('details', { className: 'wpa-alerts-reviewed' }, [
                el('summary', { text: t('plugins.wpAgent.reviewedSection', 'Reviewed ({count})', { count: reviewed.length }) }),
                ...group(reviewed).map((g) => alertGroupCard(g, true)),
            ]);
            section.open = wasOpen;
            list.appendChild(section);
        }
        const all = $('wpa-alerts-review-all');
        if (all) {
            all.hidden = open.length < 2;
            all.textContent = t('plugins.wpAgent.markReviewedCount', 'Mark all {count} as reviewed', { count: open.length });
        }
    }

    async function reviewAllVisible() {
        const open = visibleAlerts().filter((a) => !a.acknowledged);
        const severe = open.filter(isSevere).length;
        const ask = window.GadnetStepUp && window.GadnetStepUp.confirmDialog;
        if (severe && ask) {
            const go = await ask(
                t('plugins.wpAgent.reviewAllConfirm', 'Serious alerts among them: {severe}. Marking them as reviewed does not fix the cause. Continue?', { severe }),
                t('plugins.wpAgent.markReviewed', 'Mark as reviewed'),
                t('plugins.wpAgent.reviewAllTitle', 'Mark as reviewed')
            );
            if (!go) return;
        }
        await ackAlerts(open);
    }

    async function fetchAlerts(agentId) {
        const page = 500;
        const alerts = new Map();
        for (let offset = 0, total = 1; offset < total; offset += page) {
            const data = await apiRequest('GET',
                '/wp-agents/' + encodeURIComponent(agentId) + '/alerts?limit=' + page + '&offset=' + offset);
            (data.alerts || []).forEach((a) => alerts.set(a.event_id, a));
            total = data.total || 0;
        }
        return [...alerts.values()];
    }

    async function loadAlerts(agentId, label) {
        state.selectedAgentId = agentId;
        const card = $('wpa-alerts-card');
        const title = $('wpa-alerts-title');
        if (title) title.textContent = t('plugins.wpAgent.alertsTitle', 'Alerts — {label}', { label });
        if (card) card.hidden = false;
        try {
            state.cachedAlerts = await fetchAlerts(agentId);
            renderAlerts();
        } catch (err) {
            setBanner('wpa-status-banner', 'wpa-status-text', errorText(err, err.message), true);
        }
    }

    const REPORT_TONES = { ok: 'success', attention: 'warning', problem: 'danger', info: 'secondary' };
    const {
        REPORT_WEIGHT,
        reportStatusLabel,
        localTime,
        sensorDetailText,
        openAlertsNote,
        isSevere,
        softwareName,
        softwareAdvice,
        build: buildAgentReport,
        siteAddressText,
        siteCertificateText,
    } = window.GadnetWpAgentReport;

    function vulnerabilityRow(vuln) {
        const name = (vuln.cve ? vuln.cve + ': ' : '') + vuln.title;
        return el('li', {}, [
            /^https:\/\//.test(vuln.link)
                ? el('a', { text: name, attrs: { href: vuln.link, target: '_blank', rel: 'noopener noreferrer' } })
                : el('span', { text: name }),
            el('span', {
                text: ' (' + window.GadnetWpAgentAlerts.severityLabel(vuln.severity) + (vuln.score ? ', CVSS ' + vuln.score : '') + ')',
            }),
        ]);
    }

    function softwareList(items) {
        return el('ul', { className: 'wpa-vuln-list' }, items.map((item) => el('li', {}, [
            el('div', { className: 'wpa-report-item__head' }, [
                el('strong', { text: softwareName(item) }),
                el('span', {
                    className: 'badge badge-sm badge-' + (isSevere(item) ? 'danger' : 'warning'),
                    text: window.GadnetWpAgentAlerts.severityLabel(item.severity),
                }),
            ]),
            el('p', { text: softwareAdvice(item) + (item.closed ? ' ' + t('plugins.wpAgent.vulnClosedOne', 'It is closed on WordPress.org.') : '') }),
            el('details', {}, [
                el('summary', { text: t('plugins.wpAgent.vulnDetails', 'Known holes: {count}', { count: item.vulnerabilities.length }) }),
                el('ul', { className: 'wpa-vuln-details' }, item.vulnerabilities.map(vulnerabilityRow)),
            ]),
        ])));
    }

    function closeSheet(id) {
        const dialog = $(id + '-dialog');
        if (!dialog) return;
        if (dialog.open) dialog.close();
        dialog.remove();
    }

    function closeReport() {
        closeSheet('wpa-owasp');
        closeSheet('wpa-report');
    }

    async function showHostAlerts(agent) {
        closeReport();
        await loadAlerts(agent.agent_id, agent.label);
        $('wpa-alerts-card')?.scrollIntoView({ block: 'start' });
    }

    function openSheet(id, title, size, content) {
        closeSheet(id);
        const closeBtn = el('button', {
            type: 'button',
            className: 'btn btn-secondary btn-sm',
            text: t('plugins.wpAgent.reportClose', 'Close'),
        });
        closeBtn.addEventListener('click', () => closeSheet(id));
        const body = el('div', { className: 'dialog-body wpa-report-body', attrs: { 'aria-live': 'polite' } }, content);
        const dialog = el('dialog', {
            className: 'wpa-report-dialog',
            attrs: { id: id + '-dialog', 'data-config-sheet': size, 'aria-labelledby': id + '-title' },
        }, [
            el('div', { className: 'dialog-header wpa-report-header' }, [
                el('h3', { attrs: { id: id + '-title' }, text: title }),
                closeBtn,
            ]),
            body,
        ]);
        dialog.addEventListener('close', () => dialog.remove());
        document.body.appendChild(dialog);
        dialog.showModal();
        return { dialog, body };
    }

    function reportCard(item, agent) {
        const card = el('li', { className: 'wpa-report-item wpa-report-item--' + item.status }, [
            el('div', { className: 'wpa-report-item__head' }, [
                el('h4', { text: item.title }),
                el('span', { className: 'badge badge-sm badge-' + REPORT_TONES[item.status], text: reportStatusLabel(item.status) }),
            ]),
            el('p', { className: 'description', text: item.what }),
        ]);
        if (item.comment) card.appendChild(el('p', { className: 'wpa-report-item__comment', text: item.comment }));
        if (item.software && item.software.length) card.appendChild(softwareList(item.software));
        if (item.alerts && item.alerts.length) {
            card.appendChild(el('p', { className: 'wpa-report-item__comment', text: openAlertsNote(item.alerts) }));
            const btn = el('button', {
                type: 'button',
                className: 'btn btn-secondary btn-sm',
                text: t('plugins.wpAgent.reportShowAlerts', 'Show alerts'),
            });
            btn.addEventListener('click', () => showHostAlerts(agent));
            card.appendChild(btn);
        }
        return card;
    }

    const OWASP_ICONS = { bad: 'alert-triangle', unknown: 'help-circle', good: 'check' };

    function owaspGroupLabel(group) {
        return {
            bad: t('plugins.wpAgent.owaspNotMet', 'Not met'),
            unknown: t('plugins.wpAgent.owaspNotAll', 'Not fully checked'),
            good: t('plugins.wpAgent.owaspMet', 'Met'),
        }[group];
    }

    function owaspMark(group) {
        return el('span', { className: 'wpa-owasp-mark wpa-owasp--' + group }, [icon(OWASP_ICONS[group])]);
    }

    function owaspCounts(counts) {
        return el('span', { className: 'wpa-owasp-counts' }, ['bad', 'unknown', 'good'].map((group) => el('span', {
            className: 'wpa-owasp-count' + (counts[group] ? ' wpa-owasp--' + group : ''),
        }, [
            el('strong', { text: counts[group] }),
            el('span', { text: owaspGroupLabel(group) }),
        ])));
    }

    function owaspEntry(report, agent) {
        const title = el('strong', { text: t('plugins.wpAgent.owaspTitle', 'OWASP Top 10') });
        if (!report) {
            return el('div', { className: 'wpa-report-item' }, [
                title,
                el('p', { text: t('plugins.wpAgent.vulnUnavailable', 'The result could not be read. Open the report again.') }),
            ]);
        }
        const summary = window.GadnetWpAgentOwasp.summary(report, agent.agent_version, sensorDetailText);
        const button = el('button', {
            type: 'button',
            className: 'wpa-owasp-row wpa-owasp-entry',
            attrs: { 'aria-haspopup': 'dialog' },
        }, [
            owaspMark(summary.state),
            el('span', { className: 'wpa-owasp-row__text' }, [title, el('span', { text: summary.headline })]),
            icon('chevron-right'),
            owaspCounts(summary.counts),
        ]);
        button.addEventListener('click', () => openOwasp(report, agent, summary));
        return button;
    }

    function owaspReason(reason, group, agent) {
        const item = el('li', { className: 'wpa-owasp-reason' }, [
            owaspMark(group),
            el('div', {}, [
                el('strong', { text: reason.text }),
                reason.detail ? el('p', { text: reason.detail }) : null,
                reason.advice ? el('p', { className: 'description', text: reason.advice }) : null,
            ]),
        ]);
        if (reason.alerts) {
            const show = el('button', {
                type: 'button',
                className: 'btn btn-secondary btn-sm',
                text: t('plugins.wpAgent.reportShowAlerts', 'Show alerts') + ' (' + reason.alerts + ')',
            });
            show.addEventListener('click', () => showHostAlerts(agent));
            item.lastChild.appendChild(show);
        }
        return item;
    }

    function owaspDetails(entry, agent) {
        const parts = [
            el('div', { className: 'wpa-owasp-title' }, [
                owaspMark(entry.group),
                el('div', {}, [
                    el('h4', { text: entry.id + ' ' + entry.title }),
                    el('span', { text: entry.label }),
                ]),
            ]),
            el('p', { className: 'description', text: entry.what }),
        ];
        if (entry.note) parts.push(el('p', { text: entry.note }));
        [
            ['bad', entry.failed, t('plugins.wpAgent.owaspToFix', 'To fix')],
            ['unknown', entry.unknown, t('plugins.wpAgent.owaspUnchecked', 'Not checked')],
            ['good', entry.passed, t('plugins.wpAgent.owaspPassed', 'Checked, no problems')],
            ['good', entry.watched, t('plugins.wpAgent.owaspWatched', 'Watched all the time')],
        ].forEach(([group, reasons, heading]) => {
            if (!reasons.length) return;
            parts.push(
                el('h5', { text: heading + ' (' + reasons.length + ')' }),
                el('ul', { className: 'wpa-report-list' }, reasons.map((r) => owaspReason(r, group, agent)))
            );
        });
        return parts;
    }

    function openOwasp(report, agent, summary) {
        const { dialog, body } = openSheet('wpa-owasp', t('plugins.wpAgent.owaspTitle', 'OWASP Top 10') + ': ' + agent.label, '', []);
        body.removeAttribute('aria-live');
        let scrolled = 0;

        const back = el('button', { type: 'button', className: 'btn btn-secondary btn-sm wpa-owasp-back' }, [
            icon('arrow-left'),
            el('span', { text: t('plugins.wpAgent.owaspBack', 'All points') }),
        ]);
        const details = el('div', { className: 'wpa-owasp-view wpa-owasp-view--details' });
        const list = el('div', { className: 'wpa-owasp-view' });

        const row = (entry) => {
            const button = el('button', { type: 'button', className: 'wpa-owasp-row' }, [
                owaspMark(entry.group),
                el('span', { className: 'wpa-owasp-row__text' }, [
                    el('strong', { text: entry.id + ' ' + entry.title }),
                    el('span', { text: entry.line }),
                ]),
                icon('chevron-right'),
            ]);
            button.addEventListener('click', () => {
                scrolled = body.scrollTop;
                details.replaceChildren(back, ...owaspDetails(entry, agent));
                body.replaceChildren(details);
                body.scrollTop = 0;
                back.focus({ preventScroll: true });
                back.onclick = () => showList(button);
            });
            return el('li', {}, [button]);
        };
        const showList = (origin) => {
            list.classList.add('wpa-owasp-view--back');
            body.replaceChildren(list);
            body.scrollTop = scrolled;
            origin.focus({ preventScroll: true });
        };
        dialog.addEventListener('cancel', (event) => {
            if (!details.isConnected) return;
            event.preventDefault();
            back.click();
        });

        list.append(el('div', { className: 'wpa-owasp-summary' }, [
            el('strong', { text: summary.headline }),
            owaspCounts(summary.counts),
        ]));
        if (summary.action) list.append(el('p', { className: 'wpa-owasp-action', text: summary.action }));
        ['bad', 'unknown', 'good'].forEach((group) => {
            const entries = summary.entries.filter((e) => e.group === group);
            if (!entries.length) return;
            list.append(
                el('h4', { text: owaspGroupLabel(group) + ' (' + entries.length + ')' }),
                el('ul', { className: 'wpa-report-list' }, entries.map(row))
            );
        });
        const about = [
            t('plugins.wpAgent.owaspWhat', 'The ten most common kinds of security problems of websites, according to the OWASP list of 2025.'),
            window.GadnetWpAgentOwasp.limitsText(),
            window.GadnetWpAgentOwasp.attemptsText(report),
        ];
        list.append(el('details', { className: 'wpa-owasp-about' }, [
            el('summary', { text: t('plugins.wpAgent.owaspAbout', 'About this check') }),
            ...about.map((text) => el('p', { className: 'description', text })),
        ]));
        body.append(list);
    }

    function hostFacts(agent) {
        const join = (...parts) => parts.filter(Boolean).join(' ') || '-';
        return [
            [t('plugins.wpAgent.factServer', 'Server name'), agent.hostname || '-'],
            [t('plugins.wpAgent.factServerIp', 'Server IP (reported by the agent)'), (agent.ip_addresses || []).join(', ') || '-'],
            [t('plugins.wpAgent.factVersions', 'WordPress'), join(agent.wp_version, agent.wp_locale)],
            [t('plugins.wpAgent.factSoftware', 'PHP and web server'), join(agent.php_version, agent.web_server)],
            [t('plugins.wpAgent.factTransport', 'Connection'), agent.transport_mode === 'direct'
                ? t('plugins.wpAgent.factDirect', 'directly over the LAN')
                : t('plugins.wpAgent.factRelay', 'through the relay')],
            [t('plugins.wpAgent.factAgent', 'Agent version'), agent.newer_agent
                ? t('plugins.wpAgent.factAgentOld', '{version}, newer: {newer}', { version: agent.agent_version, newer: agent.newer_agent })
                : agent.agent_version || '-'],
            [t('plugins.wpAgent.factAgentCert', 'Agent certificate valid until'), localTime(agent.cert_not_after)],
            [t('plugins.wpAgent.factLastSeen', 'Last report'), localTime(agent.last_seen_at)],
            [t('plugins.wpAgent.factAdded', 'Added'), localTime(agent.created_at)],
        ];
    }

    function factsList(agent, sitePromise) {
        const checking = t('plugins.wpAgent.factChecking', 'checking...');
        const url = agent.site_url || '';
        const link = /^https?:\/\//.test(url)
            ? el('a', { text: url, attrs: { href: url, target: '_blank', rel: 'noopener noreferrer' } })
            : el('span', { text: t('plugins.wpAgent.factNoUrl', 'not given when the host was added') });
        const ip = el('dd', { text: checking });
        const cert = el('dd', { text: checking });
        const row = (label, dd) => el('div', { className: 'wpa-facts__row' }, [el('dt', { text: label }), dd]);
        sitePromise.then((site) => {
            ip.textContent = siteAddressText(site);
            cert.textContent = siteCertificateText(site, Date.now());
        });
        return el('dl', { className: 'wpa-facts' }, [
            row(t('plugins.wpAgent.factUrl', 'Site address'), el('dd', {}, [link])),
            row(t('plugins.wpAgent.factSiteIp', 'Site IP'), ip),
            row(t('plugins.wpAgent.factSiteCert', 'Site certificate (HTTPS)'), cert),
            ...hostFacts(agent).map(([label, value]) => row(label, el('dd', { text: value }))),
        ]);
    }

    function renderReport(body, agent, alerts, sitePromise, software, owasp) {
        const items = buildAgentReport(agent, alerts, Date.now(), software);
        const count = (status) => items.filter((i) => i.status === status).length;
        const worst = items.reduce((w, i) => (REPORT_WEIGHT[i.status] > REPORT_WEIGHT[w] ? i.status : w), 'ok');
        const headline = {
            ok: t('plugins.wpAgent.reportAllOk', 'Everything that is monitored works correctly.'),
            attention: t('plugins.wpAgent.reportSomeAttention', 'No serious problem, but something needs your attention.'),
            problem: t('plugins.wpAgent.reportHasProblem', 'There is a problem to check.'),
        }[worst];
        body.replaceChildren(
            el('div', { className: 'wpa-report-summary wpa-report-item--' + worst }, [
                el('strong', { text: headline }),
                el('p', {
                    text: t('plugins.wpAgent.reportCounts', 'OK: {ok} · needs attention: {attention} · problems: {problem}', {
                        ok: count('ok'), attention: count('attention'), problem: count('problem'),
                    }),
                }),
                el('p', {
                    className: 'description',
                    text: t('plugins.wpAgent.reportCoreChecked', 'Checked: {time}.', { time: localTime(new Date().toISOString()) }),
                }),
            ]),
            owaspEntry(owasp, agent),
            el('h4', { text: t('plugins.wpAgent.factsTitle', 'About the host') }),
            factsList(agent, sitePromise),
            el('ul', { className: 'wpa-report-list' }, items.map((item) => reportCard(item, agent)))
        );
    }

    async function openReport(agentId, label) {
        const { dialog, body } = openSheet('wpa-report', t('plugins.wpAgent.reportTitle', 'Report: {label}', { label }), '', [
            el('p', { text: t('plugins.wpAgent.reportLoading', 'Preparing the report...') }),
        ]);
        const sitePromise = apiRequest('GET', '/wp-agents/' + encodeURIComponent(agentId) + '/site').catch(() => null);
        try {
            const [list, history, software, owasp] = await Promise.all([
                apiRequest('GET', '/wp-agents', { swrKey: CACHE_KEY_WP_AGENTS, storage: 'session', force: true }),
                apiRequest('GET', '/wp-agents/' + encodeURIComponent(agentId) + '/alerts?limit=500'),
                apiRequest('GET', '/wp-agents/' + encodeURIComponent(agentId) + '/software').catch(() => null),
                apiRequest('GET', '/wp-agents/' + encodeURIComponent(agentId) + '/owasp').catch(() => null),
            ]);
            const agent = (list.agents || []).find((a) => a.agent_id === agentId);
            if (!agent) throw new Error(t('plugins.wpAgent.reportGone', 'This host is no longer registered.'));
            if (dialog.isConnected) renderReport(body, agent, history.alerts || [], sitePromise, software, owasp);
        } catch (err) {
            if (!dialog.isConnected || (err && err.name === 'AbortError')) return;
            body.replaceChildren(el('p', {
                attrs: { role: 'alert' },
                text: t('plugins.wpAgent.reportFailed', 'The report could not be prepared: {error}', { error: errorText(err, err.message) }),
            }));
        }
    }

    async function invalidateAfterAgentMutation() {
        cacheInvalidate(CACHE_KEY_WP_AGENTS, { storage: 'session' });
        cacheInvalidate(CACHE_KEY_PLUGINS);
        await Promise.all([loadAgents({ force: true }), loadPlugins({ force: true })]);
    }

    async function ackAlerts(alerts) {
        const agentId = state.selectedAgentId;
        const batch = 500;
        try {
            for (let i = 0; i < alerts.length; i += batch) {
                const part = alerts.slice(i, i + batch);
                await apiRequest('POST', '/wp-agents/' + encodeURIComponent(agentId) + '/alerts/ack', {
                    body: { event_ids: part.map((a) => a.event_id) },
                });
                part.forEach((a) => { a.acknowledged = true; });
            }
            toast('success', t('plugins.wpAgent.reviewedToast', 'Marked as reviewed: {count}', { count: alerts.length }));
        } catch (err) {
            setBanner('wpa-status-banner', 'wpa-status-text', errorText(err, err.message), true);
        }
        renderAlerts();
        await invalidateAfterAgentMutation();
    }

    async function approveBaseline(agentId, label, baselineHash) {
        if (!window.confirm(t('plugins.wpAgent.approveConfirm', 'Approve and pin the latest baseline hash for {label}?', { label }))) {
            return;
        }
        try {
            await apiRequest('POST', '/wp-agents/' + encodeURIComponent(agentId) + '/approve-baseline', {
                body: { baseline_hash: baselineHash },
            });
            toast('success', t('plugins.wpAgent.baselineApproved', 'Baseline hash approved.'));
            cacheInvalidate(CACHE_KEY_WP_AGENTS, { storage: 'session' });
            await loadAgents({ force: true });
        } catch (err) {
            if (err && err.status === 409) {
                await loadAgents({ force: true });
                setBanner(
                    'wpa-status-banner',
                    'wpa-status-text',
                    t(
                        'plugins.wpAgent.baselineChangedMeanwhile',
                        'The host has reported another baseline since. Check its alerts and approve again.'
                    ),
                    true
                );
                return;
            }
            setBanner('wpa-status-banner', 'wpa-status-text', errorText(err, err.message), true);
        }
    }

    async function revokeAgent(agentId, label, transportMode) {
        if (!window.confirm(t('plugins.wpAgent.revokeConfirm', 'Revoke certificate and disconnect {label}?', { label }))) {
            return;
        }
        try {
            await confirmedRequest('POST', '/wp-agents/' + encodeURIComponent(agentId) + '/revoke');
            if (transportMode === 'relay') {
                setBanner(
                    'wpa-status-banner',
                    'wpa-status-text',
                    t(
                        'plugins.wpAgent.revokedRelayHint',
                        'Agent {label} revoked and disconnected. If you suspect root compromise on this VPS, rotate the relay transport secret in Remote LAN Access settings.',
                        { label }
                    ),
                    false
                );
            }
            await invalidateAfterAgentMutation();
        } catch (err) {
            setBanner('wpa-status-banner', 'wpa-status-text', errorText(err, err.message), true);
        }
    }

    async function deleteAgent(agentId) {
        try {
            await apiRequest('DELETE', '/wp-agents/' + encodeURIComponent(agentId));
            if (state.selectedAgentId === agentId) {
                const card = $('wpa-alerts-card');
                if (card) card.hidden = true;
                state.selectedAgentId = null;
            }
            await invalidateAfterAgentMutation();
        } catch (err) {
            setBanner('wpa-status-banner', 'wpa-status-text', errorText(err, err.message), true);
        }
    }

    function bindEvents(signal) {
        bindTabs(signal);

        const refreshAllBtn = $('plugins-refresh-btn');
        if (refreshAllBtn) {
            refreshAllBtn.addEventListener(
                'click',
                async () => {
                    await loadPlugins({ force: true });
                    if (state.activeTab === 'wp-agent') {
                        await loadWpAgentData({ force: true });
                    }
                },
                { signal }
            );
        }

        const cfgForm = $('wpa-config-form');
        if (cfgForm) {
            cfgForm.addEventListener('submit', saveWpConfig, { signal });
        }

        const addBtn = $('wpa-add-btn');
        const wpRefreshBtn = $('wpa-refresh-btn');
        const bundleJson = $('wpa-bundle-json');
        const bundleCopy = $('wpa-bundle-copy');
        const bundleDownload = $('wpa-bundle-download');
        const sevFilter = $('wpa-severity-filter');

        if (addBtn) addBtn.addEventListener('click', () => openHostSheet(null), { signal });
        $('wpa-connection-btn')?.addEventListener('click', () => {
            applyWpConfig(state.wpConfig);
            setBanner('wpa-connection-error', '', '', false);
            $('wpa-connection-dialog')?.showModal();
        }, { signal });
        for (const dialog of [$('wpa-host-dialog'), $('wpa-connection-dialog')]) {
            dialog?.querySelectorAll('[data-wpa-close]').forEach((button) => {
                button.addEventListener('click', () => dialog.close(), { signal });
            });
        }
        const hostDialog = $('wpa-host-dialog');
        if (hostDialog) {
            hostDialog.addEventListener('cancel', (event) => {
                if ($('wpa-bundle-json')?.value) event.preventDefault();
            }, { signal });
            hostDialog.addEventListener('close', () => showBundle(null, ''), { signal });
            for (const id of ['wpa-install', 'wpa-mode', 'wpa-tunnel']) {
                $(id)?.addEventListener('change', showHostFields, { signal });
            }
            $('wpa-host-form').addEventListener('submit', submitHost, { signal });
            $('wpa-advanced').addEventListener('invalid', () => { $('wpa-advanced').open = true; }, { signal, capture: true });
        }
        if (wpRefreshBtn) {
            wpRefreshBtn.addEventListener('click', () => loadWpAgentData({ force: true }), { signal });
        }
        document.addEventListener('click', closeRowMenus, { signal });
        const reviewAll = $('wpa-alerts-review-all');
        if (reviewAll) reviewAll.addEventListener('click', reviewAllVisible, { signal });
        if (sevFilter) {
            sevFilter.addEventListener('change', renderAlerts, { signal });
        }
        const copyText = (text, message) => {
            if (!navigator.clipboard) return;
            navigator.clipboard.writeText(text).then(() => toast('success', message), () => {});
        };
        const downloadBundle = (name) => {
            if (!bundleJson?.value) return;
            const url = URL.createObjectURL(new Blob([bundleJson.value + '\n'], { type: 'application/json' }));
            const a = el('a', { attrs: { href: url, download: name } });
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
            toast('success', t('plugins.wpAgent.bundleDownloaded', 'Bundle JSON downloaded.'));
        };
        if (bundleCopy && bundleJson) {
            bundleCopy.addEventListener('click', () => copyText(
                bundleJson.value, t('plugins.wpAgent.bundleCopied', 'Bundle copied to clipboard.')
            ), { signal });
        }
        if (bundleDownload) {
            bundleDownload.addEventListener('click', () => {
                const rawLabel = ($('wpa-label')?.value || 'host').trim();
                const safeLabel = rawLabel.replace(/[^a-zA-Z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'host';
                downloadBundle('gadnet-wp-agent-enroll-' + safeLabel + '.json');
            }, { signal });
        }
        $('wpa-hosting-download')?.addEventListener('click', () => downloadBundle('enroll.json'), { signal });
        $('wpa-cron-copy')?.addEventListener('click', () => copyText(
            $('wpa-cron-command')?.value || '', t('plugins.wpAgent.cronCopied', 'Cron command copied.')
        ), { signal });
    }

    function teardown() {
        if (pageController) {
            pageController.abort();
            pageController = null;
        }
        closeReport();
        ['wpa-host-dialog', 'wpa-connection-dialog'].forEach((id) => { if ($(id)?.open) $(id).close(); });
        pageSignal = undefined;
        state.wpLoaded = false;
        state.selectedAgentId = null;
        state.cachedAlerts = [];
        state.editedAgent = null;
        state.wpConfig = null;
    }

    function init(ctx) {
        teardown();
        const root = $('plugins-page-root');
        if (!root) return;

        pageController = new AbortController();
        pageSignal = (ctx && ctx.signal) ? ctx.signal : pageController.signal;
        state.activeTab = 'catalog';
        state.wpLoaded = false;

        const hashTab = (window.location.hash || '').replace(/^#/, '').trim();
        const attrTab = (root.getAttribute('data-initial-tab') || '').trim();
        state.initialTab = hashTab || attrTab;

        bindEvents(pageController.signal);

        const go = () => {
            if (window.InstantCache && typeof window.InstantCache.hydrate === 'function') {
                window.InstantCache.hydrate(CACHE_KEY_PLUGINS, (cached, meta) => {
                    applyPluginsPayload(cached, { initialTab: state.initialTab });
                    markFreshFromCache(meta);
                });
            }
            loadPlugins({ initialTab: state.initialTab });
        };

        if (!window.APIClient && document.readyState !== 'complete') {
            if (ctx && ctx.addEventListener) ctx.addEventListener(window, 'load', go, { once: true });
            else window.addEventListener('load', go, { once: true });
        } else {
            go();
        }
    }

    if (typeof window.registerPageBootstrap === 'function') {
        window.registerPageBootstrap('plugins', init, teardown);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => init());
    } else {
        init();
    }
})();
