'use strict';

(function (global) {
    const PolicySummary = {
        async fetch(ctx) {
            const params = new URLSearchParams();
            if (ctx.zoneId) params.set('zone_id', ctx.zoneId);
            if (ctx.deviceUuid) params.set('device_uuid', ctx.deviceUuid);
            if (ctx.username) params.set('username', ctx.username);
            if (ctx.role) params.set('role', ctx.role);
            if (![...params.keys()].length) return null;
            try {
                if (global.MockDataService && global.MockDataService.useMockData) {
                    return null;
                }
                const data = await global.APIClient.get(
                    `/dns-filter/effective-policy?${params.toString()}`,
                    { silentError: true }
                );
                return (data && data.effective_policy) || null;
            } catch (e) {
                return null;
            }
        },

        describe(effective) {
            if (!effective) return null;
            const names = effective.policy_names || {};
            const nameOf = id => names[id] || id;
            const applied = (effective.policies_applied || []).map(nameOf);
            const exempted = (effective.exempted_from || []).map(nameOf);
            const rules = effective.category_rules || {};
            const blocked = Object.values(rules).filter(r => r && r.action === 'block');
            const sources = {};
            Object.values(rules).forEach(r => {
                if (!r || r.source_policy_id === 'system') return;
                sources[r.source_scope] = sources[r.source_scope] || new Set();
                sources[r.source_scope].add(nameOf(r.source_policy_id));
            });
            return {
                applied,
                exempted,
                blockedCount: blocked.length,
                bySource: Object.fromEntries(
                    Object.entries(sources).map(([k, v]) => [k, [...v]])
                )
            };
        },

        render(container, effective) {
            container.replaceChildren();
            container.classList.add('policy-summary');
            const t = (key, fallback) =>
                (global.i18n && typeof global.i18n.t === 'function') ? global.i18n.t(key, fallback) : fallback;

            const info = this.describe(effective);
            if (!info) {
                const p = document.createElement('span');
                p.className = 'text-muted';
                p.textContent = t('policy.summary.unavailable', 'Policy information unavailable');
                container.appendChild(p);
                return container;
            }

            const main = document.createElement('div');
            main.className = 'policy-summary-main';
            if (info.applied.length === 0) {
                main.textContent = t('policy.summary.none', 'No DNS policy assigned (security categories only)');
            } else {
                const scopes = ['zone', 'device', 'role', 'user'];
                const parts = scopes
                    .filter(s => info.bySource[s] && info.bySource[s].length)
                    .map(s => `${info.bySource[s].join(', ')} (${s})`);
                main.textContent = parts.length ? parts.join(' + ') : info.applied.join(', ');
            }
            container.appendChild(main);

            const meta = document.createElement('div');
            meta.className = 'policy-summary-meta text-muted';
            const bits = [
                `${info.blockedCount} ${t('policy.summary.blockedCategories', 'blocked categories')}`
            ];
            if (info.exempted.length) {
                bits.push(`${t('policy.summary.exemptFrom', 'exempt from')}: ${info.exempted.join(', ')}`);
            }
            meta.textContent = bits.join(' · ');
            container.appendChild(meta);
            return container;
        },

        mount(parent, ctx) {
            const el = document.createElement('div');
            el.className = 'policy-summary';
            const loading = document.createElement('span');
            loading.className = 'text-muted';
            loading.textContent = (global.i18n && typeof global.i18n.t === 'function')
                ? global.i18n.t('policy.summary.loading', 'Loading policy…')
                : 'Loading policy…';
            el.appendChild(loading);
            parent.appendChild(el);
            this.fetch(ctx).then(effective => this.render(el, effective));
            return el;
        }
    };

    global.PolicySummary = PolicySummary;
})(typeof window !== 'undefined' ? window : this);
